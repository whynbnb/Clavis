import Foundation
import Darwin
import Security
import LocalAuthentication
import CryptoKit

enum KeychainError: LocalizedError {
    case status(OSStatus, String)
    case missingItem
    case invalidSeed
    case publicKeyMismatch
    case secureEnclaveUnavailable
    case secureEnclaveRequiresProvisioning
    case invalidImportedKey(String)
    case authenticationRequired

    var errorDescription: String? {
        switch self {
        case let .status(status, operation):
            let message = SecCopyErrorMessageString(status, nil) as String? ?? L10n.t("未知错误")
            return L10n.t("%@：%@ (%@)", operation, message, String(status))
        case .missingItem: return L10n.t("密钥不在钥匙串中，可能已被删除。")
        case .invalidSeed: return L10n.t("密钥数据无效。")
        case .publicKeyMismatch: return L10n.t("公钥与记录不匹配，已拒绝签名。")
        case .secureEnclaveUnavailable: return L10n.t("这台 Mac 没有可用的 Secure Enclave。")
        case .secureEnclaveRequiresProvisioning:
            return L10n.t("Secure Enclave 密钥需要 Data Protection Keychain，请使用带 provisioning profile 的签名配置。")
        case let .invalidImportedKey(reason): return L10n.t("无法导入密钥：%@", reason)
        case .authenticationRequired:
            return L10n.t("需要先在菜单栏完成认证，授权 Clavis 访问登录钥匙串。")
        }
    }
}

enum KeychainService {
    static let service = "me.whynbnb.Clavis.keys"

    /// The data protection keychain on macOS requires a provisioning profile so
    /// that the app carries a `com.apple.application-identifier` entitlement.
    /// Ad-hoc and manually signed development builds do not have one, so fall
    /// back to the sandbox-scoped file keychain instead of failing outright.
    static let usesDataProtectionKeychain: Bool = {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(
                task,
                "com.apple.application-identifier" as CFString,
                nil
              ) else { return false }
        return (value as? String)?.isEmpty == false
    }()

    private static var scope: [CFString: Any] {
        usesDataProtectionKeychain ? [kSecUseDataProtectionKeychain: true] : [:]
    }

    private static func base(_ attributes: [CFString: Any]) -> [CFString: Any] {
        var merged = attributes
        merged.merge(scope) { _, new in new }
        return merged
    }

    private static let keychainInteractionLock = NSRecursiveLock()

    /// Legacy file-keychain reads or metadata queries can show the system
    /// password dialog when an item's ACL no longer trusts the current build.
    /// Startup probes and signing reads must fail closed instead of surprising
    /// the user with a modal dialog; only the explicit menu-bar authorization
    /// flow is allowed to show that UI.
    private static func withKeychainInteraction<T>(allowed: Bool, _ body: () -> T) -> T {
        keychainInteractionLock.lock()
        defer {
            _ = SecKeychainSetUserInteractionAllowed(true)
            keychainInteractionLock.unlock()
        }
        _ = SecKeychainSetUserInteractionAllowed(allowed)
        return body()
    }

    private static func isAuthenticationFailure(_ status: OSStatus) -> Bool {
        status == errSecInteractionNotAllowed
            || status == errSecAuthFailed
            || status == errSecUserCanceled
    }

    /// Access-control objects (`kSecAttrAccessControl`) belong to the data
    /// protection keychain. The sandbox-scoped file keychain rejects them with
    /// `errSecMissingEntitlement` (-34018) because the app has no
    /// `keychain-access-groups` / application-identifier entitlement. In that
    /// mode the item is stored with `WhenUnlockedThisDeviceOnly` and the
    /// in-app LocalAuthentication gate remains the primary boundary.
    private static var supportsAccessControl: Bool { usesDataProtectionKeychain }

    /// The file keychain protects items with an ACL. Without an explicit ACL,
    /// the item is bound to the exact app signature that created it, so every
    /// update or re-sign produces a “Clavis wants to use…” password prompt.
    /// Trust the current executable's stable designated requirement instead.
    private static func stableFileKeychainAccess() -> SecAccess? {
        guard !usesDataProtectionKeychain else { return nil }
        var trusted: SecTrustedApplication?
        guard SecTrustedApplicationCreateFromPath(nil, &trusted) == errSecSuccess,
              let trusted else { return nil }
        var access: SecAccess?
        let trustedList = [trusted] as CFArray
        guard SecAccessCreate(service as CFString, trustedList, &access) == errSecSuccess else { return nil }
        return access
    }

    private static func accessControl(for protection: KeyProtection, privateKey: Bool) throws -> SecAccessControl? {
        guard protection != .none else { return nil }
        var flags: SecAccessControlCreateFlags = []
        if privateKey { flags.insert(.privateKeyUsage) }
        switch protection {
        case .biometryCurrentSet: flags.insert(.biometryCurrentSet)
        case .userPresence: flags.insert(.userPresence)
        case .none: break
        }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &error
        ) else {
            let message = error?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, L10n.t("创建访问控制"))
            throw message
        }
        return control
    }

    private static func isMissingEntitlement(_ status: OSStatus) -> Bool {
        // errSecParam means the requested access-control combination was
        // rejected; retrying without it would silently downgrade protection.
        status == errSecMissingEntitlement
    }

    // MARK: - Software keys

    static func storeSoftwareKey(id: UUID, seed: Data, protection: KeyProtection) throws {
        // Ed25519/P-256 seeds are 32 bytes, P-384 is 48, P-521 is 66, and RSA
        // keys are stored as variable-length PKCS#1 DER.
        guard !seed.isEmpty, seed.count <= 16 * 1024 else { throw KeychainError.invalidSeed }
        let control = supportsAccessControl
            ? try accessControl(for: protection, privateKey: false)
            : nil
        var attributes = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecAttrLabel: "Clavis \(id.uuidString.prefix(8))",
            kSecAttrSynchronizable: false,
            kSecValueData: seed
        ])
        if let control {
            attributes[kSecAttrAccessControl] = control
        } else {
            attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            if let access = stableFileKeychainAccess() {
                attributes[kSecAttrAccess] = access
            }
        }

        var status = SecItemAdd(attributes as CFDictionary, nil)
        if status != errSecSuccess, control != nil, isMissingEntitlement(status) {
            // Some systems reject access control objects even in the data
            // protection keychain. Keep the item usable and rely on the
            // in-app LocalAuthentication gate as the primary boundary.
            attributes.removeValue(forKey: kSecAttrAccessControl)
            attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        if status != errSecSuccess, attributes[kSecAttrAccess] != nil {
            // Old systems may reject kSecAttrAccess; never fail to store the
            // key just because the ACL could not be attached.
            attributes.removeValue(forKey: kSecAttrAccess)
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw KeychainError.status(status, L10n.t("写入软件密钥"))
        }
    }

    private struct ACLContents {
        let applications: CFArray?
        let description: CFString?
        let prompt: SecKeychainPromptSelector
    }

    private static func copyACLContents(_ acl: SecACL) -> ACLContents? {
        var applications: CFArray?
        var description: CFString?
        var prompt: SecKeychainPromptSelector = []
        guard SecACLCopyContents(acl, &applications, &description, &prompt) == errSecSuccess else {
            return nil
        }
        return ACLContents(applications: applications, description: description, prompt: prompt)
    }

    private static func currentTrustedApplication() -> SecTrustedApplication? {
        var trusted: SecTrustedApplication?
        guard SecTrustedApplicationCreateFromPath(nil, &trusted) == errSecSuccess else { return nil }
        return trusted
    }

    private static func trustedApplicationData(_ application: SecTrustedApplication) -> Data? {
        var data: CFData?
        guard SecTrustedApplicationCopyData(application, &data) == errSecSuccess,
              let data else { return nil }
        return data as Data
    }

    private static func fileKeychainIsLocked() -> Bool {
        var status: SecKeychainStatus = 0
        guard SecKeychainGetStatus(nil, &status) == errSecSuccess else { return false }
        return (status & SecKeychainStatus(kSecUnlockStateStatus)) == 0
    }

    private static func copySoftwareKeyItems() -> [SecKeychainItem]? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { return nil }
        if let list = result as? [SecKeychainItem] {
            return list
        }
        if let item = result, CFGetTypeID(item) == SecKeychainItemGetTypeID() {
            return [item as! SecKeychainItem]
        }
        return nil
    }

    private static func copyAccess(_ item: SecKeychainItem) -> SecAccess? {
        var access: SecAccess?
        guard SecKeychainItemCopyAccess(item, &access) == errSecSuccess, let access else {
            return nil
        }
        return access
    }

    /// Ground-truth, non-interactive readability test for a legacy keychain
    /// item. Never shows UI; the decrypted buffer is wiped immediately.
    private static func itemAllowsReadWithoutUI(_ item: SecKeychainItem) -> Bool {
        var length: UInt32 = 0
        var data: UnsafeMutableRawPointer?
        let status = SecKeychainItemCopyContent(item, nil, nil, &length, &data)
        if let data {
            if length > 0 {
                _ = memset_s(data, Int(length), 0, Int(length))
            }
            _ = SecKeychainItemFreeContent(nil, data)
        }
        if status == errSecSuccess { return true }
        if isAuthenticationFailure(status) { return false }
        ClavisLog.keys.error("Keychain readability probe failed: \(status)")
        return false
    }

    /// Applies both missing pieces in memory so `SecKeychainItemSetAccess` is
    /// called once per item: trust the current app signature in the decrypt
    /// ACL and include the current partition ID. `forceTrustCurrentApp` is
    /// used when the readability probe failed: two builds from the same path
    /// have identical `SecTrustedApplicationCopyData` (the path) even though
    /// their stored requirement still belongs to the older signature.
    static func updateAccess(
        _ access: SecAccess,
        forceTrustCurrentApp: Bool = false
    ) -> Bool {
        var aclList: CFArray?
        guard SecAccessCopyACLList(access, &aclList) == errSecSuccess,
              let acls = aclList as? [SecACL] else { return false }
        let needed = currentPartitionIdentifiers()
        let trusted = currentTrustedApplication()
        let currentData = trusted.flatMap { trustedApplicationData($0) }
        for acl in acls {
            let auths = (SecACLCopyAuthorizations(acl) as? [String]) ?? []
            guard let contents = copyACLContents(acl) else { return false }
            if auths.contains("ACLAuthorizationPartitionID") {
                guard !needed.isEmpty else { continue }
                guard let description = contents.description,
                      let data = decodeHex(description as String),
                      var plist = try? PropertyListSerialization.propertyList(
                          from: data,
                          options: [],
                          format: nil
                      ) as? [String: Any] else { return false }
                var partitions = plist["Partitions"] as? [String] ?? []
                let missing = needed.filter { !partitions.contains($0) }
                guard !missing.isEmpty else { continue }
                partitions.append(contentsOf: missing)
                plist["Partitions"] = partitions
                guard let newData = try? PropertyListSerialization.data(
                    fromPropertyList: plist,
                    format: .xml,
                    options: 0
                ) else { return false }
                let hex = newData.map { String(format: "%02x", $0) }.joined()
                guard SecACLSetContents(
                    acl,
                    contents.applications,
                    hex as CFString,
                    contents.prompt
                ) == errSecSuccess else { return false }
            } else if auths.contains("ACLAuthorizationDecrypt"),
                      let trusted,
                      let description = contents.description,
                      let applications = contents.applications {
                let apps = (applications as? [SecTrustedApplication]) ?? []
                if !forceTrustCurrentApp,
                   let currentData,
                   apps.contains(where: { trustedApplicationData($0) == currentData }) {
                    continue
                }
                var updated = apps
                updated.append(trusted)
                guard SecACLSetContents(
                    acl,
                    updated as CFArray,
                    description,
                    contents.prompt
                ) == errSecSuccess else { return false }
            }
        }
        return true
    }

    /// True when the file keychain is locked or at least one of the given
    /// software-key items cannot be read without showing a password dialog.
    /// Never prompts and never modifies anything.
    static func softwareKeysNeedAuthentication(ids: [UUID]) -> Bool {
        guard !usesDataProtectionKeychain, !ids.isEmpty else { return false }
        return withKeychainInteraction(allowed: false) {
            if fileKeychainIsLocked() { return true }
            for id in ids where softwareKeyNeedsAuthenticationUnlocked(id: id) {
                return true
            }
            return false
        }
    }

    /// Per-key variant used by the agent before waiting for approval so a
    /// stale ACL fails closed with a clear audit message instead of showing a
    /// surprise password dialog.
    static func softwareKeyNeedsAuthentication(id: UUID) -> Bool {
        guard !usesDataProtectionKeychain else { return false }
        return withKeychainInteraction(allowed: false) {
            if fileKeychainIsLocked() { return true }
            return softwareKeyNeedsAuthenticationUnlocked(id: id)
        }
    }

    /// Must be called with interaction disabled (or from a context that
    /// already holds the lock). Never shows UI.
    private static func softwareKeyNeedsAuthenticationUnlocked(id: UUID) -> Bool {
        let query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess else {
            return isAuthenticationFailure(status)
        }
        guard let result, CFGetTypeID(result) == SecKeychainItemGetTypeID() else {
            return false
        }
        let item = result as! SecKeychainItem
        return !itemAllowsReadWithoutUI(item)
    }

    private static func softwareKeychainItem(id: UUID) -> SecKeychainItem? {
        let query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let result, CFGetTypeID(result) == SecKeychainItemGetTypeID() else {
            return nil
        }
        return (result as! SecKeychainItem)
    }

    /// Explicit, user-initiated authorization. This is the only keychain path
    /// allowed to show the system password dialog (when the keychain is locked
    /// or an old item ACL still needs to be repaired). It runs only after the
    /// user clicks 认证 in the menu bar or app, never during startup.
    static func repairSoftwareKeyAccess(ids: [UUID]) -> Bool {
        guard !usesDataProtectionKeychain, !ids.isEmpty else { return true }
        keychainInteractionLock.lock()
        defer {
            _ = SecKeychainSetUserInteractionAllowed(true)
            keychainInteractionLock.unlock()
        }

        _ = SecKeychainSetUserInteractionAllowed(false)
        if fileKeychainIsLocked() {
            _ = SecKeychainSetUserInteractionAllowed(true)
            let unlockStatus = SecKeychainUnlock(nil, 0, nil, true)
            guard unlockStatus == errSecSuccess else {
                ClavisLog.keys.error("Keychain unlock failed: \(unlockStatus)")
                return false
            }
            _ = SecKeychainSetUserInteractionAllowed(false)
        }

        // Only probe and repair the keys Clavis actually knows about. Orphaned
        // keychain items (for example from deleted test keys) must not trigger
        // extra authorization dialogs.
        var failing: [SecKeychainItem] = []
        for id in ids {
            guard let item = softwareKeychainItem(id: id) else { continue }
            if !itemAllowsReadWithoutUI(item) {
                failing.append(item)
            }
        }
        guard !failing.isEmpty else { return true }

        _ = SecKeychainSetUserInteractionAllowed(true)
        var allRepaired = true
        for item in failing {
            guard let access = copyAccess(item) else {
                allRepaired = false
                continue
            }
            guard updateAccess(access, forceTrustCurrentApp: true) else {
                allRepaired = false
                continue
            }
            let status = SecKeychainItemSetAccess(item, access)
            if status != errSecSuccess {
                ClavisLog.keys.error("Keychain ACL repair failed: \(status)")
                allRepaired = false
            }
        }
        return allRepaired
    }

    private static func currentPartitionIdentifiers() -> [String] {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return [] }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return [] }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &info
        ) == errSecSuccess,
            let dictionary = info as? [String: Any] else { return [] }
        if let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String {
            // `apple:` only grants Apple-signed tools. Requiring it here made
            // every launch try to rewrite the ACL (and wait for an
            // authorization that never comes), delaying agent startup.
            return ["teamid:\(team)"]
        }
        if let unique = dictionary[kSecCodeInfoUnique as String] as? Data {
            return ["cdhash:" + unique.map { String(format: "%02x", $0) }.joined()]
        }
        return []
    }

    private static func decodeHex(_ string: String) -> Data? {
        let hex = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hex.isEmpty, hex.count.isMultiple(of: 2) else { return nil }
        var data = Data()
        data.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }

    static func readSoftwareKey(id: UUID, context: LAContext?) throws -> Data {
        var query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        if let context, supportsAccessControl {
            query[kSecUseAuthenticationContext] = context
        }
        if supportsAccessControl {
            query[kSecUseAuthenticationUI] = kSecUseAuthenticationUIFail
        }
        var result: CFTypeRef?
        let status = withKeychainInteraction(allowed: false) {
            SecItemCopyMatching(query as CFDictionary, &result)
        }
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
            if isAuthenticationFailure(status) { throw KeychainError.authenticationRequired }
            throw KeychainError.status(status, L10n.t("读取软件密钥"))
        }
        guard let data = result as? Data, !data.isEmpty else { throw KeychainError.invalidSeed }
        return data
    }

    static func deleteSoftwareKey(id: UUID) throws {
        let query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased()
        ])
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status, L10n.t("删除软件密钥"))
        }
    }

    static func softwareKeyExists(id: UUID) -> Bool {
        let query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecReturnAttributes: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        var result: CFTypeRef?
        let status = withKeychainInteraction(allowed: false) {
            SecItemCopyMatching(query as CFDictionary, &result)
        }
        switch status {
        case errSecSuccess:
            return true
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled:
            // The keychain is locked or the ACL needs user authorization.
            // Do not misreport a protected key as missing/disabled.
            return true
        default:
            return false
        }
    }

    // MARK: - Secure Enclave

    static func createSecureEnclaveKey(id: UUID, protection: KeyProtection) throws -> Data {
        guard SecureEnclave.isAvailable else { throw KeychainError.secureEnclaveUnavailable }
        guard supportsAccessControl else { throw KeychainError.secureEnclaveRequiresProvisioning }
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)

        func makeAttributes(control: SecAccessControl?) -> [CFString: Any] {
            var privateAttributes = base([
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: tag
            ])
            if let control {
                privateAttributes[kSecAttrAccessControl] = control
            } else {
                privateAttributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            }
            var attributes = base([
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits: 256,
                kSecAttrTokenID: kSecAttrTokenIDSecureEnclave
            ])
            attributes[kSecPrivateKeyAttrs] = privateAttributes
            return attributes
        }

        // Secure Enclave items always require user presence; the record stores
        // the normalized protection so LocalAuthentication and the key ACL
        // never disagree.
        let effectiveProtection: KeyProtection = protection == .none ? .userPresence : protection
        let control = supportsAccessControl
            ? try accessControl(for: effectiveProtection, privateKey: true)
            : nil

        var error: Unmanaged<CFError>?
        var key = SecKeyCreateRandomKey(makeAttributes(control: control) as CFDictionary, &error)
        if key == nil, control != nil, let nsError = error?.takeRetainedValue() as Error?,
           isMissingEntitlement(OSStatus((nsError as NSError).code)) {
            // Same fallback as software keys: the file keychain cannot store
            // access-control objects without a provisioning profile.
            error = nil
            key = SecKeyCreateRandomKey(makeAttributes(control: nil) as CFDictionary, &error)
        }
        guard let key else {
            let message = error?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, L10n.t("创建 Secure Enclave 密钥"))
            throw message
        }
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw KeychainError.publicKeyMismatch }
        var exportError: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data? else {
            let message = exportError?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, L10n.t("导出公钥"))
            throw message
        }
        guard x963.count == 65, x963.first == 0x04 else { throw KeychainError.invalidSeed }
        return x963
    }

    static func secureEnclaveKey(id: UUID, context: LAContext?) throws -> SecKey {
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)
        var query = base([
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: tag,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        if supportsAccessControl {
            if let context {
                query[kSecUseAuthenticationContext] = context
            } else {
                query[kSecUseAuthenticationUI] = kSecUseAuthenticationUIFail
            }
        }
        var result: CFTypeRef?
        let status = withKeychainInteraction(allowed: false) {
            SecItemCopyMatching(query as CFDictionary, &result)
        }
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
            if isAuthenticationFailure(status) { throw KeychainError.authenticationRequired }
            throw KeychainError.status(status, L10n.t("读取 Secure Enclave 密钥"))
        }
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else {
            throw KeychainError.missingItem
        }
        return result as! SecKey
    }

    static func deleteSecureEnclaveKey(id: UUID) throws {
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)
        let query = base([
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: tag
        ])
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status, L10n.t("删除 Secure Enclave 密钥"))
        }
    }

    // MARK: - RSA software keys

    /// Generates an RSA key outside the Keychain and returns its PKCS#1 DER.
    /// The caller stores the DER as a normal Keychain secret so the same
    /// authentication and backup paths apply to every software key.
    static func generateRSAKey(bits: Int) throws -> Data {
        guard bits >= 2048, bits <= 4096, bits.isMultiple(of: 8) else {
            throw KeychainError.invalidSeed
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: bits,
            kSecAttrIsPermanent: false
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let message = error?.takeRetainedValue() as Error?
                ?? KeychainError.status(errSecParam, L10n.t("创建 RSA 密钥"))
            throw message
        }
        guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            let message = error?.takeRetainedValue() as Error?
                ?? KeychainError.status(errSecParam, L10n.t("导出 RSA 私钥"))
            throw message
        }
        return data
    }

    static func rsaPrivateKey(fromPKCS1 der: Data) throws -> SecKey {
        guard let bits = SSHKeyFormat.rsaPKCS1ModulusBits(der) else {
            throw KeychainError.invalidSeed
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: bits
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            let message = error?.takeRetainedValue() as Error?
                ?? KeychainError.status(errSecParam, L10n.t("读取 RSA 密钥"))
            throw message
        }
        return key
    }

    static func rsaPublicKeyBlob(from key: SecKey) -> Data? {
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            return nil
        }
        return SSHKeyFormat.rsaPublicKeyBlob(pkcs1: der)
    }

    /// Returns the SSH public key blob for a Secure Enclave key, matching
    /// `KeyRecord.publicKeyBlob`. Never shows UI; startup availability probes
    /// must fail closed if the item cannot be read non-interactively.
    static func secureEnclavePublicKeyBlob(id: UUID) throws -> Data? {
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)
        var query = base([
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: tag,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        if supportsAccessControl {
            query[kSecUseAuthenticationUI] = kSecUseAuthenticationUIFail
        }
        var result: CFTypeRef?
        _ = withKeychainInteraction(allowed: false) {
            SecItemCopyMatching(query as CFDictionary, &result)
        }
        guard let result,
              CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        let key = result as! SecKey
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else { return nil }
        return SSHKeyFormat.ecdsaP256IfValid(x963: x963)
    }
}
