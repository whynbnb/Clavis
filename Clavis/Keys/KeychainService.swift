import Foundation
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
        status == errSecMissingEntitlement || status == errSecParam
    }

    // MARK: - Software keys

    static func storeSoftwareKey(id: UUID, seed: Data, protection: KeyProtection) throws {
        guard seed.count == 32 else { throw KeychainError.invalidSeed }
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

    /// Updates existing software-key ACLs to trust the current app signature.
    /// This may ask for the login keychain password once per old item; after
    /// that the UI and background agent can read the key without prompts.
    static func repairSoftwareKeyAccess() -> Bool {
        guard !usesDataProtectionKeychain else { return true }
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return status == errSecItemNotFound }
        let items: [SecKeychainItem]
        if let list = result as? [SecKeychainItem] {
            items = list
        } else if let item = result, CFGetTypeID(item) == SecKeychainItemGetTypeID() {
            items = [item as! SecKeychainItem]
        } else {
            return false
        }
        var allRepaired = true
        for item in items {
            // A fresh access object per item; the legacy API consumes it.
            guard let access = stableFileKeychainAccess() else {
                allRepaired = false
                continue
            }
            if SecKeychainItemSetAccess(item, access) != errSecSuccess {
                allRepaired = false
            }
        }
        return allRepaired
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
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
            throw KeychainError.status(status, L10n.t("读取软件密钥"))
        }
        guard let data = result as? Data, data.count == 32 else { throw KeychainError.invalidSeed }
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
        return SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess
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

        let control = supportsAccessControl
            ? try accessControl(
                for: protection == .none ? .userPresence : protection,
                privateKey: true
            )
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
        if let context, supportsAccessControl {
            query[kSecUseAuthenticationContext] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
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

    static func secureEnclavePublicKeyBlob(id: UUID) throws -> Data? {
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)
        let query = base([
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag: tag,
            kSecReturnRef: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess,
              let result,
              CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        let key = result as! SecKey
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else { return nil }
        return x963
    }
}
