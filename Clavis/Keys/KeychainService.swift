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
    case invalidImportedKey(String)

    var errorDescription: String? {
        switch self {
        case let .status(status, operation):
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "未知错误"
            return "\(operation)：\(message) (\(status))"
        case .missingItem: return "密钥不在钥匙串中，可能已被删除。"
        case .invalidSeed: return "密钥数据无效。"
        case .publicKeyMismatch: return "公钥与记录不匹配，已拒绝签名。"
        case .secureEnclaveUnavailable: return "这台 Mac 没有可用的 Secure Enclave。"
        case let .invalidImportedKey(reason): return "无法导入密钥：\(reason)"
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
            let message = error?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, "创建访问控制")
            throw message
        }
        return control
    }

    // MARK: - Software keys

    static func storeSoftwareKey(id: UUID, seed: Data, protection: KeyProtection) throws {
        guard seed.count == 32 else { throw KeychainError.invalidSeed }
        let control = try accessControl(for: protection, privateKey: false)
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
        }

        var status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecParam, control != nil {
            // The file keychain fallback on some systems rejects access control
            // objects. Keep the item usable and rely on the in-app
            // LocalAuthentication gate as the primary boundary.
            attributes.removeValue(forKey: kSecAttrAccessControl)
            attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw KeychainError.status(status, "写入软件密钥")
        }
    }

    static func readSoftwareKey(id: UUID, context: LAContext?) throws -> Data {
        var query = base([
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: id.uuidString.lowercased(),
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne
        ])
        if let context {
            query[kSecUseAuthenticationContext] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
            throw KeychainError.status(status, "读取软件密钥")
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
            throw KeychainError.status(status, "删除软件密钥")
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
        let control = try accessControl(
            for: protection == .none ? .userPresence : protection,
            privateKey: true
        )
        guard let control else { throw KeychainError.status(errSecParam, "Secure Enclave 访问控制") }
        let tag = Data("me.whynbnb.Clavis.key.\(id.uuidString.lowercased())".utf8)
        var privateAttributes = base([
            kSecAttrIsPermanent: true,
            kSecAttrApplicationTag: tag,
            kSecAttrAccessControl: control
        ])
        if !usesDataProtectionKeychain {
            privateAttributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        var attributes = base([
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave
        ])
        attributes[kSecPrivateKeyAttrs] = privateAttributes
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let message = error?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, "创建 Secure Enclave 密钥")
            throw message
        }
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw KeychainError.publicKeyMismatch }
        var exportError: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data? else {
            let message = exportError?.takeRetainedValue() as Error? ?? KeychainError.status(errSecParam, "导出公钥")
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
        if let context {
            query[kSecUseAuthenticationContext] = context
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status == errSecItemNotFound { throw KeychainError.missingItem }
            throw KeychainError.status(status, "读取 Secure Enclave 密钥")
        }
        guard let key = result as! SecKey? else { throw KeychainError.missingItem }
        return key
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
            throw KeychainError.status(status, "删除 Secure Enclave 密钥")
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
        guard status == errSecSuccess, let key = result as! SecKey? else { return nil }
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let x963 = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else { return nil }
        return x963
    }
}
