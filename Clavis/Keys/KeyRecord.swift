import Foundation

enum KeyKind: String, Codable, Sendable, CaseIterable {
    case secureEnclaveP256
    case softwareEd25519
    case softwareP256
    case yubikeyPIV

    var displayName: String {
        switch self {
        case .secureEnclaveP256: "Secure Enclave"
        case .softwareEd25519: "Ed25519（加密存储）"
        case .softwareP256: "ECDSA P-256（加密存储）"
        case .yubikeyPIV: "YubiKey PIV"
        }
    }

    var algorithm: SSHKeyAlgorithm {
        switch self {
        case .softwareEd25519: .ed25519
        default: .ecdsaP256
        }
    }

    var isHardwareBound: Bool {
        self == .secureEnclaveP256 || self == .yubikeyPIV
    }

    var canExportPrivateKey: Bool {
        self == .softwareEd25519 || self == .softwareP256
    }
}

enum KeyProtection: String, Codable, Sendable, CaseIterable {
    /// Touch ID only, and the key is invalidated if the enrolled biometric set changes.
    case biometryCurrentSet
    /// Touch ID with the macOS login-password fallback.
    case userPresence
    /// No per-use authentication. Still protected at rest by the Keychain.
    case none

    var displayName: String {
        switch self {
        case .biometryCurrentSet: "仅 Touch ID"
        case .userPresence: "Touch ID 或登录密码"
        case .none: "不要求认证"
        }
    }
}

enum KeyAccessPolicy: String, Codable, Sendable {
    case ask
    case allowSession
    case deny

    var displayName: String {
        switch self {
        case .ask: "每次询问"
        case .allowSession: "本次运行允许"
        case .deny: "拒绝"
        }
    }
}

struct KeyRecord: Identifiable, Codable, Hashable, Sendable {
    var id: UUID
    var name: String
    var comment: String
    var kind: KeyKind
    var publicKeyBlob: Data
    var createdAt: Date
    var protection: KeyProtection
    var accessPolicy: KeyAccessPolicy
    var isListedInAgent: Bool
    var pivSlot: String?
    /// Imported metadata without private material (for example a Secure
    /// Enclave key restored from a backup on another Mac).
    var needsReenrollment: Bool
    var lastUsedAt: Date?

    init(
        id: UUID = UUID(),
        name: String,
        comment: String = "",
        kind: KeyKind,
        publicKeyBlob: Data,
        createdAt: Date = Date(),
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        isListedInAgent: Bool = true,
        pivSlot: String? = nil,
        needsReenrollment: Bool = false,
        lastUsedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.comment = comment
        self.kind = kind
        self.publicKeyBlob = publicKeyBlob
        self.createdAt = createdAt
        self.protection = protection
        self.accessPolicy = accessPolicy
        self.isListedInAgent = isListedInAgent
        self.pivSlot = pivSlot
        self.needsReenrollment = needsReenrollment
        self.lastUsedAt = lastUsedAt
    }

    var fingerprint: String { SSHKeyFormat.fingerprint(publicKeyBlob) }
    var algorithm: SSHKeyAlgorithm { kind.algorithm }
    var isUsable: Bool { !needsReenrollment }
    var isExportable: Bool { kind.canExportPrivateKey && !needsReenrollment }

    var keychainTag: String { "me.whynbnb.Clavis.key.\(id.uuidString.lowercased())" }

    var authorizedKeysLine: String {
        SSHKeyFormat.authorizedKeysLine(keyBlob: publicKeyBlob, comment: comment.isEmpty ? name : comment)
    }

    var secondaryLabel: String {
        switch kind {
        case .secureEnclaveP256:
            "P-256 · 私钥不可导出"
        case .softwareEd25519:
            "Ed25519 · 可加密备份"
        case .softwareP256:
            "P-256 · 可加密备份"
        case .yubikeyPIV:
            "PIV 槽位 \(pivSlot ?? "?") · 私钥在硬件中"
        }
    }
}
