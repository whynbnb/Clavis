import Foundation

enum KeyKind: String, Codable, Sendable, CaseIterable {
    case secureEnclaveP256
    case softwareEd25519
    case softwareP256
    case softwareP384
    case softwareP521
    case softwareRSA
    case softwareMLDSA44Ed25519
    case yubikeyPIV

    var displayName: String {
        switch self {
        case .secureEnclaveP256: "Secure Enclave"
        case .softwareEd25519: L10n.t("Ed25519（加密存储）")
        case .softwareP256: L10n.t("ECDSA P-256（加密存储）")
        case .softwareP384: L10n.t("ECDSA P-384（加密存储）")
        case .softwareP521: L10n.t("ECDSA P-521（加密存储）")
        case .softwareRSA: L10n.t("RSA（加密存储）")
        case .softwareMLDSA44Ed25519: L10n.t("ML-DSA-44 + Ed25519（加密存储）")
        case .yubikeyPIV: "YubiKey PIV"
        }
    }

    var algorithm: SSHKeyAlgorithm {
        switch self {
        case .softwareEd25519: .ed25519
        case .softwareP384: .ecdsaP384
        case .softwareP521: .ecdsaP521
        case .softwareRSA: .rsa
        case .softwareMLDSA44Ed25519: .mldsa44Ed25519
        default: .ecdsaP256
        }
    }

    var isHardwareBound: Bool {
        self == .secureEnclaveP256 || self == .yubikeyPIV
    }

    var canExportPrivateKey: Bool {
        switch self {
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
            true
        case .secureEnclaveP256, .yubikeyPIV:
            false
        }
    }

    var isSoftware: Bool {
        switch self {
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
            true
        case .secureEnclaveP256, .yubikeyPIV:
            false
        }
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
        case .biometryCurrentSet: L10n.t("仅 Touch ID")
        case .userPresence: L10n.t("Touch ID 或登录密码")
        case .none: L10n.t("不要求认证")
        }
    }
}

enum KeyAccessPolicy: String, Codable, Sendable, CaseIterable {
    /// Ask for every signature request.
    case ask
    /// Ask once, then reuse the approval for the configured session duration.
    case allowSession
    /// Ask once per client, then allow until the background agent stops or the agent locks.
    case allowUntilQuit
    /// Never show the approval panel. LocalAuthentication still applies when
    /// the key requires it.
    case allowSilent
    /// Do not list or use the key.
    case deny

    var displayName: String {
        switch self {
        case .ask: L10n.t("每次询问")
        case .allowSession: L10n.t("会话复用")
        case .allowUntilQuit: L10n.t("首次询问，本次运行允许")
        case .allowSilent: L10n.t("不询问")
        case .deny: L10n.t("拒绝")
        }
    }

    var detail: String {
        switch self {
        case .ask:
            return L10n.t("每次签名都显示确认面板。")
        case .allowSession:
            return L10n.t("首次询问；之后同一客户端在「会话复用」设定时长内自动允许。")
        case .allowUntilQuit:
            return L10n.t("每个客户端首次询问一次；之后一直允许，直到后台 Agent 停止或锁定。")
        case .allowSilent:
            return L10n.t("不显示确认面板。若密钥要求认证，仍会触发 Touch ID / 登录密码；否则任何本地进程都可以直接签名。")
        case .deny:
            return L10n.t("不在 agent 中列出，并拒绝所有签名请求。")
        }
    }

    var isHighRisk: Bool { self == .allowSilent }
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
    /// Per-key approval presentation (panel and/or notification). Old records
    /// and backups omit this field and fall back to panel + notification.
    var approvalMode: NotificationMode?
    /// Whether the access policy and approval mode may be changed after
    /// creation. Old records and backups omit this field, which means
    /// read-only.
    var policyEditable: Bool?
    /// Whether the private key may be exported for migration. New keys
    /// default to `false`; the choice is fixed at creation. Old records omit
    /// this field and keep the previous export behaviour.
    var allowsExport: Bool?
    var isListedInAgent: Bool
    var pivSlot: String?
    /// Imported metadata without private material (for example a Secure
    /// Enclave key restored from a backup on another Mac).
    var needsReenrollment: Bool
    var lastUsedAt: Date?
    /// Optional OpenSSH certificate blob (`*-cert.pub`) matching publicKeyBlob.
    var certificate: Data?

    init(
        id: UUID = UUID(),
        name: String,
        comment: String = "",
        kind: KeyKind,
        publicKeyBlob: Data,
        createdAt: Date = Date(),
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode? = nil,
        policyEditable: Bool? = false,
        allowsExport: Bool? = nil,
        isListedInAgent: Bool = true,
        pivSlot: String? = nil,
        needsReenrollment: Bool = false,
        lastUsedAt: Date? = nil,
        certificate: Data? = nil
    ) {
        self.id = id
        self.name = SSHKeyFormat.sanitizedComment(name)
        self.comment = SSHKeyFormat.sanitizedComment(comment)
        self.kind = kind
        self.publicKeyBlob = publicKeyBlob
        self.createdAt = createdAt
        self.protection = protection
        self.accessPolicy = accessPolicy
        self.approvalMode = approvalMode
        self.policyEditable = policyEditable
        self.allowsExport = allowsExport
        self.isListedInAgent = isListedInAgent
        self.pivSlot = pivSlot
        self.needsReenrollment = needsReenrollment
        self.lastUsedAt = lastUsedAt
        self.certificate = certificate
    }

    var isPolicyEditable: Bool { policyEditable ?? false }
    var resolvedApprovalMode: NotificationMode { approvalMode ?? .panelAndNotification }
    var certificateInfo: SSHCertificateInfo? {
        guard let certificate else { return nil }
        return try? SSHCertificateParser.parse(blob: certificate)
    }
    /// Certificate blob only when it is well-formed and bound to this key.
    var validCertificate: Data? {
        guard let certificate, let info = certificateInfo,
              info.publicKeyBlob == publicKeyBlob else { return nil }
        return certificate
    }
    var fingerprint: String { SSHKeyFormat.fingerprint(publicKeyBlob) }
    /// Derive the algorithm from the key blob so YubiKey PIV slots can hold
    /// P-256, P-384, or P-521 keys instead of assuming P-256.
    var algorithm: SSHKeyAlgorithm { SSHKeyFormat.algorithm(of: publicKeyBlob) ?? kind.algorithm }
    var isUsable: Bool { !needsReenrollment }
    /// Missing values come from records created before per-key export was
    /// introduced; preserve their previous behaviour.
    var resolvedAllowsExport: Bool { allowsExport ?? true }
    var canExportPrivateKeyNow: Bool {
        kind.canExportPrivateKey && !needsReenrollment && resolvedAllowsExport
    }
    var isExportable: Bool { canExportPrivateKeyNow }

    var keychainTag: String { "me.whynbnb.Clavis.key.\(id.uuidString.lowercased())" }

    var authorizedKeysLine: String {
        SSHKeyFormat.authorizedKeysLine(keyBlob: publicKeyBlob, comment: comment.isEmpty ? name : comment)
    }

    var secondaryLabel: String {
        switch kind {
        case .secureEnclaveP256:
            L10n.t("P-256 · 私钥不可导出")
        case .softwareEd25519:
            L10n.t("Ed25519 · 可加密备份")
        case .softwareP256:
            L10n.t("P-256 · 可加密备份")
        case .softwareP384:
            L10n.t("P-384 · 可加密备份")
        case .softwareP521:
            L10n.t("P-521 · 可加密备份")
        case .softwareRSA:
            if let bits = SSHKeyFormat.rsaModulusBits(publicKeyBlob) {
                L10n.t("RSA-%@ · 可加密备份", String(bits))
            } else {
                L10n.t("RSA · 可加密备份")
            }
        case .softwareMLDSA44Ed25519:
            L10n.t("ML-DSA-44 + Ed25519 · 可加密备份")
        case .yubikeyPIV:
            L10n.t("%@ · PIV 槽位 %@ · 私钥在硬件中", algorithm.displayName, pivSlot ?? "?")
        }
    }
}

extension ECDSACurve {
    var keyKind: KeyKind {
        switch self {
        case .p256: .softwareP256
        case .p384: .softwareP384
        case .p521: .softwareP521
        }
    }
}
