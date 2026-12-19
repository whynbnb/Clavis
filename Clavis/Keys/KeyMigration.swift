import Foundation

enum KeyMigrationLevel: Equatable, Sendable {
    case current
    case recommended
    case transitional
    case hardwareLimited

    /// Only algorithms that the current policy asks users to replace get a
    /// badge in the key list. Hardware limits and transitional RSA are shown
    /// in the key details without nagging from the sidebar.
    var needsAttention: Bool { self == .recommended }

    var badgeTitle: String {
        switch self {
        case .current: L10n.t("当前")
        case .recommended: L10n.t("建议迁移")
        case .transitional: L10n.t("过渡")
        case .hardwareLimited: L10n.t("硬件限制")
        }
    }
}

struct KeyMigrationAdvice: Equatable, Sendable {
    let level: KeyMigrationLevel
    let reason: String
    let detail: String?
}

extension KeyRecord {
    /// Algorithm policy for the 2026-12-01 NSA advisory and OpenSSH's move to
    /// P-384. Ed25519 and P-256 stay usable, but new deployments should use
    /// P-384/P-521.
    var migrationAdvice: KeyMigrationAdvice {
        switch kind {
        case .softwareP384, .softwareP521:
            return KeyMigrationAdvice(
                level: .current,
                reason: L10n.t("P-384/P-521 是当前推荐的密钥算法。"),
                detail: nil
            )

        case .softwareMLDSA44Ed25519:
            return KeyMigrationAdvice(
                level: .current,
                reason: L10n.t("ML-DSA-44 + Ed25519 是 OpenSSH 支持的抗量子混合密钥。"),
                detail: L10n.t("需要服务器和客户端支持 ssh-mldsa44-ed25519；旧系统可继续使用 P-384/P-521。")
            )

        case .softwareEd25519:
            return KeyMigrationAdvice(
                level: .recommended,
                reason: L10n.t("Ed25519 已被 NSA 2026-12-01 建议列入需替换清单。"),
                detail: L10n.t("建议生成 ECDSA P-384 或 P-521 替代密钥，确认服务器接受新密钥后再移除这个密钥。")
            )

        case .softwareP256:
            return KeyMigrationAdvice(
                level: .recommended,
                reason: L10n.t("P-256 已被 NSA 2026-12-01 建议列入需替换清单。"),
                detail: L10n.t("建议生成 ECDSA P-384 或 P-521 替代密钥，确认服务器接受新密钥后再移除这个密钥。")
            )

        case .softwareRSA:
            if let bits = SSHKeyFormat.rsaModulusBits(publicKeyBlob) {
                if bits < 3072 {
                    return KeyMigrationAdvice(
                        level: .recommended,
                        reason: L10n.t("RSA-%@ 的强度低于建议的 3072 位。", String(bits)),
                        detail: L10n.t("建议迁移到 ECDSA P-384/P-521，或至少使用 RSA-3072。")
                    )
                }
                return KeyMigrationAdvice(
                    level: .transitional,
                    reason: L10n.t("RSA-%@ 可用于过渡，但新密钥应优先选择 P-384/P-521。", String(bits)),
                    detail: L10n.t("如果服务器仅支持 RSA，可以继续使用；否则建议规划迁移。")
                )
            }
            return KeyMigrationAdvice(
                level: .transitional,
                reason: L10n.t("RSA 密钥可用于过渡，但新密钥应优先选择 P-384/P-521。"),
                detail: nil
            )

        case .secureEnclaveP256:
            return KeyMigrationAdvice(
                level: .hardwareLimited,
                reason: L10n.t("Secure Enclave 只支持 P-256，无法就地升级算法。"),
                detail: L10n.t("可以生成软件 P-384/P-521 密钥作为替代；新私钥由 Keychain 保护，而不是 Secure Enclave。")
            )

        case .yubikeyPIV:
            if algorithm == .ecdsaP384 || algorithm == .ecdsaP521 {
                return KeyMigrationAdvice(
                    level: .current,
                    reason: L10n.t("这张 YubiKey 使用 %@，属于当前推荐算法。", algorithm.displayName),
                    detail: L10n.t("PIV 私钥始终留在卡片中；Clavis 只保存公钥和槽位。")
                )
            }
            return KeyMigrationAdvice(
                level: .hardwareLimited,
                reason: L10n.t("这张 YubiKey 使用 P-256 PIV 槽位。"),
                detail: L10n.t("可以在 YubiKey Manager 中为该槽位生成 P-384/P-521 密钥（会替换现有密钥），或生成软件 P-384/P-521 替代密钥。")
            )
        }
    }
}

/// Algorithms offered by the rotation sheet. RSA remains available for servers
/// that cannot use ECDSA yet.
enum KeyRotationTarget: String, CaseIterable, Identifiable, Sendable {
    case p384
    case p521
    case mldsa44Ed25519
    case rsa3072
    case rsa4096

    var id: String { rawValue }

    var keyKind: KeyKind {
        switch self {
        case .p384: .softwareP384
        case .p521: .softwareP521
        case .mldsa44Ed25519: .softwareMLDSA44Ed25519
        case .rsa3072, .rsa4096: .softwareRSA
        }
    }

    var rsaBits: Int? {
        switch self {
        case .rsa3072: 3072
        case .rsa4096: 4096
        default: nil
        }
    }

    var title: String {
        switch self {
        case .p384: L10n.t("ECDSA P-384（推荐）")
        case .p521: L10n.t("ECDSA P-521（推荐）")
        case .mldsa44Ed25519: L10n.t("ML-DSA-44 + Ed25519（抗量子）")
        case .rsa3072: L10n.t("RSA 3072（过渡）")
        case .rsa4096: L10n.t("RSA 4096（过渡）")
        }
    }

    var shortTitle: String {
        switch self {
        case .p384: "P-384"
        case .p521: "P-521"
        case .mldsa44Ed25519: "ML-DSA-44"
        case .rsa3072: "RSA-3072"
        case .rsa4096: "RSA-4096"
        }
    }

    var detail: String {
        switch self {
        case .p384:
            return L10n.t("默认选择。P-384 提供约 192 位安全强度，OpenSSH 上游也已把默认密钥改为 P-384。")
        case .p521:
            return L10n.t("更高的安全强度，但签名和密钥略大；确认服务器和客户端支持 ecdsa-sha2-nistp521。")
        case .mldsa44Ed25519:
            return L10n.t("OpenSSH 10.6+ 支持的抗量子混合密钥；确认服务器和客户端支持 ssh-mldsa44-ed25519。")
        case .rsa3072:
            return L10n.t("仅用于尚不支持 ECDSA P-384/P-521 的旧系统。")
        case .rsa4096:
            return L10n.t("仅用于必须使用 RSA 且需要更长密钥的旧系统；优先考虑 P-384/P-521。")
        }
    }
}
