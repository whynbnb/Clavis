import Foundation
import CryptoKit

struct ImportedPrivateKey: Sendable {
    let kind: KeyKind
    let secret: SecureBytes
    let publicKeyBlob: Data
    let comment: String
    let suggestedName: String
}

/// Parses the modern `openssh-key-v1` container. Only unencrypted ed25519 and
/// ECDSA P-256 keys are supported; encrypted containers get a clear error.
enum OpenSSHKeyParser {
    static func parse(pem: String) throws -> ImportedPrivateKey {
        let body = pem
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") }
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard var blob = Data(base64Encoded: body, options: [.ignoreUnknownCharacters]) else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 内容不是有效的 Base64。"))
        }
        defer { blob.wipe() }
        return try parse(blob: blob)
    }

    static func parse(blob: Data) throws -> ImportedPrivateKey {
        let magic = Data("openssh-key-v1\0".utf8)
        guard blob.starts(with: magic) else {
            throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
        }
        var reader = SSHReader(blob.dropFirst(magic.count))
        defer { reader.wipe() }
        let cipher = try reader.readStringUTF8()
        let kdf = try reader.readStringUTF8()
        _ = try reader.readString() // kdf options
        let keyCount = try reader.readUInt32()
        guard keyCount == 1 else {
            throw KeychainError.invalidImportedKey(L10n.t("一个文件里包含 %@ 个密钥，请拆分为单个密钥。", String(keyCount)))
        }
        let publicBlob = try reader.readString()
        var privateBlock = try reader.readString()

        guard cipher == "none", kdf == "none" else {
            throw KeychainError.invalidImportedKey(
                L10n.t("密钥带有口令加密。请先在终端运行 ssh-keygen -p -f <私钥> -N \"\" 临时移除口令，再导入并删除临时文件。")
            )
        }

        var privateReader = SSHReader(privateBlock)
        defer {
            privateReader.wipe()
            privateBlock.wipe()
        }
        let check1 = try privateReader.readUInt32()
        let check2 = try privateReader.readUInt32()
        guard check1 == check2 else {
            throw KeychainError.invalidImportedKey(L10n.t("私钥校验码不一致。"))
        }
        let type = try privateReader.readStringUTF8()

        switch type {
        case SSHKeyAlgorithm.ed25519.rawValue:
            let publicKey = try privateReader.readString()
            var privateKey = try privateReader.readString()
            defer { privateKey.wipe() }
            let comment = (try? privateReader.readStringUTF8()) ?? ""
            guard publicKey.count == 32, privateKey.count >= 64 else {
                throw KeychainError.invalidImportedKey(L10n.t("Ed25519 字段长度不正确。"))
            }
            var seed = Data(privateKey.prefix(32))
            defer { seed.wipe() }
            let derived = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            guard derived.publicKey.rawRepresentation == publicKey else {
                throw KeychainError.invalidImportedKey(L10n.t("Ed25519 公钥与私钥不匹配。"))
            }
            let keyBlob = SSHKeyFormat.ed25519(publicKey: publicKey)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            return ImportedPrivateKey(
                kind: .softwareEd25519,
                secret: SecureBytes(seed),
                publicKeyBlob: keyBlob,
                comment: comment,
                suggestedName: suggestName(comment: comment, type: "Ed25519")
            )

        case SSHKeyAlgorithm.ecdsaP256.rawValue:
            let curve = try privateReader.readStringUTF8()
            guard curve == "nistp256" else {
                throw KeychainError.invalidImportedKey(L10n.t("仅支持 nistp256 曲线。"))
            }
            let point = try privateReader.readString()
            var scalar = try privateReader.readString()
            defer { scalar.wipe() }
            let comment = (try? privateReader.readStringUTF8()) ?? ""
            while scalar.count > 32, scalar.first == 0 {
                scalar.removeFirst()
            }
            guard point.count == 65, scalar.count == 32 else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 字段长度不正确。"))
            }
            let key = try P256.Signing.PrivateKey(rawRepresentation: scalar)
            guard key.publicKey.x963Representation == point else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 公钥与私钥不匹配。"))
            }
            let keyBlob = SSHKeyFormat.ecdsaP256(x963: point)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            return ImportedPrivateKey(
                kind: .softwareP256,
                secret: SecureBytes(scalar),
                publicKeyBlob: keyBlob,
                comment: comment,
                suggestedName: suggestName(comment: comment, type: "P-256")
            )

        default:
            throw KeychainError.invalidImportedKey(L10n.t("暂不支持 %@。目前支持 Ed25519 与 ECDSA P-256。", type))
        }
    }

    private static func suggestName(comment: String, type: String) -> String {
        let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return L10n.t("导入的 %@ 密钥", type)
    }
}
