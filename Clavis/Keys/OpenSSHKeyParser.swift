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

        case SSHKeyAlgorithm.ecdsaP256.rawValue,
             SSHKeyAlgorithm.ecdsaP384.rawValue,
             SSHKeyAlgorithm.ecdsaP521.rawValue:
            guard let algorithm = SSHKeyAlgorithm(rawValue: type),
                  let curve = algorithm.ecdsaCurve else {
                throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
            }
            let curveName = try privateReader.readStringUTF8()
            guard curveName == curve.curveName else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 曲线名称与密钥类型不一致。"))
            }
            let point = try privateReader.readString()
            var scalar = try privateReader.readString()
            defer { scalar.wipe() }
            let comment = (try? privateReader.readStringUTF8()) ?? ""
            while scalar.count > curve.coordinateLength, scalar.first == 0 {
                scalar.removeFirst()
            }
            guard point.count == curve.x963Length, point.first == 0x04,
                  scalar.count == curve.coordinateLength else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 字段长度不正确。"))
            }
            let publicPoint: Data
            switch curve {
            case .p256:
                publicPoint = try P256.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            case .p384:
                publicPoint = try P384.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            case .p521:
                publicPoint = try P521.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            }
            guard publicPoint == point else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 公钥与私钥不匹配。"))
            }
            let keyBlob = SSHKeyFormat.ecdsa(curve: curve, x963: point)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            return ImportedPrivateKey(
                kind: curve.keyKind,
                secret: SecureBytes(scalar),
                publicKeyBlob: keyBlob,
                comment: comment,
                suggestedName: suggestName(comment: comment, type: curve.algorithm.displayName)
            )

        case SSHKeyAlgorithm.rsa.rawValue:
            let n = try privateReader.readString()
            let e = try privateReader.readString()
            var d = try privateReader.readString()
            let iqmp = try privateReader.readString()
            let p = try privateReader.readString()
            let q = try privateReader.readString()
            defer { d.wipe() }
            let comment = (try? privateReader.readStringUTF8()) ?? ""
            let keyBlob = SSHKeyFormat.rsa(n: n, e: e)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            guard let bits = SSHKeyFormat.rsaModulusBits(keyBlob), bits >= 1024 else {
                throw KeychainError.invalidImportedKey(L10n.t("RSA 密钥长度不足。"))
            }
            var der = try SSHKeyFormat.rsaPrivateKeyDER(n: n, e: e, d: d, iqmp: iqmp, p: p, q: q)
            defer { der.wipe() }
            guard let privateKey = try? KeychainService.rsaPrivateKey(fromPKCS1: der),
                  KeychainService.rsaPublicKeyBlob(from: privateKey) == keyBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("RSA 私钥与公钥不匹配。"))
            }
            return ImportedPrivateKey(
                kind: .softwareRSA,
                secret: SecureBytes(der),
                publicKeyBlob: keyBlob,
                comment: comment,
                suggestedName: suggestName(comment: comment, type: "RSA-\(bits)")
            )

        default:
            throw KeychainError.invalidImportedKey(
                L10n.t("暂不支持 %@。目前支持 Ed25519、ECDSA P-256/P-384/P-521 与 RSA。", type)
            )
        }
    }

    private static func suggestName(comment: String, type: String) -> String {
        let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return L10n.t("导入的 %@ 密钥", type)
    }
}
