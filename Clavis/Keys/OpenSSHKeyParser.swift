import Foundation
import CryptoKit

struct ImportedPrivateKey: Sendable {
    let kind: KeyKind
    let secret: SecureBytes
    let publicKeyBlob: Data
    let comment: String
    let suggestedName: String
}

/// Parses the modern `openssh-key-v1` container for Ed25519, ECDSA
/// P-256/P-384/P-521, and RSA keys. Encrypted containers are unlocked with the
/// optional passphrase; the passphrase is never stored.
enum OpenSSHKeyParser {
    static let maxEncodedKeySize = 1024 * 1024

    static func parse(pem: String, passphrase: String? = nil) throws -> ImportedPrivateKey {
        guard pem.utf8.count <= maxEncodedKeySize else {
            throw KeychainError.invalidImportedKey(L10n.t("密钥文件过大。"))
        }
        let trimmedLines = pem.components(separatedBy: .newlines).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        if let beginLine = trimmedLines.first(where: {
            $0.hasPrefix("-----BEGIN ") && $0.hasSuffix("-----")
        }) {
            let label = String(
                beginLine
                    .dropFirst("-----BEGIN ".count)
                    .dropLast("-----".count)
            )
            if label != "OPENSSH PRIVATE KEY", PEMKeyParser.supportedLabels.contains(label) {
                return try PEMKeyParser.parse(pem: pem, passphrase: passphrase)
            }
        }
        let body = pem
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") }
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard var blob = Data(base64Encoded: body, options: [.ignoreUnknownCharacters]) else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 内容不是有效的 Base64。"))
        }
        defer { blob.wipe() }
        return try parse(blob: blob, passphrase: passphrase)
    }

    static func parse(blob: Data, passphrase: String? = nil) throws -> ImportedPrivateKey {
        guard blob.count <= maxEncodedKeySize else {
            throw KeychainError.invalidImportedKey(L10n.t("密钥文件过大。"))
        }
        let magic = Data("openssh-key-v1\0".utf8)
        guard blob.starts(with: magic) else {
            throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
        }
        var reader = SSHReader(blob.dropFirst(magic.count))
        defer { reader.wipe() }
        let cipher = try reader.readStringUTF8()
        let kdf = try reader.readStringUTF8()
        var kdfOptions = try reader.readString()
        defer { kdfOptions.wipe() }
        let keyCount = try reader.readUInt32()
        guard keyCount == 1 else {
            throw KeychainError.invalidImportedKey(L10n.t("一个文件里包含 %@ 个密钥，请拆分为单个密钥。", String(keyCount)))
        }
        let publicBlob = try reader.readString()
        var privateBlock = try reader.readString()
        defer { privateBlock.wipe() }
        let isEncrypted = cipher != "none"

        if isEncrypted {
            guard kdf == "bcrypt" else {
                throw KeychainError.invalidImportedKey(
                    L10n.t("暂不支持 %@ 密钥派生方式。", kdf)
                )
            }
            guard let passphrase, !passphrase.isEmpty else {
                throw KeychainError.invalidImportedKey(L10n.t("此私钥已加密，请输入口令。"))
            }
            guard let spec = OpenSSHCipherSpec(cipher) else {
                throw KeychainError.invalidImportedKey(
                    L10n.t("暂不支持 %@ 加密方式。", cipher)
                )
            }

            var authTag = Data()
            if spec.authLength > 0 {
                guard reader.remaining >= spec.authLength else {
                    throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
                }
                authTag = try reader.readRaw(spec.authLength)
            }
            defer { authTag.wipe() }
            guard reader.remaining == 0 else {
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }

            var optionsReader = SSHReader(kdfOptions)
            defer { optionsReader.wipe() }
            let salt = try optionsReader.readString()
            let rounds = try optionsReader.readUInt32()

            let derived: SecureBytes
            do {
                derived = try BcryptPBKDF.deriveKey(
                    passphrase: passphrase,
                    salt: salt,
                    rounds: rounds,
                    length: spec.keyLength + spec.ivLength
                )
            } catch {
                throw KeychainError.invalidImportedKey(
                    L10n.t("无法解密私钥：口令派生参数无效。")
                )
            }

            var material = derived.data
            defer { material.wipe() }
            guard material.count == spec.keyLength + spec.ivLength else {
                throw KeychainError.invalidImportedKey(L10n.t("无法解密私钥：派生密钥长度不正确。"))
            }
            var key = Data(material.prefix(spec.keyLength))
            var iv = Data(material.suffix(spec.ivLength))
            defer {
                key.wipe()
                iv.wipe()
            }

            let decrypted: Data
            do {
                decrypted = try spec.decrypt(
                    ciphertext: privateBlock,
                    key: key,
                    iv: iv,
                    authTag: authTag
                )
            } catch {
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }
            privateBlock.wipe()
            privateBlock = decrypted
        } else {
            guard kdf == "none" else {
                throw KeychainError.invalidImportedKey(L10n.t("未加密私钥的 KDF 应为 none。"))
            }
            guard reader.remaining == 0 else {
                throw KeychainError.invalidImportedKey(L10n.t("私钥校验码不一致。"))
            }
        }

        var privateReader = SSHReader(privateBlock)
        defer { privateReader.wipe() }
        let check1 = try privateReader.readUInt32()
        let check2 = try privateReader.readUInt32()
        guard check1 == check2 else {
            let message = isEncrypted
                ? L10n.t("口令不正确，或私钥数据已损坏。")
                : L10n.t("私钥校验码不一致。")
            throw KeychainError.invalidImportedKey(message)
        }
        let type = try privateReader.readStringUTF8()

        switch type {
        case SSHKeyAlgorithm.ed25519.rawValue:
            let publicKey = try privateReader.readString()
            var privateKey = try privateReader.readString()
            defer { privateKey.wipe() }
            let comment = SSHKeyFormat.sanitizedComment(
                (try? privateReader.readStringUTF8()) ?? ""
            )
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
            let comment = SSHKeyFormat.sanitizedComment(
                (try? privateReader.readStringUTF8()) ?? ""
            )
            // OpenSSH stores the ECDSA scalar as an mpint: leading zero bytes
            // are omitted and a sign byte may be added when the high bit is
            // set. Normalize back to the fixed coordinate length before
            // handing it to CryptoKit.
            while scalar.count > curve.coordinateLength, scalar.first == 0 {
                scalar.removeFirst()
            }
            if scalar.count < curve.coordinateLength {
                var padded = Data(repeating: 0, count: curve.coordinateLength - scalar.count)
                padded.append(scalar)
                scalar.wipe()
                scalar = padded
            }
            guard point.count == curve.x963Length, point.first == 0x04,
                  scalar.count == curve.coordinateLength else {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 字段长度不正确。"))
            }
            let publicPoint: Data
            do {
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
            } catch {
                throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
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
            var iqmp = try privateReader.readString()
            var p = try privateReader.readString()
            var q = try privateReader.readString()
            defer {
                d.wipe()
                iqmp.wipe()
                p.wipe()
                q.wipe()
            }
            let comment = SSHKeyFormat.sanitizedComment(
                (try? privateReader.readStringUTF8()) ?? ""
            )
            let keyBlob = SSHKeyFormat.rsa(n: n, e: e)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            guard let bits = SSHKeyFormat.rsaModulusBits(keyBlob),
                  bits >= 2048, bits <= 4096 else {
                throw KeychainError.invalidImportedKey(L10n.t("RSA 密钥长度必须在 2048–4096 位之间。"))
            }
            // Bound every private component before BigUInt long division:
            // OpenSSH fields are length-prefixed strings up to the 1 MB input
            // cap, so huge d/p/q values would otherwise stall the importer.
            let modulusBytes = (bits + 7) / 8
            let maxFieldBytes = modulusBytes + 1
            guard [n, e, d, iqmp, p, q].allSatisfy({ !$0.isEmpty && $0.count <= maxFieldBytes }) else {
                throw KeychainError.invalidImportedKey(L10n.t("RSA 私钥数据已损坏。"))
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

        case SSHKeyAlgorithm.mldsa44Ed25519.rawValue:
            let publicKey = try privateReader.readString()
            var seed = try privateReader.readString()
            defer { seed.wipe() }
            let comment = SSHKeyFormat.sanitizedComment(
                (try? privateReader.readStringUTF8()) ?? ""
            )
            guard publicKey.count == MLDSA44.combinedPublicKeyLength,
                  seed.count == MLDSA44.combinedSeedLength else {
                throw KeychainError.invalidImportedKey(L10n.t("ML-DSA-44 字段长度不正确。"))
            }
            guard let derivedPublicKey = try? MLDSA44.publicKey(fromSeed: seed),
                  derivedPublicKey == publicKey else {
                throw KeychainError.invalidImportedKey(L10n.t("ML-DSA-44 公钥与私钥不匹配。"))
            }
            let keyBlob = SSHKeyFormat.mldsa44Ed25519(publicKey: publicKey)
            guard keyBlob == publicBlob else {
                throw KeychainError.invalidImportedKey(L10n.t("密钥文件中的公钥部分不一致。"))
            }
            return ImportedPrivateKey(
                kind: .softwareMLDSA44Ed25519,
                secret: SecureBytes(seed),
                publicKeyBlob: keyBlob,
                comment: comment,
                suggestedName: suggestName(comment: comment, type: "ML-DSA-44 + Ed25519")
            )

        default:
            throw KeychainError.invalidImportedKey(
                L10n.t("暂不支持 %@。目前支持 Ed25519、ECDSA P-256/P-384/P-521、RSA 与 ML-DSA-44 + Ed25519。", type)
            )
        }
    }

    static func suggestName(comment: String, type: String) -> String {
        let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return L10n.t("导入的 %@ 密钥", type)
    }
}

enum OpenSSHExportError: LocalizedError {
    case unsupportedKind
    case invalidKey

    var errorDescription: String? {
        switch self {
        case .unsupportedKind: return L10n.t("此密钥类型不能导出为 OpenSSH 私钥。")
        case .invalidKey: return L10n.t("无法生成 OpenSSH 私钥，密钥数据可能已损坏。")
        }
    }
}

/// Writes a single unencrypted `openssh-key-v1` private key. The file is
/// equivalent to what `ssh-keygen` produces and can be imported by OpenSSH
/// clients. Callers must treat the result as plaintext secret material.
enum OpenSSHKeyExporter {
    static func pem(
        kind: KeyKind,
        publicKeyBlob: Data,
        secret: Data,
        comment: String
    ) throws -> String {
        var block = try privateBlock(
            kind: kind,
            publicKeyBlob: publicKeyBlob,
            secret: secret,
            comment: comment
        )
        defer { block.wipe() }
        let base64 = block.base64EncodedString()
        var lines: [String] = []
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 70, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + lines.joined(separator: "\n")
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    private static func privateBlock(
        kind: KeyKind,
        publicKeyBlob: Data,
        secret: Data,
        comment: String
    ) throws -> Data {
        var writer = SSHWriter()
        let check = UInt32.random(in: UInt32.min...UInt32.max)
        writer.write(uint32: check)
        writer.write(uint32: check)

        switch kind {
        case .softwareEd25519:
            var reader = SSHReader(publicKeyBlob)
            guard let type = try? reader.readStringUTF8(),
                  type == SSHKeyAlgorithm.ed25519.rawValue,
                  let publicKey = try? reader.readString(),
                  publicKey.count == 32,
                  secret.count == 32,
                  SSHKeyFormat.ed25519(publicKey: publicKey) == publicKeyBlob else {
                throw OpenSSHExportError.invalidKey
            }
            writer.write(string: SSHKeyAlgorithm.ed25519.rawValue)
            writer.write(string: publicKey)
            writer.write(string: secret + publicKey)

        case .softwareP256, .softwareP384, .softwareP521:
            guard let curve = kind.algorithm.ecdsaCurve,
                  secret.count == curve.coordinateLength else {
                throw OpenSSHExportError.invalidKey
            }
            var reader = SSHReader(publicKeyBlob)
            guard let type = try? reader.readStringUTF8(),
                  type == curve.algorithm.rawValue,
                  let curveName = try? reader.readStringUTF8(),
                  curveName == curve.curveName,
                  let point = try? reader.readString(),
                  point.count == curve.x963Length,
                  SSHKeyFormat.ecdsa(curve: curve, x963: point) == publicKeyBlob else {
                throw OpenSSHExportError.invalidKey
            }
            writer.write(string: curve.algorithm.rawValue)
            writer.write(string: curve.curveName)
            writer.write(string: point)
            writer.write(mpint: secret)

        case .softwareRSA:
            guard let components = SSHKeyFormat.rsaOpenSSHComponents(fromPKCS1: secret),
                  SSHKeyFormat.rsa(n: components.n, e: components.e) == publicKeyBlob else {
                throw OpenSSHExportError.invalidKey
            }
            writer.write(string: SSHKeyAlgorithm.rsa.rawValue)
            writer.write(mpint: components.n)
            writer.write(mpint: components.e)
            writer.write(mpint: components.d)
            writer.write(mpint: components.iqmp)
            writer.write(mpint: components.p)
            writer.write(mpint: components.q)

        case .softwareMLDSA44Ed25519:
            guard secret.count == MLDSA44.combinedSeedLength,
                  let publicKey = SSHKeyFormat.mldsa44Ed25519PublicKey(from: publicKeyBlob),
                  let derivedPublicKey = try? MLDSA44.publicKey(fromSeed: secret),
                  derivedPublicKey == publicKey,
                  SSHKeyFormat.mldsa44Ed25519(publicKey: derivedPublicKey) == publicKeyBlob else {
                throw OpenSSHExportError.invalidKey
            }
            writer.write(string: SSHKeyAlgorithm.mldsa44Ed25519.rawValue)
            writer.write(string: publicKey)
            writer.write(string: secret)

        default:
            throw OpenSSHExportError.unsupportedKind
        }

        writer.write(string: comment)

        // The private section is padded to the cipher block size. With
        // `cipher=none` OpenSSH uses 8-byte blocks.
        var pad: UInt8 = 1
        while writer.data.count % 8 != 0 {
            writer.write(byte: pad)
            pad = pad == .max ? 1 : pad + 1
        }

        var container = Data("openssh-key-v1\0".utf8)
        var body = SSHWriter()
        body.write(string: "none")
        body.write(string: "none")
        body.write(string: Data())
        body.write(uint32: 1)
        body.write(string: publicKeyBlob)
        body.write(string: writer.data)
        container.append(body.data)
        return container
    }
}
