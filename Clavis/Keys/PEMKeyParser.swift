import Foundation
import CryptoKit
import CommonCrypto

/// Imports traditional PEM (PKCS#1 RSA / SEC1 EC) and PKCS#8 private keys,
/// including legacy OpenSSL PEM encryption and PKCS#8 PBES2 encryption.
enum PEMKeyParser {
    static let supportedLabels: Set<String> = [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY"
    ]

    private struct PEMBlock {
        let label: String
        let headers: [String: String]
        var body: Data
    }

    private struct PBKDF2PRF {
        let oid: String
        let algorithm: CCPseudoRandomAlgorithm
    }

    private static let pbkdf2PRFs: [String: CCPseudoRandomAlgorithm] = [
        "1.2.840.113549.2.7": CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
        "1.2.840.113549.2.8": CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA224),
        "1.2.840.113549.2.9": CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
        "1.2.840.113549.2.10": CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA384),
        "1.2.840.113549.2.11": CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512)
    ]

    static func parse(pem: String, passphrase: String? = nil) throws -> ImportedPrivateKey {
        guard pem.utf8.count <= OpenSSHKeyParser.maxEncodedKeySize else {
            throw KeychainError.invalidImportedKey(L10n.t("密钥文件过大。"))
        }
        var block = try extract(pem: pem)
        defer { block.body.wipe() }
        guard supportedLabels.contains(block.label) else {
            throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
        }

        if block.label == "ENCRYPTED PRIVATE KEY" {
            guard let passphrase, !passphrase.isEmpty else {
                throw KeychainError.invalidImportedKey(L10n.t("此私钥已加密，请输入口令。"))
            }
            do {
                var decrypted = try decryptPKCS8(
                    encryptedDER: block.body,
                    passphrase: passphrase
                )
                defer { decrypted.wipe() }
                return try parsePKCS8(der: decrypted)
            } catch let error as SSHWireError {
                _ = error
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }
        }

        var der = block.body
        defer { der.wipe() }
        if let dekInfo = block.headers["DEK-Info"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !dekInfo.isEmpty {
            guard let procType = block.headers["Proc-Type"]?.uppercased(),
                  procType.contains("ENCRYPTED") else {
                throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
            }
            guard let passphrase, !passphrase.isEmpty else {
                throw KeychainError.invalidImportedKey(L10n.t("此私钥已加密，请输入口令。"))
            }
            let decrypted = try decryptLegacyPEM(
                ciphertext: der,
                dekInfo: dekInfo,
                passphrase: passphrase
            )
            der.wipe()
            der = decrypted
            do {
                switch block.label {
                case "RSA PRIVATE KEY":
                    return try parseRSAPrivateKey(der: Data(der))
                case "EC PRIVATE KEY":
                    return try parseECPrivateKey(der: Data(der), outerCurve: nil)
                case "PRIVATE KEY":
                    return try parsePKCS8(der: Data(der))
                default:
                    throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
                }
            } catch let error as SSHWireError {
                _ = error
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }
        }

        switch block.label {
        case "RSA PRIVATE KEY":
            return try parseRSAPrivateKey(der: Data(der))
        case "EC PRIVATE KEY":
            return try parseECPrivateKey(der: Data(der), outerCurve: nil)
        case "PRIVATE KEY":
            return try parsePKCS8(der: Data(der))
        default:
            throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
        }
    }

    // MARK: - PEM framing

    private static func extract(pem: String) throws -> PEMBlock {
        let lines = pem.components(separatedBy: .newlines).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard let beginIndex = lines.firstIndex(where: {
            $0.hasPrefix("-----BEGIN ") && $0.hasSuffix("-----")
        }) else {
            throw KeychainError.invalidImportedKey(L10n.t("不是 OpenSSH 私钥格式。"))
        }
        let label = String(
            lines[beginIndex]
                .dropFirst("-----BEGIN ".count)
                .dropLast("-----".count)
        )
        guard let endIndex = lines[(beginIndex + 1)...].firstIndex(where: {
            $0 == "-----END \(label)-----"
        }) else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
        }

        var headers: [String: String] = [:]
        var bodyLines: [String] = []
        var readingHeaders = true
        for line in lines[(beginIndex + 1)..<endIndex] {
            if line.isEmpty {
                if readingHeaders { readingHeaders = false }
                continue
            }
            if readingHeaders, let colon = line.firstIndex(of: ":") {
                let key = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
                let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                headers[key] = value
                continue
            }
            readingHeaders = false
            bodyLines.append(line)
        }

        guard let body = Data(base64Encoded: bodyLines.joined(), options: [.ignoreUnknownCharacters]),
              !body.isEmpty else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥数据已损坏。"))
        }
        return PEMBlock(label: label, headers: headers, body: body)
    }

    // MARK: - Legacy OpenSSL PEM encryption

    private static func decryptLegacyPEM(
        ciphertext: Data,
        dekInfo: String,
        passphrase: String
    ) throws -> Data {
        let parts = dekInfo.split(separator: ",", maxSplits: 1).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count == 2 else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
        }
        let cipherName = parts[0].uppercased()
        guard let iv = hexData(parts[1]) else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
        }

        let cipher: (algorithm: CCAlgorithm, keyLength: Int, ivLength: Int)
        switch cipherName {
        case "AES-128-CBC":
            cipher = (CCAlgorithm(kCCAlgorithmAES), 16, 16)
        case "AES-192-CBC":
            cipher = (CCAlgorithm(kCCAlgorithmAES), 24, 16)
        case "AES-256-CBC":
            cipher = (CCAlgorithm(kCCAlgorithmAES), 32, 16)
        case "DES-EDE3-CBC":
            cipher = (CCAlgorithm(kCCAlgorithm3DES), 24, 8)
        case "DES-CBC":
            cipher = (CCAlgorithm(kCCAlgorithmDES), 8, 8)
        default:
            throw KeychainError.invalidImportedKey(
                L10n.t("暂不支持 %@ 加密方式。", cipherName)
            )
        }
        guard iv.count == cipher.ivLength else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
        }

        var key = try evpBytesToKey(
            passphrase: passphrase,
            salt: Data(iv.prefix(8)),
            keyLength: cipher.keyLength
        )
        defer { key.wipe() }
        do {
            return try cbcDecryptPadded(
                algorithm: cipher.algorithm,
                key: key,
                iv: iv,
                ciphertext: ciphertext
            )
        } catch {
            throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
        }
    }

    /// OpenSSL's legacy EVP_BytesToKey with MD5. The legacy PEM header IV's
    /// first 8 bytes are the salt, while decryption uses the full header IV.
    private static func evpBytesToKey(
        passphrase: String,
        salt: Data,
        keyLength: Int
    ) throws -> Data {
        guard salt.count == 8 else {
            throw KeychainError.invalidImportedKey(L10n.t("PEM 私钥头信息无效。"))
        }
        var password = Data(passphrase.utf8)
        defer { password.wipe() }
        var previous = Data()
        defer { previous.wipe() }
        var derived = Data()
        while derived.count < keyLength {
            var input = Data()
            input.append(previous)
            input.append(password)
            input.append(salt)
            let digest = Data(Insecure.MD5.hash(data: input))
            input.wipe()
            derived.append(digest)
            previous = digest
        }
        defer { derived.wipe() }
        return Data(derived.prefix(keyLength))
    }

    private static func hexData(_ string: String) -> Data? {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count % 2 == 0 else { return nil }
        var data = Data()
        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let next = trimmed.index(index, offsetBy: 2)
            guard let byte = UInt8(trimmed[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        return data
    }

    // MARK: - PKCS#1 / SEC1

    private static func parseRSAPrivateKey(der: Data) throws -> ImportedPrivateKey {
        guard var components = SSHKeyFormat.rsaOpenSSHComponents(fromPKCS1: der) else {
            throw KeychainError.invalidImportedKey(L10n.t("RSA 私钥数据已损坏。"))
        }
        defer {
            components.d.wipe()
            components.p.wipe()
            components.q.wipe()
            components.iqmp.wipe()
        }
        let keyBlob = SSHKeyFormat.rsa(n: components.n, e: components.e)
        guard let bits = SSHKeyFormat.rsaModulusBits(keyBlob),
              bits >= 2048, bits <= 4096 else {
            throw KeychainError.invalidImportedKey(L10n.t("RSA 密钥长度必须在 2048–4096 位之间。"))
        }
        guard let privateKey = try? KeychainService.rsaPrivateKey(fromPKCS1: der),
              KeychainService.rsaPublicKeyBlob(from: privateKey) == keyBlob else {
            throw KeychainError.invalidImportedKey(L10n.t("RSA 私钥与公钥不匹配。"))
        }
        return ImportedPrivateKey(
            kind: .softwareRSA,
            secret: SecureBytes(der),
            publicKeyBlob: keyBlob,
            comment: "",
            suggestedName: OpenSSHKeyParser.suggestName(comment: "", type: "RSA-\(bits)")
        )
    }

    private static func parseECPrivateKey(
        der: Data,
        outerCurve: ECDSACurve?
    ) throws -> ImportedPrivateKey {
        let root = try ASN1.parse(der)
        guard root.tag == 0x30, let children = root.children, children.count >= 2 else {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
        }
        guard let version = children[0].integerValue(), version == 1,
              let scalarData = children[1].octetString() else {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
        }

        var innerCurve: ECDSACurve?
        var embeddedPublicPoint: Data?
        for child in children.dropFirst(2) {
            switch child.tag {
            case 0xA0:
                if let childNode = child.children?.first {
                    innerCurve = try? parseECCurve(childNode)
                }
            case 0x81:
                let content = Data(child.content)
                guard let first = content.first, first == 0 else {
                    throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
                }
                embeddedPublicPoint = Data(content.dropFirst())
            case 0xA1:
                if let bitString = child.children?.first, bitString.tag == 0x03 {
                    let content = Data(bitString.content)
                    guard let first = content.first, first == 0 else {
                        throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
                    }
                    embeddedPublicPoint = Data(content.dropFirst())
                }
            default:
                break
            }
        }

        guard let curve = outerCurve ?? innerCurve,
              outerCurve == nil || innerCurve == nil || innerCurve == outerCurve else {
            throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
        }

        var scalar = Data(scalarData)
        while scalar.count > curve.coordinateLength, scalar.first == 0 {
            scalar.removeFirst()
        }
        if scalar.count < curve.coordinateLength {
            var padded = Data(repeating: 0, count: curve.coordinateLength - scalar.count)
            padded.append(scalar)
            scalar.wipe()
            scalar = padded
        }
        guard scalar.count == curve.coordinateLength else {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
        }
        defer { scalar.wipe() }

        let point: Data
        do {
            switch curve {
            case .p256:
                point = try P256.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            case .p384:
                point = try P384.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            case .p521:
                point = try P521.Signing.PrivateKey(rawRepresentation: scalar)
                    .publicKey.x963Representation
            }
        } catch {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
        }
        guard point.count == curve.x963Length, point.first == 0x04 else {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 私钥无效。"))
        }
        if let embeddedPublicPoint, embeddedPublicPoint != point {
            throw KeychainError.invalidImportedKey(L10n.t("ECDSA 公钥与私钥不匹配。"))
        }

        let keyBlob = SSHKeyFormat.ecdsa(curve: curve, x963: point)
        return ImportedPrivateKey(
            kind: curve.keyKind,
            secret: SecureBytes(scalar),
            publicKeyBlob: keyBlob,
            comment: "",
            suggestedName: OpenSSHKeyParser.suggestName(comment: "", type: curve.algorithm.displayName)
        )
    }

    // MARK: - PKCS#8

    private static func parsePKCS8(der: Data) throws -> ImportedPrivateKey {
        let root = try ASN1.parse(der)
        guard root.tag == 0x30, let children = root.children, children.count >= 3 else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }
        guard let version = children[0].integerValue(), version >= 0,
              children[1].tag == 0x30,
              let algorithmChildren = children[1].children,
              !algorithmChildren.isEmpty,
              let algorithmOID = algorithmChildren[0].oid(),
              let privateKeyData = children[2].octetString() else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }

        switch algorithmOID {
        case "1.2.840.113549.1.1.1": // rsaEncryption
            return try parseRSAPrivateKey(der: privateKeyData)
        case "1.2.840.10045.2.1": // id-ecPublicKey
            guard algorithmChildren.count >= 2 else {
                throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
            }
            let curve = try parseECCurve(algorithmChildren[1])
            return try parseECPrivateKey(der: privateKeyData, outerCurve: curve)
        case "1.3.101.112": // id-Ed25519
            var seed = try parseEd25519PrivateKey(privateKeyData)
            defer { seed.wipe() }
            return try importEd25519(seed: seed)
        default:
            throw KeychainError.invalidImportedKey(
                L10n.t("暂不支持 PKCS#8 密钥算法：%@。", algorithmOID)
            )
        }
    }

    private static func parseEd25519PrivateKey(_ data: Data) throws -> Data {
        // PKCS#8 wraps the seed in an OCTET STRING, but some encoders store the
        // raw 32-byte seed directly. Try the wrapper first so a raw seed whose
        // first byte happens to be 0x04 is not misclassified.
        if let node = try? ASN1.parse(data),
           node.tag == 0x04,
           let seed = node.octetString(),
           seed.count == 32 {
            return seed
        }
        if data.count == 32 {
            return data
        }
        throw KeychainError.invalidImportedKey(L10n.t("Ed25519 字段长度不正确。"))
    }

    private static func importEd25519(seed: Data) throws -> ImportedPrivateKey {
        var seed = seed
        defer { seed.wipe() }
        let privateKey: Curve25519.Signing.PrivateKey
        do {
            privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        } catch {
            throw KeychainError.invalidImportedKey(L10n.t("Ed25519 公钥与私钥不匹配。"))
        }
        let keyBlob = SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        return ImportedPrivateKey(
            kind: .softwareEd25519,
            secret: SecureBytes(seed),
            publicKeyBlob: keyBlob,
            comment: "",
            suggestedName: OpenSSHKeyParser.suggestName(comment: "", type: "Ed25519")
        )
    }

    private static func parseECCurve(_ node: ASN1Node) throws -> ECDSACurve {
        if node.tag == 0x06 {
            guard let oid = node.oid() else {
                throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
            }
            switch oid {
            case "1.2.840.10045.3.1.7":
                return .p256
            case "1.3.132.0.34":
                return .p384
            case "1.3.132.0.35":
                return .p521
            default:
                throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
            }
        }
        if node.tag == 0xA0, let child = node.children?.first {
            return try parseECCurve(child)
        }
        // OpenSSH writes explicit SpecifiedECDomain parameters.
        guard node.tag == 0x30,
              let children = node.children,
              children.count >= 5,
              let version = children[0].integerValue(), version == 1,
              children[1].tag == 0x30,
              let fieldChildren = children[1].children,
              fieldChildren.count >= 2,
              let fieldType = fieldChildren[0].oid(),
              fieldType == "1.2.840.10045.1.1",
              let fieldSize = fieldChildren[1].unsignedIntegerBytes() else {
            throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
        }
        if fieldSize == p256Prime {
            return .p256
        }
        if fieldSize == p384Prime {
            return .p384
        }
        if fieldSize == p521Prime {
            return .p521
        }
        throw KeychainError.invalidImportedKey(L10n.t("不支持的 ECDSA 曲线。"))
    }

    private static let p256Prime = Data([
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    ])

    private static let p384Prime = Data([
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff
    ])

    private static let p521Prime = Data([
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    ])

    private struct PKCS8Encryption {
        enum Mode {
            case cbc(CCAlgorithm, Int)
            case gcm
        }
        let name: String
        let keyLength: Int
        let mode: Mode
    }

    private static func decryptPKCS8(
        encryptedDER: Data,
        passphrase: String
    ) throws -> Data {
        let root: ASN1Node
        do {
            root = try ASN1.parse(encryptedDER)
        } catch {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }
        guard root.tag == 0x30,
              let children = root.children,
              children.count >= 2,
              children[0].tag == 0x30,
              let algorithmChildren = children[0].children,
              algorithmChildren.count >= 2,
              let algorithmOID = algorithmChildren[0].oid(),
              algorithmOID == "1.2.840.113549.1.5.13",
              let encryptedData = children[1].octetString() else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }

        let params = algorithmChildren[1]
        guard params.tag == 0x30,
              let paramsChildren = params.children,
              paramsChildren.count >= 2,
              paramsChildren[0].tag == 0x30,
              paramsChildren[1].tag == 0x30,
              let kdfChildren = paramsChildren[0].children,
              kdfChildren.count >= 2,
              let kdfOID = kdfChildren[0].oid(),
              kdfOID == "1.2.840.113549.1.5.12",
              let kdfParams = kdfChildren[1].children,
              kdfParams.count >= 2,
              let salt = kdfParams[0].octetString(),
              let iterations = kdfParams[1].integerValue(),
              iterations >= 1, iterations <= 2_000_000 else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }

        var prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)
        var pbkdfKeyLength: Int?
        var index = 2
        while index < kdfParams.count {
            let node = kdfParams[index]
            if node.tag == 0x02, let keyLength = node.integerValue() {
                pbkdfKeyLength = keyLength
            } else if node.tag == 0x30,
                      let prfChildren = node.children,
                      let prfOID = prfChildren.first?.oid() {
                guard let mapped = pbkdf2PRFs[prfOID] else {
                    throw KeychainError.invalidImportedKey(
                        L10n.t("暂不支持 PKCS#8 PRF：%@。", prfOID)
                    )
                }
                prf = mapped
            }
            index += 1
        }

        let schemeChildren = paramsChildren[1].children ?? []
        guard schemeChildren.count >= 2,
              let schemeOID = schemeChildren[0].oid() else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }
        let encryption: PKCS8Encryption
        switch schemeOID {
        case "2.16.840.1.101.3.4.1.2":
            encryption = PKCS8Encryption(
                name: "AES-128-CBC",
                keyLength: 16,
                mode: .cbc(CCAlgorithm(kCCAlgorithmAES), 16)
            )
        case "2.16.840.1.101.3.4.1.22":
            encryption = PKCS8Encryption(
                name: "AES-192-CBC",
                keyLength: 24,
                mode: .cbc(CCAlgorithm(kCCAlgorithmAES), 16)
            )
        case "2.16.840.1.101.3.4.1.42":
            encryption = PKCS8Encryption(
                name: "AES-256-CBC",
                keyLength: 32,
                mode: .cbc(CCAlgorithm(kCCAlgorithmAES), 16)
            )
        case "2.16.840.1.101.3.4.1.6":
            encryption = PKCS8Encryption(name: "AES-128-GCM", keyLength: 16, mode: .gcm)
        case "2.16.840.1.101.3.4.1.26":
            encryption = PKCS8Encryption(name: "AES-192-GCM", keyLength: 24, mode: .gcm)
        case "2.16.840.1.101.3.4.1.46":
            encryption = PKCS8Encryption(name: "AES-256-GCM", keyLength: 32, mode: .gcm)
        case "1.2.840.113549.3.7":
            encryption = PKCS8Encryption(
                name: "3DES-CBC",
                keyLength: 24,
                mode: .cbc(CCAlgorithm(kCCAlgorithm3DES), 8)
            )
        default:
            throw KeychainError.invalidImportedKey(
                L10n.t("暂不支持 %@ 加密方式。", schemeOID)
            )
        }
        if let pbkdfKeyLength, pbkdfKeyLength != encryption.keyLength {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }

        var derived = [UInt8](repeating: 0, count: encryption.keyLength)
        defer {
            derived.withUnsafeMutableBytes { raw in
                if let base = raw.baseAddress {
                    _ = memset_s(base, raw.count, 0, raw.count)
                }
            }
        }
        var password = Data(passphrase.utf8)
        defer { password.wipe() }
        let status = password.withUnsafeBytes { passwordBytes in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBytes.bindMemory(to: Int8.self).baseAddress,
                    passwordBytes.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress,
                    saltBytes.count,
                    prf,
                    UInt32(iterations),
                    &derived,
                    encryption.keyLength
                )
            }
        }
        guard status == kCCSuccess else {
            throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
        }
        var key = Data(derived)
        defer { key.wipe() }

        switch encryption.mode {
        case .cbc(let algorithm, let ivLength):
            guard let iv = schemeChildren[1].octetString(), iv.count == ivLength else {
                throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
            }
            do {
                return try cbcDecryptPadded(
                    algorithm: algorithm,
                    key: key,
                    iv: iv,
                    ciphertext: encryptedData
                )
            } catch {
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }
        case .gcm:
            guard schemeChildren[1].tag == 0x30,
                  let gcmChildren = schemeChildren[1].children,
                  let nonce = gcmChildren.first?.octetString() else {
                throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
            }
            var tagLength = 16
            if gcmChildren.count > 1, let value = gcmChildren[1].integerValue() {
                tagLength = value
            }
            guard tagLength == 16, encryptedData.count > tagLength else {
                throw KeychainError.invalidImportedKey(L10n.t("PKCS#8 私钥格式无效。"))
            }
            do {
                let nonce = try AES.GCM.Nonce(data: nonce)
                let ciphertext = encryptedData.prefix(encryptedData.count - tagLength)
                let tag = encryptedData.suffix(tagLength)
                let box = try AES.GCM.SealedBox(
                    nonce: nonce,
                    ciphertext: ciphertext,
                    tag: tag
                )
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            } catch {
                throw KeychainError.invalidImportedKey(L10n.t("口令不正确，或私钥数据已损坏。"))
            }
        }
    }

    // MARK: - CommonCrypto CBC

    private static func cbcDecryptPadded(
        algorithm: CCAlgorithm,
        key: Data,
        iv: Data,
        ciphertext: Data
    ) throws -> Data {
        let blockSize: Int
        switch algorithm {
        case CCAlgorithm(kCCAlgorithmAES): blockSize = kCCBlockSizeAES128
        case CCAlgorithm(kCCAlgorithm3DES): blockSize = kCCBlockSize3DES
        case CCAlgorithm(kCCAlgorithmDES): blockSize = kCCBlockSizeDES
        default: throw OpenSSHKeyDecryptError.unsupportedCipher
        }
        guard !ciphertext.isEmpty, ciphertext.count % blockSize == 0 else {
            throw OpenSSHKeyDecryptError.invalidData
        }
        let outputCount = ciphertext.count
        var output = [UInt8](repeating: 0, count: outputCount)
        var moved = 0
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                ciphertext.withUnsafeBytes { ciphertextBytes in
                    output.withUnsafeMutableBytes { outputBytes in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            algorithm,
                            CCOptions(0),
                            keyBytes.baseAddress,
                            key.count,
                            ivBytes.baseAddress,
                            ciphertextBytes.baseAddress,
                            ciphertext.count,
                            outputBytes.baseAddress,
                            outputCount,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == ciphertext.count, moved > 0 else {
            for index in output.indices { output[index] = 0 }
            throw OpenSSHKeyDecryptError.invalidData
        }
        let paddingLength = Int(output[moved - 1])
        guard paddingLength >= 1, paddingLength <= blockSize, paddingLength <= moved,
              output[(moved - paddingLength)..<moved].allSatisfy({ Int($0) == paddingLength }) else {
            for index in output.indices { output[index] = 0 }
            throw OpenSSHKeyDecryptError.invalidData
        }
        let result = Data(output.prefix(moved - paddingLength))
        for index in output.indices { output[index] = 0 }
        return result
    }
}

// MARK: - Minimal ASN.1 DER reader

private struct ASN1Node {
    let tag: UInt8
    let content: Data
    let children: [ASN1Node]?

    func octetString() -> Data? {
        tag == 0x04 ? content : nil
    }

    func integerValue() -> Int? {
        guard tag == 0x02 else { return nil }
        let bytes = content.drop { $0 == 0 }
        guard bytes.count <= 8 else { return nil }
        var value = 0
        for byte in bytes {
            value = (value << 8) | Int(byte)
        }
        return value
    }

    func unsignedIntegerBytes() -> Data? {
        guard tag == 0x02 else { return nil }
        var bytes = content.drop { $0 == 0 }
        return Data(bytes)
    }

    func oid() -> String? {
        guard tag == 0x06, !content.isEmpty else { return nil }
        let bytes = [UInt8](content)
        var parts: [UInt64] = []
        let first = UInt64(bytes[0])
        if first < 80 {
            parts.append(first / 40)
            parts.append(first % 40)
        } else {
            parts.append(2)
            parts.append(first - 80)
        }
        var value: UInt64 = 0
        var inProgress = false
        for byte in bytes.dropFirst() {
            if value > (UInt64.max >> 7) { return nil }
            value = (value << 7) | UInt64(byte & 0x7f)
            inProgress = true
            if byte & 0x80 == 0 {
                parts.append(value)
                value = 0
                inProgress = false
            }
        }
        guard !inProgress else { return nil }
        return parts.map(String.init).joined(separator: ".")
    }
}

private enum ASN1 {
    static func parse(_ data: Data) throws -> ASN1Node {
        var index = 0
        let node = try parseNode(data, &index, depth: 0)
        guard index == data.count else {
            throw SSHWireError.truncated
        }
        return node
    }

    private static func parseNode(
        _ data: Data,
        _ index: inout Int,
        depth: Int
    ) throws -> ASN1Node {
        guard depth < 64 else { throw SSHWireError.truncated }
        guard index + 2 <= data.count else { throw SSHWireError.truncated }
        let tag = data[index]
        index += 1
        let lengthByte = data[index]
        index += 1
        let length: Int
        if lengthByte & 0x80 == 0 {
            length = Int(lengthByte)
        } else {
            let count = Int(lengthByte & 0x7f)
            guard count > 0, count <= 4, index + count <= data.count else {
                throw SSHWireError.truncated
            }
            var value = 0
            for _ in 0..<count {
                value = (value << 8) | Int(data[index])
                index += 1
            }
            length = value
        }
        guard index + length <= data.count else { throw SSHWireError.truncated }
        let content = Data(data[index..<index + length])
        index += length
        if tag & 0x20 != 0 {
            var children: [ASN1Node] = []
            var childIndex = 0
            while childIndex < content.count {
                children.append(try parseNode(content, &childIndex, depth: depth + 1))
            }
            return ASN1Node(tag: tag, content: content, children: children)
        }
        return ASN1Node(tag: tag, content: content, children: nil)
    }
}
