import Foundation

struct SSHCertificateOption: Equatable, Sendable {
    let name: String
    let data: Data

    var displayText: String {
        if data.isEmpty { return name }
        if let text = String(data: data, encoding: .utf8), !text.isEmpty {
            return "\(name)=\(text)"
        }
        return "\(name)=\(data.base64EncodedString())"
    }
}

enum SSHCertificateValidity: Equatable, Sendable {
    case valid
    case notYetValid
    case expired

    var label: String {
        switch self {
        case .valid: L10n.t("当前有效")
        case .notYetValid: L10n.t("尚未生效")
        case .expired: L10n.t("已过期")
        }
    }
}

struct SSHCertificateInfo: Equatable, Sendable {
    let blob: Data
    let keyType: String
    let algorithm: SSHKeyAlgorithm
    let publicKeyBlob: Data
    let serial: UInt64
    let isHostCertificate: Bool
    let keyID: String
    let principals: [String]
    let validAfter: UInt64
    let validBefore: UInt64
    let criticalOptions: [SSHCertificateOption]
    let extensions: [SSHCertificateOption]
    let signatureKeyBlob: Data
    let signatureAlgorithm: String

    var certificateTypeLabel: String {
        isHostCertificate ? L10n.t("主机证书") : L10n.t("用户证书")
    }

    var caFingerprint: String {
        SSHKeyFormat.fingerprint(signatureKeyBlob)
    }

    var caAlgorithmName: String {
        SSHKeyFormat.algorithm(of: signatureKeyBlob)?.displayName ?? L10n.t("未知算法")
    }

    var validAfterDate: Date? {
        validAfter == 0 ? nil : Date(timeIntervalSince1970: TimeInterval(validAfter))
    }

    var validBeforeDate: Date? {
        validBefore == UInt64.max ? nil : Date(timeIntervalSince1970: TimeInterval(validBefore))
    }

    func validity(at date: Date = Date()) -> SSHCertificateValidity {
        if let validAfterDate, date < validAfterDate {
            return .notYetValid
        }
        if let validBeforeDate, date > validBeforeDate {
            return .expired
        }
        return .valid
    }
}

enum SSHCertificateParser {
    private static let certificateTypes: [String: SSHKeyAlgorithm] = [
        "ssh-ed25519-cert-v01@openssh.com": .ed25519,
        "ecdsa-sha2-nistp256-cert-v01@openssh.com": .ecdsaP256,
        "ecdsa-sha2-nistp384-cert-v01@openssh.com": .ecdsaP384,
        "ecdsa-sha2-nistp521-cert-v01@openssh.com": .ecdsaP521,
        "ssh-rsa-cert-v01@openssh.com": .rsa,
        "ssh-mldsa44-ed25519-cert": .mldsa44Ed25519,
        "ssh-mldsa44-ed25519-cert-v01@openssh.com": .mldsa44Ed25519
    ]

    static func parse(pem: String) throws -> SSHCertificateInfo {
        guard pem.utf8.count <= OpenSSHKeyParser.maxEncodedKeySize else {
            throw KeychainError.invalidImportedKey(L10n.t("证书文件过大。"))
        }
        for rawLine in pem.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            if tokens.count >= 2, certificateTypes[tokens[0]] != nil,
               let blob = Data(base64Encoded: tokens[1]) {
                return try parse(blob: blob)
            }
            if tokens.count == 1, let blob = Data(base64Encoded: tokens[0]) {
                return try parse(blob: blob)
            }
        }
        throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
    }

    static func parse(blob: Data) throws -> SSHCertificateInfo {
        guard blob.count <= OpenSSHKeyParser.maxEncodedKeySize else {
            throw KeychainError.invalidImportedKey(L10n.t("证书文件过大。"))
        }
        var reader = SSHReader(blob)
        defer { reader.wipe() }
        let keyType = try reader.readStringUTF8()
        guard let algorithm = certificateTypes[keyType] else {
            throw KeychainError.invalidImportedKey(
                L10n.t("不支持的 SSH 证书类型：%@。", keyType)
            )
        }
        _ = try reader.readString() // nonce

        let publicKeyBlob: Data
        switch algorithm {
        case .ed25519:
            let publicKey = try reader.readString()
            guard publicKey.count == 32 else {
                throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
            }
            publicKeyBlob = SSHKeyFormat.ed25519(publicKey: publicKey)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard let curve = algorithm.ecdsaCurve else {
                throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
            }
            let curveName = try reader.readStringUTF8()
            guard curveName == curve.curveName else {
                throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
            }
            let point = try reader.readString()
            guard point.count == curve.x963Length, point.first == 0x04 else {
                throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
            }
            publicKeyBlob = SSHKeyFormat.ecdsa(curve: curve, x963: point)
        case .rsa:
            let e = try reader.readString()
            let n = try reader.readString()
            publicKeyBlob = SSHKeyFormat.rsa(n: n, e: e)
        case .mldsa44Ed25519:
            let publicKey = try reader.readString()
            guard publicKey.count == MLDSA44.combinedPublicKeyLength else {
                throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
            }
            publicKeyBlob = SSHKeyFormat.mldsa44Ed25519(publicKey: publicKey)
        }

        let serial = try reader.readUInt64()
        let typeRaw = try reader.readUInt32()
        let isHost: Bool
        switch typeRaw {
        case 1: isHost = false
        case 2: isHost = true
        default:
            throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
        }
        let keyID = try reader.readStringUTF8()
        let principalsData = try reader.readString()
        let validAfter = try reader.readUInt64()
        let validBefore = try reader.readUInt64()
        let criticalData = try reader.readString()
        let extensionsData = try reader.readString()
        _ = try reader.readString() // reserved
        let signatureKeyBlob = try reader.readString()
        let signatureBlob = try reader.readString()
        guard reader.remaining == 0 else {
            throw KeychainError.invalidImportedKey(L10n.t("SSH 证书格式无效。"))
        }
        guard let signatureKeyAlgorithm = SSHKeyFormat.algorithm(of: signatureKeyBlob),
              signatureKeyBlob.count > 4 else {
            throw KeychainError.invalidImportedKey(L10n.t("证书签名密钥无效。"))
        }
        _ = signatureKeyAlgorithm
        let signatureAlgorithm: String
        var signatureReader = SSHReader(signatureBlob)
        defer { signatureReader.wipe() }
        signatureAlgorithm = (try? signatureReader.readStringUTF8()) ?? ""

        return SSHCertificateInfo(
            blob: blob,
            keyType: keyType,
            algorithm: algorithm,
            publicKeyBlob: publicKeyBlob,
            serial: serial,
            isHostCertificate: isHost,
            keyID: keyID,
            principals: try parseStringList(principalsData),
            validAfter: validAfter,
            validBefore: validBefore,
            criticalOptions: try parseOptions(criticalData),
            extensions: try parseOptions(extensionsData),
            signatureKeyBlob: signatureKeyBlob,
            signatureAlgorithm: signatureAlgorithm
        )
    }

    static func authorizedKeysLine(certificateBlob: Data, comment: String = "") -> String? {
        var reader = SSHReader(certificateBlob)
        guard let type = try? reader.readStringUTF8() else { return nil }
        let base64 = certificateBlob.base64EncodedString()
        let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "\(type) \(base64)" : "\(type) \(base64) \(trimmed)"
    }

    private static func parseStringList(_ data: Data) throws -> [String] {
        guard !data.isEmpty else { return [] }
        var reader = SSHReader(data)
        defer { reader.wipe() }
        var values: [String] = []
        while reader.remaining > 0 {
            values.append(try reader.readStringUTF8())
        }
        return values
    }

    private static func parseOptions(_ data: Data) throws -> [SSHCertificateOption] {
        guard !data.isEmpty else { return [] }
        var reader = SSHReader(data)
        defer { reader.wipe() }
        var values: [SSHCertificateOption] = []
        while reader.remaining > 0 {
            let name = try reader.readStringUTF8()
            let value = try reader.readString()
            values.append(SSHCertificateOption(name: name, data: value))
        }
        return values
    }
}
