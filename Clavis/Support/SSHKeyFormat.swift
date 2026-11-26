import Foundation
import CryptoKit

enum SSHKeyAlgorithm: String, Codable, Sendable, CaseIterable {
    case ed25519 = "ssh-ed25519"
    case ecdsaP256 = "ecdsa-sha2-nistp256"

    var displayName: String {
        switch self {
        case .ed25519: "Ed25519"
        case .ecdsaP256: "ECDSA P-256"
        }
    }
}

enum SSHKeyFormat {
    static func ed25519(publicKey: Data) -> Data {
        precondition(publicKey.count == 32)
        var writer = SSHWriter()
        writer.write(string: "ssh-ed25519")
        writer.write(string: publicKey)
        return writer.data
    }

    static func ecdsaP256(x963: Data) -> Data {
        precondition(x963.count == 65 && x963.first == 0x04)
        var writer = SSHWriter()
        writer.write(string: "ecdsa-sha2-nistp256")
        writer.write(string: "nistp256")
        writer.write(string: x963)
        return writer.data
    }

    static func algorithm(of keyBlob: Data) -> SSHKeyAlgorithm? {
        var reader = SSHReader(keyBlob)
        guard let name = try? reader.readStringUTF8() else { return nil }
        return SSHKeyAlgorithm(rawValue: name)
    }

    /// Produces the value placed inside SSH2_AGENT_SIGN_RESPONSE.
    static func ed25519Signature(_ raw: Data) -> Data {
        precondition(raw.count == 64)
        var inner = SSHWriter()
        inner.write(string: "ssh-ed25519")
        inner.write(string: raw)
        return inner.data
    }

    /// `SecKeyCreateSignature`/CryptoKit return DER for ECDSA. SSH needs `r` and
    /// `s` as two consecutive mpints inside an algorithm-tagged string.
    static func ecdsaP256Signature(der: Data) throws -> Data {
        let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
        return try ecdsaP256Signature(raw: signature.rawRepresentation)
    }

    static func ecdsaP256Signature(raw: Data) throws -> Data {
        guard raw.count == 64 else { throw SignatureError.invalidLength }
        let r = raw.prefix(32)
        let s = raw.suffix(32)

        var inner = SSHWriter()
        inner.write(mpint: Data(r))
        inner.write(mpint: Data(s))

        var body = SSHWriter()
        body.write(string: "ecdsa-sha2-nistp256")
        body.write(string: inner.data)
        return body.data
    }

    static func signatureAlgorithm(for keyBlob: Data) -> SSHKeyAlgorithm? {
        algorithm(of: keyBlob)
    }

    static func fingerprint(_ keyBlob: Data) -> String {
        let digest = SHA256.hash(data: keyBlob)
        let base64 = Data(digest).base64EncodedString()
        return "SHA256:" + base64.replacingOccurrences(of: "=", with: "")
    }

    static func authorizedKeysLine(keyBlob: Data, comment: String) -> String {
        let type = algorithm(of: keyBlob)?.rawValue ?? "ssh-ed25519"
        let encoded = keyBlob.base64EncodedString()
        let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "\(type) \(encoded)" : "\(type) \(encoded) \(trimmed)"
    }

    enum SignatureError: Error, Equatable {
        case invalidLength
    }
}
