import Foundation
import CryptoKit

/// The key algorithms an OpenSSH client can negotiate. RSA keys keep the
/// legacy `ssh-rsa` public-key blob name; the signature blob selects
/// `rsa-sha2-256` or `rsa-sha2-512` based on the agent request flags.
enum SSHKeyAlgorithm: String, Codable, Sendable, CaseIterable {
    case ed25519 = "ssh-ed25519"
    case ecdsaP256 = "ecdsa-sha2-nistp256"
    case ecdsaP384 = "ecdsa-sha2-nistp384"
    case ecdsaP521 = "ecdsa-sha2-nistp521"
    case rsa = "ssh-rsa"
    case mldsa44Ed25519 = "ssh-mldsa44-ed25519"

    var displayName: String {
        switch self {
        case .ed25519: "Ed25519"
        case .ecdsaP256: "ECDSA P-256"
        case .ecdsaP384: "ECDSA P-384"
        case .ecdsaP521: "ECDSA P-521"
        case .rsa: "RSA"
        case .mldsa44Ed25519: "ML-DSA-44 + Ed25519"
        }
    }

    var ecdsaCurve: ECDSACurve? {
        switch self {
        case .ecdsaP256: .p256
        case .ecdsaP384: .p384
        case .ecdsaP521: .p521
        default: nil
        }
    }
}

enum ECDSACurve: String, Sendable, CaseIterable {
    case p256
    case p384
    case p521

    var algorithm: SSHKeyAlgorithm {
        switch self {
        case .p256: .ecdsaP256
        case .p384: .ecdsaP384
        case .p521: .ecdsaP521
        }
    }

    var curveName: String {
        switch self {
        case .p256: "nistp256"
        case .p384: "nistp384"
        case .p521: "nistp521"
        }
    }

    /// Size of an uncompressed X9.63 point and of one signature scalar.
    var coordinateLength: Int {
        switch self {
        case .p256: 32
        case .p384: 48
        case .p521: 66
        }
    }

    var x963Length: Int { 1 + coordinateLength * 2 }
}

enum SSHKeyFormat {
    // MARK: - Public key blobs

    static func ed25519(publicKey: Data) -> Data {
        precondition(publicKey.count == 32)
        var writer = SSHWriter()
        writer.write(string: "ssh-ed25519")
        writer.write(string: publicKey)
        return writer.data
    }

    static func ecdsa(curve: ECDSACurve, x963: Data) -> Data {
        precondition(x963.count == curve.x963Length && x963.first == 0x04)
        var writer = SSHWriter()
        writer.write(string: curve.algorithm.rawValue)
        writer.write(string: curve.curveName)
        writer.write(string: x963)
        return writer.data
    }

    static func ecdsaP256(x963: Data) -> Data {
        ecdsa(curve: .p256, x963: x963)
    }

    static func ecdsaP256IfValid(x963: Data) -> Data? {
        guard x963.count == ECDSACurve.p256.x963Length, x963.first == 0x04 else {
            return nil
        }
        return ecdsa(curve: .p256, x963: x963)
    }

    static func mldsa44Ed25519(publicKey: Data) -> Data {
        precondition(publicKey.count == MLDSA44.combinedPublicKeyLength)
        var writer = SSHWriter()
        writer.write(string: SSHKeyAlgorithm.mldsa44Ed25519.rawValue)
        writer.write(string: publicKey)
        return writer.data
    }

    /// Extracts the 1344-byte composite public key from an
    /// `ssh-mldsa44-ed25519` public key blob.
    static func mldsa44Ed25519PublicKey(from keyBlob: Data) -> Data? {
        var reader = SSHReader(keyBlob)
        guard let type = try? reader.readStringUTF8(),
              type == SSHKeyAlgorithm.mldsa44Ed25519.rawValue,
              let publicKey = try? reader.readString(),
              publicKey.count == MLDSA44.combinedPublicKeyLength else {
            return nil
        }
        return publicKey
    }

    static func mldsa44Ed25519Signature(_ raw: Data) -> Data {
        precondition(raw.count == MLDSA44.combinedSignatureLength)
        var writer = SSHWriter()
        writer.write(string: SSHKeyAlgorithm.mldsa44Ed25519.rawValue)
        writer.write(string: raw)
        return writer.data
    }

    static func rsa(n: Data, e: Data) -> Data {
        var writer = SSHWriter()
        writer.write(string: "ssh-rsa")
        writer.write(mpint: e)
        writer.write(mpint: n)
        return writer.data
    }

    static func algorithm(of keyBlob: Data) -> SSHKeyAlgorithm? {
        var reader = SSHReader(keyBlob)
        guard let name = try? reader.readStringUTF8() else { return nil }
        return SSHKeyAlgorithm(rawValue: name)
    }

    // MARK: - ECDSA signatures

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
    static func ecdsaSignature(der: Data, curve: ECDSACurve) throws -> Data {
        switch curve {
        case .p256:
            let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
            return try ecdsaSignature(raw: signature.rawRepresentation, curve: curve)
        case .p384:
            let signature = try P384.Signing.ECDSASignature(derRepresentation: der)
            return try ecdsaSignature(raw: signature.rawRepresentation, curve: curve)
        case .p521:
            let signature = try P521.Signing.ECDSASignature(derRepresentation: der)
            return try ecdsaSignature(raw: signature.rawRepresentation, curve: curve)
        }
    }

    static func ecdsaP256Signature(der: Data) throws -> Data {
        try ecdsaSignature(der: der, curve: .p256)
    }

    static func ecdsaRawSignature(der: Data, curve: ECDSACurve) throws -> Data {
        switch curve {
        case .p256:
            return try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        case .p384:
            return try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        case .p521:
            return try P521.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        }
    }

    /// Verifies a raw `r || s` ECDSA signature over `message` against an
    /// `ecdsa-sha2-*` public key blob.
    static func verifyECDSASignature(
        publicKeyBlob: Data,
        curve: ECDSACurve,
        rawSignature: Data,
        message: Data
    ) -> Bool {
        var reader = SSHReader(publicKeyBlob)
        guard let type = try? reader.readStringUTF8(),
              type == curve.algorithm.rawValue,
              let curveName = try? reader.readStringUTF8(),
              curveName == curve.curveName,
              let point = try? reader.readString(),
              point.count == curve.x963Length,
              point.first == 0x04,
              rawSignature.count == curve.coordinateLength * 2 else {
            return false
        }
        do {
            switch curve {
            case .p256:
                let signature = try P256.Signing.ECDSASignature(rawRepresentation: rawSignature)
                let publicKey = try P256.Signing.PublicKey(x963Representation: point)
                return publicKey.isValidSignature(signature, for: message)
            case .p384:
                let signature = try P384.Signing.ECDSASignature(rawRepresentation: rawSignature)
                let publicKey = try P384.Signing.PublicKey(x963Representation: point)
                return publicKey.isValidSignature(signature, for: message)
            case .p521:
                let signature = try P521.Signing.ECDSASignature(rawRepresentation: rawSignature)
                let publicKey = try P521.Signing.PublicKey(x963Representation: point)
                return publicKey.isValidSignature(signature, for: message)
            }
        } catch {
            return false
        }
    }

    static func ecdsaSignature(raw: Data, curve: ECDSACurve) throws -> Data {
        let scalarLength = curve.coordinateLength
        guard raw.count == scalarLength * 2 else { throw SignatureError.invalidLength }
        let r = raw.prefix(scalarLength)
        let s = raw.suffix(scalarLength)

        var inner = SSHWriter()
        inner.write(mpint: Data(r))
        inner.write(mpint: Data(s))

        var body = SSHWriter()
        body.write(string: curve.algorithm.rawValue)
        body.write(string: inner.data)
        return body.data
    }

    static func ecdsaP256Signature(raw: Data) throws -> Data {
        try ecdsaSignature(raw: raw, curve: .p256)
    }

    // MARK: - RSA signatures

    static func rsaSignature(_ raw: Data, algorithm: String) -> Data {
        var writer = SSHWriter()
        writer.write(string: algorithm)
        writer.write(string: raw)
        return writer.data
    }

    static func rsaPublicComponents(_ keyBlob: Data) -> (e: Data, n: Data)? {
        var reader = SSHReader(keyBlob)
        guard let type = try? reader.readStringUTF8(), type == SSHKeyAlgorithm.rsa.rawValue,
              let e = try? reader.readString(),
              let n = try? reader.readString() else { return nil }
        return (e, n)
    }

    static func rsaModulusBits(_ keyBlob: Data) -> Int? {
        guard let (_, n) = rsaPublicComponents(keyBlob) else { return nil }
        return bitLength(n)
    }

    /// `SecKeyCreateWithData` takes PKCS#1 for RSA. The OpenSSH private key
    /// stores n, e, d, iqmp, p, q, so the CRT exponents dP and dQ are derived
    /// here.
    static func rsaPrivateKeyDER(
        n: Data,
        e: Data,
        d: Data,
        iqmp: Data,
        p: Data,
        q: Data
    ) throws -> Data {
        let pValue = BigUInt(bytes: p)
        let qValue = BigUInt(bytes: q)
        guard !pValue.isZero, !qValue.isZero else {
            throw SignatureError.invalidRSAKey
        }
        var pMinusOne = pValue
        pMinusOne.subtract(BigUInt.one)
        var qMinusOne = qValue
        qMinusOne.subtract(BigUInt.one)
        guard !pMinusOne.isZero, !qMinusOne.isZero else {
            throw SignatureError.invalidRSAKey
        }
        let dP = BigUInt.remainder(dividend: d, divisor: pMinusOne).bytes
        let dQ = BigUInt.remainder(dividend: d, divisor: qMinusOne).bytes

        var content = Data()
        content.append(DER.integer(Data([0]))) // version
        content.append(DER.integer(n))
        content.append(DER.integer(e))
        content.append(DER.integer(d))
        content.append(DER.integer(p))
        content.append(DER.integer(q))
        content.append(DER.integer(dP))
        content.append(DER.integer(dQ))
        content.append(DER.integer(iqmp))
        return DER.sequence(content)
    }

    /// Converts a PKCS#1 RSAPublicKey or RSAPrivateKey to an SSH public blob.
    static func rsaPublicKeyBlob(pkcs1: Data) -> Data? {
        guard let integers = DER.integers(in: pkcs1),
              integers.count >= 2 else { return nil }
        // Private keys start with version, n, e; public keys with n, e.
        if integers.count >= 3, isSmallInteger(integers[0]) {
            return rsa(n: integers[1], e: integers[2])
        }
        return rsa(n: integers[0], e: integers[1])
    }

    /// Extracts the OpenSSH private-key components from PKCS#1 DER.
    /// Returns n, e, d, p, q and iqmp.
    static func rsaOpenSSHComponents(
        fromPKCS1 der: Data
    ) -> (n: Data, e: Data, d: Data, p: Data, q: Data, iqmp: Data)? {
        guard let integers = DER.integers(in: der), integers.count >= 9 else { return nil }
        return (
            n: integers[1],
            e: integers[2],
            d: integers[3],
            p: integers[4],
            q: integers[5],
            iqmp: integers[8]
        )
    }

    static func rsaPKCS1ModulusBits(_ der: Data) -> Int? {
        guard let integers = DER.integers(in: der), integers.count >= 2 else { return nil }
        let modulus = integers.count >= 3 && isSmallInteger(integers[0]) ? integers[1] : integers[0]
        return bitLength(modulus)
    }

    static func signatureAlgorithm(for keyBlob: Data) -> SSHKeyAlgorithm? {
        algorithm(of: keyBlob)
    }

    static func fingerprint(_ keyBlob: Data) -> String {
        let digest = SHA256.hash(data: keyBlob)
        let base64 = Data(digest).base64EncodedString()
        return "SHA256:" + base64.replacingOccurrences(of: "=", with: "")
    }

    /// Comments are free-form in OpenSSH but become trailing text on one
    /// authorized_keys line. Replace line/control characters so a crafted key
    /// comment cannot inject another authorized key line.
    static func sanitizedComment(_ comment: String) -> String {
        var result = String.UnicodeScalarView()
        for scalar in comment.unicodeScalars {
            switch scalar.value {
            case 0x00...0x1F, 0x7F, 0x2028, 0x2029:
                result.append(" ")
            default:
                result.append(scalar)
            }
        }
        return String(result).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func authorizedKeysLine(keyBlob: Data, comment: String) -> String {
        let type = algorithm(of: keyBlob)?.rawValue ?? "ssh-ed25519"
        let encoded = keyBlob.base64EncodedString()
        let trimmed = sanitizedComment(comment)
        return trimmed.isEmpty ? "\(type) \(encoded)" : "\(type) \(encoded) \(trimmed)"
    }

    // MARK: - Helpers

    private static func isSmallInteger(_ value: Data) -> Bool {
        let bytes = value.drop { $0 == 0 }
        return bytes.count <= 1 && (bytes.first ?? 0) < 3
    }

    private static func bitLength(_ value: Data) -> Int? {
        var bytes = Array(value)
        while bytes.count > 1, bytes.first == 0 { bytes.removeFirst() }
        guard let first = bytes.first else { return nil }
        return (bytes.count - 1) * 8 + (8 - first.leadingZeroBitCount)
    }

    enum SignatureError: Error, Equatable {
        case invalidLength
        case invalidRSAKey
    }
}

// MARK: - Minimal DER encoding

private enum DER {
    static func integer(_ value: Data) -> Data {
        var bytes = Data(value.drop { $0 == 0 })
        if bytes.isEmpty { bytes = Data([0]) }
        if bytes[bytes.startIndex] & 0x80 != 0 {
            bytes.insert(0, at: bytes.startIndex)
        }
        return tlv(0x02, bytes)
    }

    static func sequence(_ content: Data) -> Data {
        tlv(0x30, content)
    }

    static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        var data = Data([tag])
        let count = content.count
        if count < 0x80 {
            data.append(UInt8(count))
        } else {
            var lengthBytes: [UInt8] = []
            var remaining = count
            while remaining > 0 {
                lengthBytes.insert(UInt8(remaining & 0xff), at: 0)
                remaining >>= 8
            }
            data.append(0x80 | UInt8(lengthBytes.count))
            data.append(contentsOf: lengthBytes)
        }
        data.append(content)
        return data
    }

    static func integers(in der: Data) -> [Data]? {
        let bytes = [UInt8](der)
        guard bytes.count >= 2, bytes[0] == 0x30 else { return nil }
        var index = 1
        guard let length = decodeLength(bytes, &index),
              index + length == bytes.count else { return nil }
        let end = index + length
        var values: [Data] = []
        while index < end {
            guard bytes[index] == 0x02 else { return nil }
            index += 1
            guard let itemLength = decodeLength(bytes, &index),
                  index + itemLength <= end else { return nil }
            values.append(Data(bytes[index..<index + itemLength]))
            index += itemLength
        }
        return values
    }

    private static func decodeLength(_ bytes: [UInt8], _ index: inout Int) -> Int? {
        guard index < bytes.count else { return nil }
        let first = bytes[index]
        index += 1
        if first & 0x80 == 0 { return Int(first) }
        let count = Int(first & 0x7f)
        guard count > 0, count <= 4, index + count <= bytes.count else { return nil }
        var length = 0
        for _ in 0..<count {
            length = (length << 8) | Int(bytes[index])
            index += 1
        }
        return length
    }
}

/// Small unsigned big integer used only to compute the RSA CRT exponents.
private struct BigUInt {
    private(set) var limbs: [UInt32]

    init(bytes: Data) {
        var limbs: [UInt32] = []
        var accumulator: UInt32 = 0
        var shift: UInt32 = 0
        for byte in bytes.reversed() {
            accumulator |= UInt32(byte) << shift
            shift += 8
            if shift == 32 {
                limbs.append(accumulator)
                accumulator = 0
                shift = 0
            }
        }
        if shift > 0 { limbs.append(accumulator) }
        if limbs.isEmpty { limbs = [0] }
        while limbs.count > 1, limbs.last == 0 { limbs.removeLast() }
        self.limbs = limbs
    }

    static let one = BigUInt(bytes: Data([1]))

    var isZero: Bool { limbs.count == 1 && limbs[0] == 0 }

    func lessThan(_ other: BigUInt) -> Bool {
        if limbs.count != other.limbs.count { return limbs.count < other.limbs.count }
        for index in stride(from: limbs.count - 1, through: 0, by: -1) {
            if limbs[index] != other.limbs[index] {
                return limbs[index] < other.limbs[index]
            }
        }
        return false
    }

    mutating func subtract(_ other: BigUInt) {
        var borrow: Int64 = 0
        for index in limbs.indices {
            let rhs = index < other.limbs.count ? Int64(other.limbs[index]) : 0
            var value = Int64(limbs[index]) - rhs - borrow
            if value < 0 {
                value += Int64(UInt32.max) + 1
                borrow = 1
            } else {
                borrow = 0
            }
            limbs[index] = UInt32(value)
        }
        while limbs.count > 1, limbs.last == 0 { limbs.removeLast() }
    }

    mutating func shiftLeftOne(adding bit: UInt32) {
        var carry = bit & 1
        for index in limbs.indices {
            let next = limbs[index] >> 31
            limbs[index] = (limbs[index] << 1) | carry
            carry = next
        }
        if carry != 0 { limbs.append(carry) }
    }

    /// Bitwise long division. Only the remainder is needed, so this avoids a
    /// full quotient implementation.
    static func remainder(dividend: Data, divisor: BigUInt) -> BigUInt {
        var remainder = BigUInt(bytes: Data([0]))
        for byte in dividend {
            for bit in stride(from: 7, through: 0, by: -1) {
                remainder.shiftLeftOne(adding: UInt32((byte >> bit) & 1))
                if !remainder.lessThan(divisor) {
                    remainder.subtract(divisor)
                }
            }
        }
        return remainder
    }

    var bytes: Data {
        var output: [UInt8] = []
        for limb in limbs.reversed() {
            output.append(UInt8((limb >> 24) & 0xff))
            output.append(UInt8((limb >> 16) & 0xff))
            output.append(UInt8((limb >> 8) & 0xff))
            output.append(UInt8(limb & 0xff))
        }
        while output.count > 1, output.first == 0 { output.removeFirst() }
        return Data(output)
    }
}
