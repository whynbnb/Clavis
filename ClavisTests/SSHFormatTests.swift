import XCTest
import CryptoKit
import Security
@testable import Clavis

final class SSHFormatTests: XCTestCase {
    func testWriterReaderRoundTrip() throws {
        var writer = SSHWriter()
        writer.write(byte: 0x42)
        writer.write(uint32: 0x01020304)
        writer.write(string: "clavis")
        writer.write(mpint: Data([0x00, 0x80, 0x01]))

        var reader = SSHReader(writer.data)
        XCTAssertEqual(try reader.readByte(), 0x42)
        XCTAssertEqual(try reader.readUInt32(), 0x01020304)
        XCTAssertEqual(try reader.readStringUTF8(), "clavis")
        XCTAssertEqual(try reader.readString(), Data([0x00, 0x80, 0x01]))
        XCTAssertTrue(reader.remaining == 0)
    }

    func testMpintAddsSignPadding() {
        var writer = SSHWriter()
        writer.write(mpint: Data([0x80, 0x00]))
        XCTAssertEqual(writer.data, Data([0x00, 0x00, 0x00, 0x03, 0x00, 0x80, 0x00]))
    }

    func testEd25519BlobAndFingerprint() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let blob = SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)

        var reader = SSHReader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ssh-ed25519")
        XCTAssertEqual(try reader.readString(), privateKey.publicKey.rawRepresentation)
        XCTAssertTrue(reader.remaining == 0)

        let digest = SHA256.hash(data: blob)
        let expected = "SHA256:" + Data(digest).base64EncodedString()
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
        XCTAssertEqual(SSHKeyFormat.fingerprint(blob), expected)
        XCTAssertEqual(SSHKeyFormat.signatureAlgorithm(for: blob), .ed25519)
    }

    func testEd25519SignatureVerification() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let message = Data("clavis ssh agent".utf8)
        let raw = try privateKey.signature(for: message)
        let blob = SSHKeyFormat.ed25519Signature(raw)

        var reader = SSHReader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ssh-ed25519")
        let signature = try reader.readString()
        XCTAssertTrue(reader.remaining == 0)
        XCTAssertEqual(signature, raw)
        XCTAssertTrue(privateKey.publicKey.isValidSignature(signature, for: message))
    }

    func testP256SignatureConversionVerifies() throws {
        let privateKey = P256.Signing.PrivateKey()
        let message = Data("clavis p256".utf8)
        let signature = try privateKey.signature(for: message)
        let blob = try SSHKeyFormat.ecdsaP256Signature(raw: signature.rawRepresentation)

        var reader = SSHReader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ecdsa-sha2-nistp256")
        let inner = try reader.readString()
        XCTAssertTrue(reader.remaining == 0)

        var innerReader = SSHReader(inner)
        let r = try Self.normalizedScalar(innerReader.readString())
        let s = try Self.normalizedScalar(innerReader.readString())
        XCTAssertTrue(innerReader.remaining == 0)

        let reconstructed = try P256.Signing.ECDSASignature(rawRepresentation: r + s)
        XCTAssertTrue(privateKey.publicKey.isValidSignature(reconstructed, for: message))
    }

    func testP384AndP521SignatureConversionVerifies() throws {
        let message = Data("clavis p384/p521".utf8)

        let p384Key = P384.Signing.PrivateKey()
        let p384 = try p384Key.signature(for: message)
        let p384Blob = try SSHKeyFormat.ecdsaSignature(raw: p384.rawRepresentation, curve: .p384)
        var p384Reader = SSHReader(p384Blob)
        XCTAssertEqual(try p384Reader.readStringUTF8(), "ecdsa-sha2-nistp384")
        let p384Inner = try p384Reader.readString()
        var p384InnerReader = SSHReader(p384Inner)
        let r384 = try Self.normalizedScalar(try p384InnerReader.readString(), length: 48)
        let s384 = try Self.normalizedScalar(try p384InnerReader.readString(), length: 48)
        let p384Reconstructed = try P384.Signing.ECDSASignature(rawRepresentation: r384 + s384)
        XCTAssertTrue(p384Key.publicKey.isValidSignature(p384Reconstructed, for: message))

        let p521Key = P521.Signing.PrivateKey()
        let p521 = try p521Key.signature(for: message)
        let p521Blob = try SSHKeyFormat.ecdsaSignature(raw: p521.rawRepresentation, curve: .p521)
        var p521Reader = SSHReader(p521Blob)
        XCTAssertEqual(try p521Reader.readStringUTF8(), "ecdsa-sha2-nistp521")
        let p521Inner = try p521Reader.readString()
        var p521InnerReader = SSHReader(p521Inner)
        let r521 = try Self.normalizedScalar(try p521InnerReader.readString(), length: 66)
        let s521 = try Self.normalizedScalar(try p521InnerReader.readString(), length: 66)
        let p521Reconstructed = try P521.Signing.ECDSASignature(rawRepresentation: r521 + s521)
        XCTAssertTrue(p521Key.publicKey.isValidSignature(p521Reconstructed, for: message))
    }

    func testSoftwareP384SigningProducesVerifiableSignature() async throws {
        let id = UUID()
        defer { try? KeychainService.deleteSoftwareKey(id: id) }
        let privateKey = P384.Signing.PrivateKey()
        try KeychainService.storeSoftwareKey(
            id: id,
            seed: privateKey.rawRepresentation,
            protection: .none
        )
        let record = KeyRecord(
            id: id,
            name: "p384-test",
            kind: .softwareP384,
            publicKeyBlob: SSHKeyFormat.ecdsa(
                curve: .p384,
                x963: privateKey.publicKey.x963Representation
            ),
            protection: .none
        )
        let message = Data("clavis p384 agent".utf8)
        let blob = try await SigningService.shared.sign(
            record: record,
            data: message,
            clientKey: "test",
            pin: nil
        )
        var reader = SSHReader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "ecdsa-sha2-nistp384")
        let inner = try reader.readString()
        var innerReader = SSHReader(inner)
        let r = try Self.normalizedScalar(try innerReader.readString(), length: 48)
        let s = try Self.normalizedScalar(try innerReader.readString(), length: 48)
        let signature = try P384.Signing.ECDSASignature(rawRepresentation: r + s)
        XCTAssertTrue(privateKey.publicKey.isValidSignature(signature, for: message))
    }

    func testECDSAP256IfValidWrapsRawX963Point() throws {
        let privateKey = P256.Signing.PrivateKey()
        let x963 = privateKey.publicKey.x963Representation
        XCTAssertEqual(
            SSHKeyFormat.ecdsaP256IfValid(x963: x963),
            SSHKeyFormat.ecdsaP256(x963: x963)
        )
        XCTAssertNil(SSHKeyFormat.ecdsaP256IfValid(x963: Data([0x04]) + Data(repeating: 0, count: 63)))
        XCTAssertNil(SSHKeyFormat.ecdsaP256IfValid(x963: Data([0x02]) + Data(repeating: 0, count: 64)))
    }

    func testECDSASignatureVerificationHelperCoversAllCurves() throws {
        let message = Data("clavis piv signature".utf8)

        let p256 = P256.Signing.PrivateKey()
        let p256Signature = try p256.signature(for: message)
        let p256Blob = SSHKeyFormat.ecdsa(curve: .p256, x963: p256.publicKey.x963Representation)
        XCTAssertTrue(SSHKeyFormat.verifyECDSASignature(
            publicKeyBlob: p256Blob,
            curve: .p256,
            rawSignature: p256Signature.rawRepresentation,
            message: message
        ))
        XCTAssertEqual(
            try SSHKeyFormat.ecdsaRawSignature(der: p256Signature.derRepresentation, curve: .p256),
            p256Signature.rawRepresentation
        )

        let p384 = P384.Signing.PrivateKey()
        let p384Signature = try p384.signature(for: message)
        let p384Blob = SSHKeyFormat.ecdsa(curve: .p384, x963: p384.publicKey.x963Representation)
        XCTAssertTrue(SSHKeyFormat.verifyECDSASignature(
            publicKeyBlob: p384Blob,
            curve: .p384,
            rawSignature: p384Signature.rawRepresentation,
            message: message
        ))
        XCTAssertEqual(
            try SSHKeyFormat.ecdsaRawSignature(der: p384Signature.derRepresentation, curve: .p384),
            p384Signature.rawRepresentation
        )

        let p521 = P521.Signing.PrivateKey()
        let p521Signature = try p521.signature(for: message)
        let p521Blob = SSHKeyFormat.ecdsa(curve: .p521, x963: p521.publicKey.x963Representation)
        XCTAssertTrue(SSHKeyFormat.verifyECDSASignature(
            publicKeyBlob: p521Blob,
            curve: .p521,
            rawSignature: p521Signature.rawRepresentation,
            message: message
        ))
        XCTAssertEqual(
            try SSHKeyFormat.ecdsaRawSignature(der: p521Signature.derRepresentation, curve: .p521),
            p521Signature.rawRepresentation
        )
        XCTAssertFalse(SSHKeyFormat.verifyECDSASignature(
            publicKeyBlob: p521Blob,
            curve: .p521,
            rawSignature: p521Signature.rawRepresentation,
            message: Data("different".utf8)
        ))
    }

    func testSoftwareRSASigningUsesRequestedSHA2Algorithm() async throws {
        let id = UUID()
        defer { try? KeychainService.deleteSoftwareKey(id: id) }
        let der = try KeychainService.generateRSAKey(bits: 2048)
        try KeychainService.storeSoftwareKey(id: id, seed: der, protection: .none)
        let privateKey = try KeychainService.rsaPrivateKey(fromPKCS1: der)
        let record = KeyRecord(
            id: id,
            name: "rsa-test",
            kind: .softwareRSA,
            publicKeyBlob: try XCTUnwrap(KeychainService.rsaPublicKeyBlob(from: privateKey)),
            protection: .none
        )
        let message = Data("clavis rsa agent".utf8)
        let blob = try await SigningService.shared.sign(
            record: record,
            data: message,
            clientKey: "test",
            pin: nil,
            flags: SigningService.rsaSHA2_512Flag
        )
        var reader = SSHReader(blob)
        XCTAssertEqual(try reader.readStringUTF8(), "rsa-sha2-512")
        let raw = try reader.readString()
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(privateKey))
        XCTAssertTrue(SecKeyVerifySignature(
            publicKey,
            .rsaSignatureMessagePKCS1v15SHA512,
            message as CFData,
            raw as CFData,
            nil
        ))
    }

    func testRSAFlagsChooseSHA2Algorithms() {
        XCTAssertEqual(SigningService.rsaSignatureAlgorithm(flags: 0).name, "ssh-rsa")
        XCTAssertEqual(
            SigningService.rsaSignatureAlgorithm(flags: SigningService.rsaSHA2_256Flag).name,
            "rsa-sha2-256"
        )
        XCTAssertEqual(
            SigningService.rsaSignatureAlgorithm(flags: SigningService.rsaSHA2_512Flag).name,
            "rsa-sha2-512"
        )
        XCTAssertEqual(
            SigningService.rsaSignatureAlgorithm(
                flags: SigningService.rsaSHA2_256Flag | SigningService.rsaSHA2_512Flag
            ).name,
            "rsa-sha2-512"
        )
    }

    func testAuthorizedKeysLine() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let blob = SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        let line = SSHKeyFormat.authorizedKeysLine(keyBlob: blob, comment: "tom@test")
        XCTAssertEqual(line, "ssh-ed25519 \(blob.base64EncodedString()) tom@test")
        XCTAssertEqual(SSHKeyFormat.authorizedKeysLine(keyBlob: blob, comment: "  "),
                       "ssh-ed25519 \(blob.base64EncodedString())")
        let injected = SSHKeyFormat.authorizedKeysLine(
            keyBlob: blob,
            comment: "safe\nssh-ed25519 AAAA attacker@host"
        )
        XCTAssertFalse(injected.contains("\n"))
        XCTAssertFalse(injected.contains("\r"))
        XCTAssertTrue(injected.hasPrefix("ssh-ed25519 \(blob.base64EncodedString()) safe ssh-ed25519"))
    }

    private static func normalizedScalar(_ data: Data, length: Int = 32) throws -> Data {
        var value = data
        while value.count > length, value.first == 0 { value.removeFirst() }
        guard value.count <= length else { throw SSHWireError.stringTooLarge }
        if value.count < length {
            value = Data(repeating: 0, count: length - value.count) + value
        }
        return value
    }
}
