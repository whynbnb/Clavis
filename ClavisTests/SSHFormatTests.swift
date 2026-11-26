import XCTest
import CryptoKit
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

    func testAuthorizedKeysLine() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let blob = SSHKeyFormat.ed25519(publicKey: privateKey.publicKey.rawRepresentation)
        let line = SSHKeyFormat.authorizedKeysLine(keyBlob: blob, comment: "tom@test")
        XCTAssertEqual(line, "ssh-ed25519 \(blob.base64EncodedString()) tom@test")
        XCTAssertEqual(SSHKeyFormat.authorizedKeysLine(keyBlob: blob, comment: "  "),
                       "ssh-ed25519 \(blob.base64EncodedString())")
    }

    private static func normalizedScalar(_ data: Data) throws -> Data {
        var value = data
        while value.count > 32, value.first == 0 { value.removeFirst() }
        guard value.count <= 32 else { throw SSHWireError.stringTooLarge }
        if value.count < 32 {
            value = Data(repeating: 0, count: 32 - value.count) + value
        }
        return value
    }
}
