import XCTest
import CryptoKit
@testable import Clavis

final class BackupCryptoTests: XCTestCase {
    func testPBKDF2KnownVector() throws {
        // RFC 7914 / common PBKDF2-HMAC-SHA256 test vector.
        let key = try PBKDF2.deriveKey(
            password: "password",
            salt: Data("salt".utf8),
            iterations: 1
        )
        let hex = key.withUnsafeBytes { Data($0) }.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    }

    func testPBKDF2SaltChangesKey() throws {
        let saltA = Data(repeating: 1, count: 16)
        let saltB = Data(repeating: 2, count: 16)
        let a = try PBKDF2.deriveKey(password: "correct horse battery staple", salt: saltA, iterations: 1000)
        let b = try PBKDF2.deriveKey(password: "correct horse battery staple", salt: saltB, iterations: 1000)
        XCTAssertNotEqual(Data(a.withUnsafeBytes { $0 }), Data(b.withUnsafeBytes { $0 }))
    }

    func testAESGCMEnvelopeRoundTrip() throws {
        let record = KeyRecord(
            name: "test",
            comment: "test@clavis",
            kind: .softwareEd25519,
            publicKeyBlob: Data(repeating: 3, count: 51),
            protection: .userPresence
        )
        let payload = BackupPayload(
            version: 1,
            exportedAt: Date(),
            app: "Clavis",
            keys: [BackupKey(record: record, seed: Data(repeating: 4, count: 32))]
        )
        let plaintext = try JSONEncoder.clavis.encode(payload)
        let salt = Data(repeating: 8, count: 16)
        let key = try PBKDF2.deriveKey(password: "a-long-passphrase", salt: salt, iterations: 1000)
        let sealed = try AES.GCM.seal(plaintext, using: key)
        let combined = try XCTUnwrap(sealed.combined)

        let box = try AES.GCM.SealedBox(combined: combined)
        let opened = try AES.GCM.open(box, using: key)
        let decoded = try JSONDecoder.clavis.decode(BackupPayload.self, from: opened)

        XCTAssertEqual(decoded.app, "Clavis")
        XCTAssertEqual(decoded.keys.count, 1)
        XCTAssertEqual(decoded.keys.first?.name, "test")
        XCTAssertEqual(decoded.keys.first?.seed, Data(repeating: 4, count: 32))
    }

    func testBackupKeyPreservesExportPermission() throws {
        let denied = KeyRecord(
            name: "denied",
            kind: .softwareEd25519,
            publicKeyBlob: Data(repeating: 1, count: 51),
            protection: .none,
            allowsExport: false
        )
        let encoded = try JSONEncoder.clavis.encode(BackupKey(record: denied, seed: nil))
        let decoded = try JSONDecoder.clavis.decode(BackupKey.self, from: encoded)
        XCTAssertEqual(decoded.allowsExport, false)
        XCTAssertFalse(decoded.resolvedAllowsExport)

        let legacy = KeyRecord(
            name: "legacy",
            kind: .softwareEd25519,
            publicKeyBlob: Data(repeating: 2, count: 51),
            protection: .none
        )
        let legacyEncoded = try JSONEncoder.clavis.encode(BackupKey(record: legacy, seed: nil))
        let legacyDecoded = try JSONDecoder.clavis.decode(BackupKey.self, from: legacyEncoded)
        XCTAssertNil(legacyDecoded.allowsExport)
        XCTAssertTrue(legacyDecoded.resolvedAllowsExport)
    }

    func testBackupFormatRejectsShortPassphrase() async throws {
        let store = KeyStore()
        let service = BackupService(
            keyStore: store,
            signer: SigningService.shared,
            audit: AuditLog()
        )
        do {
            _ = try await service.export(passphrase: "short")
            XCTFail("expected weak passphrase error")
        } catch let error as BackupError {
            guard case .weakPassphrase = error else {
                return XCTFail("unexpected error \(error)")
            }
        }
    }
}
