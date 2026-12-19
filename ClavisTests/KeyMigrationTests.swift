import XCTest
@testable import Clavis

final class KeyMigrationTests: XCTestCase {
    private func record(kind: KeyKind, blob: Data) -> KeyRecord {
        KeyRecord(name: "test", kind: kind, publicKeyBlob: blob, protection: .none)
    }

    private func ecdsaBlob(_ curve: ECDSACurve) -> Data {
        SSHKeyFormat.ecdsa(
            curve: curve,
            x963: Data([0x04]) + Data(repeating: 0x01, count: curve.x963Length - 1)
        )
    }

    private func rsaBlob(bits: Int) -> Data {
        var modulus = Data(repeating: 0x11, count: bits / 8)
        modulus[0] = 0x80
        return SSHKeyFormat.rsa(n: modulus, e: Data([0x01, 0x00, 0x01]))
    }

    func testCurrentAlgorithmsAreNotFlagged() {
        let p384 = record(kind: .softwareP384, blob: ecdsaBlob(.p384))
        let p521 = record(kind: .softwareP521, blob: ecdsaBlob(.p521))
        let mldsa = record(
            kind: .softwareMLDSA44Ed25519,
            blob: SSHKeyFormat.mldsa44Ed25519(publicKey: Data(repeating: 0x03, count: MLDSA44.combinedPublicKeyLength))
        )

        XCTAssertEqual(p384.migrationAdvice.level, .current)
        XCTAssertEqual(p521.migrationAdvice.level, .current)
        XCTAssertEqual(mldsa.migrationAdvice.level, .current)
        XCTAssertFalse(p384.migrationAdvice.level.needsAttention)
        XCTAssertFalse(p521.migrationAdvice.level.needsAttention)
        XCTAssertFalse(mldsa.migrationAdvice.level.needsAttention)
        XCTAssertEqual(mldsa.algorithm, .mldsa44Ed25519)
    }

    func testLegacyAlgorithmsAreRecommendedForMigration() {
        let ed25519 = record(
            kind: .softwareEd25519,
            blob: SSHKeyFormat.ed25519(publicKey: Data(repeating: 0x02, count: 32))
        )
        let p256 = record(kind: .softwareP256, blob: ecdsaBlob(.p256))
        let rsa2048 = record(kind: .softwareRSA, blob: rsaBlob(bits: 2048))

        for key in [ed25519, p256, rsa2048] {
            XCTAssertEqual(key.migrationAdvice.level, .recommended, key.kind.rawValue)
            XCTAssertTrue(key.migrationAdvice.level.needsAttention, key.kind.rawValue)
            XCTAssertFalse(key.migrationAdvice.reason.isEmpty)
            XCTAssertFalse(key.migrationAdvice.detail?.isEmpty ?? true)
        }
    }

    func testLargeRSAIsTransitional() {
        let rsa3072 = record(kind: .softwareRSA, blob: rsaBlob(bits: 3072))
        let rsa4096 = record(kind: .softwareRSA, blob: rsaBlob(bits: 4096))

        XCTAssertEqual(rsa3072.migrationAdvice.level, .transitional)
        XCTAssertEqual(rsa4096.migrationAdvice.level, .transitional)
        XCTAssertFalse(rsa3072.migrationAdvice.level.needsAttention)
        XCTAssertTrue(rsa3072.migrationAdvice.reason.contains("3072"))
    }

    func testHardwareKeysReportTheHardwareLimit() {
        let secureEnclave = record(kind: .secureEnclaveP256, blob: ecdsaBlob(.p256))
        var yubikey = record(kind: .yubikeyPIV, blob: ecdsaBlob(.p256))
        yubikey.pivSlot = "9A"
        var yubikeyP384 = record(kind: .yubikeyPIV, blob: ecdsaBlob(.p384))
        yubikeyP384.pivSlot = "9C"

        XCTAssertEqual(secureEnclave.migrationAdvice.level, .hardwareLimited)
        XCTAssertEqual(yubikey.migrationAdvice.level, .hardwareLimited)
        XCTAssertFalse(secureEnclave.migrationAdvice.level.needsAttention)
        XCTAssertFalse(yubikey.migrationAdvice.level.needsAttention)
        XCTAssertTrue(secureEnclave.migrationAdvice.detail?.contains("Keychain") ?? false)

        XCTAssertEqual(yubikey.algorithm, .ecdsaP256)
        XCTAssertEqual(yubikeyP384.algorithm, .ecdsaP384)
        XCTAssertEqual(yubikeyP384.migrationAdvice.level, .current)
    }

    func testRotationTargetsMapToConcreteAlgorithms() {
        XCTAssertEqual(KeyRotationTarget.p384.keyKind, .softwareP384)
        XCTAssertEqual(KeyRotationTarget.p521.keyKind, .softwareP521)
        XCTAssertEqual(KeyRotationTarget.mldsa44Ed25519.keyKind, .softwareMLDSA44Ed25519)
        XCTAssertNil(KeyRotationTarget.mldsa44Ed25519.rsaBits)
        XCTAssertNil(KeyRotationTarget.p384.rsaBits)
        XCTAssertNil(KeyRotationTarget.p521.rsaBits)
        XCTAssertEqual(KeyRotationTarget.rsa3072.rsaBits, 3072)
        XCTAssertEqual(KeyRotationTarget.rsa4096.rsaBits, 4096)
        XCTAssertEqual(KeyRotationTarget.rsa3072.keyKind, .softwareRSA)
        XCTAssertFalse(KeyRotationTarget.p384.detail.isEmpty)
    }
}
