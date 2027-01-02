import XCTest
import CryptoKit
@testable import Clavis

final class BackupRoundTripTests: XCTestCase {
    private var directory: URL!
    private var storeA: KeyStore!
    private var storeB: KeyStore!
    private var audit: AuditLog!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisBackupRoundTrip-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        storeA = KeyStore(storageURL: directory.appendingPathComponent("a.json"))
        storeB = KeyStore(storageURL: directory.appendingPathComponent("b.json"))
        audit = AuditLog(storageURL: directory.appendingPathComponent("audit.jsonl"))
    }

    override func tearDown() async throws {
        for store in [storeA, storeB].compactMap({ $0 }) {
            for record in await store.all() {
                try? await store.delete(id: record.id)
            }
        }
        if let directory {
            try? FileManager.default.removeItem(at: directory)
        }
        storeA = nil
        storeB = nil
        audit = nil
        directory = nil
    }

    func testRestoresExportableKeyWithoutPrivateMaterialAsMetadata() async throws {
        let source = KeyRecord(
            name: "missing-seed",
            comment: "metadata-only",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(
                publicKey: Data(repeating: 0x5A, count: 32)
            ),
            protection: .userPresence,
            accessPolicy: .ask,
            approvalMode: .panelOnly,
            policyEditable: false,
            allowsExport: true,
            needsReenrollment: true
        )
        let key = BackupKey(record: source, seed: nil)
        let result = try await storeB.addRestoredKey(key)
        guard case .imported(let needsReenrollment) = result else {
            return XCTFail("expected restored metadata record")
        }
        XCTAssertTrue(needsReenrollment)
        let fetched = await storeB.record(id: source.id)
        let restored = try XCTUnwrap(fetched)
        XCTAssertTrue(restored.needsReenrollment)
        XCTAssertEqual(restored.publicKeyBlob, source.publicKeyBlob)
    }

    func testEncryptedBackupRoundTripPreservesKeysAndPolicies() async throws {
        let passphrase = "correct horse battery staple"
        let ed25519 = try await storeA.addSoftwareEd25519Key(
            name: "backup-ed25519",
            comment: "round-trip-ed",
            protection: .none,
            accessPolicy: .allowSession,
            approvalMode: .panelOnly,
            policyEditable: false,
            allowsExport: true
        )
        let p384 = try await storeA.addSoftwareECDSAKey(
            curve: .p384,
            name: "backup-p384",
            comment: "round-trip-p384",
            protection: .none,
            accessPolicy: .ask,
            approvalMode: .notificationOnly,
            policyEditable: true,
            allowsExport: true
        )
        let p256 = try await storeA.addSoftwareECDSAKey(
            curve: .p256,
            name: "backup-p256-metadata",
            comment: "round-trip-p256",
            protection: .none,
            accessPolicy: .allowUntilQuit,
            approvalMode: .panelOnly,
            policyEditable: false,
            allowsExport: false
        )
        let rsa = try await storeA.addSoftwareRSAKey(
            bits: 2048,
            name: "backup-rsa",
            comment: "round-trip-rsa",
            protection: .none,
            accessPolicy: .ask,
            approvalMode: .panelOnly,
            policyEditable: false,
            allowsExport: true
        )
        let pivBlob = SSHKeyFormat.ecdsa(
            curve: .p256,
            x963: Data([0x04]) + Data(repeating: 0x02, count: 64)
        )
        let piv = try await storeA.addPIVKey(
            name: "backup-piv",
            comment: "round-trip-piv",
            slot: "9A",
            publicKeyBlob: pivBlob,
            accessPolicy: .ask,
            approvalMode: .panelOnly,
            policyEditable: false
        )

        let sourceKeys = await storeA.all()
        XCTAssertEqual(sourceKeys.count, 5)

        let exporter = BackupService(
            keyStore: storeA,
            signer: SigningService.shared,
            audit: audit
        )
        let backup = try await exporter.export(passphrase: passphrase)
        XCTAssertFalse(backup.isEmpty)

        // A wrong passphrase must fail before touching the destination store.
        do {
            _ = try await ImportProbe.importBackup(
                backup,
                passphrase: "definitely-the-wrong-passphrase",
                store: storeB,
                audit: audit
            )
            XCTFail("Expected the wrong passphrase to be rejected")
        } catch {
            XCTAssertEqual(
                error.localizedDescription,
                BackupError.corruptPayload.localizedDescription
            )
        }
        let destinationKeys = await storeB.all()
        XCTAssertEqual(destinationKeys.count, 0)

        // Simulate moving to a new Mac: remove the source keys and their
        // Keychain items before restoring, so the backup must carry the
        // private material itself rather than reading it from the old items.
        for record in await storeA.all() {
            try await storeA.delete(id: record.id)
        }
        for record in await storeB.all() {
            try? await storeB.delete(id: record.id)
        }
        let remainingSource = await storeA.all()
        let remainingDestination = await storeB.all()
        XCTAssertEqual(remainingSource.count, 0)
        XCTAssertEqual(remainingDestination.count, 0)

        let summary = try await ImportProbe.importBackup(
            backup,
            passphrase: passphrase,
            store: storeB,
            audit: audit
        )
        XCTAssertEqual(summary.failures.count, 0, summary.failures.joined(separator: "\n"))
        XCTAssertEqual(summary.imported, 5)
        XCTAssertEqual(summary.skipped, 0)
        XCTAssertEqual(summary.needsReenrollment, 1)

        let restored = await storeB.all()
        let restoredEd = try XCTUnwrap(restored.first { $0.name == "backup-ed25519" })
        let restoredP384 = try XCTUnwrap(restored.first { $0.name == "backup-p384" })
        let restoredP256 = try XCTUnwrap(restored.first { $0.name == "backup-p256-metadata" })
        let restoredRSA = try XCTUnwrap(restored.first { $0.name == "backup-rsa" })
        let restoredPIV = try XCTUnwrap(restored.first { $0.name == "backup-piv" })

        XCTAssertEqual(restoredEd.publicKeyBlob, ed25519.publicKeyBlob)
        XCTAssertEqual(restoredEd.accessPolicy, .allowSession)
        XCTAssertEqual(restoredEd.resolvedApprovalMode, .panelOnly)
        XCTAssertFalse(restoredEd.isPolicyEditable)
        XCTAssertTrue(restoredEd.canExportPrivateKeyNow)

        XCTAssertEqual(restoredP384.publicKeyBlob, p384.publicKeyBlob)
        XCTAssertTrue(restoredP384.isPolicyEditable)
        XCTAssertEqual(restoredP384.resolvedApprovalMode, .notificationOnly)
        XCTAssertTrue(restoredP384.canExportPrivateKeyNow)

        // The key was created without export permission, so only metadata is
        // in the backup and the restored record needs re-enrollment.
        XCTAssertEqual(restoredP256.publicKeyBlob, p256.publicKeyBlob)
        XCTAssertFalse(restoredP256.resolvedAllowsExport)
        XCTAssertFalse(restoredP256.canExportPrivateKeyNow)
        XCTAssertTrue(restoredP256.needsReenrollment)
        XCTAssertFalse(KeychainService.softwareKeyExists(id: restoredP256.id))

        XCTAssertEqual(restoredRSA.publicKeyBlob, rsa.publicKeyBlob)
        XCTAssertEqual(SSHKeyFormat.rsaModulusBits(restoredRSA.publicKeyBlob), 2048)
        XCTAssertTrue(restoredRSA.canExportPrivateKeyNow)

        XCTAssertEqual(restoredPIV.publicKeyBlob, piv.publicKeyBlob)
        XCTAssertEqual(restoredPIV.pivSlot, "9A")
        XCTAssertFalse(restoredPIV.needsReenrollment)

        // The restored private key must actually sign, not just exist.
        let message = Data("backup round trip".utf8)
        let response = try await SigningService.shared.sign(
            record: restoredEd,
            data: message,
            clientKey: "backup-test",
            pin: nil
        )
        var signatureReader = SSHReader(response)
        XCTAssertEqual(try signatureReader.readStringUTF8(), "ssh-ed25519")
        let rawSignature = try signatureReader.readString()
        var publicReader = SSHReader(restoredEd.publicKeyBlob)
        _ = try publicReader.readStringUTF8()
        let publicKeyBytes = try publicReader.readString()
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes)
        XCTAssertTrue(publicKey.isValidSignature(rawSignature, for: message))

        let pem = try await SigningService.shared.exportOpenSSHPrivateKey(
            record: restoredEd,
            reason: "round-trip test"
        )
        let parsed = try OpenSSHKeyParser.parse(pem: pem)
        XCTAssertEqual(parsed.publicKeyBlob, restoredEd.publicKeyBlob)
        XCTAssertEqual(parsed.comment, restoredEd.comment)

        // Importing the same file again must be idempotent.
        let duplicate = try await ImportProbe.importBackup(
            backup,
            passphrase: passphrase,
            store: storeB,
            audit: audit
        )
        XCTAssertEqual(duplicate.imported, 0)
        XCTAssertEqual(duplicate.skipped, 5)
        XCTAssertEqual(duplicate.failures.count, 0)
    }
}

/// Small wrapper so the test can construct a `BackupService` for either store
/// without keeping a second service instance alive across both imports.
private enum ImportProbe {
    static func importBackup(
        _ data: Data,
        passphrase: String,
        store: KeyStore,
        audit: AuditLog
    ) async throws -> BackupImportSummary {
        let service = BackupService(
            keyStore: store,
            signer: SigningService.shared,
            audit: audit
        )
        return try await service.importBackup(data: data, passphrase: passphrase)
    }
}
