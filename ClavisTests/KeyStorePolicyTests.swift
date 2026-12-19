import XCTest
import CryptoKit
@testable import Clavis

final class KeyStorePolicyTests: XCTestCase {
    func testExplicitPolicyUpdatePersistsAcrossReload() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let record = KeyRecord(
            name: "Test",
            kind: .softwareEd25519,
            publicKeyBlob: Data([1, 2, 3]),
            protection: .none,
            accessPolicy: .ask,
            policyEditable: true
        )
        let file = KeyFile(version: 1, keys: [record])
        try JSONEncoder.clavis.encode(file).write(to: url)

        let store = KeyStore(storageURL: url)
        let changed = try await store.updatePolicy(id: record.id, policy: .allowUntilQuit)
        XCTAssertTrue(changed)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .allowUntilQuit)
        XCTAssertEqual(saved?.isPolicyEditable, true)
    }

    func testNewerKeyFileVersionIsNotLoadedOrOverwritten() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let original = Data("{\"version\":2,\"keys\":[]}".utf8)
        try original.write(to: url)

        let store = KeyStore(storageURL: url)
        let records = await store.all()
        XCTAssertTrue(records.isEmpty)
        do {
            _ = try await store.updatePolicy(id: UUID(), policy: .allowSilent)
            XCTFail("expected storage to fail closed for a newer version")
        } catch {
            XCTAssertEqual(error.localizedDescription, L10n.t("密钥列表文件无法读取，已停止写入以免覆盖原有内容。"))
        }
        XCTAssertEqual(try Data(contentsOf: url), original)
    }

    func testExportPermissionIsImmutableAndLegacyRecordsStayExportable() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let record = KeyRecord(
            name: "No export",
            kind: .softwareEd25519,
            publicKeyBlob: Data([5, 6, 7]),
            protection: .none,
            allowsExport: false
        )
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)

        let legacy = KeyRecord(
            name: "Legacy",
            kind: .softwareEd25519,
            publicKeyBlob: Data([8, 9]),
            protection: .none
        )
        XCTAssertTrue(legacy.resolvedAllowsExport)

        let store = KeyStore(storageURL: url)
        var update = record
        update.allowsExport = true
        try await store.update(update)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.allowsExport, false)
        XCTAssertEqual(saved?.canExportPrivateKeyNow, false)
    }

    func testReadOnlyPolicyCannotBeUpdated() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let record = KeyRecord(
            name: "Locked",
            kind: .softwareEd25519,
            publicKeyBlob: Data([9]),
            protection: .none,
            accessPolicy: .ask,
            policyEditable: false
        )
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)

        let store = KeyStore(storageURL: url)
        let changed = try await store.updatePolicy(id: record.id, policy: .allowSilent)
        XCTAssertFalse(changed)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .ask)
    }

    func testSettingsUpdatePersistsPolicyAndApprovalMode() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let record = KeyRecord(
            name: "Editable",
            kind: .softwareEd25519,
            publicKeyBlob: Data([4]),
            protection: .none,
            accessPolicy: .ask,
            approvalMode: .panelAndNotification,
            policyEditable: true
        )
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)

        let store = KeyStore(storageURL: url)
        let changed = try await store.updateSettings(
            id: record.id,
            policy: .allowUntilQuit,
            approvalMode: .notificationOnly
        )
        XCTAssertTrue(changed)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .allowUntilQuit)
        XCTAssertEqual(saved?.resolvedApprovalMode, .notificationOnly)
    }

    func testReadOnlyCannotUpdateApprovalMode() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let record = KeyRecord(
            name: "Locked",
            kind: .softwareEd25519,
            publicKeyBlob: Data([5]),
            protection: .none,
            accessPolicy: .ask,
            approvalMode: .panelAndNotification,
            policyEditable: false
        )
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)

        let store = KeyStore(storageURL: url)
        let changed = try await store.updateSettings(
            id: record.id,
            policy: .allowSilent,
            approvalMode: .notificationOnly
        )
        XCTAssertFalse(changed)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .ask)
        XCTAssertEqual(saved?.resolvedApprovalMode, .panelAndNotification)
    }

    func testConcurrentStoresDoNotOverwriteEachOther() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let first = KeyRecord(
            name: "First",
            kind: .softwareEd25519,
            publicKeyBlob: Data([11]),
            protection: .none,
            accessPolicy: .ask,
            policyEditable: true
        )
        let second = KeyRecord(
            name: "Second",
            kind: .softwareEd25519,
            publicKeyBlob: Data([12]),
            protection: .none,
            accessPolicy: .ask,
            policyEditable: true
        )
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [first, second])).write(to: url)

        // Simulates the UI and the daemon holding stale snapshots.
        let uiStore = KeyStore(storageURL: url)
        let daemonStore = KeyStore(storageURL: url)

        _ = try await uiStore.updatePolicy(id: first.id, policy: .allowUntilQuit)
        _ = try await daemonStore.updatePolicy(id: second.id, policy: .allowSilent)

        let reloaded = KeyStore(storageURL: url)
        let savedFirst = await reloaded.record(id: first.id)
        let savedSecond = await reloaded.record(id: second.id)
        XCTAssertEqual(savedFirst?.accessPolicy, .allowUntilQuit)
        XCTAssertEqual(savedSecond?.accessPolicy, .allowSilent)
    }

    func testCorruptedFileIsNeverOverwritten() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let damaged = Data("{ this is not json".utf8)
        try damaged.write(to: url)

        let store = KeyStore(storageURL: url)
        do {
            _ = try await store.updatePolicy(id: UUID(), policy: .allowSilent)
            XCTFail("A damaged keys.json must reject writes")
        } catch let error as KeyStoreError {
            guard case .storageUnreadable = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }

        XCTAssertEqual(try Data(contentsOf: url), damaged)
    }

    func testSaveFailureIsReported() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        // A regular file where a directory is needed makes the atomic write fail.
        let blocker = directory.appendingPathComponent("blocked")
        try Data([0]).write(to: blocker)
        let url = blocker.appendingPathComponent("keys.json")

        let store = KeyStore(storageURL: url)
        let record = KeyRecord(
            name: "Imported",
            kind: .softwareEd25519,
            publicKeyBlob: Data([13]),
            protection: .none
        )
        do {
            try await store.importRecords([record])
            XCTFail("Saving into a non-directory must fail")
        } catch let error as KeyStoreError {
            guard case .saveFailed = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testRestoringBackupHealsMetadataOnlySoftwareKey() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let privateKey = P256.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation
        let blob = SSHKeyFormat.ecdsa(curve: .p256, x963: privateKey.publicKey.x963Representation)
        let record = KeyRecord(
            name: "metadata-only",
            kind: .softwareP256,
            publicKeyBlob: blob,
            protection: .none,
            accessPolicy: .ask,
            allowsExport: false,
            needsReenrollment: true
        )
        let url = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)
        let store = KeyStore(storageURL: url)
        let backupID = UUID()
        let json = """
        {"id":"\(backupID.uuidString)","name":"metadata-only","comment":"","kind":"softwareP256","publicKeyBlob":"\(blob.base64EncodedString())","createdAt":"2026-01-01T00:00:00Z","protection":"none","accessPolicy":"ask","allowsExport":true,"isListedInAgent":true,"seed":"\(seed.base64EncodedString())"}
        """
        let key = try JSONDecoder.clavis.decode(BackupKey.self, from: Data(json.utf8))
        defer { try? KeychainService.deleteSoftwareKey(id: record.id) }

        let result = try await store.addRestoredKey(key)
        guard case .imported(let needsReenrollment) = result else {
            return XCTFail("Expected the missing private key to be restored")
        }
        XCTAssertFalse(needsReenrollment)
        let maybeRestored = await store.record(id: record.id)
        let restored = try XCTUnwrap(maybeRestored)
        XCTAssertFalse(restored.needsReenrollment)
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: record.id, context: nil), seed)
    }

    func testImportingPrivateKeyHealsMetadataOnlyRecord() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let privateKey = P256.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation
        let blob = SSHKeyFormat.ecdsa(curve: .p256, x963: privateKey.publicKey.x963Representation)
        let record = KeyRecord(
            name: "metadata-only",
            kind: .softwareP256,
            publicKeyBlob: blob,
            protection: .none,
            accessPolicy: .ask,
            needsReenrollment: true
        )
        let url = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: url)
        let store = KeyStore(storageURL: url)
        defer { try? KeychainService.deleteSoftwareKey(id: record.id) }

        let imported = ImportedPrivateKey(
            kind: .softwareP256,
            secret: SecureBytes(seed),
            publicKeyBlob: blob,
            comment: "imported",
            suggestedName: "imported"
        )
        let healed = try await store.addImportedKey(
            imported,
            name: "healed",
            protection: .userPresence
        )
        XCTAssertEqual(healed.id, record.id)
        XCTAssertFalse(healed.needsReenrollment)
        XCTAssertEqual(healed.protection, .userPresence)
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: record.id, context: nil), seed)
    }

    func testRestoreRollsBackKeychainItemWhenSaveFails() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let blocker = directory.appendingPathComponent("blocked")
        try Data([0]).write(to: blocker)
        let url = blocker.appendingPathComponent("keys.json")
        let store = KeyStore(storageURL: url)

        let privateKey = P256.Signing.PrivateKey()
        let seed = privateKey.rawRepresentation
        let blob = SSHKeyFormat.ecdsa(curve: .p256, x963: privateKey.publicKey.x963Representation)
        let fixedID = UUID()
        defer { try? KeychainService.deleteSoftwareKey(id: fixedID) }
        let json = """
        {"id":"\(fixedID.uuidString)","name":"rollback","comment":"","kind":"softwareP256","publicKeyBlob":"\(blob.base64EncodedString())","createdAt":"2026-01-01T00:00:00Z","protection":"none","accessPolicy":"ask","allowsExport":true,"isListedInAgent":true,"seed":"\(seed.base64EncodedString())"}
        """
        let key = try JSONDecoder.clavis.decode(BackupKey.self, from: Data(json.utf8))
        do {
            _ = try await store.addRestoredKey(key)
            XCTFail("Saving into a non-directory must fail")
        } catch let error as KeyStoreError {
            guard case .saveFailed = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
        XCTAssertFalse(KeychainService.softwareKeyExists(id: fixedID))
    }

    func testRestoredSecureEnclaveRecordNormalizesNoneProtection() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let store = KeyStore(storageURL: url)
        let blob = SSHKeyFormat.ecdsa(
            curve: .p256,
            x963: Data([0x04]) + Data(repeating: 0x05, count: 64)
        )
        let id = UUID()
        let json = """
        {"id":"\(id.uuidString)","name":"se","comment":"","kind":"secureEnclaveP256","publicKeyBlob":"\(blob.base64EncodedString())","createdAt":"2026-01-01T00:00:00Z","protection":"none","accessPolicy":"ask","isListedInAgent":true}
        """
        let key = try JSONDecoder.clavis.decode(BackupKey.self, from: Data(json.utf8))
        let result = try await store.addRestoredKey(key)
        guard case .imported(let needsReenrollment) = result else {
            return XCTFail("Expected the metadata-only SE record to be imported")
        }
        XCTAssertTrue(needsReenrollment)
        let maybeSaved = await store.record(id: id)
        let saved = try XCTUnwrap(maybeSaved)
        XCTAssertEqual(saved.protection, .userPresence)
    }

    func testRestoredRSARecordOutsideSupportedRangeIsRejected() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisKeyStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = directory.appendingPathComponent("keys.json")
        let store = KeyStore(storageURL: url)
        let modulus = Data([0x80]) + Data(repeating: 0, count: 127)
        let blob = SSHKeyFormat.rsa(n: modulus, e: Data([1, 0, 1]))
        let json = """
        {"id":"\(UUID().uuidString)","name":"weak","comment":"","kind":"softwareRSA","publicKeyBlob":"\(blob.base64EncodedString())","createdAt":"2026-01-01T00:00:00Z","protection":"none","accessPolicy":"ask","isListedInAgent":true}
        """
        let key = try JSONDecoder.clavis.decode(BackupKey.self, from: Data(json.utf8))
        do {
            _ = try await store.addRestoredKey(key)
            XCTFail("A 1024-bit RSA backup key must be rejected")
        } catch let error as KeychainError {
            guard case .invalidImportedKey = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
        let records = await store.all()
        XCTAssertTrue(records.isEmpty)
    }

    func testOldRecordWithoutPolicyEditableDefaultsToReadOnly() throws {
        let record = KeyRecord(
            name: "Old",
            kind: .softwareEd25519,
            publicKeyBlob: Data([7]),
            protection: .none,
            accessPolicy: .allowSession,
            policyEditable: true
        )
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder.clavis.encode(record)) as? [String: Any]
        )
        object.removeValue(forKey: "policyEditable")
        let oldJSON = try JSONSerialization.data(withJSONObject: object)
        let decoded = try JSONDecoder.clavis.decode(KeyRecord.self, from: oldJSON)
        XCTAssertEqual(decoded.accessPolicy, .allowSession)
        XCTAssertFalse(decoded.isPolicyEditable)
        XCTAssertEqual(decoded.resolvedApprovalMode, .panelAndNotification)
    }
}
