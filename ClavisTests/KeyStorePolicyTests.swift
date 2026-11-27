import XCTest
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
        let changed = await store.updatePolicy(id: record.id, policy: .allowUntilQuit)
        XCTAssertTrue(changed)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .allowUntilQuit)
        XCTAssertEqual(saved?.isPolicyEditable, true)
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
        let changed = await store.updatePolicy(id: record.id, policy: .allowSilent)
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
        let changed = await store.updateSettings(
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
        let changed = await store.updateSettings(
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
