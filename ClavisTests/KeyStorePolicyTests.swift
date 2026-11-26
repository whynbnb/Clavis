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
            accessPolicy: .ask
        )
        let file = KeyFile(version: 1, keys: [record])
        try JSONEncoder.clavis.encode(file).write(to: url)

        let store = KeyStore(storageURL: url)
        await store.updatePolicy(id: record.id, policy: .allowUntilQuit)

        let reloaded = KeyStore(storageURL: url)
        let saved = await reloaded.record(id: record.id)
        XCTAssertEqual(saved?.accessPolicy, .allowUntilQuit)
    }
}
