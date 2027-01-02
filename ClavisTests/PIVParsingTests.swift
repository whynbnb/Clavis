import XCTest
@testable import Clavis

final class PIVParsingTests: XCTestCase {
    func testFindsSignatureInsideResponseTemplate() throws {
        let signature = Data(repeating: 0xAB, count: 64)
        let inner = TLV.encode(tag: 0x82, value: signature)
        let response = TLV.encode(tag: 0x7C, value: inner)

        let nodes = TLV.parse(response)
        XCTAssertEqual(nodes.find(tag: 0x82)?.value, signature)
    }

    func testMissingSignatureTagDoesNotFallBackToWholeResponse() {
        let response = TLV.encode(tag: 0x7C, value: TLV.encode(tag: 0x81, value: Data([1, 2, 3])))
        let nodes = TLV.parse(response)
        XCTAssertNil(nodes.find(tag: 0x82))
    }

    func testDeeplyNestedTLVIsBounded() {
        var data = Data([0x5A])
        for _ in 0..<100 {
            data = TLV.encode(tag: 0x7C, value: data)
        }
        let nodes = TLV.parse(data)
        XCTAssertEqual(nodes.count, 1)
    }

    func testNestedTemplateParsingKeepsChildren() {
        let signature = Data(repeating: 0x11, count: 64)
        let template = TLV.encode(tag: 0x7C, value: TLV.encode(tag: 0x82, value: signature))
        let nodes = TLV.parse(template)
        let templateNode = nodes.first
        XCTAssertEqual(templateNode?.tag, 0x7C)
        XCTAssertEqual(templateNode?.children.first?.value, signature)
    }

    func testPIVSlotIDsDistinguishDifferentKeysInSameSlot() {
        let p256Blob = SSHKeyFormat.ecdsa(
            curve: .p256,
            x963: Data([0x04]) + Data(repeating: 0x01, count: 64)
        )
        let p384Blob = SSHKeyFormat.ecdsa(
            curve: .p384,
            x963: Data([0x04]) + Data(repeating: 0x02, count: 96)
        )
        let first = PIVSlotInfo(slot: "9A", publicKeyBlob: p256Blob, label: "PIV")
        let second = PIVSlotInfo(slot: "9A", publicKeyBlob: p384Blob, label: "PIV")
        XCTAssertNotEqual(first.id, second.id)
    }

    func testAddsPIVKeysForAllSupportedCurves() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisPIVStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let store = KeyStore(storageURL: directory.appendingPathComponent("keys.json"))
        for curve in [ECDSACurve.p256, .p384, .p521] {
            let blob = SSHKeyFormat.ecdsa(
                curve: curve,
                x963: Data([0x04]) + Data(repeating: 0x03, count: curve.coordinateLength * 2)
            )
            let record = try await store.addPIVKey(
                name: curve.algorithm.displayName,
                comment: "",
                slot: "9A",
                publicKeyBlob: blob
            )
            XCTAssertEqual(record.kind, .yubikeyPIV)
            XCTAssertEqual(record.algorithm, curve.algorithm)
        }
        let records = await store.all()
        XCTAssertEqual(records.count, 3)

        let rsaBlob = SSHKeyFormat.rsa(
            n: Data([0x80]) + Data(repeating: 0, count: 255),
            e: Data([1, 0, 1])
        )
        do {
            _ = try await store.addPIVKey(
                name: "rsa",
                comment: "",
                slot: "9A",
                publicKeyBlob: rsaBlob
            )
            XCTFail("RSA blobs must not be accepted as PIV keys")
        } catch let error as KeychainError {
            guard case .invalidImportedKey = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
    }

    func testPIVPublicKeyPointsMapToCurves() throws {
        for curve in [ECDSACurve.p256, .p384, .p521] {
            let point = Data([0x04]) + Data(repeating: 0x03, count: curve.coordinateLength * 2)
            let blob = try PIVService.publicKeyBlob(fromPoint: point)
            XCTAssertEqual(SSHKeyFormat.algorithm(of: blob), curve.algorithm)
        }

        XCTAssertThrowsError(
            try PIVService.publicKeyBlob(fromPoint: Data([0x04]) + Data(repeating: 0, count: 63))
        )
        XCTAssertThrowsError(
            try PIVService.publicKeyBlob(fromPoint: Data([0x02]) + Data(repeating: 0, count: 64))
        )
    }
}
