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

    func testNestedTemplateParsingKeepsChildren() {
        let signature = Data(repeating: 0x11, count: 64)
        let template = TLV.encode(tag: 0x7C, value: TLV.encode(tag: 0x82, value: signature))
        let nodes = TLV.parse(template)
        let templateNode = nodes.first
        XCTAssertEqual(templateNode?.tag, 0x7C)
        XCTAssertEqual(templateNode?.children.first?.value, signature)
    }
}
