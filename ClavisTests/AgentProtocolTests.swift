import XCTest
import CryptoKit
@testable import Clavis

final class AgentProtocolTests: XCTestCase {
    func testParsesSignRequest() throws {
        let keyBlob = SSHKeyFormat.ed25519(publicKey: Data(repeating: 7, count: 32))
        let data = Data("challenge".utf8)

        var writer = SSHWriter()
        writer.write(byte: SSHAgentMessageType.signRequest.rawValue)
        writer.write(string: keyBlob)
        writer.write(string: data)
        writer.write(uint32: 0)

        guard case let .sign(request) = try AgentProtocol.parse(writer.data) else {
            return XCTFail("expected sign request")
        }
        XCTAssertEqual(request.keyBlob, keyBlob)
        XCTAssertEqual(request.data, data)
        XCTAssertEqual(request.flags, 0)
    }

    func testIdentitiesAnswerShape() throws {
        let blob = SSHKeyFormat.ed25519(publicKey: Data(repeating: 9, count: 32))
        let payload = AgentProtocol.identitiesAnswer([(blob, "tom@test")])

        var reader = SSHReader(payload)
        XCTAssertEqual(try reader.readByte(), SSHAgentMessageType.identitiesAnswer.rawValue)
        XCTAssertEqual(try reader.readUInt32(), 1)
        XCTAssertEqual(try reader.readString(), blob)
        XCTAssertEqual(try reader.readStringUTF8(), "tom@test")
        XCTAssertEqual(reader.remaining, 0)

        guard case .requestIdentities = try AgentProtocol.parse(Data([11])) else {
            return XCTFail("expected identities request")
        }
    }

    func testSignResponseWrapsSignatureBlobExactlyOnce() throws {
        let privateKey = Curve25519.Signing.PrivateKey()
        let raw = try privateKey.signature(for: Data("hello".utf8))
        let signatureBlob = SSHKeyFormat.ed25519Signature(raw)

        let payload = AgentProtocol.signResponse(signatureBlob)
        var reader = SSHReader(payload)
        XCTAssertEqual(try reader.readByte(), SSHAgentMessageType.signResponse.rawValue)
        let inner = try reader.readString()
        XCTAssertEqual(inner, signatureBlob)
        XCTAssertEqual(reader.remaining, 0)

        var signatureReader = SSHReader(inner)
        XCTAssertEqual(try signatureReader.readStringUTF8(), "ssh-ed25519")
        XCTAssertEqual(try signatureReader.readString(), raw)
    }

    func testRejectsTruncatedRequest() {
        XCTAssertThrowsError(try AgentProtocol.parse(Data([SSHAgentMessageType.signRequest.rawValue, 0, 0])))
        XCTAssertThrowsError(try AgentProtocol.parse(Data()))
    }

    func testLockAndUnlockRequestsParse() throws {
        guard case .lock = try AgentProtocol.parse(Data([SSHAgentMessageType.lock.rawValue])) else {
            return XCTFail("expected lock")
        }
        guard case .unlock = try AgentProtocol.parse(Data([SSHAgentMessageType.unlock.rawValue])) else {
            return XCTFail("expected unlock")
        }
    }
}
