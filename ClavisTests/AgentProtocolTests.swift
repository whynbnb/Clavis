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

    func testClientStableKeyDoesNotTrustAdHocSigningIdentifier() {
        let spoofed = ClientIdentity(
            pid: 1,
            uid: getuid(),
            executablePath: "/tmp/first",
            signingIdentifier: "com.example.ssh",
            teamIdentifier: nil,
            codeHash: Data([1, 2, 3])
        )
        let other = ClientIdentity(
            pid: 2,
            uid: getuid(),
            executablePath: "/tmp/first",
            signingIdentifier: "com.example.ssh",
            teamIdentifier: nil,
            codeHash: Data([4, 5, 6])
        )
        XCTAssertNotEqual(spoofed.stableKey, other.stableKey)
        XCTAssertTrue(spoofed.stableKey.hasPrefix("cdhash:"))

        // Team-signed clients keep their stable team+identifier identity even
        // when the binary is rebuilt with a different code hash.
        let teamA = ClientIdentity(
            pid: 3,
            uid: getuid(),
            executablePath: "/Applications/Tool.app/Contents/MacOS/Tool",
            signingIdentifier: "com.example.tool",
            teamIdentifier: "TEAM123",
            codeHash: Data([10])
        )
        let teamB = ClientIdentity(
            pid: 4,
            uid: getuid(),
            executablePath: "/Applications/Tool.app/Contents/MacOS/Tool",
            signingIdentifier: "com.example.tool",
            teamIdentifier: "TEAM123",
            codeHash: Data([11])
        )
        XCTAssertEqual(teamA.stableKey, teamB.stableKey)
        XCTAssertEqual(teamA.stableKey, "id:com.example.tool|team:TEAM123")

        // Without a team or code hash the path is used, not the self-declared
        // identifier.
        let unreadableA = ClientIdentity(
            pid: 5,
            uid: getuid(),
            executablePath: "/usr/bin/first",
            signingIdentifier: "com.example.ssh",
            teamIdentifier: nil,
            codeHash: nil
        )
        let unreadableB = ClientIdentity(
            pid: 6,
            uid: getuid(),
            executablePath: "/usr/bin/second",
            signingIdentifier: "com.example.ssh",
            teamIdentifier: nil,
            codeHash: nil
        )
        XCTAssertNotEqual(unreadableA.stableKey, unreadableB.stableKey)
    }

    func testStalePeerDetectionForUnreadableSignatures() throws {
        let ownPath = try XCTUnwrap(Bundle.main.executableURL?.path)
        let bundleID = try XCTUnwrap(Bundle.main.bundleIdentifier)

        func identity(path: String, signing: String?) -> ClientIdentity {
            ClientIdentity(
                pid: 42,
                uid: getuid(),
                executablePath: path,
                signingIdentifier: signing,
                teamIdentifier: nil,
                codeHash: nil
            )
        }

        // The daemon itself (same executable path, same build) is never “stale”.
        XCTAssertFalse(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: ownPath, signing: bundleID)
        ))
        // A moved copy in Applications whose signature the sandbox cannot read.
        XCTAssertTrue(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: "/Applications/Clavis.app/Contents/MacOS/Clavis", signing: nil)
        ))
        // An unsigned process outside Applications cannot force retirement.
        XCTAssertFalse(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: "/tmp/Clavis.app/Contents/MacOS/Clavis", signing: nil)
        ))
        // A moved copy whose signature is readable.
        XCTAssertTrue(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: "/Applications/Clavis.app/Contents/MacOS/Clavis", signing: bundleID)
        ))
        // Another signed app that happens to share the executable name.
        XCTAssertFalse(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: "/Applications/Clavis.app/Contents/MacOS/Clavis", signing: "com.example.other")
        ))
        // An unrelated local process with no Clavis bundle layout.
        XCTAssertFalse(ClientIdentityResolver.looksLikeStaleClavisPeer(
            identity(path: "/usr/bin/curl", signing: nil)
        ))
        XCTAssertFalse(ClientIdentityResolver.looksLikeStaleClavisPeer(nil))
    }

    func testInPlaceUpgradeSamePathIsDetectedByBuildHash() {
        let path = "/Applications/Clavis.app/Contents/MacOS/Clavis"
        let bundleID = "me.whynbnb.Clavis"
        let oldBuild = ClientIdentity(
            pid: 42,
            uid: getuid(),
            executablePath: path,
            signingIdentifier: bundleID,
            teamIdentifier: "N92PMG7782",
            codeHash: Data([1, 1, 1])
        )
        let newBuild = ClientIdentity(
            pid: 43,
            uid: getuid(),
            executablePath: path,
            signingIdentifier: bundleID,
            teamIdentifier: "N92PMG7782",
            codeHash: Data([2, 2, 2])
        )
        // Same path, different code hash: the old daemon must step aside after
        // the app was replaced in place.
        XCTAssertTrue(ClientIdentityResolver.isStaleClavisPeer(
            oldBuild,
            ownPath: path,
            ownHash: Data([2, 2, 2]),
            bundleIdentifier: bundleID
        ))
        // Same path and same build stays.
        XCTAssertFalse(ClientIdentityResolver.isStaleClavisPeer(
            newBuild,
            ownPath: path,
            ownHash: Data([2, 2, 2]),
            bundleIdentifier: bundleID
        ))
        // Without hashes we cannot prove the same-path process is stale.
        let unreadable = ClientIdentity(
            pid: 42,
            uid: getuid(),
            executablePath: path,
            signingIdentifier: bundleID,
            teamIdentifier: nil,
            codeHash: nil
        )
        XCTAssertFalse(ClientIdentityResolver.isStaleClavisPeer(
            unreadable,
            ownPath: path,
            ownHash: Data([2, 2, 2]),
            bundleIdentifier: bundleID
        ))
        // A different signing identifier is never treated as Clavis.
        let otherApp = ClientIdentity(
            pid: 44,
            uid: getuid(),
            executablePath: path,
            signingIdentifier: "com.example.other",
            teamIdentifier: nil,
            codeHash: Data([3])
        )
        XCTAssertFalse(ClientIdentityResolver.isStaleClavisPeer(
            otherApp,
            ownPath: "/tmp/Clavis.app/Contents/MacOS/Clavis",
            ownHash: Data([2]),
            bundleIdentifier: bundleID
        ))
    }

    func testClientOriginChainAndSigningDetail() {
        let client = ClientIdentity(
            pid: 100,
            uid: getuid(),
            executablePath: "/usr/bin/ssh",
            signingIdentifier: "com.apple.ssh",
            teamIdentifier: "APPLE123",
            codeHash: Data([1, 2]),
            ancestors: [
                ProcessAncestor(pid: 200, executablePath: "/bin/zsh"),
                ProcessAncestor(
                    pid: 300,
                    executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
                ),
            ]
        )
        XCTAssertEqual(client.processIdentityLabel, "ssh · PID 100")
        XCTAssertEqual(client.signingDetail, "com.apple.ssh · Team APPLE123")
        XCTAssertEqual(
            client.originChainLabel,
            "Visual Studio Code (PID 300) → zsh (PID 200) → ssh (PID 100)"
        )

        let unsigned = ClientIdentity(
            pid: 7,
            uid: getuid(),
            executablePath: "/tmp/custom-agent",
            signingIdentifier: nil,
            teamIdentifier: nil,
            codeHash: nil
        )
        XCTAssertNil(unsigned.signingDetail)
        XCTAssertEqual(unsigned.originChainLabel, "custom-agent (PID 7)")
    }

    func testClientIdentityDecodesWithoutAncestry() throws {
        let json = Data("""
        {"pid":12,"uid":501,"executablePath":"/usr/bin/ssh"}
        """.utf8)
        let decoded = try JSONDecoder.clavis.decode(ClientIdentity.self, from: json)
        XCTAssertEqual(decoded.pid, 12)
        XCTAssertNil(decoded.ancestors)
        XCTAssertEqual(decoded.originChainLabel, "ssh (PID 12)")
    }

    func testResolvesProcessAncestryFromKernel() throws {
        let parent = ClientIdentityResolver.parentPID(of: getpid())
        XCTAssertEqual(parent, getppid())
        let identity = try XCTUnwrap(ClientIdentityResolver.resolve(pid: getpid()))
        XCTAssertEqual(identity.pid, getpid())
        if let parent, parent > 1 {
            if let first = identity.resolvedAncestors.first {
                XCTAssertEqual(first.pid, parent)
            }
            XCTAssertTrue(identity.originChainLabel.hasSuffix("(PID \(getpid()))"))
        }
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
