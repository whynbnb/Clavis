import XCTest
import CryptoKit
@testable import Clavis

final class MLDSA44Tests: XCTestCase {
    private let openSSHFixture = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAFWwAAABNzc2gtbW
    xkc2E0NC1lZDI1NTE5AAAFQMP7GgpclKojAK0oQeH1chcTPNGp0hsYRodd7eq/fKyOtNMQ
    TiLT15mE+KnWHz0sQF2cEdzsJoUL3sCn8OVYIApIToVfrszviVfnFRaYDHY1BZRqGMarxg
    iV/32y7HQDqihwlshqFAgQln9tZqdTcATX41nN1QKS3mjmuUmpT9pxdZMQz2C7gxr1D6RR
    nS9btP118EfzmZGom1OefIQLnd/oT95U1kqMJXStgpN7FZEK2437JJ12TpEaFHhtkHKxK6
    eDpOLAxDMLXBtne+1nYUyXgIQAoKSLCCk0TVVA2EkP9wCWg/9TDjXyecVGyQvtbAX81GGt
    yeFMEifNeJs7luPK4Ey83/2Qie0EP5pFHaOehLJ5pxD+v0fQzglZUT38lFGFDo4oYRxxP1
    TNJi+CFTqbCRrngsKKsLGNBOdePX4tsh/JXdjxl8k9RPs6mECRacUd+VsxvWeQ51sKrb1g
    7LRW4omVnDEaSKI7KCUyz3XkmU3YkLUfeyrPcoU/IlSWcRkTM00gpO6PnjNEG8j1N0Y1Qs
    0DuBWOBcm95bDonwu1gsKVvBQ0DVDbC59ylrwjJitj2aSUk/nxHE0KM/IxLck7b8dZjMU6
    d167Ye6yLtryo6cBJfO67uLIOeuPNvpM1NgAZKscCjBXK7cDiHi0kFHfdqTN1V8CBUIFv9
    fryv3mOFAvDHNRfh0mMNp2smGz2b9/gPoXkmJytXzrHB2LRD+Z7BT4oe7d2tXVsk5KUwVW
    6KTZ0UfbEetiMBeOlCkKnGA3/c397VTyJS/tycrlEqyFBFA6GRNbaaZssjXx3N5x26cO6x
    VisNuNZthzGouLytQWFm+AK0va4PlXB8DIswhJD9iao9EGH4bO6mI86waq0x6o+yN2rp+N
    4eqzuOHqeA7oJcIrgW4fvigqyYcGi+4eMF06rbB/ER9m29FmdpYI37EfPgKC3xqzFquon/
    6/K4fc+OHgl3KT9y4E3D/GwuIFwCNOi9k8myOudqnv+jU6wAa3fZVPlWMaXBvWIhPX3M0w
    mIDJZ1vXOclQlP+/C0L7WG+xc9BZ21WVWAPPNc6mJjskpZj/DURdCSw8F1yau9Lj12ZVD8
    VEvtJskS/qXFnJ7jdKWk5E58DfzQjL35g9uDA6dUDYgKW6Dx0QSS9YGMm/IfU2OCnLTz+T
    QncFaZP0yUrjyl5s4gadnKryvvhJzURYaLg0UfMiqIitoyjPFVQDnWaRk2QRwMfMRfEB7C
    GD4suljhE/PyHNObuTi23zYkb0Guk1wvVXPCBCP9dNOUXZ1UmFz0mBxeR2jnzyWlqifocX
    +biLEb7obLFUkepQCMX3AXZ6b7PPoI2IZUTZD9PwBYseYI62FPatHtFf7jGOTqfPCOzjlN
    2XGbC1iKvs2PnWGHWODcQ4ijhe/cteXwn4jBriDvIzgjsp0Qb6hwTdTPDKqZuhCw4gVrrF
    AF+y+yFeeeZ2Mm8jmFO7tdE45AWLEhaRSm8XWSxoxz0tUxdamhQFrrAndAgLHuTvTKlCMq
    8x+KK5UW2YeW5d44+edt1SkUds4Fm2OsG9rJ3JzRwR9KA3yLVyB0mRDQHqirovUfPZ2mlj
    Z2gxHcqriLQ8KR1NlKWYUAlCpLDI+I8uJPbGkHw04ZGfDl2oX+zMQnciMTQNUZwTg50/Gd
    G2lMAtzIt/BOG1aFn/RrIUVaekXv+Q/w9qWegONYNv8cwUic+mgtWWqjfeum9rLa6Ts/i0
    sBtZdg7V7hylHpIT4y6PF89XcNAIrH4NTtnyICmxds4jJJm1XEJ5DuwkHb5SM5/OngAABb
    CuukYArrpGAAAAABNzc2gtbWxkc2E0NC1lZDI1NTE5AAAFQMP7GgpclKojAK0oQeH1chcT
    PNGp0hsYRodd7eq/fKyOtNMQTiLT15mE+KnWHz0sQF2cEdzsJoUL3sCn8OVYIApIToVfrs
    zviVfnFRaYDHY1BZRqGMarxgiV/32y7HQDqihwlshqFAgQln9tZqdTcATX41nN1QKS3mjm
    uUmpT9pxdZMQz2C7gxr1D6RRnS9btP118EfzmZGom1OefIQLnd/oT95U1kqMJXStgpN7FZ
    EK2437JJ12TpEaFHhtkHKxK6eDpOLAxDMLXBtne+1nYUyXgIQAoKSLCCk0TVVA2EkP9wCW
    g/9TDjXyecVGyQvtbAX81GGtyeFMEifNeJs7luPK4Ey83/2Qie0EP5pFHaOehLJ5pxD+v0
    fQzglZUT38lFGFDo4oYRxxP1TNJi+CFTqbCRrngsKKsLGNBOdePX4tsh/JXdjxl8k9RPs6
    mECRacUd+VsxvWeQ51sKrb1g7LRW4omVnDEaSKI7KCUyz3XkmU3YkLUfeyrPcoU/IlSWcR
    kTM00gpO6PnjNEG8j1N0Y1Qs0DuBWOBcm95bDonwu1gsKVvBQ0DVDbC59ylrwjJitj2aSU
    k/nxHE0KM/IxLck7b8dZjMU6d167Ye6yLtryo6cBJfO67uLIOeuPNvpM1NgAZKscCjBXK7
    cDiHi0kFHfdqTN1V8CBUIFv9fryv3mOFAvDHNRfh0mMNp2smGz2b9/gPoXkmJytXzrHB2L
    RD+Z7BT4oe7d2tXVsk5KUwVW6KTZ0UfbEetiMBeOlCkKnGA3/c397VTyJS/tycrlEqyFBF
    A6GRNbaaZssjXx3N5x26cO6xVisNuNZthzGouLytQWFm+AK0va4PlXB8DIswhJD9iao9EG
    H4bO6mI86waq0x6o+yN2rp+N4eqzuOHqeA7oJcIrgW4fvigqyYcGi+4eMF06rbB/ER9m29
    FmdpYI37EfPgKC3xqzFquon/6/K4fc+OHgl3KT9y4E3D/GwuIFwCNOi9k8myOudqnv+jU6
    wAa3fZVPlWMaXBvWIhPX3M0wmIDJZ1vXOclQlP+/C0L7WG+xc9BZ21WVWAPPNc6mJjskpZ
    j/DURdCSw8F1yau9Lj12ZVD8VEvtJskS/qXFnJ7jdKWk5E58DfzQjL35g9uDA6dUDYgKW6
    Dx0QSS9YGMm/IfU2OCnLTz+TQncFaZP0yUrjyl5s4gadnKryvvhJzURYaLg0UfMiqIitoy
    jPFVQDnWaRk2QRwMfMRfEB7CGD4suljhE/PyHNObuTi23zYkb0Guk1wvVXPCBCP9dNOUXZ
    1UmFz0mBxeR2jnzyWlqifocX+biLEb7obLFUkepQCMX3AXZ6b7PPoI2IZUTZD9PwBYseYI
    62FPatHtFf7jGOTqfPCOzjlN2XGbC1iKvs2PnWGHWODcQ4ijhe/cteXwn4jBriDvIzgjsp
    0Qb6hwTdTPDKqZuhCw4gVrrFAF+y+yFeeeZ2Mm8jmFO7tdE45AWLEhaRSm8XWSxoxz0tUx
    damhQFrrAndAgLHuTvTKlCMq8x+KK5UW2YeW5d44+edt1SkUds4Fm2OsG9rJ3JzRwR9KA3
    yLVyB0mRDQHqirovUfPZ2mljZ2gxHcqriLQ8KR1NlKWYUAlCpLDI+I8uJPbGkHw04ZGfDl
    2oX+zMQnciMTQNUZwTg50/GdG2lMAtzIt/BOG1aFn/RrIUVaekXv+Q/w9qWegONYNv8cwU
    ic+mgtWWqjfeum9rLa6Ts/i0sBtZdg7V7hylHpIT4y6PF89XcNAIrH4NTtnyICmxds4jJJ
    m1XEJ5DuwkHb5SM5/OngAAAEAq2dZ9plsJLs/QKYIcj+9TdfI1UIMrXlLLbUHP0kjRMWXB
    NMQMI1vkMaVn4K0GgB/eiLxlAIklSsu3tqUalL8CAAAABHRlc3QB
    -----END OPENSSH PRIVATE KEY-----
    """

    func testGenerateSignAndVerifyRoundTrip() throws {
        let seed = try MLDSA44.generateSeed()
        XCTAssertEqual(seed.count, 64)
        let publicKey = try MLDSA44.publicKey(fromSeed: seed)
        XCTAssertEqual(publicKey.count, 1344)
        XCTAssertEqual(try MLDSA44.publicKey(fromSeed: seed), publicKey)

        let message = Data("clavis mldsa test message".utf8)
        let signature = try MLDSA44.signature(message: message, seed: seed)
        XCTAssertEqual(signature.count, 2484)
        XCTAssertTrue(MLDSA44.verify(signature: signature, message: message, publicKey: publicKey))
        XCTAssertFalse(MLDSA44.verify(signature: signature, message: message + Data([0]), publicKey: publicKey))

        var tampered = signature
        tampered[0] ^= 0x01
        XCTAssertFalse(MLDSA44.verify(signature: tampered, message: message, publicKey: publicKey))

        var tamperedTail = signature
        tamperedTail[tamperedTail.count - 1] ^= 0x01
        XCTAssertFalse(MLDSA44.verify(signature: tamperedTail, message: message, publicKey: publicKey))
    }

    func testImportsOpenSSHFixtureAndExportsCompatibleKey() throws {
        let parsed = try OpenSSHKeyParser.parse(pem: openSSHFixture)
        XCTAssertEqual(parsed.kind, .softwareMLDSA44Ed25519)
        XCTAssertEqual(parsed.comment, "test")
        XCTAssertEqual(parsed.secret.data.count, 64)
        XCTAssertEqual(SSHKeyFormat.fingerprint(parsed.publicKeyBlob),
                       "SHA256:6aVFRzJqNMgWEoVrlH6zLdgiLJ94e0hSxNT5JSY/2BY")
        XCTAssertEqual(parsed.publicKeyBlob.count, 1371)
        let rawPublicKey = try XCTUnwrap(SSHKeyFormat.mldsa44Ed25519PublicKey(from: parsed.publicKeyBlob))
        XCTAssertEqual(try MLDSA44.publicKey(fromSeed: parsed.secret.data), rawPublicKey)

        let exported = try OpenSSHKeyExporter.pem(
            kind: parsed.kind,
            publicKeyBlob: parsed.publicKeyBlob,
            secret: parsed.secret.data,
            comment: parsed.comment
        )
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisMLDSATests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let keyURL = directory.appendingPathComponent("id_mldsa")
        try Data(exported.utf8).write(to: keyURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyURL.path)

        let derived = try run("/usr/bin/ssh-keygen", ["-y", "-f", keyURL.path])
        let expected = "ssh-mldsa44-ed25519 \(parsed.publicKeyBlob.base64EncodedString()) \(parsed.comment)"
        XCTAssertEqual(derived.standardOutput.trimmingCharacters(in: .whitespacesAndNewlines), expected)

        // OpenSSH signs with the exported key; Clavis verifies the raw
        // composite signature extracted from the SSHSIG envelope.
        let messageURL = directory.appendingPathComponent("message.txt")
        let message = Data("openssh signed message".utf8)
        try message.write(to: messageURL)
        _ = try run("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", keyURL.path, "-n", "clavis-test", messageURL.path])
        let sigURL = URL(fileURLWithPath: messageURL.path + ".sig")
        let ssHSIG = try String(contentsOf: sigURL, encoding: .utf8)
        var signatureFile = try extractSSHSIG(ssHSIG)
        let signed = ssHSIGSignedData(
            namespace: signatureFile.namespace,
            hashAlgorithm: signatureFile.hashAlgorithm,
            message: message
        )
        let algorithm = try readString(from: signatureFile.signatureBlob, offset: &signatureFile.signatureOffset)
        XCTAssertEqual(String(data: algorithm, encoding: .utf8), SSHKeyAlgorithm.mldsa44Ed25519.rawValue)
        let rawSignature = try readString(from: signatureFile.signatureBlob, offset: &signatureFile.signatureOffset)
        XCTAssertTrue(MLDSA44.verify(signature: rawSignature, message: signed, publicKey: rawPublicKey))

        // Clavis signs; OpenSSH verifies the constructed SSHSIG.
        let seed = parsed.secret.data
        let rawSignature2 = try MLDSA44.signature(message: signed, seed: seed)
        let sigBlob = SSHKeyFormat.mldsa44Ed25519Signature(rawSignature2)
        let ownSSHSIG = makeSSHSIG(
            publicKeyBlob: parsed.publicKeyBlob,
            namespace: "clavis-test",
            hashAlgorithm: "sha512",
            signatureBlob: sigBlob
        )
        let ownSigURL = directory.appendingPathComponent("own.sig")
        try ownSSHSIG.write(to: ownSigURL, atomically: true, encoding: .utf8)
        let allowedURL = directory.appendingPathComponent("allowed_signers")
        try "user ssh-mldsa44-ed25519 \(parsed.publicKeyBlob.base64EncodedString())\n"
            .write(to: allowedURL, atomically: true, encoding: .utf8)
        let verify = try run(
            "/usr/bin/ssh-keygen",
            ["-Y", "verify", "-f", allowedURL.path, "-I", "user", "-n", "clavis-test", "-s", ownSigURL.path],
            input: message
        )
        XCTAssertEqual(verify.exitCode, 0, verify.standardError)
    }

    func testKeyStoreCreationSigningAndBackupRestore() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisMLDSAStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let store = KeyStore(storageURL: directory.appendingPathComponent("keys.json"))
        let record = try await store.addSoftwareMLDSA44Ed25519Key(
            name: "ML-DSA test",
            comment: "ml-dsa@clavis",
            protection: .none,
            allowsExport: true
        )
        defer { try? KeychainService.deleteSoftwareKey(id: record.id) }

        XCTAssertEqual(record.kind, .softwareMLDSA44Ed25519)
        XCTAssertEqual(record.publicKeyBlob.count, 1371)
        let publicKey = try XCTUnwrap(SSHKeyFormat.mldsa44Ed25519PublicKey(from: record.publicKeyBlob))
        XCTAssertEqual(publicKey.count, 1344)

        let message = Data("sign through signing service".utf8)
        let signatureBlob = try await SigningService.shared.sign(
            record: record,
            data: message,
            clientKey: "test-client",
            pin: nil
        )
        var reader = SSHReader(signatureBlob)
        XCTAssertEqual(try reader.readStringUTF8(), SSHKeyAlgorithm.mldsa44Ed25519.rawValue)
        let rawSignature = try reader.readString()
        XCTAssertEqual(rawSignature.count, 2484)
        XCTAssertTrue(MLDSA44.verify(signature: rawSignature, message: message, publicKey: publicKey))

        let seed = try KeychainService.readSoftwareKey(id: record.id, context: nil)
        XCTAssertEqual(seed.count, 64)
        let exported = try OpenSSHKeyExporter.pem(
            kind: record.kind,
            publicKeyBlob: record.publicKeyBlob,
            secret: seed,
            comment: record.comment
        )
        let reparsed = try OpenSSHKeyParser.parse(pem: exported)
        XCTAssertEqual(reparsed.kind, record.kind)
        XCTAssertEqual(reparsed.publicKeyBlob, record.publicKeyBlob)
        XCTAssertEqual(reparsed.secret.data, seed)
        XCTAssertEqual(SSHKeyFormat.fingerprint(reparsed.publicKeyBlob), record.fingerprint)

        try KeychainService.deleteSoftwareKey(id: record.id)
        let restoredStore = KeyStore(storageURL: directory.appendingPathComponent("restored.json"))
        let backupKey = BackupKey(record: record, seed: seed)
        let result = try await restoredStore.addRestoredKey(backupKey)
        guard case .imported(let needsReenrollment) = result else {
            return XCTFail("expected ML-DSA key to restore")
        }
        XCTAssertFalse(needsReenrollment)
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: record.id, context: nil), seed)
    }

    // MARK: - SSHSIG helpers

    private struct SSHSIGFile {
        let namespace: String
        let hashAlgorithm: String
        let signatureBlob: Data
        var signatureOffset = 0
    }

    private struct ProcessResult {
        let exitCode: Int32
        let standardOutput: String
        let standardError: String
    }

    private func run(_ executable: String, _ arguments: [String], input: Data = Data()) throws -> ProcessResult {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            throw XCTSkip("\(executable) is not available")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let inputPipe = Pipe()
        let outputPipe = Pipe()
        let errorPipe = Pipe()
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = errorPipe
        try process.run()
        if !input.isEmpty {
            inputPipe.fileHandleForWriting.write(input)
        }
        try inputPipe.fileHandleForWriting.close()
        process.waitUntilExit()
        let output = String(data: outputPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let error = String(data: errorPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return ProcessResult(exitCode: process.terminationStatus, standardOutput: output, standardError: error)
    }

    private func readString(from data: Data, offset: inout Int) throws -> Data {
        guard offset + 4 <= data.count else { throw SSHWireError.truncated }
        let length = data[offset..<offset + 4].reduce(0) { ($0 << 8) | UInt64($1) }
        offset += 4
        guard offset + Int(length) <= data.count else { throw SSHWireError.truncated }
        let value = data[offset..<offset + Int(length)]
        offset += Int(length)
        return Data(value)
    }

    private func extractSSHSIG(_ text: String) throws -> SSHSIGFile {
        let body = text.split(separator: "\n")
            .filter { !$0.hasPrefix("-----") }
            .joined()
        guard let data = Data(base64Encoded: body) else { throw SSHWireError.truncated }
        var offset = 6
        offset += 4 // version
        _ = try readString(from: data, offset: &offset)
        let namespace = String(data: try readString(from: data, offset: &offset), encoding: .utf8) ?? ""
        _ = try readString(from: data, offset: &offset)
        let hashAlgorithm = String(data: try readString(from: data, offset: &offset), encoding: .utf8) ?? ""
        let signatureBlob = try readString(from: data, offset: &offset)
        return SSHSIGFile(namespace: namespace, hashAlgorithm: hashAlgorithm, signatureBlob: signatureBlob)
    }

    private func ssHSIGSignedData(namespace: String, hashAlgorithm: String, message: Data) -> Data {
        var writer = SSHWriter()
        writer.write(string: namespace)
        writer.write(string: Data())
        writer.write(string: hashAlgorithm)
        let digest: Data = hashAlgorithm == "sha256"
            ? Data(SHA256.hash(data: message))
            : Data(SHA512.hash(data: message))
        writer.write(string: digest)
        return Data("SSHSIG".utf8) + writer.data
    }

    private func makeSSHSIG(
        publicKeyBlob: Data,
        namespace: String,
        hashAlgorithm: String,
        signatureBlob: Data
    ) -> String {
        var writer = SSHWriter()
        writer.write(uint32: 1)
        writer.write(string: publicKeyBlob)
        writer.write(string: namespace)
        writer.write(string: Data())
        writer.write(string: hashAlgorithm)
        writer.write(string: signatureBlob)
        let base64 = (Data("SSHSIG".utf8) + writer.data).base64EncodedString()
        var lines: [String] = []
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 70, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        return "-----BEGIN SSH SIGNATURE-----\n" + lines.joined(separator: "\n") + "\n-----END SSH SIGNATURE-----\n"
    }
}
