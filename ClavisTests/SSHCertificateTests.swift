import XCTest
import CryptoKit
@testable import Clavis

final class SSHCertificateTests: XCTestCase {
    private let userKey = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACBStLQVU/FDXhBc+GoRRQz5e+tKALXvLtS9JY0E3s1qrAAAAJBCLvZdQi72
    XQAAAAtzc2gtZWQyNTUxOQAAACBStLQVU/FDXhBc+GoRRQz5e+tKALXvLtS9JY0E3s1qrA
    AAAEBGmQ7yNDDKub2GiZNcH1+iqgd5vpgosB25DHgh78Ti9FK0tBVT8UNeEFz4ahFFDPl7
    60oAte8u1L0ljQTezWqsAAAACWNlcnQtdXNlcgECAwQ=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let userCertificate = """
    ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIKHdDc12ISBcSmCFIrCPcrdeD5bdFn7g9lSucDSt2eRXAAAAIFK0tBVT8UNeEFz4ahFFDPl760oAte8u1L0ljQTezWqsAAAAAAAAACoAAAABAAAAC2NsYXZpc0B0ZXN0AAAAEAAAAAVhbGljZQAAAANib2IAAAAAXgtwgAAAAABw22gAAAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgdeNA/uHfQ4fuv1drtCPR1XY/DIvw29LEgDBLmg3NdtgAAABTAAAAC3NzaC1lZDI1NTE5AAAAQK0ZKPOqoDiX27MaDMDrDqX9R0Dh4WXkN9HxHhAEX2Fk9u4BQGry69KvJyXTNptdPgOOri2JR8yLh6ng//cFIQI= cert-user
    """

    func testParsesCertificateAndMatchesKey() throws {
        let parsedKey = try OpenSSHKeyParser.parse(pem: userKey)
        let info = try SSHCertificateParser.parse(pem: userCertificate)
        XCTAssertEqual(info.keyType, "ssh-ed25519-cert-v01@openssh.com")
        XCTAssertEqual(info.algorithm, .ed25519)
        XCTAssertEqual(info.publicKeyBlob, parsedKey.publicKeyBlob)
        XCTAssertEqual(info.keyID, "clavis@test")
        XCTAssertEqual(info.serial, 42)
        XCTAssertFalse(info.isHostCertificate)
        XCTAssertEqual(info.principals, ["alice", "bob"])
        XCTAssertEqual(info.criticalOptions, [])
        XCTAssertTrue(info.extensions.map(\.name).contains("permit-pty"))
        XCTAssertEqual(info.caFingerprint, "SHA256:ocAT3JDGW9js5fcTeioEGoNsP9YAWvu848038JONS44")
        XCTAssertEqual(SSHKeyFormat.fingerprint(info.publicKeyBlob),
                       "SHA256:z8zBC+WZcV2UE2uxlHOCdB0VU+fNx0lrnhea8cp0e94")
        XCTAssertEqual(info.validity(), .valid)
        let line = try XCTUnwrap(SSHCertificateParser.authorizedKeysLine(certificateBlob: info.blob))
        XCTAssertTrue(line.hasPrefix("ssh-ed25519-cert-v01@openssh.com "))

        var tampered = info.blob
        tampered[0] = 0xff
        XCTAssertThrowsError(try SSHCertificateParser.parse(blob: tampered))
        XCTAssertThrowsError(try SSHCertificateParser.parse(pem: "not a certificate"))
    }

    func testAttachesCertificateAndAgentOffersBothIdentities() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisCertTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let store = KeyStore(storageURL: directory.appendingPathComponent("keys.json"))
        let parsedKey = try OpenSSHKeyParser.parse(pem: userKey)
        let record = try await store.addImportedKey(
            parsedKey,
            name: "cert key",
            protection: .none
        )
        defer { try? KeychainService.deleteSoftwareKey(id: record.id) }
        let certInfo = try SSHCertificateParser.parse(pem: userCertificate)
        let updated = try await store.attachCertificate(pem: userCertificate, to: record.id)
        XCTAssertEqual(updated.certificate, certInfo.blob)
        XCTAssertEqual(updated.validCertificate, certInfo.blob)
        let matched = await store.record(matchingKeyBlob: certInfo.blob)
        XCTAssertEqual(matched?.id, record.id)

        let audit = AuditLog(storageURL: directory.appendingPathComponent("audit.jsonl"))
        let service = AgentService(
            keyStore: store,
            signer: SigningService.shared,
            audit: audit,
            approval: { _ in
                ApprovalDecision(action: .allowOnce, pin: nil, source: .automatic, detail: "test")
            }
        )
        let client = ClientIdentity(
            pid: 4,
            uid: getuid(),
            executablePath: "/usr/bin/test",
            signingIdentifier: nil,
            teamIdentifier: nil
        )

        let identitiesResponse = await service.handle(.requestIdentities, client: client)
        let identities = try parseIdentities(identitiesResponse)
        XCTAssertEqual(identities.map(\.0).filter { $0 == record.publicKeyBlob }.count, 1)
        XCTAssertEqual(identities.map(\.0).filter { $0 == certInfo.blob }.count, 1)

        let message = Data("sign via certificate".utf8)
        let signResponse = await service.handle(
            .sign(AgentSignRequestData(keyBlob: certInfo.blob, data: message, flags: 0)),
            client: client
        )
        let signatureBlob = try parseSignatureResponse(signResponse)
        var sigReader = SSHReader(signatureBlob)
        XCTAssertEqual(try sigReader.readStringUTF8(), "ssh-ed25519")
        let rawSignature = try sigReader.readString()
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: parsedKey.secret.data)
        XCTAssertTrue(privateKey.publicKey.isValidSignature(rawSignature, for: message))

        let removed = try await store.removeCertificate(id: record.id)
        XCTAssertNotNil(removed)
        let afterRemoval = await service.handle(.requestIdentities, client: client)
        XCTAssertEqual(try parseIdentities(afterRemoval).map(\.0), [record.publicKeyBlob])
        let matchedAfterRemoval = await store.record(matchingKeyBlob: certInfo.blob)
        XCTAssertNil(matchedAfterRemoval)
        let deniedResponse = await service.handle(
            .sign(AgentSignRequestData(keyBlob: certInfo.blob, data: message, flags: 0)),
            client: client
        )
        XCTAssertEqual(deniedResponse, AgentProtocol.failure)
    }

    func testRejectsCertificateForDifferentKey() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisCertMismatchTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let otherKey = KeyRecord(
            name: "other",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(publicKey: Data(repeating: 0x44, count: 32)),
            protection: .none
        )
        let url = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [otherKey])).write(to: url)
        let store = KeyStore(storageURL: url)
        do {
            _ = try await store.attachCertificate(pem: userCertificate, to: otherKey.id)
            XCTFail("expected mismatch")
        } catch {
            XCTAssertEqual(
                error.localizedDescription,
                L10n.t("无法导入密钥：%@", L10n.t("证书公钥与该密钥不匹配。"))
            )
        }
    }

    func testBackupPreservesCertificateAndRejectsMismatch() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisCertBackupTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let parsedKey = try OpenSSHKeyParser.parse(pem: userKey)
        let certInfo = try SSHCertificateParser.parse(pem: userCertificate)
        let record = KeyRecord(
            name: "cert backup",
            kind: .softwareEd25519,
            publicKeyBlob: parsedKey.publicKeyBlob,
            protection: .none,
            allowsExport: true,
            certificate: certInfo.blob
        )
        let backupKey = BackupKey(record: record, seed: parsedKey.secret.data)
        let encoded = try JSONEncoder.clavis.encode(backupKey)
        let decoded = try JSONDecoder.clavis.decode(BackupKey.self, from: encoded)
        XCTAssertEqual(decoded.certificate, certInfo.blob)

        let restoredStore = KeyStore(storageURL: directory.appendingPathComponent("keys.json"))
        let result = try await restoredStore.addRestoredKey(decoded)
        defer { try? KeychainService.deleteSoftwareKey(id: record.id) }
        guard case .imported(let needsReenrollment) = result else {
            return XCTFail("expected restore")
        }
        XCTAssertFalse(needsReenrollment)
        let restored = await restoredStore.record(id: record.id)
        XCTAssertEqual(restored?.certificate, certInfo.blob)

        let otherPrivate = Curve25519.Signing.PrivateKey()
        let badRecord = KeyRecord(
            name: "bad cert",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(publicKey: otherPrivate.publicKey.rawRepresentation),
            protection: .none,
            allowsExport: true,
            certificate: Data([1, 2, 3])
        )
        let badStore = KeyStore(storageURL: directory.appendingPathComponent("bad.json"))
        do {
            _ = try await badStore.addRestoredKey(
                BackupKey(record: badRecord, seed: otherPrivate.rawRepresentation)
            )
            XCTFail("expected invalid certificate to be rejected")
        } catch {
            XCTAssertEqual(
                error.localizedDescription,
                L10n.t("无法导入密钥：%@", L10n.t("备份中的证书公钥与密钥不匹配。"))
            )
        }
    }

    func testParsesCertificatesForEverySupportedKeyAlgorithm() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisCertTypesTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let caURL = directory.appendingPathComponent("ca")
        _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "ca", "-f", caURL.path])

        struct Case {
            let name: String
            let algorithm: SSHKeyAlgorithm
            let generate: () throws -> (keyURL: URL, publicLine: String)
        }
        let cases: [Case] = [
            Case(name: "ed25519", algorithm: .ed25519) {
                let url = directory.appendingPathComponent("ed25519")
                _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", url.path])
                return (url, try String(contentsOf: URL(fileURLWithPath: url.path + ".pub"), encoding: .utf8))
            },
            Case(name: "p256", algorithm: .ecdsaP256) {
                let url = directory.appendingPathComponent("p256")
                _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", url.path])
                return (url, try String(contentsOf: URL(fileURLWithPath: url.path + ".pub"), encoding: .utf8))
            },
            Case(name: "p384", algorithm: .ecdsaP384) {
                let url = directory.appendingPathComponent("p384")
                _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "384", "-N", "", "-f", url.path])
                return (url, try String(contentsOf: URL(fileURLWithPath: url.path + ".pub"), encoding: .utf8))
            },
            Case(name: "p521", algorithm: .ecdsaP521) {
                let url = directory.appendingPathComponent("p521")
                _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "ecdsa", "-b", "521", "-N", "", "-f", url.path])
                return (url, try String(contentsOf: URL(fileURLWithPath: url.path + ".pub"), encoding: .utf8))
            },
            Case(name: "rsa", algorithm: .rsa) {
                let url = directory.appendingPathComponent("rsa")
                _ = try self.run("/usr/bin/ssh-keygen", ["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", url.path])
                return (url, try String(contentsOf: URL(fileURLWithPath: url.path + ".pub"), encoding: .utf8))
            },
            Case(name: "mldsa", algorithm: .mldsa44Ed25519) {
                let url = directory.appendingPathComponent("mldsa")
                let seed = try MLDSA44.generateSeed()
                let publicKey = try MLDSA44.publicKey(fromSeed: seed)
                let blob = SSHKeyFormat.mldsa44Ed25519(publicKey: publicKey)
                let pem = try OpenSSHKeyExporter.pem(
                    kind: .softwareMLDSA44Ed25519,
                    publicKeyBlob: blob,
                    secret: seed,
                    comment: "mldsa"
                )
                try Data(pem.utf8).write(to: url)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                let line = SSHKeyFormat.authorizedKeysLine(keyBlob: blob, comment: "")
                try line.write(to: URL(fileURLWithPath: url.path + ".pub"), atomically: true, encoding: .utf8)
                return (url, line)
            }
        ]

        for item in cases {
            let (keyURL, publicLine) = try item.generate()
            _ = try self.run("/usr/bin/ssh-keygen", [
                "-q", "-s", caURL.path,
                "-I", "test-\(item.name)",
                "-n", "alice",
                "-V", "-1d:+1d",
                keyURL.path + ".pub"
            ])
            let certText = try String(
                contentsOf: URL(fileURLWithPath: keyURL.path + "-cert.pub"),
                encoding: .utf8
            )
            let info = try SSHCertificateParser.parse(pem: certText)
            XCTAssertEqual(info.algorithm, item.algorithm, item.name)
            let plainBase64 = publicLine.split(separator: " ")[1]
            XCTAssertEqual(
                info.publicKeyBlob.base64EncodedString(),
                String(plainBase64),
                item.name
            )
            XCTAssertEqual(info.keyID, "test-\(item.name)")
            XCTAssertEqual(info.validity(), .valid)
        }
    }

    // MARK: - Helpers

    private struct ProcessResult {
        let exitCode: Int32
        let stderr: String
    }

    private func run(_ executable: String, _ arguments: [String]) throws -> ProcessResult {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            throw XCTSkip("\(executable) is not available")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let errorPipe = Pipe()
        process.standardError = errorPipe
        process.standardOutput = Pipe()
        try process.run()
        process.waitUntilExit()
        let stderr = String(data: errorPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(process.terminationStatus, 0, stderr)
        return ProcessResult(exitCode: process.terminationStatus, stderr: stderr)
    }

    private func parseIdentities(_ data: Data) throws -> [(Data, String)] {
        var reader = SSHReader(data)
        XCTAssertEqual(try reader.readByte(), SSHAgentMessageType.identitiesAnswer.rawValue)
        let count = try reader.readUInt32()
        var values: [(Data, String)] = []
        for _ in 0..<count {
            let blob = try reader.readString()
            let comment = try reader.readStringUTF8()
            values.append((blob, comment))
        }
        return values
    }

    private func parseSignatureResponse(_ data: Data) throws -> Data {
        XCTAssertEqual(data.first, SSHAgentMessageType.signResponse.rawValue)
        var reader = SSHReader(data.dropFirst())
        return try reader.readString()
    }
}
