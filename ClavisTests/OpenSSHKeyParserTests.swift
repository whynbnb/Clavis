import XCTest
import Security
@testable import Clavis

final class OpenSSHKeyParserTests: XCTestCase {
    private let ed25519PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACAONiIUV/1m1z43epKFWsLOX3wdtKnSQ7Zxy4IuFPI8XgAAAJhMbFfiTGxX
    4gAAAAtzc2gtZWQyNTUxOQAAACAONiIUV/1m1z43epKFWsLOX3wdtKnSQ7Zxy4IuFPI8Xg
    AAAEBkFZP0V+YDT73dIFxampWIBCkTWJdut5DqKY3aMdbA5g42IhRX/WbXPjd6koVaws5f
    fB20qdJDtnHLgi4U8jxeAAAADmZpeHR1cmVAY2xhdmlzAQIDBAUGBw==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
    1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRTSuv55a9dUhfD6FTBErRjx5wLBqWH
    3DCX/iFITMwk9Byxk4O9lZn9tkFB5HujWNhH/4xtAGKVAdsGYW5LwnPPAAAAsNivGjjYrx
    o4AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFNK6/nlr11SF8Po
    VMEStGPHnAsGpYfcMJf+IUhMzCT0HLGTg72Vmf22QUHke6NY2Ef/jG0AYpUB2wZhbkvCc8
    8AAAAhAKMYaVEQbZ7f9NZkVwYMISBW0IDBaafrgt/jHrnjjsgSAAAAE2ZpeHR1cmUtcDI1
    NkBjbGF2aXMBAgME
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaP384PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
    1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSCPASyAjbXqHr9A8oEHQhbbABwOxEs
    //+1i7nki6AMF+kB3887NRbc2z5rWMSBLRPKYHvszkZIQOL7s1x6uB8HDtgWrn+hjLmu8J
    fHEjdIpgVDY2+JUf41HkmCgraiwTIAAADgrekqCq3pKgoAAAATZWNkc2Etc2hhMi1uaXN0
    cDM4NAAAAAhuaXN0cDM4NAAAAGEEgjwEsgI216h6/QPKBB0IW2wAcDsRLP//tYu55IugDB
    fpAd/POzUW3Ns+a1jEgS0TymB77M5GSEDi+7NcergfBw7YFq5/oYy5rvCXxxI3SKYFQ2Nv
    iVH+NR5JgoK2osEyAAAAMQDJ84TH8Lmai9TkDAwpxHOTwPkzahrsojukV2Nn+EW7zZfGjb
    NbIK63wVJDre50j/UAAAATZml4dHVyZS1wMzg0QGNsYXZpcwECAwQ=
    -----END OPENSSH PRIVATE KEY-----
    """

    private let ecdsaP521PEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
    1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQBA0JO9UX/tYX7Fp9aBa7btEGahw+K
    cSBF7hccZVr6v5oYB35f4gTTizitzHn+8CnZ30VEoIpnVXD27dZHW/HLGLYBF+iZ2q6Mgl
    5UQDo8Ghr/LwYX4Upnvb3z6RO/91RGRGDqIIaFVmx4mw+rlNK24aqn6S1v6o+IU3yWRdN4
    VbXLuhwAAAEYxbV/TMW1f0wAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
    AAAIUEAQNCTvVF/7WF+xafWgWu27RBmocPinEgRe4XHGVa+r+aGAd+X+IE04s4rcx5/vAp
    2d9FRKCKZ1Vw9u3WR1vxyxi2ARfomdqujIJeVEA6PBoa/y8GF+FKZ7298+kTv/dURkRg6i
    CGhVZseJsPq5TStuGqp+ktb+qPiFN8lkXTeFW1y7ocAAAAQgFJDxmZA+Q/W2vaxnMdJGGH
    XYE9fbAloYdib4IY+XRRKzPB1elUYWuCSF1cgqGzNnftbCGAbMhi4/f0e1j7/HvZiAAAAB
    NmaXh0dXJlLXA1MjFAY2xhdmlzAQIDBAUGBw==
    -----END OPENSSH PRIVATE KEY-----
    """

    private let rsaPEM = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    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
    -----END OPENSSH PRIVATE KEY-----
    """

    func testParsesEd25519() throws {
        let key = try OpenSSHKeyParser.parse(pem: ed25519PEM)
        XCTAssertEqual(key.kind, .softwareEd25519)
        XCTAssertEqual(key.comment, "fixture@clavis")
        XCTAssertEqual(key.secret.data.count, 32)
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(),
                       "AAAAC3NzaC1lZDI1NTE5AAAAIA42IhRX/WbXPjd6koVaws5ffB20qdJDtnHLgi4U8jxe")
    }

    func testParsesECDSAP256() throws {
        let key = try OpenSSHKeyParser.parse(pem: ecdsaPEM)
        XCTAssertEqual(key.kind, .softwareP256)
        XCTAssertEqual(key.comment, "fixture-p256@clavis")
        XCTAssertEqual(key.secret.data.count, 32)
        XCTAssertEqual(key.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFNK6/nlr11SF8PoVMEStGPHnAsGpYfcMJf+IUhMzCT0HLGTg72Vmf22QUHke6NY2Ef/jG0AYpUB2wZhbkvCc88=")
    }

    func testParsesECDSAP384AndP521() throws {
        let p384 = try OpenSSHKeyParser.parse(pem: ecdsaP384PEM)
        XCTAssertEqual(p384.kind, .softwareP384)
        XCTAssertEqual(p384.comment, "fixture-p384@clavis")
        XCTAssertEqual(p384.secret.data.count, 48)
        XCTAssertEqual(p384.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBII8BLICNteoev0DygQdCFtsAHA7ESz//7WLueSLoAwX6QHfzzs1FtzbPmtYxIEtE8pge+zORkhA4vuzXHq4HwcO2Bauf6GMua7wl8cSN0imBUNjb4lR/jUeSYKCtqLBMg==")

        let p521 = try OpenSSHKeyParser.parse(pem: ecdsaP521PEM)
        XCTAssertEqual(p521.kind, .softwareP521)
        XCTAssertEqual(p521.comment, "fixture-p521@clavis")
        XCTAssertEqual(p521.secret.data.count, 66)
        XCTAssertEqual(p521.publicKeyBlob.base64EncodedString(),
                       "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEDQk71Rf+1hfsWn1oFrtu0QZqHD4pxIEXuFxxlWvq/mhgHfl/iBNOLOK3Mef7wKdnfRUSgimdVcPbt1kdb8csYtgEX6JnaroyCXlRAOjwaGv8vBhfhSme9vfPpE7/3VEZEYOoghoVWbHibD6uU0rbhqqfpLW/qj4hTfJZF03hVtcu6HA==")
    }

    func testParsesRSAAndRebuildsSignablePKCS1() throws {
        let key = try OpenSSHKeyParser.parse(pem: rsaPEM)
        XCTAssertEqual(key.kind, .softwareRSA)
        XCTAssertEqual(key.comment, "fixture-rsa@clavis")
        XCTAssertGreaterThan(key.secret.data.count, 1000)
        XCTAssertEqual(SSHKeyFormat.rsaModulusBits(key.publicKeyBlob), 3072)
        let secKey = try KeychainService.rsaPrivateKey(fromPKCS1: key.secret.data)
        XCTAssertEqual(KeychainService.rsaPublicKeyBlob(from: secKey), key.publicKeyBlob)

        // The CRT exponents are rebuilt from n/e/d/p/q; a wrong dP/dQ would
        // make SecKey produce an unverifiable signature.
        let message = Data("imported rsa fixture".utf8)
        var error: Unmanaged<CFError>?
        let signature = SecKeyCreateSignature(
            secKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            message as CFData,
            &error
        ) as Data?
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(secKey))
        XCTAssertTrue(SecKeyVerifySignature(
            publicKey,
            .rsaSignatureMessagePKCS1v15SHA256,
            message as CFData,
            try XCTUnwrap(signature) as CFData,
            nil
        ))
    }

    func testExportedOpenSSHKeysParseBack() throws {
        let fixtures = [
            try OpenSSHKeyParser.parse(pem: ed25519PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaPEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP384PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP521PEM),
            try OpenSSHKeyParser.parse(pem: rsaPEM)
        ]

        for fixture in fixtures {
            let pem = try OpenSSHKeyExporter.pem(
                kind: fixture.kind,
                publicKeyBlob: fixture.publicKeyBlob,
                secret: fixture.secret.data,
                comment: fixture.comment
            )
            XCTAssertTrue(pem.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----"))
            let parsed = try OpenSSHKeyParser.parse(pem: pem)
            XCTAssertEqual(parsed.kind, fixture.kind)
            XCTAssertEqual(parsed.publicKeyBlob, fixture.publicKeyBlob)
            XCTAssertEqual(parsed.secret.data, fixture.secret.data)
            XCTAssertEqual(parsed.comment, fixture.comment)
        }
    }

    func testExportedKeysAreAcceptedBySystemSSHKeygen() throws {
        guard FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen") else {
            throw XCTSkip("ssh-keygen is not available")
        }
        let fixtures = [
            try OpenSSHKeyParser.parse(pem: ed25519PEM),
            try OpenSSHKeyParser.parse(pem: ecdsaP384PEM),
            try OpenSSHKeyParser.parse(pem: rsaPEM)
        ]
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisExportTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        for (index, fixture) in fixtures.enumerated() {
            let url = directory.appendingPathComponent("key-\(index)")
            let pem = try OpenSSHKeyExporter.pem(
                kind: fixture.kind,
                publicKeyBlob: fixture.publicKeyBlob,
                secret: fixture.secret.data,
                comment: fixture.comment
            )
            try Data(pem.utf8).write(to: url)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: url.path
            )

            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
            process.arguments = ["-y", "-P", "", "-f", url.path]
            let stdout = Pipe()
            let stderr = Pipe()
            process.standardOutput = stdout
            process.standardError = stderr
            try process.run()
            process.waitUntilExit()
            let output = String(
                data: stdout.fileHandleForReading.readDataToEndOfFile(),
                encoding: .utf8
            ) ?? ""
            XCTAssertEqual(
                process.terminationStatus,
                0,
                "ssh-keygen rejected \(fixture.kind): \(String(data: stderr.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "")"
            )
            let expected = SSHKeyFormat.authorizedKeysLine(
                keyBlob: fixture.publicKeyBlob,
                comment: fixture.comment
            )
            XCTAssertEqual(
                output.trimmingCharacters(in: .whitespacesAndNewlines),
                expected
            )
        }
    }

    func testRejectsEncryptedKey() throws {
        let encrypted = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD05QgGsN
        oVT1GPyhXx57b2AAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIPHtSjhNeYADr7oq
        A0RUgOveywCGuDApeSpY1ikPVm5hAAAAoOBXD1ECvGf7xmyUYixN3kpnCovQfdFRe5jtzl
        wJ5gQMeHReEnH9upuihi2QlK0d4D4M7UcMwX7drkkaTQ3EF1Kw5yrbA5w1WTENl/ufoazE
        1eZijYq5PkxeLAU0l8fywSmnC0yc77Fj4zrGtSVe5ofMwjmzNWOqASZJ4CITHZ3V4ErUHQ
        uV0GeGCpGJEteJSBEJ1TRzIcZ24OJFVLg4iao=
        -----END OPENSSH PRIVATE KEY-----
        """
        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: encrypted)) { error in
            let reason = L10n.t("密钥带有口令加密。请先在终端运行 ssh-keygen -p -f <私钥> -N \"\" 临时移除口令，再导入并删除临时文件。")
            XCTAssertEqual(error.localizedDescription, L10n.t("无法导入密钥：%@", reason))
        }
    }

    func testRejectsGarbage() {
        XCTAssertThrowsError(try OpenSSHKeyParser.parse(pem: "not a key"))
    }
}
