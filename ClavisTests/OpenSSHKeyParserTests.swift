import XCTest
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
