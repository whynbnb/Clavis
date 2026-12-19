import XCTest
import CryptoKit
@testable import Clavis

final class KeychainServiceTests: XCTestCase {
    /// Regression test for the file-keychain fallback: `kSecAttrAccessControl`
    /// is rejected with `errSecMissingEntitlement` (-34018) when the app has no
    /// provisioning profile, so software keys must still be storable.
    func testSoftwareKeyWithProtectionSurvivesFallbackKeychain() throws {
        let id = UUID()
        let seed = Data((0..<32).map { UInt8($0) })
        defer { try? KeychainService.deleteSoftwareKey(id: id) }

        try KeychainService.storeSoftwareKey(
            id: id,
            seed: seed,
            protection: .biometryCurrentSet
        )

        XCTAssertTrue(KeychainService.softwareKeyExists(id: id))
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: id, context: nil), seed)
    }

    /// The fallback must not lose or truncate binary key material.
    func testSoftwareKeyRoundTripPreservesAllByteValues() throws {
        let id = UUID()
        var seed = Data()
        for value in 0..<32 { seed.append(UInt8((value * 7) % 256)) }
        defer { try? KeychainService.deleteSoftwareKey(id: id) }

        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: .userPresence)
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: id, context: nil), seed)
    }

    func testSoftwareKeyRejectsEmptyOrOversizedMaterial() {
        let id = UUID()
        XCTAssertThrowsError(
            try KeychainService.storeSoftwareKey(id: id, seed: Data(), protection: .none)
        )
        XCTAssertThrowsError(
            try KeychainService.storeSoftwareKey(
                id: id,
                seed: Data(repeating: 0, count: 16 * 1024 + 1),
                protection: .none
            )
        )
    }

    func testPrivateKeyExportRequiresCreationPermission() async throws {
        let id = UUID()
        defer { try? KeychainService.deleteSoftwareKey(id: id) }
        let privateKey = P384.Signing.PrivateKey()
        try KeychainService.storeSoftwareKey(
            id: id,
            seed: privateKey.rawRepresentation,
            protection: .none
        )
        let denied = KeyRecord(
            id: id,
            name: "denied",
            kind: .softwareP384,
            publicKeyBlob: SSHKeyFormat.ecdsa(
                curve: .p384,
                x963: privateKey.publicKey.x963Representation
            ),
            protection: .none,
            allowsExport: false
        )
        do {
            _ = try await SigningService.shared.exportOpenSSHPrivateKey(
                record: denied,
                reason: "test"
            )
            XCTFail("Expected export to be denied")
        } catch let error as SigningError {
            XCTAssertEqual(error, .exportNotAllowed)
        }

        var allowed = denied
        allowed.allowsExport = true
        let pem = try await SigningService.shared.exportOpenSSHPrivateKey(
            record: allowed,
            reason: "test"
        )
        let parsed = try OpenSSHKeyParser.parse(pem: pem)
        XCTAssertEqual(parsed.publicKeyBlob, denied.publicKeyBlob)
        XCTAssertEqual(parsed.secret.data, privateKey.rawRepresentation)
    }

    func testSoftwareKeyAcceptsP384Length() throws {
        let id = UUID()
        let seed = Data((0..<48).map { _ in UInt8.random(in: 0...255) })
        defer { try? KeychainService.deleteSoftwareKey(id: id) }
        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: .none)
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: id, context: nil), seed)
    }

    func testFreshSoftwareKeyNeedsNoAuthorization() throws {
        let id = UUID()
        let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        defer { try? KeychainService.deleteSoftwareKey(id: id) }
        try KeychainService.storeSoftwareKey(id: id, seed: seed, protection: .userPresence)
        XCTAssertFalse(KeychainService.softwareKeyNeedsAuthentication(id: id))
        XCTAssertEqual(try KeychainService.readSoftwareKey(id: id, context: nil), seed)
    }

    func testNoSoftwareKeysNeverNeedsKeychainAuthorization() {
        XCTAssertFalse(KeychainService.softwareKeysNeedAuthentication(ids: []))
        XCTAssertTrue(KeychainService.repairSoftwareKeyAccess(ids: []))
    }

    func testMissingSecureEnclaveKeyHasNoPublicBlob() {
        XCTAssertNil(try? KeychainService.secureEnclavePublicKeyBlob(id: UUID()))
    }

    func testMissingSoftwareKeyIsNotTreatedAsUnauthenticated() {
        XCTAssertFalse(KeychainService.softwareKeyNeedsAuthentication(id: UUID()))
    }

    func testAccessRepairTrustsCurrentAppWithoutTouchingKeychain() throws {
        var trusted: SecTrustedApplication?
        XCTAssertEqual(
            SecTrustedApplicationCreateFromPath(
                "/System/Library/CoreServices/Finder.app",
                &trusted
            ),
            errSecSuccess
        )
        let otherApp = try XCTUnwrap(trusted)
        var accessRef: SecAccess?
        XCTAssertEqual(
            SecAccessCreate("clavis-test" as CFString, [otherApp] as CFArray, &accessRef),
            errSecSuccess
        )
        let access = try XCTUnwrap(accessRef)

        XCTAssertEqual(try decryptApplications(in: access).count, 1)
        XCTAssertTrue(KeychainService.updateAccess(access, forceTrustCurrentApp: true))
        XCTAssertEqual(try decryptApplications(in: access).count, 2)
        // A second pass without forcing must not append duplicate entries.
        XCTAssertTrue(KeychainService.updateAccess(access))
        XCTAssertEqual(try decryptApplications(in: access).count, 2)
    }

    private func decryptApplications(in access: SecAccess) throws -> [SecTrustedApplication] {
        var aclList: CFArray?
        XCTAssertEqual(SecAccessCopyACLList(access, &aclList), errSecSuccess)
        let acls = try XCTUnwrap(aclList as? [SecACL])
        let decryptACL = try XCTUnwrap(acls.first { acl in
            ((SecACLCopyAuthorizations(acl) as? [String]) ?? [])
                .contains("ACLAuthorizationDecrypt")
        })
        var applications: CFArray?
        var description: CFString?
        var prompt: SecKeychainPromptSelector = []
        XCTAssertEqual(
            SecACLCopyContents(decryptACL, &applications, &description, &prompt),
            errSecSuccess
        )
        return try XCTUnwrap(applications as? [SecTrustedApplication])
    }
}
