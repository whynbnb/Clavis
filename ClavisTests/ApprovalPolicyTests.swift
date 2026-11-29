import XCTest
@testable import Clavis

final class ApprovalPolicyTests: XCTestCase {
    func testAskPolicyOnlyGrantsWhenUserChoosesReuse() {
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .ask, remember: false, sessionDuration: 300),
            .none
        )
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .ask, remember: true, sessionDuration: 300),
            .timed
        )
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .ask, remember: true, sessionDuration: 0),
            .none
        )
    }

    func testSessionPolicyUsesConfiguredDuration() {
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .allowSession, remember: true, sessionDuration: 300),
            .timed
        )
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .allowSession, remember: true, sessionDuration: 0),
            .none
        )
    }

    func testUntilQuitPolicyIsNotLimitedBySessionDuration() {
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .allowUntilQuit, remember: true, sessionDuration: 0),
            .untilQuit
        )
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .allowUntilQuit, remember: false, sessionDuration: 300),
            .none
        )
    }

    func testSilentAndDenyNeverCreateGrants() {
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .allowSilent, remember: true, sessionDuration: 300),
            .none
        )
        XCTAssertEqual(
            ApprovalCenter.grantScope(policy: .deny, remember: true, sessionDuration: 300),
            .none
        )
    }

    func testOneShotAuthenticationGetsOnlyAShortSession() {
        XCTAssertEqual(SigningService.sessionTTL(for: 0), 10)
        XCTAssertEqual(SigningService.sessionTTL(for: 30), 60)
        XCTAssertEqual(SigningService.sessionTTL(for: 300), 300)
    }

    func testGeneralKeyUpdatePreservesAccessPolicy() {
        let existing = KeyRecord(
            name: "Test",
            kind: .softwareEd25519,
            publicKeyBlob: Data([0]),
            protection: .none,
            accessPolicy: .ask
        )
        var incoming = existing
        incoming.accessPolicy = .allowSilent
        let sanitized = KeyStore.sanitizedForUpdate(incoming, existing: existing)
        XCTAssertEqual(sanitized.accessPolicy, .ask)
        XCTAssertFalse(sanitized.isPolicyEditable)
        XCTAssertTrue(sanitized.isListedInAgent)
    }

    func testPolicyRawValuesStayCompatibleWithBackups() {
        XCTAssertEqual(KeyAccessPolicy.ask.rawValue, "ask")
        XCTAssertEqual(KeyAccessPolicy.allowSession.rawValue, "allowSession")
        XCTAssertEqual(KeyAccessPolicy.allowUntilQuit.rawValue, "allowUntilQuit")
        XCTAssertEqual(KeyAccessPolicy.allowSilent.rawValue, "allowSilent")
        XCTAssertEqual(KeyAccessPolicy.deny.rawValue, "deny")
    }

    func testApprovalCapacityCapsConcurrentRequests() {
        XCTAssertFalse(ApprovalCapacity.isOverloaded(
            ApprovalCapacity.maxPendingPanels - 1,
            limit: ApprovalCapacity.maxPendingPanels
        ))
        XCTAssertTrue(ApprovalCapacity.isOverloaded(
            ApprovalCapacity.maxPendingPanels,
            limit: ApprovalCapacity.maxPendingPanels
        ))
        XCTAssertTrue(ApprovalCapacity.isOverloaded(
            ApprovalCapacity.maxPendingPanels + 1,
            limit: ApprovalCapacity.maxPendingPanels
        ))
        XCTAssertGreaterThan(
            ApprovalCapacity.maxConcurrentRequests,
            ApprovalCapacity.maxPendingPanels
        )
    }
}
