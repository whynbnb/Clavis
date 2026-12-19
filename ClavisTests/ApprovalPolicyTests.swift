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

    @MainActor
    func testSignSuccessNotificationDefaultsOnAndPersists() {
        let suiteName = "ClavisSignSuccessNotificationTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        XCTAssertTrue(store.notifyOnSignSuccess)
        XCTAssertTrue(store.snapshot.resolvedNotifyOnSignSuccess)
        XCTAssertTrue(NotificationService.shouldPostSignSuccess(settings: store.snapshot))

        store.notifyOnSignSuccess = false
        let reloaded = SettingsStore(defaults: defaults)
        XCTAssertFalse(reloaded.notifyOnSignSuccess)
        XCTAssertFalse(reloaded.snapshot.resolvedNotifyOnSignSuccess)
        XCTAssertFalse(NotificationService.shouldPostSignSuccess(settings: reloaded.snapshot))
    }

    func testLegacySettingsSnapshotDefaultsSignSuccessNotificationOn() throws {
        let legacy = """
        {"approvalTimeout":60,"sessionGrantDuration":300,"allowPasswordFallback":true,"notificationsEnabled":true,"notifyWhenActive":false,"soundEnabled":true,"lockOnScreenLock":true,"lockOnSleep":true,"menuBarMode":"always","menuBarDisplayDuration":15}
        """
        let decoded = try JSONDecoder().decode(SettingsSnapshot.self, from: Data(legacy.utf8))
        XCTAssertNil(decoded.notifyOnSignSuccess)
        XCTAssertTrue(decoded.resolvedNotifyOnSignSuccess)

        let disabled = legacy.replacingOccurrences(
            of: "}",
            with: ",\"notifyOnSignSuccess\":false}"
        )
        let decodedDisabled = try JSONDecoder().decode(
            SettingsSnapshot.self,
            from: Data(disabled.utf8)
        )
        XCTAssertFalse(decodedDisabled.resolvedNotifyOnSignSuccess)
    }

    func testSuccessNotificationIsNotRoutedAsApprovalRequest() {
        XCTAssertTrue(NotificationService.isSuccessNotification(
            userInfo: ["kind": NotificationService.successKind]
        ))
        XCTAssertFalse(NotificationService.isSuccessNotification(
            userInfo: ["requestID": UUID().uuidString]
        ))
    }
}
