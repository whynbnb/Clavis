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

    func testGeneralKeyUpdatePreservesAccessPolicyAndRuntimeFields() {
        let usedAt = Date(timeIntervalSince1970: 1_700_000_000)
        let existing = KeyRecord(
            name: "Test",
            kind: .softwareEd25519,
            publicKeyBlob: Data([0]),
            protection: .none,
            accessPolicy: .ask,
            needsReenrollment: true,
            lastUsedAt: usedAt
        )
        var incoming = existing
        incoming.accessPolicy = .allowSilent
        incoming.needsReenrollment = false
        incoming.lastUsedAt = nil
        incoming.allowsExport = true
        let sanitized = KeyStore.sanitizedForUpdate(incoming, existing: existing)
        XCTAssertEqual(sanitized.accessPolicy, .ask)
        XCTAssertFalse(sanitized.isPolicyEditable)
        XCTAssertTrue(sanitized.isListedInAgent)
        XCTAssertTrue(sanitized.needsReenrollment)
        XCTAssertEqual(sanitized.lastUsedAt, usedAt)
        XCTAssertNil(sanitized.allowsExport)
    }

    func testAgentServiceRejectsOversizedDataBeforeApproval() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisAgentServiceSizeTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let record = KeyRecord(
            name: "large-test",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(publicKey: Data(repeating: 9, count: 32)),
            protection: .none,
            accessPolicy: .ask
        )
        let keysURL = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: keysURL)
        let store = KeyStore(storageURL: keysURL)
        let audit = AuditLog(storageURL: directory.appendingPathComponent("audit.jsonl"))
        let flag = ApprovalCallFlag()
        let service = AgentService(
            keyStore: store,
            signer: SigningService.shared,
            audit: audit,
            approval: { _ in
                flag.called = true
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .automatic,
                    detail: "should not be called"
                )
            }
        )
        let client = ClientIdentity(
            pid: 4,
            uid: getuid(),
            executablePath: "/usr/bin/test",
            signingIdentifier: nil,
            teamIdentifier: nil
        )
        let response = await service.handle(
            .sign(AgentSignRequestData(
                keyBlob: record.publicKeyBlob,
                data: Data(repeating: 0, count: SigningService.maxSignDataSize + 1),
                flags: 0
            )),
            client: client
        )
        XCTAssertEqual(response, AgentProtocol.failure)
        XCTAssertFalse(flag.called)
        let events = await audit.snapshot()
        XCTAssertEqual(events.first?.kind, .signDenied)
        XCTAssertEqual(events.first?.detail, L10n.t("待签名数据过大。"))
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
    func testDaemonCancelAfterAllowDecisionPreventsSigning() async throws {
        let center = DaemonApprovalCenter(settings: SettingsSnapshot())
        center.hasUIClient = { true }
        var sentContinuation: CheckedContinuation<ControlMessage, Never>?
        center.send = { message in
            guard message.kind == .signRequest else { return }
            sentContinuation?.resume(returning: message)
            sentContinuation = nil
        }

        let blob = SSHKeyFormat.ecdsa(
            curve: .p256,
            x963: Data([0x04]) + Data(repeating: 0x02, count: 64)
        )
        let record = KeyRecord(
            name: "piv",
            kind: .yubikeyPIV,
            publicKeyBlob: blob,
            protection: .userPresence,
            accessPolicy: .ask,
            approvalMode: .panelOnly
        )
        let client = ClientIdentity(
            pid: 1,
            uid: getuid(),
            executablePath: "/usr/bin/test",
            signingIdentifier: nil,
            teamIdentifier: nil
        )
        let request = SignRequest(
            record: record,
            client: client,
            data: Data("cancelled".utf8),
            flags: 0
        )

        let task = Task { @MainActor in
            await center.request(request)
        }
        let _: ControlMessage = await withCheckedContinuation { continuation in
            sentContinuation = continuation
        }
        center.receiveDecision(
            requestID: request.id,
            allow: true,
            remember: false,
            pin: Data([1, 2, 3, 4])
        )
        center.cancelAll(detail: "Agent 已锁定")

        let decision = await task.value
        XCTAssertFalse(decision.action.isAllowed)
        XCTAssertNil(decision.pin)
        XCTAssertEqual(decision.detail, L10n.t("请求已取消"))
    }

    func testAgentServiceDeniesWhenLockedDuringApproval() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisAgentServiceLockTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let record = KeyRecord(
            name: "lock-test",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(publicKey: Data(repeating: 7, count: 32)),
            protection: .none,
            accessPolicy: .ask
        )
        let keysURL = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: keysURL)
        let store = KeyStore(storageURL: keysURL)
        let audit = AuditLog(storageURL: directory.appendingPathComponent("audit.jsonl"))
        let box = AgentServiceBox()
        let service = AgentService(
            keyStore: store,
            signer: SigningService.shared,
            audit: audit,
            approval: { _ in
                if let service = box.service {
                    await service.setLocked(true, detail: "test lock")
                }
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .automatic,
                    detail: "allowed by test"
                )
            }
        )
        box.service = service

        let client = ClientIdentity(
            pid: 2,
            uid: getuid(),
            executablePath: "/usr/bin/test",
            signingIdentifier: nil,
            teamIdentifier: nil
        )
        let response = await service.handle(
            .sign(AgentSignRequestData(
                keyBlob: record.publicKeyBlob,
                data: Data("hello".utf8),
                flags: 0
            )),
            client: client
        )
        XCTAssertEqual(response, AgentProtocol.failure)
        let events = await audit.snapshot()
        XCTAssertEqual(events.first?.kind, .signDenied)
        XCTAssertEqual(events.first?.detail, L10n.t("Agent 已锁定"))
    }

    func testAgentServiceDeniesWhenPolicyRevokedDuringApproval() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ClavisAgentServicePolicyTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let record = KeyRecord(
            name: "revoked-test",
            kind: .softwareEd25519,
            publicKeyBlob: SSHKeyFormat.ed25519(publicKey: Data(repeating: 8, count: 32)),
            protection: .none,
            accessPolicy: .ask,
            policyEditable: true
        )
        let keysURL = directory.appendingPathComponent("keys.json")
        try JSONEncoder.clavis.encode(KeyFile(version: 1, keys: [record])).write(to: keysURL)
        let store = KeyStore(storageURL: keysURL)
        let audit = AuditLog(storageURL: directory.appendingPathComponent("audit.jsonl"))
        let recordID = record.id
        let service = AgentService(
            keyStore: store,
            signer: SigningService.shared,
            audit: audit,
            approval: { _ in
                _ = try? await store.updatePolicy(id: recordID, policy: .deny)
                return ApprovalDecision(
                    action: .allowOnce,
                    pin: nil,
                    source: .automatic,
                    detail: "allowed by test"
                )
            }
        )

        let client = ClientIdentity(
            pid: 3,
            uid: getuid(),
            executablePath: "/usr/bin/test",
            signingIdentifier: nil,
            teamIdentifier: nil
        )
        let response = await service.handle(
            .sign(AgentSignRequestData(
                keyBlob: record.publicKeyBlob,
                data: Data("hello".utf8),
                flags: 0
            )),
            client: client
        )
        XCTAssertEqual(response, AgentProtocol.failure)
        let events = await audit.snapshot()
        XCTAssertEqual(events.first?.kind, .signDenied)
        XCTAssertEqual(events.first?.detail, L10n.t("密钥已不可用或策略已变更"))
    }

    @MainActor
    func testAutoLockSettingChangesNotifyAndSnapshotReflectsThem() {
        let suiteName = "ClavisAutoLockSyncTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        var changes = 0
        store.onChange = { changes += 1 }

        store.lockOnScreenLock = false
        XCTAssertEqual(changes, 1)
        XCTAssertFalse(store.snapshot.lockOnScreenLock)
        XCTAssertTrue(store.snapshot.lockOnSleep)

        store.lockOnSleep = false
        XCTAssertEqual(changes, 2)
        XCTAssertFalse(store.snapshot.lockOnSleep)

        let reloaded = SettingsStore(defaults: defaults)
        XCTAssertFalse(reloaded.lockOnScreenLock)
        XCTAssertFalse(reloaded.lockOnSleep)
    }

    @MainActor
    func testApprovalNotificationSwitchPersistsAndNotifies() {
        let suiteName = "ClavisApprovalNotificationTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        var changes = 0
        store.onChange = { changes += 1 }
        XCTAssertTrue(store.notificationsEnabled)
        store.notificationsEnabled = false
        XCTAssertEqual(changes, 1)
        XCTAssertFalse(store.snapshot.notificationsEnabled)
        XCTAssertTrue(store.notifyOnSignSuccess)

        let reloaded = SettingsStore(defaults: defaults)
        XCTAssertFalse(reloaded.notificationsEnabled)
        XCTAssertTrue(reloaded.notifyOnSignSuccess)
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

private final class AgentServiceBox: @unchecked Sendable {
    var service: AgentService?
}

private final class ApprovalCallFlag: @unchecked Sendable {
    var called = false
}
