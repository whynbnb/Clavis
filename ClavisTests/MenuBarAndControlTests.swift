import XCTest
@testable import Clavis

final class MenuBarAndControlTests: XCTestCase {
    @MainActor
    func testMenuBarSettingsDefaultAndPersistence() {
        let suiteName = "ClavisMenuBarTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        XCTAssertEqual(store.menuBarMode, .always)
        XCTAssertEqual(store.menuBarDisplayDuration, 15)
        XCTAssertTrue(store.showMenuBarWhenLocked)

        store.menuBarMode = .onDemand
        store.menuBarDisplayDuration = 30
        store.showMenuBarWhenLocked = false
        store.menuBarMode = .always
        store.menuBarDisplayDuration = 9_999
        XCTAssertEqual(store.menuBarDisplayDuration, 300)
        XCTAssertEqual(defaults.double(forKey: "clavis.menuBarDisplayDuration"), 300)

        let reloaded = SettingsStore(defaults: defaults)
        XCTAssertEqual(reloaded.menuBarMode, .always)
        XCTAssertEqual(reloaded.menuBarDisplayDuration, 300)
        XCTAssertFalse(reloaded.showMenuBarWhenLocked)
    }

    @MainActor
    func testInAppRuntimeNormalizesStaleQuitAfterUseMode() {
        let suiteName = "ClavisRuntimeNormalizeTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(AgentRuntimeMode.inApp.rawValue, forKey: "clavis.agentRuntimeMode")
        defaults.set(MenuBarMode.quitAfterUse.rawValue, forKey: "clavis.menuBarMode")
        let store = SettingsStore(defaults: defaults)
        XCTAssertEqual(store.agentRuntimeMode, .inApp)
        XCTAssertEqual(store.menuBarMode, .onDemand)
    }

    @MainActor
    func testAgentRuntimeModeDefaultAndPersistence() {
        let suiteName = "ClavisRuntimeModeTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        XCTAssertEqual(store.agentRuntimeMode, .background)
        XCTAssertEqual(AgentRuntimeMode.allCases.count, 2)

        store.agentRuntimeMode = .inApp
        let reloaded = SettingsStore(defaults: defaults)
        XCTAssertEqual(reloaded.agentRuntimeMode, .inApp)
    }

    @MainActor
    func testSettingsSnapshotCarriesAutoLockSettings() {
        let suiteName = "ClavisAutoLockTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = SettingsStore(defaults: defaults)
        store.lockOnScreenLock = false
        store.lockOnSleep = false
        let snapshot = store.snapshot
        XCTAssertFalse(snapshot.lockOnScreenLock)
        XCTAssertFalse(snapshot.lockOnSleep)
    }

    @MainActor
    func testBackgroundLaunchSkipsApprovalPanelsWhenHidingWindows() {
        XCTAssertTrue(AppDelegate.shouldHideInBackground(
            level: .normal,
            isPanel: false,
            hasAttachedSheet: false
        ))
        XCTAssertFalse(AppDelegate.shouldHideInBackground(
            level: .modalPanel,
            isPanel: false,
            hasAttachedSheet: false
        ))
        XCTAssertFalse(AppDelegate.shouldHideInBackground(
            level: .normal,
            isPanel: true,
            hasAttachedSheet: false
        ))
        XCTAssertFalse(AppDelegate.shouldHideInBackground(
            level: .normal,
            isPanel: false,
            hasAttachedSheet: true
        ))
    }

    func testMenuBarModeChangeRearmsAutoHide() {
        XCTAssertTrue(MenuBarState.shouldScheduleIdle(
            modeChanged: true,
            durationChanged: false,
            isInserted: true
        ))
        XCTAssertTrue(MenuBarState.shouldScheduleIdle(
            modeChanged: false,
            durationChanged: true,
            isInserted: true
        ))
        XCTAssertFalse(MenuBarState.shouldScheduleIdle(
            modeChanged: false,
            durationChanged: false,
            isInserted: true
        ))
        XCTAssertFalse(MenuBarState.shouldScheduleIdle(
            modeChanged: true,
            durationChanged: true,
            isInserted: false
        ))
    }

    func testLockedReminderKeepsMenuBarVisible() {
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: false,
            locked: true,
            keepsVisibleWhenLocked: true
        ))
        XCTAssertFalse(MenuBarState.isVisible(
            inserted: false,
            locked: true,
            keepsVisibleWhenLocked: false
        ))
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: true,
            locked: false,
            keepsVisibleWhenLocked: true
        ))
        XCTAssertFalse(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: true
        ))
    }

    func testUnavailableAgentForcesMenuBarVisible() {
        // Completely unavailable must stay visible even when the lock
        // reminder is off and the mode would normally hide the icon.
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: false,
            authenticationRequired: false,
            unavailable: true
        ))
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: true,
            authenticationRequired: false,
            unavailable: true
        ))
        XCTAssertFalse(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: false,
            authenticationRequired: false,
            unavailable: false
        ))
        XCTAssertEqual(
            MenuBarController.statusSymbolName(
                agentRunning: true,
                locked: false,
                authenticationRequired: false,
                unavailable: true
            ),
            "circle.slash"
        )
        XCTAssertEqual(
            MenuBarController.statusDescription(
                locked: false,
                authenticationRequired: false,
                unavailable: true
            ),
            L10n.t("Clavis：Agent 不可用")
        )
    }

    func testMenuBarErrorOutranksHiddenMode() {
        // Hidden mode keeps the icon hidden while normal.
        XCTAssertFalse(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: false,
            authenticationRequired: false,
            unavailable: false,
            hasError: false
        ))
        // Any error (for example failed background-agent replacement while
        // the fallback still serves) forces the icon visible.
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: false,
            authenticationRequired: false,
            unavailable: false,
            hasError: true
        ))
        XCTAssertEqual(
            MenuBarController.statusSymbolName(
                agentRunning: true,
                locked: false,
                authenticationRequired: false,
                unavailable: false,
                agentError: true
            ),
            "exclamationmark.triangle.fill"
        )
        XCTAssertEqual(
            MenuBarController.statusDescription(
                locked: false,
                authenticationRequired: false,
                unavailable: false,
                agentError: true
            ),
            L10n.t("Clavis：Agent 异常")
        )
    }

    func testAgentIssueErrorPriorityPolicy() {
        XCTAssertFalse(AppModel.hasMenuBarError(
            backendStarted: false,
            agentEnabled: true,
            agentUnavailable: false,
            hasExplicitError: true
        ))
        XCTAssertFalse(AppModel.hasMenuBarError(
            backendStarted: true,
            agentEnabled: false,
            agentUnavailable: false,
            hasExplicitError: true
        ))
        XCTAssertFalse(AppModel.hasMenuBarError(
            backendStarted: true,
            agentEnabled: true,
            agentUnavailable: false,
            hasExplicitError: false
        ))
        XCTAssertTrue(AppModel.hasMenuBarError(
            backendStarted: true,
            agentEnabled: true,
            agentUnavailable: false,
            hasExplicitError: true
        ))
        XCTAssertTrue(AppModel.hasMenuBarError(
            backendStarted: true,
            agentEnabled: true,
            agentUnavailable: true,
            hasExplicitError: false
        ))
    }

    func testAgentAvailabilityPolicy() {
        // Before backend startup completes there is no failure banner yet.
        XCTAssertFalse(AppModel.isAgentUnavailable(
            backendStarted: false,
            agentEnabled: true,
            agentRunning: false
        ))
        // Intentionally stopped is not an availability failure.
        XCTAssertFalse(AppModel.isAgentUnavailable(
            backendStarted: true,
            agentEnabled: false,
            agentRunning: false
        ))
        XCTAssertFalse(AppModel.isAgentUnavailable(
            backendStarted: true,
            agentEnabled: true,
            agentRunning: true
        ))
        XCTAssertTrue(AppModel.isAgentUnavailable(
            backendStarted: true,
            agentEnabled: true,
            agentRunning: false
        ))
    }

    func testStaleDaemonBuildDetection() {
        XCTAssertTrue(DaemonLauncher.isStaleBuild(recorded: "1.4|4|abc", current: "1.4|5|def"))
        XCTAssertFalse(DaemonLauncher.isStaleBuild(recorded: "1.4|5|abc", current: "1.4|5|abc"))
        // Older daemons did not write a build file; other checks handle them.
        XCTAssertFalse(DaemonLauncher.isStaleBuild(recorded: nil, current: "1.4|5|abc"))

        XCTAssertTrue(AppModel.isCurrentDaemonBuild(
            reported: "1.4|5|abc",
            current: "1.4|5|abc"
        ))
        XCTAssertFalse(AppModel.isCurrentDaemonBuild(
            reported: "1.4|4|old",
            current: "1.4|5|abc"
        ))
        // A daemon that does not report its build predates build reporting.
        XCTAssertFalse(AppModel.isCurrentDaemonBuild(
            reported: nil,
            current: "1.4|5|abc"
        ))
    }

    @MainActor
    func testUnauthenticatedReminderKeepsMenuBarVisible() {
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: true,
            authenticationRequired: true
        ))
        XCTAssertFalse(MenuBarState.isVisible(
            inserted: false,
            locked: false,
            keepsVisibleWhenLocked: false,
            authenticationRequired: true
        ))
        XCTAssertTrue(MenuBarState.isVisible(
            inserted: true,
            locked: false,
            keepsVisibleWhenLocked: true,
            authenticationRequired: true
        ))
        XCTAssertEqual(
            MenuBarController.statusSymbolName(
                agentRunning: true,
                locked: false,
                authenticationRequired: true
            ),
            "key.slash.fill"
        )
        XCTAssertEqual(
            MenuBarController.statusSymbolName(
                agentRunning: true,
                locked: true,
                authenticationRequired: true
            ),
            "key.slash.fill"
        )
        XCTAssertEqual(
            MenuBarController.statusSymbolName(
                agentRunning: false,
                locked: true,
                authenticationRequired: true
            ),
            "circle.slash"
        )
        XCTAssertEqual(
            MenuBarController.statusDescription(locked: true, authenticationRequired: true),
            L10n.t("Clavis：未认证，需要授权钥匙串访问")
        )
        XCTAssertEqual(
            MenuBarController.statusDescription(locked: true, authenticationRequired: false),
            L10n.t("Clavis：Agent 已锁定，需要解锁")
        )
    }

    func testLastWindowCloseQuitsOnlyWithoutResidentMenuBar() {
        XCTAssertFalse(AppModel.shouldQuitAfterLastWindowClosed(
            menuBarResident: true,
            canQuitUI: true
        ))
        XCTAssertTrue(AppModel.shouldQuitAfterLastWindowClosed(
            menuBarResident: false,
            canQuitUI: true
        ))
        // An in-app agent depends on the UI process; never end the only agent.
        XCTAssertFalse(AppModel.shouldQuitAfterLastWindowClosed(
            menuBarResident: false,
            canQuitUI: false
        ))
    }

    func testAutoQuitRequiresConnectedBackgroundAgent() {
        XCTAssertFalse(AppModel.allowsAutoQuit(
            agentEnabled: true,
            usingDaemon: false,
            daemonConnected: false
        ))
        XCTAssertFalse(AppModel.allowsAutoQuit(
            agentEnabled: true,
            usingDaemon: true,
            daemonConnected: false
        ))
        XCTAssertTrue(AppModel.allowsAutoQuit(
            agentEnabled: true,
            usingDaemon: true,
            daemonConnected: true
        ))
        // With the agent intentionally disabled there is nothing to preserve.
        XCTAssertTrue(AppModel.allowsAutoQuit(
            agentEnabled: false,
            usingDaemon: false,
            daemonConnected: false
        ))
        // Never auto-quit away the menu bar while the agent is unavailable:
        // the icon carries the failure notice and quit controls.
        XCTAssertFalse(AppModel.allowsAutoQuit(
            agentEnabled: true,
            usingDaemon: true,
            daemonConnected: true,
            agentUnavailable: true
        ))
        // Errors outrank “quit after use” even when the daemon channel is up.
        XCTAssertFalse(AppModel.allowsAutoQuit(
            agentEnabled: true,
            usingDaemon: true,
            daemonConnected: true,
            hasAgentError: true
        ))
    }

    func testLoginItemStatusSettlesWithoutWaitingForEnableOnRemoval() {
        XCTAssertFalse(AppModel.loginItemStatusSettled(.notRegistered, enabled: true))
        XCTAssertFalse(AppModel.loginItemStatusSettled(.notFound, enabled: true))
        XCTAssertTrue(AppModel.loginItemStatusSettled(.enabled, enabled: true))
        XCTAssertTrue(AppModel.loginItemStatusSettled(.requiresApproval, enabled: true))

        // Turning a switch off must finish as soon as the item stops being
        // enabled; waiting for `.enabled` here caused a three-second stall.
        XCTAssertTrue(AppModel.loginItemStatusSettled(.notRegistered, enabled: false))
        XCTAssertTrue(AppModel.loginItemStatusSettled(.notFound, enabled: false))
        XCTAssertTrue(AppModel.loginItemStatusSettled(.requiresApproval, enabled: false))
        XCTAssertFalse(AppModel.loginItemStatusSettled(.enabled, enabled: false))
    }

    func testMenuBarApprovalModeFlags() {        let mode = NotificationMode.menuBar
        XCTAssertTrue(mode.includesMenuBar)
        XCTAssertFalse(mode.includesPanel)
        XCTAssertFalse(mode.includesNotification)

        XCTAssertTrue(NotificationMode.panelOnly.includesPanel)
        XCTAssertFalse(NotificationMode.panelOnly.includesNotification)
        XCTAssertTrue(NotificationMode.notificationOnly.includesNotification)
        XCTAssertFalse(NotificationMode.notificationOnly.includesPanel)
    }

    func testKeyRecordMenuBarApprovalModeRoundTrip() throws {
        let record = KeyRecord(
            name: "Menu",
            kind: .softwareEd25519,
            publicKeyBlob: Data([1, 2, 3]),
            protection: .none,
            approvalMode: .menuBar
        )
        let data = try JSONEncoder.clavis.encode(record)
        let decoded = try JSONDecoder.clavis.decode(KeyRecord.self, from: data)
        XCTAssertEqual(decoded.resolvedApprovalMode, .menuBar)
    }

    func testControlMessageSignRequestRoundTrip() {
        let record = KeyRecord(
            name: "Control",
            kind: .softwareEd25519,
            publicKeyBlob: Data([4, 5, 6]),
            protection: .none,
            accessPolicy: .ask,
            approvalMode: .menuBar
        )
        let client = ClientIdentity(
            pid: 123,
            uid: 501,
            executablePath: "/usr/bin/test",
            signingIdentifier: "me.whynbnb.ClavisTests",
            teamIdentifier: nil
        )
        let request = SignRequest(
            record: record,
            client: client,
            data: Data("hello".utf8),
            flags: 0
        )
        let message = ControlMessage(kind: .signRequest, request: request)
        guard let framed = ControlFraming.encode(message) else {
            return XCTFail("encode failed")
        }
        XCTAssertEqual(framed.last, 0x0A)
        let decoded = ControlFraming.decode(Data(framed.dropLast()))
        XCTAssertEqual(decoded?.kind, .signRequest)
        XCTAssertEqual(decoded?.request?.id, request.id)
        XCTAssertEqual(decoded?.request?.record.resolvedApprovalMode, .menuBar)
        XCTAssertEqual(decoded?.request?.client.displayName, "test")
        XCTAssertEqual(decoded?.request?.dataSize, 5)
    }
}
