import Foundation
import AppKit
import Darwin
import Observation
import Security
import ServiceManagement
import UniformTypeIdentifiers
import UserNotifications

@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    let keyStore: KeyStore
    let signer = SigningService.shared
    let audit: AuditLog
    let settings = SettingsStore()
    let agent: AgentService
    let backup: BackupService
    let control = ControlClient()

    var keys: [KeyRecord] = []
    var activities: [AuditEvent] = []
    var agentRunning = false {
        didSet {
            guard agentRunning != oldValue else { return }
            refreshAgentUnavailable()
        }
    }
    var daemonConnected = false
    var usingDaemon = false
    /// True when the user wants an agent but neither the background daemon
    /// nor the in-process fallback is serving SSH. The menu bar forces its
    /// icon visible in this state so the failure and quit controls are always
    /// reachable.
    private(set) var agentUnavailable = false {
        didSet {
            guard agentUnavailable != oldValue else { return }
            MenuBarState.shared.setUnavailable(agentUnavailable)
            refreshMenuBarError()
        }
    }
    /// Set when an old/incompatible background agent could not be replaced.
    /// Kept separate from `agentUnavailable` because the in-process fallback
    /// may still be serving SSH while the background agent replacement failed.
    private(set) var daemonReplacementError: String? {
        didSet {
            guard daemonReplacementError != oldValue else { return }
            refreshMenuBarError()
        }
    }
    var locked = false {
        didSet {
            guard locked != oldValue else { return }
            MenuBarState.shared.setLocked(locked)
        }
    }
    /// The login Keychain is locked or an old file-keychain ACL does not trust
    /// this build yet. Startup only probes without UI; the user triggers the
    /// authorization explicitly from the menu bar or app.
    var authenticationRequired = false {
        didSet {
            guard authenticationRequired != oldValue else { return }
            MenuBarState.shared.setAuthenticationRequired(authenticationRequired)
        }
    }
    var socketPath = AppPaths.socketURL.path
    var agentError: String? {
        didSet {
            guard agentError != oldValue else { return }
            refreshMenuBarError()
        }
    }
    var notificationStatus: UNAuthorizationStatus = .notDetermined
    var launchAtLogin = false
    var launchAtLoginStatus: SMAppService.Status = .notRegistered
    var launchAtLoginPending = false
    /// Inline failure shown under the matching switch. Login-item problems are
    /// deliberately not alerts: the user only needs to see that the switch did
    /// not take effect, right where they flipped it.
    var launchAtLoginError: String?
    var backgroundAgentAtLogin = false
    var backgroundAgentLoginStatus: SMAppService.Status = .notRegistered
    var backgroundAgentLoginPending = false
    var backgroundAgentLoginError: String? {
        didSet {
            guard backgroundAgentLoginError != oldValue else { return }
            refreshMenuBarError()
        }
    }
    var isBusy = false
    var alertTitle = "Clavis"
    var alertMessage: String?
    /// Which section the integrations window should reveal next.
    var integrationSection: IntegrationSection = .terminal

    @ObservationIgnored private var localServer: AgentServer?
    @ObservationIgnored private var startTask: Task<Void, Never>?
    @ObservationIgnored private var observers: [NSObjectProtocol] = []
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var loginItemDesired: [LoginItemTarget: Bool] = [:]
    @ObservationIgnored private var pendingDaemonLock = false
    /// Authoritative lock intent across daemon/fallback handovers.
    @ObservationIgnored private var desiredLocked = false
    @ObservationIgnored private var forceDaemonRestart = false
    @ObservationIgnored private var startingLocalAgent = false
    @ObservationIgnored private var appliedRuntimeMode: AgentRuntimeMode?
    @ObservationIgnored private var runtimeModeTask: Task<Void, Never>?
    @ObservationIgnored private var lastProbedSoftwareKeyIDs: [UUID] = []
    @ObservationIgnored private var lastKeychainProbeAt: Date?
    @ObservationIgnored private var backendStarted = false
    @ObservationIgnored private var lastDaemonAgentRunning: Bool?
    @ObservationIgnored private var daemonBuild: String?
    @ObservationIgnored private var bootstrapInFlight = false
    @ObservationIgnored private var recoveryTask: Task<Void, Never>?
    @ObservationIgnored private var pendingClearGrants = false

    init() {
        #if DEBUG
        Self.resetDevDataIfRequested()
        #endif
        keyStore = KeyStore()
        audit = AuditLog()
        let notificationSettings = settings
        agent = AgentService(
            keyStore: keyStore,
            signer: signer,
            audit: audit,
            approval: { request in
                await ApprovalCenter.shared.request(request)
            },
            onSignatureSuccess: { request in
                NotificationService.shared.postSignSucceeded(
                    request,
                    settings: notificationSettings.snapshot
                )
            }
        )
        backup = BackupService(keyStore: keyStore, signer: signer, audit: audit)
        AppTheme.apply(settings.appTheme)
    }

    #if DEBUG
    private static func resetDevDataIfRequested() {
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_RESET_PREFS"] == "1" {
            UserDefaults.standard.removeObject(forKey: AppLanguage.defaultsKey)
            UserDefaults.standard.removeObject(forKey: AppTheme.defaultsKey)
            UserDefaults.standard.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")
        }
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_CLEAR_AUDIT"] == "1" {
            try? FileManager.default.removeItem(at: AppPaths.auditFile)
        }
        guard ProcessInfo.processInfo.environment["CLAVIS_DEV_RESET"] == "1" else { return }
        if let data = try? Data(contentsOf: AppPaths.keysFile),
           let file = try? JSONDecoder.clavis.decode(KeyFile.self, from: data) {
            for record in file.keys {
                switch record.kind {
                case .secureEnclaveP256:
                    try? KeychainService.deleteSecureEnclaveKey(id: record.id)
                case .yubikeyPIV:
                    break
                case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
                    try? KeychainService.deleteSoftwareKey(id: record.id)
                }
            }
        }
        let manager = FileManager.default
        let directory = AppPaths.supportDirectory
        let entries = (try? manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for entry in entries {
            try? manager.removeItem(at: entry)
        }
    }
    #endif

    var sshExportLine: String { AppPaths.sshAuthSockExport }

    var activeKeyCount: Int { keys.filter(\.isUsable).count }

    /// Login items/background agents are only reliable for apps installed in
    /// an Applications folder; macOS may refuse registration from Downloads,
    /// a mounted DMG, or a build directory.
    var isInApplicationsFolder: Bool {
        let folder = Bundle.main.bundleURL
            .deletingLastPathComponent()
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        let homeApplications = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Applications", isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        return folder == "/Applications" || folder == homeApplications
    }

    func start() async {
        if let startTask {
            await startTask.value
            return
        }
        // Run startup in an unstructured task so closing the main window or
        // cancelling a SwiftUI .task cannot abort half-finished initialization.
        // Concurrent callers (AppDelegate and RootView) await the same task.
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.performStart()
        }
        startTask = task
        await task.value
    }

    private func performStart() async {
        // A background-wake marker is only meaningful to the process that was
        // just launched. Clear it as soon as a UI is running.
        UserDefaults.standard.removeObject(forKey: "clavis.backgroundLaunchRequestedAt")
        #if DEBUG
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_MENUBAR_MODE"],
           let mode = MenuBarMode(rawValue: raw) {
            settings.menuBarMode = mode
        }
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_MENUBAR_DURATION"],
           let duration = Double(raw) {
            settings.menuBarDisplayDuration = duration
        }
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_APPROVAL_TIMEOUT"],
           let timeout = Double(raw) {
            settings.approvalTimeout = timeout
        }
        #endif
        ApprovalCenter.shared.updateSettings(settings.snapshot)
        ApprovalCenter.shared.remoteOutcomeHandler = { [weak self] outcome in
            self?.handleRemoteOutcome(outcome) ?? false
        }
        MenuBarState.shared.configure(
            mode: settings.menuBarMode,
            duration: settings.menuBarDisplayDuration,
            keepsVisibleWhenLocked: settings.showMenuBarWhenLocked
        )
        MenuBarState.shared.canQuit = { [weak self] in
            self?.canQuitUI() ?? true
        }
        settings.onChange = { [weak self] in
            self?.applySettings()
        }
        NotificationService.shared.registerCategories()
        await refreshNotificationStatus()
        await refresh()
        refreshLaunchAtLogin()
        refreshBackgroundAgentLoginStatus()
        // The XCTest host launches the real app; never let tests rewrite the
        // user's keychain ACLs or login items.
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil {
            await reconcileAgentRegistration()
        }
        #if DEBUG
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_REGISTER_AGENT"] == "1" {
            setBackgroundAgentAtLogin(true)
            devLog("background agent register requested")
        }
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_UNREGISTER_AGENT"] == "1" {
            setBackgroundAgentAtLogin(false)
            devLog("background agent unregister requested")
        }
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_LAUNCH_AT_LOGIN"] {
            setLaunchAtLogin(raw == "1")
            devLog("launch at login status: \(String(describing: launchAtLoginStatus)) error: \(launchAtLoginError ?? "nil")")
        }
        #endif
        installObservers()

        control.onConnect = { [weak self] in
            guard let self else { return }
            guard Self.isCurrentDaemonBuild(
                reported: self.daemonBuild,
                current: DaemonLauncher.currentBuildIdentity
            ) else {
                // A stale daemon accepted the handshake during reconnect.
                self.forceDaemonRestart = true
                self.usingDaemon = false
                self.daemonConnected = false
                self.lastDaemonAgentRunning = nil
                self.control.disconnect(reconnect: false)
                self.refreshAgentUnavailable()
                // Initial startup handles replacement in enterBackgroundRuntime;
                // only later reconnects need a separate recovery task.
                if self.backendStarted {
                    self.scheduleBackgroundAgentRecovery(delay: 0)
                }
                return
            }
            self.recoveryTask?.cancel()
            self.recoveryTask = nil
            self.applyDaemonSettings()
            Task { [weak self] in
                await self?.bootstrapBackgroundAgent()
            }
        }
        control.onDisconnect = { [weak self] in
            guard let self else { return }
            self.daemonConnected = false
            self.lastDaemonAgentRunning = nil
            self.daemonBuild = nil
            // Remote requests cannot be approved while the daemon channel is
            // gone; drop their panels instead of leaving stale “authenticating”
            // UI that can never resolve.
            ApprovalCenter.shared.cancelRemotePending(detail: L10n.t("后台 Agent 已断开"))
            self.refreshAgentUnavailable()
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, !self.control.connected else { return }
                guard self.settings.agentRuntimeMode == .background else {
                    // In-app mode disconnected on purpose: keep the local
                    // agent and never reconnect to a daemon.
                    self.usingDaemon = false
                    self.daemonConnected = false
                    if self.settings.agentEnabled, self.localServer == nil {
                        await self.startLocalAgent()
                    }
                    self.refreshAgentUnavailable()
                    return
                }
                guard self.settings.agentEnabled else {
                    self.refreshAgentUnavailable()
                    return
                }
                // Keep signing available while the daemon is down. If a
                // replacement daemon appears, `applyDaemonSettings` stops this
                // in-process server again. The recovery task below retires a
                // stale daemon and re-bootstraps the LaunchAgent.
                if self.localServer == nil {
                    self.usingDaemon = false
                    await self.startLocalAgent()
                }
                self.control.beginReconnecting()
                self.refreshAgentUnavailable()
                self.scheduleBackgroundAgentRecovery()
            }
        }
        control.onMessage = { [weak self] message in
            self?.handleControl(message)
        }

        #if DEBUG
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_SEED"] == "1", keys.isEmpty {
            do {
                let protection: KeyProtection =
                    ProcessInfo.processInfo.environment["CLAVIS_DEV_SEED_PROTECTED"] == "1"
                    ? .userPresence : .none
                let accessPolicy: KeyAccessPolicy
                switch ProcessInfo.processInfo.environment["CLAVIS_DEV_SEED_POLICY"] {
                case "session": accessPolicy = .allowSession
                case "run": accessPolicy = .allowUntilQuit
                case "silent": accessPolicy = .allowSilent
                case "deny": accessPolicy = .deny
                default: accessPolicy = .ask
                }
                let approvalMode: NotificationMode
                switch ProcessInfo.processInfo.environment["CLAVIS_DEV_SEED_APPROVAL"] {
                case "panel": approvalMode = .panelOnly
                case "notification": approvalMode = .notificationOnly
                case "menuBar": approvalMode = .menuBar
                default: approvalMode = .panelAndNotification
                }
                _ = try await keyStore.addSoftwareEd25519Key(
                    name: "开发测试密钥",
                    comment: "dev@clavis",
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: ProcessInfo.processInfo.environment["CLAVIS_DEV_SEED_EDITABLE"] == "1"
                )
                devLog("CLAVIS_DEV_SEED: added key")
            } catch {
                devLog("CLAVIS_DEV_SEED failed: \(error)")
                report(L10n.t("开发密钥创建失败"), error.localizedDescription)
            }
            await refresh()
        }
        #endif

        await startBackend()
        refreshAgentUnavailable()

        #if DEBUG
        // QA hook: exercise the live runtime-mode switch the same way the
        // Settings picker does.
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_SWITCH_RUNTIME"],
           let mode = AgentRuntimeMode(rawValue: raw) {
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(4))
                self?.settings.agentRuntimeMode = mode
                self?.devLog("runtime mode switched to \(mode.rawValue)")
            }
        }
        #endif

        // Keychain ACL repair used to run automatically here. On a locked or
        // freshly reinstalled system that system authorization dialog could
        // collide with login and repeat on every launch. Startup now only
        // performs the read-only probe in `refresh()`; authorization is
        // triggered explicitly by the user from the menu bar or app.
    }

    func refresh() async {
        try? await keyStore.refreshAvailability()
        keys = await keyStore.all()
        activities = await audit.snapshot()
        refreshKeychainAuthenticationState()
        if !usingDaemon {
            locked = await agent.isLocked
        }
    }

    private var softwareKeyIDs: [UUID] {
        keys.filter { $0.kind.isSoftware }.map(\.id)
    }

    private func refreshKeychainAuthenticationState(force: Bool = false) {
        let ids = softwareKeyIDs
        let now = Date()
        let idsChanged = ids != lastProbedSoftwareKeyIDs
        let probeExpired = lastKeychainProbeAt.map {
            now.timeIntervalSince($0) >= 5
        } ?? true
        guard force || idsChanged || authenticationRequired || probeExpired else { return }
        lastProbedSoftwareKeyIDs = ids
        lastKeychainProbeAt = now
        let required = ids.isEmpty
            ? false
            : KeychainService.softwareKeysNeedAuthentication(ids: ids)
        if required != authenticationRequired {
            if required {
                ClavisLog.keys.info("Keychain needs user authorization")
            } else {
                ClavisLog.keys.info("Keychain authorization ready")
            }
        }
        authenticationRequired = required
    }

    /// Synchronous, explicit re-probe used when the user opens a place that
    /// displays the state (menu bar panel/menu, Settings → Security).
    func refreshKeychainAuthenticationNow() {
        refreshKeychainAuthenticationState(force: true)
    }

    /// User-initiated Keychain authorization. Runs only after an explicit tap
    /// on 认证 so macOS may show its password dialog once for locked keychains
    /// or legacy items whose ACL still belongs to an older build.
    func authenticateKeychain() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        let ids = softwareKeyIDs
        let repaired = await Task.detached(priority: .userInitiated) {
            KeychainService.repairSoftwareKeyAccess(ids: ids)
        }.value
        refreshKeychainAuthenticationState(force: true)
        if !repaired || authenticationRequired {
            if !repaired {
                ClavisLog.ui.error("Keychain authorization did not complete for every item")
            }
            report(
                L10n.t("无法完成认证"),
                L10n.t("未能获得钥匙串访问权限。请在系统提示中输入登录密码并允许访问。")
            )
        }
    }

    // MARK: - Backend lifecycle

    /// Starts the SSH agent according to the explicit runtime-mode choice.
    private func startBackend() async {
        appliedRuntimeMode = settings.agentRuntimeMode
        switch settings.agentRuntimeMode {
        case .inApp:
            await enterInAppRuntime()
        case .background:
            await enterBackgroundRuntime()
        }
    }

    private func markBackendStarted() {
        backendStarted = true
        refreshAgentUnavailable()
    }

    /// Pure availability policy: the agent is unavailable only when it should
    /// be running but neither backend is serving SSH. An intentionally stopped
    /// agent (`agentEnabled == false`) and the initial startup window are not
    /// availability failures. Errors such as a failed replacement are tracked
    /// separately so the menu bar shows them even while the fallback serves.
    nonisolated static func isAgentUnavailable(
        backendStarted: Bool,
        agentEnabled: Bool,
        agentRunning: Bool
    ) -> Bool {
        backendStarted && agentEnabled && !agentRunning
    }

    /// A daemon must announce exactly this app's build. Older daemons do not
    /// report a build at all, so they are replaced too.
    nonisolated static func isCurrentDaemonBuild(reported: String?, current: String?) -> Bool {
        guard let reported, let current else { return false }
        return reported == current
    }

    /// Error priority for the menu bar: normal hidden modes stay hidden, but
    /// an agent error must force the icon visible until resolved.
    nonisolated static func hasMenuBarError(
        backendStarted: Bool,
        agentEnabled: Bool,
        agentUnavailable: Bool,
        hasExplicitError: Bool
    ) -> Bool {
        backendStarted && agentEnabled && (agentUnavailable || hasExplicitError)
    }

    private func refreshAgentUnavailable() {
        let unavailable = Self.isAgentUnavailable(
            backendStarted: backendStarted,
            agentEnabled: settings.agentEnabled,
            agentRunning: agentRunning
        )
        if agentUnavailable != unavailable {
            agentUnavailable = unavailable
        }
        refreshMenuBarError()
    }

    private func refreshMenuBarError() {
        let hasExplicitError = explicitAgentError != nil
        MenuBarState.shared.setError(Self.hasMenuBarError(
            backendStarted: backendStarted,
            agentEnabled: settings.agentEnabled,
            agentUnavailable: agentUnavailable,
            hasExplicitError: hasExplicitError
        ))
    }

    private var explicitAgentError: String? {
        guard settings.agentEnabled else { return nil }
        if let error = backgroundAgentLoginError, !error.isEmpty {
            return error
        }
        if let error = daemonReplacementError, !error.isEmpty {
            return error
        }
        if let error = agentError, !error.isEmpty {
            return error
        }
        return nil
    }

    /// True for any agent issue that must be surfaced in the menu bar,
    /// including a failed daemon replacement while the in-process fallback
    /// still serves signing.
    var hasAgentIssue: Bool {
        guard backendStarted, settings.agentEnabled else { return false }
        return agentUnavailable || explicitAgentError != nil
    }

    var agentIssueTitle: String {
        if agentUnavailable { return L10n.t("Agent 不可用") }
        if let error = daemonReplacementError, !error.isEmpty {
            return L10n.t("后台 Agent 替换失败")
        }
        return L10n.t("Agent 异常")
    }

    var agentUnavailableReason: String {
        if let error = explicitAgentError {
            return error
        }
        if settings.agentRuntimeMode == .background {
            if usingDaemon, daemonConnected {
                return L10n.t("后台 Agent 已连接，但 SSH 服务未在监听。")
            }
            if let error = control.lastError, !error.isEmpty {
                return error
            }
            return L10n.t("后台 Agent 没有运行，软件内备用 Agent 也未能启动。")
        }
        return L10n.t("软件内 Agent 未能启动。")
    }

    /// In-app mode: the agent must live and die with this process, so any
    /// daemon left from a previous session is stopped and unregistered.
    private func enterInAppRuntime() async {
        recoveryTask?.cancel()
        recoveryTask = nil
        let daemonWasRunning = control.connected || DaemonLauncher.isRunning()
        if control.connected {
            _ = control.send(ControlMessage(kind: .shutdown))
        }
        control.disconnect(reconnect: false)
        if Task.isCancelled { return }
        if daemonWasRunning || DaemonLauncher.daemonPID() != nil {
            DaemonLauncher.requestShutdown()
            await DaemonLauncher.waitUntilStopped(timeout: 2)
        }
        if Task.isCancelled { return }
        // App Sandbox can deny kill(2) to the LaunchAgent. Unregistering
        // Clavis's own login item also stops the daemon, so do that before
        // binding the in-process socket rather than racing the old process.
        var unregistered = false
        if DaemonLauncher.isRunning() || DaemonLauncher.daemonPID() != nil {
            _ = await setBackgroundAgentRegistered(false)
            unregistered = true
            await DaemonLauncher.waitUntilStopped(timeout: 2)
            if Task.isCancelled { return }
        }
        usingDaemon = false
        daemonConnected = false
        lastDaemonAgentRunning = nil
        daemonReplacementError = nil
        forceDaemonRestart = false
        if settings.agentEnabled {
            if localServer == nil { await startLocalAgent() }
        } else {
            stopLocalAgent()
        }
        markBackendStarted()
        if Task.isCancelled { return }
        // A registered login item would relaunch the daemon at the next login,
        // which contradicts “in-app only”. Only Clavis's own item is touched.
        // This runs after the local socket starts because BTM can be slow.
        if !unregistered {
            _ = await setBackgroundAgentRegistered(false)
        }
        refreshAgentUnavailable()
    }

    /// Background mode: attach to the daemon, or ask launchd to bootstrap it
    /// immediately. The in-process server keeps signing available until the
    /// handshake succeeds.
    private func enterBackgroundRuntime() async {
        recoveryTask?.cancel()
        recoveryTask = nil

        // After an in-place upgrade the old daemon still runs from the same
        // executable path. Retire it before attempting the handshake.
        var forceRestart = DaemonLauncher.retireStaleDaemonIfNeeded()
        if forceRestart {
            await DaemonLauncher.waitUntilStopped(timeout: 1)
            if Task.isCancelled { return }
        }

        if await control.connect(timeout: forceRestart ? 0.2 : 0.5) {
            if Task.isCancelled { return }
            if control.connected, !forceRestart, !forceDaemonRestart,
               Self.isCurrentDaemonBuild(
                reported: daemonBuild,
                current: DaemonLauncher.currentBuildIdentity
            ) {
                applyDaemonSettings()
                markBackendStarted()
                await bootstrapBackgroundAgent()
                return
            }
            // The daemon accepted the handshake but is from an older build
            // (or predates build reporting). Replace it instead of keeping an
            // outdated process alive after the app was updated.
            usingDaemon = false
            daemonConnected = false
            lastDaemonAgentRunning = nil
            control.disconnect(reconnect: false)
            forceRestart = true
            forceDaemonRestart = true
            if DaemonLauncher.retireStaleDaemonIfNeeded(force: true) {
                await DaemonLauncher.waitUntilStopped(timeout: 1)
                if Task.isCancelled { return }
            }
        } else if Task.isCancelled {
            return
        } else {
            // A daemon that accepted and then rejected the handshake is from
            // an incompatible copy/build (for example an older daemon left
            // behind by an in-place update). Retire it before falling back.
            let rejected = control.lastPeerRejected || forceDaemonRestart
            if rejected, !forceRestart {
                forceRestart = true
                forceDaemonRestart = true
                if DaemonLauncher.retireStaleDaemonIfNeeded(force: true) {
                    await DaemonLauncher.waitUntilStopped(timeout: 1)
                    if Task.isCancelled { return }
                }
            }
        }

        usingDaemon = false
        daemonConnected = false
        lastDaemonAgentRunning = nil
        if settings.agentEnabled, localServer == nil {
            await startLocalAgent()
        }
        markBackendStarted()
        control.beginReconnecting()
        await bootstrapBackgroundAgent(forceRestart: forceRestart || forceDaemonRestart)
        refreshAgentUnavailable()
    }

    /// Starts the registered LaunchAgent right away instead of waiting for the
    /// next login. A cleanly stopped agent stays loaded in launchd without
    /// being relaunched, so re-register it once to bootstrap it again.
    private func bootstrapBackgroundAgent(forceRestart: Bool = false) async {
        guard settings.agentRuntimeMode == .background else { return }
        // Another bootstrap is already running and owns success/failure state.
        guard !bootstrapInFlight else { return }
        bootstrapInFlight = true
        defer { bootstrapInFlight = false }

        let status = await LoginItemWorker.shared.status(.backgroundAgent)
        guard !Task.isCancelled else { return }
        applyLoginItemStatus(.backgroundAgent, status: status)
        switch status {
        case .enabled:
            if !forceRestart, !DaemonLauncher.isRunning() {
                // A daemon may be in the middle of launchd's RunAtLoad start;
                // its pid file appears before the control socket.
                if DaemonLauncher.daemonPID() != nil {
                    try? await Task.sleep(for: .milliseconds(800))
                }
            }
            if forceRestart || !DaemonLauncher.isRunning() {
                _ = await setBackgroundAgentRegistered(false)
                if forceRestart {
                    // Unregistering is the sandbox-allowed way to stop a
                    // stale LaunchAgent that rejected our control channel.
                    await DaemonLauncher.waitUntilStopped(timeout: 2)
                }
                guard !Task.isCancelled else { return }
                try? await Task.sleep(for: .milliseconds(300))
                guard !Task.isCancelled else { return }
                _ = await setBackgroundAgentRegistered(true)
            }
        case .notRegistered:
            if isInApplicationsFolder {
                _ = await setBackgroundAgentRegistered(true)
            } else {
                setLoginItemError(
                    L10n.t("软件外运行需要把 Clavis 放在「应用程序」文件夹。"),
                    for: .backgroundAgent
                )
            }
        case .requiresApproval:
            setLoginItemError(
                L10n.t("后台 Agent 正在等待你在系统设置的「登录项与扩展」中允许。"),
                for: .backgroundAgent
            )
        case .notFound:
            setLoginItemError(
                L10n.t("未找到后台 Agent 登录项，请把 Clavis 放在「应用程序」文件夹后重试。"),
                for: .backgroundAgent
            )
        @unknown default:
            break
        }

        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline, !control.connected {
            guard !Task.isCancelled else { return }
            try? await Task.sleep(for: .milliseconds(200))
        }
        if Task.isCancelled { return }
        let daemonReady = control.connected && Self.isCurrentDaemonBuild(
            reported: daemonBuild,
            current: DaemonLauncher.currentBuildIdentity
        )
        if daemonReady {
            usingDaemon = true
            daemonConnected = true
            agentError = nil
            daemonReplacementError = nil
            forceDaemonRestart = false
            switch backgroundAgentLoginStatus {
            case .enabled:
                setLoginItemError(nil, for: .backgroundAgent)
            case .requiresApproval:
                setLoginItemError(
                    L10n.t("后台 Agent 正在等待你在系统设置的「登录项与扩展」中允许。"),
                    for: .backgroundAgent
                )
            case .notFound:
                setLoginItemError(
                    L10n.t("未找到后台 Agent 登录项，请把 Clavis 放在「应用程序」文件夹后重试。"),
                    for: .backgroundAgent
                )
            default:
                break
            }
        } else {
            if control.connected {
                // A daemon from another build accepted the handshake; do not
                // leave it in control.
                control.disconnect(reconnect: false)
                forceDaemonRestart = true
            }
            agentError = control.lastError ?? L10n.t("后台 Agent 未运行。")
            if forceRestart || forceDaemonRestart {
                daemonReplacementError = L10n.t("无法替换旧版后台 Agent，请点击重试或完全退出 Clavis。")
                forceDaemonRestart = true
            }
            if DaemonLauncher.isRunning() {
                // The socket is alive but we still could not complete a
                // handshake; leave a note so the recovery path can retire it.
                ClavisLog.agent.error("Background agent did not accept control handshake")
            }
        }
        refreshAgentUnavailable()
    }

    /// User-initiated retry from the menu bar unavailable banner or Settings.
    func retryAgent() {
        switch settings.agentRuntimeMode {
        case .inApp:
            Task { [weak self] in
                await self?.enterInAppRuntime()
            }
        case .background:
            guard settings.agentEnabled else {
                refreshAgentUnavailable()
                return
            }
            if usingDaemon, daemonConnected, control.connected {
                if !agentRunning {
                    // The control channel is healthy but the daemon's SSH
                    // server is not listening; ask it to restart inside the
                    // existing connection instead of returning immediately.
                    if control.send(ControlMessage(kind: .restartAgent)) {
                        agentError = nil
                        refreshAgentUnavailable()
                    } else {
                        scheduleBackgroundAgentRecovery(delay: 0)
                    }
                } else {
                    Task { [weak self] in
                        await self?.bootstrapBackgroundAgent()
                    }
                }
            } else {
                scheduleBackgroundAgentRecovery(delay: 0)
            }
        }
    }

    /// Re-bootstrap a background daemon after it exits or rejects the channel.
    /// This is what makes a newly installed app pick up a fresh daemon without
    /// requiring a logout or a manual toggle in System Settings.
    private func scheduleBackgroundAgentRecovery(delay: TimeInterval = 1.5) {
        recoveryTask?.cancel()
        recoveryTask = Task { [weak self] in
            if delay > 0 {
                do {
                    try await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                } catch {
                    return
                }
            }
            guard !Task.isCancelled, let self else { return }
            guard self.settings.agentRuntimeMode == .background,
                  self.settings.agentEnabled else { return }
            if self.control.connected {
                guard !Self.isCurrentDaemonBuild(
                    reported: self.daemonBuild,
                    current: DaemonLauncher.currentBuildIdentity
                ) else {
                    if !self.agentRunning {
                        _ = self.control.send(ControlMessage(kind: .restartAgent))
                    }
                    return
                }
                self.forceDaemonRestart = true
                self.control.disconnect(reconnect: false)
            }
            let force = self.forceDaemonRestart || self.control.lastPeerRejected
            let stale = DaemonLauncher.retireStaleDaemonIfNeeded(force: force)
            if stale {
                await DaemonLauncher.waitUntilStopped(timeout: 1)
                guard !Task.isCancelled else { return }
            }
            await self.bootstrapBackgroundAgent(forceRestart: stale || force)
        }
    }

    func quitApplication() {
        NSApp.terminate(nil)
    }

    func quitEverything() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            let sent = (self.usingDaemon && self.daemonConnected)
                ? self.control.send(ControlMessage(kind: .shutdown))
                : false
            if sent {
                try? await Task.sleep(nanoseconds: 200_000_000)
            } else {
                // The control channel may be reconnecting or rejected. App
                // Sandbox can deny kill(2), so fall back to unregistering
                // Clavis's own login item, which also stops the LaunchAgent.
                DaemonLauncher.requestShutdown()
                try? await Task.sleep(nanoseconds: 300_000_000)
                if DaemonLauncher.isRunning() || DaemonLauncher.daemonPID() != nil {
                    _ = await self.setBackgroundAgentRegistered(false)
                    await DaemonLauncher.waitUntilStopped(timeout: 1)
                }
            }
            NSApp.terminate(nil)
        }
    }

    /// Registers or removes the background-agent login item as part of a mode
    /// switch. Unlike the removed General-tab switch there is no optimistic UI
    /// to protect, so failures only surface as an inline status line.
    @discardableResult
    private func setBackgroundAgentRegistered(_ enabled: Bool) async -> Bool {
        let failure = await LoginItemWorker.shared.set(.backgroundAgent, enabled: enabled)
        if enabled, failure == nil, let current = Self.currentSigningIdentity() {
            UserDefaults.standard.set(current, forKey: Self.loginItemSigningIdentityKey)
        }
        let status = await LoginItemWorker.shared.status(.backgroundAgent)
        applyLoginItemStatus(.backgroundAgent, status: status)
        if enabled {
            if status == .enabled || status == .requiresApproval {
                setLoginItemError(nil, for: .backgroundAgent)
            } else if let failure {
                setLoginItemError(
                    L10n.t(
                        "无法登记后台 Agent（%@），请在系统设置的「登录项与扩展」中允许 Clavis。",
                        "\(failure.domain) \(failure.code)"
                    ),
                    for: .backgroundAgent
                )
            }
        } else {
            setLoginItemError(nil, for: .backgroundAgent)
        }
        return status == .enabled
    }

    private func applyDaemonSettings() {
        guard Self.isCurrentDaemonBuild(
            reported: daemonBuild,
            current: DaemonLauncher.currentBuildIdentity
        ) else {
            forceDaemonRestart = true
            usingDaemon = false
            daemonConnected = false
            lastDaemonAgentRunning = nil
            control.disconnect(reconnect: false)
            scheduleBackgroundAgentRecovery(delay: 0)
            refreshAgentUnavailable()
            return
        }
        usingDaemon = true
        daemonConnected = true
        if localServer != nil {
            // The daemon owns the socket once it is reachable. Keep the
            // effective running flag aligned with the daemon status instead of
            // letting stopLocalAgent() briefly mark the agent stopped.
            stopLocalAgent(keepRunningState: true)
        }
        // The daemon will confirm with `.status`; start optimistically so the
        // handover does not flash an unavailable warning while the local
        // server releases the socket and the daemon starts listening.
        agentRunning = settings.agentEnabled
        lastDaemonAgentRunning = settings.agentEnabled
        agentError = nil
        daemonReplacementError = nil
        forceDaemonRestart = false
        setLoginItemError(nil, for: .backgroundAgent)
        control.send(ControlMessage(kind: .settings, snapshot: settings.snapshot))
        control.send(ControlMessage(kind: .reloadKeys))
        if pendingClearGrants,
           control.send(ControlMessage(kind: .clearGrants)) {
            pendingClearGrants = false
        }
        control.send(ControlMessage(kind: .setAgentEnabled, enabled: settings.agentEnabled))
        if desiredLocked || pendingDaemonLock {
            if control.send(ControlMessage(kind: .lock)) {
                pendingDaemonLock = false
            } else {
                pendingDaemonLock = true
            }
        }
        refreshAgentUnavailable()
    }

    func startAgent() {
        if usingDaemon {
            guard control.send(ControlMessage(kind: .setAgentEnabled, enabled: true)) else {
                report(L10n.t("后台 Agent 未连接"), L10n.t("操作未生效，请稍后重试。"))
                return
            }
            agentRunning = true
            agentError = nil
            return
        }
        Task { [weak self] in
            await self?.startLocalAgent()
        }
    }

    func stopAgent() {
        if usingDaemon {
            guard control.send(ControlMessage(kind: .setAgentEnabled, enabled: false)) else {
                report(L10n.t("后台 Agent 未连接"), L10n.t("操作未生效，请稍后重试。"))
                return
            }
            agentRunning = false
            return
        }
        stopLocalAgent()
    }

    /// UI entry point for the runtime enable/disable switches. Persists the
    /// choice so a later settings change cannot silently re-enable the agent.
    func setAgentEnabled(_ enabled: Bool) {
        if settings.agentEnabled == enabled {
            applySettings()
        } else {
            settings.agentEnabled = enabled
        }
    }

    func restartAgent() {
        if usingDaemon {
            guard control.send(ControlMessage(kind: .restartAgent)) else {
                report(L10n.t("后台 Agent 未连接"), L10n.t("操作未生效，请稍后重试。"))
                return
            }
            return
        }
        stopLocalAgent()
        Task { [weak self] in
            await self?.startLocalAgent()
        }
    }

    private func startLocalAgent() async {
        guard localServer == nil, !startingLocalAgent else { return }
        startingLocalAgent = true
        defer { startingLocalAgent = false }
        // Apply the authoritative lock state before the listener accepts its
        // first SSH connection.
        await agent.synchronizeLocked(desiredLocked || locked)
        guard localServer == nil else { return }
        let server = AgentServer { [agent] request, client in
            await agent.handle(request, client: client)
        }
        do {
            try server.start()
            localServer = server
            agentRunning = true
            agentError = nil
            socketPath = AppPaths.socketURL.path
            Task { await audit.append(AuditEvent(kind: .agentStarted, detail: L10n.t("应用内临时 Agent 已启动"))) }
        } catch {
            // A daemon that bound the socket while we were starting is the
            // normal handover; do not turn it into an error or clear the
            // daemon-backed running state.
            if let serverError = error as? AgentServerError, case .alreadyRunning = serverError {
                return
            }
            agentRunning = false
            agentError = error.localizedDescription
            report(L10n.t("无法启动 Agent"), error.localizedDescription)
        }
    }

    private func stopLocalAgent(keepRunningState: Bool = false) {
        localServer?.stop()
        localServer = nil
        if !keepRunningState {
            agentRunning = false
        }
        Task { await audit.append(AuditEvent(kind: .agentStopped, detail: L10n.t("应用内临时 Agent 已停止"))) }
    }

    /// Release the in-process socket before the replacement process launches;
    /// otherwise the new process can hit `.alreadyRunning` and keep no agent.
    func prepareForRestart() {
        if localServer != nil {
            stopLocalAgent()
        }
    }

    /// If relaunching for “重启” fails, restore the in-process agent that was
    /// stopped for the handover instead of leaving the app without an agent.
    func restoreAfterFailedRestart() {
        if !usingDaemon, settings.agentEnabled, localServer == nil {
            Task { [weak self] in
                await self?.startLocalAgent()
            }
        }
        refreshAgentUnavailable()
    }

    func applySettings() {
        ApprovalCenter.shared.updateSettings(settings.snapshot)
        MenuBarState.shared.configure(
            mode: settings.menuBarMode,
            duration: settings.menuBarDisplayDuration,
            keepsVisibleWhenLocked: settings.showMenuBarWhenLocked
        )

        // Runtime-mode changes own the process lifecycle; do not let the
        // generic enable/disable path race with the handover.
        if appliedRuntimeMode != settings.agentRuntimeMode {
            appliedRuntimeMode = settings.agentRuntimeMode
            scheduleRuntimeModeChange()
            refreshAgentUnavailable()
            return
        }

        if usingDaemon {
            _ = control.send(ControlMessage(kind: .settings, snapshot: settings.snapshot))
            if control.send(ControlMessage(kind: .setAgentEnabled, enabled: settings.agentEnabled)) {
                agentRunning = settings.agentEnabled
                lastDaemonAgentRunning = settings.agentEnabled
            }
        } else if settings.agentEnabled, localServer == nil {
            Task { [weak self] in
                await self?.startLocalAgent()
            }
        } else if !settings.agentEnabled, localServer != nil {
            stopLocalAgent()
        }
        refreshAgentUnavailable()
    }

    private func scheduleRuntimeModeChange() {
        let previous = runtimeModeTask
        previous?.cancel()
        runtimeModeTask = Task { [weak self] in
            // Let a cancelled transition finish before applying the newest
            // choice so two mode switches can never interleave.
            if let previous {
                await previous.value
            }
            guard !Task.isCancelled, let self else { return }
            await self.applyRuntimeModeChange()
        }
    }

    private func applyRuntimeModeChange() async {
        guard !Task.isCancelled else { return }
        switch settings.agentRuntimeMode {
        case .inApp:
            // “Quit after use” would stop the only agent in this mode, so it
            // is not offered; fall back to hiding the icon instead.
            if settings.menuBarMode == .quitAfterUse {
                settings.menuBarMode = .onDemand
            }
            await enterInAppRuntime()
        case .background:
            await enterBackgroundRuntime()
        }
    }

    // MARK: - Control channel

    private func handleRemoteOutcome(_ outcome: RemoteApprovalOutcome) -> Bool {
        switch outcome {
        case let .allow(requestID, remember, pin):
            var pin = pin
            defer { pin?.wipe() }
            return control.send(
                ControlMessage(
                    kind: .approvalDecision,
                    requestID: requestID,
                    allow: true,
                    remember: remember,
                    pin: pin
                )
            )
        case let .deny(requestID), let .cancel(requestID):
            return control.send(
                ControlMessage(
                    kind: .approvalDecision,
                    requestID: requestID,
                    allow: false
                )
            )
        }
    }

    private func handleControl(_ message: ControlMessage) {
        switch message.kind {
        case .status:
            usingDaemon = true
            daemonConnected = true
            daemonBuild = message.daemonBuild
            if let running = message.agentRunning {
                lastDaemonAgentRunning = running
                // During the handover the daemon briefly reports “not
                // listening” before the in-process server releases the
                // socket. Keep the UI stable while the local server still
                // serves; only accept “stopped” once it has been stopped.
                if running || localServer == nil {
                    agentRunning = running
                }
                if running, Self.isCurrentDaemonBuild(
                    reported: daemonBuild,
                    current: DaemonLauncher.currentBuildIdentity
                ) {
                    agentError = nil
                    daemonReplacementError = nil
                    forceDaemonRestart = false
                }
            }
            if let daemonLocked = message.locked {
                if daemonLocked {
                    if !self.locked {
                        ApprovalCenter.shared.cancelAll(detail: L10n.t("Agent 已锁定"))
                    }
                    self.desiredLocked = true
                    self.locked = true
                } else if self.desiredLocked || self.pendingDaemonLock {
                    // Preserve a lock requested locally across a reconnect;
                    // ask the daemon to apply it again.
                    if self.control.send(ControlMessage(kind: .lock)) {
                        self.pendingDaemonLock = false
                    } else {
                        self.pendingDaemonLock = true
                    }
                    self.locked = true
                } else {
                    self.locked = false
                }
            }
            refreshAgentUnavailable()

        case .signRequest:
            guard let request = message.request else { return }
            usingDaemon = true
            daemonConnected = true
            MenuBarState.shared.noteActivity()
            ApprovalCenter.shared.presentRemote(request)

        case .approvalResolved, .requestEnded:
            if let id = message.requestID {
                ApprovalCenter.shared.remoteResolved(requestID: id, detail: message.detail)
            }

        case .approvalAuthFailed:
            if let id = message.requestID {
                ApprovalCenter.shared.remoteAuthenticationFailed(
                    requestID: id,
                    message: message.message ?? L10n.t("认证失败")
                )
            }

        case .keysChanged, .auditChanged:
            scheduleRefresh()

        case .settings, .hello, .reloadKeys, .clearGrants, .approvalDecision,
             .lock, .unlock, .restartAgent, .setAgentEnabled, .shutdown:
            break
        }
    }

    private func scheduleRefresh() {
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled else { return }
            await self?.refresh()
        }
    }

    private func notifyKeysChanged() {
        if usingDaemon {
            control.send(ControlMessage(kind: .reloadKeys))
        }
    }

    private func canQuitUI() -> Bool {
        guard !isBusy, ApprovalCenter.shared.pendingCount == 0 else { return false }
        // A lock/auth reminder or an agent error is pinning the menu bar icon;
        // keep the UI process alive so that notice cannot disappear on window
        // close or “quit after use”.
        guard !MenuBarState.shared.isPinnedByAttention else { return false }
        // Any visible normal-level window counts as active UI: the main
        // window, Settings, Integrations, alerts and sheets. Approval panels
        // use `.modalPanel` and the menu bar popover is not `.normal`; both
        // are already covered by pendingCount / menuOpen.
        for window in NSApp.windows where window.isVisible && !window.isMiniaturized {
            if window.level == .normal { return false }
        }
        if let key = NSApp.keyWindow, key.attachedSheet != nil { return false }
        // “Quit after use” must never stop the last running agent. If the
        // separate background agent does not own the socket, keep this UI
        // process alive so the in-process agent continues serving SSH. When
        // the agent is completely unavailable, keep the menu bar (and its
        // quit controls) visible instead of disappearing.
        return Self.allowsAutoQuit(
            agentEnabled: settings.agentEnabled,
            usingDaemon: usingDaemon,
            daemonConnected: daemonConnected,
            agentUnavailable: agentUnavailable,
            hasAgentError: hasAgentIssue
        )
    }

    /// Pure policy for “quit after use”. Keeping the UI process is the safe
    /// fallback when the background agent is unavailable or showing an error.
    nonisolated static func allowsAutoQuit(
        agentEnabled: Bool,
        usingDaemon: Bool,
        daemonConnected: Bool,
        agentUnavailable: Bool = false,
        hasAgentError: Bool = false
    ) -> Bool {
        !agentEnabled
            || (!agentUnavailable && !hasAgentError && usingDaemon && daemonConnected)
    }

    /// Closing the last window only ends the UI process when the menu bar is
    /// not set to stay resident. It must still never stop the only running
    /// agent, so an in-app agent keeps the process alive.
    nonisolated static func shouldQuitAfterLastWindowClosed(
        menuBarResident: Bool,
        canQuitUI: Bool
    ) -> Bool {
        !menuBarResident && canQuitUI
    }

    /// AppKit delegate entry point for the red close button.
    func canTerminateUI() -> Bool {
        canQuitUI()
    }

    // MARK: - Locking

    func lock() async {
        desiredLocked = true
        if usingDaemon {
            if control.send(ControlMessage(kind: .lock)) {
                pendingDaemonLock = false
            } else {
                // Keep the intent and re-apply it as soon as the channel or
                // in-process fallback is ready.
                pendingDaemonLock = true
            }
            if localServer != nil {
                await agent.synchronizeLocked(true)
            }
            ApprovalCenter.shared.cancelAll(detail: L10n.t("Agent 已锁定"))
            locked = true
            await refresh()
            return
        }
        await agent.setLocked(true, detail: L10n.t("应用内锁定"))
        ApprovalCenter.shared.cancelAll(detail: L10n.t("Agent 已锁定"))
        locked = true
        await refresh()
    }

    func unlock() async {
        isBusy = true
        defer { isBusy = false }
        do {
            try await signer.authenticateStandalone(reason: L10n.t("解锁 Clavis SSH Agent"))
            if usingDaemon {
                guard control.send(ControlMessage(kind: .unlock)) else {
                    report(L10n.t("后台 Agent 未连接"), L10n.t("无法解锁，请稍后重试。"))
                    return
                }
            } else {
                await agent.setLocked(false, detail: L10n.t("应用内认证解锁"))
            }
            if localServer != nil, usingDaemon {
                await agent.synchronizeLocked(false)
            }
            desiredLocked = false
            pendingDaemonLock = false
            locked = false
            await refresh()
        } catch {
            report(L10n.t("无法解锁"), error.localizedDescription)
        }
    }

    func handleScreenLock() {
        guard settings.lockOnScreenLock else { return }
        Task {
            desiredLocked = true
            if usingDaemon {
                if control.send(ControlMessage(kind: .lock)) {
                    pendingDaemonLock = false
                } else {
                    // The daemon also watches screen lock itself; this is a
                    // backstop for the case where the control channel is
                    // reconnecting at the wrong moment.
                    pendingDaemonLock = true
                }
            } else {
                await agent.setLocked(true, detail: L10n.t("屏幕锁定自动锁定"))
                ApprovalCenter.shared.cancelAll(detail: L10n.t("屏幕已锁定"))
            }
            locked = true
            await audit.append(AuditEvent(kind: .screenLocked, detail: L10n.t("屏幕已锁定，agent 已暂停")))
            await refresh()
        }
    }

    func handleSleep() {
        guard settings.lockOnSleep else { return }
        Task {
            desiredLocked = true
            if usingDaemon {
                if control.send(ControlMessage(kind: .lock)) {
                    pendingDaemonLock = false
                } else {
                    pendingDaemonLock = true
                }
            } else {
                await agent.setLocked(true, detail: L10n.t("系统睡眠自动锁定"))
                ApprovalCenter.shared.cancelAll(detail: L10n.t("系统睡眠"))
            }
            locked = true
            await refresh()
        }
    }

    // MARK: - Keys

    func addSecureEnclaveKey(
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false
    ) async throws {
        let record = try await keyStore.addSecureEnclaveKey(
            name: name,
            comment: comment,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        await audit.append(AuditEvent(kind: .keyAdded, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
    }

    @discardableResult
    func addSoftwareKey(
        kind: KeyKind,
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) async throws -> KeyRecord {
        let record: KeyRecord
        switch kind {
        case .softwareEd25519:
            record = try await keyStore.addSoftwareEd25519Key(
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable,
                allowsExport: allowsExport
            )
        case .softwareP256:
            record = try await keyStore.addSoftwareP256Key(
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable,
                allowsExport: allowsExport
            )
        case .softwareP384:
            record = try await keyStore.addSoftwareECDSAKey(
                curve: .p384,
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable,
                allowsExport: allowsExport
            )
        case .softwareP521:
            record = try await keyStore.addSoftwareECDSAKey(
                curve: .p521,
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable,
                allowsExport: allowsExport
            )
        case .softwareMLDSA44Ed25519:
            record = try await keyStore.addSoftwareMLDSA44Ed25519Key(
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable,
                allowsExport: allowsExport
            )
        default:
            throw KeychainError.invalidImportedKey(L10n.t("不支持的软件密钥类型。"))
        }
        await audit.append(AuditEvent(kind: .keyAdded, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
        return record
    }

    @discardableResult
    func addSoftwareRSAKey(
        bits: Int,
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) async throws -> KeyRecord {
        let record = try await keyStore.addSoftwareRSAKey(
            bits: bits,
            name: name,
            comment: comment,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable,
            allowsExport: allowsExport
        )
        await audit.append(AuditEvent(kind: .keyAdded, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
        return record
    }

    func recordKeyRotation(from source: KeyRecord, to replacement: KeyRecord) async {
        await audit.append(
            AuditEvent(
                kind: .keyRotated,
                keyName: replacement.name,
                keyFingerprint: replacement.fingerprint,
                detail: L10n.t("替代 %@（%@）", source.name, source.fingerprint)
            )
        )
        await refresh()
    }

    func importKey(
        pem: String,
        passphrase: String? = nil,
        name: String?,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false,
        allowsExport: Bool = false
    ) async throws {
        // Parsing (including encrypted-key KDFs) can be expensive; keep it off
        // the main actor so a crafted or slow key cannot freeze the UI.
        let imported = try await Task.detached(priority: .userInitiated) {
            try OpenSSHKeyParser.parse(pem: pem, passphrase: passphrase)
        }.value
        let record = try await keyStore.addImportedKey(
            imported,
            name: name,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable,
            allowsExport: allowsExport
        )
        await audit.append(AuditEvent(kind: .keyImported, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
    }

    func addPIVKey(
        _ info: PIVSlotInfo,
        name: String,
        comment: String,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false
    ) async throws {
        let record = try await keyStore.addPIVKey(
            name: name,
            comment: comment,
            slot: info.slot,
            publicKeyBlob: info.publicKeyBlob,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
        )
        await audit.append(AuditEvent(kind: .keyAdded, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
    }

    func scanPIVKeys() async throws -> [PIVSlotInfo] {
        try await PIVService.shared.scan()
    }

    func updateKey(_ record: KeyRecord) async {
        do {
            try await keyStore.update(record)
        } catch {
            report(L10n.t("无法保存密钥"), error.localizedDescription)
        }
        await refresh()
        notifyKeysChanged()
    }

    func updateKeySettings(
        _ record: KeyRecord,
        policy: KeyAccessPolicy,
        approvalMode: NotificationMode
    ) async {
        guard record.kind != .yubikeyPIV,
              record.isPolicyEditable,
              record.accessPolicy != policy || record.resolvedApprovalMode != approvalMode else { return }
        do {
            guard try await keyStore.updateSettings(
                id: record.id,
                policy: policy,
                approvalMode: approvalMode
            ) else { return }
        } catch {
            report(L10n.t("无法保存密钥设置"), error.localizedDescription)
            return
        }
        await audit.append(
            AuditEvent(
                kind: .keyPolicyChanged,
                keyName: record.name,
                keyFingerprint: record.fingerprint,
                detail: "\(record.accessPolicy.displayName) → \(policy.displayName) · "
                    + "\(record.resolvedApprovalMode.displayName) → \(approvalMode.displayName)"
            )
        )
        // The stricter policy must apply to the next request, even if the
        // client had a timed or “until quit” grant under the old policy.
        ApprovalCenter.shared.clearGrants()
        pendingClearGrants = true
        if usingDaemon,
           control.send(ControlMessage(kind: .clearGrants)) {
            pendingClearGrants = false
        }
        await refresh()
        notifyKeysChanged()
    }

    func importCertificate(text: String, for record: KeyRecord) async {
        do {
            let updated = try await keyStore.attachCertificate(pem: text, to: record.id)
            await audit.append(
                AuditEvent(
                    kind: .certificateImported,
                    keyName: updated.name,
                    keyFingerprint: updated.fingerprint
                )
            )
            await refresh()
            notifyKeysChanged()
        } catch {
            report(L10n.t("无法导入证书"), error.localizedDescription)
        }
    }

    func removeCertificate(for record: KeyRecord) async {
        do {
            guard try await keyStore.removeCertificate(id: record.id) != nil else { return }
            await audit.append(
                AuditEvent(
                    kind: .certificateRemoved,
                    keyName: record.name,
                    keyFingerprint: record.fingerprint
                )
            )
            await refresh()
            notifyKeysChanged()
        } catch {
            report(L10n.t("无法移除证书"), error.localizedDescription)
        }
    }

    func deleteKey(_ record: KeyRecord) async {
        do {
            try await keyStore.delete(id: record.id)
            await audit.append(AuditEvent(kind: .keyRemoved, keyName: record.name, keyFingerprint: record.fingerprint))
            await refresh()
            notifyKeysChanged()
        } catch {
            report(L10n.t("无法删除密钥"), error.localizedDescription)
        }
    }

    func testSign(_ record: KeyRecord) async {
        isBusy = true
        defer { isBusy = false }
        do {
            try await signer.authorize(
                record: record,
                clientKey: "selftest",
                reason: L10n.t("测试密钥「%@」", record.name),
                reuse: 0,
                allowPasswordFallback: settings.allowPasswordFallback,
                force: true
            )
            let data = Data("clavis-self-test-\(UUID().uuidString)".utf8)
            let flags = record.algorithm == .rsa ? SigningService.rsaSHA2_512Flag : 0
            _ = try await signer.sign(
                record: record,
                data: data,
                clientKey: "selftest",
                pin: nil,
                flags: flags
            )
            report(L10n.t("签名成功"), L10n.t("密钥「%@」工作正常。", record.name))
        } catch let error as SigningError where error == .missingPIN {
            report(L10n.t("需要 PIN"), L10n.t("YubiKey 密钥需要在 SSH 请求的确认面板中输入 PIN。"))
        } catch {
            report(L10n.t("签名失败"), error.localizedDescription)
        }
    }

    func exportPrivateKey(_ record: KeyRecord) async {
        guard record.canExportPrivateKeyNow else {
            report(L10n.t("无法导出私钥"), SigningError.exportNotAllowed.localizedDescription)
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let pem = try await signer.exportOpenSSHPrivateKey(
                record: record,
                reason: L10n.t("导出私钥：%@", record.name)
            )
            guard try save(data: Data(pem.utf8), suggestedName: exportFileName(record)) else {
                return
            }
            report(
                L10n.t("私钥已导出"),
                L10n.t("文件权限已设为 0600。请立即移动到安全位置，迁移完成后删除。")
            )
        } catch {
            report(L10n.t("导出失败"), error.localizedDescription)
        }
    }

    private func exportFileName(_ record: KeyRecord) -> String {
        let prefix: String
        switch record.kind {
        case .softwareEd25519: prefix = "id_ed25519"
        case .softwareP256: prefix = "id_ecdsa_p256"
        case .softwareP384: prefix = "id_ecdsa_p384"
        case .softwareP521: prefix = "id_ecdsa_p521"
        case .softwareRSA: prefix = "id_rsa"
        case .softwareMLDSA44Ed25519: prefix = "id_mldsa44_ed25519"
        default: prefix = "id_key"
        }
        let safeName = record.name
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: ":", with: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return safeName.isEmpty ? prefix : "\(prefix)_\(safeName)"
    }

    // MARK: - Backup

    /// Returns false when the user cancels the save panel.
    @discardableResult
    func exportBackup(passphrase: String) async throws -> Bool {
        isBusy = true
        defer { isBusy = false }
        let data = try await backup.export(passphrase: passphrase)
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmm"
        let name = "Clavis-\(formatter.string(from: Date())).clavisbackup"
        return try save(data: data, suggestedName: name)
    }

    func importBackup(data: Data, passphrase: String) async throws -> BackupImportSummary {
        isBusy = true
        defer { isBusy = false }
        let summary = try await backup.importBackup(data: data, passphrase: passphrase)
        await refresh()
        notifyKeysChanged()
        return summary
    }

    /// Returns false when the user cancels the save panel.
    @discardableResult
    func exportAuthorizedKeys() async throws -> Bool {
        let text = await backup.authorizedKeysFile()
        guard let data = text.data(using: .utf8) else { return false }
        return try save(data: data, suggestedName: "authorized_keys")
    }

    func chooseBackupFile() -> Data? {
        let panel = NSOpenPanel()
        panel.title = L10n.t("选择 Clavis 备份")
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.allowedContentTypes = [.data]
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }
        do {
            return try Data(contentsOf: url)
        } catch {
            report(L10n.t("无法读取备份"), error.localizedDescription)
            return nil
        }
    }

    @discardableResult
    private func save(data: Data, suggestedName: String) throws -> Bool {
        let panel = NSSavePanel()
        panel.title = L10n.t("保存")
        panel.nameFieldStringValue = suggestedName
        panel.allowedContentTypes = [.data]
        guard panel.runModal() == .OK, let url = panel.url else { return false }
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }
        // Create/open with 0600 and tighten the mode before writing any secret
        // bytes. Data.write(.atomic) creates the destination with the process
        // umask (typically 0644) and only chmods afterwards, leaving a short
        // window where exported private material is world-readable.
        let fd = open(url.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        guard fd >= 0 else {
            throw BackupError.writeFailed(String(cString: strerror(errno)))
        }
        defer { close(fd) }
        do {
            guard fchmod(fd, 0o600) == 0 else {
                throw BackupError.writeFailed(String(cString: strerror(errno)))
            }
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let result = write(fd, base.advanced(by: written), raw.count - written)
                    if result > 0 {
                        written += result
                    } else if result < 0 && errno == EINTR {
                        continue
                    } else {
                        throw BackupError.writeFailed(String(cString: strerror(errno)))
                    }
                }
            }
            _ = fsync(fd)
            return true
        } catch let error as BackupError {
            throw error
        } catch {
            throw BackupError.writeFailed(error.localizedDescription)
        }
    }

    // MARK: - Notifications & login item

    func requestNotificationAuthorization() async {
        notificationStatus = await NotificationService.shared.requestAuthorization()
        ApprovalCenter.shared.notificationsAuthorized = notificationStatus == .authorized
            || notificationStatus == .provisional
    }

    func refreshNotificationStatus() async {
        notificationStatus = await NotificationService.shared.authorizationStatus()
        ApprovalCenter.shared.notificationsAuthorized = notificationStatus == .authorized
            || notificationStatus == .provisional
    }

    func openNotificationSettings() {
        NotificationService.shared.openSystemNotificationSettings()
    }

    func refreshLaunchAtLogin() {
        refreshLoginItemStatus(.mainApp)
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        applyLoginItem(.mainApp, enabled: enabled)
    }

    func refreshBackgroundAgentLoginStatus() {
        refreshLoginItemStatus(.backgroundAgent)
    }

    func setBackgroundAgentAtLogin(_ enabled: Bool) {
        applyLoginItem(.backgroundAgent, enabled: enabled)
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private static let loginItemSigningIdentityKey = "clavis.loginItemSigningIdentity"

    /// Changing the app's signing identity invalidates the LaunchAgent's
    /// stored launch constraint. macOS then kills the newly spawned agent with
    /// “Launch Constraint Violation”. Re-register Clavis's own items when the
    /// signing identity changes; no other login item is touched.
    private func reconcileAgentRegistration() async {
        let status = await LoginItemWorker.shared.status(.backgroundAgent)
        guard status == .enabled, let current = Self.currentSigningIdentity() else { return }
        let stored = UserDefaults.standard.string(forKey: Self.loginItemSigningIdentityKey)
        guard stored != current else { return }
        ClavisLog.ui.info("Re-registering login items for a new app signature")

        // The agent's launch constraint is derived from the parent app's BTM
        // record. If the app was updated/re-signed, that record still points at
        // the old executable and the new agent is killed with a launch
        // constraint violation. Refresh the app record first, then the agent.
        let mainStatus = await LoginItemWorker.shared.status(.mainApp)
        if mainStatus == .enabled {
            _ = await LoginItemWorker.shared.set(.mainApp, enabled: false)
            // Let Background Task Management commit the new app record; the
            // agent's launch constraint is derived from it.
            try? await Task.sleep(nanoseconds: 300_000_000)
            _ = await LoginItemWorker.shared.set(.mainApp, enabled: true)
            try? await Task.sleep(nanoseconds: 300_000_000)
        }

        let unregister = await LoginItemWorker.shared.set(.backgroundAgent, enabled: false)
        try? await Task.sleep(nanoseconds: 300_000_000)
        let register = await LoginItemWorker.shared.set(.backgroundAgent, enabled: true)
        if register == nil {
            UserDefaults.standard.set(current, forKey: Self.loginItemSigningIdentityKey)
            ClavisLog.ui.info("Login items re-registered")
        } else {
            ClavisLog.ui.error(
                "Login item re-registration failed (unregister: \(unregister == nil ? "ok" : "failed"))"
            )
        }
    }

    private static func currentSigningIdentity() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &info
        ) == errSecSuccess,
            let dictionary = info as? [String: Any] else { return nil }
        if let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
           let identifier = dictionary[kSecCodeInfoIdentifier as String] as? String {
            // Developer ID / Apple Development requirements stay stable across
            // rebuilds of the same app, so no re-registration is needed.
            return "\(team):\(identifier)"
        }
        // Ad-hoc signatures have no team; their launch constraint is keyed by
        // the executable's CDHash.
        guard let unique = dictionary[kSecCodeInfoUnique as String] as? Data else { return nil }
        return "adhoc:" + unique.map { String(format: "%02x", $0) }.joined()
    }

    /// Reading `SMAppService.mainApp.status` can block for tens of
    /// milliseconds because it round-trips to Background Task Management, so
    /// every status read happens on the login-item actor, never on the main
    /// thread.
    private func refreshLoginItemStatus(_ target: LoginItemTarget) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            let status = await LoginItemWorker.shared.status(target)
            self.applyLoginItemStatus(target, status: status)
        }
    }

    private func applyLoginItemStatus(_ target: LoginItemTarget, status: SMAppService.Status) {
        switch target {
        case .mainApp:
            launchAtLoginStatus = status
            // While a switch change is in flight, keep the optimistic value;
            // the operation's completion owns the final state.
            guard !launchAtLoginPending else { return }
            launchAtLogin = status == .enabled
            if status == .enabled || status == .requiresApproval {
                launchAtLoginError = nil
            }
        case .backgroundAgent:
            backgroundAgentLoginStatus = status
            guard !backgroundAgentLoginPending else { return }
            backgroundAgentAtLogin = status == .enabled
            if status == .enabled || status == .requiresApproval {
                backgroundAgentLoginError = nil
            }
        }
    }

    /// Registers or removes a login item and keeps the toggles honest.
    ///
    /// This intentionally only touches Clavis's own item. The system call runs
    /// on a serial actor instead of the main thread because Background Task
    /// Management can take seconds to answer; the switch updates optimistically
    /// so the UI never freezes. Only one call per switch can be in flight, so
    /// rapid flipping cannot register/unregister the same service at once.
    private func applyLoginItem(_ target: LoginItemTarget, enabled: Bool) {
        guard !isLoginItemPending(target) else { return }
        loginItemDesired[target] = enabled
        setLoginItemError(nil, for: target)
        setLoginItemPending(true, for: target)
        setLoginItemSwitch(target, enabled: enabled)
        Task { @MainActor [weak self] in
            guard let self else { return }
            let failure = await LoginItemWorker.shared.set(target, enabled: enabled)
            await self.finishLoginItemChange(target, enabled: enabled, failure: failure)
        }
    }

    private func finishLoginItemChange(
        _ target: LoginItemTarget,
        enabled: Bool,
        failure: LoginItemFailure?
    ) async {
        guard loginItemDesired[target] == enabled else { return }
        if let failure {
            ClavisLog.ui.error(
                "Login item \(enabled ? "register" : "unregister") failed (\(String(describing: target), privacy: .public)): \(failure.domain, privacy: .public) \(failure.code)"
            )
            let status = await LoginItemWorker.shared.status(target)
            setLoginItemPending(false, for: target)
            applyLoginItemStatus(target, status: status)
            if status == .enabled || status == .requiresApproval { return }
            if !enabled, status != .enabled {
                // The switch is already off; a failed unregister of an item
                // that is no longer registered is not worth surfacing.
                markLoginItemOff(target)
                setLoginItemError(nil, for: target)
                return
            }
            setLoginItemError(
                L10n.t(
                    "登录项设置失败（%@），请在系统设置的「登录项与扩展」中允许 Clavis。",
                    "\(failure.domain) \(failure.code)"
                ),
                for: target
            )
            return
        }
        if !enabled {
            // unregister() succeeded. Do not wait for a stale `.enabled` read
            // or let it flip the switch back on.
            setLoginItemPending(false, for: target)
            setLoginItemError(nil, for: target)
            markLoginItemOff(target)
            return
        }
        if target == .backgroundAgent, let current = Self.currentSigningIdentity() {
            UserDefaults.standard.set(current, forKey: Self.loginItemSigningIdentityKey)
        }
        refreshLoginItemAfterChange(target, enabled: true)
    }

    /// macOS updates the login-item status asynchronously. Poll briefly so a
    /// successful registration does not immediately flip the switch back off.
    private func refreshLoginItemAfterChange(_ target: LoginItemTarget, enabled: Bool) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            let deadline = Date().addingTimeInterval(enabled ? 3.0 : 1.0)
            var status = await LoginItemWorker.shared.status(target)
            while Date() < deadline, !Self.loginItemStatusSettled(status, enabled: enabled) {
                try? await Task.sleep(nanoseconds: 100_000_000)
                status = await LoginItemWorker.shared.status(target)
            }
            guard self.loginItemDesired[target] == enabled else { return }
            if Self.loginItemStatusSettled(status, enabled: enabled) {
                self.setLoginItemPending(false, for: target)
                self.applyLoginItemStatus(target, status: status)
                self.setLoginItemError(nil, for: target)
            } else {
                // macOS accepted register() but never applied it. Update the
                // status line while pending still protects the optimistic
                // switch, then explain the desync underneath.
                self.applyLoginItemStatus(target, status: status)
                self.setLoginItemPending(false, for: target)
                self.setLoginItemError(
                    L10n.t("登录项尚未生效，请在系统设置的「登录项与扩展」中检查 Clavis。"),
                    for: target
                )
            }
        }
    }

    /// A registration is only settled once macOS reports enabled/approval; a
    /// removal is settled as soon as the item is no longer enabled.
    nonisolated static func loginItemStatusSettled(
        _ status: SMAppService.Status,
        enabled: Bool
    ) -> Bool {
        enabled ? (status == .enabled || status == .requiresApproval) : (status != .enabled)
    }

    func refreshLoginItems() {
        refreshLaunchAtLogin()
        refreshBackgroundAgentLoginStatus()
    }

    private func isLoginItemPending(_ target: LoginItemTarget) -> Bool {
        switch target {
        case .mainApp: launchAtLoginPending
        case .backgroundAgent: backgroundAgentLoginPending
        }
    }

    private func setLoginItemPending(_ pending: Bool, for target: LoginItemTarget) {
        switch target {
        case .mainApp: launchAtLoginPending = pending
        case .backgroundAgent: backgroundAgentLoginPending = pending
        }
    }

    private func setLoginItemSwitch(_ target: LoginItemTarget, enabled: Bool) {
        switch target {
        case .mainApp: launchAtLogin = enabled
        case .backgroundAgent: backgroundAgentAtLogin = enabled
        }
    }

    private func markLoginItemOff(_ target: LoginItemTarget) {
        switch target {
        case .mainApp:
            launchAtLogin = false
            launchAtLoginStatus = .notRegistered
        case .backgroundAgent:
            backgroundAgentAtLogin = false
            backgroundAgentLoginStatus = .notRegistered
        }
    }

    private func setLoginItemError(_ message: String?, for target: LoginItemTarget) {
        switch target {
        case .mainApp:
            launchAtLoginError = message
        case .backgroundAgent:
            backgroundAgentLoginError = message
        }
    }

    // MARK: - Helpers

    func copyToPasteboard(_ string: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(string, forType: .string)
    }

    func report(_ title: String, _ message: String) {
        alertTitle = title
        alertMessage = message
    }

    func clearAlert() {
        alertMessage = nil
    }

    #if DEBUG
    private func devLog(_ message: String) {
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }
    #endif

    private func installObservers() {
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append(workspace.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.handleSleep() }
        })
        observers.append(workspace.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.handleScreenLock() }
        })
        observers.append(DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.handleScreenLock() }
        })
        // Login items may be approved or removed in System Settings while the
        // app is in the background; re-read the real state on activation so the
        // switches never disagree with what macOS shows.
        observers.append(NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.refreshLaunchAtLogin()
                self.refreshBackgroundAgentLoginStatus()
                self.refreshKeychainAuthenticationState(force: true)
                await self.refreshNotificationStatus()
            }
        })
    }
}

private let loginItemAgentPlistName = "me.whynbnb.Clavis.agent.plist"

private enum LoginItemTarget: Hashable, Sendable {
    case mainApp
    case backgroundAgent

    var service: SMAppService {
        switch self {
        case .mainApp:
            return .mainApp
        case .backgroundAgent:
            return .agent(plistName: loginItemAgentPlistName)
        }
    }
}

private struct LoginItemFailure: Sendable {
    let domain: String
    let code: Int
}

/// Serializes ServiceManagement calls away from the main thread. Besides
/// keeping the settings UI responsive, the actor prevents `register()` and
/// `unregister()` from overlapping when a switch is clicked repeatedly.
private actor LoginItemWorker {
    static let shared = LoginItemWorker()

    func status(_ target: LoginItemTarget) -> SMAppService.Status {
        target.service.status
    }

    func set(_ target: LoginItemTarget, enabled: Bool) -> LoginItemFailure? {
        do {
            if enabled {
                try target.service.register()
            } else {
                try target.service.unregister()
            }
            return nil
        } catch {
            let nsError = error as NSError
            return LoginItemFailure(domain: nsError.domain, code: nsError.code)
        }
    }
}
