import Foundation
import AppKit
import Observation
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
    var agentRunning = false
    var daemonConnected = false
    var usingDaemon = false
    var locked = false
    var socketPath = AppPaths.socketURL.path
    var agentError: String?
    var notificationStatus: UNAuthorizationStatus = .notDetermined
    var launchAtLogin = false
    var launchAtLoginStatus: SMAppService.Status = .notRegistered
    var backgroundAgentAtLogin = false
    var backgroundAgentLoginStatus: SMAppService.Status = .notRegistered
    var isBusy = false
    var alertTitle = "Clavis"
    var alertMessage: String?
    var alertOffersLoginItems = false
    /// Which section the integrations window should reveal next.
    var integrationSection: IntegrationSection = .terminal

    @ObservationIgnored private var localServer: AgentServer?
    @ObservationIgnored private var started = false
    @ObservationIgnored private var observers: [NSObjectProtocol] = []
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var loginItemDesired: [LoginItemTarget: Bool] = [:]
    @ObservationIgnored private var pendingDaemonLock = false

    init() {
        #if DEBUG
        Self.resetDevDataIfRequested()
        #endif
        keyStore = KeyStore()
        audit = AuditLog()
        agent = AgentService(
            keyStore: keyStore,
            signer: signer,
            audit: audit,
            approval: { request in
                await ApprovalCenter.shared.request(request)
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
                case .softwareEd25519, .softwareP256:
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
        guard !started else { return }
        started = true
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
            self?.handleRemoteOutcome(outcome)
        }
        MenuBarState.shared.configure(
            mode: settings.menuBarMode,
            duration: settings.menuBarDisplayDuration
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
        #if DEBUG
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_REGISTER_AGENT"] == "1" {
            setBackgroundAgentAtLogin(true)
            devLog("background agent login status: \(String(describing: backgroundAgentLoginStatus))")
        }
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_UNREGISTER_AGENT"] == "1" {
            try? await SMAppService.agent(plistName: Self.backgroundAgentPlist).unregister()
            refreshBackgroundAgentLoginStatus()
            devLog("background agent login status: \(String(describing: backgroundAgentLoginStatus))")
        }
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_LAUNCH_AT_LOGIN"] {
            setLaunchAtLogin(raw == "1")
            devLog("launch at login status: \(String(describing: launchAtLoginStatus))")
        }
        #endif
        installObservers()

        control.onConnect = { [weak self] in
            guard let self else { return }
            self.applyDaemonSettings()
            if self.pendingDaemonLock {
                self.pendingDaemonLock = false
                _ = self.control.send(ControlMessage(kind: .lock))
                self.locked = true
            }
        }
        control.onDisconnect = { [weak self] in
            guard let self else { return }
            self.daemonConnected = false
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard let self, !self.control.connected, self.settings.agentEnabled else { return }
                if DaemonLauncher.retireStaleDaemonIfNeeded() {
                    try? await Task.sleep(for: .milliseconds(300))
                }
                // Keep signing available while the daemon is down. If a
                // replacement daemon appears, `applyDaemonSettings` stops this
                // in-process server again.
                if self.localServer == nil {
                    self.usingDaemon = false
                    self.startLocalAgent()
                }
                self.control.beginReconnecting()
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
    }

    func refresh() async {
        try? await keyStore.refreshAvailability()
        keys = await keyStore.all()
        activities = await audit.snapshot()
        if !usingDaemon {
            locked = await agent.isLocked
        }
    }

    // MARK: - Backend lifecycle

    /// Connects to the long-lived background agent. Falls back to an
    /// in-process server when no daemon is running.
    private func startBackend() async {
        guard settings.agentEnabled else {
            agentRunning = false
            if DaemonLauncher.isRunning(), await control.connect(timeout: 0.5) {
                usingDaemon = true
                daemonConnected = true
                applyDaemonSettings()
                control.send(ControlMessage(kind: .setAgentEnabled, enabled: false))
            }
            return
        }

        // An existing daemon (started by launchd through the background-agent
        // login item) connects immediately. Never start it as a child of this
        // sandboxed app: the child re-applies the app-sandbox profile and
        // traps in libsecinit before `main` (SYSCALL_SET_USERLAND_PROFILE).
        if await control.connect(timeout: 0.4) {
            usingDaemon = true
            daemonConnected = true
            applyDaemonSettings()
            return
        }

        // A daemon left behind by an older copy/build cannot pass the control
        // handshake. Retire it and wait for its sockets to be released; the
        // agent then runs in this process.
        if DaemonLauncher.retireStaleDaemonIfNeeded() {
            await DaemonLauncher.waitUntilStopped(timeout: 2)
        }

        // Keep a local server alive while waiting for a daemon that launchd may
        // be starting at the same moment; `applyDaemonSettings` stops it once
        // the handshake succeeds.
        usingDaemon = false
        daemonConnected = false
        startLocalAgent()

        if await control.connect(timeout: 12) {
            usingDaemon = true
            daemonConnected = true
            applyDaemonSettings()
            return
        }

        agentError = control.lastError
        control.beginReconnecting()
    }

    private func applyDaemonSettings() {
        if localServer != nil {
            // The daemon owns the socket once it is reachable.
            stopLocalAgent()
        }
        usingDaemon = true
        daemonConnected = true
        agentError = nil
        control.send(ControlMessage(kind: .settings, snapshot: settings.snapshot))
        control.send(ControlMessage(kind: .reloadKeys))
        control.send(ControlMessage(kind: .setAgentEnabled, enabled: settings.agentEnabled))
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
        startLocalAgent()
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
        startLocalAgent()
    }

    private func startLocalAgent() {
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
            agentRunning = false
            agentError = error.localizedDescription
            // A daemon that bound the socket while we were starting is the
            // normal handover, not an error worth interrupting the user for.
            if let serverError = error as? AgentServerError, case .alreadyRunning = serverError {
                return
            }
            report(L10n.t("无法启动 Agent"), error.localizedDescription)
        }
    }

    private func stopLocalAgent() {
        localServer?.stop()
        localServer = nil
        agentRunning = false
        Task { await audit.append(AuditEvent(kind: .agentStopped, detail: L10n.t("应用内临时 Agent 已停止"))) }
    }

    func applySettings() {
        ApprovalCenter.shared.updateSettings(settings.snapshot)
        MenuBarState.shared.configure(
            mode: settings.menuBarMode,
            duration: settings.menuBarDisplayDuration
        )
        if usingDaemon {
            _ = control.send(ControlMessage(kind: .settings, snapshot: settings.snapshot))
            if control.send(ControlMessage(kind: .setAgentEnabled, enabled: settings.agentEnabled)) {
                agentRunning = settings.agentEnabled
            }
        } else if settings.agentEnabled, localServer == nil {
            startLocalAgent()
        } else if !settings.agentEnabled, localServer != nil {
            stopLocalAgent()
        }
    }

    // MARK: - Control channel

    private func handleRemoteOutcome(_ outcome: RemoteApprovalOutcome) {
        switch outcome {
        case let .allow(requestID, remember, pin):
            control.send(
                ControlMessage(
                    kind: .approvalDecision,
                    requestID: requestID,
                    allow: true,
                    remember: remember,
                    pin: pin
                )
            )
        case let .deny(requestID), let .cancel(requestID):
            control.send(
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
            if let running = message.agentRunning { agentRunning = running }
            if let locked = message.locked {
                if locked && !self.locked {
                    ApprovalCenter.shared.cancelAll(detail: L10n.t("Agent 已锁定"))
                }
                self.locked = locked
            }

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

        case .settings, .hello, .reloadKeys, .approvalDecision, .lock, .unlock,
             .restartAgent, .setAgentEnabled, .shutdown:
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
        // Any visible normal-level window counts as active UI: the main
        // window, Settings, Integrations, alerts and sheets. Approval panels
        // use `.modalPanel` and the menu bar popover is not `.normal`; both
        // are already covered by pendingCount / menuOpen.
        for window in NSApp.windows where window.isVisible && !window.isMiniaturized {
            if window.level == .normal { return false }
        }
        if let key = NSApp.keyWindow, key.attachedSheet != nil { return false }
        return true
    }

    // MARK: - Locking

    func lock() async {
        if usingDaemon {
            guard control.send(ControlMessage(kind: .lock)) else {
                report(L10n.t("后台 Agent 未连接"), L10n.t("无法锁定，请稍后重试。"))
                return
            }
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
            locked = false
            await refresh()
        } catch {
            report(L10n.t("无法解锁"), error.localizedDescription)
        }
    }

    func handleScreenLock() {
        guard settings.lockOnScreenLock else { return }
        Task {
            if usingDaemon {
                if !control.send(ControlMessage(kind: .lock)) {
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
            if usingDaemon {
                if !control.send(ControlMessage(kind: .lock)) {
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

    func addSoftwareKey(
        kind: KeyKind,
        name: String,
        comment: String,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false
    ) async throws {
        let record: KeyRecord
        switch kind {
        case .softwareEd25519:
            record = try await keyStore.addSoftwareEd25519Key(
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable
            )
        case .softwareP256:
            record = try await keyStore.addSoftwareP256Key(
                name: name,
                comment: comment,
                protection: protection,
                accessPolicy: accessPolicy,
                approvalMode: approvalMode,
                policyEditable: policyEditable
            )
        default:
            throw KeychainError.invalidImportedKey(L10n.t("不支持的软件密钥类型。"))
        }
        await audit.append(AuditEvent(kind: .keyAdded, keyName: record.name, keyFingerprint: record.fingerprint))
        await refresh()
        notifyKeysChanged()
    }

    func importKey(
        pem: String,
        name: String?,
        protection: KeyProtection,
        accessPolicy: KeyAccessPolicy = .ask,
        approvalMode: NotificationMode = .panelAndNotification,
        policyEditable: Bool = false
    ) async throws {
        let imported = try OpenSSHKeyParser.parse(pem: pem)
        let record = try await keyStore.addImportedKey(
            imported,
            name: name,
            protection: protection,
            accessPolicy: accessPolicy,
            approvalMode: approvalMode,
            policyEditable: policyEditable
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
        await refresh()
        notifyKeysChanged()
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
            _ = try await signer.sign(record: record, data: data, clientKey: "selftest", pin: nil)
            report(L10n.t("签名成功"), L10n.t("密钥「%@」工作正常。", record.name))
        } catch let error as SigningError where error == .missingPIN {
            report(L10n.t("需要 PIN"), L10n.t("YubiKey 密钥需要在 SSH 请求的确认面板中输入 PIN。"))
        } catch {
            report(L10n.t("签名失败"), error.localizedDescription)
        }
    }

    // MARK: - Backup

    func exportBackup(passphrase: String) async throws {
        isBusy = true
        defer { isBusy = false }
        let data = try await backup.export(passphrase: passphrase)
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmm"
        let name = "Clavis-\(formatter.string(from: Date())).clavisbackup"
        try save(data: data, suggestedName: name)
    }

    func importBackup(data: Data, passphrase: String) async throws -> BackupImportSummary {
        isBusy = true
        defer { isBusy = false }
        let summary = try await backup.importBackup(data: data, passphrase: passphrase)
        await refresh()
        notifyKeysChanged()
        return summary
    }

    func exportAuthorizedKeys() async throws {
        let text = await backup.authorizedKeysFile()
        guard let data = text.data(using: .utf8) else { return }
        try save(data: data, suggestedName: "authorized_keys")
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

    private func save(data: Data, suggestedName: String) throws {
        let panel = NSSavePanel()
        panel.title = L10n.t("保存")
        panel.nameFieldStringValue = suggestedName
        panel.allowedContentTypes = [.data]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let accessing = url.startAccessingSecurityScopedResource()
        defer { if accessing { url.stopAccessingSecurityScopedResource() } }
        do {
            try data.write(to: url, options: [.atomic])
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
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
        let status = SMAppService.mainApp.status
        launchAtLoginStatus = status
        launchAtLogin = status == .enabled
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        applyLoginItem(.mainApp, enabled: enabled)
    }

    func refreshBackgroundAgentLoginStatus() {
        let status = SMAppService.agent(plistName: Self.backgroundAgentPlist).status
        backgroundAgentLoginStatus = status
        backgroundAgentAtLogin = status == .enabled
    }

    func setBackgroundAgentAtLogin(_ enabled: Bool) {
        applyLoginItem(.backgroundAgent, enabled: enabled)
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private static let backgroundAgentPlist = "me.whynbnb.Clavis.agent.plist"

    private enum LoginItemTarget: Hashable {
        case mainApp
        case backgroundAgent
    }

    private func loginItem(_ target: LoginItemTarget) -> SMAppService {
        switch target {
        case .mainApp:
            return .mainApp
        case .backgroundAgent:
            return .agent(plistName: Self.backgroundAgentPlist)
        }
    }

    private func loginItemStatus(_ target: LoginItemTarget) -> SMAppService.Status {
        loginItem(target).status
    }

    private func refreshLoginItem(_ target: LoginItemTarget) {
        switch target {
        case .mainApp:
            refreshLaunchAtLogin()
        case .backgroundAgent:
            refreshBackgroundAgentLoginStatus()
        }
    }

    /// Registers or removes a login item and keeps the toggles honest.
    ///
    /// This intentionally only touches Clavis's own item. If macOS refuses the
    /// registration (stale Background Task Management state, missing approval,
    /// or a wrong bundle location) we show the exact error and let the user
    /// allow Clavis in System Settings; we never unregister other items and
    /// never run destructive resets.
    private func applyLoginItem(_ target: LoginItemTarget, enabled: Bool) {
        loginItemDesired[target] = enabled
        let service = loginItem(target)
        do {
            if enabled {
                try service.register()
            } else {
                try service.unregister()
            }
        } catch {
            let nsError = error as NSError
            ClavisLog.ui.error(
                "Login item \(enabled ? "register" : "unregister") failed (\(String(describing: target), privacy: .public)): \(nsError.domain, privacy: .public) \(nsError.code)"
            )
            refreshLoginItem(target)
            let status = loginItemStatus(target)
            if status == .enabled { return }
            if status == .requiresApproval {
                presentLoginItemApproval(target)
                return
            }
            presentLoginItemFailure(target, error: error)
            return
        }
        refreshLoginItemAfterChange(target, enabled: enabled)
    }

    /// macOS updates the login-item status asynchronously. Poll briefly so a
    /// successful registration does not immediately flip the switch back off.
    private func refreshLoginItemAfterChange(_ target: LoginItemTarget, enabled: Bool) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            let deadline = Date().addingTimeInterval(3.0)
            var status = self.loginItemStatus(target)
            while Date() < deadline, status != .enabled, status != .requiresApproval {
                try? await Task.sleep(nanoseconds: 150_000_000)
                status = self.loginItemStatus(target)
            }
            guard self.loginItemDesired[target] == enabled else { return }
            self.refreshLoginItem(target)
            if status == .requiresApproval {
                self.presentLoginItemApproval(target)
            } else if enabled, status != .enabled {
                // macOS accepted register() but never applied it. This is the
                // BTM/launchd desync some releases exhibit; surface it instead
                // of silently flipping the switch back.
                self.presentLoginItemDesync(target)
            }
        }
    }

    func refreshLoginItems() {
        refreshLaunchAtLogin()
        refreshBackgroundAgentLoginStatus()
    }

    private func presentLoginItemApproval(_ target: LoginItemTarget) {
        let item = switch target {
        case .mainApp: L10n.t("登录时启动 Clavis")
        case .backgroundAgent: L10n.t("登录时启动后台 Agent")
        }
        presentLoginItemAlert(
            title: L10n.t("需要在系统设置中允许登录项"),
            message: L10n.t("「%@」已登记，正在等待你在系统设置的「登录项」中允许。", item)
        )
    }

    private func presentLoginItemFailure(_ target: LoginItemTarget, error: Error) {
        let title = switch target {
        case .mainApp: L10n.t("登录项设置失败")
        case .backgroundAgent: L10n.t("后台 Agent 登录项设置失败")
        }
        let hint = L10n.t("macOS 拒绝了这个登录项。请在系统设置的「登录项与扩展」中允许 Clavis（「登录项」或「允许在后台」）；如果列表中没有 Clavis，请确认 App 位于「应用程序」文件夹并重新打开。Clavis 不会修改或清除其他 App 的登录项。")
        let nsError = error as NSError
        presentLoginItemAlert(
            title: title,
            message: hint + "\n\n" + "\(nsError.domain) (\(nsError.code)): " + error.localizedDescription
        )
    }

    /// `register()` succeeded but the system never reported the item as
    /// enabled. Explain the desync rather than silently reverting the toggle.
    private func presentLoginItemDesync(_ target: LoginItemTarget) {
        let title = switch target {
        case .mainApp: L10n.t("登录项尚未生效")
        case .backgroundAgent: L10n.t("后台 Agent 登录项尚未生效")
        }
        let hint = switch target {
        case .mainApp:
            L10n.t("macOS 接受了请求，但系统登录项没有同步生效。请打开「登录项与扩展」检查 Clavis；也可以点「+」手动把 Clavis 添加到「登录时打开」。Clavis 不会修改或清除其他 App 的登录项。")
        case .backgroundAgent:
            L10n.t("macOS 接受了请求，但系统后台项没有同步生效。请打开「登录项与扩展」，在「允许在后台」中允许 Clavis。Clavis 不会修改或清除其他 App 的登录项。")
        }
        presentLoginItemAlert(title: title, message: hint)
    }

    private func presentLoginItemAlert(title: String, message: String) {
        report(title, message, offersLoginItems: true)
        // The alert lives on the main window; make sure it is visible even
        // when the switch was flipped from Settings or the menu bar.
        AppWindowBridge.shared.openMain?()
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: - Helpers

    func copyToPasteboard(_ string: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(string, forType: .string)
    }

    func report(_ title: String, _ message: String, offersLoginItems: Bool = false) {
        alertTitle = title
        alertMessage = message
        alertOffersLoginItems = offersLoginItems
    }

    func clearAlert() {
        alertMessage = nil
        alertOffersLoginItems = false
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
            Task { @MainActor in
                self?.refreshLaunchAtLogin()
                self?.refreshBackgroundAgentLoginStatus()
            }
        })
    }
}
