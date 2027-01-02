import Foundation
import AppKit
import Darwin

/// Entry point for the background process. The same executable starts as the
/// daemon with `--agent-daemon`, which keeps it in the same signed bundle and
/// sandbox container as the UI (so Keychain and keys.json are shared).
enum AgentDaemonMain {
    static func run() -> Never {
        signal(SIGPIPE, SIG_IGN)

        guard DaemonLock.acquire() else {
            // Another daemon already holds the socket and lock.
            exit(0)
        }

        Task { @MainActor in
            do {
                try AgentDaemon.shared.start()
            } catch {
                FileHandle.standardError.write(
                    Data("Clavis agent daemon failed: \(error.localizedDescription)\n".utf8)
                )
                exit(1)
            }
        }

        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler {
            Task { @MainActor in AgentDaemon.shared.shutdown() }
        }
        term.resume()
        let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        interrupt.setEventHandler {
            Task { @MainActor in AgentDaemon.shared.shutdown() }
        }
        interrupt.resume()

        dispatchMain()
    }
}

enum DaemonLock {
    static func acquire() -> Bool {
        let path = AppPaths.daemonLockURL.path
        try? FileManager.default.createDirectory(
            at: AppPaths.daemonLockURL.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        let fd = open(path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return false }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd)
            return false
        }
        // Keep the descriptor open for the lifetime of the process. Closing it
        // would release the lock and allow a second daemon to start.
        let pid = "\(getpid())\n"
        try? pid.write(to: AppPaths.daemonPIDURL, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: AppPaths.daemonPIDURL.path
        )
        if let identity = DaemonLauncher.currentBuildIdentity {
            try? identity.write(to: AppPaths.daemonBuildURL, atomically: true, encoding: .utf8)
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: AppPaths.daemonBuildURL.path
            )
        }
        return true
    }

    static func release() {
        try? FileManager.default.removeItem(at: AppPaths.daemonPIDURL)
        try? FileManager.default.removeItem(at: AppPaths.daemonBuildURL)
    }
}

@MainActor
final class AgentDaemon {
    static let shared = AgentDaemon()

    private let keyStore = KeyStore()
    private let audit = AuditLog()
    private let signer = SigningService.shared
    private let settingsStore = SettingsStore()

    private var approval: DaemonApprovalCenter?
    private var agentService: AgentService?
    private var control: ControlServer?
    private var server: AgentServer?

    private var locked = false
    private var lockGeneration: UInt64 = 0
    private var agentEnabled = true
    private var shuttingDown = false
    private var startAttempts = 0
    private var settingsSnapshot = SettingsSnapshot()
    private var observers: [NSObjectProtocol] = []

    private init() {}

    func start() throws {
        // The UI may still have Clavis's login item registered for a moment
        // after switching to in-app mode. Refuse to serve so the two processes
        // never compete for the SSH socket.
        guard settingsStore.agentRuntimeMode == .background else {
            ClavisLog.agent.info("In-app runtime mode selected; background daemon exiting")
            DaemonLock.release()
            exit(0)
        }
        agentEnabled = settingsStore.agentEnabled
        settingsSnapshot = settingsStore.snapshot
        approval = DaemonApprovalCenter(settings: settingsStore.snapshot)

        agentService = AgentService(
            keyStore: keyStore,
            signer: signer,
            audit: audit,
            approval: { [approval] request in
                await approval?.request(request) ?? ApprovalDecision(
                    action: .deny,
                    pin: nil,
                    source: .automatic,
                    detail: L10n.t("后台 Agent 未就绪")
                )
            },
            onLocked: { [weak self] in
                await MainActor.run {
                    guard let self else { return }
                    self.lockGeneration &+= 1
                    self.locked = true
                    self.approval?.cancelAll(detail: L10n.t("Agent 已锁定"))
                    self.sendStatus()
                }
            },
            onSignatureSuccess: { [weak self] request in
                guard let self else { return }
                NotificationService.shared.postSignSucceeded(
                    request,
                    settings: self.settingsSnapshot
                )
            }
        )

        let control = ControlServer(
            onMessage: { [weak self] message in
                Task { @MainActor in self?.handle(message) }
            },
            onClientsChanged: { [weak self] connected in
                Task { @MainActor in self?.uiConnectionChanged(connected) }
            },
            onStalePeer: { [weak self] in
                // The same bundle is running from a different executable path,
                // which means Clavis was updated or moved while this agent was
                // still alive. Exit cleanly; the new app starts a fresh agent.
                Task { @MainActor in self?.shutdown() }
            }
        )
        try control.start()
        self.control = control

        approval?.send = { [weak self] message in
            _ = self?.control?.send(message)
        }
        approval?.hasUIClient = { [weak self] in
            self?.control?.hasClient ?? false
        }

        installLockObservers()

        if settingsStore.agentEnabled {
            startAgent()
        }
        ClavisLog.agent.info("Background agent daemon started")
    }

    func shutdown() {
        guard !shuttingDown else { return }
        shuttingDown = true
        approval?.cancelAll(detail: L10n.t("后台 Agent 已停止"))
        server?.stop()
        server = nil
        control?.stop()
        DaemonLock.release()
        ClavisLog.agent.info("Background agent daemon stopped")
        exit(0)
    }

    /// The daemon is the long-lived process. It must lock itself on screen
    /// lock / sleep even when the UI has been quit (for example after “quit
    /// after use”), otherwise the auto-lock settings silently stop working.
    private func installLockObservers() {
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append(workspace.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.autoLock(
                    reason: L10n.t("系统睡眠自动锁定"),
                    enabled: self.settingsSnapshot.lockOnSleep
                )
            }
        })
        observers.append(workspace.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.autoLock(
                    reason: L10n.t("屏幕锁定自动锁定"),
                    enabled: self.settingsSnapshot.lockOnScreenLock
                )
            }
        })
        observers.append(DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.autoLock(
                    reason: L10n.t("屏幕锁定自动锁定"),
                    enabled: self.settingsSnapshot.lockOnScreenLock
                )
            }
        })
    }

    private func autoLock(reason: String, enabled: Bool) {
        guard enabled, !shuttingDown else { return }
        lockAgent(reason: reason)
    }

    private func lockAgent(reason: String) {
        guard !shuttingDown else { return }
        // Always forward the lock: an unlock may be awaiting its session
        // cleanup while still showing locked == true, and dropping a screen
        // lock/sleep event here would leave the agent unlocked.
        Task {
            await agentService?.setLocked(true, detail: reason)
        }
    }

    private func startAgent() {
        guard server == nil, agentEnabled, !shuttingDown, let service = agentService else { return }
        do {
            let server = AgentServer { [weak self] request, client in
                let response = await service.handle(request, client: client)
                if case .requestIdentities = request {
                    return response
                }
                await MainActor.run {
                    self?.notifyDataChanged()
                }
                return response
            }
            try server.start()
            self.server = server
            startAttempts = 0
            agentEnabled = true
            Task { await audit.append(AuditEvent(kind: .agentStarted, detail: L10n.t("后台 Agent 已启动"))) }
            sendStatus()
        } catch {
            if case AgentServerError.alreadyRunning = error {
                // The UI is still handing its temporary in-process server
                // over to us. This is expected; wait and retry quietly.
                ClavisLog.agent.info("Agent socket busy; waiting for UI handover")
                scheduleStartRetry()
                return
            }
            ClavisLog.agent.error("Agent daemon could not start server: \(error.localizedDescription, privacy: .public)")
            Task {
                await audit.append(
                    AuditEvent(kind: .agentStopped, detail: L10n.t("后台 Agent 启动失败：%@", error.localizedDescription))
                )
            }
            sendStatus()
            scheduleStartRetry()
        }
    }

    private func scheduleStartRetry() {
        guard agentEnabled, !shuttingDown, startAttempts < 8 else { return }
        startAttempts += 1
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            await MainActor.run {
                guard let self, self.agentEnabled, self.server == nil else { return }
                self.startAgent()
            }
        }
    }

    private func stopAgent() {
        guard server != nil else {
            agentEnabled = false
            return
        }
        server?.stop()
        server = nil
        agentEnabled = false
        Task { await audit.append(AuditEvent(kind: .agentStopped, detail: L10n.t("后台 Agent 已暂停监听"))) }
        sendStatus()
    }

    private func handle(_ message: ControlMessage) {
        switch message.kind {
        case .hello:
            sendStatus()
            approval?.resendPending()
            send(ControlMessage(kind: .settings, snapshot: settingsSnapshot))

        case .settings:
            if let snapshot = message.snapshot {
                settingsSnapshot = snapshot
                approval?.updateSettings(snapshot)
            }

        case .reloadKeys:
            Task { [keyStore] in
                await keyStore.reloadNow()
                await MainActor.run { self.notifyDataChanged() }
            }

        case .clearGrants:
            // A policy or approval-mode change must revoke existing session
            // and “until quit” grants and cancel any auth already in flight.
            approval?.clearGrants()

        case .lock:
            lockAgent(reason: L10n.t("菜单栏锁定"))

        case .unlock:
            lockGeneration &+= 1
            let generation = lockGeneration
            Task {
                await agentService?.setLocked(false, detail: L10n.t("用户在界面认证后解锁"))
                let superseded = await MainActor.run {
                    self.lockGeneration != generation
                }
                if superseded {
                    // A newer lock request arrived while unlock was running;
                    // make sure the agent service ends up locked.
                    await agentService?.setLocked(true, detail: L10n.t("屏幕锁定自动锁定"))
                    return
                }
                await MainActor.run {
                    guard self.lockGeneration == generation else { return }
                    self.locked = false
                    self.sendStatus()
                }
            }

        case .restartAgent:
            // stopAgent() clears the enable flag; preserve it so a restart of
            // an enabled agent actually starts listening again.
            let wasEnabled = agentEnabled
            stopAgent()
            agentEnabled = wasEnabled
            startAttempts = 0
            startAgent()

        case .setAgentEnabled:
            if message.enabled == true {
                agentEnabled = true
                startAttempts = 0
                startAgent()
            } else {
                agentEnabled = false
                stopAgent()
            }

        case .approvalDecision:
            guard let requestID = message.requestID, let allow = message.allow else { return }
            approval?.receiveDecision(
                requestID: requestID,
                allow: allow,
                remember: message.remember ?? false,
                pin: message.pin
            )

        case .shutdown:
            shutdown()

        case .status, .signRequest, .approvalResolved, .approvalAuthFailed,
             .requestEnded, .keysChanged, .auditChanged:
            break
        }
    }

    private func uiConnectionChanged(_ connected: Bool) {
        if connected {
            sendStatus()
            send(ControlMessage(kind: .settings, snapshot: settingsSnapshot))
            approval?.resendPending()
        }
    }

    private func sendStatus() {
        control?.send(
            ControlMessage(
                kind: .status,
                agentRunning: server != nil,
                locked: locked,
                daemonBuild: DaemonLauncher.currentBuildIdentity
            )
        )
    }

    private func send(_ message: ControlMessage) {
        control?.send(message)
    }

    private func notifyDataChanged() {
        control?.send(ControlMessage(kind: .keysChanged))
        control?.send(ControlMessage(kind: .auditChanged))
    }
}

extension DaemonApprovalCenter {
    /// Re-send outstanding requests after the UI reconnects or relaunches.
    func resendPending() {
        for request in pendingRequests {
            send(ControlMessage(kind: .signRequest, request: request))
        }
    }
}
