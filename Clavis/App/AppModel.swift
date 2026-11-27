import Foundation
import AppKit
import Observation
import ServiceManagement
import UniformTypeIdentifiers
import UserNotifications

@MainActor
@Observable
final class AppModel {
    let keyStore: KeyStore
    let signer = SigningService.shared
    let audit: AuditLog
    let settings = SettingsStore()
    let agent: AgentService
    let backup: BackupService

    var keys: [KeyRecord] = []
    var activities: [AuditEvent] = []
    var agentRunning = false
    var locked = false
    var socketPath = AppPaths.socketURL.path
    var agentError: String?
    var notificationStatus: UNAuthorizationStatus = .notDetermined
    var launchAtLogin = false
    var isBusy = false
    var alertTitle = "Clavis"
    var alertMessage: String?
    /// Which section the integrations window should reveal next.
    var integrationSection: IntegrationSection = .terminal

    @ObservationIgnored private var server: AgentServer?
    @ObservationIgnored private var started = false
    @ObservationIgnored private var observers: [NSObjectProtocol] = []

    init() {
        #if DEBUG
        Self.resetDevDataIfRequested()
        #endif
        keyStore = KeyStore()
        audit = AuditLog()
        agent = AgentService(keyStore: keyStore, signer: signer, audit: audit)
        backup = BackupService(keyStore: keyStore, signer: signer, audit: audit)
        AppTheme.apply(settings.appTheme)
    }

    #if DEBUG
    private static func resetDevDataIfRequested() {
        if ProcessInfo.processInfo.environment["CLAVIS_DEV_RESET_PREFS"] == "1" {
            UserDefaults.standard.removeObject(forKey: AppLanguage.defaultsKey)
            UserDefaults.standard.removeObject(forKey: AppTheme.defaultsKey)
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

    func start() async {
        guard !started else { return }
        started = true
        ApprovalCenter.shared.updateSettings(settings.snapshot)
        NotificationService.shared.registerCategories()
        await refreshNotificationStatus()
        await refresh()
        refreshLaunchAtLogin()
        installObservers()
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
                _ = try await keyStore.addSoftwareEd25519Key(
                    name: "开发测试密钥",
                    comment: "dev@clavis",
                    protection: protection,
                    accessPolicy: accessPolicy
                )
                devLog("CLAVIS_DEV_SEED: added key")
            } catch {
                devLog("CLAVIS_DEV_SEED failed: \(error)")
                report(L10n.t("开发密钥创建失败"), error.localizedDescription)
            }
            await refresh()
        }
        #endif
        if settings.agentEnabled {
            startAgent()
        }
    }

    func refresh() async {
        await keyStore.refreshAvailability()
        keys = await keyStore.all()
        activities = await audit.snapshot()
        locked = await agent.isLocked
    }

    // MARK: - Agent lifecycle

    func startAgent() {
        guard server == nil else { return }
        let server = AgentServer { [agent] request, client in
            await agent.handle(request, client: client)
        }
        do {
            try server.start()
            self.server = server
            agentRunning = true
            agentError = nil
            socketPath = AppPaths.socketURL.path
            Task { await audit.append(AuditEvent(kind: .agentStarted, detail: serverPathDescription)) }
        } catch {
            agentRunning = false
            agentError = error.localizedDescription
            report(L10n.t("无法启动 Agent"), error.localizedDescription)
        }
    }

    func stopAgent() {
        server?.stop()
        server = nil
        agentRunning = false
        Task { await audit.append(AuditEvent(kind: .agentStopped)) }
    }

    func restartAgent() {
        stopAgent()
        startAgent()
    }

    func applySettings() {
        ApprovalCenter.shared.updateSettings(settings.snapshot)
        if settings.agentEnabled, server == nil {
            startAgent()
        } else if !settings.agentEnabled, server != nil {
            stopAgent()
        }
    }

    // MARK: - Locking

    func lock() async {
        await agent.setLocked(true, detail: L10n.t("应用内锁定"))
        locked = true
        await refresh()
    }

    func unlock() async {
        isBusy = true
        defer { isBusy = false }
        do {
            try await agent.unlockWithAuthentication(reason: L10n.t("解锁 Clavis SSH Agent"))
            locked = false
            await refresh()
        } catch {
            report(L10n.t("无法解锁"), error.localizedDescription)
        }
    }

    func handleScreenLock() {
        guard settings.lockOnScreenLock else { return }
        Task {
            await agent.setLocked(true, detail: L10n.t("屏幕锁定自动锁定"))
            locked = true
            await audit.append(AuditEvent(kind: .screenLocked, detail: L10n.t("屏幕已锁定，agent 已暂停")))
            await refresh()
        }
    }

    func handleSleep() {
        guard settings.lockOnSleep else { return }
        Task {
            await agent.setLocked(true, detail: L10n.t("系统睡眠自动锁定"))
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
    }

    func scanPIVKeys() async throws -> [PIVSlotInfo] {
        try await PIVService.shared.scan()
    }

    func updateKey(_ record: KeyRecord) async {
        await keyStore.update(record)
        await refresh()
    }

    func updateKeySettings(
        _ record: KeyRecord,
        policy: KeyAccessPolicy,
        approvalMode: NotificationMode
    ) async {
        guard record.kind != .yubikeyPIV,
              record.isPolicyEditable,
              record.accessPolicy != policy || record.resolvedApprovalMode != approvalMode else { return }
        guard await keyStore.updateSettings(
            id: record.id,
            policy: policy,
            approvalMode: approvalMode
        ) else { return }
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
    }

    func deleteKey(_ record: KeyRecord) async {
        do {
            try await keyStore.delete(id: record.id)
            await audit.append(AuditEvent(kind: .keyRemoved, keyName: record.name, keyFingerprint: record.fingerprint))
            await refresh()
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
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            refreshLaunchAtLogin()
        } catch {
            report(L10n.t("登录项设置失败"), error.localizedDescription)
            refreshLaunchAtLogin()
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

    private var serverPathDescription: String {
        String(format: "socket: %@", AppPaths.socketURL.path)
    }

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
    }
}
