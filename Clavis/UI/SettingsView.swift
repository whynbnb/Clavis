import SwiftUI
import UserNotifications
import ServiceManagement

enum SettingsTab: String, CaseIterable, Identifiable {
    case general
    case agent
    case approval
    case security
    case backup

    var id: String { rawValue }

    var title: String {
        switch self {
        case .general: L10n.t("通用")
        case .agent: "Agent"
        case .approval: L10n.t("确认")
        case .security: L10n.t("安全")
        case .backup: L10n.t("备份")
        }
    }

    var icon: String {
        switch self {
        case .general: "gearshape"
        case .agent: "key.horizontal"
        case .approval: "hand.raised"
        case .security: "lock.shield"
        case .backup: "archivebox"
        }
    }

    /// Debug-only initial tab for screenshots and QA.
    static var initial: SettingsTab {
        #if DEBUG
        if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_SETTINGS_TAB"],
           let tab = SettingsTab(rawValue: raw) {
            return tab
        }
        #endif
        return .general
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @State private var tab: SettingsTab = SettingsTab.initial

    var body: some View {
        let _ = locale
        TabView(selection: $tab) {
            generalTab
                .tabItem {
                    Label(SettingsTab.general.title, systemImage: SettingsTab.general.icon)
                }
                .tag(SettingsTab.general)

            agentTab
                .tabItem {
                    Label(SettingsTab.agent.title, systemImage: SettingsTab.agent.icon)
                }
                .tag(SettingsTab.agent)

            approvalTab
                .tabItem {
                    Label(SettingsTab.approval.title, systemImage: SettingsTab.approval.icon)
                }
                .tag(SettingsTab.approval)

            securityTab
                .tabItem {
                    Label(SettingsTab.security.title, systemImage: SettingsTab.security.icon)
                }
                .tag(SettingsTab.security)

            BackupView()
                .tabItem {
                    Label(SettingsTab.backup.title, systemImage: SettingsTab.backup.icon)
                }
                .tag(SettingsTab.backup)
        }
    }

    private var loginItemApprovalHint: some View {
        HStack {
            Label("需要在系统设置中允许 Clavis 的登录项。", systemImage: "exclamationmark.triangle")
                .font(.caption)
                .foregroundStyle(.orange)
            Spacer()
            Button("打开登录项设置") { model.openLoginItemsSettings() }
                .controlSize(.small)
        }
    }

    private var generalTab: some View {
        @Bindable var settings = model.settings
        return Form {
            Section("语言与外观") {
                Picker("语言", selection: $settings.appLanguage) {
                    ForEach(AppLanguage.allCases) { language in
                        Text(language.displayName).tag(language)
                    }
                }
                .id("settings.language.\(locale.identifier)")
                Text("更改语言后会立即生效，所有窗口和确认面板都会同步切换。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Picker("主题", selection: $settings.appTheme) {
                    ForEach(AppTheme.allCases) { theme in
                        Text(theme.displayName).tag(theme)
                    }
                }
                .id("settings.theme.\(locale.identifier)")
            }

            Section("启动") {
                if !model.isInApplicationsFolder {
                    Label("Clavis 当前不在「应用程序」文件夹，macOS 可能拒绝登记登录项。请先把它移到「应用程序」再开启。", systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Toggle("登录时启动 Clavis", isOn: Binding(
                    get: { model.launchAtLogin },
                    set: { model.setLaunchAtLogin($0) }
                ))
                .disabled(model.launchAtLoginPending)
                loginItemStatusLine(model.launchAtLoginStatus, pending: model.launchAtLoginPending)
                if let error = model.launchAtLoginError {
                    loginItemErrorLine(error)
                }
                if model.launchAtLoginStatus == .requiresApproval {
                    loginItemApprovalHint
                }
                Text("「软件外运行」的后台 Agent 由 Agent 设置中的运行方式管理。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(alignment: .firstTextBaseline) {
                    Text("如果切换失败，请把 Clavis 移到「应用程序」文件夹，并在系统设置的「登录项与扩展」中允许 Clavis。Clavis 不会修改或清除其他 App 的登录项。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("打开登录项设置") { model.openLoginItemsSettings() }
                        .controlSize(.small)
                }
            }

            Section("菜单栏") {
                Picker("显示方式", selection: $settings.menuBarMode) {
                    ForEach(MenuBarMode.allCases.filter {
                        $0 != .quitAfterUse || settings.agentRuntimeMode == .background
                    }) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .id("settings.menubar-mode.\(locale.identifier)")
                Text(settings.menuBarMode.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Toggle("锁定或未认证时显示菜单栏图标", isOn: $settings.showMenuBarWhenLocked)
                Text("Agent 锁定或钥匙串未认证期间保持菜单栏图标可见，提醒你解锁或完成认证；恢复后按当前显示方式自动隐藏。Agent 不可用或出现错误时始终显示提示。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("隐藏模式下正常状态不显示图标；Agent 不可用、替换失败或连接错误会强制显示并暂停自动退出。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if settings.menuBarMode.autoHides {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text("显示时长")
                            Spacer()
                            Text(L10n.seconds(Int(settings.menuBarDisplayDuration)))
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                        Slider(value: $settings.menuBarDisplayDuration, in: 5...120, step: 5)
                        Text("「用完自动退出」只在软件外运行时可用；软件内运行时退出 Clavis 会停止 Agent。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if settings.menuBarMode == .quitAfterUse,
                   settings.agentRuntimeMode == .background,
                   settings.agentEnabled,
                   !(model.usingDaemon && model.daemonConnected) {
                    Label("后台 Agent 未连接：暂时保留 Clavis，连上后才会自动退出。", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { model.refreshLoginItems() }
    }

    private func loginItemStatusLine(_ status: SMAppService.Status, pending: Bool) -> some View {
        let color: Color = pending ? .secondary : (status == .requiresApproval ? .orange : .secondary)
        return Text(pending ? L10n.t("正在应用…") : statusDescription(status))
            .font(.caption2)
            .foregroundStyle(color)
    }

    /// Inline feedback for a switch that macOS refused. Kept next to the
    /// affected switch instead of raising an alert, so repeated attempts never
    /// stack dialogs on top of each other.
    private func loginItemErrorLine(_ message: String) -> some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.caption)
            .foregroundStyle(.red)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func statusDescription(_ status: SMAppService.Status) -> String {
        switch status {
        case .enabled:
            return L10n.t("系统状态：已启用")
        case .requiresApproval:
            return L10n.t("系统状态：等待你在「登录项」中允许")
        case .notRegistered:
            return L10n.t("系统状态：未登记")
        case .notFound:
            return L10n.t("系统状态：尚未登记（请把 Clavis 放在「应用程序」文件夹）")
        @unknown default:
            return L10n.t("系统状态：未知")
        }
    }

    private var runtimeStatusColor: Color {
        if model.hasAgentIssue { return .red }
        switch model.settings.agentRuntimeMode {
        case .inApp:
            return model.agentRunning ? .green : .secondary
        case .background:
            if model.daemonConnected { return .green }
            return model.usingDaemon ? .orange : .secondary
        }
    }

    private var runtimeStatusText: String {
        if model.hasAgentIssue { return model.agentIssueTitle }
        switch model.settings.agentRuntimeMode {
        case .inApp:
            return model.agentRunning
                ? L10n.t("软件内 Agent 运行中")
                : L10n.t("软件内 Agent 已停止")
        case .background:
            if model.daemonConnected { return L10n.t("软件外 Agent 已连接") }
            if model.usingDaemon { return L10n.t("软件外 Agent 正在重连") }
            return L10n.t("软件外 Agent 未连接")
        }
    }

    private var agentTab: some View {
        @Bindable var settings = model.settings
        return Form {
            Section("Agent") {
                Toggle("启动 SSH Agent", isOn: $settings.agentEnabled)
                LabeledContent("Socket") {
                    HStack(spacing: 6) {
                        Text(model.socketPath)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Button {
                            model.copyToPasteboard(model.sshExportLine)
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                        .buttonStyle(.borderless)
                        .help("复制 export SSH_AUTH_SOCK")
                    }
                }
                HStack {
                    Text("修改 SSH_AUTH_SOCK 后需要重新打开终端；GUI 应用可使用 launchctl setenv。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(model.hasAgentIssue ? L10n.t("重试启动 Agent") : L10n.t("重启 Agent")) {
                        if model.hasAgentIssue {
                            model.retryAgent()
                        } else {
                            model.restartAgent()
                        }
                    }
                    .disabled(!model.agentRunning && !model.hasAgentIssue)
                }
            }

            Section("后台进程") {
                Picker("运行方式", selection: $settings.agentRuntimeMode) {
                    ForEach(AgentRuntimeMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .pickerStyle(.radioGroup)
                .id("settings.agent-runtime.\(locale.identifier)")

                Text(settings.agentRuntimeMode.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 7) {
                    Circle()
                        .fill(runtimeStatusColor)
                        .frame(width: 7, height: 7)
                    Text(runtimeStatusText)
                    Spacer()
                    if settings.agentRuntimeMode == .background,
                       model.backgroundAgentLoginStatus == .enabled {
                        Text(L10n.t("登录项已登记"))
                            .foregroundStyle(.secondary)
                    }
                }

                if settings.agentRuntimeMode == .background {
                    Text("后台 Agent 由系统登录项启动，不打开窗口；登录时和打开 Clavis 时都会主动启动。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let error = model.backgroundAgentLoginError {
                        loginItemErrorLine(error)
                    } else if model.hasAgentIssue {
                        loginItemErrorLine(model.agentUnavailableReason)
                    }
                    if model.backgroundAgentLoginStatus == .requiresApproval {
                        loginItemApprovalHint
                    }
                } else {
                    Label("软件内运行没有「关闭软件后继续运行」：退出 Clavis 会停止签名，也不支持「用完自动退出」。", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Section("自动锁定") {
                Toggle("屏幕锁定时锁定 Agent", isOn: $settings.lockOnScreenLock)
                Toggle("系统睡眠时锁定 Agent", isOn: $settings.lockOnSleep)
            }
        }
        .formStyle(.grouped)
    }

    private var approvalTab: some View {
        @Bindable var settings = model.settings
        return Form {
            Section("确认与认证") {
                Toggle("允许使用登录密码代替 Touch ID", isOn: $settings.allowPasswordFallback)
                Text("这项设置只影响使用“Touch ID 或登录密码”创建的密钥；“仅 Touch ID”密钥始终只接受生物识别。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("确认超时")
                        Spacer()
                        Text(L10n.seconds(Int(settings.approvalTimeout)))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    Slider(value: $settings.approvalTimeout, in: 15...180, step: 5)
                    Text("超时后请求会被拒绝，通知也会移除。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("会话复用")
                        Spacer()
                        Text(settings.sessionGrantDuration <= 0
                             ? L10n.t("关闭")
                             : L10n.seconds(Int(settings.sessionGrantDuration)))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    Slider(value: $settings.sessionGrantDuration, in: 0...300, step: 30)
                    Text("「会话复用」策略和「允许并复用」按钮使用此时长；同一客户端在此时长内重复签名不再弹窗。锁定 agent、锁屏或睡眠会立即清除。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("询问通知") {
                Text("每个密钥在创建时选择确认方式（窗口 + 通知 / 仅窗口 / 仅通知 / 菜单栏），可在密钥详情中查看。只读密钥不能修改。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("询问通知用于在签名前请求你允许；点击“允许”后仍会执行 Touch ID / 登录密码认证。通知被关闭或超时会自动拒绝。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Toggle("启用询问通知", isOn: $settings.notificationsEnabled)
                Text("关闭后不会发送签名前的询问通知；仅使用通知确认的密钥会回退到确认窗口。连接成功通知由下方单独开关控制。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Toggle("应用在前台时也发送询问通知", isOn: $settings.notifyWhenActive)
                Text("只影响签名前的询问通知；连接成功通知在下方单独控制。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("连接成功通知") {
                Toggle("连接成功后发送通知", isOn: $settings.notifyOnSignSuccess)
                Text("每次签名成功后单独发送一条结果通知，与密钥的询问通知方式和访问策略无关；默认开启。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("系统通知") {
                HStack {
                    Text("通知权限")
                    Spacer()
                    Text(notificationStatusLabel)
                        .foregroundStyle(notificationStatusColor)
                }
                HStack {
                    Button("请求通知权限") {
                        Task { await model.requestNotificationAuthorization() }
                    }
                    Button("打开系统设置") { model.openNotificationSettings() }
                    Spacer()
                    Button("刷新") {
                        Task { await model.refreshNotificationStatus() }
                    }
                }
                Toggle("通知声音", isOn: $settings.soundEnabled)
                Text("询问通知和连接成功通知共用系统通知权限与声音设置。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("菜单栏和通知都只是快捷入口；点击后仍会完成本机认证。任何路径超时都会拒绝签名。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private var securityTab: some View {
        Form {
            Section("钥匙串访问") {
                HStack {
                    Label(
                        model.authenticationRequired
                            ? L10n.t("未认证：需要授权 Clavis 访问登录钥匙串中的私钥。")
                            : L10n.t("已认证：Clavis 可以读取钥匙串中的软件密钥。"),
                        systemImage: model.authenticationRequired ? "key.slash.fill" : "key.fill"
                    )
                    .foregroundStyle(model.authenticationRequired ? .orange : .secondary)
                    Spacer()
                    if model.authenticationRequired {
                        Button(L10n.t("认证")) {
                            Task { await model.authenticateKeychain() }
                        }
                        .disabled(model.isBusy)
                    }
                }
                Text("启动时不会自动弹出登录钥匙串密码框；需要授权时只在菜单栏显示未认证状态，由你主动触发认证。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("安全模型") {
                SecurityCheckRow(title: L10n.t("App Sandbox"), detail: L10n.t("应用运行在沙盒中，没有 network client 权限。"))
                SecurityCheckRow(title: L10n.t("Keychain / Secure Enclave"), detail: L10n.t("软件密钥使用 WhenUnlockedThisDeviceOnly 并由本机认证把关；硬件密钥不可导出。"))
                SecurityCheckRow(
                    title: L10n.t("Keychain 模式"),
                    detail: KeychainService.usesDataProtectionKeychain
                        ? L10n.t("Data Protection Keychain：ACL 生效，支持 Secure Enclave。")
                        : L10n.t("文件型 Keychain 回退：由 Clavis 本机认证把关；Secure Enclave 需要 provisioning profile。")
                )
                SecurityCheckRow(title: L10n.t("客户端识别"), detail: L10n.t("通过 LOCAL_PEERPID、进程路径与父进程链和代码签名识别连接进程，并写入审计日志。"))
                SecurityCheckRow(title: L10n.t("最小内存暴露"), detail: L10n.t("私钥只在签名期间短暂解锁，缓冲区主动清零。"))
            }
        }
        .formStyle(.grouped)
        .onAppear { model.refreshKeychainAuthenticationNow() }
    }

    private var notificationStatusLabel: String {
        switch model.notificationStatus {
        case .authorized: L10n.t("已允许")
        case .provisional: L10n.t("临时允许")
        case .denied: L10n.t("已拒绝")
        case .notDetermined: L10n.t("未请求")
        case .ephemeral: L10n.t("临时")
        @unknown default: L10n.t("未知")
        }
    }

    private var notificationStatusColor: Color {
        switch model.notificationStatus {
        case .authorized: .green
        case .denied: .red
        default: .secondary
        }
    }
}
