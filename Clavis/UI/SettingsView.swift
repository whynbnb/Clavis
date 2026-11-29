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
                Toggle("登录时启动后台 Agent", isOn: Binding(
                    get: { model.backgroundAgentAtLogin },
                    set: { model.setBackgroundAgentAtLogin($0) }
                ))
                .disabled(model.backgroundAgentLoginPending)
                loginItemStatusLine(model.backgroundAgentLoginStatus, pending: model.backgroundAgentLoginPending)
                if let error = model.backgroundAgentLoginError {
                    loginItemErrorLine(error)
                }
                Text("后台 Agent 通过系统登录项独立启动，不打开窗口；切换后由系统管理。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if model.backgroundAgentLoginStatus == .requiresApproval {
                    loginItemApprovalHint
                }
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
                    ForEach(MenuBarMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .id("settings.menubar-mode.\(locale.identifier)")
                Text(settings.menuBarMode.detail)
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
                        Text("到时后隐藏菜单栏图标；「用完自动退出」只在后台 Agent 已连接时关闭界面进程，否则会保留界面在后台继续监听。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if settings.menuBarMode == .quitAfterUse,
                   settings.agentEnabled,
                   !(model.usingDaemon && model.daemonConnected) {
                    Label("后台 Agent 未连接：将保留 Clavis 在后台继续监听，不会关闭界面进程。", systemImage: "info.circle")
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
                    Button("重启 Agent") { model.restartAgent() }
                        .disabled(!model.agentRunning)
                }
            }

            Section("后台进程") {
                HStack {
                    Circle()
                        .fill(model.daemonConnected
                              ? Color.green
                              : (model.usingDaemon ? Color.orange : Color.secondary))
                        .frame(width: 7, height: 7)
                    Text(model.daemonConnected
                         ? L10n.t("后台 Agent 已连接")
                         : (model.usingDaemon
                            ? L10n.t("后台 Agent 正在重连")
                            : (model.agentRunning
                               ? L10n.t("应用内 Agent 运行中")
                               : L10n.t("Agent 未运行"))))
                    Spacer()
                    Text(model.usingDaemon ? L10n.t("独立进程") : L10n.t("应用内进程"))
                        .foregroundStyle(.secondary)
                }
                Text(model.usingDaemon
                     ? L10n.t("SSH 监听在独立的后台进程中运行。关闭主窗口或选择「用完自动退出」只会结束界面进程，签名服务不会中断；下一次需要确认时会自动唤醒界面。")
                     : L10n.t("当前 Agent 在应用进程内运行（Xcode 调试或后台进程未启动）。关闭界面会停止 Agent；「用完自动退出」会保留界面继续监听。"))
                    .font(.caption)
                    .foregroundStyle(model.usingDaemon ? Color.secondary : Color.orange)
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
                Text("每个密钥在创建时选择确认方式（窗口 + 通知 / 仅窗口 / 仅通知 / 菜单栏），可在密钥详情中查看。只读密钥不能修改。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("通知按钮只是快捷入口；点击“允许”后仍会执行 Touch ID / 登录密码认证。通知被关闭或超时会自动拒绝。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Toggle("应用在前台时也发送通知", isOn: $settings.notifyWhenActive)
                Toggle("通知声音", isOn: $settings.soundEnabled)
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
                Text("菜单栏和通知都只是快捷入口；点击后仍会完成本机认证。任何路径超时都会拒绝签名。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private var securityTab: some View {
        Form {
            Section("安全模型") {
                SecurityCheckRow(title: L10n.t("App Sandbox"), detail: L10n.t("应用运行在沙盒中，没有 network client 权限。"))
                SecurityCheckRow(title: L10n.t("Keychain / Secure Enclave"), detail: L10n.t("软件密钥使用 WhenUnlockedThisDeviceOnly 并由本机认证把关；硬件密钥不可导出。"))
                SecurityCheckRow(
                    title: L10n.t("Keychain 模式"),
                    detail: KeychainService.usesDataProtectionKeychain
                        ? L10n.t("Data Protection Keychain：ACL 生效，支持 Secure Enclave。")
                        : L10n.t("文件型 Keychain 回退：由 Clavis 本机认证把关；Secure Enclave 需要 provisioning profile。")
                )
                SecurityCheckRow(title: L10n.t("客户端识别"), detail: L10n.t("通过 LOCAL_PEERPID 与代码签名识别连接进程，并写入审计日志。"))
                SecurityCheckRow(title: L10n.t("最小内存暴露"), detail: L10n.t("私钥只在签名期间短暂解锁，缓冲区主动清零。"))
            }
        }
        .formStyle(.grouped)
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
