import SwiftUI
import UserNotifications

struct SettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var settings = model.settings

        Form {
            Section("Agent") {
                Toggle("启动 SSH Agent", isOn: $settings.agentEnabled)
                Toggle("登录时启动 Clavis", isOn: Binding(
                    get: { model.launchAtLogin },
                    set: { model.setLaunchAtLogin($0) }
                ))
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

            Section("确认与认证") {
                Picker("确认方式", selection: $settings.notificationMode) {
                    ForEach(NotificationMode.allCases, id: \.self) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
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
                        Text("\(Int(settings.approvalTimeout)) 秒")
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
                        Text(settings.sessionGrantDuration <= 0 ? "关闭" : "\(Int(settings.sessionGrantDuration)) 秒")
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    Slider(value: $settings.sessionGrantDuration, in: 0...300, step: 30)
                    Text("「会话复用」策略和「允许并复用」按钮使用此时长；同一客户端在此时长内重复签名不再弹窗。锁定 agent、锁屏或睡眠会立即清除。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("自动锁定") {
                Toggle("屏幕锁定时锁定 Agent", isOn: $settings.lockOnScreenLock)
                Toggle("系统睡眠时锁定 Agent", isOn: $settings.lockOnSleep)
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
                Text("macOS 的专注模式、通知摘要或横幅设置可能会隐藏通知。Clavis 的确认窗口始终是主要安全边界。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("安全模型") {
                SecurityCheckRow(title: "App Sandbox", detail: "应用运行在沙盒中，没有 network client 权限。")
                SecurityCheckRow(title: "Keychain / Secure Enclave", detail: "软件密钥使用 WhenUnlockedThisDeviceOnly 并由本机认证把关；硬件密钥不可导出。")
                SecurityCheckRow(
                    title: "Keychain 模式",
                    detail: KeychainService.usesDataProtectionKeychain
                        ? "Data Protection Keychain：ACL 生效，支持 Secure Enclave。"
                        : "文件型 Keychain 回退：由 Clavis 本机认证把关；Secure Enclave 需要 provisioning profile。"
                )
                SecurityCheckRow(title: "客户端识别", detail: "通过 LOCAL_PEERPID 与代码签名识别连接进程，并写入审计日志。")
                SecurityCheckRow(title: "最小内存暴露", detail: "私钥只在签名期间短暂解锁，缓冲区主动清零。")
            }

            Section("关于") {
                LabeledContent("版本", value: appVersion)
                LabeledContent("Bundle ID", value: "me.whynbnb.Clavis")
                LabeledContent("备份格式", value: "clavis-backup v1")
                Text("Clavis 是一个本地优先的 SSH agent。它不包含遥测、更新检查或任何网络请求。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("设置")
    }

    private var notificationStatusLabel: String {
        switch model.notificationStatus {
        case .authorized: "已允许"
        case .provisional: "临时允许"
        case .denied: "已拒绝"
        case .notDetermined: "未请求"
        case .ephemeral: "临时"
        @unknown default: "未知"
        }
    }

    private var notificationStatusColor: Color {
        switch model.notificationStatus {
        case .authorized: .green
        case .denied: .red
        default: .secondary
        }
    }

    private var appVersion: String {
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return "\(version) (\(build))"
    }
}
