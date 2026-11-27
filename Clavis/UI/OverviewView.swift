import SwiftUI
import UserNotifications

struct OverviewView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @Environment(\.openWindow) private var openWindow
    @Binding var selection: SidebarItem?
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        let _ = locale
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                hero
                HStack(spacing: 14) {
                    statCard(value: "\(model.activeKeyCount)", label: L10n.t("可用密钥"), icon: "key.horizontal.fill", tint: .blue)
                    statCard(value: "\(approval.pendingCount)", label: L10n.t("等待确认"), icon: "hand.raised.fill", tint: approval.pendingCount > 0 ? .orange : .secondary)
                    statCard(value: notificationLabel, label: L10n.t("通知"), icon: notificationIcon, tint: notificationColor)
                }
                if model.notificationStatus == .denied {
                    notificationBanner
                } else if model.notificationStatus == .notDetermined {
                    notificationRequestBanner
                }
                connectionCard
                HStack(alignment: .top, spacing: 14) {
                    securityCard
                    recentCard
                }
            }
            .padding(22)
            .frame(maxWidth: 1100)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var hero: some View {
        ZStack(alignment: .leading) {
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: model.locked
                            ? [Color.orange.opacity(0.32), Color.red.opacity(0.18)]
                            : [Color.accentColor.opacity(0.34), Color.teal.opacity(0.18)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .strokeBorder(.white.opacity(0.08), lineWidth: 1)

            HStack(alignment: .center, spacing: 18) {
                ZStack {
                    Circle()
                        .fill(.background.opacity(0.45))
                        .frame(width: 78, height: 78)
                    Image(systemName: model.locked ? "lock.shield.fill" : "key.horizontal.fill")
                        .font(.system(size: 34, weight: .semibold))
                        .foregroundStyle(model.locked ? .orange : Color.accentColor)
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Clavis SSH Agent")
                        .font(.system(size: 27, weight: .bold, design: .rounded))
                    Text(model.agentRunning
                         ? (model.locked
                            ? L10n.t("所有签名已暂停。解锁后才能继续使用。")
                            : L10n.t("正在保护你的 SSH 密钥。每次签名都由本机确认。"))
                         : L10n.t("Agent 当前未运行。启动后客户端才能使用密钥。"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Label(model.agentRunning ? L10n.t("运行中") : L10n.t("已停止"),
                              systemImage: model.agentRunning ? "bolt.fill" : "pause.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(model.agentRunning ? .green : .secondary)
                        Text("·").foregroundStyle(.tertiary)
                        Text(L10n.keys(model.keys.count))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer(minLength: 10)
                VStack(spacing: 8) {
                    Button {
                        Task {
                            if model.locked { await model.unlock() } else { await model.lock() }
                        }
                    } label: {
                        Label(model.locked ? L10n.t("解锁") : L10n.t("立即锁定"),
                              systemImage: model.locked ? "lock.open.fill" : "lock.fill")
                            .frame(minWidth: 92)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!model.agentRunning || model.isBusy)

                    Button {
                        model.agentRunning ? model.restartAgent() : model.startAgent()
                    } label: {
                        Text(model.agentRunning ? L10n.t("重启 Agent") : L10n.t("启动 Agent"))
                            .frame(minWidth: 92)
                    }
                    .controlSize(.large)
                }
            }
            .padding(24)
        }
        .frame(minHeight: 168)
    }

    private func statCard(value: String, label: String, icon: String, tint: Color) -> some View {
        Card(padding: 14) {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(tint)
                    .frame(width: 34, height: 34)
                    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(value).font(.title3.weight(.semibold))
                    Text(label).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }
        }
    }

    private var connectionCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("连接终端", systemImage: "terminal")
                        .font(.headline)
                    Spacer()
                    Button(L10n.t("更多集成")) {
                        model.integrationSection = .terminal
                        openWindow(id: "integrations")
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .help(L10n.t("打开第三方集成"))
                    CopyButton(text: model.sshExportLine, label: L10n.t("复制 export"))
                }
                Text("把下面一行加入 ~/.zshrc 或 ~/.bashrc，然后新开终端。Clavis 的 socket 位于 App Sandbox 容器内，权限为 0600。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Text(model.sshExportLine)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .lineLimit(3)

                HStack(spacing: 8) {
                    Text("GUI 应用（如 VS Code）需要：")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text("launchctl setenv SSH_AUTH_SOCK \"\(model.socketPath)\"")
                        .font(.system(size: 10, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                    Spacer()
                    CopyButton(text: "launchctl setenv SSH_AUTH_SOCK \"\(model.socketPath)\"")
                }
                .padding(.top, 2)
            }
        }
    }

    private var securityCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                Label("安全边界", systemImage: "lock.shield")
                    .font(.headline)
                SecurityCheckRow(title: L10n.t("App Sandbox + Hardened Runtime"), detail: L10n.t("应用没有网络权限，密钥访问受系统沙盒约束。"))
                SecurityCheckRow(title: L10n.t("按密钥隔离"), detail: L10n.t("每个密钥独立存储、独立认证，可单独隐藏或拒绝。"))
                SecurityCheckRow(title: L10n.t("使用前认证"), detail: L10n.t("Touch ID / 登录密码由 LocalAuthentication 验证，私钥仅在签名瞬间短暂解锁。"))
                SecurityCheckRow(title: L10n.t("完整审计"), detail: L10n.t("签名、拒绝、锁定和备份事件写入本地日志。"))
            }
        }
    }

    private var recentCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("最近活动", systemImage: "clock.arrow.circlepath")
                        .font(.headline)
                    Spacer()
                    Button("查看全部") { selection = .activity }
                        .buttonStyle(.borderless)
                        .font(.caption)
                }
                if model.activities.isEmpty {
                    Text("还没有活动记录。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 12)
                } else {
                    ForEach(model.activities.prefix(5)) { event in
                        HStack(alignment: .top, spacing: 9) {
                            Image(systemName: event.systemImage)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .frame(width: 16)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(event.title).font(.caption.weight(.medium))
                                Text(eventSubtitle(event))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 4)
                            Text(event.date.shortRelative)
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func eventSubtitle(_ event: AuditEvent) -> String {
        [event.keyName, event.clientName, event.detail].compactMap { $0 }.joined(separator: " · ")
    }

    private var notificationRequestBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: "bell.badge.fill").foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 2) {
                Text("启用系统通知").font(.subheadline.weight(.semibold))
                Text("签名请求可以直接在通知横幅上允许或拒绝；点击允许后仍需完成本机认证。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("请求权限") {
                Task { await model.requestNotificationAuthorization() }
            }
            .controlSize(.small)
        }
        .padding(14)
        .background(.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(.blue.opacity(0.2), lineWidth: 1)
        }
    }

    private var notificationBanner: some View {
        HStack(spacing: 12) {
            Image(systemName: "bell.slash.fill").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("系统通知已被关闭").font(.subheadline.weight(.semibold))
                Text("Clavis 仍会显示确认窗口，但无法通过通知的“允许/拒绝”按钮操作。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("打开设置") { model.openNotificationSettings() }
                .controlSize(.small)
        }
        .padding(14)
        .background(.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(.orange.opacity(0.25), lineWidth: 1)
        }
    }

    private var notificationLabel: String {
        switch model.notificationStatus {
        case .authorized: L10n.t("已允许")
        case .provisional: L10n.t("临时")
        case .denied: L10n.t("已拒绝")
        case .notDetermined: L10n.t("未请求")
        case .ephemeral: L10n.t("临时")
        @unknown default: L10n.t("未知")
        }
    }

    private var notificationIcon: String {
        model.notificationStatus == .denied ? "bell.slash.fill" : "bell.fill"
    }

    private var notificationColor: Color {
        switch model.notificationStatus {
        case .authorized: .green
        case .denied: .red
        default: .secondary
        }
    }
}
