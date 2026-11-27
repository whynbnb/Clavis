import SwiftUI
import AppKit

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        let _ = locale
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: model.locked ? "lock.shield.fill" : "key.horizontal.fill")
                    .font(.title2)
                    .foregroundStyle(model.locked ? .orange : Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Clavis").font(.headline)
                    Text(model.agentRunning
                         ? (model.locked ? L10n.t("Agent 已锁定") : L10n.t("Agent 运行中"))
                         : L10n.t("Agent 已停止"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if approval.pendingCount > 0 {
                    Text("\(approval.pendingCount)")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(.orange, in: Capsule())
                }
            }

            Divider()

            if approval.pendingCount > 0 {
                Text(L10n.requests(approval.pendingCount))
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            Button {
                openMain()
            } label: {
                Label("打开 Clavis", systemImage: "macwindow")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)

            Button {
                Task {
                    if model.locked { await model.unlock() } else { await model.lock() }
                }
            } label: {
                Label(model.locked ? L10n.t("解锁 Agent") : L10n.t("锁定 Agent"),
                      systemImage: model.locked ? "lock.open" : "lock")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
            .disabled(!model.agentRunning || model.isBusy)

            Button {
                model.agentRunning ? model.stopAgent() : model.startAgent()
            } label: {
                Label(model.agentRunning ? L10n.t("停止 Agent") : L10n.t("启动 Agent"),
                      systemImage: model.agentRunning ? "stop.circle" : "play.circle")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)

            Divider()

            Menu {
                Button {
                    openIntegrations(.terminal)
                } label: {
                    Label(L10n.t("第三方集成"), systemImage: "puzzlepiece.extension")
                }
                Button {
                    openIntegrations(.sshConfig)
                } label: {
                    Label(L10n.t("SSH 配置"), systemImage: "network")
                }
                Divider()
                Button {
                    openSettings()
                } label: {
                    Label(L10n.t("设置"), systemImage: "gearshape")
                }
            } label: {
                Label(L10n.t("更多"), systemImage: "ellipsis.circle")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)

            Divider()

            Text(model.socketPath)
                .font(.system(size: 9, design: .monospaced))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
                .truncationMode(.middle)

            Button {
                NSApp.terminate(nil)
            } label: {
                Label("退出 Clavis", systemImage: "power")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 320)
    }

    private func openMain() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }

    private func openIntegrations(_ section: IntegrationSection) {
        model.integrationSection = section
        openWindow(id: "integrations")
        NSApp.activate(ignoringOtherApps: true)
    }
}
