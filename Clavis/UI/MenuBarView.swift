import SwiftUI
import AppKit

struct MenuBarStatusLabel: View {
    @Environment(AppModel.self) private var model
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: symbol)
                .foregroundStyle(tint)
            if approval.pendingCount > 0 {
                Text("\(approval.pendingCount)")
                    .font(.system(size: 10, weight: .bold, design: .rounded))
                    .monospacedDigit()
            }
        }
        .accessibilityLabel("Clavis")
    }

    private var symbol: String {
        if !model.agentRunning { return "circle.slash" }
        return model.locked ? "lock.shield.fill" : "key.horizontal.fill"
    }

    private var tint: Color {
        if !model.agentRunning { return .secondary }
        return model.locked ? .orange : .primary
    }
}

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        let _ = locale
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider()

            if !approval.pendingList.isEmpty {
                pendingSection
                Divider()
            }

            VStack(alignment: .leading, spacing: 6) {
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
            }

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
                    NSApp.setActivationPolicy(.regular)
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

            HStack(spacing: 6) {
                Circle()
                    .fill(connectionColor)
                    .frame(width: 6, height: 6)
                Text(connectionLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(model.settings.menuBarMode.displayName)
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }

            if !model.daemonConnected, model.agentRunning {
                Text(inProcessWarning)
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text(model.socketPath)
                .font(.system(size: 9, design: .monospaced))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
                .truncationMode(.middle)

            VStack(alignment: .leading, spacing: 6) {
                Button {
                    NSApp.terminate(nil)
                } label: {
                    Label(model.usingDaemon
                          ? L10n.t("退出界面（后台继续）")
                          : L10n.t("退出 Clavis（同时停止 Agent）"),
                          systemImage: "power")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.borderless)

                Button {
                    shutdownEverything()
                } label: {
                    Label(L10n.t("完全退出（停止后台 Agent）"), systemImage: "power.circle")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.borderless)
            }
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(width: 340)
        .onAppear {
            MenuBarState.shared.setMenuOpen(true)
        }
        .onDisappear {
            MenuBarState.shared.setMenuOpen(false)
        }
    }

    private var statusSubtitle: String {
        if !model.agentRunning { return L10n.t("Agent 已停止") }
        if model.locked { return L10n.t("Agent 已锁定") }
        if !model.usingDaemon { return L10n.t("Agent 运行中（应用内）") }
        if !model.daemonConnected { return L10n.t("Agent 运行中（后台重连中）") }
        return L10n.t("Agent 运行中")
    }

    private var connectionColor: Color {
        if model.daemonConnected { return .green }
        if model.usingDaemon { return .orange }
        return .secondary
    }

    private var connectionLabel: String {
        if model.daemonConnected { return L10n.t("后台 Agent 已连接") }
        if model.usingDaemon { return L10n.t("后台 Agent 正在重连") }
        if model.agentRunning { return L10n.t("应用内 Agent 运行中") }
        return L10n.t("Agent 未运行")
    }

    private var inProcessWarning: String {
        if DebuggerCheck.isBeingDebugged {
            return L10n.t("Xcode 调试模式：Agent 在应用内运行，退出界面会同时停止 Agent。")
        }
        return L10n.t("后台进程未连接：Agent 在应用内运行，退出界面会同时停止 Agent。")
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: model.locked ? "lock.shield.fill" : "key.horizontal.fill")
                .font(.title2)
                .foregroundStyle(model.locked ? .orange : Color.accentColor)
            VStack(alignment: .leading, spacing: 2) {
                Text("Clavis").font(.headline)
                Text(statusSubtitle)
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
    }

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L10n.requests(approval.pendingCount))
                .font(.caption)
                .foregroundStyle(.orange)
            ForEach(approval.pendingList.prefix(4)) { request in
                MenuBarRequestCard(request: request)
            }
            if approval.pendingList.count > 4 {
                Text(L10n.t("还有 %@ 个请求，请打开主窗口处理。", String(approval.pendingList.count - 4)))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func openMain() {
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }

    private func openIntegrations(_ section: IntegrationSection) {
        NSApp.setActivationPolicy(.regular)
        model.integrationSection = section
        openWindow(id: "integrations")
        NSApp.activate(ignoringOtherApps: true)
    }

    private func shutdownEverything() {
        if model.daemonConnected {
            model.control.send(ControlMessage(kind: .shutdown))
        }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 200_000_000)
            NSApp.terminate(nil)
        }
    }
}

private struct MenuBarRequestCard: View {
    let request: SignRequest
    @Environment(AppModel.self) private var model
    @State private var pin = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: request.requiresPIN ? "key.fill" : "signature")
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(request.client.displayName)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                    Text(L10n.t("%@ → %@", request.client.displayName, request.record.name))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
            }

            HStack(spacing: 6) {
                Text(request.record.algorithm.displayName)
                Text("·")
                Text(request.shortHash)
            }
            .font(.system(size: 9, design: .monospaced))
            .foregroundStyle(.tertiary)

            if request.requiresPIN {
                SecureField(L10n.t("YubiKey PIN"), text: $pin)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
            }

            HStack(spacing: 8) {
                Button(L10n.t("允许一次")) {
                    ApprovalCenter.shared.allow(
                        requestID: request.id,
                        remember: false,
                        pin: request.requiresPIN ? pin : nil,
                        source: .menuBar
                    )
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(request.requiresPIN && pin.isEmpty)

                if !request.requiresPIN, model.settings.sessionGrantDuration > 0 {
                    Button(L10n.t("允许并复用")) {
                        ApprovalCenter.shared.allow(
                            requestID: request.id,
                            remember: true,
                            pin: nil,
                            source: .menuBar
                        )
                    }
                    .controlSize(.small)
                }

                Spacer()

                Button(L10n.t("拒绝")) {
                    ApprovalCenter.shared.deny(
                        requestID: request.id,
                        detail: L10n.t("用户在菜单栏拒绝"),
                        source: .menuBar
                    )
                }
                .controlSize(.small)
                .tint(.red)
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
    }
}
