import SwiftUI
import AppKit

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @Environment(\.openWindow) private var openWindow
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

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 18) {
                    switchRow(
                        leading: L10n.t("锁定"),
                        trailing: L10n.t("解锁"),
                        isOn: unlockedBinding
                    )
                    .disabled(!model.agentRunning || model.isBusy)

                    switchRow(
                        leading: L10n.t("停用"),
                        trailing: L10n.t("启用"),
                        isOn: runningBinding
                    )
                }
            }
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
            Spacer(minLength: 8)
            if approval.pendingCount > 0 {
                Text("\(approval.pendingCount)")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(.orange, in: Capsule())
            }
            Button(L10n.t("打开 Clavis")) {
                openMain()
            }
            .buttonStyle(.borderless)
            .font(.caption.weight(.medium))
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

    private func switchRow(leading: String,
                           trailing: String,
                           isOn: Binding<Bool>) -> some View {
        HStack(spacing: 5) {
            Text(leading)
                .font(.caption)
                .foregroundStyle(.secondary)
            Toggle("", isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
            Text(trailing)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .fixedSize()
    }

    private var unlockedBinding: Binding<Bool> {
        Binding(
            get: { !model.locked },
            set: { unlocked in
                Task {
                    if unlocked { await model.unlock() } else { await model.lock() }
                }
            }
        )
    }

    private var runningBinding: Binding<Bool> {
        Binding(
            get: { model.agentRunning },
            set: { running in
                if running { model.startAgent() } else { model.stopAgent() }
            }
        )
    }

    private func openMain() {
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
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
