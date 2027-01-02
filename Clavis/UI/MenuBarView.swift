import SwiftUI
import AppKit

struct MenuBarView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        let _ = locale
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider()

            if model.hasAgentIssue {
                unavailableBanner
                Divider()
            }

            if model.authenticationRequired {
                unauthenticatedBanner
                Divider()
            }

            if model.locked && model.agentRunning {
                lockedBanner
                Divider()
            }

            if !approval.pendingList.isEmpty {
                pendingSection
                Divider()
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 18) {
                    AgentLockToggle()
                    AgentRunningToggle()
                }
            }
        }
        .padding(14)
        .frame(width: 340)
        .onAppear {
            model.refreshKeychainAuthenticationNow()
            MenuBarState.shared.setMenuOpen(true)
        }
        .onDisappear {
            MenuBarState.shared.setMenuOpen(false)
        }
    }

    private var statusSubtitle: String {
        let mode = model.settings.agentRuntimeMode.displayName
        if model.hasAgentIssue { return "\(mode) · \(model.agentIssueTitle)" }
        if !model.agentRunning { return "\(mode) · \(L10n.t("Agent 已停止"))" }
        if model.authenticationRequired { return "\(mode) · \(L10n.t("未认证"))" }
        if model.locked { return "\(mode) · \(L10n.t("Agent 已锁定"))" }
        if model.usingDaemon, !model.daemonConnected {
            return "\(mode) · \(L10n.t("后台重连中"))"
        }
        return "\(mode) · \(L10n.t("Agent 运行中"))"
    }

    private var headerSymbol: String {
        if model.agentUnavailable { return "circle.slash" }
        if model.hasAgentIssue { return "exclamationmark.triangle.fill" }
        if model.authenticationRequired { return "key.slash.fill" }
        if model.locked { return "exclamationmark.lock.fill" }
        return "key.horizontal.fill"
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: headerSymbol)
                .font(.title2)
                .foregroundStyle(
                    model.hasAgentIssue
                        ? Color.red
                        : (model.locked || model.authenticationRequired ? Color.orange : Color.accentColor)
                )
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

    private var unavailableBanner: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.agentIssueTitle)
                        .font(.callout.weight(.semibold))
                    Text(model.agentUnavailableReason)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            HStack(spacing: 8) {
                Button(L10n.t("重试")) {
                    model.retryAgent()
                }
                .controlSize(.small)
                .disabled(model.isBusy)
                Spacer(minLength: 8)
                Button(L10n.t("退出应用")) {
                    model.quitApplication()
                }
                .controlSize(.small)
                .help(L10n.t("只退出界面；后台 Agent 继续运行"))
                Button(L10n.t("完全退出")) {
                    model.quitEverything()
                }
                .controlSize(.small)
                .tint(.red)
                .help(L10n.t("退出界面并停止后台 Agent"))
            }
        }
        .padding(10)
        .background(.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var unauthenticatedBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.slash.fill")
                .font(.callout)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.t("未认证"))
                    .font(.callout.weight(.semibold))
                Text(L10n.t("需要授权 Clavis 访问登录钥匙串中的私钥。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            Button(L10n.t("认证")) {
                Task { await model.authenticateKeychain() }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(model.isBusy)
        }
        .padding(10)
        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private var lockedBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.lock.fill")
                .font(.callout)
                .foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Agent 已锁定")
                    .font(.callout.weight(.semibold))
                Text("需要解锁后才能继续签名。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            Button(L10n.t("解锁")) {
                Task { await model.unlock() }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(model.isBusy)
        }
        .padding(10)
        .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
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
        // The popover is hosted by AppKit outside the SwiftUI Window scene, so
        // the environment's openWindow action is not wired here. Route through
        // the same bridge AppKit callbacks use.
        if let delegate = NSApp.delegate as? AppDelegate {
            delegate.showMainWindow()
        } else if let open = AppWindowBridge.shared.openMain {
            NSApp.setActivationPolicy(.regular)
            open()
            NSApp.activate(ignoringOtherApps: true)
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
                    Text(request.client.processIdentityLabel)
                        .font(.callout.weight(.medium))
                        .lineLimit(1)
                    Text(L10n.t("%@ → %@", request.client.processIdentityLabel, request.record.name))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(request.client.executablePath)
                    .help(request.client.executablePath)
                if !request.client.resolvedAncestors.isEmpty {
                    Text(request.client.originChainLabel)
                        .help(request.client.originChainLabel)
                }
                Text(request.client.signingDetail ?? L10n.t("无签名信息"))
            }
            .font(.system(size: 9, design: .monospaced))
            .foregroundStyle(.tertiary)
            .lineLimit(1)
            .truncationMode(.middle)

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
                    let submittedPin = request.requiresPIN ? pin : nil
                    if request.requiresPIN {
                        pin = ""
                    }
                    ApprovalCenter.shared.allow(
                        requestID: request.id,
                        remember: false,
                        pin: submittedPin,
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
