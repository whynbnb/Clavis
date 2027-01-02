import SwiftUI
import AppKit

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @Environment(\.openSettings) private var openSettings
    @Environment(\.openWindow) private var openWindow
    @State private var selection: SidebarItem? = .overview
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        let _ = locale
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 210, ideal: 225, max: 280)
        } detail: {
            detail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationSplitViewStyle(.balanced)
        .background(MainWindowReader())
        .toolbar { toolbar }
        .alert(model.alertTitle, isPresented: alertBinding) {
            Button(L10n.t("好")) { model.clearAlert() }
        } message: {
            Text(model.alertMessage ?? "")
        }
        .onAppear {
            AppWindowBridge.shared.openMain = { openWindow(id: "main") }
            AppWindowBridge.shared.openSettings = { openSettings() }
            AppWindowBridge.shared.openAbout = { openWindow(id: "about") }
        }
        .task {
            await model.start()
            #if DEBUG
            if let page = ProcessInfo.processInfo.environment["CLAVIS_DEV_PAGE"],
               let item = SidebarItem(rawValue: page) {
                selection = item
            }
            if ProcessInfo.processInfo.environment["CLAVIS_DEV_OPEN_SETTINGS"] == "1" {
                try? await Task.sleep(for: .milliseconds(600))
                openSettings()
            }
            if let raw = ProcessInfo.processInfo.environment["CLAVIS_DEV_OPEN_INTEGRATIONS"],
               let section = IntegrationSection(rawValue: raw) {
                try? await Task.sleep(for: .milliseconds(600))
                openIntegrations(section)
            }
            if ProcessInfo.processInfo.environment["CLAVIS_DEV_SHOW_ABOUT"] == "1" {
                try? await Task.sleep(for: .milliseconds(600))
                openWindow(id: "about")
            }
            #endif
        }
    }

    private var sidebar: some View {
        List(selection: $selection) {
            Section("运行") {
                sidebarRow(.overview, title: "概览", icon: "gauge.with.dots.needle.50percent")
                sidebarRow(.keys, title: "密钥", icon: "key.horizontal")
                sidebarRow(.activity, title: "活动", icon: "list.bullet.rectangle")
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                Divider()
                HStack(spacing: 8) {
                    Circle()
                        .fill(model.hasAgentIssue ? Color.red : (model.agentRunning ? Color.green : Color.secondary))
                        .frame(width: 7, height: 7)
                    Text(agentStatusSummary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    if approval.pendingCount > 0 {
                        Text(L10n.pending(approval.pendingCount))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 10)
            }
            .background(.bar)
        }
    }

    /// The footer must never leave the user guessing whether quitting Clavis
    /// keeps the agent alive, so the runtime mode is part of the status line.
    private var agentStatusSummary: String {
        let mode = model.settings.agentRuntimeMode.displayName
        if model.hasAgentIssue {
            return "\(mode) · \(model.agentIssueTitle)"
        }
        if !model.agentRunning {
            return "\(mode) · \(L10n.t("Agent 已停止"))"
        }
        if model.authenticationRequired {
            return "\(mode) · \(L10n.t("未认证"))"
        }
        if model.locked {
            return "\(mode) · \(L10n.t("Agent 已锁定"))"
        }
        if model.usingDaemon, !model.daemonConnected {
            return "\(mode) · \(L10n.t("后台重连中"))"
        }
        return "\(mode) · \(L10n.t("Agent 运行中"))"
    }

    private func sidebarRow(_ item: SidebarItem, title: String, icon: String) -> some View {
        Label {
            HStack {
                Text(L10n.t(title))
                Spacer()
                if item == .overview, approval.pendingCount > 0 {
                    Text("\(approval.pendingCount)")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.orange, in: Capsule())
                }
            }
        } icon: {
            Image(systemName: icon)
        }
        .tag(item)
    }

    @ViewBuilder
    private var detail: some View {
        switch selection ?? .overview {
        case .overview:
            OverviewView(selection: $selection)
        case .keys:
            KeysView()
        case .activity:
            ActivityView()
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .principal) {
            // Status is icon-only. Use a button so the toolbar renders the
            // same circular glass background as the lock and more buttons;
            // a plain view here is squeezed into a narrow vertical pill.
            Button {
            } label: {
                Image(systemName: statusIcon)
                    .foregroundStyle(statusColor)
            }
            .help(statusTitle)
            .accessibilityLabel(statusTitle)
        }
        ToolbarItem(placement: .primaryAction) {
            Button {
                Task {
                    if model.locked { await model.unlock() } else { await model.lock() }
                }
            } label: {
                Label(model.locked ? L10n.t("解锁") : L10n.t("锁定"),
                      systemImage: model.locked ? "lock.open" : "lock")
            }
            .disabled(!model.agentRunning || model.isBusy)
            .help(model.locked ? L10n.t("使用 Touch ID 解锁 agent") : L10n.t("立即暂停所有签名"))
        }
        ToolbarItem(placement: .primaryAction) {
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
            }
            .help(L10n.t("更多"))
        }
    }

    private var statusTitle: String {
        if model.hasAgentIssue { return model.agentIssueTitle }
        if !model.agentRunning { return L10n.t("已停止") }
        if model.authenticationRequired { return L10n.t("未认证") }
        return model.locked ? L10n.t("已锁定") : L10n.t("受保护")
    }

    private var statusIcon: String {
        if model.agentUnavailable || !model.agentRunning { return "circle.slash" }
        if model.hasAgentIssue { return "exclamationmark.triangle.fill" }
        if model.authenticationRequired { return "key.slash.fill" }
        return model.locked ? "exclamationmark.lock.fill" : "lock.shield.fill"
    }

    private var statusColor: Color {
        if model.hasAgentIssue { return .red }
        if !model.agentRunning { return .secondary }
        return model.locked || model.authenticationRequired ? .orange : .green
    }

    private func openIntegrations(_ section: IntegrationSection) {
        model.integrationSection = section
        openWindow(id: "integrations")
        NSApp.activate(ignoringOtherApps: true)
    }

    private var alertBinding: Binding<Bool> {
        Binding(
            get: { model.alertMessage != nil },
            set: { if !$0 { model.clearAlert() } }
        )
    }
}

enum SidebarItem: String, Hashable, CaseIterable {
    case overview
    case keys
    case activity
}
