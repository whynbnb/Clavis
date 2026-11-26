import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: SidebarItem? = .overview
    @State private var approval = ApprovalCenter.shared

    var body: some View {
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 210, ideal: 225, max: 280)
        } detail: {
            detail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationSplitViewStyle(.balanced)
        .toolbar { toolbar }
        .onChange(of: model.settings.snapshot) { _, _ in
            model.applySettings()
        }
        .onChange(of: model.settings.agentEnabled) { _, enabled in
            if enabled { model.startAgent() } else { model.stopAgent() }
        }
        .alert(model.alertTitle, isPresented: alertBinding) {
            Button("好") { model.clearAlert() }
        } message: {
            Text(model.alertMessage ?? "")
        }
        .task { await model.start() }
    }

    private var sidebar: some View {
        List(selection: $selection) {
            Section("运行") {
                sidebarRow(.overview, title: "概览", icon: "gauge.with.dots.needle.50percent")
                sidebarRow(.keys, title: "密钥", icon: "key.horizontal")
                sidebarRow(.activity, title: "活动", icon: "list.bullet.rectangle")
            }
            Section("管理") {
                sidebarRow(.backup, title: "备份与迁移", icon: "archivebox")
                sidebarRow(.settings, title: "设置", icon: "gearshape")
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 8) {
                Divider()
                HStack(spacing: 8) {
                    Circle()
                        .fill(model.agentRunning ? Color.green : Color.secondary)
                        .frame(width: 7, height: 7)
                    Text(model.agentRunning ? (model.locked ? "Agent 已锁定" : "Agent 运行中") : "Agent 已停止")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if approval.pendingCount > 0 {
                        Text("\(approval.pendingCount) 待确认")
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

    private func sidebarRow(_ item: SidebarItem, title: String, icon: String) -> some View {
        Label {
            HStack {
                Text(title)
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
        case .backup:
            BackupView()
        case .settings:
            SettingsView()
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .status) {
            if !model.agentRunning {
                Label("已停止", systemImage: "circle.slash")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else if model.locked {
                Label("已锁定", systemImage: "lock.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            } else {
                Label("受保护", systemImage: "lock.shield.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
            }
        }
        ToolbarItem(placement: .primaryAction) {
            Button {
                Task {
                    if model.locked { await model.unlock() } else { await model.lock() }
                }
            } label: {
                Label(model.locked ? "解锁" : "锁定", systemImage: model.locked ? "lock.open" : "lock")
            }
            .disabled(!model.agentRunning || model.isBusy)
            .help(model.locked ? "使用 Touch ID 解锁 agent" : "立即暂停所有签名")
        }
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
    case backup
    case settings
}
