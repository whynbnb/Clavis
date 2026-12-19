import SwiftUI

private enum AuditFilter: String, CaseIterable, Identifiable {
    case all
    case signing
    case keys
    case system

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: L10n.t("全部")
        case .signing: L10n.t("签名")
        case .keys: L10n.t("密钥")
        case .system: L10n.t("系统")
        }
    }

    func matches(_ kind: AuditKind) -> Bool {
        switch self {
        case .all:
            return true
        case .signing:
            return [.signApproved, .signDenied, .signTimedOut, .signFailed].contains(kind)
        case .keys:
            return [.keyAdded, .keyRemoved, .keyImported, .keyRotated, .keyPolicyChanged,
                    .certificateImported, .certificateRemoved, .backupExported, .backupImported].contains(kind)
        case .system:
            return [.agentStarted, .agentStopped, .agentLocked, .agentUnlocked, .screenLocked, .notificationAction].contains(kind)
        }
    }
}

struct ActivityView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    @State private var search = ""
    @State private var filter: AuditFilter = .all
    @State private var confirmClear = false

    private var events: [AuditEvent] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return model.activities.filter { event in
            guard filter.matches(event.kind) else { return false }
            guard !query.isEmpty else { return true }
            return [event.title, event.keyName, event.clientName, event.detail, event.keyFingerprint]
                .compactMap { $0?.lowercased() }
                .contains { $0.contains(query) }
        }
    }

    var body: some View {
        let _ = locale
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Text("活动")
                    .font(.title3.weight(.semibold))
                Text("\(model.activities.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Picker("筛选", selection: $filter) {
                    ForEach(AuditFilter.allCases) { item in
                        Text(L10n.t(item.title)).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .id("activity-filter.\(locale.identifier)")
                .frame(width: 260)
                Button {
                    confirmClear = true
                } label: {
                    Label("清空", systemImage: "trash")
                }
                .disabled(model.activities.isEmpty)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)

            TextField("搜索密钥、客户端或事件", text: $search)
                .textFieldStyle(.roundedBorder)
                .padding(.horizontal, 18)
                .padding(.bottom, 10)

            Divider()

            if events.isEmpty {
                EmptyHint(
                    icon: "list.bullet.rectangle",
                    title: L10n.t("没有活动"),
                    message: L10n.t("签名、拒绝、锁定和备份操作会记录在这里。日志不包含私钥或待签名数据。")
                )
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(events) { event in
                            eventRow(event)
                            Divider().padding(.leading, 54)
                        }
                    }
                }
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .confirmationDialog(L10n.t("清空全部活动记录？"), isPresented: $confirmClear, titleVisibility: .visible) {
            Button(L10n.t("清空"), role: .destructive) {
                Task {
                    await model.audit.clear()
                    await model.refresh()
                }
            }
            Button(L10n.t("取消"), role: .cancel) {}
        }
    }

    private func eventRow(_ event: AuditEvent) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: event.systemImage)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(color(for: event.kind))
                .frame(width: 30, height: 30)
                .background(color(for: event.kind).opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(event.title).font(.subheadline.weight(.medium))
                    if let keyName = event.keyName {
                        Text(keyName)
                            .font(.caption)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.quaternary.opacity(0.5), in: Capsule())
                    }
                }
                if let detail = event.detail, !detail.isEmpty {
                    Text(detail).font(.caption).foregroundStyle(.secondary)
                }
                HStack(spacing: 10) {
                    if let client = event.clientName {
                        Label(client, systemImage: "terminal")
                    }
                    if let pid = event.clientPID {
                        Text("PID \(pid)")
                    }
                    if let fingerprint = event.keyFingerprint {
                        Text(String(fingerprint.prefix(20)) + "…")
                    }
                }
                .font(.caption2)
                .foregroundStyle(.tertiary)
            }
            Spacer(minLength: 8)
            Text(L10n.date(event.date))
                .font(.caption2)
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 11)
    }

    private func color(for kind: AuditKind) -> Color {
        switch kind {
        case .signApproved, .keyAdded, .keyImported, .keyRotated, .certificateImported, .backupExported, .backupImported, .agentStarted, .agentUnlocked:
            return .green
        case .signDenied, .signTimedOut, .signFailed, .keyRemoved, .certificateRemoved:
            return .red
        case .agentLocked, .screenLocked, .agentStopped, .keyPolicyChanged:
            return .orange
        case .notificationAction:
            return .blue
        }
    }
}
