import SwiftUI

/// Creates a replacement key with the same policy as an existing key. The old
/// key is deliberately left in place until the user confirms the new one works.
struct KeyRotationSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale

    let source: KeyRecord

    @State private var target: KeyRotationTarget = .p384
    @State private var name: String
    @State private var comment: String
    @State private var protection: KeyProtection
    @State private var accessPolicy: KeyAccessPolicy
    @State private var approvalMode: NotificationMode
    @State private var readOnly = true
    @State private var allowsExport = false
    @State private var silentRiskAccepted = false
    @State private var isBusy = false
    @State private var errorMessage: String?
    @State private var created: KeyRecord?

    init(source: KeyRecord) {
        self.source = source
        let suggested = source.name.isEmpty
            ? L10n.t("迁移密钥")
            : L10n.t("%@（迁移）", source.name)
        _name = State(initialValue: suggested)
        _comment = State(initialValue: source.comment)
        _protection = State(initialValue: source.kind.isHardwareBound ? .userPresence : source.protection)
        let copiedPolicy: KeyAccessPolicy = source.accessPolicy == .deny ? .ask : source.accessPolicy
        _accessPolicy = State(initialValue: source.kind == .yubikeyPIV ? .ask : copiedPolicy)
        _approvalMode = State(
            initialValue: source.kind == .yubikeyPIV
                ? .panelAndNotification
                : source.resolvedApprovalMode
        )
        _readOnly = State(initialValue: !source.isPolicyEditable)
    }

    var body: some View {
        let _ = locale
        NavigationStack {
            Group {
                if let created {
                    successView(created)
                } else {
                    form
                }
            }
            .navigationTitle(created == nil
                             ? L10n.t("生成替代密钥")
                             : L10n.t("替代密钥已生成"))
            .toolbar {
                if created == nil {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n.t("取消")) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if created == nil {
                        Button {
                            Task { await createKey() }
                        } label: {
                            if isBusy {
                                ProgressView().controlSize(.small)
                            } else {
                                Text(L10n.t("生成"))
                            }
                        }
                        .disabled(isBusy || !canCreate)
                    } else {
                        Button(L10n.t("完成")) { dismiss() }
                    }
                }
            }
        }
        .frame(width: 640, height: 700)
    }

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canCreate: Bool {
        !trimmedName.isEmpty && (accessPolicy != .allowSilent || silentRiskAccepted)
    }

    private var form: some View {
        Form {
            Section(L10n.t("当前密钥")) {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(source.name)
                            .font(.headline)
                        Text(source.fingerprint)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    KeyKindBadge(kind: source.kind)
                }
                Text(source.migrationAdvice.reason)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section(L10n.t("替代密钥")) {
                Picker(L10n.t("算法"), selection: $target) {
                    ForEach(KeyRotationTarget.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .id("rotation-target.\(locale.identifier)")
                Text(target.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section(L10n.t("名称与注释")) {
                TextField(L10n.t("密钥名称"), text: $name)
                TextField(L10n.t("注释（可选）"), text: $comment)
            }

            Section(L10n.t("使用前认证")) {
                Picker(L10n.t("保护方式"), selection: $protection) {
                    Text(L10n.t("Touch ID 或登录密码")).tag(KeyProtection.userPresence)
                    Text(L10n.t("仅 Touch ID")).tag(KeyProtection.biometryCurrentSet)
                    Text(L10n.t("不要求认证（不推荐）")).tag(KeyProtection.none)
                }
                .id("rotation-protection.\(locale.identifier)")
                Text(protectionExplanation)
                    .font(.caption)
                    .foregroundStyle(protection == .none ? .orange : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section(L10n.t("访问策略与确认方式")) {
                Picker(L10n.t("默认策略"), selection: $accessPolicy) {
                    ForEach(KeyAccessPolicy.allCases, id: \.self) { policy in
                        Text(policy.displayName).tag(policy)
                    }
                }
                .id("rotation-policy.\(locale.identifier)")
                Text(accessPolicy.detail)
                    .font(.caption)
                    .foregroundStyle(accessPolicy.isHighRisk ? .red : .secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Picker(L10n.t("确认方式"), selection: $approvalMode) {
                    ForEach(NotificationMode.allCases, id: \.self) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .id("rotation-approval-mode.\(locale.identifier)")

                if accessPolicy.isHighRisk {
                    Label(
                        L10n.t("任何能连接 agent socket 的本地进程都可以触发这个密钥的签名。"),
                        systemImage: "exclamationmark.shield.fill"
                    )
                    .font(.caption)
                    .foregroundStyle(.red)
                    if protection == .none {
                        Text(L10n.t("当前认证方式为「不要求认证」：签名将完全不经过确认。"))
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    Toggle(L10n.t("我了解风险，仍要使用「不询问」"), isOn: $silentRiskAccepted)
                        .font(.caption)
                }
            }

            Section(L10n.t("迁移与导出")) {
                Toggle(L10n.t("允许导出此密钥用于迁移"), isOn: $allowsExport)
                Text(allowsExport
                     ? L10n.t("创建后可在密钥详情中导出 OpenSSH 私钥，也会包含在加密备份中。导出前需要本机认证；此设置创建后不可更改。")
                     : L10n.t("默认不可导出。创建后只能导出公钥和元数据，不能导出私钥。此设置创建后不可更改。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Toggle(L10n.t("创建后只读"), isOn: $readOnly)
                Text(readOnly
                     ? L10n.t("创建后不能修改访问策略和确认方式。")
                     : L10n.t("创建后可以在密钥详情中修改访问策略和确认方式，改动会写入活动日志。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let errorMessage {
                Section {
                    Label(errorMessage, systemImage: "xmark.octagon.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var protectionExplanation: String {
        switch protection {
        case .biometryCurrentSet:
            return L10n.t("每次签名都要求 Touch ID；如果重新录入指纹，密钥会失效。")
        case .userPresence:
            return L10n.t("优先 Touch ID，失败时允许使用 macOS 登录密码。")
        case .none:
            if accessPolicy == .allowSilent {
                return L10n.t("不要求认证且不询问：签名将完全不经过确认，任何能访问 socket 的本地进程都可以使用。")
            }
            return L10n.t("签名仍会显示确认面板，但不会触发 Touch ID。")
        }
    }

    private func createKey() async {
        guard canCreate else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let replacement: KeyRecord
            if let bits = target.rsaBits {
                replacement = try await model.addSoftwareRSAKey(
                    bits: bits,
                    name: trimmedName,
                    comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly,
                    allowsExport: allowsExport
                )
            } else {
                replacement = try await model.addSoftwareKey(
                    kind: target.keyKind,
                    name: trimmedName,
                    comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly,
                    allowsExport: allowsExport
                )
            }
            await model.recordKeyRotation(from: source, to: replacement)
            created = replacement
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func successView(_ created: KeyRecord) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .top, spacing: 14) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 30))
                        .foregroundStyle(.green)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L10n.t("替代密钥已生成"))
                            .font(.title3.weight(.semibold))
                        Text(L10n.t("旧密钥没有被删除；请先确认新密钥可以登录服务器。"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text(created.name)
                                .font(.headline)
                            Spacer()
                            KeyKindBadge(kind: created.kind)
                        }
                        FingerprintText(fingerprint: created.fingerprint)
                        Text(created.authorizedKeysLine)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .lineLimit(4)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                .quaternary.opacity(0.35),
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                        CopyButton(
                            text: created.authorizedKeysLine,
                            label: L10n.t("复制新公钥")
                        )
                    }
                }

                Card {
                    VStack(alignment: .leading, spacing: 12) {
                        Label(L10n.t("接下来"), systemImage: "list.number")
                            .font(.headline)
                        step(1, L10n.t("把新公钥加入目标服务器的 ~/.ssh/authorized_keys。"))
                        step(2, L10n.t("用新密钥完成一次登录，确认服务器接受它。"))
                        step(3, L10n.t("从服务器移除旧密钥对应的 authorized_keys 行。"))
                        step(4, L10n.t("回到 Clavis 删除旧密钥「%@」。", source.name))
                        Divider()
                        Text(L10n.t("旧密钥指纹"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(source.fingerprint)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                Label(
                    L10n.t("在新密钥确认可用之前，不要删除旧密钥或移除服务器上的旧公钥。"),
                    systemImage: "exclamationmark.triangle"
                )
                .font(.caption)
                .foregroundStyle(.orange)
            }
            .padding(22)
        }
    }

    private func step(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(number)")
                .font(.caption.weight(.semibold).monospacedDigit())
                .frame(width: 20, height: 20)
                .background(.quaternary.opacity(0.6), in: Circle())
            Text(text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }
}
