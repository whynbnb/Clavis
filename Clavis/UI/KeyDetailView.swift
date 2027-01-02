import SwiftUI
import UniformTypeIdentifiers

struct KeyDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
    let record: KeyRecord

    @State private var draftName: String
    @State private var draftComment: String
    @State private var confirmDelete = false
    @State private var isEditingPolicy = false
    @State private var draftPolicy: KeyAccessPolicy = .ask
    @State private var draftApprovalMode: NotificationMode = .panelAndNotification
    @State private var policyRiskAccepted = false
    @State private var showRotation = false
    @State private var showCertificateImporter = false

    init(record: KeyRecord) {
        self.record = record
        _draftName = State(initialValue: record.name)
        _draftComment = State(initialValue: record.comment)
        _draftPolicy = State(initialValue: record.accessPolicy)
        _draftApprovalMode = State(initialValue: record.resolvedApprovalMode)
    }

    private var hasNameChanges: Bool {
        draftName != record.name || draftComment != record.comment
    }

    var body: some View {
        let _ = locale
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                if record.needsReenrollment {
                    reenrollmentWarning
                }
                if record.migrationAdvice.level != .current {
                    migrationCard
                }
                identityCard
                policyCard
                publicKeyCard
                certificateCard
                storageCard
                actions
            }
            .padding(22)
            .frame(maxWidth: 820, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .confirmationDialog(
            L10n.t("删除「%@」？", record.name),
            isPresented: $confirmDelete,
            titleVisibility: .visible
        ) {
            Button(L10n.t("删除密钥"), role: .destructive) {
                Task { await model.deleteKey(record) }
            }
            Button(L10n.t("取消"), role: .cancel) {}
        } message: {
            Text(deleteConfirmationMessage)
        }
        .onChange(of: record.accessPolicy) { _, _ in
            isEditingPolicy = false
            policyRiskAccepted = false
        }
        .sheet(isPresented: $showRotation) {
            KeyRotationSheet(source: record)
                .environment(\.locale, locale)
        }
        .fileImporter(
            isPresented: $showCertificateImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                let accessing = url.startAccessingSecurityScopedResource()
                defer { if accessing { url.stopAccessingSecurityScopedResource() } }
                do {
                    let text = try String(contentsOf: url, encoding: .utf8)
                    Task { await model.importCertificate(text: text, for: record) }
                } catch {
                    model.report(L10n.t("无法导入证书"), error.localizedDescription)
                }
            case .failure(let error):
                model.report(L10n.t("无法导入证书"), error.localizedDescription)
            }
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(Color.accentColor.opacity(0.12))
                    .frame(width: 58, height: 58)
                Image(systemName: headerIcon)
                    .font(.system(size: 26, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text(record.name)
                        .font(.title2.weight(.semibold))
                    KeyKindBadge(kind: record.kind)
                }
                FingerprintText(fingerprint: record.fingerprint)
                Text(record.secondaryLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { await model.testSign(record) }
            } label: {
                Label("测试签名", systemImage: "checkmark.seal")
            }
            .disabled(!record.isUsable || model.isBusy)
        }
    }

    private var headerIcon: String {
        switch record.kind {
        case .secureEnclaveP256: "cpu"
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA:
            "key.horizontal.fill"
        case .softwareMLDSA44Ed25519:
            "atom"
        case .yubikeyPIV: "creditcard.fill"
        }
    }

    private var reenrollmentWarning: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 4) {
                Text("这个密钥需要重新登记").font(.subheadline.weight(.semibold))
                Text(record.kind == .secureEnclaveP256
                     ? L10n.t("Secure Enclave 私钥无法导出。备份只恢复了公钥记录；请在当前 Mac 上生成一个新密钥，并把新的公钥更新到服务器。")
                     : L10n.t("私钥不在本机，或创建时未允许导出。备份只恢复了公钥和元数据；请生成新密钥并更新服务器。"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(14)
        .background(.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var migrationCard: some View {
        let advice = record.migrationAdvice
        let tint = migrationTint(advice.level)
        return Card {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label("迁移建议", systemImage: "arrow.triangle.2.circlepath")
                        .font(.headline)
                    Spacer()
                    Text(advice.level.badgeTitle)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(tint)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(tint.opacity(0.12), in: Capsule())
                }
                Text(advice.reason)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                if let detail = advice.detail {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 10) {
                    Button {
                        showRotation = true
                    } label: {
                        Label("生成替代密钥…", systemImage: "plus.key")
                    }
                    .disabled(model.isBusy)
                    Spacer()
                    Text("旧密钥不会自动删除")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
    }

    private func migrationTint(_ level: KeyMigrationLevel) -> Color {
        switch level {
        case .current: .green
        case .recommended: .orange
        case .transitional: .yellow
        case .hardwareLimited: .teal
        }
    }

    private var identityCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                Label("身份信息", systemImage: "person.text.rectangle")
                    .font(.headline)
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                    GridRow {
                        fieldLabel("名称")
                        TextField("密钥名称", text: $draftName)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 280)
                    }
                    GridRow {
                        fieldLabel("注释")
                        TextField("例如 tom@laptop", text: $draftComment)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 280)
                    }
                    GridRow {
                        fieldLabel("算法")
                        Text(record.algorithm.displayName)
                            .foregroundStyle(.secondary)
                    }
                    GridRow {
                        fieldLabel("创建时间")
                        Text(L10n.date(record.createdAt))
                            .foregroundStyle(.secondary)
                    }
                    GridRow {
                        fieldLabel("最近使用")
                        Text(record.lastUsedAt.map(L10n.date) ?? L10n.t("从未"))
                            .foregroundStyle(.secondary)
                    }
                }
                if hasNameChanges {
                    HStack {
                        Spacer()
                        Button("保存名称与注释") {
                            var updated = record
                            updated.name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                            updated.comment = draftComment.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task { await model.updateKey(updated) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
    }

    private var policyCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                Label("访问策略与确认方式", systemImage: "slider.horizontal.3")
                    .font(.headline)
                Toggle("在 agent 中列出这个密钥", isOn: Binding(
                    get: { record.isListedInAgent },
                    set: { value in
                        var updated = record
                        updated.isListedInAgent = value
                        Task { await model.updateKey(updated) }
                    }
                ))
                Text("关闭后，客户端看不到这个密钥，请求也会被拒绝。适合只偶尔使用的密钥。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Divider()

                if isEditingPolicy, record.isPolicyEditable {
                    Picker("默认策略", selection: $draftPolicy) {
                        ForEach(KeyAccessPolicy.allCases, id: \.self) { policy in
                            Text(policy.displayName).tag(policy)
                        }
                    }
                    .id("detail-policy.\(locale.identifier)")
                    Text(draftPolicy.detail)
                        .font(.caption)
                        .foregroundStyle(draftPolicy.isHighRisk ? .red : .secondary)
                    if draftPolicy.isHighRisk {
                        Label("任何能连接 agent socket 的本地进程都可以触发这个密钥的签名；若要求认证，仍需通过 Touch ID / 密码。", systemImage: "exclamationmark.shield.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                        if record.protection == .none {
                            Text("当前认证方式为「不要求认证」：保存后签名将完全不经过确认。")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                        Toggle("我了解风险，仍要保存「不询问」", isOn: $policyRiskAccepted)
                            .font(.caption)
                    }
                    if draftPolicy == .allowSession, model.settings.sessionGrantDuration <= 0 {
                        Text("「会话复用」在设置中已关闭，这个策略会退化为每次询问。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }

                    Picker("确认方式", selection: $draftApprovalMode) {
                        ForEach(NotificationMode.allCases, id: \.self) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .id("detail-approval-mode.\(locale.identifier)")
                    Text(draftApprovalMode.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    HStack {
                        Button("取消") {
                            isEditingPolicy = false
                            policyRiskAccepted = false
                        }
                        Spacer()
                        Button("保存") {
                            let newPolicy = draftPolicy
                            let newMode = draftApprovalMode
                            Task {
                                await model.updateKeySettings(record, policy: newPolicy, approvalMode: newMode)
                                isEditingPolicy = false
                                policyRiskAccepted = false
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(draftPolicy.isHighRisk && !policyRiskAccepted)
                    }
                } else {
                    HStack(spacing: 8) {
                        Text("默认策略")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(record.accessPolicy.displayName)
                        if record.isPolicyEditable, record.kind != .yubikeyPIV {
                            Button("修改") {
                                draftPolicy = record.accessPolicy
                                draftApprovalMode = record.resolvedApprovalMode
                                policyRiskAccepted = false
                                isEditingPolicy = true
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    HStack(spacing: 8) {
                        Text("确认方式")
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(record.resolvedApprovalMode.displayName)
                    }
                    Text(record.accessPolicy.detail)
                        .font(.caption)
                        .foregroundStyle(record.accessPolicy.isHighRisk ? .red : .secondary)
                    if record.accessPolicy.isHighRisk {
                        Label("任何能连接 agent socket 的本地进程都可以触发这个密钥的签名；若要求认证，仍需通过 Touch ID / 密码。", systemImage: "exclamationmark.shield.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                    if record.kind == .yubikeyPIV {
                        Text("YubiKey 每次签名都需要 PIN；会话复用和不询问策略不会跳过 PIN。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else if record.isPolicyEditable {
                        Text("此密钥允许修改访问策略与确认方式；点击「修改」调整，改动会记录到活动日志。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("此密钥的访问策略与确认方式在创建时设为只读，之后不能修改。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Divider()

                LabeledContent("认证方式", value: authLabel)
                LabeledContent(
                    L10n.t("密钥位置"),
                    value: record.kind.isHardwareBound
                        ? L10n.t("硬件 / 不可导出")
                        : L10n.t("Keychain / 可加密备份")
                )
            }
        }
    }

    private var publicKeyCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("公钥", systemImage: "doc.text")
                        .font(.headline)
                    Spacer()
                    CopyButton(text: record.authorizedKeysLine, label: L10n.t("复制 authorized_keys 行"))
                    CopyButton(text: record.fingerprint, label: L10n.t("复制指纹"))
                }
                Text(record.authorizedKeysLine)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(4)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
    }

    private var certificateCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label("SSH 证书", systemImage: "checkmark.seal")
                        .font(.headline)
                    Spacer()
                    if let certificate = record.validCertificate,
                       let line = SSHCertificateParser.authorizedKeysLine(
                           certificateBlob: certificate,
                           comment: record.comment.isEmpty ? record.name : record.comment
                       ) {
                        CopyButton(text: line, label: L10n.t("复制证书"))
                    }
                }
                if let certificate = record.certificate,
                   let info = record.certificateInfo,
                   certificate == record.validCertificate {
                    Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                        GridRow {
                            fieldLabel("证书类型")
                            Text("\(info.certificateTypeLabel) · \(info.algorithm.displayName)")
                        }
                        GridRow {
                            fieldLabel("密钥 ID")
                            Text(info.keyID.isEmpty ? L10n.t("无") : info.keyID)
                                .textSelection(.enabled)
                        }
                        GridRow {
                            fieldLabel("序列号")
                            Text(String(info.serial))
                                .foregroundStyle(.secondary)
                        }
                        GridRow {
                            fieldLabel("主体")
                            Text(info.principals.isEmpty
                                 ? L10n.t("无")
                                 : info.principals.joined(separator: ", "))
                                .textSelection(.enabled)
                        }
                        GridRow {
                            fieldLabel("有效期")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(certificateValidityLabel(info))
                                    .foregroundStyle(certificateValidityColor(info))
                                Text(certificateValidityRange(info))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        GridRow {
                            fieldLabel("签发 CA")
                            VStack(alignment: .leading, spacing: 3) {
                                Text(info.caAlgorithmName)
                                Text(info.caFingerprint)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                        if !info.extensions.isEmpty {
                            GridRow {
                                fieldLabel("扩展")
                                Text(info.extensions.map(\.name).joined(separator: ", "))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        if !info.criticalOptions.isEmpty {
                            GridRow {
                                fieldLabel("关键选项")
                                Text(info.criticalOptions.map(\.displayText).joined(separator: ", "))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    HStack {
                        Button(role: .destructive) {
                            Task { await model.removeCertificate(for: record) }
                        } label: {
                            Label("移除证书", systemImage: "trash")
                        }
                        Spacer()
                        Button {
                            showCertificateImporter = true
                        } label: {
                            Label("更换证书…", systemImage: "doc.badge.plus")
                        }
                    }
                    Text("Agent 会同时提供密钥和证书身份；服务器仍会校验证书、有效期与 CA 信任链。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    if record.certificate != nil {
                        Label("当前证书数据无效或与公钥不匹配。", systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    Text("未导入证书。导入与当前公钥匹配的 OpenSSH 证书（如 id_ed25519-cert.pub）后，Agent 会同时提供密钥和证书身份。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button {
                            showCertificateImporter = true
                        } label: {
                            Label("导入证书…", systemImage: "doc.badge.plus")
                        }
                        if record.certificate != nil {
                            Button(role: .destructive) {
                                Task { await model.removeCertificate(for: record) }
                            } label: {
                                Label("移除证书", systemImage: "trash")
                            }
                        }
                    }
                }
            }
        }
    }

    private func certificateValidityLabel(_ info: SSHCertificateInfo) -> String {
        info.validity().label
    }

    private func certificateValidityColor(_ info: SSHCertificateInfo) -> Color {
        switch info.validity() {
        case .valid: .green
        case .notYetValid: .orange
        case .expired: .red
        }
    }

    private func certificateValidityRange(_ info: SSHCertificateInfo) -> String {
        let start = info.validAfterDate.map(L10n.date) ?? L10n.t("始终")
        let end = info.validBeforeDate.map(L10n.date) ?? L10n.t("永久")
        return "\(start) – \(end)"
    }

    private var storageCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Label("存储与迁移", systemImage: "externaldrive.badge.shield.checkmark")
                    .font(.headline)
                Text(storageDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if record.kind == .yubikeyPIV, let slot = record.pivSlot {
                    LabeledContent("PIV 槽位", value: slot)
                    LabeledContent("PIN", value: L10n.t("每次签名时输入，不保存"))
                }
                if record.kind.canExportPrivateKey {
                    Divider()
                    HStack {
                        Label("私钥导出", systemImage: "square.and.arrow.up")
                        Spacer()
                        Text(record.resolvedAllowsExport
                             ? L10n.t("创建时已允许")
                             : L10n.t("创建时未允许"))
                            .foregroundStyle(record.resolvedAllowsExport ? Color.secondary : Color.orange)
                    }
                    if record.canExportPrivateKeyNow {
                        Button {
                            Task { await model.exportPrivateKey(record) }
                        } label: {
                            Label("导出 OpenSSH 私钥…", systemImage: "square.and.arrow.up")
                        }
                        .disabled(model.isBusy)
                        Text("导出文件是明文私钥，权限会设为 0600。仅用于迁移；使用后请妥善保管或删除。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else if record.needsReenrollment {
                        Text("私钥不在本机，无法导出。")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    } else {
                        Text("此密钥创建时未开启导出，之后不能更改；只能导出公钥和元数据。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private var actions: some View {
        HStack {
            Button(role: .destructive) {
                confirmDelete = true
            } label: {
                Label("删除密钥", systemImage: "trash")
            }
            Spacer()
            Text("删除前请确认服务器上的 authorized_keys 已更新。")
                .font(.caption)
                .foregroundStyle(.tertiary)
        }
    }

    private var deleteConfirmationMessage: String {
        switch record.kind {
        case .yubikeyPIV:
            return L10n.t("YubiKey 中的私钥不会被删除，只会从 Clavis 移除这个密钥的记录。")
        case .secureEnclaveP256:
            return L10n.t("Secure Enclave 中的私钥会从这台 Mac 永久删除，无法撤销。请先确认服务器上已更新 authorized_keys。")
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
            return L10n.t("密钥会从 Keychain 中永久删除，无法撤销。请确认已有备份。")
        }
    }

    private func fieldLabel(_ text: String) -> some View {
        Text(L10n.t(text))
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(width: 70, alignment: .leading)
    }

    private var authLabel: String {
        switch record.kind {
        case .yubikeyPIV: L10n.t("YubiKey PIN + 触摸")
        default: record.protection.displayName
        }
    }

    private var storageDescription: String {
        switch record.kind {
        case .secureEnclaveP256:
            return L10n.t("私钥由 Secure Enclave 生成并绑定这台 Mac，Clavis 无法读取或导出。加密备份只包含公钥和元数据；迁移到新 Mac 时需要重新生成密钥并更新服务器。")
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA, .softwareMLDSA44Ed25519:
            if record.resolvedAllowsExport {
                if record.protection == .none {
                    return L10n.t("私钥保存在 Keychain 中，使用 WhenUnlockedThisDeviceOnly 访问级别保护，当前未要求使用前认证。创建时已允许导出，可导出 OpenSSH 私钥并包含在加密备份中。")
                }
                return L10n.t("私钥保存在 Keychain 中，使用 WhenUnlockedThisDeviceOnly 访问级别保护，并在每次使用前要求本机认证。创建时已允许导出，可导出 OpenSSH 私钥并包含在加密备份中。")
            }
            if record.protection == .none {
                return L10n.t("私钥保存在 Keychain 中，使用 WhenUnlockedThisDeviceOnly 访问级别保护，当前未要求使用前认证。创建时未允许导出，备份只包含公钥和元数据。")
            }
            return L10n.t("私钥保存在 Keychain 中，使用 WhenUnlockedThisDeviceOnly 访问级别保护，并在每次使用前要求本机认证。创建时未允许导出，备份只包含公钥和元数据。")
        case .yubikeyPIV:
            return L10n.t("私钥始终在 YubiKey 内，Clavis 只保存公钥和 PIV 槽位。把同一张 YubiKey 插到新 Mac 并导入备份即可继续使用。")
        }
    }
}
