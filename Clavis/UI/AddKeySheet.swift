import SwiftUI
import CryptoKit
import UniformTypeIdentifiers

private enum AddMode: String, CaseIterable, Identifiable {
    case ecdsa
    case mldsa
    case secureEnclave
    case importKey
    case yubiKey
    case more

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ecdsa: "ECDSA"
        case .mldsa: "ML-DSA"
        case .secureEnclave: "Secure Enclave"
        case .importKey: L10n.t("导入")
        case .yubiKey: "YubiKey"
        case .more: L10n.t("更多")
        }
    }
}

/// Compatibility and transition algorithms are folded under “More” so new
/// keys default to the currently recommended ECDSA P-384/P-521 options.
private enum LegacyAlgorithm: String, CaseIterable, Identifiable {
    case ed25519
    case p256
    case rsa

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ed25519: L10n.t("Ed25519（兼容）")
        case .p256: L10n.t("ECDSA P-256（兼容）")
        case .rsa: L10n.t("RSA（过渡）")
        }
    }
}

struct AddKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.locale) private var locale

    @State private var mode: AddMode = .ecdsa
    @State private var ecdsaCurve: ECDSACurve = .p384
    @State private var legacyAlgorithm: LegacyAlgorithm = .ed25519
    @State private var rsaBits = 3072
    @State private var showAdvanced = false
    @State private var name = ""
    @State private var autoName = ""
    @State private var comment = ""
    @State private var protection: KeyProtection = .userPresence
    @State private var accessPolicy: KeyAccessPolicy = .ask
    @State private var approvalMode: NotificationMode = .panelAndNotification
    @State private var readOnly = true
    @State private var allowsExport = false
    @State private var silentRiskAccepted = false
    @State private var importText = ""
    @State private var importFileName = ""
    @State private var importPassphrase = ""
    @State private var showImporter = false
    @State private var isBusy = false
    @State private var errorMessage: String?
    @State private var pivKeys: [PIVSlotInfo] = []
    @State private var isScanningPIV = false
    @State private var pivMessage: String?

    private let secureEnclaveAvailable = SecureEnclave.isAvailable

    /// Secure Enclave keys can only be persisted in the data protection
    /// keychain, which macOS unlocks only for builds that carry a
    /// `com.apple.application-identifier` entitlement (a provisioning
    /// profile). A manual development build without one cannot create them.
    private let secureEnclavePersistable = KeychainService.usesDataProtectionKeychain

    var body: some View {
        let _ = locale
        NavigationStack {
            Form {
                Section {
                    Picker("类型", selection: $mode) {
                        ForEach(AddMode.allCases) { item in
                            Text(item.title).tag(item)
                        }
                    }
                    .pickerStyle(.segmented)
                    .id("add-type.\(locale.identifier)")
                    .onChange(of: mode) { _, _ in
                        errorMessage = nil
                        if mode == .secureEnclave, protection == .none {
                            protection = .userPresence
                        }
                        refreshSuggestedName()
                    }
                }

                algorithmSection

                Section("名称") {
                    TextField("例如 GitHub", text: $name)
                    TextField("注释（可选）", text: $comment)
                }

                if mode != .yubiKey {
                    Section("使用前认证") {
                        Picker("保护方式", selection: $protection) {
                            Text("Touch ID 或登录密码").tag(KeyProtection.userPresence)
                            Text("仅 Touch ID").tag(KeyProtection.biometryCurrentSet)
                            if mode != .secureEnclave {
                                Text("不要求认证（不推荐）").tag(KeyProtection.none)
                            }
                        }
                        .id("add-protection.\(locale.identifier)")
                        Text(protectionExplanation)
                            .font(.caption)
                            .foregroundStyle(protection == .none ? .orange : .secondary)
                    }

                    Section {
                        DisclosureGroup(isExpanded: $showAdvanced) {
                            Picker("默认策略", selection: $accessPolicy) {
                                ForEach(KeyAccessPolicy.allCases, id: \.self) { policy in
                                    Text(policy.displayName).tag(policy)
                                }
                            }
                            .id("add-policy.\(locale.identifier)")
                            Text(accessPolicy.detail)
                                .font(.caption)
                                .foregroundStyle(accessPolicy.isHighRisk ? .red : .secondary)

                            Picker("确认方式", selection: $approvalMode) {
                                ForEach(NotificationMode.allCases, id: \.self) { mode in
                                    Text(mode.displayName).tag(mode)
                                }
                            }
                            .id("add-approval-mode.\(locale.identifier)")
                            Text(approvalMode.detail)
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            Toggle("创建后只读", isOn: $readOnly)
                            Text(readOnly
                                 ? L10n.t("确认方式与访问策略在创建后不可修改。")
                                 : L10n.t("之后可在密钥详情中修改确认方式与访问策略。"))
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            if accessPolicy == .allowSession, model.settings.sessionGrantDuration <= 0 {
                                Label("「会话复用」在设置中已关闭，选择该策略仍会每次询问。", systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }

                            if accessPolicy == .allowSilent {
                                Label("任何能连接 agent socket 的本地进程都可以触发这个密钥的签名；若要求认证，仍需通过 Touch ID / 密码。", systemImage: "exclamationmark.shield.fill")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                                if protection == .none {
                                    Text("当前同时选择了「不要求认证」和「不询问」：签名将完全不经过任何确认。")
                                        .font(.caption)
                                        .foregroundStyle(.red)
                                }
                                Toggle("我了解风险，仍要使用「不询问」", isOn: $silentRiskAccepted)
                                    .font(.caption)
                            }

                            if mode != .secureEnclave {
                                Toggle("允许导出此密钥用于迁移", isOn: $allowsExport)
                                Text(allowsExport
                                     ? L10n.t("创建后可在密钥详情中导出 OpenSSH 私钥，并包含在加密备份的私钥材料中。导出前需要本机认证；此设置创建后不可更改。")
                                     : L10n.t("默认不可导出。创建后只能导出公钥和元数据，不能导出私钥。此设置创建后不可更改。"))
                                    .font(.caption)
                                    .foregroundStyle(allowsExport ? Color.secondary : Color.orange)
                            }
                        } label: {
                            Text("高级设置")
                        }
                    } footer: {
                        Text(advancedSummary)
                            .foregroundStyle(accessPolicy.isHighRisk ? .red : .secondary)
                    }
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
            .navigationTitle("添加密钥")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        clearSecrets()
                        dismiss()
                    }
                }
                if mode != .yubiKey {
                    ToolbarItem(placement: .confirmationAction) {
                        Button {
                            Task { await addKey() }
                        } label: {
                            if isBusy {
                                ProgressView().controlSize(.small)
                            } else {
                                Text("添加")
                            }
                        }
                        .disabled(isBusy || !canAdd)
                    }
                }
            }
            .fileImporter(
                isPresented: $showImporter,
                allowedContentTypes: [.data],
                allowsMultipleSelection: false
            ) { result in
                loadImportFile(result)
            }
        }
        .frame(width: 620, height: 640)
        .onAppear {
            if name.isEmpty {
                name = suggestedName
                autoName = name
            }
        }
        .onDisappear {
            clearSecrets()
        }
    }

    @ViewBuilder
    private var algorithmSection: some View {
        switch mode {
        case .secureEnclave:
            Section("Secure Enclave") {
                if !secureEnclaveAvailable {
                    Label("这台 Mac 没有可用的 Secure Enclave。", systemImage: "xmark.octagon")
                        .foregroundStyle(.orange)
                } else if !secureEnclavePersistable {
                    Label("当前构建无法持久化 Secure Enclave 密钥。", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Secure Enclave 密钥只能存入 Data Protection Keychain，需要包含 com.apple.application-identifier 的 provisioning profile。当前是可手动签名的开发构建，请改用 ECDSA P-384 或导入 OpenSSH 私钥；正式签名后再使用 Secure Enclave。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Label("私钥在本机安全隔区生成，固定使用 P-256；无法导出，备份只包含公钥。", systemImage: "cpu")
                        .font(.caption)
                    Text("Secure Enclave 固定使用 P-256，属于硬件限制的兼容选项。若需要更长周期，请改用 ECDSA P-384/P-521 或 ML-DSA-44 + Ed25519。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

        case .ecdsa:
            Section("ECDSA") {
                Picker("曲线", selection: $ecdsaCurve) {
                    Text("P-384（推荐）").tag(ECDSACurve.p384)
                    Text("P-521（推荐）").tag(ECDSACurve.p521)
                }
                .id("add-curve.\(locale.identifier)")
                .onChange(of: ecdsaCurve) { _, _ in
                    refreshSuggestedName()
                }
                Label("软件密钥保存在 Keychain 中，每次使用前由 Clavis 要求本机认证。", systemImage: "key.horizontal")
                    .font(.caption)
                Text("P-384 与 P-521 提供更高的安全强度。请确认服务器支持对应的 ecdsa-sha2 算法；兼容与过渡算法在「更多」中。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

        case .mldsa:
            Section("ML-DSA") {
                Label("OpenSSH 10.6+ 支持的 ML-DSA-44 + Ed25519 抗量子混合密钥。", systemImage: "atom")
                    .font(.caption)
                Label("软件密钥保存在 Keychain 中，每次使用前由 Clavis 要求本机认证。", systemImage: "key.horizontal")
                    .font(.caption)
                Text("服务器和客户端也需要支持 ssh-mldsa44-ed25519；旧系统请继续使用 ECDSA P-384/P-521。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

        case .importKey:
            Section("OpenSSH 私钥") {
                Button {
                    showImporter = true
                } label: {
                    Label(importFileName.isEmpty ? L10n.t("选择私钥文件…") : importFileName,
                          systemImage: "doc.badge.plus")
                }
                TextEditor(text: $importText)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 130)
                    .overlay(alignment: .topLeading) {
                        if importText.isEmpty {
                            Text("-----BEGIN OPENSSH PRIVATE KEY-----")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .padding(.top, 8)
                                .padding(.leading, 5)
                                .allowsHitTesting(false)
                        }
                    }
                Text("支持带口令的 Ed25519、ECDSA P-256/P-384/P-521、RSA 与 ML-DSA-44 + Ed25519 私钥（openssh-key-v1、PEM/PKCS#8）。口令只用于本次解密，不会保存。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                SecureField("私钥口令（未加密则留空）", text: $importPassphrase)
                    .textContentType(.password)
            }

        case .yubiKey:
            Section("YubiKey / PIV") {
                HStack {
                    Button {
                        Task { await scanPIV() }
                    } label: {
                        Label(isScanningPIV ? L10n.t("正在扫描…") : L10n.t("扫描 PIV 槽位"),
                              systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(isScanningPIV)
                    if isScanningPIV {
                        ProgressView().controlSize(.small)
                    }
                    Spacer()
                }
                if let pivMessage {
                    Text(pivMessage)
                        .font(.caption)
                        .foregroundStyle(pivKeys.isEmpty ? Color.secondary : Color.red)
                }
                if !pivKeys.isEmpty {
                    ForEach(pivKeys) { info in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(info.label) · \(info.algorithm?.displayName ?? "PIV")").font(.subheadline.weight(.medium))
                                Text(info.fingerprint)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("添加") {
                                Task { await addPIV(info) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                    }
                }
                Text("Clavis 只读取公钥，签名在 YubiKey 内完成。PIN 不会保存；触摸策略由 YubiKey 自身决定。请在 YubiKey Manager 中先创建 9A / 9C / 9D / 9E 槽位的 P-256、P-384 或 P-521 密钥。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("PIV 每次签名都需要 PIN，访问策略固定为每次询问。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

        case .more:
            Section(L10n.t("兼容与过渡算法")) {
                Picker("算法", selection: $legacyAlgorithm) {
                    ForEach(LegacyAlgorithm.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .id("add-legacy.\(locale.identifier)")
                .onChange(of: legacyAlgorithm) { _, _ in
                    refreshSuggestedName()
                }
                if legacyAlgorithm == .rsa {
                    Picker("密钥长度", selection: $rsaBits) {
                        Text("3072 位（过渡）").tag(3072)
                        Text("4096 位（过渡）").tag(4096)
                        Text("2048 位（兼容）").tag(2048)
                    }
                    .onChange(of: rsaBits) { _, _ in
                        refreshSuggestedName()
                    }
                }
                Label("这些算法仅用于兼容旧服务器或过渡，新密钥推荐 ECDSA P-384/P-521。", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                Label("软件密钥保存在 Keychain 中，每次使用前由 Clavis 要求本机认证。", systemImage: "key.horizontal")
                    .font(.caption)
                switch legacyAlgorithm {
                case .ed25519:
                    Text("兼容旧系统：仍可正常使用，但不再作为新密钥首选。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .p256:
                    Text("P-256 仅为兼容旧服务器或旧客户端保留。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .rsa:
                    Text("RSA 3072 位以上可作为过渡，仅用于尚不支持 ECDSA P-384/P-521 或 ML-DSA 的旧系统；2048 位只用于必须兼容的旧客户端。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if legacyAlgorithm != .rsa {
                    Text("NSA 2026-12-01 建议将 Ed25519 与 256 位椭圆曲线列入需替换清单；OpenSSH 上游也已把默认密钥改为 P-384。新部署请选择 P-384/P-521，或使用 ML-DSA-44 + Ed25519。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var advancedSummary: String {
        var parts = [accessPolicy.displayName, approvalMode.displayName]
        parts.append(readOnly ? L10n.t("只读") : L10n.t("可修改"))
        if mode != .secureEnclave {
            parts.append(allowsExport ? L10n.t("可导出") : L10n.t("不可导出"))
        }
        return parts.joined(separator: " · ")
    }

    private var policyReady: Bool {
        accessPolicy != .allowSilent || silentRiskAccepted
    }

    private var canAdd: Bool {
        guard policyReady else { return false }
        switch mode {
        case .importKey:
            return !importText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .secureEnclave:
            return secureEnclaveAvailable
                && secureEnclavePersistable
                && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default:
            return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private var suggestedName: String {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd"
        let date = formatter.string(from: Date())
        switch mode {
        case .secureEnclave: return "Secure Enclave \(date)"
        case .ecdsa: return "\(ecdsaCurve.algorithm.displayName) \(date)"
        case .mldsa: return "ML-DSA-44 \(date)"
        case .importKey: return ""
        case .yubiKey: return "YubiKey \(date)"
        case .more:
            switch legacyAlgorithm {
            case .ed25519: return "Ed25519 \(date)"
            case .p256: return "ECDSA P-256 \(date)"
            case .rsa: return "RSA-\(rsaBits) \(date)"
            }
        }
    }

    private func refreshSuggestedName() {
        // Keep a custom name, but refresh the suggestion when the user has not
        // edited the generated one.
        if name.isEmpty || name == autoName {
            name = suggestedName
            autoName = name
        }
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
            return L10n.t("签名仍会显示确认面板，但不会触发 Touch ID。任何能访问 socket 的本地进程都可能在你离开时使用它。")
        }
    }

    private func addKey() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            switch mode {
            case .secureEnclave:
                try await model.addSecureEnclaveKey(
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly
                )
            case .ecdsa:
                try await model.addSoftwareKey(
                    kind: ecdsaCurve.keyKind,
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly,
                    allowsExport: allowsExport
                )
            case .mldsa:
                try await model.addSoftwareKey(
                    kind: .softwareMLDSA44Ed25519,
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly,
                    allowsExport: allowsExport
                )
            case .more:
                switch legacyAlgorithm {
                case .ed25519:
                    try await model.addSoftwareKey(
                        kind: .softwareEd25519,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                        protection: protection,
                        accessPolicy: accessPolicy,
                        approvalMode: approvalMode,
                        policyEditable: !readOnly,
                        allowsExport: allowsExport
                    )
                case .p256:
                    try await model.addSoftwareKey(
                        kind: .softwareP256,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                        protection: protection,
                        accessPolicy: accessPolicy,
                        approvalMode: approvalMode,
                        policyEditable: !readOnly,
                        allowsExport: allowsExport
                    )
                case .rsa:
                    try await model.addSoftwareRSAKey(
                        bits: rsaBits,
                        name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                        comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                        protection: protection,
                        accessPolicy: accessPolicy,
                        approvalMode: approvalMode,
                        policyEditable: !readOnly,
                        allowsExport: allowsExport
                    )
                }
            case .importKey:
                try await model.importKey(
                    pem: importText,
                    passphrase: importPassphrase.isEmpty ? nil : importPassphrase,
                    name: name.trimmingCharacters(in: .whitespacesAndNewlines),
                    protection: protection,
                    accessPolicy: accessPolicy,
                    approvalMode: approvalMode,
                    policyEditable: !readOnly,
                    allowsExport: allowsExport
                )
            case .yubiKey:
                return
            }
            clearSecrets()
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func clearSecrets() {
        importText = ""
        importPassphrase = ""
    }

    private func loadImportFile(_ result: Result<[URL], Error>) {
        do {
            guard let url = try result.get().first else { return }
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }
            importText = try String(contentsOf: url, encoding: .utf8)
            importFileName = url.lastPathComponent
            importPassphrase = ""
            if name.isEmpty {
                name = url.deletingPathExtension().lastPathComponent
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func scanPIV() async {
        isScanningPIV = true
        pivMessage = nil
        defer { isScanningPIV = false }
        do {
            pivKeys = try await model.scanPIVKeys()
            pivMessage = pivKeys.isEmpty ? L10n.t("没有找到带公钥的 PIV 槽位。") : nil
        } catch {
            pivKeys = []
            pivMessage = error.localizedDescription
        }
    }

    private func addPIV(_ info: PIVSlotInfo) async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }
        do {
            try await model.addPIVKey(
                info,
                name: name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? info.label
                    : name,
                comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
                approvalMode: approvalMode,
                policyEditable: !readOnly
            )
            pivKeys.removeAll { $0.id == info.id }
            if pivKeys.isEmpty { dismiss() }
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
