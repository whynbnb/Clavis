import SwiftUI

struct BackupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale

    @State private var passphrase = ""
    @State private var confirmPassphrase = ""
    @State private var importData: Data?
    @State private var showImportSheet = false
    @State private var importPassphrase = ""
    @State private var importError: String?
    @State private var summary: BackupImportSummary?
    @State private var isExporting = false
    @State private var isImporting = false

    private var passphraseValid: Bool {
        passphrase.count >= 10 && passphrase == confirmPassphrase
    }

    var body: some View {
        let _ = locale
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                header
                exportCard
                importCard
                if let summary {
                    summaryCard(summary)
                }
                migrationCard
            }
            .padding(22)
            .frame(maxWidth: 1000, alignment: .leading)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $showImportSheet) {
            importSheet
                .environment(\.locale, locale)
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("备份与迁移")
                .font(.system(size: 26, weight: .bold, design: .rounded))
            Text("把密钥和策略带走，同时把风险留在加密边界内。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    private var exportCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                Label("导出加密备份", systemImage: "lock.doc")
                    .font(.headline)
                Text("备份包含所有密钥元数据、访问策略，以及软件密钥的私钥。Secure Enclave 私钥不可导出；YubiKey 私钥始终留在卡片中。文件使用 PBKDF2-HMAC-SHA256（600,000 次）派生密钥，并用 AES-256-GCM 加密。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(alignment: .top, spacing: 12) {
                    SecureField("备份口令（至少 10 个字符）", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                    SecureField("再次输入", text: $confirmPassphrase)
                        .textFieldStyle(.roundedBorder)
                }
                HStack {
                    Text(passphraseHint)
                        .font(.caption)
                        .foregroundStyle(passphraseValid ? Color.secondary : Color.orange)
                    Spacer()
                    Button {
                        Task { await exportBackup() }
                    } label: {
                        if isExporting {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("导出…", systemImage: "square.and.arrow.up")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!passphraseValid || isExporting)
                }
                Label("导出时可能为每个软件密钥触发一次 Touch ID / 密码验证。", systemImage: "touchid")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
    }

    private var importCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label("导入备份", systemImage: "square.and.arrow.down")
                    .font(.headline)
                Text("选择 .clavisbackup 文件并输入备份口令。重复的密钥会跳过；Secure Enclave 记录会标记为需要重新登记。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button {
                        if let data = model.chooseBackupFile() {
                            importData = data
                            importError = nil
                            importPassphrase = ""
                            showImportSheet = true
                        }
                    } label: {
                        Label("选择备份文件…", systemImage: "doc.badge.plus")
                    }
                    .disabled(isImporting)
                    Spacer()
                    Button {
                        Task { await exportAuthorizedKeys() }
                    } label: {
                        Label("导出 authorized_keys", systemImage: "key.horizontal")
                    }
                }
            }
        }
    }

    private func summaryCard(_ summary: BackupImportSummary) -> some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Label("导入结果", systemImage: "checkmark.seal")
                    .font(.headline)
                HStack(spacing: 22) {
                    metric("\(summary.imported)", "已导入")
                    metric("\(summary.skipped)", "已跳过")
                    metric("\(summary.needsReenrollment)", "需重新登记")
                    metric("\(summary.failures.count)", "失败")
                }
                ForEach(summary.failures, id: \.self) { failure in
                    Text(failure).font(.caption).foregroundStyle(.red)
                }
            }
        }
    }

    private func metric(_ value: String, _ label: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.title3.weight(.semibold))
            Text(L10n.t(label)).font(.caption).foregroundStyle(.secondary)
        }
    }

    private var passphraseHint: String {
        if passphrase.isEmpty { return L10n.t("建议使用至少 16 个字符的随机口令。") }
        if passphrase.count < 10 { return L10n.t("口令太短。") }
        return passphrase == confirmPassphrase ? L10n.t("口令一致。") : L10n.t("两次输入不一致。")
    }

    private var migrationCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                Label("迁移检查清单", systemImage: "arrow.left.arrow.right")
                    .font(.headline)
                checklist(1, "导出加密备份，并把文件和口令分开保存。")
                checklist(2, "在新 Mac 安装 Clavis，导入备份并确认密钥指纹。")
                checklist(3, "Secure Enclave 密钥需要在新 Mac 重新生成；把新公钥更新到服务器。")
                checklist(4, "YubiKey PIV 密钥只需插入同一张卡；在服务器上保留原公钥即可。")
                checklist(5, "在旧 Mac 上删除密钥、备份文件和 shell 配置中的 SSH_AUTH_SOCK。")
                Divider()
                Text("Clavis 不会把备份上传到网络。应用没有网络权限，备份只写入你选择的文件。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func checklist(_ number: Int, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(number)")
                .font(.caption.weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 19, height: 19)
                .background(Color.accentColor, in: Circle())
            Text(L10n.t(text))
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private var importSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("输入备份口令", systemImage: "lock.doc")
                .font(.title3.weight(.semibold))
            Text("备份文件已选中。口令只用于本次解密，不会保存。")
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField("备份口令", text: $importPassphrase)
                .textFieldStyle(.roundedBorder)
                .onSubmit { Task { await importBackup() } }
            if let importError {
                Label(importError, systemImage: "xmark.octagon.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            HStack {
                Button("取消") {
                    showImportSheet = false
                    importData = nil
                }
                Spacer()
                Button {
                    Task { await importBackup() }
                } label: {
                    if isImporting {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("解密并导入")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isImporting || importPassphrase.count < 10)
            }
        }
        .padding(22)
        .frame(width: 440)
    }

    private func exportBackup() async {
        isExporting = true
        defer { isExporting = false }
        do {
            try await model.exportBackup(passphrase: passphrase)
            passphrase = ""
            confirmPassphrase = ""
            model.report(L10n.t("备份已导出"), L10n.t("请把备份文件和口令分开保存。"))
        } catch {
            model.report(L10n.t("导出失败"), error.localizedDescription)
        }
    }

    private func importBackup() async {
        guard let data = importData else { return }
        isImporting = true
        importError = nil
        defer { isImporting = false }
        do {
            let result = try await model.importBackup(data: data, passphrase: importPassphrase)
            summary = result
            showImportSheet = false
            importData = nil
            importPassphrase = ""
        } catch {
            importError = error.localizedDescription
        }
    }

    private func exportAuthorizedKeys() async {
        do {
            try await model.exportAuthorizedKeys()
        } catch {
            model.report(L10n.t("导出失败"), error.localizedDescription)
        }
    }
}
