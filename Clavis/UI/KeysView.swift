import SwiftUI

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var selectedID: UUID?
    @State private var search = ""
    @State private var showAddKey = false

    private var filteredKeys: [KeyRecord] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return model.keys }
        return model.keys.filter {
            $0.name.lowercased().contains(query)
                || $0.comment.lowercased().contains(query)
                || $0.fingerprint.lowercased().contains(query)
        }
    }

    private var selectedRecord: KeyRecord? {
        model.keys.first { $0.id == selectedID }
    }

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text("密钥")
                        .font(.title3.weight(.semibold))
                    Text("\(model.keys.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        showAddKey = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .buttonStyle(.borderless)
                    .help("添加密钥")
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                TextField("搜索名称、注释或指纹", text: $search)
                    .textFieldStyle(.roundedBorder)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 10)

                Divider()

                if filteredKeys.isEmpty {
                    EmptyHint(
                        icon: "key.horizontal",
                        title: model.keys.isEmpty ? "还没有密钥" : "没有匹配的密钥",
                        message: model.keys.isEmpty
                            ? "添加 Secure Enclave、Ed25519 或 YubiKey PIV 密钥，然后让 Clavis 代替 ssh-agent。"
                            : "换个关键词试试。"
                    )
                } else {
                    List(selection: $selectedID) {
                        ForEach(filteredKeys) { record in
                            keyRow(record)
                                .tag(record.id)
                        }
                    }
                    .listStyle(.inset)
                }
            }
            .frame(minWidth: 290, idealWidth: 320, maxWidth: 390)

            Group {
                if let selectedRecord {
                    KeyDetailView(record: selectedRecord)
                        .id(selectedRecord.id)
                } else {
                    EmptyHint(
                        icon: "cursorarrow.click.2",
                        title: "选择一个密钥",
                        message: "查看公钥、访问策略和迁移信息。"
                    )
                }
            }
            .frame(minWidth: 440)
        }
        .sheet(isPresented: $showAddKey) {
            AddKeySheet()
        }
        .onAppear {
            if selectedID == nil { selectedID = model.keys.first?.id }
        }
        .onChange(of: model.keys) { _, keys in
            if selectedID == nil || !keys.contains(where: { $0.id == selectedID }) {
                selectedID = keys.first?.id
            }
        }
    }

    private func keyRow(_ record: KeyRecord) -> some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(badgeColor(record.kind).opacity(0.12))
                    .frame(width: 34, height: 34)
                Image(systemName: badgeIcon(record.kind))
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(badgeColor(record.kind))
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(record.name)
                        .font(.body.weight(.medium))
                        .lineLimit(1)
                    if record.needsReenrollment {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                    if !record.isListedInAgent || record.accessPolicy == .deny {
                        Image(systemName: "eye.slash")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Text(record.fingerprint)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 4)
            if record.kind.isHardwareBound {
                Image(systemName: "lock.fill")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 3)
    }

    private func badgeIcon(_ kind: KeyKind) -> String {
        switch kind {
        case .secureEnclaveP256: "cpu"
        case .softwareEd25519, .softwareP256: "key.horizontal"
        case .yubikeyPIV: "creditcard"
        }
    }

    private func badgeColor(_ kind: KeyKind) -> Color {
        switch kind {
        case .secureEnclaveP256: .teal
        case .softwareEd25519, .softwareP256: .blue
        case .yubikeyPIV: .purple
        }
    }
}
