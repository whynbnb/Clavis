import SwiftUI

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.locale) private var locale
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
        let _ = locale
        HSplitView {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text(L10n.t("密钥"))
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
                        title: model.keys.isEmpty ? L10n.t("还没有密钥") : L10n.t("没有匹配的密钥"),
                        message: model.keys.isEmpty
                            ? L10n.t("添加 ECDSA P-384、ML-DSA-44 或 YubiKey PIV 密钥，然后让 Clavis 代替 ssh-agent。")
                            : L10n.t("换个关键词试试。")
                    )
                } else {
                    // A plain List on macOS can leave stale row heights after
                    // inserting a key (the selected row overlaps its neighbour
                    // until the next click). A LazyVStack with explicit row
                    // backgrounds keeps layout deterministic.
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(filteredKeys) { record in
                                keyRow(record, isSelected: selectedID == record.id)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 5)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(
                                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                                            .fill(selectedID == record.id
                                                  ? Color.accentColor
                                                  : Color.clear)
                                    )
                                    .contentShape(Rectangle())
                                    .onTapGesture { selectedID = record.id }
                                    .accessibilityAddTraits(
                                        selectedID == record.id ? [.isButton, .isSelected] : .isButton
                                    )
                            }
                        }
                        .padding(6)
                    }
                    .background(Color(nsColor: .controlBackgroundColor))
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
                        title: L10n.t("选择一个密钥"),
                        message: L10n.t("查看公钥、访问策略和迁移信息。")
                    )
                }
            }
            .frame(minWidth: 440)
        }
        .sheet(isPresented: $showAddKey) {
            AddKeySheet()
                .environment(\.locale, locale)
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

    private func keyRow(_ record: KeyRecord, isSelected: Bool) -> some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(isSelected
                          ? Color.white.opacity(0.18)
                          : badgeColor(record.kind).opacity(0.12))
                    .frame(width: 34, height: 34)
                Image(systemName: badgeIcon(record.kind))
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(isSelected ? Color.white : badgeColor(record.kind))
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(record.name)
                        .font(.body.weight(.medium))
                        .foregroundStyle(isSelected ? Color.white : .primary)
                        .lineLimit(1)
                    if record.migrationAdvice.level == .recommended {
                        Text(L10n.t("建议迁移"))
                            .font(.system(size: 9, weight: .semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .foregroundStyle(isSelected ? Color.white : Color.orange)
                            .background(
                                (isSelected ? Color.white.opacity(0.18) : Color.orange.opacity(0.14)),
                                in: Capsule()
                            )
                    }
                    if record.needsReenrollment {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(isSelected ? Color.white.opacity(0.8) : .orange)
                    }
                    if !record.isListedInAgent || record.accessPolicy == .deny {
                        Image(systemName: "eye.slash")
                            .font(.caption2)
                            .foregroundStyle(isSelected ? Color.white.opacity(0.8) : .secondary)
                    }
                }
                Text(record.fingerprint)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(isSelected ? Color.white.opacity(0.8) : .secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: 4)
            if record.kind.isHardwareBound {
                Image(systemName: "lock.fill")
                    .font(.caption2)
                    .foregroundStyle(isSelected ? Color.white.opacity(0.7) : Color.secondary.opacity(0.6))
            }
        }
        .padding(.vertical, 3)
    }

    private func badgeIcon(_ kind: KeyKind) -> String {
        switch kind {
        case .secureEnclaveP256: "cpu"
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA:
            "key.horizontal"
        case .softwareMLDSA44Ed25519:
            "atom"
        case .yubikeyPIV: "creditcard"
        }
    }

    private func badgeColor(_ kind: KeyKind) -> Color {
        switch kind {
        case .secureEnclaveP256: .teal
        case .softwareEd25519, .softwareP256, .softwareP384, .softwareP521, .softwareRSA:
            .blue
        case .softwareMLDSA44Ed25519:
            .indigo
        case .yubikeyPIV: .purple
        }
    }
}
