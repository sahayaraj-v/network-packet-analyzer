#if os(macOS)
import PacketCore
import SwiftUI

/// Left sidebar containing categorized L2/L3/L4 Recipes and the active Session Timeline.
struct SidebarView: View {
    @Bindable var vm: WorkspaceViewModel

    var body: some View {
        List {
            ForEach(PacketRecipe.Category.allCases, id: \.self) { category in
                let items = RecipeLibrary.all.filter { $0.category == category }
                if !items.isEmpty {
                    Section(category.rawValue) {
                        ForEach(items) { recipe in
                            Button {
                                vm.loadRecipe(recipe)
                            } label: {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack {
                                        Text(recipe.title)
                                            .font(.subheadline.weight(vm.activeRecipeID == recipe.id ? .semibold : .regular))
                                            .foregroundStyle(.primary)
                                        Spacer()
                                    }
                                    Text(recipe.summary)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                }
                                .padding(.vertical, 2)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(
                                vm.activeRecipeID == recipe.id
                                    ? Color.accentColor.opacity(0.14)
                                    : Color.clear
                            )
                        }
                    }
                }
            }

            Section("Session Timeline (\(vm.correlator.packets.count))") {
                if vm.correlator.packets.isEmpty {
                    Text("Click Send Frame (⌘↩) to craft & trace packets.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(vm.correlator.packets.enumerated()), id: \.element.id) { idx, pkt in
                        Button {
                            vm.selectedPacketID = pkt.id
                            vm.selectedFieldID = pkt.allFields.first?.id
                        } label: {
                            HStack(spacing: 6) {
                                Text("#\(idx + 1)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                Image(systemName: pkt.direction == .outbound ? "arrow.up.right.circle.fill" : "arrow.down.left.circle.fill")
                                    .foregroundStyle(pkt.hasChecksumError ? .red : (pkt.direction == .outbound ? .blue : .green))
                                    .font(.caption)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(pkt.highestProtocolName)
                                        .font(.caption.weight(.semibold))
                                    Text(pkt.shortSummary)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            .padding(.vertical, 2)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .listRowBackground(
                            vm.selectedPacketID == pkt.id ? Color.accentColor.opacity(0.18) : Color.clear
                        )
                        .contextMenu {
                            Button("Open in Crafter") {
                                vm.openInCrafter(pkt)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom) {
            HStack(spacing: 8) {
                Button {
                    vm.importPCAPNG()
                } label: {
                    Label("Import", systemImage: "square.and.arrow.down")
                        .font(.caption)
                }
                .buttonStyle(.bordered)

                Button {
                    vm.exportPCAPNG()
                } label: {
                    Label(".pcapng", systemImage: "square.and.arrow.up")
                        .font(.caption)
                }
                .buttonStyle(.bordered)

                Spacer()

                Button {
                    vm.clearSession()
                } label: {
                    Image(systemName: "trash")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Clear Session (⌘K)")
            }
            .padding(8)
            .background(.bar)
        }
    }
}
#endif
