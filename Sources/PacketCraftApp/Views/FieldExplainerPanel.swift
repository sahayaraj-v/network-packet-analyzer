#if os(macOS)
import PacketCore
import SwiftUI

/// Right-bottom inspector panel displaying plain-English RFC documentation for the selected header field,
/// security anomaly warnings, and 1-click CLI export actions (Scapy / tcpdump / Mutate).
struct FieldExplainerPanel: View {
    @Bindable var vm: WorkspaceViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label("RFC Field Inspector", systemImage: "book.closed.fill")
                        .font(.headline)
                    Spacer()
                    if let field = vm.selectedField {
                        Text(field.rfcReference)
                            .font(.caption2.monospaced())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(field.layerKind.accentColor.opacity(0.16), in: Capsule())
                    }
                }

                if let field = vm.selectedField {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("\(field.layerName) · \(field.name)")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(field.layerKind.accentColor)
                            Spacer()
                            Text("Bits \(field.headerBitOffset)..<\(field.headerBitOffset + field.bitLength) (\(field.bitLength)b)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }

                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Decoded").font(.caption2).foregroundStyle(.secondary)
                                Text(field.displayValue).font(.caption.monospaced().weight(.medium))
                            }
                            Divider().frame(height: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Wire Hex").font(.caption2).foregroundStyle(.secondary)
                                Text(field.hexValue).font(.caption.monospaced())
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 6))

                        Text(field.summary)
                            .font(.caption)
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)

                        if let warn = field.warning {
                            HStack(alignment: .top, spacing: 6) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                                Text(warn)
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                            .padding(8)
                            .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }

                // Active Packet Warnings
                let warnings = vm.inspectedPacket.allWarnings
                if !warnings.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Security & Protocol Diagnostics")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(warnings, id: \.self) { w in
                            HStack(alignment: .top, spacing: 5) {
                                Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                                Text(w)
                                    .font(.caption2)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .padding(8)
                    .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
                }

                Divider()

                // Developer Workflow Actions
                VStack(alignment: .leading, spacing: 6) {
                    Text("Developer Interop & Replay")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    HStack(spacing: 8) {
                        Button {
                            vm.copyScapyToClipboard()
                        } label: {
                            Label("Copy Scapy", systemImage: "doc.on.clipboard")
                                .font(.caption)
                        }
                        .buttonStyle(.bordered)

                        Button {
                            vm.copyTcpdumpToClipboard()
                        } label: {
                            Label("Copy tcpdump", systemImage: "terminal")
                                .font(.caption)
                        }
                        .buttonStyle(.bordered)

                        if vm.selectedPacketID != nil {
                            Button {
                                vm.openInCrafter(vm.inspectedPacket)
                            } label: {
                                Label("Mutate", systemImage: "wand.and.stars")
                                    .font(.caption)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                }
            }
            .padding(10)
        }
    }
}
#endif
