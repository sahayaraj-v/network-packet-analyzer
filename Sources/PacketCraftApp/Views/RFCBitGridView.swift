#if os(macOS)
import PacketCore
import SwiftUI

/// Visualizes the active packet as:
/// 1. A proportional color-coded Encapsulation Bar ([Ethernet 14B] [IPv4 20B] [TCP 32B] [Payload])
/// 2. An interactive 32-bit RFC Header Bit-Grid synced bidirectionally with the Hex/Binary Inspector & Field Guide.
struct RFCBitGridView: View {
    let packet: DissectedPacket
    @Binding var selectedFieldID: String?
    @Binding var hoveredByteIndex: Int?
    @State private var selectedLayerIndex: Int = 0

    private var activeLayer: DissectedLayer? {
        guard !packet.layers.isEmpty else { return nil }
        let idx = min(max(0, selectedLayerIndex), packet.layers.count - 1)
        return packet.layers[idx]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            // 1. Proportional Encapsulation Bar
            HStack(spacing: 6) {
                Label("Packet Anatomy", systemImage: "rectangle.split.3x1.fill")
                    .font(.caption.weight(.semibold))
                Spacer()
                Text("\(packet.rawData.count) bytes total · \(packet.layers.count) layers")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            encapsulationBar

            // 2. Interactive 32-bit RFC Header Grid for Selected Layer
            if let layer = activeLayer {
                HStack(spacing: 8) {
                    Text("\(layer.name) — 32-bit RFC Layout")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(layer.kind.accentColor)
                    Text(layer.summary)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    checksumBadge(layer.checksumStatus)
                }

                // 0..31 Bit Ruler
                HStack(spacing: 0) {
                    ForEach([0, 8, 16, 24, 31], id: \.self) { bit in
                        Text("\(bit)")
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundStyle(.secondary)
                        if bit != 31 { Spacer() }
                    }
                }
                .padding(.horizontal, 2)

                ScrollView {
                    VStack(spacing: 4) {
                        ForEach(Array(layer.rfcRows.enumerated()), id: \.offset) { _, rowFields in
                            GeometryReader { geo in
                                HStack(spacing: 2) {
                                    ForEach(rowFields) { field in
                                        let widthFraction = min(1.0, max(0.06, Double(min(field.bitLength, 32)) / 32.0))
                                        let isSelected = selectedFieldID == field.id
                                            || (hoveredByteIndex.map { field.frameByteRange.contains($0) } ?? false)

                                        Button {
                                            selectedFieldID = field.id
                                        } label: {
                                            VStack(spacing: 1) {
                                                Text(field.shortLabel)
                                                    .font(.system(size: 10, weight: .semibold))
                                                    .lineLimit(1)
                                                Text(field.displayValue)
                                                    .font(.system(size: 9, design: .monospaced))
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                                            .padding(.horizontal, 3)
                                            .background(
                                                field.warning != nil
                                                    ? Color.red.opacity(isSelected ? 0.35 : 0.16)
                                                    : layer.kind.accentColor.opacity(isSelected ? 0.32 : 0.12),
                                                in: RoundedRectangle(cornerRadius: 4)
                                            )
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 4)
                                                    .stroke(
                                                        isSelected ? layer.kind.accentColor : layer.kind.accentColor.opacity(0.35),
                                                        lineWidth: isSelected ? 1.8 : 0.8
                                                    )
                                            )
                                        }
                                        .buttonStyle(.plain)
                                        .frame(width: max(36, (geo.size.width - CGFloat(rowFields.count - 1) * 2) * widthFraction))
                                        .onHover { hovering in
                                            hoveredByteIndex = hovering ? field.frameByteRange.lowerBound : nil
                                        }
                                    }
                                }
                            }
                            .frame(height: 36)
                        }
                    }
                }
            }
        }
        .padding(10)
        .onChange(of: packet.id) { _, _ in
            // Auto-focus highest protocol header (usually L3/L4) when switching packets
            selectedLayerIndex = max(0, packet.layers.count - 1)
        }
    }

    private var encapsulationBar: some View {
        let total = max(1, packet.rawData.count)
        return GeometryReader { geo in
            HStack(spacing: 3) {
                ForEach(Array(packet.layers.enumerated()), id: \.element.id) { idx, layer in
                    let weight = max(0.10, Double(layer.byteLength) / Double(total))
                    let isSelected = idx == min(selectedLayerIndex, packet.layers.count - 1)
                    Button {
                        selectedLayerIndex = idx
                        selectedFieldID = layer.fields.first?.id
                    } label: {
                        HStack(spacing: 4) {
                            Text(layer.name)
                                .font(.caption2.weight(.semibold))
                                .lineLimit(1)
                            Text("\(layer.byteLength)B")
                                .font(.caption2.monospacedDigit())
                                .opacity(0.85)
                        }
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .padding(.horizontal, 6)
                        .background(
                            layer.kind.accentColor.opacity(isSelected ? 1.0 : 0.65),
                            in: RoundedRectangle(cornerRadius: 5)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5)
                                .stroke(Color.white.opacity(isSelected ? 0.9 : 0), lineWidth: 1.5)
                        )
                    }
                    .buttonStyle(.plain)
                    .frame(minWidth: 68, maxWidth: geo.size.width * weight)
                }
            }
        }
        .frame(height: 26)
    }

    @ViewBuilder
    private func checksumBadge(_ status: ChecksumStatus) -> some View {
        switch status {
        case .notApplicable:
            EmptyView()
        case .valid(let val):
            Text(String(format: "CS OK (0x%04x)", val))
                .font(.caption2.monospaced())
                .foregroundStyle(.green)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Color.green.opacity(0.14), in: Capsule())
        case .disabledZero:
            Text("CS 0x0000 (Off)")
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Color.secondary.opacity(0.14), in: Capsule())
        case let .invalid(actual, expected):
            Text(String(format: "BAD CS 0x%04x ≠ 0x%04x", actual, expected))
                .font(.caption2.monospaced().weight(.bold))
                .foregroundStyle(.red)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Color.red.opacity(0.16), in: Capsule())
        }
    }
}
#endif
