#if os(macOS)
import PacketCore
import SwiftUI

/// Synchronized Hex + Binary + ASCII wire inspector color-coded by OSI layer.
/// Clicking or hovering any byte selects its owning RFC field in the Bit-Grid and Field Explainer.
struct HexBinaryInspectorView: View {
    let packet: DissectedPacket
    @Binding var selectedFieldID: String?
    @Binding var hoveredByteIndex: Int?
    @State private var showBinaryBits: Bool = false

    private var activeByteRange: Range<Int>? {
        if let id = selectedFieldID, let f = packet.allFields.first(where: { $0.id == id }) {
            return f.frameByteRange
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("Wire Bytes Inspector", systemImage: "number.square.fill")
                    .font(.caption.weight(.semibold))
                Spacer()
                if let range = activeByteRange {
                    Text("Selected bytes: \(range.lowerBound)..<\(range.upperBound) (\(range.count)B)")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Toggle("Show Binary", isOn: $showBinaryBits)
                    .toggleStyle(.checkbox)
                    .font(.caption2)
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    let bytes = Array(packet.rawData)
                    let rowCount = (bytes.count + 15) / 16
                    ForEach(0..<rowCount, id: \.self) { row in
                        let start = row * 16
                        let end = min(bytes.count, start + 16)
                        HStack(spacing: 4) {
                            Text(String(format: "%04x:", start))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 44, alignment: .leading)

                            HStack(spacing: 3) {
                                ForEach(start..<end, id: \.self) { idx in
                                    let b = bytes[idx]
                                    let layerColor = packet.layer(atByteIndex: idx)?.kind.accentColor ?? .secondary
                                    let isSelected = activeByteRange?.contains(idx) ?? false
                                    let isHovered = hoveredByteIndex == idx

                                    Text(showBinaryBits ? binaryString(b) : String(format: "%02x", b))
                                        .font(.system(size: showBinaryBits ? 9 : 11, design: .monospaced))
                                        .padding(.horizontal, 2)
                                        .padding(.vertical, 1)
                                        .background(
                                            isSelected
                                                ? layerColor.opacity(0.45)
                                                : (isHovered ? layerColor.opacity(0.28) : layerColor.opacity(0.10)),
                                            in: RoundedRectangle(cornerRadius: 3)
                                        )
                                        .foregroundStyle(isSelected ? .primary : layerColor)
                                        .onTapGesture {
                                            if let f = packet.field(atByteIndex: idx) {
                                                selectedFieldID = f.id
                                            }
                                        }
                                        .onHover { hovering in
                                            hoveredByteIndex = hovering ? idx : nil
                                        }
                                }
                            }

                            Spacer(minLength: 8)

                            if !showBinaryBits {
                                let ascii = (start..<end).map { idx -> String in
                                    let b = bytes[idx]
                                    return (0x20...0x7E).contains(b) ? String(UnicodeScalar(b)) : "."
                                }.joined()
                                Text("|\(ascii)|")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .padding(.vertical, 2)
            }
        }
        .padding(10)
        .background(Color(nsColor: .textBackgroundColor))
    }

    private func binaryString(_ byte: UInt8) -> String {
        let s = String(byte, radix: 2)
        return String(repeating: "0", count: max(0, 8 - s.count)) + s
    }
}
#endif
