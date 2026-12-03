#if os(macOS)
import PacketCore
import SwiftUI

/// Interactive Packet Flow & Sequence Diagram rendered with SwiftUI `Canvas` + clickable packet rows,
/// showing endpoints/hops as swimlanes, directional arrows, RTT badges, and live TCP State Machine status.
struct FlowSequenceView: View {
    @Bindable var vm: WorkspaceViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Packet Flow Visualizer", systemImage: "arrow.left.arrow.right.circle.fill")
                    .font(.headline)
                Spacer()
                if vm.selectedPacketDiffPair != nil {
                    Button {
                        vm.showDiffSheet = true
                    } label: {
                        Label("Diff Req ↔ Resp", systemImage: "arrow.triangle.2.circlepath")
                            .font(.caption)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
            }

            // Live TCP State Badges
            if !vm.correlator.tcpStates.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(vm.correlator.tcpStates.sorted(by: { $0.key < $1.key }), id: \.key) { tuple, state in
                            HStack(spacing: 4) {
                                Text("TCP")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(LayerKind.transport.accentColor)
                                Text(state.rawValue)
                                    .font(.caption2.monospaced().weight(.semibold))
                                Text("(\(tuple))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(LayerKind.transport.accentColor.opacity(0.14), in: Capsule())
                        }
                    }
                }
            }

            if vm.correlator.events.isEmpty {
                ContentUnavailableView(
                    "No Packet Flow Yet",
                    systemImage: "point.topleft.down.to.point.bottomright.curvepath",
                    description: Text("Send a crafted packet (⌘↩) to watch requests, router hops, and server responses animate here.")
                )
            } else {
                let nodes = vm.correlator.nodes
                // Swimlane Node Headers
                HStack(spacing: 0) {
                    ForEach(nodes, id: \.self) { node in
                        Text(node)
                            .font(.caption2.monospaced().weight(.semibold))
                            .lineLimit(1)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 3)
                            .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
                            .frame(maxWidth: .infinity)
                    }
                }

                // Scrollable Interactive Sequence Ladder
                ScrollView {
                    let rowHeight: CGFloat = 48
                    let totalHeight = max(120, CGFloat(vm.correlator.events.count) * rowHeight + 16)

                    ZStack(alignment: .topLeading) {
                        // Background Swimlane Lifelines & Vector Arrows
                        Canvas { ctx, size in
                            let laneCount = max(1, nodes.count)
                            let laneWidth = size.width / CGFloat(laneCount)

                            // Vertical lifelines
                            for i in 0..<laneCount {
                                let x = laneWidth * (CGFloat(i) + 0.5)
                                var line = Path()
                                line.move(to: CGPoint(x: x, y: 0))
                                line.addLine(to: CGPoint(x: x, y: size.height))
                                ctx.stroke(
                                    line,
                                    with: .color(.secondary.opacity(0.28)),
                                    style: StrokeStyle(lineWidth: 1, dash: [4, 4])
                                )
                            }

                            // Packet arrows
                            for (idx, ev) in vm.correlator.events.enumerated() {
                                let fromIdx = nodes.firstIndex(of: ev.fromNode) ?? 0
                                let toIdx = nodes.firstIndex(of: ev.toNode) ?? min(1, laneCount - 1)
                                let x1 = laneWidth * (CGFloat(fromIdx) + 0.5)
                                let x2 = laneWidth * (CGFloat(toIdx) + 0.5)
                                let y = CGFloat(idx) * rowHeight + 28
                                let color = ev.severity.color

                                if fromIdx == toIdx {
                                    // Self-loop (e.g., loopback)
                                    var loop = Path()
                                    loop.addArc(center: CGPoint(x: x1 + 14, y: y), radius: 10, startAngle: .degrees(160), endAngle: .degrees(200), clockwise: true)
                                    ctx.stroke(loop, with: .color(color), lineWidth: 2)
                                } else {
                                    var arrow = Path()
                                    arrow.move(to: CGPoint(x: x1, y: y))
                                    arrow.addLine(to: CGPoint(x: x2, y: y))
                                    ctx.stroke(arrow, with: .color(color), lineWidth: vm.selectedPacketID == ev.packetID ? 3 : 1.8)

                                    // Arrowhead
                                    let dir: CGFloat = x2 > x1 ? 1 : -1
                                    var head = Path()
                                    head.move(to: CGPoint(x: x2, y: y))
                                    head.addLine(to: CGPoint(x: x2 - dir * 8, y: y - 4.5))
                                    head.addLine(to: CGPoint(x: x2 - dir * 8, y: y + 4.5))
                                    head.closeSubpath()
                                    ctx.fill(head, with: .color(color))
                                }
                            }
                        }
                        .frame(height: totalHeight)

                        // Interactive Clickable Labels aligned with each arrow
                        VStack(spacing: 0) {
                            ForEach(vm.correlator.events) { ev in
                                Button {
                                    vm.selectedPacketID = ev.packetID
                                } label: {
                                    HStack(spacing: 6) {
                                        Text(ev.label)
                                            .font(.caption2.monospaced().weight(.semibold))
                                            .foregroundStyle(ev.severity.color)
                                            .lineLimit(1)
                                        if let rtt = ev.rttMilliseconds {
                                            Text(String(format: "%.1f ms", rtt))
                                                .font(.system(size: 9, design: .monospaced))
                                                .padding(.horizontal, 4)
                                                .padding(.vertical, 1)
                                                .background(Color.green.opacity(0.18), in: Capsule())
                                        }
                                    }
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(
                                        vm.selectedPacketID == ev.packetID
                                            ? Color.accentColor.opacity(0.22)
                                            : Color(nsColor: .windowBackgroundColor).opacity(0.85),
                                        in: RoundedRectangle(cornerRadius: 4)
                                    )
                                    .frame(maxWidth: .infinity, alignment: .center)
                                }
                                .buttonStyle(.plain)
                                .frame(height: rowHeight, alignment: .top)
                                .padding(.top, 2)
                            }
                        }
                    }
                }
            }
        }
        .padding(10)
    }
}

/// Side-by-side educational Request vs. Response Diff Sheet.
struct PacketDiffSheet: View {
    let request: DissectedPacket
    let response: DissectedPacket
    let rows: [PacketDiffEntry]
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Request ↔ Response Diff", systemImage: "arrow.triangle.2.circlepath.circle.fill")
                    .font(.title3.weight(.semibold))
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.escape)
            }

            Text("Comparing outbound \(request.highestProtocolName) probe against correlated \(response.highestProtocolName) reply.")
                .font(.caption)
                .foregroundStyle(.secondary)

            List(rows) { row in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(row.layer)
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.15), in: Capsule())
                        Text(row.field)
                            .font(.subheadline.weight(.semibold))
                    }
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("TX Request").font(.caption2).foregroundStyle(.secondary)
                            Text(row.requestValue).font(.caption.monospaced()).foregroundStyle(.blue)
                        }
                        Image(systemName: "arrow.right").foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 1) {
                            Text("RX Response").font(.caption2).foregroundStyle(.secondary)
                            Text(row.responseValue).font(.caption.monospaced()).foregroundStyle(.green)
                        }
                    }
                    Text(row.insight)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }
        }
        .padding(16)
        .frame(width: 640, height: 440)
    }
}
#endif
