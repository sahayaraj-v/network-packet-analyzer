#if os(macOS)
import BPFEngine
import PacketCore
import SwiftUI

/// Native macOS 14 3-pane workspace:
/// - Left Sidebar: L2/L3/L4 Recipes + Session Timeline
/// - Center Workspace: Craft Mode (Layer Stack Builder + RFC Bit-Grid + Hex Inspector) OR Passive Sniff Table
/// - Right Inspector: Live Flow Sequence Diagram + Request/Response Diff + Plain-English RFC Field Guide
struct MainWorkspaceView: View {
    @Bindable var vm: WorkspaceViewModel

    var body: some View {
        NavigationSplitView {
            SidebarView(vm: vm)
                .navigationSplitViewColumnWidth(min: 230, ideal: 260, max: 320)
        } detail: {
            HSplitView {
                // Center Pane: Builder / Sniff + Packet Anatomy + Hex
                VStack(spacing: 0) {
                    if let err = vm.errorBanner {
                        bannerBar(text: err, color: .red, icon: "exclamationmark.triangle.fill") {
                            vm.errorBanner = nil
                        }
                    } else if let ifaceWarn = vm.selectedInterface?.l2WarningNote, vm.transportMode == .liveInterface {
                        bannerBar(text: ifaceWarn, color: .orange, icon: "wifi.exclamationmark", dismiss: nil)
                    }

                    if vm.workspaceMode == .craft {
                        VSplitView {
                            LayerStackBuilderView(vm: vm)
                                .frame(minHeight: 230)

                            VStack(spacing: 0) {
                                RFCBitGridView(
                                    packet: vm.inspectedPacket,
                                    selectedFieldID: $vm.selectedFieldID,
                                    hoveredByteIndex: $vm.hoveredByteIndex
                                )
                                .frame(minHeight: 190)

                                Divider()

                                HexBinaryInspectorView(
                                    packet: vm.inspectedPacket,
                                    selectedFieldID: $vm.selectedFieldID,
                                    hoveredByteIndex: $vm.hoveredByteIndex
                                )
                                .frame(minHeight: 140)
                            }
                        }
                    } else {
                        VSplitView {
                            PassiveCaptureTableView(vm: vm)
                                .frame(minHeight: 260)

                            VStack(spacing: 0) {
                                RFCBitGridView(
                                    packet: vm.inspectedPacket,
                                    selectedFieldID: $vm.selectedFieldID,
                                    hoveredByteIndex: $vm.hoveredByteIndex
                                )
                                .frame(minHeight: 180)
                                Divider()
                                HexBinaryInspectorView(
                                    packet: vm.inspectedPacket,
                                    selectedFieldID: $vm.selectedFieldID,
                                    hoveredByteIndex: $vm.hoveredByteIndex
                                )
                                .frame(minHeight: 130)
                            }
                        }
                    }

                    statusFooter
                }
                .frame(minWidth: 560)

                // Right Pane: Flow Visualizer + RFC Field Explainer
                VSplitView {
                    FlowSequenceView(vm: vm)
                        .frame(minHeight: 280)

                    FieldExplainerPanel(vm: vm)
                        .frame(minHeight: 200)
                }
                .frame(minWidth: 320, idealWidth: 380, maxWidth: 520)
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                Picker("Mode", selection: $vm.workspaceMode) {
                    ForEach(WorkspaceMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 220)
            }

            ToolbarItemGroup(placement: .principal) {
                Picker("Transport", selection: $vm.transportMode) {
                    ForEach(TransportMode.allCases) { t in
                        Text(t.rawValue).tag(t)
                    }
                }
                .pickerStyle(.menu)
                .frame(width: 165)

                if vm.transportMode == .liveInterface {
                    Picker("Interface", selection: $vm.selectedInterfaceName) {
                        ForEach(vm.interfaces) { iface in
                            Text("\(iface.name) (\(iface.mediaKind.rawValue))").tag(iface.name)
                        }
                    }
                    .frame(width: 170)

                    Toggle(isOn: $vm.rstGuardEnabled) {
                        Label("RST Guard", systemImage: "shield.lefthalf.filled")
                    }
                    .toggleStyle(.button)
                    .help("Uses a temporary macOS pf anchor to suppress kernel-generated TCP RSTs during manual TCP handshakes.")
                }
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    vm.showHelperSetupSheet = true
                } label: {
                    Label(
                        vm.privilegeStatus.badgeTitle,
                        systemImage: vm.privilegeStatus.canUseLiveBPF ? "checkmark.shield.fill" : "lock.shield"
                    )
                }
                .tint(vm.privilegeStatus.canUseLiveBPF ? .green : .secondary)

                if vm.workspaceMode == .sniff || vm.transportMode == .liveInterface {
                    Button {
                        vm.toggleCapture()
                    } label: {
                        Label(
                            vm.isCapturing ? "Stop Sniff" : "Sniff",
                            systemImage: vm.isCapturing ? "stop.circle.fill" : "waveform.path.ecg"
                        )
                    }
                    .tint(vm.isCapturing ? .red : .accentColor)
                }

                if vm.workspaceMode == .craft {
                    Button {
                        vm.sendCraftedPacket()
                    } label: {
                        Label("Send Frame", systemImage: "paperplane.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.return, modifiers: .command)
                }
            }
        }
        .sheet(isPresented: $vm.showHelperSetupSheet) {
            HelperSetupSheet(vm: vm)
        }
        .sheet(isPresented: $vm.showDiffSheet) {
            if let pair = vm.selectedPacketDiffPair {
                PacketDiffSheet(request: pair.request, response: pair.response, rows: pair.rows)
            }
        }
    }

    private func bannerBar(text: String, color: Color, icon: String, dismiss: (() -> Void)?) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(color)
            Text(text)
                .font(.caption)
                .lineLimit(2)
            Spacer()
            if let dismiss {
                Button("Dismiss", action: dismiss)
                    .buttonStyle(.borderless)
                    .font(.caption)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(color.opacity(0.12))
    }

    private var statusFooter: some View {
        HStack(spacing: 12) {
            Circle()
                .fill(vm.isCapturing ? Color.red : (vm.transportMode == .virtualWire ? Color.green : Color.blue))
                .frame(width: 7, height: 7)
            Text(vm.statusBanner ?? "Ready — \(vm.inspectedPacket.rawData.count) bytes in active frame")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
            Text("Frames: \(vm.correlator.packets.count) flow / \(vm.passivePackets.count) sniffed")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(.bar)
    }
}
#endif
