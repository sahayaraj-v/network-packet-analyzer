#if os(macOS)
import AppKit
import BPFEngine
import Foundation
import Observation
import PacketCore
import UniformTypeIdentifiers

/// Workspace operational mode.
enum WorkspaceMode: String, CaseIterable, Identifiable {
    case craft = "Craft & Probe"
    case sniff = "Passive Sniff"
    var id: String { rawValue }
}

/// Transport mode: Local Virtual L2 Wire (zero-risk offline lab) or Live macOS Interface via BPF.
enum TransportMode: String, CaseIterable, Identifiable {
    case virtualWire = "Virtual L2 Wire"
    case liveInterface = "Live Interface (BPF)"
    var id: String { rawValue }
}

/// Central macOS 14 `@Observable` state coordinating the Layer Stack Builder, RFC Bit-Grid,
/// Hex/Binary Inspector, Flow Sequence Diagram, Passive Capture, and BPF/XPC/VirtualWire transport.
@MainActor
@Observable
final class WorkspaceViewModel {
    // MARK: - Mode & Interface State
    var workspaceMode: WorkspaceMode = .craft
    var transportMode: TransportMode = .virtualWire
    var privilegeStatus: PrivilegeStatus = .sandboxOnly
    var interfaces: [NetworkInterfaceInfo] = []
    var selectedInterfaceName: String = "en0"
    var isCapturing: Bool = false
    var rstGuardEnabled: Bool = true
    var showHelperSetupSheet: Bool = false
    var showDiffSheet: Bool = false
    var statusBanner: String?
    var errorBanner: String?

    // MARK: - Active Packet Crafter State
    var activeRecipeID: String? = RecipeLibrary.all.first(where: { $0.id == "l4.tcp.syn" })?.id
    var packetStack: PacketStack = RecipeLibrary.all.first(where: { $0.id == "l4.tcp.syn" })!.stack
    var payloadTextMode: Bool = true
    var payloadInputString: String = ""

    // MARK: - Inspection & Bidirectional Selection State
    var selectedPacketID: UUID?
    var selectedFieldID: String?
    var hoveredByteIndex: Int?
    var passiveFilterText: String = ""
    var passiveProtocolFilter: String = "ALL"

    // MARK: - Session & Flow Data
    var correlator = FlowCorrelator()
    var passivePackets: [DissectedPacket] = []

    // MARK: - Services
    private let helperClient = HelperClient()
    private var directBPF: BPFDevice?
    private let virtualResponder = VirtualL2Responder()

    init() {
        refreshSystemState()
        setupCaptureCallbacks()
    }

    // MARK: - Derived Properties

    var selectedInterface: NetworkInterfaceInfo? {
        interfaces.first { $0.name == selectedInterfaceName }
    }

    /// Live preview dissection of the currently composed `PacketStack` (updates on every keystroke).
    var craftPreviewPacket: DissectedPacket {
        let raw = packetStack.encode()
        return PacketDissector.dissect(
            raw,
            linkType: packetStack.linkType,
            direction: .outbound,
            interfaceName: transportMode == .virtualWire ? "feth50" : selectedInterfaceName
        )
    }

    /// The packet currently displayed in the RFC Bit-Grid, Hex Inspector, and Field Explainer.
    var inspectedPacket: DissectedPacket {
        if let id = selectedPacketID {
            if let fromFlow = correlator.packets.first(where: { $0.id == id }) {
                return fromFlow
            }
            if let fromPassive = passivePackets.first(where: { $0.id == id }) {
                return fromPassive
            }
        }
        return craftPreviewPacket
    }

    var selectedField: PacketField? {
        guard let id = selectedFieldID else { return inspectedPacket.allFields.first }
        return inspectedPacket.allFields.first { $0.id == id }
    }

    var filteredPassivePackets: [DissectedPacket] {
        passivePackets.filter { pkt in
            if passiveProtocolFilter != "ALL" && pkt.highestProtocolName.uppercased() != passiveProtocolFilter {
                return false
            }
            guard !passiveFilterText.isEmpty else { return true }
            let q = passiveFilterText.lowercased()
            return pkt.sourceEndpoint.lowercased().contains(q)
                || pkt.destinationEndpoint.lowercased().contains(q)
                || pkt.highestProtocolName.lowercased().contains(q)
                || pkt.shortSummary.lowercased().contains(q)
        }
    }

    var selectedPacketDiffPair: (request: DissectedPacket, response: DissectedPacket, rows: [PacketDiffEntry])? {
        guard let currentID = selectedPacketID,
              let event = correlator.events.first(where: { $0.packetID == currentID }),
              let probeID = event.correlatedProbeID,
              let req = correlator.packets.first(where: { $0.id == probeID }),
              let resp = correlator.packets.first(where: { $0.id == currentID })
        else { return nil }
        return (req, resp, FlowCorrelator.diff(request: req, response: resp))
    }

    // MARK: - System & Privilege Lifecycle

    func refreshSystemState() {
        interfaces = InterfaceDiscovery.listInterfaces()
        if let preferred = interfaces.first(where: { $0.name == "en0" }) ?? interfaces.first {
            if !interfaces.contains(where: { $0.name == selectedInterfaceName }) {
                selectedInterfaceName = preferred.name
            }
        }
        privilegeStatus = helperClient.currentPrivilegeStatus()
    }

    func registerHelper() {
        do {
            try helperClient.registerHelperDaemon()
            privilegeStatus = helperClient.currentPrivilegeStatus()
            if privilegeStatus == .helperRequiresApproval {
                helperClient.openLoginItemsSettings()
            }
            errorBanner = nil
        } catch {
            errorBanner = "Helper registration failed: \(error.localizedDescription)"
        }
    }

    func openLoginItemsSettings() {
        helperClient.openLoginItemsSettings()
    }

    // MARK: - Crafting & Recipes

    func loadRecipe(_ recipe: PacketRecipe) {
        activeRecipeID = recipe.id
        packetStack = recipe.stack
        selectedPacketID = nil
        selectedFieldID = nil
        syncPayloadStringFromStack()
        statusBanner = "Loaded recipe: \(recipe.title)"
    }

    func openInCrafter(_ packet: DissectedPacket) {
        packetStack = packet.toEditablePacketStack(autoRecalculateChecksums: true)
        selectedPacketID = nil
        selectedFieldID = nil
        workspaceMode = .craft
        syncPayloadStringFromStack()
        statusBanner = "Loaded captured \(packet.highestProtocolName) frame into Crafter (checksums set to Auto)"
    }

    func cloneAndIncrementSequence() {
        switch packetStack.transport {
        case .tcp(var tcp):
            tcp.sequenceNumber &+= 1
            packetStack.transport = .tcp(tcp)
        case .icmp(var icmp):
            icmp.sequence &+= 1
            packetStack.transport = .icmp(icmp)
        default:
            break
        }
        selectedPacketID = nil
    }

    func applyPayloadInput() {
        if payloadTextMode {
            packetStack.payload = Data(payloadInputString.utf8)
        } else if let hexData = Data(hexString: payloadInputString) {
            packetStack.payload = hexData
        }
    }

    private func syncPayloadStringFromStack() {
        if let str = String(data: packetStack.payload, encoding: .utf8),
           str.allSatisfy({ $0.isASCII }) {
            payloadTextMode = true
            payloadInputString = str
        } else {
            payloadTextMode = false
            payloadInputString = packetStack.payload.hexSpaced
        }
    }

    // MARK: - Transmit / Inject Frames

    func sendCraftedPacket() {
        errorBanner = nil
        let frames = packetStack.encodeFrames()
        guard !frames.isEmpty else { return }

        switch transportMode {
        case .virtualWire:
            sendOverVirtualWire(frames: frames)
        case .liveInterface:
            Task { await sendOverLiveBPF(frames: frames) }
        }
    }

    private func sendOverVirtualWire(frames: [Data]) {
        let iface = "feth50"
        let baseTime = Date()
        for (idx, frame) in frames.enumerated() {
            let txTime = baseTime.addingTimeInterval(Double(idx) * 0.0005)
            let txPkt = PacketDissector.dissect(frame, linkType: packetStack.linkType, direction: .outbound, interfaceName: iface, timestamp: txTime)
            correlator.ingest(txPkt)
            selectedPacketID = txPkt.id

            let responses = virtualResponder.handleFrame(frame, linkType: packetStack.linkType)
            for (rIdx, respFrame) in responses.enumerated() {
                let rxTime = txTime.addingTimeInterval(0.0012 + Double(rIdx) * 0.0004)
                let rxPkt = PacketDissector.dissect(respFrame, linkType: packetStack.linkType, direction: .inbound, interfaceName: iface, timestamp: rxTime)
                correlator.ingest(rxPkt)
                selectedPacketID = rxPkt.id
            }
        }
        statusBanner = "Sent \(frames.count) frame(s) over Local Virtual L2 Wire (feth50 ↔ feth51)"
    }

    private func sendOverLiveBPF(frames: [Data]) async {
        privilegeStatus = helperClient.currentPrivilegeStatus()
        guard privilegeStatus.canUseLiveBPF else {
            showHelperSetupSheet = true
            errorBanner = "Live BPF injection requires the Privileged Helper or ChmodBPF. Switch to Virtual L2 Wire for zero-privilege labs."
            return
        }

        let iface = selectedInterfaceName
        let dlt = selectedInterface?.linkType ?? packetStack.linkType

        // Enable scoped pf RST guard if manually crafting TCP via helper
        if rstGuardEnabled,
           privilegeStatus == .helperActive,
           case .ipv4(let ip4) = packetStack.network,
           case .tcp(let tcp) = packetStack.transport {
            try? await helperClient.enableRSTGuard(sourcePort: tcp.sourcePort, destinationIPv4: ip4.destination, destinationPort: tcp.destinationPort)
        }

        do {
            for frame in frames {
                if privilegeStatus == .helperActive {
                    _ = try await helperClient.injectRawFrame(frame, on: iface, headerComplete: true)
                } else {
                    let bpf = BPFDevice(interfaceName: iface)
                    try bpf.open(promiscuous: false, headerComplete: true, seeSent: false)
                    _ = try bpf.injectFrame(frame)
                    bpf.close()
                }
                let txPkt = PacketDissector.dissect(frame, linkType: dlt, direction: .outbound, interfaceName: iface, timestamp: Date())
                correlator.ingest(txPkt)
                selectedPacketID = txPkt.id
            }
            statusBanner = "Injected \(frames.count) raw frame(s) on \(iface)"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    // MARK: - Live Passive Capture

    func toggleCapture() {
        if isCapturing {
            Task { await stopCapture() }
        } else {
            Task { await startCapture() }
        }
    }

    private func startCapture() async {
        privilegeStatus = helperClient.currentPrivilegeStatus()
        guard privilegeStatus.canUseLiveBPF else {
            showHelperSetupSheet = true
            return
        }

        let iface = selectedInterfaceName
        do {
            if privilegeStatus == .helperActive {
                _ = try await helperClient.startCapture(on: iface, promiscuous: true, seeSent: true)
            } else {
                let bpf = BPFDevice(interfaceName: iface)
                try bpf.open(promiscuous: true, headerComplete: true, seeSent: true)
                try bpf.startCapture { [weak self] frame in
                    Task { @MainActor [weak self] in
                        self?.handleCapturedRawFrame(frame)
                    }
                }
                directBPF = bpf
            }
            isCapturing = true
            statusBanner = "Capturing live BPF frames on \(iface)…"
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    private func stopCapture() async {
        directBPF?.close()
        directBPF = nil
        if privilegeStatus == .helperActive {
            await helperClient.stopCapture()
            await helperClient.clearRSTGuard()
        }
        isCapturing = false
        statusBanner = "Capture stopped"
    }

    private func setupCaptureCallbacks() {
        helperClient.onCapturedFrame = { [weak self] frame in
            Task { @MainActor [weak self] in
                self?.handleCapturedRawFrame(frame)
            }
        }
        helperClient.onCaptureError = { [weak self] msg in
            Task { @MainActor [weak self] in
                self?.errorBanner = msg
                self?.isCapturing = false
            }
        }
    }

    private func handleCapturedRawFrame(_ frame: CapturedRawFrame) {
        let pkt = PacketDissector.dissect(
            frame.data,
            linkType: frame.linkType,
            direction: .inbound,
            interfaceName: frame.interfaceName,
            timestamp: frame.timestamp
        )
        passivePackets.append(pkt)
        if passivePackets.count > 25_000 {
            passivePackets.removeFirst(5_000)
        }
        // Also correlate replies in Craft mode
        if workspaceMode == .craft {
            _ = correlator.ingest(pkt)
        }
    }

    // MARK: - Clear, Export & Import

    func clearSession() {
        correlator.reset()
        passivePackets.removeAll()
        selectedPacketID = nil
        selectedFieldID = nil
        statusBanner = "Session cleared"
    }

    func copyScapyToClipboard() {
        let iface = transportMode == .virtualWire ? "feth50" : selectedInterfaceName
        let code = PacketExporters.scapySnippet(for: packetStack, interfaceName: iface)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(code, forType: .string)
        statusBanner = "Copied runnable Scapy snippet to clipboard"
    }

    func copyTcpdumpToClipboard() {
        let iface = transportMode == .virtualWire ? "feth50" : selectedInterfaceName
        let cmd = PacketExporters.tcpdumpCommand(for: packetStack, interfaceName: iface)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        statusBanner = "Copied tcpdump command to clipboard"
    }

    func exportPCAPNG() {
        let packetsToExport = workspaceMode == .craft
            ? (correlator.packets.isEmpty ? [craftPreviewPacket] : correlator.packets)
            : passivePackets
        let data = PCAPNGCodec.encode(packets: packetsToExport)

        let panel = NSSavePanel()
        panel.title = "Export Wireshark Capture (.pcapng)"
        panel.nameFieldStringValue = "packetcraft-session.pcapng"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcapng") ?? .data]
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try data.write(to: url)
                statusBanner = "Exported \(packetsToExport.count) packet(s) to \(url.lastPathComponent)"
            } catch {
                errorBanner = "Export failed: \(error.localizedDescription)"
            }
        }
    }

    func importPCAPNG() {
        let panel = NSOpenPanel()
        panel.title = "Import PCAPNG Capture"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcapng") ?? .data]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let data = try Data(contentsOf: url)
                let records = try PCAPNGCodec.decode(data)
                correlator.reset()
                for rec in records {
                    let pkt = PacketDissector.dissect(rec.data, linkType: rec.linkType, direction: .passive, interfaceName: url.lastPathComponent, timestamp: rec.timestamp)
                    correlator.ingest(pkt)
                    passivePackets.append(pkt)
                }
                selectedPacketID = correlator.packets.first?.id
                statusBanner = "Imported \(records.count) packet(s) from \(url.lastPathComponent)"
            } catch {
                errorBanner = "Import failed: \(error.localizedDescription)"
            }
        }
    }
}
#endif
