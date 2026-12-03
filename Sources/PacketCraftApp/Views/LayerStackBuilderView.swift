#if os(macOS)
import PacketCore
import SwiftUI

/// Interactive L2/L3/L4/Payload Stack Composer with Auto/Manual Checksum Overrides,
/// 802.1Q VLAN Tagging, IPv4 Fragmentation, and all 9 TCP Flag Toggles.
struct LayerStackBuilderView: View {
    @Bindable var vm: WorkspaceViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                // Header & Layer Selector Bar
                HStack {
                    Label("Packet Layer Stack Builder", systemImage: "square.stack.3d.up.fill")
                        .font(.headline)

                    Spacer()

                    if vm.selectedPacketID != nil {
                        Button("Return to Live Craft Preview") {
                            vm.selectedPacketID = nil
                        }
                        .font(.caption)
                        .buttonStyle(.bordered)
                    }

                    Button {
                        vm.cloneAndIncrementSequence()
                    } label: {
                        Label("Seq +1", systemImage: "plus.circle")
                            .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .help("Increment TCP/ICMP sequence number (⌘D)")
                }

                // L2 Ethernet II & 802.1Q Card
                if vm.packetStack.linkType == .ethernet {
                    layerCard(title: "L2 · Ethernet II", kind: .link, byteCount: vm.packetStack.ethernet?.byteLength ?? 14) {
                        ethernetEditor
                    }
                }

                // L3 Network Card (ARP / IPv4 / IPv6)
                layerCard(title: "L3 · Network Layer", kind: .network, byteCount: l3ByteLength) {
                    networkEditor
                }

                // L4 Transport Card (ICMP / TCP / UDP) — hidden for ARP
                if case .arp = vm.packetStack.network {
                    EmptyView()
                } else {
                    layerCard(title: "L4 · Transport / Control", kind: .transport, byteCount: l4ByteLength) {
                        transportEditor
                    }

                    // L7 Payload Card
                    layerCard(title: "L7 · Payload Bytes", kind: .application, byteCount: vm.packetStack.payload.count) {
                        payloadEditor
                    }
                }
            }
            .padding(12)
        }
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private var l3ByteLength: Int {
        switch vm.packetStack.network {
        case .none: return 0
        case .arp(let a): return a.byteLength
        case .ipv4(let ip4): return ip4.headerByteLength
        case .ipv6(let ip6): return ip6.headerByteLength
        }
    }

    private var l4ByteLength: Int {
        switch vm.packetStack.transport {
        case .none: return 0
        case .icmp(let i): return 8 + i.payload.count
        case .tcp(let t): return t.headerByteLength
        case .udp(let u): return u.headerByteLength
        }
    }

    // MARK: - Layer 2 Ethernet & VLAN Editor

    @ViewBuilder
    private var ethernetEditor: some View {
        let eth = vm.packetStack.ethernet ?? EthernetHeader()
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                labeledField("Source MAC") {
                    TextField("02:ca:fe:00:00:01", text: Binding(
                        get: { eth.source.description },
                        set: { if let m = MACAddress($0) { var e = eth; e.source = m; vm.packetStack.ethernet = e; vm.selectedPacketID = nil } }
                    ))
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                }
                labeledField("Destination MAC") {
                    TextField("ff:ff:ff:ff:ff:ff", text: Binding(
                        get: { eth.destination.description },
                        set: { if let m = MACAddress($0) { var e = eth; e.destination = m; vm.packetStack.ethernet = e; vm.selectedPacketID = nil } }
                    ))
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                }
                Button(eth.vlanTags.isEmpty ? "+ 802.1Q VLAN" : "Remove VLAN") {
                    var e = eth
                    if e.vlanTags.isEmpty {
                        e.vlanTags = [VLANTag(pcp: 0, dei: false, vid: 100)]
                    } else {
                        e.vlanTags.removeAll()
                    }
                    vm.packetStack.ethernet = e
                    vm.selectedPacketID = nil
                }
                .font(.caption)
                .buttonStyle(.bordered)
            }

            if let tag = eth.vlanTags.first {
                HStack(spacing: 12) {
                    Text("802.1Q Tag:")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    labeledField("VID (1-4094)") {
                        TextField("100", value: Binding(
                            get: { Int(tag.vid) },
                            set: { v in
                                var e = eth
                                e.vlanTags[0].vid = UInt16(max(0, min(4095, v)))
                                vm.packetStack.ethernet = e
                                vm.selectedPacketID = nil
                            }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 72)
                    }
                    labeledField("PCP (0-7)") {
                        TextField("0", value: Binding(
                            get: { Int(tag.pcp) },
                            set: { v in
                                var e = eth
                                e.vlanTags[0].pcp = UInt8(max(0, min(7, v)))
                                vm.packetStack.ethernet = e
                                vm.selectedPacketID = nil
                            }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 52)
                    }
                }
            }
        }
    }

    // MARK: - Layer 3 Network Editor

    @ViewBuilder
    private var networkEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker("L3 Protocol", selection: Binding<Int>(
                get: {
                    switch vm.packetStack.network {
                    case .arp: return 0
                    case .ipv4: return 1
                    case .ipv6: return 2
                    case .none: return 1
                    }
                },
                set: { idx in
                    vm.selectedPacketID = nil
                    switch idx {
                    case 0:
                        vm.packetStack.network = .arp(ARPHeader())
                        vm.packetStack.transport = .none
                    case 1:
                        vm.packetStack.network = .ipv4(IPv4Header())
                    case 2:
                        vm.packetStack.network = .ipv6(IPv6Header())
                    default: break
                    }
                }
            )) {
                Text("ARP").tag(0)
                Text("IPv4").tag(1)
                Text("IPv6").tag(2)
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 260)

            switch vm.packetStack.network {
            case .arp(let arp):
                HStack(spacing: 10) {
                    Picker("Op", selection: Binding<UInt16>(
                        get: { arp.operation },
                        set: { var a = arp; a.operation = $0; vm.packetStack.network = .arp(a); vm.selectedPacketID = nil }
                    )) {
                        Text("Request (1)").tag(UInt16(1))
                        Text("Reply (2)").tag(UInt16(2))
                    }
                    .frame(width: 130)

                    labeledField("Sender IP") {
                        TextField("10.99.0.1", text: Binding(
                            get: { arp.senderIP.description },
                            set: { if let ip = IPv4Address($0) { var a = arp; a.senderIP = ip; vm.packetStack.network = .arp(a); vm.selectedPacketID = nil } }
                        ))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    }

                    labeledField("Target IP") {
                        TextField("10.99.0.2", text: Binding(
                            get: { arp.targetIP.description },
                            set: { if let ip = IPv4Address($0) { var a = arp; a.targetIP = ip; vm.packetStack.network = .arp(a); vm.selectedPacketID = nil } }
                        ))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    }
                }

            case .ipv4(let ip4):
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        labeledField("Source IP") {
                            TextField("10.99.0.1", text: Binding(
                                get: { ip4.source.description },
                                set: { if let ip = IPv4Address($0) { var h = ip4; h.source = ip; vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil } }
                            ))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))
                        }
                        labeledField("Destination IP") {
                            TextField("10.99.0.2", text: Binding(
                                get: { ip4.destination.description },
                                set: { if let ip = IPv4Address($0) { var h = ip4; h.destination = ip; vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil } }
                            ))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))
                        }
                        labeledField("TTL") {
                            TextField("64", value: Binding(
                                get: { Int(ip4.ttl) },
                                set: { var h = ip4; h.ttl = UInt8(max(0, min(255, $0))); vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 56)
                        }
                        labeledField("IP ID") {
                            TextField("4919", value: Binding(
                                get: { Int(ip4.identification) },
                                set: { var h = ip4; h.identification = UInt16(max(0, min(65535, $0))); vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 68)
                        }
                    }

                    HStack(spacing: 12) {
                        Toggle("DF", isOn: Binding(
                            get: { ip4.dontFragment },
                            set: { var h = ip4; h.dontFragment = $0; vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil }
                        ))
                        .toggleStyle(.checkbox)
                        .font(.caption)

                        Toggle("MF", isOn: Binding(
                            get: { ip4.moreFragments },
                            set: { var h = ip4; h.moreFragments = $0; vm.packetStack.network = .ipv4(h); vm.selectedPacketID = nil }
                        ))
                        .toggleStyle(.checkbox)
                        .font(.caption)

                        Toggle("Auto Checksum", isOn: Binding(
                            get: { ip4.checksumOverride == nil },
                            set: { isAuto in
                                var h = ip4
                                h.checksumOverride = isAuto ? nil : 0xBAD0
                                vm.packetStack.network = .ipv4(h)
                                vm.selectedPacketID = nil
                            }
                        ))
                        .toggleStyle(.checkbox)
                        .font(.caption)

                        if let badCS = ip4.checksumOverride {
                            Text(String(format: "Override: 0x%04X", badCS))
                                .font(.caption.monospaced())
                                .foregroundStyle(.red)
                        }

                        Spacer()

                        Toggle("Fragment (24B)", isOn: Binding(
                            get: { (vm.packetStack.ipv4FragmentChunkBytes ?? 0) > 0 },
                            set: { vm.packetStack.ipv4FragmentChunkBytes = $0 ? 24 : nil; vm.selectedPacketID = nil }
                        ))
                        .toggleStyle(.checkbox)
                        .font(.caption)
                    }
                }

            case .ipv6(let ip6):
                HStack(spacing: 10) {
                    labeledField("Source IPv6") {
                        TextField("fe80::1", text: Binding(
                            get: { ip6.source.description },
                            set: { if let ip = IPv6Address($0) { var h = ip6; h.source = ip; vm.packetStack.network = .ipv6(h); vm.selectedPacketID = nil } }
                        ))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    }
                    labeledField("Destination IPv6") {
                        TextField("fe80::2", text: Binding(
                            get: { ip6.destination.description },
                            set: { if let ip = IPv6Address($0) { var h = ip6; h.destination = ip; vm.packetStack.network = .ipv6(h); vm.selectedPacketID = nil } }
                        ))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                    }
                    labeledField("Hop Limit") {
                        TextField("64", value: Binding(
                            get: { Int(ip6.hopLimit) },
                            set: { var h = ip6; h.hopLimit = UInt8(max(0, min(255, $0))); vm.packetStack.network = .ipv6(h); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 56)
                    }
                }

            case .none:
                EmptyView()
            }
        }
    }

    // MARK: - Layer 4 Transport Editor

    @ViewBuilder
    private var transportEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker("L4 Protocol", selection: Binding<Int>(
                get: {
                    switch vm.packetStack.transport {
                    case .icmp: return 0
                    case .tcp: return 1
                    case .udp: return 2
                    case .none: return 1
                    }
                },
                set: { idx in
                    vm.selectedPacketID = nil
                    switch idx {
                    case 0: vm.packetStack.transport = .icmp(ICMPHeader())
                    case 1: vm.packetStack.transport = .tcp(TCPHeader())
                    case 2: vm.packetStack.transport = .udp(UDPHeader())
                    default: break
                    }
                }
            )) {
                Text("ICMP").tag(0)
                Text("TCP").tag(1)
                Text("UDP").tag(2)
            }
            .pickerStyle(.segmented)
            .frame(maxWidth: 260)

            switch vm.packetStack.transport {
            case .icmp(let icmp):
                HStack(spacing: 10) {
                    labeledField("Type") {
                        TextField("8", value: Binding(
                            get: { Int(icmp.type) },
                            set: { var h = icmp; h.type = UInt8(max(0, min(255, $0))); vm.packetStack.transport = .icmp(h); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 55)
                    }
                    labeledField("Code") {
                        TextField("0", value: Binding(
                            get: { Int(icmp.code) },
                            set: { var h = icmp; h.code = UInt8(max(0, min(255, $0))); vm.packetStack.transport = .icmp(h); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 55)
                    }
                    labeledField("Identifier") {
                        TextField("4660", value: Binding(
                            get: { Int(icmp.identifier) },
                            set: { var h = icmp; h.identifier = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .icmp(h); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 75)
                    }
                    labeledField("Seq") {
                        TextField("1", value: Binding(
                            get: { Int(icmp.sequence) },
                            set: { var h = icmp; h.sequence = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .icmp(h); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 65)
                    }
                    Toggle("Auto CS", isOn: Binding(
                        get: { icmp.checksumOverride == nil },
                        set: { var h = icmp; h.checksumOverride = $0 ? nil : 0xDEAD; vm.packetStack.transport = .icmp(h); vm.selectedPacketID = nil }
                    ))
                    .toggleStyle(.checkbox)
                    .font(.caption)
                }

            case .tcp(let tcp):
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        labeledField("Src Port") {
                            TextField("55100", value: Binding(
                                get: { Int(tcp.sourcePort) },
                                set: { var t = tcp; t.sourcePort = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 72)
                        }
                        labeledField("Dst Port") {
                            TextField("80", value: Binding(
                                get: { Int(tcp.destinationPort) },
                                set: { var t = tcp; t.destinationPort = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 72)
                        }
                        labeledField("Seq #") {
                            TextField("1000", value: Binding(
                                get: { tcp.sequenceNumber },
                                set: { var t = tcp; t.sequenceNumber = $0; vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 96)
                        }
                        labeledField("Ack #") {
                            TextField("0", value: Binding(
                                get: { tcp.acknowledgmentNumber },
                                set: { var t = tcp; t.acknowledgmentNumber = $0; vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 96)
                        }
                        labeledField("Window") {
                            TextField("65535", value: Binding(
                                get: { Int(tcp.windowSize) },
                                set: { var t = tcp; t.windowSize = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                            ), format: .number)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 72)
                        }
                    }

                    // All 9 TCP Flag Pills + Checksum Override
                    HStack(spacing: 5) {
                        Text("Flags:")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach([
                            ("SYN", TCPFlags.syn), ("ACK", TCPFlags.ack), ("FIN", TCPFlags.fin),
                            ("RST", TCPFlags.rst), ("PSH", TCPFlags.psh), ("URG", TCPFlags.urg),
                            ("ECE", TCPFlags.ece), ("CWR", TCPFlags.cwr), ("NS", TCPFlags.ns),
                        ], id: \.0) { label, flag in
                            let isOn = tcp.flags.contains(flag)
                            Button(label) {
                                var t = tcp
                                if isOn { t.flags.remove(flag) } else { t.flags.insert(flag) }
                                vm.packetStack.transport = .tcp(t)
                                vm.selectedPacketID = nil
                            }
                            .buttonStyle(.bordered)
                            .tint(isOn ? LayerKind.transport.accentColor : .secondary)
                            .font(.system(.caption2, design: .monospaced).weight(isOn ? .bold : .regular))
                        }

                        Spacer()

                        Toggle("Auto CS", isOn: Binding(
                            get: { tcp.checksumOverride == nil },
                            set: { var t = tcp; t.checksumOverride = $0 ? nil : 0xDEAD; vm.packetStack.transport = .tcp(t); vm.selectedPacketID = nil }
                        ))
                        .toggleStyle(.checkbox)
                        .font(.caption)
                    }
                }

            case .udp(let udp):
                HStack(spacing: 10) {
                    labeledField("Src Port") {
                        TextField("55353", value: Binding(
                            get: { Int(udp.sourcePort) },
                            set: { var u = udp; u.sourcePort = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .udp(u); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 76)
                    }
                    labeledField("Dst Port") {
                        TextField("53", value: Binding(
                            get: { Int(udp.destinationPort) },
                            set: { var u = udp; u.destinationPort = UInt16(max(0, min(65535, $0))); vm.packetStack.transport = .udp(u); vm.selectedPacketID = nil }
                        ), format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 76)
                    }
                    Toggle("Auto CS", isOn: Binding(
                        get: { udp.checksumOverride == nil },
                        set: { var u = udp; u.checksumOverride = $0 ? nil : 0x0000; vm.packetStack.transport = .udp(u); vm.selectedPacketID = nil }
                    ))
                    .toggleStyle(.checkbox)
                    .font(.caption)
                }

            case .none:
                EmptyView()
            }
        }
    }

    // MARK: - Payload Editor

    private var payloadEditor: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Picker("Encoding", selection: $vm.payloadTextMode) {
                    Text("UTF-8 Text").tag(true)
                    Text("Raw Hex").tag(false)
                }
                .pickerStyle(.segmented)
                .frame(width: 180)

                Button("Insert HTTP GET") {
                    vm.payloadTextMode = true
                    vm.payloadInputString = "GET / HTTP/1.1\r\nHost: 10.99.0.2\r\n\r\n"
                    vm.applyPayloadInput()
                }
                .font(.caption)
                .buttonStyle(.bordered)

                Button("Insert DNS Query") {
                    let q = AppLayerPreview.DNSQuerySpec(transactionID: 0xCAFE, domainName: "lab.packetcraft.local").encode()
                    vm.packetStack.payload = q
                    vm.payloadTextMode = false
                    vm.payloadInputString = q.hexSpaced
                }
                .font(.caption)
                .buttonStyle(.bordered)
            }

            TextField(vm.payloadTextMode ? "Enter payload text…" : "Enter hex bytes (e.g. ca fe 01 00)…", text: $vm.payloadInputString)
                .textFieldStyle(.roundedBorder)
                .font(.system(.caption, design: .monospaced))
                .onChange(of: vm.payloadInputString) { _, _ in
                    vm.applyPayloadInput()
                }
        }
    }

    // MARK: - Helpers

    private func layerCard<Content: View>(title: String, kind: LayerKind, byteCount: Int, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                RoundedRectangle(cornerRadius: 2)
                    .fill(kind.accentColor)
                    .frame(width: 4, height: 14)
                Text(title)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text("\(byteCount) B")
                    .font(.caption2.monospacedDigit())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(kind.accentColor.opacity(0.16), in: Capsule())
            }
            content()
        }
        .padding(10)
        .background(Color(nsColor: .windowBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(kind.accentColor.opacity(0.28), lineWidth: 1)
        )
    }

    private func labeledField<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
            content()
        }
    }
}
#endif
