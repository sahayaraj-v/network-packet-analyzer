import Foundation

/// Curated L2/L3/L4 packet crafting recipe for developers and security learners.
public struct PacketRecipe: Identifiable, Hashable, Codable, Sendable {
    public enum Category: String, Codable, Sendable, CaseIterable {
        case layer2 = "L2 Link & ARP"
        case layer3 = "L3 IP & ICMP"
        case layer4 = "L4 TCP & UDP"
        case security = "Security & Faults"
    }

    public let id: String
    public let title: String
    public let category: Category
    public let summary: String
    public let learningObjective: String
    public let stack: PacketStack

    public init(
        id: String,
        title: String,
        category: Category,
        summary: String,
        learningObjective: String,
        stack: PacketStack
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.summary = summary
        self.learningObjective = learningObjective
        self.stack = stack
    }
}

/// Built-in library of 10 hands-on L2/L3/L4 probes configured by default for the safe local Virtual Wire (`10.99.0.1 -> 10.99.0.2`).
public enum RecipeLibrary {
    public static let defaultClientMAC = MACAddress(0x02, 0xCA, 0xFE, 0x00, 0x00, 0x01)
    public static let defaultPeerMAC   = MACAddress(0x02, 0xCA, 0xFE, 0x00, 0x00, 0x02)
    public static let defaultClientIP  = IPv4Address(10, 99, 0, 1)
    public static let defaultPeerIP    = IPv4Address(10, 99, 0, 2)

    public static let all: [PacketRecipe] = [
        // 1. L2 ARP Who-Has
        PacketRecipe(
            id: "l2.arp.request",
            title: "ARP Who-Has Resolution",
            category: .layer2,
            summary: "Broadcast L2 Ethernet frame resolving 10.99.0.2 → MAC.",
            learningObjective: "Observe Ethernet broadcast (ff:ff:ff:ff:ff:ff), EtherType 0x0806, and unicast ARP Reply with the peer's 48-bit MAC.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: .broadcast, source: defaultClientMAC, etherType: EtherType.arp.rawValue),
                network: .arp(ARPHeader(operation: ARPOperation.request.rawValue, senderMAC: defaultClientMAC, senderIP: defaultClientIP, targetMAC: .zero, targetIP: defaultPeerIP)),
                transport: .none
            )
        ),

        // 2. L2 802.1Q VLAN Tagged Frame
        PacketRecipe(
            id: "l2.vlan.icmp",
            title: "802.1Q VLAN Tagged Ping",
            category: .layer2,
            summary: "Inserts a 4-byte IEEE 802.1Q tag (VID=100, PCP=3) between MACs and EtherType.",
            learningObjective: "Inspect how TPID 0x8100 and the 16-bit TCI (PCP/DEI/VID) shift the L3 IPv4 offset from byte 14 to byte 18.",
            stack: PacketStack(
                ethernet: EthernetHeader(
                    destination: defaultPeerMAC,
                    source: defaultClientMAC,
                    vlanTags: [VLANTag(pcp: 3, dei: false, vid: 100)],
                    etherType: EtherType.ipv4.rawValue
                ),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .icmp(ICMPHeader(type: 8, code: 0, identifier: 0x0100, sequence: 1))
            )
        ),

        // 3. L3 ICMP Echo Request
        PacketRecipe(
            id: "l3.icmp.echo",
            title: "ICMP Echo Request (Ping)",
            category: .layer3,
            summary: "Hand-crafted ICMP Type 8 Code 0 with custom Identifier & Sequence.",
            learningObjective: "Verify RFC 1071 checksums on both IPv4 and ICMP headers and compare Type 8 → Type 0 reply.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .icmp(ICMPHeader(type: 8, code: 0, identifier: 0x1337, sequence: 1, payload: Data("PacketCraft-ICMP-Lab".utf8)))
            )
        ),

        // 4. L3 TTL=1 Traceroute Hop Probe
        PacketRecipe(
            id: "l3.ttl.traceroute",
            title: "TTL=1 Traceroute Probe",
            category: .layer3,
            summary: "Sets IPv4 TTL=1 to trigger ICMP Time Exceeded (Type 11, Code 0) from the first router hop.",
            learningObjective: "Inspect the embedded original IPv4 header + 8 bytes of L4 header carried inside the router's ICMP error payload.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 1, protocolNumber: IPProtocol.icmp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .icmp(ICMPHeader(type: 8, code: 0, identifier: 0x7711, sequence: 1))
            )
        ),

        // 5. L3 IPv4 Fragmentation Split
        PacketRecipe(
            id: "l3.ipv4.fragment",
            title: "IPv4 Manual Fragmentation",
            category: .layer3,
            summary: "Splits a 64-byte ICMP payload into 24-byte IPv4 fragments (MF=1, Fragment Offset increments).",
            learningObjective: "See why L4 headers appear only in fragment offset 0 and how Identification + MF + FragOffset drive reassembly.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(identification: 0x4242, dontFragment: false, ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .icmp(ICMPHeader(type: 8, code: 0, identifier: 0x4242, sequence: 1, payload: Data(repeating: 0x41, count: 56))),
                ipv4FragmentChunkBytes: 24
            )
        ),

        // 6. L4 TCP SYN Probe (Open Port 80)
        PacketRecipe(
            id: "l4.tcp.syn",
            title: "TCP SYN Probe (Open Port 80)",
            category: .layer4,
            summary: "Initiates Step 1 of the TCP 3-Way Handshake with MSS/WScale/SACK options.",
            learningObjective: "Observe SYN → SYN-ACK, verify Response Ack == Sent Seq + 1, and inspect negotiated TCP options.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.tcp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .tcp(TCPHeader(sourcePort: 55100, destinationPort: 80, sequenceNumber: 1000, acknowledgmentNumber: 0, flags: .syn, windowSize: 65535))
            )
        ),

        // 7. L4 TCP Closed Port (RST-ACK)
        PacketRecipe(
            id: "l4.tcp.closed",
            title: "TCP SYN → Closed Port (RST)",
            category: .layer4,
            summary: "Sends TCP SYN to closed port 9999 to trigger an RFC 9293 RST+ACK rejection.",
            learningObjective: "Contrast open-port SYN-ACK against closed-port RST+ACK (Win=0, Seq=0).",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.tcp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .tcp(TCPHeader(sourcePort: 55101, destinationPort: 9999, sequenceNumber: 2000, acknowledgmentNumber: 0, flags: .syn))
            )
        ),

        // 8. L4 Raw DNS Query over UDP/53
        PacketRecipe(
            id: "l4.udp.dns",
            title: "Raw DNS A-Record Query (UDP/53)",
            category: .layer4,
            summary: "Hand-crafted RFC 1035 binary DNS query inside a raw UDP datagram.",
            learningObjective: "Inspect length-prefixed DNS labels, Transaction ID matching, and DNS compression pointers (0xC00C) in the reply.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.udp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .udp(UDPHeader(sourcePort: 55353, destinationPort: 53)),
                payload: AppLayerPreview.DNSQuerySpec(transactionID: 0xCAFE, domainName: "lab.packetcraft.local").encode()
            )
        ),

        // 9. Security: TCP XMAS Stealth Probe
        PacketRecipe(
            id: "sec.tcp.xmas",
            title: "TCP XMAS Probe (FIN+PSH+URG)",
            category: .security,
            summary: "Classic RFC 793 stealth scan probe setting FIN, PSH, and URG simultaneously.",
            learningObjective: "Compare how closed ports reply RST+ACK while open ports silently drop (no response). Notice PacketCraft's anomaly flag.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.tcp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .tcp(TCPHeader(sourcePort: 55200, destinationPort: 9999, sequenceNumber: 4242, flags: .xmas, options: []))
            )
        ),

        // 10. Security: Corrupted Checksum Fault Injection
        PacketRecipe(
            id: "sec.bad.checksum",
            title: "Fault Injection: Bad TCP Checksum",
            category: .security,
            summary: "Overrides the TCP checksum with 0xDEAD to verify silent receiver drop.",
            learningObjective: "Unlock auto-checksum to see how network stacks validate the L3 pseudo-header + L4 checksum and silently drop corrupted frames.",
            stack: PacketStack(
                ethernet: EthernetHeader(destination: defaultPeerMAC, source: defaultClientMAC),
                network: .ipv4(IPv4Header(ttl: 64, protocolNumber: IPProtocol.tcp.rawValue, source: defaultClientIP, destination: defaultPeerIP)),
                transport: .tcp(TCPHeader(sourcePort: 55300, destinationPort: 80, sequenceNumber: 9000, flags: .syn, checksumOverride: 0xDEAD))
            )
        ),
    ]
}
