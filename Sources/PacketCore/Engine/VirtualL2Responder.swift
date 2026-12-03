import Foundation

/// Pure-Swift Layer 2/3/4 Virtual Peer Responder for macOS `feth0 <-> feth1` sandbox & offline labs.
/// Behaves like a realistic RFC-compliant server + optional simulated 1st-hop router:
/// - Drops frames with invalid IPv4/ICMP/TCP/UDP checksums (teaching checksum enforcement!)
/// - Returns ICMP Time Exceeded (Type 11, Code 0) when IPv4 TTL == 1 (teaching traceroute!)
/// - Answers ARP Who-Has with its MAC
/// - Answers ICMP Echo Request with Echo Reply
/// - Answers TCP SYN on open ports (80, 443, 8080) with SYN-ACK, closed ports with RST-ACK
/// - Answers HTTP GET inside TCP PSH+ACK with HTTP/1.1 200 OK
/// - Answers UDP port 53 DNS A-queries with synthetic A records, UDP port 7 echo, or ICMP Port Unreachable on closed ports
public final class VirtualL2Responder: @unchecked Sendable {
    public let peerMAC: MACAddress
    public let peerIPv4: IPv4Address
    public let routerMAC: MACAddress
    public let routerIPv4: IPv4Address
    public let openTCPPorts: Set<UInt16>
    public let openUDPPorts: Set<UInt16>

    private var serverSeq: UInt32 = 500_000

    public init(
        peerMAC: MACAddress = MACAddress(0x02, 0xCA, 0xFE, 0x00, 0x00, 0x02),
        peerIPv4: IPv4Address = IPv4Address(10, 99, 0, 2),
        routerMAC: MACAddress = MACAddress(0x02, 0xCA, 0xFE, 0x00, 0x00, 0xFE),
        routerIPv4: IPv4Address = IPv4Address(10, 99, 0, 254),
        openTCPPorts: Set<UInt16> = [80, 443, 8080],
        openUDPPorts: Set<UInt16> = [7, 53]
    ) {
        self.peerMAC = peerMAC
        self.peerIPv4 = peerIPv4
        self.routerMAC = routerMAC
        self.routerIPv4 = routerIPv4
        self.openTCPPorts = openTCPPorts
        self.openUDPPorts = openUDPPorts
    }

    /// Processes an incoming wire frame and returns zero or more authentic response wire frames.
    public func handleFrame(_ frameData: Data, linkType: DataLinkType = .ethernet) -> [Data] {
        let pkt = PacketDissector.dissect(frameData, linkType: linkType, direction: .inbound, interfaceName: "feth1")

        // Real hosts & routers silently drop packets with invalid checksums!
        if pkt.hasChecksumError {
            return []
        }

        // 1. ARP Who-Has -> ARP Reply
        if let arp = pkt.arp, arp.operation == ARPOperation.request.rawValue, arp.targetIP == peerIPv4 {
            let replyARP = ARPHeader(
                operation: ARPOperation.reply.rawValue,
                senderMAC: peerMAC,
                senderIP: peerIPv4,
                targetMAC: arp.senderMAC,
                targetIP: arp.senderIP
            )
            let replyEth = EthernetHeader(
                destination: arp.senderMAC,
                source: peerMAC,
                vlanTags: pkt.ethernet?.vlanTags ?? [],
                etherType: EtherType.arp.rawValue
            )
            return [PacketStack(linkType: linkType, ethernet: replyEth, network: .arp(replyARP), transport: .none).encode()]
        }

        // 2. IPv4 Processing
        guard let ip4 = pkt.ipv4 else { return [] }

        // Simulated Router Hop: TTL <= 1 triggers ICMP Time Exceeded (Type 11, Code 0)
        if ip4.ttl <= 1 {
            let embedded = extractOriginalIPAnd8Bytes(from: pkt)
            let icmpErr = ICMPHeader(isIPv6: false, type: 11, code: 0, identifier: 0, sequence: 0, payload: embedded)
            let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: routerIPv4, destination: ip4.source)
            let replyEth = EthernetHeader(
                destination: pkt.ethernet?.source ?? .broadcast,
                source: routerMAC,
                vlanTags: pkt.ethernet?.vlanTags ?? [],
                etherType: EtherType.ipv4.rawValue
            )
            return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .icmp(icmpErr)).encode()]
        }

        // Only answer packets addressed to our virtual peer IP
        guard ip4.destination == peerIPv4 else { return [] }

        let replyEth = EthernetHeader(
            destination: pkt.ethernet?.source ?? .broadcast,
            source: peerMAC,
            vlanTags: pkt.ethernet?.vlanTags ?? [],
            etherType: EtherType.ipv4.rawValue
        )

        // 2a. ICMP Echo Request -> Echo Reply
        if let icmp = pkt.icmp, !icmp.isIPv6, icmp.type == 8, icmp.code == 0 {
            let replyICMP = ICMPHeader(
                isIPv6: false,
                type: 0,
                code: 0,
                identifier: icmp.identifier,
                sequence: icmp.sequence,
                payload: icmp.payload
            )
            let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: peerIPv4, destination: ip4.source)
            return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .icmp(replyICMP)).encode()]
        }

        // 2b. TCP Handling
        if let tcp = pkt.tcp {
            let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.tcp.rawValue, source: peerIPv4, destination: ip4.source)

            // Stealth probes (NULL / FIN / XMAS) per RFC 793: closed ports return RST-ACK, open ports stay silent!
            if tcp.flags.rawValue == 0 || tcp.flags == .fin || tcp.flags == .xmas {
                if openTCPPorts.contains(tcp.destinationPort) {
                    return []
                }
                let rst = TCPHeader(
                    sourcePort: tcp.destinationPort,
                    destinationPort: tcp.sourcePort,
                    sequenceNumber: 0,
                    acknowledgmentNumber: tcp.sequenceNumber &+ 1,
                    flags: .rstAck,
                    windowSize: 0,
                    options: []
                )
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .tcp(rst)).encode()]
            }

            // SYN -> SYN-ACK (if open) or RST-ACK (if closed)
            if tcp.flags == .syn {
                if openTCPPorts.contains(tcp.destinationPort) {
                    serverSeq &+= 64_000
                    let synAck = TCPHeader(
                        sourcePort: tcp.destinationPort,
                        destinationPort: tcp.sourcePort,
                        sequenceNumber: serverSeq,
                        acknowledgmentNumber: tcp.sequenceNumber &+ 1,
                        flags: .synAck,
                        windowSize: 65535,
                        options: [.mss(1460), .nop, .windowScale(7), .sackPermitted]
                    )
                    return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .tcp(synAck)).encode()]
                } else {
                    let rst = TCPHeader(
                        sourcePort: tcp.destinationPort,
                        destinationPort: tcp.sourcePort,
                        sequenceNumber: 0,
                        acknowledgmentNumber: tcp.sequenceNumber &+ 1,
                        flags: .rstAck,
                        windowSize: 0,
                        options: []
                    )
                    return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .tcp(rst)).encode()]
                }
            }

            // PSH+ACK with HTTP payload -> HTTP 200 OK
            if tcp.flags.contains(.ack), !pkt.applicationPayload.isEmpty, openTCPPorts.contains(tcp.destinationPort) {
                let body = "HTTP/1.1 200 OK\r\nServer: PacketCraft-VirtualPeer\r\nContent-Length: 17\r\n\r\nHello from feth1!"
                let respData = Data(body.utf8)
                let respTCP = TCPHeader(
                    sourcePort: tcp.destinationPort,
                    destinationPort: tcp.sourcePort,
                    sequenceNumber: tcp.acknowledgmentNumber,
                    acknowledgmentNumber: tcp.sequenceNumber &+ UInt32(pkt.applicationPayload.count),
                    flags: .pshAck,
                    windowSize: 65535,
                    options: []
                )
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .tcp(respTCP), payload: respData).encode()]
            }

            // FIN+ACK -> FIN+ACK
            if tcp.flags.contains(.fin) {
                let finAck = TCPHeader(
                    sourcePort: tcp.destinationPort,
                    destinationPort: tcp.sourcePort,
                    sequenceNumber: tcp.acknowledgmentNumber,
                    acknowledgmentNumber: tcp.sequenceNumber &+ 1,
                    flags: .finAck,
                    windowSize: 65535,
                    options: []
                )
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .tcp(finAck)).encode()]
            }
        }

        // 2c. UDP Handling
        if let udp = pkt.udp {
            if udp.destinationPort == 53, pkt.applicationPayload.count >= 12 {
                let txID = (UInt16(pkt.applicationPayload[pkt.applicationPayload.startIndex]) << 8)
                    | UInt16(pkt.applicationPayload[pkt.applicationPayload.startIndex + 1])
                let dnsResp = AppLayerPreview.encodeDNSAResponse(transactionID: txID, domainName: "lab.packetcraft.local", ipv4: peerIPv4)
                let replyUDP = UDPHeader(sourcePort: 53, destinationPort: udp.sourcePort)
                let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.udp.rawValue, source: peerIPv4, destination: ip4.source)
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .udp(replyUDP), payload: dnsResp).encode()]
            } else if openUDPPorts.contains(udp.destinationPort) {
                let replyUDP = UDPHeader(sourcePort: udp.destinationPort, destinationPort: udp.sourcePort)
                let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.udp.rawValue, source: peerIPv4, destination: ip4.source)
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .udp(replyUDP), payload: pkt.applicationPayload).encode()]
            } else {
                // Closed UDP port -> ICMP Destination Unreachable (Type 3, Code 3: Port Unreachable)
                let embedded = extractOriginalIPAnd8Bytes(from: pkt)
                let icmpUnreach = ICMPHeader(isIPv6: false, type: 3, code: 3, identifier: 0, sequence: 0, payload: embedded)
                let replyIP = IPv4Header(ttl: 64, protocolNumber: IPProtocol.icmp.rawValue, source: peerIPv4, destination: ip4.source)
                return [PacketStack(linkType: linkType, ethernet: replyEth, network: .ipv4(replyIP), transport: .icmp(icmpUnreach)).encode()]
            }
        }

        return []
    }

    private func extractOriginalIPAnd8Bytes(from packet: DissectedPacket) -> Data {
        guard let ipLayer = packet.layers.first(where: { $0.name == "IPv4" }) else { return Data() }
        let start = packet.rawData.startIndex + ipLayer.byteOffset
        let end = min(packet.rawData.endIndex, start + ipLayer.byteLength + 8)
        return Data(packet.rawData[start..<end])
    }
}
