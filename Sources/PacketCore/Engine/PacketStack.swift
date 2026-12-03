import Foundation

/// High-level composable L2/L3/L4/Payload packet model used by the visual Packet Builder.
public struct PacketStack: Hashable, Codable, Sendable {
    public enum NetworkLayer: Hashable, Codable, Sendable {
        case none
        case arp(ARPHeader)
        case ipv4(IPv4Header)
        case ipv6(IPv6Header)
    }

    public enum TransportLayer: Hashable, Codable, Sendable {
        case none
        case icmp(ICMPHeader)
        case tcp(TCPHeader)
        case udp(UDPHeader)
    }

    public var linkType: DataLinkType
    public var ethernet: EthernetHeader?
    public var network: NetworkLayer
    public var transport: TransportLayer
    public var payload: Data
    /// Optional IPv4 MTU payload chunk size (>0 splits IPv4 packet into multiple wire fragments).
    public var ipv4FragmentChunkBytes: Int?

    public init(
        linkType: DataLinkType = .ethernet,
        ethernet: EthernetHeader? = EthernetHeader(),
        network: NetworkLayer = .ipv4(IPv4Header()),
        transport: TransportLayer = .tcp(TCPHeader()),
        payload: Data = Data(),
        ipv4FragmentChunkBytes: Int? = nil
    ) {
        self.linkType = linkType
        self.ethernet = ethernet
        self.network = network
        self.transport = transport
        self.payload = payload
        self.ipv4FragmentChunkBytes = ipv4FragmentChunkBytes
    }

    /// Encodes the packet stack into one or more wire frames (multiple when IPv4 fragmentation is enabled).
    public func encodeFrames() -> [Data] {
        // Determine L3 pseudo-header context and auto-sync EtherType / IP protocol
        switch network {
        case .none:
            return [wrapLinkLayer(l3Payload: payload, inferredEtherType: ethernet?.etherType ?? EtherType.ipv4.rawValue, loopbackAF: 2)]

        case .arp(let arp):
            var body = arp.encode()
            if !payload.isEmpty { body.append(payload) }
            return [wrapLinkLayer(l3Payload: body, inferredEtherType: EtherType.arp.rawValue, loopbackAF: 2)]

        case .ipv4(var ip4):
            let pseudo = TCPHeader.PseudoHeaderContext.ipv4(src: ip4.source, dst: ip4.destination)
            let l4Data: Data
            switch transport {
            case .none:
                l4Data = payload
            case .icmp(var icmp):
                icmp.isIPv6 = false
                ip4.protocolNumber = IPProtocol.icmp.rawValue
                l4Data = icmp.encode(ipv6Pseudo: nil)
            case .tcp(let tcp):
                ip4.protocolNumber = IPProtocol.tcp.rawValue
                l4Data = tcp.encode(payload: payload, pseudoHeader: pseudo)
            case .udp(let udp):
                ip4.protocolNumber = IPProtocol.udp.rawValue
                l4Data = udp.encode(payload: payload, pseudoHeader: pseudo)
            }

            if let chunkBytes = ipv4FragmentChunkBytes, chunkBytes >= 8, l4Data.count > chunkBytes {
                let frags = ip4.fragment(payload: l4Data, maxFragmentPayload: chunkBytes)
                return frags.map { frag in
                    var datagram = frag.header.encode(payloadLength: frag.payload.count)
                    datagram.append(frag.payload)
                    return wrapLinkLayer(l3Payload: datagram, inferredEtherType: EtherType.ipv4.rawValue, loopbackAF: 2)
                }
            } else {
                var datagram = ip4.encode(payloadLength: l4Data.count)
                datagram.append(l4Data)
                return [wrapLinkLayer(l3Payload: datagram, inferredEtherType: EtherType.ipv4.rawValue, loopbackAF: 2)]
            }

        case .ipv6(var ip6):
            let pseudo = TCPHeader.PseudoHeaderContext.ipv6(src: ip6.source, dst: ip6.destination)
            let l4Data: Data
            switch transport {
            case .none:
                l4Data = payload
            case .icmp(var icmp):
                icmp.isIPv6 = true
                ip6.nextHeader = IPProtocol.icmpv6.rawValue
                l4Data = icmp.encode(ipv6Pseudo: (ip6.source, ip6.destination))
            case .tcp(let tcp):
                ip6.nextHeader = IPProtocol.tcp.rawValue
                l4Data = tcp.encode(payload: payload, pseudoHeader: pseudo)
            case .udp(let udp):
                ip6.nextHeader = IPProtocol.udp.rawValue
                l4Data = udp.encode(payload: payload, pseudoHeader: pseudo)
            }
            var datagram = ip6.encode(payloadLength: l4Data.count)
            datagram.append(l4Data)
            // macOS AF_INET6 = 30
            return [wrapLinkLayer(l3Payload: datagram, inferredEtherType: EtherType.ipv6.rawValue, loopbackAF: 30)]
        }
    }

    /// Convenience for single-frame encoding.
    public func encode() -> Data {
        encodeFrames().first ?? Data()
    }

    private func wrapLinkLayer(l3Payload: Data, inferredEtherType: UInt16, loopbackAF: UInt32) -> Data {
        switch linkType {
        case .ethernet:
            var eth = ethernet ?? EthernetHeader()
            eth.etherType = inferredEtherType
            var frame = eth.encode()
            frame.append(l3Payload)
            return frame
        case .nullLoopback:
            // macOS DLT_NULL uses host-endian (little-endian on Apple Silicon/x86_64) 4-byte AF header.
            var writer = ByteWriter(capacity: 4 + l3Payload.count)
            writer.writeUInt32LE(loopbackAF)
            writer.writeData(l3Payload)
            return writer.data
        case .rawIP:
            return l3Payload
        }
    }
}
