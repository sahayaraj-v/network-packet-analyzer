import Foundation

/// Direction of a captured or crafted frame relative to this host.
public enum PacketDirection: String, Codable, Sendable {
    case outbound = "TX"
    case inbound = "RX"
    case passive = "SNIFF"
}

/// Complete dissected representation of a wire frame for UI rendering, correlation, and export.
public struct DissectedPacket: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let direction: PacketDirection
    public let interfaceName: String
    public let linkType: DataLinkType
    public let rawData: Data

    public let ethernet: EthernetHeader?
    public let arp: ARPHeader?
    public let ipv4: IPv4Header?
    public let ipv6: IPv6Header?
    public let icmp: ICMPHeader?
    public let tcp: TCPHeader?
    public let udp: UDPHeader?
    public let applicationPayload: Data

    public let layers: [DissectedLayer]
    public let parseErrors: [String]

    public var allFields: [PacketField] {
        layers.flatMap(\.fields)
    }

    public var allWarnings: [String] {
        layers.flatMap(\.warnings) + parseErrors
    }

    public var hasChecksumError: Bool {
        layers.contains {
            if case .invalid = $0.checksumStatus { return true }
            return false
        }
    }

    public var highestProtocolName: String {
        layers.last?.name ?? "Raw"
    }

    public var sourceEndpoint: String {
        if let ip4 = ipv4 {
            if let tcp = tcp { return "\(ip4.source):\(tcp.sourcePort)" }
            if let udp = udp { return "\(ip4.source):\(udp.sourcePort)" }
            return ip4.source.description
        }
        if let ip6 = ipv6 {
            if let tcp = tcp { return "[\(ip6.source)]:\(tcp.sourcePort)" }
            if let udp = udp { return "[\(ip6.source)]:\(udp.sourcePort)" }
            return ip6.source.description
        }
        if let arp = arp { return arp.senderIP.description }
        if let eth = ethernet { return eth.source.description }
        return "Unknown"
    }

    public var destinationEndpoint: String {
        if let ip4 = ipv4 {
            if let tcp = tcp { return "\(ip4.destination):\(tcp.destinationPort)" }
            if let udp = udp { return "\(ip4.destination):\(udp.destinationPort)" }
            return ip4.destination.description
        }
        if let ip6 = ipv6 {
            if let tcp = tcp { return "[\(ip6.destination)]:\(tcp.destinationPort)" }
            if let udp = udp { return "[\(ip6.destination)]:\(udp.destinationPort)" }
            return ip6.destination.description
        }
        if let arp = arp { return arp.targetIP.description }
        if let eth = ethernet { return eth.destination.description }
        return "Unknown"
    }

    public var sourceHost: String {
        if let ip4 = ipv4 { return ip4.source.description }
        if let ip6 = ipv6 { return ip6.source.description }
        if let arp = arp { return arp.senderIP.description }
        if let eth = ethernet { return eth.source.description }
        return "Unknown"
    }

    public var destinationHost: String {
        if let ip4 = ipv4 { return ip4.destination.description }
        if let ip6 = ipv6 { return ip6.destination.description }
        if let arp = arp { return arp.targetIP.description }
        if let eth = ethernet { return eth.destination.description }
        return "Unknown"
    }

    public var shortSummary: String {
        if let last = layers.last {
            return last.summary
        }
        return "\(rawData.count) bytes"
    }

    /// Converts any captured/dissected packet back into an editable `PacketStack` for "Open in Crafter / Mutate & Replay".
    public func toEditablePacketStack(autoRecalculateChecksums: Bool = true) -> PacketStack {
        var net: PacketStack.NetworkLayer = .none
        if let arp {
            net = .arp(arp)
        } else if var ip4 = ipv4 {
            if autoRecalculateChecksums {
                ip4.checksumOverride = nil
                ip4.totalLengthOverride = nil
                ip4.ihlOverride = nil
            }
            net = .ipv4(ip4)
        } else if var ip6 = ipv6 {
            if autoRecalculateChecksums {
                ip6.payloadLengthOverride = nil
            }
            net = .ipv6(ip6)
        }

        var trans: PacketStack.TransportLayer = .none
        if var icmp = icmp {
            if autoRecalculateChecksums { icmp.checksumOverride = nil }
            trans = .icmp(icmp)
        } else if var tcp = tcp {
            if autoRecalculateChecksums {
                tcp.checksumOverride = nil
                tcp.dataOffsetOverride = nil
            }
            trans = .tcp(tcp)
        } else if var udp = udp {
            if autoRecalculateChecksums {
                udp.checksumOverride = nil
                udp.lengthOverride = nil
            }
            trans = .udp(udp)
        }

        return PacketStack(
            linkType: linkType,
            ethernet: ethernet,
            network: net,
            transport: trans,
            payload: applicationPayload
        )
    }

    /// Finds the deepest field covering a specific byte index in the raw hex view.
    public func field(atByteIndex index: Int) -> PacketField? {
        allFields.last { $0.frameByteRange.contains(index) }
    }

    /// Finds the layer covering a specific byte index in the raw hex view.
    public func layer(atByteIndex index: Int) -> DissectedLayer? {
        layers.last { $0.byteRange.contains(index) }
    }
}

/// Pure-Swift zero-dependency frame dissector (L2 Ethernet/802.1Q/Loopback -> L3 ARP/IPv4/IPv6 -> L4 ICMP/TCP/UDP -> L7 DNS/HTTP/TLS/Raw).
public enum PacketDissector {
    public static func dissect(
        _ data: Data,
        linkType: DataLinkType = .ethernet,
        direction: PacketDirection = .passive,
        interfaceName: String = "en0",
        timestamp: Date = Date(),
        id: UUID = UUID()
    ) -> DissectedPacket {
        var reader = ByteReader(data)
        var layers: [DissectedLayer] = []
        var errors: [String] = []

        var ethHeader: EthernetHeader?
        var arpHeader: ARPHeader?
        var ipv4Header: IPv4Header?
        var ipv6Header: IPv6Header?
        var icmpHeader: ICMPHeader?
        var tcpHeader: TCPHeader?
        var udpHeader: UDPHeader?
        var appPayload = Data()

        var nextEtherType: UInt16?

        // 1. Link Layer
        switch linkType {
        case .ethernet:
            let start = reader.offset
            do {
                let eth = try EthernetHeader.decode(from: &reader)
                ethHeader = eth
                layers.append(eth.dissectLayer(at: start))
                nextEtherType = eth.etherType
            } catch {
                errors.append(error.localizedDescription)
            }

        case .nullLoopback:
            let start = reader.offset
            do {
                let af = try reader.readUInt32LE(layer: "Loopback")
                let afLabel: String
                switch af {
                case 2:
                    afLabel = "AF_INET (IPv4)"
                    nextEtherType = EtherType.ipv4.rawValue
                case 30, 10:
                    afLabel = "AF_INET6 (IPv6)"
                    nextEtherType = EtherType.ipv6.rawValue
                default:
                    afLabel = "AF \(af)"
                }
                layers.append(
                    DissectedLayer(
                        id: "l2.loopback.\(start)",
                        name: "BSD Loopback",
                        kind: .link,
                        summary: afLabel,
                        byteOffset: start,
                        byteLength: 4,
                        fields: [
                            PacketField(
                                id: "lo.af", layerName: "BSD Loopback", layerKind: .link,
                                name: "Address Family", shortLabel: "AF",
                                frameBitOffset: 0, headerBitOffset: 0, bitLength: 32,
                                displayValue: afLabel, hexValue: String(format: "0x%08x", af),
                                summary: "macOS lo0 DLT_NULL 4-byte host-endian address family header (2=IPv4, 30=IPv6).",
                                rfcReference: "BSD bpf(4)"
                            ),
                        ]
                    )
                )
            } catch {
                errors.append(error.localizedDescription)
            }

        case .rawIP:
            if let firstByte = data.first {
                let version = firstByte >> 4
                if version == 4 { nextEtherType = EtherType.ipv4.rawValue }
                else if version == 6 { nextEtherType = EtherType.ipv6.rawValue }
            }
        }

        // 2. Network Layer
        var nextIPProtocol: UInt8?
        var pseudoContext: TCPHeader.PseudoHeaderContext?
        var isFragmentedNonFirst = false
        var l4SliceEndOffset = data.count

        if let etype = nextEtherType, !reader.isAtEnd {
            let l3Start = reader.offset
            switch etype {
            case EtherType.arp.rawValue:
                do {
                    let arp = try ARPHeader.decode(from: &reader)
                    arpHeader = arp
                    layers.append(arp.dissectLayer(at: l3Start))
                } catch {
                    errors.append(error.localizedDescription)
                }

            case EtherType.ipv4.rawValue:
                do {
                    let (ip4, rawHdr, totalLen) = try IPv4Header.decode(from: &reader)
                    ipv4Header = ip4
                    layers.append(ip4.dissectLayer(at: l3Start, rawHeader: rawHdr, totalLength: totalLen))
                    nextIPProtocol = ip4.protocolNumber
                    pseudoContext = .ipv4(src: ip4.source, dst: ip4.destination)
                    isFragmentedNonFirst = ip4.fragmentOffset > 0
                    // Honor IPv4 Total Length to ignore Ethernet trailing padding (min 60B frame padding)
                    let declaredEnd = l3Start + Int(totalLen)
                    if declaredEnd >= reader.offset && declaredEnd <= data.count {
                        l4SliceEndOffset = declaredEnd
                    }
                } catch {
                    errors.append(error.localizedDescription)
                }

            case EtherType.ipv6.rawValue:
                do {
                    let (ip6, payLen) = try IPv6Header.decode(from: &reader)
                    ipv6Header = ip6
                    layers.append(ip6.dissectLayer(at: l3Start, payloadLength: payLen))
                    nextIPProtocol = ip6.nextHeader
                    pseudoContext = .ipv6(src: ip6.source, dst: ip6.destination)
                    let declaredEnd = l3Start + 40 + Int(payLen)
                    if declaredEnd >= reader.offset && declaredEnd <= data.count {
                        l4SliceEndOffset = declaredEnd
                    }
                } catch {
                    errors.append(error.localizedDescription)
                }

            default:
                break
            }
        }

        // 3. Transport Layer (skip L4 dissection on non-initial IPv4 fragments)
        if let proto = nextIPProtocol, reader.offset < l4SliceEndOffset {
            let l4Start = reader.offset
            let boundedData = Data(data[data.startIndex..<(data.startIndex + l4SliceEndOffset)])
            var l4Reader = ByteReader(boundedData, offset: l4Start)

            if isFragmentedNonFirst {
                let fragData = l4Reader.readRemainingData()
                appPayload = fragData
                layers.append(
                    DissectedLayer(
                        id: "l4.frag.\(l4Start)",
                        name: "IPv4 Fragment Data",
                        kind: .transport,
                        summary: "Fragment payload (\(fragData.count)B at offset \(Int(ipv4Header?.fragmentOffset ?? 0) * 8)B)",
                        byteOffset: l4Start,
                        byteLength: fragData.count,
                        fields: [
                            PacketField(
                                id: "frag.payload", layerName: "IPv4 Fragment Data", layerKind: .transport,
                                name: "Fragment Bytes", shortLabel: "Fragment (\(fragData.count)B)",
                                frameBitOffset: l4Start * 8, headerBitOffset: 0, bitLength: fragData.count * 8,
                                displayValue: "\(fragData.count) bytes",
                                hexValue: fragData.hexSpaced,
                                summary: "Non-initial IPv4 fragment carries raw L4 continuation bytes (L4 header appears only in fragment offset 0).",
                                rfcReference: "RFC 791 §2.3"
                            ),
                        ]
                    )
                )
            } else {
                switch proto {
                case IPProtocol.icmp.rawValue, IPProtocol.icmpv6.rawValue:
                    let isV6 = proto == IPProtocol.icmpv6.rawValue
                    do {
                        let (icmp, rawICMP) = try ICMPHeader.decode(from: &l4Reader, isIPv6: isV6)
                        icmpHeader = icmp
                        let v6Pseudo: (IPv6Address, IPv6Address)? = ipv6Header.map { ($0.source, $0.destination) }
                        layers.append(icmp.dissectLayer(at: l4Start, rawBytes: rawICMP, ipv6Pseudo: v6Pseudo))
                        appPayload = icmp.payload
                    } catch {
                        errors.append(error.localizedDescription)
                    }

                case IPProtocol.tcp.rawValue:
                    do {
                        let (tcp, rawSeg, hdrLen) = try TCPHeader.decode(from: &l4Reader)
                        tcpHeader = tcp
                        layers.append(tcp.dissectLayer(at: l4Start, rawSegment: rawSeg, headerLength: hdrLen, pseudoHeader: pseudoContext))
                        appPayload = l4Reader.readRemainingData()
                    } catch {
                        errors.append(error.localizedDescription)
                    }

                case IPProtocol.udp.rawValue:
                    do {
                        let (udp, rawDgram, declaredLen) = try UDPHeader.decode(from: &l4Reader)
                        udpHeader = udp
                        layers.append(udp.dissectLayer(at: l4Start, rawDatagram: rawDgram, declaredLength: declaredLen, pseudoHeader: pseudoContext))
                        appPayload = l4Reader.readRemainingData()
                    } catch {
                        errors.append(error.localizedDescription)
                    }

                default:
                    appPayload = l4Reader.readRemainingData()
                }
            }

            // 4. Application Layer Preview (for TCP/UDP payloads)
            if !appPayload.isEmpty && !isFragmentedNonFirst && icmpHeader == nil {
                let appOffset = l4SliceEndOffset - appPayload.count
                let isDNS = (udpHeader?.sourcePort == 53 || udpHeader?.destinationPort == 53)
                if isDNS, let dnsLayer = AppLayerPreview.dissectDNS(appPayload, at: appOffset) {
                    layers.append(dnsLayer)
                } else if let httpLayer = AppLayerPreview.dissectHTTP(appPayload, at: appOffset) {
                    layers.append(httpLayer)
                } else if let tlsLayer = AppLayerPreview.dissectTLSClientHello(appPayload, at: appOffset) {
                    layers.append(tlsLayer)
                } else {
                    let asciiPreview = String(decoding: appPayload.prefix(48), as: UTF8.self)
                        .map { $0.isASCII && !$0.isNewline ? $0 : "." }
                    layers.append(
                        DissectedLayer(
                            id: "l7.raw.\(appOffset)",
                            name: "Payload",
                            kind: .application,
                            summary: "\(appPayload.count) bytes  \"\(String(asciiPreview))\"",
                            byteOffset: appOffset,
                            byteLength: appPayload.count,
                            fields: [
                                PacketField(
                                    id: "raw.payload", layerName: "Payload", layerKind: .application,
                                    name: "Raw Payload", shortLabel: "Payload (\(appPayload.count)B)",
                                    frameBitOffset: appOffset * 8, headerBitOffset: 0, bitLength: appPayload.count * 8,
                                    displayValue: "\(appPayload.count) bytes",
                                    hexValue: appPayload.hexSpaced,
                                    summary: "Application or custom raw payload bytes.",
                                    rfcReference: "Raw Bytes"
                                ),
                            ]
                        )
                    )
                }
            }
        }

        return DissectedPacket(
            id: id,
            timestamp: timestamp,
            direction: direction,
            interfaceName: interfaceName,
            linkType: linkType,
            rawData: data,
            ethernet: ethHeader,
            arp: arpHeader,
            ipv4: ipv4Header,
            ipv6: ipv6Header,
            icmp: icmpHeader,
            tcp: tcpHeader,
            udp: udpHeader,
            applicationPayload: appPayload,
            layers: layers,
            parseErrors: errors
        )
    }
}
