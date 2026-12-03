import Foundation

/// Visual status for an arrow in the Packet Flow Sequence Diagram.
public enum FlowEventSeverity: String, Codable, Sendable {
    case probe      // Outbound crafted probe
    case normal     // Expected reply (ARP Reply, Echo Reply, SYN-ACK, ACK, DNS/HTTP response)
    case warning    // ICMP Time Exceeded / Redirect / unexpected flags
    case error      // TCP RST / ICMP Port Unreachable / invalid checksum
}

/// RFC 9293 simplified TCP state tracker for educational flow visualization.
public enum TCPConnectionState: String, Codable, Sendable {
    case closed = "CLOSED"
    case synSent = "SYN_SENT"
    case established = "ESTABLISHED"
    case finWait = "FIN_WAIT"
    case reset = "RESET (RST)"
}

/// One visual arrow/hop event in the Packet Flow Sequence Diagram.
public struct FlowEvent: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let packetID: UUID
    public let timestamp: Date
    public let fromNode: String
    public let toNode: String
    public let protocolBadge: String
    public let label: String
    public let detail: String
    public let severity: FlowEventSeverity
    public let correlatedProbeID: UUID?
    public let rttMilliseconds: Double?

    public init(
        id: UUID = UUID(),
        packetID: UUID,
        timestamp: Date,
        fromNode: String,
        toNode: String,
        protocolBadge: String,
        label: String,
        detail: String,
        severity: FlowEventSeverity,
        correlatedProbeID: UUID? = nil,
        rttMilliseconds: Double? = nil
    ) {
        self.id = id
        self.packetID = packetID
        self.timestamp = timestamp
        self.fromNode = fromNode
        self.toNode = toNode
        self.protocolBadge = protocolBadge
        self.label = label
        self.detail = detail
        self.severity = severity
        self.correlatedProbeID = correlatedProbeID
        self.rttMilliseconds = rttMilliseconds
    }
}

/// Side-by-side comparison entry between an outbound crafted probe and its correlated response.
public struct PacketDiffEntry: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let layer: String
    public let field: String
    public let requestValue: String
    public let responseValue: String
    public let insight: String

    public init(id: String, layer: String, field: String, requestValue: String, responseValue: String, insight: String) {
        self.id = id
        self.layer = layer
        self.field = field
        self.requestValue = requestValue
        self.responseValue = responseValue
        self.insight = insight
    }
}

/// Correlates crafted probes with incoming replies across L2/L3/L4, calculates RTT, tracks TCP state, and generates Req/Resp diffs.
public struct FlowCorrelator: Sendable {
    public private(set) var packets: [DissectedPacket] = []
    public private(set) var events: [FlowEvent] = []
    public private(set) var nodes: [String] = []
    public private(set) var tcpStates: [String: TCPConnectionState] = [:]

    public init() {}

    public mutating func reset() {
        packets.removeAll()
        events.removeAll()
        nodes.removeAll()
        tcpStates.removeAll()
    }

    @discardableResult
    public mutating func ingest(_ packet: DissectedPacket) -> FlowEvent {
        let from = packet.sourceHost
        let to = packet.destinationHost
        if !nodes.contains(from) { nodes.append(from) }
        if !nodes.contains(to) { nodes.append(to) }

        let matchedProbe = findMatchingProbe(for: packet)
        let rttMs = matchedProbe.map { max(0, packet.timestamp.timeIntervalSince($0.timestamp) * 1000.0) }

        let (label, detail, severity) = classify(packet: packet, matchedProbe: matchedProbe)
        updateTCPState(for: packet)

        let event = FlowEvent(
            packetID: packet.id,
            timestamp: packet.timestamp,
            fromNode: from,
            toNode: to,
            protocolBadge: packet.highestProtocolName,
            label: label,
            detail: detail,
            severity: severity,
            correlatedProbeID: matchedProbe?.id,
            rttMilliseconds: rttMs
        )

        packets.append(packet)
        events.append(event)
        return event
    }

    /// Generates an educational Request vs. Response field diff between a probe and its correlated reply.
    public static func diff(request: DissectedPacket, response: DissectedPacket) -> [PacketDiffEntry] {
        var rows: [PacketDiffEntry] = []

        if let reqEth = request.ethernet, let resEth = response.ethernet {
            rows.append(PacketDiffEntry(
                id: "eth.mac", layer: "L2 Ethernet", field: "MAC Src → Dst",
                requestValue: "\(reqEth.source) → \(reqEth.destination)",
                responseValue: "\(resEth.source) → \(resEth.destination)",
                insight: resEth.destination == reqEth.source ? "MAC addresses swapped for L2 return path." : "L2 address changed (routed via gateway)."
            ))
        }

        if let reqARP = request.arp, let resARP = response.arp {
            rows.append(PacketDiffEntry(
                id: "arp.op", layer: "L2 ARP", field: "Operation",
                requestValue: "Request (1) — Who has \(reqARP.targetIP)?",
                responseValue: "Reply (2) — \(resARP.senderIP) is at \(resARP.senderMAC)",
                insight: "Target answered with its 48-bit MAC address."
            ))
        }

        if let reqIP = request.ipv4, let resIP = response.ipv4 {
            let inferredOS: String
            switch resIP.ttl {
            case 1...64: inferredOS = "Initial TTL likely 64 (macOS/Linux/BSD); traversed ~\(64 - Int(resIP.ttl)) hops."
            case 65...128: inferredOS = "Initial TTL likely 128 (Windows); traversed ~\(128 - Int(resIP.ttl)) hops."
            default: inferredOS = "Initial TTL likely 255 (Router/Solaris/Cisco); traversed ~\(255 - Int(resIP.ttl)) hops."
            }
            rows.append(PacketDiffEntry(
                id: "ip4.addr", layer: "L3 IPv4", field: "IP Src → Dst",
                requestValue: "\(reqIP.source) → \(reqIP.destination)",
                responseValue: "\(resIP.source) → \(resIP.destination)",
                insight: resIP.source == reqIP.destination
                    ? "Direct reply from target host."
                    : "Reply came from intermediate router \(resIP.source) (e.g., ICMP Time Exceeded)."
            ))
            rows.append(PacketDiffEntry(
                id: "ip4.ttl", layer: "L3 IPv4", field: "TTL",
                requestValue: "\(reqIP.ttl)",
                responseValue: "\(resIP.ttl)",
                insight: inferredOS
            ))
        }

        if let reqTCP = request.tcp, let resTCP = response.tcp {
            rows.append(PacketDiffEntry(
                id: "tcp.flags", layer: "L4 TCP", field: "Flags",
                requestValue: "[\(reqTCP.flags.description)]",
                responseValue: "[\(resTCP.flags.description)]",
                insight: {
                    if resTCP.flags.contains([.syn, .ack]) { return "Open port! Server accepted SYN and returned SYN-ACK." }
                    if resTCP.flags.contains(.rst) { return "Closed port or rejected segment (RST)." }
                    return "TCP control flag transition."
                }()
            ))
            let expectedAck = reqTCP.sequenceNumber &+ (reqTCP.flags.contains(.syn) || reqTCP.flags.contains(.fin) ? 1 : UInt32(request.applicationPayload.count))
            rows.append(PacketDiffEntry(
                id: "tcp.seqack", layer: "L4 TCP", field: "Seq / Ack",
                requestValue: "Seq=\(reqTCP.sequenceNumber)  Ack=\(reqTCP.acknowledgmentNumber)",
                responseValue: "Seq=\(resTCP.sequenceNumber)  Ack=\(resTCP.acknowledgmentNumber)",
                insight: resTCP.acknowledgmentNumber == expectedAck
                    ? "Verified: Response Ack (\(resTCP.acknowledgmentNumber)) == Sent Seq + \(expectedAck &- reqTCP.sequenceNumber)."
                    : "Server picked ISN \(resTCP.sequenceNumber) and acknowledged \(resTCP.acknowledgmentNumber)."
            ))
            rows.append(PacketDiffEntry(
                id: "tcp.win", layer: "L4 TCP", field: "Window Size",
                requestValue: "\(reqTCP.windowSize)",
                responseValue: "\(resTCP.windowSize)",
                insight: "Peer advertised receive window of \(resTCP.windowSize) bytes."
            ))
        }

        if let reqICMP = request.icmp, let resICMP = response.icmp {
            rows.append(PacketDiffEntry(
                id: "icmp.type", layer: "L3 ICMP", field: "Type / Code",
                requestValue: "\(reqICMP.type)/\(reqICMP.code) (\(reqICMP.typeDescription))",
                responseValue: "\(resICMP.type)/\(resICMP.code) (\(resICMP.typeDescription))",
                insight: resICMP.isErrorMessage
                    ? "Router/host returned an ICMP error citing your original packet."
                    : "Matched Echo ID=0x\(String(format: "%04x", resICMP.identifier)) Seq=\(resICMP.sequence)."
            ))
        }

        return rows
    }

    // MARK: - Private Correlation Helpers

    private func findMatchingProbe(for incoming: DissectedPacket) -> DissectedPacket? {
        guard incoming.direction != .outbound else { return nil }
        for candidate in packets.reversed() where candidate.direction == .outbound {
            // 1. ARP Reply <-> ARP Request
            if let inARP = incoming.arp, let outARP = candidate.arp,
               inARP.operation == ARPOperation.reply.rawValue,
               outARP.operation == ARPOperation.request.rawValue,
               inARP.senderIP == outARP.targetIP {
                return candidate
            }

            // 2. ICMPv4 Error (Time Exceeded / Port Unreachable) via embedded original IP + 8B header
            if let inICMP = incoming.icmp, let embedded = inICMP.embeddedOriginalProbe, let outIP = candidate.ipv4 {
                if embedded.originalDestinationIP == outIP.destination && embedded.originalProtocol == outIP.protocolNumber {
                    if let outICMP = candidate.icmp, embedded.originalICMPID == outICMP.identifier && embedded.originalICMPSeq == outICMP.sequence {
                        return candidate
                    }
                    if let outUDP = candidate.udp, embedded.originalSrcPort == outUDP.sourcePort && embedded.originalDstPort == outUDP.destinationPort {
                        return candidate
                    }
                    if let outTCP = candidate.tcp, embedded.originalSrcPort == outTCP.sourcePort && embedded.originalDstPort == outTCP.destinationPort {
                        return candidate
                    }
                }
            }

            // 3. ICMP / ICMPv6 Echo Reply <-> Echo Request
            if let inICMP = incoming.icmp, let outICMP = candidate.icmp,
               ((!inICMP.isIPv6 && inICMP.type == 0 && outICMP.type == 8) || (inICMP.isIPv6 && inICMP.type == 129 && outICMP.type == 128)),
               inICMP.identifier == outICMP.identifier,
               inICMP.sequence == outICMP.sequence {
                return candidate
            }

            // 4. TCP Reverse 4-Tuple
            if let inTCP = incoming.tcp, let outTCP = candidate.tcp,
               inTCP.sourcePort == outTCP.destinationPort,
               inTCP.destinationPort == outTCP.sourcePort,
               incoming.sourceHost == candidate.destinationHost {
                return candidate
            }

            // 5. UDP Reverse 4-Tuple
            if let inUDP = incoming.udp, let outUDP = candidate.udp,
               inUDP.sourcePort == outUDP.destinationPort,
               inUDP.destinationPort == outUDP.sourcePort,
               incoming.sourceHost == candidate.destinationHost {
                return candidate
            }
        }
        return nil
    }

    private func classify(packet: DissectedPacket, matchedProbe: DissectedPacket?) -> (String, String, FlowEventSeverity) {
        if packet.hasChecksumError {
            return ("\(packet.highestProtocolName) [BAD CHECKSUM]", packet.shortSummary, .error)
        }
        if let tcp = packet.tcp {
            let lbl = "TCP [\(tcp.flags.description)] \(tcp.sourcePort)→\(tcp.destinationPort)"
            let sev: FlowEventSeverity
            if tcp.flags.contains(.rst) {
                sev = .error
            } else if tcp.flags.securityAnomalyNote != nil {
                sev = .warning
            } else if packet.direction == .outbound {
                sev = .probe
            } else {
                sev = .normal
            }
            return (lbl, "Seq=\(tcp.sequenceNumber) Ack=\(tcp.acknowledgmentNumber) Win=\(tcp.windowSize)", sev)
        }
        if let icmp = packet.icmp {
            let sev: FlowEventSeverity
            if icmp.type == 3 && icmp.code == 3 {
                sev = .error
            } else if icmp.isErrorMessage {
                sev = .warning
            } else if packet.direction == .outbound {
                sev = .probe
            } else {
                sev = .normal
            }
            return (icmp.typeDescription, packet.shortSummary, sev)
        }
        if let arp = packet.arp {
            let lbl = arp.operation == ARPOperation.request.rawValue
                ? "ARP Who-Has \(arp.targetIP)?"
                : "ARP \(arp.senderIP) is at \(arp.senderMAC)"
            let sev: FlowEventSeverity = packet.direction == .outbound ? .probe : .normal
            return (lbl, packet.shortSummary, sev)
        }
        if let udp = packet.udp {
            let lbl = "\(packet.highestProtocolName) \(udp.sourcePort)→\(udp.destinationPort)"
            let sev: FlowEventSeverity = packet.direction == .outbound ? .probe : .normal
            return (lbl, packet.shortSummary, sev)
        }
        return (packet.highestProtocolName, packet.shortSummary, packet.direction == .outbound ? .probe : .normal)
    }

    private mutating func updateTCPState(for packet: DissectedPacket) {
        guard let tcp = packet.tcp else { return }
        let a = "\(packet.sourceHost):\(tcp.sourcePort)"
        let b = "\(packet.destinationHost):\(tcp.destinationPort)"
        let key = a < b ? "\(a) <-> \(b)" : "\(b) <-> \(a)"

        if tcp.flags.contains(.rst) {
            tcpStates[key] = .reset
        } else if tcp.flags == .syn {
            tcpStates[key] = .synSent
        } else if tcp.flags.contains([.syn, .ack]) {
            tcpStates[key] = .synSent
        } else if tcp.flags.contains(.fin) {
            tcpStates[key] = .finWait
        } else if tcp.flags.contains(.ack) && tcpStates[key] == .synSent {
            tcpStates[key] = .established
        }
    }
}
