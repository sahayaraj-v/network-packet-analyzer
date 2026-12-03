import Foundation

/// All 9 TCP control flags (RFC 9293 + RFC 3540 NS bit).
public struct TCPFlags: OptionSet, Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: UInt16

    public init(rawValue: UInt16) {
        self.rawValue = rawValue & 0x01FF
    }

    public static let fin = TCPFlags(rawValue: 1 << 0) // 0x001
    public static let syn = TCPFlags(rawValue: 1 << 1) // 0x002
    public static let rst = TCPFlags(rawValue: 1 << 2) // 0x004
    public static let psh = TCPFlags(rawValue: 1 << 3) // 0x008
    public static let ack = TCPFlags(rawValue: 1 << 4) // 0x010
    public static let urg = TCPFlags(rawValue: 1 << 5) // 0x020
    public static let ece = TCPFlags(rawValue: 1 << 6) // 0x040
    public static let cwr = TCPFlags(rawValue: 1 << 7) // 0x080
    public static let ns  = TCPFlags(rawValue: 1 << 8) // 0x100

    public static let synAck: TCPFlags = [.syn, .ack]
    public static let finAck: TCPFlags = [.fin, .ack]
    public static let pshAck: TCPFlags = [.psh, .ack]
    public static let rstAck: TCPFlags = [.rst, .ack]
    public static let xmas: TCPFlags = [.fin, .psh, .urg]

    public var activeNames: [String] {
        var list: [String] = []
        if contains(.ns)  { list.append("NS") }
        if contains(.cwr) { list.append("CWR") }
        if contains(.ece) { list.append("ECE") }
        if contains(.urg) { list.append("URG") }
        if contains(.ack) { list.append("ACK") }
        if contains(.psh) { list.append("PSH") }
        if contains(.rst) { list.append("RST") }
        if contains(.syn) { list.append("SYN") }
        if contains(.fin) { list.append("FIN") }
        return list
    }

    public var description: String {
        activeNames.isEmpty ? "NONE (NULL)" : activeNames.joined(separator: ",")
    }

    /// Detects classic security scanning or illegal flag combinations for learner annotations.
    public var securityAnomalyNote: String? {
        if rawValue == 0 {
            return "TCP NULL probe (no flags set): RFC 793 closed ports reply RST; open/filtered ports typically stay silent."
        }
        if contains([.fin, .psh, .urg]) && !contains(.syn) && !contains(.ack) {
            return "TCP XMAS probe (FIN+PSH+URG): classic stateless firewall/port scan probe."
        }
        if contains([.syn, .fin]) {
            return "Illegal SYN+FIN combination: often flagged by IDS/firewalls."
        }
        if contains([.syn, .rst]) {
            return "Illegal SYN+RST combination: invalid per RFC 9293."
        }
        if self == .fin {
            return "TCP FIN probe (no ACK): used in RFC 793 stealth port scans."
        }
        return nil
    }
}

/// Common RFC 9293 / RFC 7323 TCP header options.
public enum TCPOption: Hashable, Codable, Sendable, CustomStringConvertible {
    case endOfList
    case nop
    case mss(UInt16)
    case windowScale(UInt8)
    case sackPermitted
    case timestamps(val: UInt32, ecr: UInt32)
    case unknown(kind: UInt8, data: Data)

    public func encode(into writer: inout ByteWriter) {
        switch self {
        case .endOfList:
            writer.writeUInt8(0)
        case .nop:
            writer.writeUInt8(1)
        case .mss(let mss):
            writer.writeBytes([2, 4])
            writer.writeUInt16BE(mss)
        case .windowScale(let shift):
            writer.writeBytes([3, 3, shift])
        case .sackPermitted:
            writer.writeBytes([4, 2])
        case let .timestamps(val, ecr):
            writer.writeBytes([8, 10])
            writer.writeUInt32BE(val)
            writer.writeUInt32BE(ecr)
        case let .unknown(kind, data):
            writer.writeUInt8(kind)
            writer.writeUInt8(UInt8(clamping: data.count + 2))
            writer.writeData(data)
        }
    }

    public static func encodeList(_ options: [TCPOption]) -> Data {
        guard !options.isEmpty else { return Data() }
        var writer = ByteWriter(capacity: 20)
        for opt in options {
            opt.encode(into: &writer)
        }
        // Pad to 32-bit word boundary with EOL (0x00)
        while writer.count % 4 != 0 {
            writer.writeUInt8(0)
        }
        return writer.data
    }

    public static func decodeList(from data: Data) -> [TCPOption] {
        var reader = ByteReader(data)
        var result: [TCPOption] = []
        while !reader.isAtEnd {
            guard let kind = try? reader.readUInt8(layer: "TCP Options") else { break }
            if kind == 0 {
                result.append(.endOfList)
                break
            } else if kind == 1 {
                result.append(.nop)
                continue
            }
            guard let len = try? reader.readUInt8(layer: "TCP Options"), len >= 2 else { break }
            let valLen = Int(len) - 2
            guard let valData = try? reader.readData(valLen, layer: "TCP Options") else { break }
            switch (kind, valLen) {
            case (2, 2):
                let v = (UInt16(valData[valData.startIndex]) << 8) | UInt16(valData[valData.startIndex + 1])
                result.append(.mss(v))
            case (3, 1):
                result.append(.windowScale(valData[valData.startIndex]))
            case (4, 0):
                result.append(.sackPermitted)
            case (8, 8):
                var r = ByteReader(valData)
                let tsVal = (try? r.readUInt32BE()) ?? 0
                let tsEcr = (try? r.readUInt32BE()) ?? 0
                result.append(.timestamps(val: tsVal, ecr: tsEcr))
            default:
                result.append(.unknown(kind: kind, data: valData))
            }
        }
        return result
    }

    public var description: String {
        switch self {
        case .endOfList: return "EOL"
        case .nop: return "NOP"
        case .mss(let v): return "MSS=\(v)"
        case .windowScale(let s): return "WScale=\(s)"
        case .sackPermitted: return "SACK_PERM"
        case let .timestamps(v, e): return "TSval=\(v),TSecr=\(e)"
        case let .unknown(k, d): return "Kind(\(k),\(d.count)B)"
        }
    }
}

/// RFC 9293 TCP header with full flag, option, and checksum override controls.
public struct TCPHeader: Hashable, Codable, Sendable {
    public var sourcePort: UInt16
    public var destinationPort: UInt16
    public var sequenceNumber: UInt32
    public var acknowledgmentNumber: UInt32
    public var dataOffsetOverride: UInt8? // 4 bits (32-bit words); nil = auto
    public var reserved: UInt8            // 3 bits (bits 100..102)
    public var flags: TCPFlags            // 9 bits (NS..FIN)
    public var windowSize: UInt16
    public var checksumOverride: UInt16?  // nil = auto-calculate with L3 pseudo-header
    public var urgentPointer: UInt16
    public var options: [TCPOption]

    public init(
        sourcePort: UInt16 = 54321,
        destinationPort: UInt16 = 80,
        sequenceNumber: UInt32 = 1000,
        acknowledgmentNumber: UInt32 = 0,
        dataOffsetOverride: UInt8? = nil,
        reserved: UInt8 = 0,
        flags: TCPFlags = .syn,
        windowSize: UInt16 = 65535,
        checksumOverride: UInt16? = nil,
        urgentPointer: UInt16 = 0,
        options: [TCPOption] = [.mss(1460), .nop, .windowScale(6), .sackPermitted]
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.dataOffsetOverride = dataOffsetOverride
        self.reserved = reserved & 0x07
        self.flags = flags
        self.windowSize = windowSize
        self.checksumOverride = checksumOverride
        self.urgentPointer = urgentPointer
        self.options = options
    }

    public var encodedOptions: Data {
        TCPOption.encodeList(options)
    }

    public var effectiveDataOffset: UInt8 {
        if let override = dataOffsetOverride { return override & 0x0F }
        return UInt8(min(15, 5 + encodedOptions.count / 4))
    }

    public var headerByteLength: Int {
        20 + encodedOptions.count
    }

    public enum PseudoHeaderContext: Sendable {
        case ipv4(src: IPv4Address, dst: IPv4Address)
        case ipv6(src: IPv6Address, dst: IPv6Address)
    }

    public func encode(payload: Data = Data(), pseudoHeader: PseudoHeaderContext?) -> Data {
        let optBytes = encodedOptions
        let offsetFlags: UInt16 = (UInt16(effectiveDataOffset & 0x0F) << 12)
            | (UInt16(reserved & 0x07) << 9)
            | (flags.rawValue & 0x01FF)

        var writer = ByteWriter(capacity: 20 + optBytes.count + payload.count)
        writer.writeUInt16BE(sourcePort)
        writer.writeUInt16BE(destinationPort)
        writer.writeUInt32BE(sequenceNumber)
        writer.writeUInt32BE(acknowledgmentNumber)
        writer.writeUInt16BE(offsetFlags)
        writer.writeUInt16BE(windowSize)
        writer.writeUInt16BE(0) // checksum placeholder
        writer.writeUInt16BE(urgentPointer)
        if !optBytes.isEmpty {
            writer.writeData(optBytes)
        }
        if !payload.isEmpty {
            writer.writeData(payload)
        }

        let checksum: UInt16
        if let override = checksumOverride {
            checksum = override
        } else if let ctx = pseudoHeader {
            switch ctx {
            case let .ipv4(src, dst):
                checksum = InternetChecksum.transportIPv4(
                    source: src, destination: dst, protocolNumber: IPProtocol.tcp.rawValue,
                    segment: writer.data, checksumOffset: 16
                )
            case let .ipv6(src, dst):
                checksum = InternetChecksum.transportIPv6(
                    source: src, destination: dst, nextHeader: IPProtocol.tcp.rawValue,
                    segment: writer.data, checksumOffset: 16
                )
            }
        } else {
            checksum = 0
        }
        writer.patchUInt16BE(checksum, at: 16)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader) throws -> (header: TCPHeader, rawSegment: Data, headerLength: Int) {
        let start = reader.offset
        let srcPort = try reader.readUInt16BE(layer: "TCP")
        let dstPort = try reader.readUInt16BE(layer: "TCP")
        let seq = try reader.readUInt32BE(layer: "TCP")
        let ack = try reader.readUInt32BE(layer: "TCP")
        let offsetFlags = try reader.readUInt16BE(layer: "TCP")
        let window = try reader.readUInt16BE(layer: "TCP")
        let checksum = try reader.readUInt16BE(layer: "TCP")
        let urg = try reader.readUInt16BE(layer: "TCP")

        let dataOffset = UInt8((offsetFlags >> 12) & 0x0F)
        let reserved = UInt8((offsetFlags >> 9) & 0x07)
        let flags = TCPFlags(rawValue: offsetFlags & 0x01FF)
        let hdrLen = Int(dataOffset) * 4
        guard hdrLen >= 20 else {
            throw PacketParseError.invalidField(layer: "TCP", field: "Data Offset", detail: "Data offset \(dataOffset) (< 5 words)")
        }
        let optLen = hdrLen - 20
        let optData = optLen > 0 ? try reader.readData(optLen, layer: "TCP") : Data()
        let options = TCPOption.decodeList(from: optData)
        let rawSegment = Data(reader.data[(reader.data.startIndex + start)..<reader.data.endIndex])

        let header = TCPHeader(
            sourcePort: srcPort,
            destinationPort: dstPort,
            sequenceNumber: seq,
            acknowledgmentNumber: ack,
            dataOffsetOverride: dataOffset,
            reserved: reserved,
            flags: flags,
            windowSize: window,
            checksumOverride: checksum,
            urgentPointer: urg,
            options: options
        )
        return (header, rawSegment, hdrLen)
    }

    public func dissectLayer(
        at byteOffset: Int,
        rawSegment: Data,
        headerLength: Int,
        pseudoHeader: PseudoHeaderContext?
    ) -> DissectedLayer {
        let base = byteOffset * 8
        let actualCS = checksumOverride ?? 0
        var csStatus: ChecksumStatus = .notApplicable
        var warnings: [String] = []

        if let ctx = pseudoHeader {
            let expected: UInt16
            switch ctx {
            case let .ipv4(src, dst):
                expected = InternetChecksum.transportIPv4(
                    source: src, destination: dst, protocolNumber: IPProtocol.tcp.rawValue,
                    segment: rawSegment, checksumOffset: 16
                )
            case let .ipv6(src, dst):
                expected = InternetChecksum.transportIPv6(
                    source: src, destination: dst, nextHeader: IPProtocol.tcp.rawValue,
                    segment: rawSegment, checksumOffset: 16
                )
            }
            if actualCS == expected {
                csStatus = .valid(actualCS)
            } else {
                csStatus = .invalid(actual: actualCS, expected: expected)
                warnings.append(String(format: "Invalid TCP checksum: got 0x%04x, expected 0x%04x (receiver will silently drop).", actualCS, expected))
            }
        }

        if let anomaly = flags.securityAnomalyNote {
            warnings.append(anomaly)
        }

        let checksumDisplay: String
        let checksumWarning: String?
        switch csStatus {
        case .valid(let v):
            checksumDisplay = String(format: "0x%04x (Valid)", v)
            checksumWarning = nil
        case let .invalid(actual, expected):
            checksumDisplay = String(format: "0x%04x (INVALID, expected 0x%04x)", actual, expected)
            checksumWarning = String(format: "Expected 0x%04x", expected)
        default:
            checksumDisplay = String(format: "0x%04x", actualCS)
            checksumWarning = nil
        }

        var fields: [PacketField] = [
            PacketField(
                id: "tcp.sport", layerName: "TCP", layerKind: .transport,
                name: "Source Port", shortLabel: "Src Port",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 16,
                displayValue: "\(sourcePort)", hexValue: String(format: "0x%04x", sourcePort),
                summary: "16-bit sending port (ephemeral range on macOS is 49152–65535).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.dport", layerName: "TCP", layerKind: .transport,
                name: "Destination Port", shortLabel: "Dst Port",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: "\(destinationPort)", hexValue: String(format: "0x%04x", destinationPort),
                summary: "16-bit target service port (e.g., 22=SSH, 80=HTTP, 443=HTTPS).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.seq", layerName: "TCP", layerKind: .transport,
                name: "Sequence Number", shortLabel: "Sequence Number",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 32,
                displayValue: "\(sequenceNumber)", hexValue: String(format: "0x%08x", sequenceNumber),
                summary: "Initial Sequence Number (ISN) when SYN=1, or byte offset of the first payload octet in this segment.",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.ack", layerName: "TCP", layerKind: .transport,
                name: "Acknowledgment Number", shortLabel: "Acknowledgment Number",
                frameBitOffset: base + 64, headerBitOffset: 64, bitLength: 32,
                displayValue: "\(acknowledgmentNumber)", hexValue: String(format: "0x%08x", acknowledgmentNumber),
                summary: "Next sequence number the sender expects to receive (valid when ACK flag=1; equals peer Seq + 1 after SYN).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.doff", layerName: "TCP", layerKind: .transport,
                name: "Data Offset", shortLabel: "Off",
                frameBitOffset: base + 96, headerBitOffset: 96, bitLength: 4,
                displayValue: "\(effectiveDataOffset) (\(headerLength) bytes)",
                hexValue: String(format: "0x%x", effectiveDataOffset),
                summary: "TCP header length in 32-bit words (5 = 20B minimum; >5 indicates TCP Options).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.res", layerName: "TCP", layerKind: .transport,
                name: "Reserved", shortLabel: "Res",
                frameBitOffset: base + 100, headerBitOffset: 100, bitLength: 3,
                displayValue: "\(reserved)", hexValue: String(format: "0x%x", reserved),
                summary: "Reserved bits (must be 0 in standard TCP).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.flags", layerName: "TCP", layerKind: .transport,
                name: "Control Flags", shortLabel: "Flags [\(flags.description)]",
                frameBitOffset: base + 103, headerBitOffset: 103, bitLength: 9,
                displayValue: String(format: "0x%03x (%@)", flags.rawValue, flags.description),
                hexValue: String(format: "0x%03x", flags.rawValue),
                summary: "9 control bits (NS, CWR, ECE, URG, ACK, PSH, RST, SYN, FIN) driving the TCP connection state machine.",
                rfcReference: "RFC 9293 §3.1",
                warning: flags.securityAnomalyNote
            ),
            PacketField(
                id: "tcp.window", layerName: "TCP", layerKind: .transport,
                name: "Window Size", shortLabel: "Window",
                frameBitOffset: base + 112, headerBitOffset: 112, bitLength: 16,
                displayValue: "\(windowSize) bytes", hexValue: String(format: "0x%04x", windowSize),
                summary: "Receive buffer space advertised by sender for flow control (scaled by WScale option after handshake).",
                rfcReference: "RFC 9293 §3.1"
            ),
            PacketField(
                id: "tcp.checksum", layerName: "TCP", layerKind: .transport,
                name: "Checksum", shortLabel: "Checksum",
                frameBitOffset: base + 128, headerBitOffset: 128, bitLength: 16,
                displayValue: checksumDisplay, hexValue: String(format: "0x%04x", actualCS),
                summary: "Mandatory checksum covering IP pseudo-header + TCP header + TCP payload.",
                rfcReference: "RFC 9293 §3.1",
                warning: checksumWarning
            ),
            PacketField(
                id: "tcp.urg", layerName: "TCP", layerKind: .transport,
                name: "Urgent Pointer", shortLabel: "Urgent Ptr",
                frameBitOffset: base + 144, headerBitOffset: 144, bitLength: 16,
                displayValue: "\(urgentPointer)", hexValue: String(format: "0x%04x", urgentPointer),
                summary: "Byte offset from Sequence Number pointing to urgent data (used only when URG=1).",
                rfcReference: "RFC 9293 §3.1"
            ),
        ]

        if headerLength > 20 {
            let optSummary = options.map(\.description).joined(separator: ", ")
            let optSlice = Data(rawSegment[(rawSegment.startIndex + 20)..<min(rawSegment.endIndex, rawSegment.startIndex + headerLength)])
            fields.append(
                PacketField(
                    id: "tcp.options", layerName: "TCP", layerKind: .transport,
                    name: "TCP Options", shortLabel: "Options (\(headerLength - 20)B)",
                    frameBitOffset: base + 160, headerBitOffset: 160, bitLength: (headerLength - 20) * 8,
                    displayValue: optSummary.isEmpty ? "\(headerLength - 20) bytes" : optSummary,
                    hexValue: optSlice.hexSpaced,
                    summary: "Negotiated extensions (MSS, Window Scale, SACK, Timestamps). Option order & values are a key OS fingerprint (p0f).",
                    rfcReference: "RFC 9293 / RFC 7323"
                )
            )
        }

        let payloadLen = max(0, rawSegment.count - headerLength)
        return DissectedLayer(
            id: "l4.tcp.\(byteOffset)",
            name: "TCP",
            kind: .transport,
            summary: "\(sourcePort) → \(destinationPort)  [\(flags.description)]  Seq=\(sequenceNumber) Ack=\(acknowledgmentNumber) Win=\(windowSize) Len=\(payloadLen)",
            byteOffset: byteOffset,
            byteLength: headerLength,
            fields: fields,
            warnings: warnings,
            checksumStatus: csStatus
        )
    }
}
