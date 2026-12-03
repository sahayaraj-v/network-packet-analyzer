import Foundation

/// RFC 792 ICMPv4 and RFC 4443 ICMPv6 header + payload (with embedded original IPv4+8B error correlation).
public struct ICMPHeader: Hashable, Codable, Sendable {
    public var isIPv6: Bool
    public var type: UInt8
    public var code: UInt8
    public var checksumOverride: UInt16?
    /// For Echo Request/Reply: identifier & sequence; for other messages, the 4-byte "rest of header".
    public var identifier: UInt16
    public var sequence: UInt16
    public var payload: Data

    public init(
        isIPv6: Bool = false,
        type: UInt8 = 8, // 8 = IPv4 Echo Request, 128 = IPv6 Echo Request
        code: UInt8 = 0,
        checksumOverride: UInt16? = nil,
        identifier: UInt16 = 0x1234,
        sequence: UInt16 = 1,
        payload: Data = Data("PacketCraft-Echo".utf8)
    ) {
        self.isIPv6 = isIPv6
        self.type = type
        self.code = code
        self.checksumOverride = checksumOverride
        self.identifier = identifier
        self.sequence = sequence
        self.payload = payload
    }

    public var typeDescription: String {
        if isIPv6 {
            switch (type, code) {
            case (1, 0): return "Dest Unreachable (No Route)"
            case (1, 4): return "Dest Unreachable (Port Unreachable)"
            case (2, _): return "Packet Too Big"
            case (3, 0): return "Time Exceeded (Hop Limit)"
            case (128, 0): return "Echo Request"
            case (129, 0): return "Echo Reply"
            case (135, 0): return "Neighbor Solicitation (NDP)"
            case (136, 0): return "Neighbor Advertisement (NDP)"
            default: return "ICMPv6 Type \(type) Code \(code)"
            }
        } else {
            switch (type, code) {
            case (0, 0): return "Echo Reply"
            case (3, 0): return "Dest Unreachable (Net)"
            case (3, 1): return "Dest Unreachable (Host)"
            case (3, 2): return "Dest Unreachable (Protocol)"
            case (3, 3): return "Dest Unreachable (Port Unreachable)"
            case (3, 4): return "Dest Unreachable (Fragmentation Needed / DF Set)"
            case (5, _): return "Redirect"
            case (8, 0): return "Echo Request"
            case (11, 0): return "Time Exceeded (TTL Expired in Transit)"
            case (11, 1): return "Time Exceeded (Fragment Reassembly)"
            default: return "ICMP Type \(type) Code \(code)"
            }
        }
    }

    public var isErrorMessage: Bool {
        if isIPv6 {
            return type < 128
        }
        return type == 3 || type == 4 || type == 5 || type == 11 || type == 12
    }

    /// Encodes ICMPv4 (or ICMPv6 when `ipv6Pseudo` is supplied).
    public func encode(ipv6Pseudo: (src: IPv6Address, dst: IPv6Address)? = nil) -> Data {
        var writer = ByteWriter(capacity: 8 + payload.count)
        writer.writeUInt8(type)
        writer.writeUInt8(code)
        writer.writeUInt16BE(0) // checksum placeholder
        writer.writeUInt16BE(identifier)
        writer.writeUInt16BE(sequence)
        writer.writeData(payload)

        let computed: UInt16
        if let override = checksumOverride {
            computed = override
        } else if isIPv6, let pseudo = ipv6Pseudo {
            computed = InternetChecksum.transportIPv6(
                source: pseudo.src,
                destination: pseudo.dst,
                nextHeader: IPProtocol.icmpv6.rawValue,
                segment: writer.data,
                checksumOffset: 2
            )
        } else {
            computed = InternetChecksum.compute(writer.data)
        }
        writer.patchUInt16BE(computed, at: 2)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader, isIPv6: Bool) throws -> (header: ICMPHeader, rawBytes: Data) {
        let start = reader.offset
        let type = try reader.readUInt8(layer: isIPv6 ? "ICMPv6" : "ICMP")
        let code = try reader.readUInt8(layer: isIPv6 ? "ICMPv6" : "ICMP")
        let cs = try reader.readUInt16BE(layer: isIPv6 ? "ICMPv6" : "ICMP")
        let ident = try reader.readUInt16BE(layer: isIPv6 ? "ICMPv6" : "ICMP")
        let seq = try reader.readUInt16BE(layer: isIPv6 ? "ICMPv6" : "ICMP")
        let payload = reader.readRemainingData()
        let raw = Data(reader.data[(reader.data.startIndex + start)..<reader.data.endIndex])
        let header = ICMPHeader(
            isIPv6: isIPv6,
            type: type,
            code: code,
            checksumOverride: cs,
            identifier: ident,
            sequence: seq,
            payload: payload
        )
        return (header, raw)
    }

    /// If this is an ICMPv4 error (e.g., Time Exceeded / Port Unreachable), parses the embedded original IPv4 header + first 8 bytes of L4 header for flow correlation.
    public var embeddedOriginalProbe: EmbeddedICMPProbe? {
        guard !isIPv6, isErrorMessage, payload.count >= 28 else { return nil }
        var reader = ByteReader(payload)
        guard let (origIP, _, _) = try? IPv4Header.decode(from: &reader) else { return nil }
        let l4Bytes = (try? reader.readBytes(min(8, reader.remaining), layer: "ICMP Embedded")) ?? []
        var srcPort: UInt16?
        var dstPort: UInt16?
        var icmpID: UInt16?
        var icmpSeq: UInt16?
        if l4Bytes.count >= 4 && (origIP.protocolNumber == IPProtocol.tcp.rawValue || origIP.protocolNumber == IPProtocol.udp.rawValue) {
            srcPort = (UInt16(l4Bytes[0]) << 8) | UInt16(l4Bytes[1])
            dstPort = (UInt16(l4Bytes[2]) << 8) | UInt16(l4Bytes[3])
        } else if l4Bytes.count >= 8 && origIP.protocolNumber == IPProtocol.icmp.rawValue {
            icmpID = (UInt16(l4Bytes[4]) << 8) | UInt16(l4Bytes[5])
            icmpSeq = (UInt16(l4Bytes[6]) << 8) | UInt16(l4Bytes[7])
        }
        return EmbeddedICMPProbe(
            originalSourceIP: origIP.source,
            originalDestinationIP: origIP.destination,
            originalProtocol: origIP.protocolNumber,
            originalSrcPort: srcPort,
            originalDstPort: dstPort,
            originalICMPID: icmpID,
            originalICMPSeq: icmpSeq
        )
    }

    public func dissectLayer(
        at byteOffset: Int,
        rawBytes: Data,
        ipv6Pseudo: (src: IPv6Address, dst: IPv6Address)? = nil
    ) -> DissectedLayer {
        let base = byteOffset * 8
        let layerName = isIPv6 ? "ICMPv6" : "ICMP"
        let rfc = isIPv6 ? "RFC 4443" : "RFC 792"

        let actualCS = checksumOverride ?? 0
        let expectedCS: UInt16
        if isIPv6, let pseudo = ipv6Pseudo {
            expectedCS = InternetChecksum.transportIPv6(
                source: pseudo.src,
                destination: pseudo.dst,
                nextHeader: IPProtocol.icmpv6.rawValue,
                segment: rawBytes,
                checksumOffset: 2
            )
        } else {
            expectedCS = InternetChecksum.verifyICMPv4(rawBytes).expected
        }
        let validCS = actualCS == expectedCS
        let csStatus: ChecksumStatus = validCS
            ? .valid(actualCS)
            : .invalid(actual: actualCS, expected: expectedCS)

        var warnings: [String] = []
        if !validCS {
            warnings.append(String(format: "Invalid \(layerName) checksum: got 0x%04x, expected 0x%04x.", actualCS, expectedCS))
        }

        var fields: [PacketField] = [
            PacketField(
                id: "icmp.type", layerName: layerName, layerKind: .network,
                name: "Type", shortLabel: "Type",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 8,
                displayValue: "\(type) (\(typeDescription))",
                hexValue: String(format: "0x%02x", type),
                summary: "Identifies the ICMP control or error message category (e.g., 8=Echo Request, 0=Echo Reply, 11=Time Exceeded, 3=Dest Unreachable).",
                rfcReference: rfc
            ),
            PacketField(
                id: "icmp.code", layerName: layerName, layerKind: .network,
                name: "Code", shortLabel: "Code",
                frameBitOffset: base + 8, headerBitOffset: 8, bitLength: 8,
                displayValue: "\(code)",
                hexValue: String(format: "0x%02x", code),
                summary: "Sub-type giving the specific reason (e.g., Type 3 Code 3 = Port Unreachable; Type 11 Code 0 = TTL expired).",
                rfcReference: rfc
            ),
            PacketField(
                id: "icmp.checksum", layerName: layerName, layerKind: .network,
                name: "Checksum", shortLabel: "Checksum",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: validCS
                    ? String(format: "0x%04x (Valid)", actualCS)
                    : String(format: "0x%04x (INVALID, expected 0x%04x)", actualCS, expectedCS),
                hexValue: String(format: "0x%04x", actualCS),
                summary: isIPv6
                    ? "Covers IPv6 pseudo-header + entire ICMPv6 message."
                    : "RFC 1071 one's complement checksum covering the entire ICMP header + payload.",
                rfcReference: rfc,
                warning: validCS ? nil : String(format: "Expected 0x%04x", expectedCS)
            ),
            PacketField(
                id: "icmp.id", layerName: layerName, layerKind: .network,
                name: isErrorMessage ? "Unused / Next-Hop MTU" : "Identifier",
                shortLabel: isErrorMessage ? "Unused/MTU" : "ID",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 16,
                displayValue: String(format: "0x%04x (%u)", identifier, identifier),
                hexValue: String(format: "0x%04x", identifier),
                summary: isErrorMessage
                    ? "Unused (0) or Next-Hop MTU for Path MTU Discovery (Type 3 Code 4)."
                    : "Matches Echo Replies back to the originating client process/session.",
                rfcReference: rfc
            ),
            PacketField(
                id: "icmp.seq", layerName: layerName, layerKind: .network,
                name: isErrorMessage ? "Rest of Header (Low 16b)" : "Sequence Number",
                shortLabel: isErrorMessage ? "Header Low" : "Seq",
                frameBitOffset: base + 48, headerBitOffset: 48, bitLength: 16,
                displayValue: "\(sequence)",
                hexValue: String(format: "0x%04x", sequence),
                summary: isErrorMessage
                    ? "Lower 16 bits of ICMP message-specific 32-bit header."
                    : "Monotonically increasing probe sequence number used to track packet loss and RTT.",
                rfcReference: rfc
            ),
        ]

        if !payload.isEmpty {
            let extraSummary: String
            if let embedded = embeddedOriginalProbe {
                extraSummary = "Contains original offending IPv4 header (\(embedded.originalSourceIP) → \(embedded.originalDestinationIP), \(IPProtocol.label(for: embedded.originalProtocol))) + first 8 bytes of L4 header for matching."
            } else {
                extraSummary = "\(payload.count) bytes of ICMP data echoed back by the target."
            }
            fields.append(
                PacketField(
                    id: "icmp.payload", layerName: layerName, layerKind: .network,
                    name: embeddedOriginalProbe != nil ? "Embedded Original Packet" : "Payload Data",
                    shortLabel: "Data (\(payload.count)B)",
                    frameBitOffset: base + 64, headerBitOffset: 64, bitLength: payload.count * 8,
                    displayValue: "\(payload.count) bytes",
                    hexValue: payload.hexSpaced,
                    summary: extraSummary,
                    rfcReference: rfc
                )
            )
        }

        let summary = isErrorMessage
            ? typeDescription
            : "\(typeDescription)  id=0x\(String(format: "%04x", identifier)) seq=\(sequence)"

        return DissectedLayer(
            id: "l3.\(layerName.lowercased()).\(byteOffset)",
            name: layerName,
            kind: .network,
            summary: summary,
            byteOffset: byteOffset,
            byteLength: rawBytes.count,
            fields: fields,
            warnings: warnings,
            checksumStatus: csStatus
        )
    }
}

/// Extracted original packet metadata from inside an ICMPv4 Error payload (Time Exceeded / Dest Unreachable).
public struct EmbeddedICMPProbe: Hashable, Codable, Sendable {
    public let originalSourceIP: IPv4Address
    public let originalDestinationIP: IPv4Address
    public let originalProtocol: UInt8
    public let originalSrcPort: UInt16?
    public let originalDstPort: UInt16?
    public let originalICMPID: UInt16?
    public let originalICMPSeq: UInt16?
}
