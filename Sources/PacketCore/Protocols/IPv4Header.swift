import Foundation

/// Standard IP protocol numbers (IANA).
public enum IPProtocol: UInt8, Codable, Sendable, CaseIterable {
    case icmp = 1
    case tcp = 6
    case udp = 17
    case icmpv6 = 58
    case raw = 255

    public var displayName: String {
        switch self {
        case .icmp: return "ICMP (1)"
        case .tcp: return "TCP (6)"
        case .udp: return "UDP (17)"
        case .icmpv6: return "ICMPv6 (58)"
        case .raw: return "Raw (255)"
        }
    }

    public static func label(for raw: UInt8) -> String {
        IPProtocol(rawValue: raw)?.displayName ?? "Proto \(raw)"
    }
}

/// RFC 791 IPv4 header with full low-level control (flags, fragmentation, options, checksum override).
public struct IPv4Header: Hashable, Codable, Sendable {
    public var version: UInt8         // 4 bits (4)
    public var ihlOverride: UInt8?    // 4 bits (nil = auto from options)
    public var dscp: UInt8            // 6 bits
    public var ecn: UInt8             // 2 bits
    public var totalLengthOverride: UInt16? // nil = auto
    public var identification: UInt16
    public var reservedFlag: Bool     // Evil bit (RFC 3514)
    public var dontFragment: Bool     // DF
    public var moreFragments: Bool    // MF
    public var fragmentOffset: UInt16 // 13 bits (in 8-byte units)
    public var ttl: UInt8
    public var protocolNumber: UInt8
    public var checksumOverride: UInt16? // nil = auto-calculate RFC 1071 checksum
    public var source: IPv4Address
    public var destination: IPv4Address
    public var options: Data          // Must be padded to 4-byte boundary on wire

    public init(
        version: UInt8 = 4,
        ihlOverride: UInt8? = nil,
        dscp: UInt8 = 0,
        ecn: UInt8 = 0,
        totalLengthOverride: UInt16? = nil,
        identification: UInt16 = 0x1337,
        reservedFlag: Bool = false,
        dontFragment: Bool = true,
        moreFragments: Bool = false,
        fragmentOffset: UInt16 = 0,
        ttl: UInt8 = 64,
        protocolNumber: UInt8 = IPProtocol.tcp.rawValue,
        checksumOverride: UInt16? = nil,
        source: IPv4Address = IPv4Address(10, 99, 0, 1),
        destination: IPv4Address = IPv4Address(10, 99, 0, 2),
        options: Data = Data()
    ) {
        self.version = version & 0x0F
        self.ihlOverride = ihlOverride
        self.dscp = dscp & 0x3F
        self.ecn = ecn & 0x03
        self.totalLengthOverride = totalLengthOverride
        self.identification = identification
        self.reservedFlag = reservedFlag
        self.dontFragment = dontFragment
        self.moreFragments = moreFragments
        self.fragmentOffset = fragmentOffset & 0x1FFF
        self.ttl = ttl
        self.protocolNumber = protocolNumber
        self.checksumOverride = checksumOverride
        self.source = source
        self.destination = destination
        self.options = options
    }

    public var paddedOptions: Data {
        guard !options.isEmpty else { return Data() }
        let rem = options.count % 4
        if rem == 0 { return options }
        var copy = options
        copy.append(Data(repeating: 0, count: 4 - rem))
        return copy
    }

    public var effectiveIHL: UInt8 {
        if let override = ihlOverride { return override & 0x0F }
        return UInt8(min(15, 5 + paddedOptions.count / 4))
    }

    public var headerByteLength: Int {
        20 + paddedOptions.count
    }

    public var flagsAndOffset: UInt16 {
        var flags: UInt16 = 0
        if reservedFlag { flags |= 0x8000 }
        if dontFragment { flags |= 0x4000 }
        if moreFragments { flags |= 0x2000 }
        return flags | (fragmentOffset & 0x1FFF)
    }

    public func encode(payloadLength: Int) -> Data {
        let opts = paddedOptions
        let totalLen = totalLengthOverride ?? UInt16(clamping: 20 + opts.count + payloadLength)
        var writer = ByteWriter(capacity: 20 + opts.count)
        writer.writeUInt8(((version & 0x0F) << 4) | (effectiveIHL & 0x0F))
        writer.writeUInt8(((dscp & 0x3F) << 2) | (ecn & 0x03))
        writer.writeUInt16BE(totalLen)
        writer.writeUInt16BE(identification)
        writer.writeUInt16BE(flagsAndOffset)
        writer.writeUInt8(ttl)
        writer.writeUInt8(protocolNumber)
        writer.writeUInt16BE(0) // Placeholder for checksum
        writer.writeBytes(source.bytes)
        writer.writeBytes(destination.bytes)
        if !opts.isEmpty {
            writer.writeData(opts)
        }
        let checksum = checksumOverride ?? InternetChecksum.compute(writer.data)
        writer.patchUInt16BE(checksum, at: 10)
        return writer.data
    }

    /// Splits a payload into valid RFC 791 IPv4 fragments using the specified fragment payload size (rounded down to multiple of 8 bytes).
    public func fragment(payload: Data, maxFragmentPayload: Int) -> [(header: IPv4Header, payload: Data)] {
        let chunkSize = max(8, (maxFragmentPayload / 8) * 8)
        guard payload.count > chunkSize else {
            return [(self, payload)]
        }
        var results: [(IPv4Header, Data)] = []
        var offset = 0
        while offset < payload.count {
            let end = min(payload.count, offset + chunkSize)
            let chunk = Data(payload[(payload.startIndex + offset)..<(payload.startIndex + end)])
            var fragHeader = self
            fragHeader.dontFragment = false
            fragHeader.moreFragments = end < payload.count
            fragHeader.fragmentOffset = UInt16(offset / 8)
            fragHeader.totalLengthOverride = nil
            results.append((fragHeader, chunk))
            offset = end
        }
        return results
    }

    public static func decode(from reader: inout ByteReader) throws -> (header: IPv4Header, rawHeader: Data, totalLength: UInt16) {
        let startOffset = reader.offset
        let verIHL = try reader.readUInt8(layer: "IPv4")
        let version = (verIHL >> 4) & 0x0F
        let ihl = verIHL & 0x0F
        guard version == 4 else {
            throw PacketParseError.invalidField(layer: "IPv4", field: "Version", detail: "Expected 4, got \(version)")
        }
        let headerBytesCount = Int(ihl) * 4
        guard headerBytesCount >= 20 else {
            throw PacketParseError.invalidField(layer: "IPv4", field: "IHL", detail: "IHL \(ihl) (< 5 words)")
        }
        let tos = try reader.readUInt8(layer: "IPv4")
        let totalLen = try reader.readUInt16BE(layer: "IPv4")
        let ident = try reader.readUInt16BE(layer: "IPv4")
        let flagsOff = try reader.readUInt16BE(layer: "IPv4")
        let ttl = try reader.readUInt8(layer: "IPv4")
        let proto = try reader.readUInt8(layer: "IPv4")
        let checksum = try reader.readUInt16BE(layer: "IPv4")
        let srcBytes = try reader.readBytes(4, layer: "IPv4")
        let dstBytes = try reader.readBytes(4, layer: "IPv4")

        let optLen = headerBytesCount - 20
        let opts = optLen > 0 ? try reader.readData(optLen, layer: "IPv4") : Data()

        let rawHeader = Data(reader.data[(reader.data.startIndex + startOffset)..<(reader.data.startIndex + startOffset + headerBytesCount)])

        let header = IPv4Header(
            version: version,
            ihlOverride: ihl,
            dscp: (tos >> 2) & 0x3F,
            ecn: tos & 0x03,
            totalLengthOverride: totalLen,
            identification: ident,
            reservedFlag: (flagsOff & 0x8000) != 0,
            dontFragment: (flagsOff & 0x4000) != 0,
            moreFragments: (flagsOff & 0x2000) != 0,
            fragmentOffset: flagsOff & 0x1FFF,
            ttl: ttl,
            protocolNumber: proto,
            checksumOverride: checksum,
            source: IPv4Address(bytes: srcBytes) ?? .zero,
            destination: IPv4Address(bytes: dstBytes) ?? .zero,
            options: opts
        )
        return (header, rawHeader, totalLen)
    }

    public func dissectLayer(at byteOffset: Int, rawHeader: Data, totalLength: UInt16) -> DissectedLayer {
        let base = byteOffset * 8
        let csCheck = InternetChecksum.verifyIPv4Header(rawHeader)
        let csStatus: ChecksumStatus = csCheck.valid
            ? .valid(csCheck.actual)
            : .invalid(actual: csCheck.actual, expected: csCheck.expected)

        var warnings: [String] = []
        if !csCheck.valid {
            warnings.append(String(format: "Invalid IPv4 header checksum: got 0x%04x, expected 0x%04x (routers/hosts will drop).", csCheck.actual, csCheck.expected))
        }
        if ttl <= 1 {
            warnings.append("TTL=\(ttl): Next router will drop this packet and return ICMP Time Exceeded (Type 11, Code 0).")
        }
        if reservedFlag {
            warnings.append("Reserved 'Evil Bit' (RFC 3514) is set.")
        }
        if moreFragments || fragmentOffset > 0 {
            warnings.append("IPv4 Fragment: offset=\(Int(fragmentOffset) * 8) bytes, MF=\(moreFragments ? 1 : 0).")
        }

        var flagNames: [String] = []
        if reservedFlag { flagNames.append("R") }
        if dontFragment { flagNames.append("DF") }
        if moreFragments { flagNames.append("MF") }
        let flagDisplay = flagNames.isEmpty ? "None (0)" : flagNames.joined(separator: "|")

        var fields: [PacketField] = [
            PacketField(
                id: "ipv4.version", layerName: "IPv4", layerKind: .network,
                name: "Version", shortLabel: "Ver",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 4,
                displayValue: "\(version)", hexValue: String(format: "0x%x", version),
                summary: "IP version (4 for IPv4).", rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.ihl", layerName: "IPv4", layerKind: .network,
                name: "Header Length (IHL)", shortLabel: "IHL",
                frameBitOffset: base + 4, headerBitOffset: 4, bitLength: 4,
                displayValue: "\(effectiveIHL) (\(Int(effectiveIHL) * 4) bytes)",
                hexValue: String(format: "0x%x", effectiveIHL),
                summary: "Internet Header Length in 32-bit words (5 = 20 bytes minimum; >5 means IP options present).",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.dscp", layerName: "IPv4", layerKind: .network,
                name: "DSCP", shortLabel: "DSCP",
                frameBitOffset: base + 8, headerBitOffset: 8, bitLength: 6,
                displayValue: "\(dscp)", hexValue: String(format: "0x%02x", dscp),
                summary: "Differentiated Services Code Point for QoS traffic classification.",
                rfcReference: "RFC 2474"
            ),
            PacketField(
                id: "ipv4.ecn", layerName: "IPv4", layerKind: .network,
                name: "ECN", shortLabel: "ECN",
                frameBitOffset: base + 14, headerBitOffset: 14, bitLength: 2,
                displayValue: "\(ecn)", hexValue: String(format: "0x%x", ecn),
                summary: "Explicit Congestion Notification bits (00=Not-ECT, 11=Congestion Experienced).",
                rfcReference: "RFC 3168"
            ),
            PacketField(
                id: "ipv4.totlen", layerName: "IPv4", layerKind: .network,
                name: "Total Length", shortLabel: "Total Length",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: "\(totalLength) bytes",
                hexValue: String(format: "0x%04x", totalLength),
                summary: "Total IPv4 datagram size in bytes (header + payload).",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.id", layerName: "IPv4", layerKind: .network,
                name: "Identification", shortLabel: "Identification",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 16,
                displayValue: String(format: "0x%04x (%u)", identification, identification),
                hexValue: String(format: "0x%04x", identification),
                summary: "Groups fragments belonging to the same original IPv4 datagram during reassembly.",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.flags", layerName: "IPv4", layerKind: .network,
                name: "Flags", shortLabel: "Flags",
                frameBitOffset: base + 48, headerBitOffset: 48, bitLength: 3,
                displayValue: flagDisplay,
                hexValue: String(format: "0x%x", (flagsAndOffset >> 13) & 0x7),
                summary: "Bit 0: Reserved, Bit 1: Don't Fragment (DF), Bit 2: More Fragments (MF).",
                rfcReference: "RFC 791 §3.1",
                warning: reservedFlag ? "RFC 3514 Evil Bit set" : nil
            ),
            PacketField(
                id: "ipv4.fragoff", layerName: "IPv4", layerKind: .network,
                name: "Fragment Offset", shortLabel: "Frag Offset",
                frameBitOffset: base + 51, headerBitOffset: 51, bitLength: 13,
                displayValue: "\(fragmentOffset) (\(Int(fragmentOffset) * 8) bytes)",
                hexValue: String(format: "0x%04x", fragmentOffset),
                summary: "Offset of this fragment relative to the original payload, measured in 8-byte blocks.",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.ttl", layerName: "IPv4", layerKind: .network,
                name: "Time To Live", shortLabel: "TTL",
                frameBitOffset: base + 64, headerBitOffset: 64, bitLength: 8,
                displayValue: "\(ttl)",
                hexValue: String(format: "0x%02x", ttl),
                summary: "Max router hops before discard. Common OS defaults: Linux/macOS=64, Windows=128, Cisco=255.",
                rfcReference: "RFC 791 §3.1",
                warning: ttl <= 1 ? "Expires at next hop (traceroute behavior)" : nil
            ),
            PacketField(
                id: "ipv4.proto", layerName: "IPv4", layerKind: .network,
                name: "Protocol", shortLabel: "Proto",
                frameBitOffset: base + 72, headerBitOffset: 72, bitLength: 8,
                displayValue: IPProtocol.label(for: protocolNumber),
                hexValue: String(format: "0x%02x", protocolNumber),
                summary: "Next encapsulated protocol (1=ICMP, 6=TCP, 17=UDP).",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.checksum", layerName: "IPv4", layerKind: .network,
                name: "Header Checksum", shortLabel: "Checksum",
                frameBitOffset: base + 80, headerBitOffset: 80, bitLength: 16,
                displayValue: csCheck.valid
                    ? String(format: "0x%04x (Valid)", csCheck.actual)
                    : String(format: "0x%04x (INVALID, expected 0x%04x)", csCheck.actual, csCheck.expected),
                hexValue: String(format: "0x%04x", csCheck.actual),
                summary: "RFC 1071 16-bit one's complement checksum covering only the IPv4 header (recomputed at every hop as TTL decrements).",
                rfcReference: "RFC 791 / RFC 1071",
                warning: csCheck.valid ? nil : String(format: "Checksum mismatch (expected 0x%04x)", csCheck.expected)
            ),
            PacketField(
                id: "ipv4.src", layerName: "IPv4", layerKind: .network,
                name: "Source IP Address", shortLabel: "Source IP",
                frameBitOffset: base + 96, headerBitOffset: 96, bitLength: 32,
                displayValue: source.description,
                hexValue: Data(source.bytes).hexSpaced,
                summary: "32-bit IPv4 source address.",
                rfcReference: "RFC 791 §3.1"
            ),
            PacketField(
                id: "ipv4.dst", layerName: "IPv4", layerKind: .network,
                name: "Destination IP Address", shortLabel: "Destination IP",
                frameBitOffset: base + 128, headerBitOffset: 128, bitLength: 32,
                displayValue: destination.description,
                hexValue: Data(destination.bytes).hexSpaced,
                summary: "32-bit IPv4 destination address used for L3 routing lookups.",
                rfcReference: "RFC 791 §3.1"
            ),
        ]

        if !options.isEmpty {
            fields.append(
                PacketField(
                    id: "ipv4.options", layerName: "IPv4", layerKind: .network,
                    name: "IP Options", shortLabel: "Options (\(options.count)B)",
                    frameBitOffset: base + 160, headerBitOffset: 160, bitLength: options.count * 8,
                    displayValue: "\(options.count) bytes",
                    hexValue: options.hexSpaced,
                    summary: "Optional IPv4 header extensions (e.g., Record Route, Timestamp, Router Alert).",
                    rfcReference: "RFC 791 §3.1"
                )
            )
        }

        return DissectedLayer(
            id: "l3.ipv4.\(byteOffset)",
            name: "IPv4",
            kind: .network,
            summary: "\(source) → \(destination)  TTL=\(ttl)  \(IPProtocol.label(for: protocolNumber))",
            byteOffset: byteOffset,
            byteLength: rawHeader.count,
            fields: fields,
            warnings: warnings,
            checksumStatus: csStatus
        )
    }
}
