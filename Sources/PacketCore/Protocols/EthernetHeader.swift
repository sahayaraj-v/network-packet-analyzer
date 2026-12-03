import Foundation

/// Well-known IEEE 802.3 / Ethernet II EtherType values.
public enum EtherType: UInt16, Codable, Sendable, CaseIterable {
    case ipv4 = 0x0800
    case arp = 0x0806
    case vlan8021Q = 0x8100
    case ipv6 = 0x86DD
    case qinq8021AD = 0x88A8

    public var displayName: String {
        switch self {
        case .ipv4: return "IPv4 (0x0800)"
        case .arp: return "ARP (0x0806)"
        case .vlan8021Q: return "802.1Q VLAN (0x8100)"
        case .ipv6: return "IPv6 (0x86DD)"
        case .qinq8021AD: return "802.1ad QinQ (0x88A8)"
        }
    }

    public static func label(for raw: UInt16) -> String {
        EtherType(rawValue: raw)?.displayName ?? String(format: "0x%04x", raw)
    }
}

/// IEEE 802.1Q / 802.1ad VLAN tag (4 bytes, stackable for QinQ).
public struct VLANTag: Hashable, Codable, Sendable {
    /// Tag Protocol Identifier (0x8100 for 802.1Q, 0x88A8 for 802.1ad S-Tag).
    public var tpid: UInt16
    /// Priority Code Point (3 bits, 0...7).
    public var pcp: UInt8
    /// Drop Eligible Indicator (1 bit).
    public var dei: Bool
    /// VLAN Identifier (12 bits, 0...4095).
    public var vid: UInt16

    public init(tpid: UInt16 = EtherType.vlan8021Q.rawValue, pcp: UInt8 = 0, dei: Bool = false, vid: UInt16 = 10) {
        self.tpid = tpid
        self.pcp = pcp & 0x07
        self.dei = dei
        self.vid = vid & 0x0FFF
    }

    public var tci: UInt16 {
        (UInt16(pcp & 0x07) << 13) | (dei ? 0x1000 : 0) | (vid & 0x0FFF)
    }

    public func encode(into writer: inout ByteWriter) {
        writer.writeUInt16BE(tpid)
        writer.writeUInt16BE(tci)
    }

    public static func decode(from reader: inout ByteReader, tpid: UInt16) throws -> VLANTag {
        let tci = try reader.readUInt16BE(layer: "802.1Q")
        let pcp = UInt8((tci >> 13) & 0x07)
        let dei = ((tci >> 12) & 0x01) != 0
        let vid = tci & 0x0FFF
        return VLANTag(tpid: tpid, pcp: pcp, dei: dei, vid: vid)
    }
}

/// Layer 2 Ethernet II header (14 bytes base + 4 bytes per optional VLAN tag).
public struct EthernetHeader: Hashable, Codable, Sendable {
    public var destination: MACAddress
    public var source: MACAddress
    public var vlanTags: [VLANTag]
    public var etherType: UInt16

    public init(
        destination: MACAddress = .broadcast,
        source: MACAddress = MACAddress(0x02, 0x00, 0x00, 0x00, 0x00, 0x01),
        vlanTags: [VLANTag] = [],
        etherType: UInt16 = EtherType.ipv4.rawValue
    ) {
        self.destination = destination
        self.source = source
        self.vlanTags = vlanTags
        self.etherType = etherType
    }

    public var byteLength: Int {
        14 + vlanTags.count * 4
    }

    public func encode() -> Data {
        var writer = ByteWriter(capacity: byteLength)
        writer.writeBytes(destination.bytes)
        writer.writeBytes(source.bytes)
        for tag in vlanTags {
            tag.encode(into: &writer)
        }
        writer.writeUInt16BE(etherType)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader) throws -> EthernetHeader {
        let dstBytes = try reader.readBytes(6, layer: "Ethernet II")
        let srcBytes = try reader.readBytes(6, layer: "Ethernet II")
        var tags: [VLANTag] = []
        var nextType = try reader.readUInt16BE(layer: "Ethernet II")

        // Support stacked 802.1Q / 802.1ad QinQ tags (cap at 4 for safety).
        while (nextType == EtherType.vlan8021Q.rawValue || nextType == EtherType.qinq8021AD.rawValue) && tags.count < 4 {
            let tag = try VLANTag.decode(from: &reader, tpid: nextType)
            tags.append(tag)
            nextType = try reader.readUInt16BE(layer: "802.1Q")
        }

        return EthernetHeader(
            destination: MACAddress(bytes: dstBytes) ?? .zero,
            source: MACAddress(bytes: srcBytes) ?? .zero,
            vlanTags: tags,
            etherType: nextType
        )
    }

    public func dissectLayer(at byteOffset: Int) -> DissectedLayer {
        let baseBit = byteOffset * 8
        var fields: [PacketField] = [
            PacketField(
                id: "eth.dst",
                layerName: "Ethernet II",
                layerKind: .link,
                name: "Destination MAC",
                shortLabel: "Dst MAC",
                frameBitOffset: baseBit,
                headerBitOffset: 0,
                bitLength: 48,
                displayValue: destination.description + (destination.isBroadcast ? " (Broadcast)" : ""),
                hexValue: Data(destination.bytes).hexSpaced,
                summary: "48-bit Layer 2 target hardware address. Switches forward frames using this MAC.",
                rfcReference: "IEEE 802.3 §3.2.3"
            ),
            PacketField(
                id: "eth.src",
                layerName: "Ethernet II",
                layerKind: .link,
                name: "Source MAC",
                shortLabel: "Src MAC",
                frameBitOffset: baseBit + 48,
                headerBitOffset: 48,
                bitLength: 48,
                displayValue: source.description + (source.isLocallyAdministered ? " (LAA)" : ""),
                hexValue: Data(source.bytes).hexSpaced,
                summary: "48-bit sender hardware address. Note: Wi-Fi APs typically drop frames with spoofed source MACs.",
                rfcReference: "IEEE 802.3 §3.2.4"
            ),
        ]

        var bitCursor = 96
        for (idx, tag) in vlanTags.enumerated() {
            fields.append(contentsOf: [
                PacketField(
                    id: "eth.vlan.\(idx).tpid",
                    layerName: "Ethernet II",
                    layerKind: .link,
                    name: "VLAN #\(idx + 1) TPID",
                    shortLabel: "TPID",
                    frameBitOffset: baseBit + bitCursor,
                    headerBitOffset: bitCursor,
                    bitLength: 16,
                    displayValue: EtherType.label(for: tag.tpid),
                    hexValue: String(format: "0x%04x", tag.tpid),
                    summary: "Tag Protocol Identifier marking an 802.1Q (0x8100) or 802.1ad QinQ (0x88A8) tag.",
                    rfcReference: "IEEE 802.1Q"
                ),
                PacketField(
                    id: "eth.vlan.\(idx).pcp",
                    layerName: "Ethernet II",
                    layerKind: .link,
                    name: "VLAN #\(idx + 1) PCP",
                    shortLabel: "PCP",
                    frameBitOffset: baseBit + bitCursor + 16,
                    headerBitOffset: bitCursor + 16,
                    bitLength: 3,
                    displayValue: "\(tag.pcp)",
                    hexValue: String(format: "0x%x", tag.pcp),
                    summary: "3-bit CoS Priority Code Point (0=Best Effort, 7=Network Control).",
                    rfcReference: "IEEE 802.1Q"
                ),
                PacketField(
                    id: "eth.vlan.\(idx).dei",
                    layerName: "Ethernet II",
                    layerKind: .link,
                    name: "VLAN #\(idx + 1) DEI",
                    shortLabel: "DEI",
                    frameBitOffset: baseBit + bitCursor + 19,
                    headerBitOffset: bitCursor + 19,
                    bitLength: 1,
                    displayValue: tag.dei ? "1" : "0",
                    hexValue: tag.dei ? "1" : "0",
                    summary: "Drop Eligible Indicator: marks frames eligible to be dropped under congestion.",
                    rfcReference: "IEEE 802.1Q"
                ),
                PacketField(
                    id: "eth.vlan.\(idx).vid",
                    layerName: "Ethernet II",
                    layerKind: .link,
                    name: "VLAN #\(idx + 1) VID",
                    shortLabel: "VID",
                    frameBitOffset: baseBit + bitCursor + 20,
                    headerBitOffset: bitCursor + 20,
                    bitLength: 12,
                    displayValue: "\(tag.vid)",
                    hexValue: String(format: "0x%03x", tag.vid),
                    summary: "12-bit VLAN Identifier (1–4094). Segments broadcast domains at Layer 2.",
                    rfcReference: "IEEE 802.1Q"
                ),
            ])
            bitCursor += 32
        }

        fields.append(
            PacketField(
                id: "eth.type",
                layerName: "Ethernet II",
                layerKind: .link,
                name: "EtherType",
                shortLabel: "Type",
                frameBitOffset: baseBit + bitCursor,
                headerBitOffset: bitCursor,
                bitLength: 16,
                displayValue: EtherType.label(for: etherType),
                hexValue: String(format: "0x%04x", etherType),
                summary: "Identifies the encapsulated Layer 3 protocol (e.g., 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6).",
                rfcReference: "IEEE 802.3 §3.2.6"
            )
        )

        let vlanNote = vlanTags.isEmpty ? "" : " [VLAN \(vlanTags.map { "\($0.vid)" }.joined(separator: "/"))]"
        return DissectedLayer(
            id: "l2.eth.\(byteOffset)",
            name: "Ethernet II",
            kind: .link,
            summary: "\(source) → \(destination)\(vlanNote) (\(EtherType.label(for: etherType)))",
            byteOffset: byteOffset,
            byteLength: byteLength,
            fields: fields
        )
    }
}
