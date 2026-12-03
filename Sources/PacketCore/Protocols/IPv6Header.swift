import Foundation

/// RFC 8200 IPv6 fixed header (40 bytes).
public struct IPv6Header: Hashable, Codable, Sendable {
    public var version: UInt8            // 4 bits (6)
    public var trafficClass: UInt8       // 8 bits (DSCP + ECN)
    public var flowLabel: UInt32         // 20 bits
    public var payloadLengthOverride: UInt16?
    public var nextHeader: UInt8         // 6=TCP, 17=UDP, 58=ICMPv6
    public var hopLimit: UInt8           // Equivalent of IPv4 TTL
    public var source: IPv6Address
    public var destination: IPv6Address

    public init(
        version: UInt8 = 6,
        trafficClass: UInt8 = 0,
        flowLabel: UInt32 = 0,
        payloadLengthOverride: UInt16? = nil,
        nextHeader: UInt8 = IPProtocol.icmpv6.rawValue,
        hopLimit: UInt8 = 64,
        source: IPv6Address = IPv6Address("fe80::1")!,
        destination: IPv6Address = IPv6Address("fe80::2")!
    ) {
        self.version = version & 0x0F
        self.trafficClass = trafficClass
        self.flowLabel = flowLabel & 0x000F_FFFF
        self.payloadLengthOverride = payloadLengthOverride
        self.nextHeader = nextHeader
        self.hopLimit = hopLimit
        self.source = source
        self.destination = destination
    }

    public var headerByteLength: Int { 40 }

    public func encode(payloadLength: Int) -> Data {
        let payLen = payloadLengthOverride ?? UInt16(clamping: payloadLength)
        let firstWord: UInt32 = (UInt32(version & 0x0F) << 28)
            | (UInt32(trafficClass) << 20)
            | (flowLabel & 0x000F_FFFF)
        var writer = ByteWriter(capacity: 40)
        writer.writeUInt32BE(firstWord)
        writer.writeUInt16BE(payLen)
        writer.writeUInt8(nextHeader)
        writer.writeUInt8(hopLimit)
        writer.writeBytes(source.bytes)
        writer.writeBytes(destination.bytes)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader) throws -> (header: IPv6Header, payloadLength: UInt16) {
        let firstWord = try reader.readUInt32BE(layer: "IPv6")
        let version = UInt8((firstWord >> 28) & 0x0F)
        guard version == 6 else {
            throw PacketParseError.invalidField(layer: "IPv6", field: "Version", detail: "Expected 6, got \(version)")
        }
        let tc = UInt8((firstWord >> 20) & 0xFF)
        let flow = firstWord & 0x000F_FFFF
        let payLen = try reader.readUInt16BE(layer: "IPv6")
        let nextHdr = try reader.readUInt8(layer: "IPv6")
        let hop = try reader.readUInt8(layer: "IPv6")
        let srcBytes = try reader.readBytes(16, layer: "IPv6")
        let dstBytes = try reader.readBytes(16, layer: "IPv6")
        let header = IPv6Header(
            version: version,
            trafficClass: tc,
            flowLabel: flow,
            payloadLengthOverride: payLen,
            nextHeader: nextHdr,
            hopLimit: hop,
            source: IPv6Address(bytes: srcBytes) ?? .zero,
            destination: IPv6Address(bytes: dstBytes) ?? .zero
        )
        return (header, payLen)
    }

    public func dissectLayer(at byteOffset: Int, payloadLength: UInt16) -> DissectedLayer {
        let base = byteOffset * 8
        var warnings: [String] = []
        if hopLimit <= 1 {
            warnings.append("Hop Limit=\(hopLimit): Next router will drop and return ICMPv6 Time Exceeded.")
        }

        let fields: [PacketField] = [
            PacketField(
                id: "ipv6.version", layerName: "IPv6", layerKind: .network,
                name: "Version", shortLabel: "Ver",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 4,
                displayValue: "\(version)", hexValue: String(format: "0x%x", version),
                summary: "IP version (6 for IPv6).", rfcReference: "RFC 8200 §3"
            ),
            PacketField(
                id: "ipv6.tc", layerName: "IPv6", layerKind: .network,
                name: "Traffic Class", shortLabel: "TC",
                frameBitOffset: base + 4, headerBitOffset: 4, bitLength: 8,
                displayValue: String(format: "0x%02x", trafficClass),
                hexValue: String(format: "0x%02x", trafficClass),
                summary: "6-bit DSCP + 2-bit ECN for QoS and congestion signaling.",
                rfcReference: "RFC 8200 §7"
            ),
            PacketField(
                id: "ipv6.flow", layerName: "IPv6", layerKind: .network,
                name: "Flow Label", shortLabel: "Flow Label",
                frameBitOffset: base + 12, headerBitOffset: 12, bitLength: 20,
                displayValue: String(format: "0x%05x", flowLabel),
                hexValue: String(format: "0x%05x", flowLabel),
                summary: "20-bit flow identifier used for stateless ECMP load balancing.",
                rfcReference: "RFC 6437"
            ),
            PacketField(
                id: "ipv6.paylen", layerName: "IPv6", layerKind: .network,
                name: "Payload Length", shortLabel: "Payload Len",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 16,
                displayValue: "\(payloadLength) bytes",
                hexValue: String(format: "0x%04x", payloadLength),
                summary: "Length of payload following the fixed 40-byte IPv6 header (includes extension headers).",
                rfcReference: "RFC 8200 §3"
            ),
            PacketField(
                id: "ipv6.next", layerName: "IPv6", layerKind: .network,
                name: "Next Header", shortLabel: "Next Hdr",
                frameBitOffset: base + 48, headerBitOffset: 48, bitLength: 8,
                displayValue: IPProtocol.label(for: nextHeader),
                hexValue: String(format: "0x%02x", nextHeader),
                summary: "Identifies the next extension header or L4 protocol (6=TCP, 17=UDP, 58=ICMPv6).",
                rfcReference: "RFC 8200 §3"
            ),
            PacketField(
                id: "ipv6.hop", layerName: "IPv6", layerKind: .network,
                name: "Hop Limit", shortLabel: "Hop Limit",
                frameBitOffset: base + 56, headerBitOffset: 56, bitLength: 8,
                displayValue: "\(hopLimit)",
                hexValue: String(format: "0x%02x", hopLimit),
                summary: "Decremented by 1 at each router; discarded when it reaches 0. Notice IPv6 has NO header checksum.",
                rfcReference: "RFC 8200 §3",
                warning: hopLimit <= 1 ? "Expires at next hop" : nil
            ),
            PacketField(
                id: "ipv6.src", layerName: "IPv6", layerKind: .network,
                name: "Source Address", shortLabel: "Source IPv6",
                frameBitOffset: base + 64, headerBitOffset: 64, bitLength: 128,
                displayValue: source.description,
                hexValue: Data(source.bytes).hexSpaced,
                summary: "128-bit IPv6 source address.", rfcReference: "RFC 8200 §3"
            ),
            PacketField(
                id: "ipv6.dst", layerName: "IPv6", layerKind: .network,
                name: "Destination Address", shortLabel: "Destination IPv6",
                frameBitOffset: base + 192, headerBitOffset: 192, bitLength: 128,
                displayValue: destination.description,
                hexValue: Data(destination.bytes).hexSpaced,
                summary: "128-bit IPv6 destination address.", rfcReference: "RFC 8200 §3"
            ),
        ]

        return DissectedLayer(
            id: "l3.ipv6.\(byteOffset)",
            name: "IPv6",
            kind: .network,
            summary: "\(source) → \(destination)  Hop=\(hopLimit)  \(IPProtocol.label(for: nextHeader))",
            byteOffset: byteOffset,
            byteLength: 40,
            fields: fields,
            warnings: warnings
        )
    }
}
