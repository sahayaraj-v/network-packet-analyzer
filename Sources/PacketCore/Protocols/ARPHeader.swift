import Foundation

/// RFC 826 ARP operation codes.
public enum ARPOperation: UInt16, Codable, Sendable, CaseIterable {
    case request = 1
    case reply = 2

    public var displayName: String {
        switch self {
        case .request: return "Request (1)"
        case .reply: return "Reply (2)"
        }
    }
}

/// RFC 826 Address Resolution Protocol header (28 bytes for Ethernet + IPv4).
public struct ARPHeader: Hashable, Codable, Sendable {
    public var hardwareType: UInt16   // 1 = Ethernet
    public var protocolType: UInt16   // 0x0800 = IPv4
    public var hardwareLength: UInt8  // 6
    public var protocolLength: UInt8  // 4
    public var operation: UInt16      // 1 = Request, 2 = Reply
    public var senderMAC: MACAddress
    public var senderIP: IPv4Address
    public var targetMAC: MACAddress
    public var targetIP: IPv4Address

    public init(
        hardwareType: UInt16 = 1,
        protocolType: UInt16 = EtherType.ipv4.rawValue,
        hardwareLength: UInt8 = 6,
        protocolLength: UInt8 = 4,
        operation: UInt16 = ARPOperation.request.rawValue,
        senderMAC: MACAddress = MACAddress(0x02, 0x00, 0x00, 0x00, 0x00, 0x01),
        senderIP: IPv4Address = IPv4Address(10, 99, 0, 1),
        targetMAC: MACAddress = .zero,
        targetIP: IPv4Address = IPv4Address(10, 99, 0, 2)
    ) {
        self.hardwareType = hardwareType
        self.protocolType = protocolType
        self.hardwareLength = hardwareLength
        self.protocolLength = protocolLength
        self.operation = operation
        self.senderMAC = senderMAC
        self.senderIP = senderIP
        self.targetMAC = targetMAC
        self.targetIP = targetIP
    }

    public var isGratuitous: Bool {
        senderIP == targetIP
    }

    public var byteLength: Int { 28 }

    public func encode() -> Data {
        var writer = ByteWriter(capacity: 28)
        writer.writeUInt16BE(hardwareType)
        writer.writeUInt16BE(protocolType)
        writer.writeUInt8(hardwareLength)
        writer.writeUInt8(protocolLength)
        writer.writeUInt16BE(operation)
        writer.writeBytes(senderMAC.bytes)
        writer.writeBytes(senderIP.bytes)
        writer.writeBytes(targetMAC.bytes)
        writer.writeBytes(targetIP.bytes)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader) throws -> ARPHeader {
        let htype = try reader.readUInt16BE(layer: "ARP")
        let ptype = try reader.readUInt16BE(layer: "ARP")
        let hlen = try reader.readUInt8(layer: "ARP")
        let plen = try reader.readUInt8(layer: "ARP")
        let op = try reader.readUInt16BE(layer: "ARP")
        guard hlen == 6, plen == 4 else {
            throw PacketParseError.invalidField(
                layer: "ARP",
                field: "HLEN/PLEN",
                detail: "Expected 6/4 for Ethernet+IPv4, got \(hlen)/\(plen)"
            )
        }
        let sha = try reader.readBytes(6, layer: "ARP")
        let spa = try reader.readBytes(4, layer: "ARP")
        let tha = try reader.readBytes(6, layer: "ARP")
        let tpa = try reader.readBytes(4, layer: "ARP")
        return ARPHeader(
            hardwareType: htype,
            protocolType: ptype,
            hardwareLength: hlen,
            protocolLength: plen,
            operation: op,
            senderMAC: MACAddress(bytes: sha) ?? .zero,
            senderIP: IPv4Address(bytes: spa) ?? .zero,
            targetMAC: MACAddress(bytes: tha) ?? .zero,
            targetIP: IPv4Address(bytes: tpa) ?? .zero
        )
    }

    public func dissectLayer(at byteOffset: Int) -> DissectedLayer {
        let base = byteOffset * 8
        let opName = ARPOperation(rawValue: operation)?.displayName ?? "Op \(operation)"
        var warnings: [String] = []
        if isGratuitous {
            warnings.append("Gratuitous ARP: Sender IP equals Target IP (updates peer ARP caches without a request).")
        }

        let fields: [PacketField] = [
            PacketField(
                id: "arp.htype", layerName: "ARP", layerKind: .link,
                name: "Hardware Type", shortLabel: "HTYPE",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 16,
                displayValue: hardwareType == 1 ? "Ethernet (1)" : "\(hardwareType)",
                hexValue: String(format: "0x%04x", hardwareType),
                summary: "Link-layer hardware type (1 = Ethernet).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.ptype", layerName: "ARP", layerKind: .link,
                name: "Protocol Type", shortLabel: "PTYPE",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: EtherType.label(for: protocolType),
                hexValue: String(format: "0x%04x", protocolType),
                summary: "Network-layer protocol being resolved (0x0800 = IPv4).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.hlen", layerName: "ARP", layerKind: .link,
                name: "Hardware Size", shortLabel: "HLEN",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 8,
                displayValue: "\(hardwareLength) bytes",
                hexValue: String(format: "0x%02x", hardwareLength),
                summary: "Length in octets of a hardware address (6 for MAC).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.plen", layerName: "ARP", layerKind: .link,
                name: "Protocol Size", shortLabel: "PLEN",
                frameBitOffset: base + 40, headerBitOffset: 40, bitLength: 8,
                displayValue: "\(protocolLength) bytes",
                hexValue: String(format: "0x%02x", protocolLength),
                summary: "Length in octets of a protocol address (4 for IPv4).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.op", layerName: "ARP", layerKind: .link,
                name: "Operation", shortLabel: "OPER",
                frameBitOffset: base + 48, headerBitOffset: 48, bitLength: 16,
                displayValue: opName,
                hexValue: String(format: "0x%04x", operation),
                summary: "1 = ARP Request ('Who has X?'), 2 = ARP Reply ('X is at MAC').",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.sha", layerName: "ARP", layerKind: .link,
                name: "Sender MAC", shortLabel: "SHA",
                frameBitOffset: base + 64, headerBitOffset: 64, bitLength: 48,
                displayValue: senderMAC.description,
                hexValue: Data(senderMAC.bytes).hexSpaced,
                summary: "Hardware address claimed by the sender.",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.spa", layerName: "ARP", layerKind: .link,
                name: "Sender IP", shortLabel: "SPA",
                frameBitOffset: base + 112, headerBitOffset: 112, bitLength: 32,
                displayValue: senderIP.description,
                hexValue: Data(senderIP.bytes).hexSpaced,
                summary: "IPv4 address claimed by the sender. Unauthenticated in classic ARP (basis of ARP spoofing).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.tha", layerName: "ARP", layerKind: .link,
                name: "Target MAC", shortLabel: "THA",
                frameBitOffset: base + 144, headerBitOffset: 144, bitLength: 48,
                displayValue: targetMAC.description,
                hexValue: Data(targetMAC.bytes).hexSpaced,
                summary: "Target hardware address (usually 00:00:00:00:00:00 in requests).",
                rfcReference: "RFC 826"
            ),
            PacketField(
                id: "arp.tpa", layerName: "ARP", layerKind: .link,
                name: "Target IP", shortLabel: "TPA",
                frameBitOffset: base + 192, headerBitOffset: 192, bitLength: 32,
                displayValue: targetIP.description,
                hexValue: Data(targetIP.bytes).hexSpaced,
                summary: "Target IPv4 address whose MAC is being queried or confirmed.",
                rfcReference: "RFC 826"
            ),
        ]

        let summary: String
        if operation == ARPOperation.request.rawValue {
            summary = "Who has \(targetIP)? Tell \(senderIP) (\(senderMAC))"
        } else if operation == ARPOperation.reply.rawValue {
            summary = "\(senderIP) is at \(senderMAC)"
        } else {
            summary = "ARP \(opName): \(senderIP) → \(targetIP)"
        }

        return DissectedLayer(
            id: "l2.arp.\(byteOffset)",
            name: "ARP",
            kind: .link,
            summary: summary,
            byteOffset: byteOffset,
            byteLength: 28,
            fields: fields,
            warnings: warnings
        )
    }
}
