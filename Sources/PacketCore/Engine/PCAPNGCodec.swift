import Foundation

/// Wireshark & tcpdump compatible `.pcapng` Section Header Block (SHB), Interface Description Block (IDB),
/// and Enhanced Packet Block (EPB) encoder and decoder (little-endian).
public enum PCAPNGCodec {
    private static let blockTypeSHB: UInt32 = 0x0A0D0D0A
    private static let blockTypeIDB: UInt32 = 0x00000001
    private static let blockTypeEPB: UInt32 = 0x00000006
    private static let byteOrderMagic: UInt32 = 0x1A2B3C4D

    public struct Record: Sendable {
        public let timestamp: Date
        public let linkType: DataLinkType
        public let data: Data

        public init(timestamp: Date, linkType: DataLinkType, data: Data) {
            self.timestamp = timestamp
            self.linkType = linkType
            self.data = data
        }
    }

    public static func encode(packets: [DissectedPacket]) -> Data {
        var writer = ByteWriter(capacity: 256 + packets.reduce(0) { $0 + $1.rawData.count + 40 })

        // 1. Section Header Block (28 bytes)
        writer.writeUInt32LE(blockTypeSHB)
        writer.writeUInt32LE(28)
        writer.writeUInt32LE(byteOrderMagic)
        writer.writeUInt16LE(1) // Major version
        writer.writeUInt16LE(0) // Minor version
        writer.writeUInt32LE(0xFFFF_FFFF) // Section length low (-1 = unspecified)
        writer.writeUInt32LE(0xFFFF_FFFF) // Section length high
        writer.writeUInt32LE(28)

        // 2. Interface Description Blocks (one per distinct linkType)
        var linkTypeToInterfaceID: [DataLinkType: UInt32] = [:]
        let orderedLinkTypes: [DataLinkType] = {
            var seen: [DataLinkType] = []
            for p in packets where !seen.contains(p.linkType) {
                seen.append(p.linkType)
            }
            return seen.isEmpty ? [.ethernet] : seen
        }()

        for (idx, lt) in orderedLinkTypes.enumerated() {
            linkTypeToInterfaceID[lt] = UInt32(idx)
            // IDB (20 bytes without options)
            writer.writeUInt32LE(blockTypeIDB)
            writer.writeUInt32LE(20)
            writer.writeUInt16LE(UInt16(lt.rawValue))
            writer.writeUInt16LE(0) // Reserved
            writer.writeUInt32LE(65535) // SnapLen
            writer.writeUInt32LE(20)
        }

        // 3. Enhanced Packet Blocks
        for pkt in packets {
            let ifaceID = linkTypeToInterfaceID[pkt.linkType] ?? 0
            let raw = pkt.rawData
            let paddedLen = (raw.count + 3) & ~3
            let blockLen = UInt32(32 + paddedLen)
            let micros = UInt64(max(0, pkt.timestamp.timeIntervalSince1970 * 1_000_000.0))
            let tsHigh = UInt32((micros >> 32) & 0xFFFF_FFFF)
            let tsLow = UInt32(micros & 0xFFFF_FFFF)

            writer.writeUInt32LE(blockTypeEPB)
            writer.writeUInt32LE(blockLen)
            writer.writeUInt32LE(ifaceID)
            writer.writeUInt32LE(tsHigh)
            writer.writeUInt32LE(tsLow)
            writer.writeUInt32LE(UInt32(raw.count)) // Captured Packet Length
            writer.writeUInt32LE(UInt32(raw.count)) // Original Packet Length
            writer.writeData(raw)
            let padBytes = paddedLen - raw.count
            if padBytes > 0 {
                writer.writeBytes(Array(repeating: 0, count: padBytes))
            }
            writer.writeUInt32LE(blockLen)
        }

        return writer.data
    }

    public static func decode(_ data: Data) throws -> [Record] {
        var reader = ByteReader(data)
        var interfaces: [DataLinkType] = []
        var records: [Record] = []

        while reader.remaining >= 12 {
            let blockStart = reader.offset
            let blockType = try reader.readUInt32LE(layer: "PCAPNG")
            let blockLen = Int(try reader.readUInt32LE(layer: "PCAPNG"))
            guard blockLen >= 12, blockStart + blockLen <= data.count else {
                throw PacketParseError.invalidField(layer: "PCAPNG", field: "BlockLength", detail: "Invalid block length \(blockLen)")
            }

            switch blockType {
            case blockTypeSHB:
                let magic = try reader.readUInt32LE(layer: "PCAPNG SHB")
                guard magic == byteOrderMagic else {
                    throw PacketParseError.unsupportedProtocol("Non-little-endian PCAPNG byte order")
                }

            case blockTypeIDB:
                let ltRaw = try reader.readBytes(2, layer: "PCAPNG IDB")
                let ltVal = UInt32(ltRaw[0]) | (UInt32(ltRaw[1]) << 8)
                interfaces.append(DataLinkType(rawValue: ltVal) ?? .ethernet)

            case blockTypeEPB:
                let ifaceID = Int(try reader.readUInt32LE(layer: "PCAPNG EPB"))
                let tsHigh = UInt64(try reader.readUInt32LE(layer: "PCAPNG EPB"))
                let tsLow = UInt64(try reader.readUInt32LE(layer: "PCAPNG EPB"))
                let capLen = Int(try reader.readUInt32LE(layer: "PCAPNG EPB"))
                _ = try reader.readUInt32LE(layer: "PCAPNG EPB") // origLen
                let packetBytes = try reader.readData(capLen, layer: "PCAPNG EPB")
                let micros = (tsHigh << 32) | tsLow
                let date = Date(timeIntervalSince1970: Double(micros) / 1_000_000.0)
                let linkType = ifaceID < interfaces.count ? interfaces[ifaceID] : .ethernet
                records.append(Record(timestamp: date, linkType: linkType, data: packetBytes))

            default:
                break
            }

            // Advance cleanly to next block
            reader = ByteReader(data, offset: blockStart + blockLen)
        }

        return records
    }
}
