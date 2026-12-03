import Foundation

public enum PacketParseError: Error, Equatable, Sendable, LocalizedError {
    case truncated(layer: String, expected: Int, actual: Int)
    case invalidField(layer: String, field: String, detail: String)
    case unsupportedProtocol(String)

    public var errorDescription: String? {
        switch self {
        case let .truncated(layer, expected, actual):
            return "\(layer): expected at least \(expected) bytes, got \(actual)"
        case let .invalidField(layer, field, detail):
            return "\(layer).\(field): \(detail)"
        case let .unsupportedProtocol(proto):
            return "Unsupported protocol: \(proto)"
        }
    }
}

/// Safe big-endian (network byte order) binary reader with cursor tracking.
public struct ByteReader: Sendable {
    public let data: Data
    public private(set) var offset: Int

    public init(_ data: Data, offset: Int = 0) {
        self.data = data
        self.offset = offset
    }

    public var remaining: Int {
        max(0, data.count - offset)
    }

    public var isAtEnd: Bool {
        offset >= data.count
    }

    public mutating func readUInt8(layer: String = "Packet") throws -> UInt8 {
        guard remaining >= 1 else {
            throw PacketParseError.truncated(layer: layer, expected: 1, actual: remaining)
        }
        let value = data[data.startIndex + offset]
        offset += 1
        return value
    }

    public mutating func readUInt16BE(layer: String = "Packet") throws -> UInt16 {
        guard remaining >= 2 else {
            throw PacketParseError.truncated(layer: layer, expected: 2, actual: remaining)
        }
        let b0 = UInt16(data[data.startIndex + offset])
        let b1 = UInt16(data[data.startIndex + offset + 1])
        offset += 2
        return (b0 << 8) | b1
    }

    public mutating func readUInt32BE(layer: String = "Packet") throws -> UInt32 {
        guard remaining >= 4 else {
            throw PacketParseError.truncated(layer: layer, expected: 4, actual: remaining)
        }
        let i = data.startIndex + offset
        let value = (UInt32(data[i]) << 24)
            | (UInt32(data[i + 1]) << 16)
            | (UInt32(data[i + 2]) << 8)
            | UInt32(data[i + 3])
        offset += 4
        return value
    }

    public mutating func readUInt32LE(layer: String = "Packet") throws -> UInt32 {
        guard remaining >= 4 else {
            throw PacketParseError.truncated(layer: layer, expected: 4, actual: remaining)
        }
        let i = data.startIndex + offset
        let value = UInt32(data[i])
            | (UInt32(data[i + 1]) << 8)
            | (UInt32(data[i + 2]) << 16)
            | (UInt32(data[i + 3]) << 24)
        offset += 4
        return value
    }

    public mutating func readBytes(_ count: Int, layer: String = "Packet") throws -> [UInt8] {
        guard count >= 0, remaining >= count else {
            throw PacketParseError.truncated(layer: layer, expected: count, actual: remaining)
        }
        let start = data.startIndex + offset
        let slice = Array(data[start..<(start + count)])
        offset += count
        return slice
    }

    public mutating func readData(_ count: Int, layer: String = "Packet") throws -> Data {
        guard count >= 0, remaining >= count else {
            throw PacketParseError.truncated(layer: layer, expected: count, actual: remaining)
        }
        let start = data.startIndex + offset
        let slice = Data(data[start..<(start + count)])
        offset += count
        return slice
    }

    public mutating func readRemainingData() -> Data {
        let start = data.startIndex + offset
        let slice = Data(data[start..<data.endIndex])
        offset = data.count
        return slice
    }
}

/// Safe big-endian (network byte order) binary writer.
public struct ByteWriter: Sendable {
    public private(set) var bytes: [UInt8] = []

    public init(capacity: Int = 64) {
        bytes.reserveCapacity(capacity)
    }

    public var count: Int { bytes.count }
    public var data: Data { Data(bytes) }

    public mutating func writeUInt8(_ value: UInt8) {
        bytes.append(value)
    }

    public mutating func writeUInt16BE(_ value: UInt16) {
        bytes.append(UInt8((value >> 8) & 0xFF))
        bytes.append(UInt8(value & 0xFF))
    }

    public mutating func writeUInt16LE(_ value: UInt16) {
        bytes.append(UInt8(value & 0xFF))
        bytes.append(UInt8((value >> 8) & 0xFF))
    }

    public mutating func writeUInt32BE(_ value: UInt32) {
        bytes.append(UInt8((value >> 24) & 0xFF))
        bytes.append(UInt8((value >> 16) & 0xFF))
        bytes.append(UInt8((value >> 8) & 0xFF))
        bytes.append(UInt8(value & 0xFF))
    }

    public mutating func writeUInt32LE(_ value: UInt32) {
        bytes.append(UInt8(value & 0xFF))
        bytes.append(UInt8((value >> 8) & 0xFF))
        bytes.append(UInt8((value >> 16) & 0xFF))
        bytes.append(UInt8((value >> 24) & 0xFF))
    }

    public mutating func writeBytes(_ slice: [UInt8]) {
        bytes.append(contentsOf: slice)
    }

    public mutating func writeData(_ data: Data) {
        bytes.append(contentsOf: data)
    }

    public mutating func patchUInt16BE(_ value: UInt16, at index: Int) {
        bytes[index] = UInt8((value >> 8) & 0xFF)
        bytes[index + 1] = UInt8(value & 0xFF)
    }
}

public extension Data {
    /// Parses space/colon/newline separated hex strings like "45 00 00 3c" into Data.
    init?(hexString: String) {
        let filtered = hexString
            .replacingOccurrences(of: "0x", with: "")
            .filter { $0.isHexDigit }
        guard filtered.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(filtered.count / 2)
        var idx = filtered.startIndex
        while idx < filtered.endIndex {
            let next = filtered.index(idx, offsetBy: 2)
            guard let b = UInt8(filtered[idx..<next], radix: 16) else { return nil }
            bytes.append(b)
            idx = next
        }
        self.init(bytes)
    }

    var hexSpaced: String {
        map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}
