import Foundation

/// 48-bit IEEE 802 MAC address (Layer 2).
public struct MACAddress: Hashable, Codable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8] // Always 6 bytes

    public static let zero = MACAddress(unchecked: [0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    public static let broadcast = MACAddress(unchecked: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])

    public init?(bytes: [UInt8]) {
        guard bytes.count == 6 else { return nil }
        self.bytes = bytes
    }

    public init(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8, _ b4: UInt8, _ b5: UInt8) {
        self.bytes = [b0, b1, b2, b3, b4, b5]
    }

    private init(unchecked: [UInt8]) {
        self.bytes = unchecked
    }

    public init?(_ string: String) {
        let cleaned = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let separator: Character = cleaned.contains("-") ? "-" : ":"
        let parts = cleaned.split(separator: separator)
        guard parts.count == 6 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(6)
        for part in parts {
            guard part.count <= 2, let value = UInt8(part, radix: 16) else { return nil }
            out.append(value)
        }
        self.bytes = out
    }

    public var isBroadcast: Bool {
        bytes == [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    }

    public var isMulticast: Bool {
        (bytes[0] & 0x01) != 0
    }

    public var isLocallyAdministered: Bool {
        (bytes[0] & 0x02) != 0
    }

    public var description: String {
        bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}

/// 32-bit IPv4 address (Layer 3).
public struct IPv4Address: Hashable, Codable, Sendable, CustomStringConvertible {
    public let rawValue: UInt32 // Host-endian numeric representation (a<<24 | b<<16 | c<<8 | d)

    public static let zero = IPv4Address(0, 0, 0, 0)
    public static let loopback = IPv4Address(127, 0, 0, 1)
    public static let broadcast = IPv4Address(255, 255, 255, 255)

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        self.rawValue = (UInt32(a) << 24) | (UInt32(b) << 16) | (UInt32(c) << 8) | UInt32(d)
    }

    public init?(bytes: [UInt8]) {
        guard bytes.count == 4 else { return nil }
        self.init(bytes[0], bytes[1], bytes[2], bytes[3])
    }

    public init?(_ string: String) {
        let parts = string.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".")
        guard parts.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for p in parts {
            guard let v = UInt8(p) else { return nil }
            octets.append(v)
        }
        self.init(octets[0], octets[1], octets[2], octets[3])
    }

    public var bytes: [UInt8] {
        [
            UInt8((rawValue >> 24) & 0xFF),
            UInt8((rawValue >> 16) & 0xFF),
            UInt8((rawValue >> 8) & 0xFF),
            UInt8(rawValue & 0xFF),
        ]
    }

    public var isPrivateOrLoopback: Bool {
        let b = bytes
        if b[0] == 10 || b[0] == 127 { return true }
        if b[0] == 172 && (16...31).contains(b[1]) { return true }
        if b[0] == 192 && b[1] == 168 { return true }
        if b[0] == 169 && b[1] == 254 { return true }
        return false
    }

    public var description: String {
        let b = bytes
        return "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
    }
}

/// 128-bit IPv6 address (Layer 3).
public struct IPv6Address: Hashable, Codable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8] // Always 16 bytes

    public static let zero = IPv6Address(unchecked: Array(repeating: 0, count: 16))
    public static let loopback = IPv6Address(unchecked: [0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1])
    public static let allNodesMulticast = IPv6Address("ff02::1")!

    public init?(bytes: [UInt8]) {
        guard bytes.count == 16 else { return nil }
        self.bytes = bytes
    }

    private init(unchecked: [UInt8]) {
        self.bytes = unchecked
    }

    public init?(_ string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let halves = trimmed.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func parseGroups(_ s: String) -> [UInt16]? {
            if s.isEmpty { return [] }
            let parts = s.split(separator: ":", omittingEmptySubsequences: false)
            var groups: [UInt16] = []
            for p in parts {
                guard !p.isEmpty, p.count <= 4, let v = UInt16(p, radix: 16) else { return nil }
                groups.append(v)
            }
            return groups
        }

        var groups: [UInt16] = []
        if halves.count == 1 {
            guard let parsed = parseGroups(halves[0]), parsed.count == 8 else { return nil }
            groups = parsed
        } else {
            guard let left = parseGroups(halves[0]), let right = parseGroups(halves[1]) else { return nil }
            let missing = 8 - (left.count + right.count)
            guard missing >= 1 else { return nil }
            groups = left + Array(repeating: 0, count: missing) + right
        }

        var out: [UInt8] = []
        out.reserveCapacity(16)
        for g in groups {
            out.append(UInt8((g >> 8) & 0xFF))
            out.append(UInt8(g & 0xFF))
        }
        self.bytes = out
    }

    public var groups: [UInt16] {
        (0..<8).map { i in
            (UInt16(bytes[i * 2]) << 8) | UInt16(bytes[i * 2 + 1])
        }
    }

    /// RFC 5952 compressed textual representation.
    public var description: String {
        let g = groups
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0

        for i in 0..<8 {
            if g[i] == 0 {
                if curStart == -1 { curStart = i; curLen = 1 } else { curLen += 1 }
                if curLen > bestLen { bestStart = curStart; bestLen = curLen }
            } else {
                curStart = -1
                curLen = 0
            }
        }

        if bestLen < 2 {
            return g.map { String($0, radix: 16) }.joined(separator: ":")
        }

        let left = g[0..<bestStart].map { String($0, radix: 16) }.joined(separator: ":")
        let right = g[(bestStart + bestLen)..<8].map { String($0, radix: 16) }.joined(separator: ":")
        return "\(left)::\(right)"
    }
}
