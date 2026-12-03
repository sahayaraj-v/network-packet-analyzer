import Foundation

/// RFC 1071 one's-complement Internet Checksum calculations for IPv4, ICMP, ICMPv6, TCP, and UDP.
public enum InternetChecksum {
    /// Computes the standard 16-bit one's complement sum of 16-bit big-endian words.
    public static func compute(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        let count = data.count
        var i = 0
        data.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: UInt8.self)
            while i + 1 < count {
                let word = (UInt32(ptr[i]) << 8) | UInt32(ptr[i + 1])
                sum &+= word
                i += 2
            }
            if i < count {
                sum &+= UInt32(ptr[i]) << 8
            }
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }

    /// Computes TCP/UDP checksum over an IPv4 pseudo-header + transport segment (with checksum field zeroed).
    public static func transportIPv4(
        source: IPv4Address,
        destination: IPv4Address,
        protocolNumber: UInt8,
        segment: Data,
        checksumOffset: Int
    ) -> UInt16 {
        var zeroed = segment
        if checksumOffset + 1 < zeroed.count {
            zeroed[zeroed.startIndex + checksumOffset] = 0
            zeroed[zeroed.startIndex + checksumOffset + 1] = 0
        }
        var pseudo = ByteWriter(capacity: 12 + zeroed.count)
        pseudo.writeBytes(source.bytes)
        pseudo.writeBytes(destination.bytes)
        pseudo.writeUInt8(0)
        pseudo.writeUInt8(protocolNumber)
        pseudo.writeUInt16BE(UInt16(clamping: zeroed.count))
        pseudo.writeData(zeroed)
        let result = compute(pseudo.data)
        // RFC 768: for UDP over IPv4, a computed checksum of 0x0000 is transmitted as 0xFFFF.
        if protocolNumber == 17 && result == 0 {
            return 0xFFFF
        }
        return result
    }

    /// Computes TCP/UDP/ICMPv6 checksum over an IPv6 pseudo-header + upper-layer packet (with checksum field zeroed).
    public static func transportIPv6(
        source: IPv6Address,
        destination: IPv6Address,
        nextHeader: UInt8,
        segment: Data,
        checksumOffset: Int
    ) -> UInt16 {
        var zeroed = segment
        if checksumOffset + 1 < zeroed.count {
            zeroed[zeroed.startIndex + checksumOffset] = 0
            zeroed[zeroed.startIndex + checksumOffset + 1] = 0
        }
        var pseudo = ByteWriter(capacity: 40 + zeroed.count)
        pseudo.writeBytes(source.bytes)
        pseudo.writeBytes(destination.bytes)
        pseudo.writeUInt32BE(UInt32(zeroed.count))
        pseudo.writeBytes([0, 0, 0, nextHeader])
        pseudo.writeData(zeroed)
        let result = compute(pseudo.data)
        if nextHeader == 17 && result == 0 {
            return 0xFFFF
        }
        return result
    }

    /// Verifies an IPv4 header checksum.
    public static func verifyIPv4Header(_ headerBytes: Data) -> (valid: Bool, expected: UInt16, actual: UInt16) {
        guard headerBytes.count >= 20 else { return (false, 0, 0) }
        let actual = (UInt16(headerBytes[headerBytes.startIndex + 10]) << 8)
            | UInt16(headerBytes[headerBytes.startIndex + 11])
        var zeroed = headerBytes
        zeroed[zeroed.startIndex + 10] = 0
        zeroed[zeroed.startIndex + 11] = 0
        let expected = compute(zeroed)
        return (actual == expected, expected, actual)
    }

    /// Verifies an ICMPv4 packet checksum.
    public static func verifyICMPv4(_ icmpBytes: Data) -> (valid: Bool, expected: UInt16, actual: UInt16) {
        guard icmpBytes.count >= 4 else { return (false, 0, 0) }
        let actual = (UInt16(icmpBytes[icmpBytes.startIndex + 2]) << 8)
            | UInt16(icmpBytes[icmpBytes.startIndex + 3])
        var zeroed = icmpBytes
        zeroed[zeroed.startIndex + 2] = 0
        zeroed[zeroed.startIndex + 3] = 0
        let expected = compute(zeroed)
        return (actual == expected, expected, actual)
    }
}
