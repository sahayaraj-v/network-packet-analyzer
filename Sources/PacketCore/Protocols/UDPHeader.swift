import Foundation

/// RFC 768 UDP header (8 bytes) with length and checksum override controls.
public struct UDPHeader: Hashable, Codable, Sendable {
    public var sourcePort: UInt16
    public var destinationPort: UInt16
    public var lengthOverride: UInt16?
    public var checksumOverride: UInt16? // nil = auto-calculate; 0x0000 disables checksum on IPv4 (illegal on IPv6)

    public init(
        sourcePort: UInt16 = 54321,
        destinationPort: UInt16 = 53,
        lengthOverride: UInt16? = nil,
        checksumOverride: UInt16? = nil
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.lengthOverride = lengthOverride
        self.checksumOverride = checksumOverride
    }

    public var headerByteLength: Int { 8 }

    public func encode(payload: Data = Data(), pseudoHeader: TCPHeader.PseudoHeaderContext?) -> Data {
        let udpLen = lengthOverride ?? UInt16(clamping: 8 + payload.count)
        var writer = ByteWriter(capacity: 8 + payload.count)
        writer.writeUInt16BE(sourcePort)
        writer.writeUInt16BE(destinationPort)
        writer.writeUInt16BE(udpLen)
        writer.writeUInt16BE(0) // checksum placeholder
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
                    source: src, destination: dst, protocolNumber: IPProtocol.udp.rawValue,
                    segment: writer.data, checksumOffset: 6
                )
            case let .ipv6(src, dst):
                checksum = InternetChecksum.transportIPv6(
                    source: src, destination: dst, nextHeader: IPProtocol.udp.rawValue,
                    segment: writer.data, checksumOffset: 6
                )
            }
        } else {
            checksum = 0
        }
        writer.patchUInt16BE(checksum, at: 6)
        return writer.data
    }

    public static func decode(from reader: inout ByteReader) throws -> (header: UDPHeader, rawDatagram: Data, declaredLength: UInt16) {
        let start = reader.offset
        let src = try reader.readUInt16BE(layer: "UDP")
        let dst = try reader.readUInt16BE(layer: "UDP")
        let len = try reader.readUInt16BE(layer: "UDP")
        let cs = try reader.readUInt16BE(layer: "UDP")
        let rawDatagram = Data(reader.data[(reader.data.startIndex + start)..<reader.data.endIndex])
        let header = UDPHeader(
            sourcePort: src,
            destinationPort: dst,
            lengthOverride: len,
            checksumOverride: cs
        )
        return (header, rawDatagram, len)
    }

    public func dissectLayer(
        at byteOffset: Int,
        rawDatagram: Data,
        declaredLength: UInt16,
        pseudoHeader: TCPHeader.PseudoHeaderContext?
    ) -> DissectedLayer {
        let base = byteOffset * 8
        let actualCS = checksumOverride ?? 0
        var csStatus: ChecksumStatus = .notApplicable
        var warnings: [String] = []

        if Int(declaredLength) < 8 || Int(declaredLength) > rawDatagram.count {
            warnings.append("UDP Length (\(declaredLength)B) mismatches captured datagram length (\(rawDatagram.count)B).")
        }

        if let ctx = pseudoHeader {
            switch ctx {
            case let .ipv4(src, dst):
                if actualCS == 0 {
                    csStatus = .disabledZero
                } else {
                    let expected = InternetChecksum.transportIPv4(
                        source: src, destination: dst, protocolNumber: IPProtocol.udp.rawValue,
                        segment: rawDatagram, checksumOffset: 6
                    )
                    if actualCS == expected {
                        csStatus = .valid(actualCS)
                    } else {
                        csStatus = .invalid(actual: actualCS, expected: expected)
                        warnings.append(String(format: "Invalid UDP checksum: got 0x%04x, expected 0x%04x.", actualCS, expected))
                    }
                }
            case let .ipv6(src, dst):
                let expected = InternetChecksum.transportIPv6(
                    source: src, destination: dst, nextHeader: IPProtocol.udp.rawValue,
                    segment: rawDatagram, checksumOffset: 6
                )
                if actualCS == 0 {
                    csStatus = .invalid(actual: 0, expected: expected)
                    warnings.append("UDP checksum 0x0000 is illegal on IPv6 (RFC 8200 §8.1 requires non-zero UDP checksum).")
                } else if actualCS == expected {
                    csStatus = .valid(actualCS)
                } else {
                    csStatus = .invalid(actual: actualCS, expected: expected)
                    warnings.append(String(format: "Invalid UDP/IPv6 checksum: got 0x%04x, expected 0x%04x.", actualCS, expected))
                }
            }
        }

        let csDisplay: String
        let csWarn: String?
        switch csStatus {
        case .valid(let v):
            csDisplay = String(format: "0x%04x (Valid)", v)
            csWarn = nil
        case .disabledZero:
            csDisplay = "0x0000 (Optional/Disabled on IPv4)"
            csWarn = nil
        case let .invalid(actual, expected):
            csDisplay = String(format: "0x%04x (INVALID, expected 0x%04x)", actual, expected)
            csWarn = String(format: "Expected 0x%04x", expected)
        case .notApplicable:
            csDisplay = String(format: "0x%04x", actualCS)
            csWarn = nil
        }

        let fields: [PacketField] = [
            PacketField(
                id: "udp.sport", layerName: "UDP", layerKind: .transport,
                name: "Source Port", shortLabel: "Src Port",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 16,
                displayValue: "\(sourcePort)", hexValue: String(format: "0x%04x", sourcePort),
                summary: "Optional 16-bit reply port (0 if no reply expected).",
                rfcReference: "RFC 768"
            ),
            PacketField(
                id: "udp.dport", layerName: "UDP", layerKind: .transport,
                name: "Destination Port", shortLabel: "Dst Port",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: "\(destinationPort)", hexValue: String(format: "0x%04x", destinationPort),
                summary: "16-bit target port (e.g., 53=DNS, 67/68=DHCP, 123=NTP, 443=QUIC). Closed UDP ports typically trigger ICMP Port Unreachable.",
                rfcReference: "RFC 768"
            ),
            PacketField(
                id: "udp.len", layerName: "UDP", layerKind: .transport,
                name: "Length", shortLabel: "Length",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 16,
                displayValue: "\(declaredLength) bytes", hexValue: String(format: "0x%04x", declaredLength),
                summary: "Total UDP header (8B) + payload length in octets.",
                rfcReference: "RFC 768"
            ),
            PacketField(
                id: "udp.checksum", layerName: "UDP", layerKind: .transport,
                name: "Checksum", shortLabel: "Checksum",
                frameBitOffset: base + 48, headerBitOffset: 48, bitLength: 16,
                displayValue: csDisplay, hexValue: String(format: "0x%04x", actualCS),
                summary: "Optional on IPv4 (0x0000 = disabled), mandatory on IPv6.",
                rfcReference: "RFC 768 / RFC 8200",
                warning: csWarn
            ),
        ]

        return DissectedLayer(
            id: "l4.udp.\(byteOffset)",
            name: "UDP",
            kind: .transport,
            summary: "\(sourcePort) → \(destinationPort)  Len=\(max(0, Int(declaredLength) - 8))B payload",
            byteOffset: byteOffset,
            byteLength: 8,
            fields: fields,
            warnings: warnings,
            checksumStatus: csStatus
        )
    }
}
