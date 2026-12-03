import Foundation

/// Consistent OSI / TCP-IP layer classification used across the Builder, RFC Grid, Hex Inspector, and Flow View.
public enum LayerKind: String, Codable, Sendable, CaseIterable {
    case link = "L2"
    case network = "L3"
    case transport = "L4"
    case application = "L7"

    public var displayName: String {
        switch self {
        case .link: return "Layer 2 (Link)"
        case .network: return "Layer 3 (Network)"
        case .transport: return "Layer 4 (Transport)"
        case .application: return "Layer 7 (Payload)"
        }
    }
}

/// Exact bit-level field descriptor for bidirectional synchronization between the RFC 32-bit Header Grid,
/// Hex/Binary Inspector, and Plain-English Field Explainer.
public struct PacketField: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let layerName: String
    public let layerKind: LayerKind
    public let name: String
    public let shortLabel: String
    /// Bit offset from the start of the entire captured/crafted frame.
    public let frameBitOffset: Int
    /// Bit offset relative to the start of this protocol header.
    public let headerBitOffset: Int
    /// Width of the field in bits (e.g., 1 for TCP SYN flag, 4 for IPv4 IHL, 32 for IPv4 Src IP).
    public let bitLength: Int
    /// Human-readable decoded value (e.g., "0x002 (SYN)", "64", "192.168.1.1").
    public let displayValue: String
    /// Raw hex representation of the field bytes/value.
    public let hexValue: String
    /// Plain-English developer/security explanation of what the field controls.
    public let summary: String
    /// RFC reference (e.g., "RFC 9293 §3.1").
    public let rfcReference: String
    /// Optional anomaly warning (e.g., invalid checksum, suspicious XMAS flags, TTL=1).
    public let warning: String?

    public init(
        id: String,
        layerName: String,
        layerKind: LayerKind,
        name: String,
        shortLabel: String? = nil,
        frameBitOffset: Int,
        headerBitOffset: Int,
        bitLength: Int,
        displayValue: String,
        hexValue: String,
        summary: String,
        rfcReference: String,
        warning: String? = nil
    ) {
        self.id = id
        self.layerName = layerName
        self.layerKind = layerKind
        self.name = name
        self.shortLabel = shortLabel ?? name
        self.frameBitOffset = frameBitOffset
        self.headerBitOffset = headerBitOffset
        self.bitLength = bitLength
        self.displayValue = displayValue
        self.hexValue = hexValue
        self.summary = summary
        self.rfcReference = rfcReference
        self.warning = warning
    }

    /// Inclusive byte range in the full frame covering this field.
    public var frameByteRange: Range<Int> {
        let startByte = frameBitOffset / 8
        let endByte = (frameBitOffset + max(1, bitLength) + 7) / 8
        return startByte..<endByte
    }

    /// 32-bit RFC row index (0-based) within its header.
    public var rfcRowIndex: Int {
        headerBitOffset / 32
    }

    /// Bit column (0...31) within its 32-bit RFC row.
    public var rfcColumnStart: Int {
        headerBitOffset % 32
    }
}

/// Dissected single protocol layer slice within a frame.
public struct DissectedLayer: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let name: String
    public let kind: LayerKind
    public let summary: String
    public let byteOffset: Int
    public let byteLength: Int
    public let fields: [PacketField]
    public let warnings: [String]
    public let checksumStatus: ChecksumStatus

    public init(
        id: String,
        name: String,
        kind: LayerKind,
        summary: String,
        byteOffset: Int,
        byteLength: Int,
        fields: [PacketField],
        warnings: [String] = [],
        checksumStatus: ChecksumStatus = .notApplicable
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.summary = summary
        self.byteOffset = byteOffset
        self.byteLength = byteLength
        self.fields = fields
        self.warnings = warnings
        self.checksumStatus = checksumStatus
    }

    public var byteRange: Range<Int> {
        byteOffset..<(byteOffset + byteLength)
    }

    /// Groups fields into 32-bit RFC diagram rows for crisp grid rendering.
    public var rfcRows: [[PacketField]] {
        guard !fields.isEmpty else { return [] }
        let maxRow = fields.map { ($0.headerBitOffset + max(1, $0.bitLength) - 1) / 32 }.max() ?? 0
        var rows = Array(repeating: [PacketField](), count: maxRow + 1)
        for field in fields {
            let row = min(maxRow, field.headerBitOffset / 32)
            rows[row].append(field)
        }
        return rows.map { $0.sorted { $0.headerBitOffset < $1.headerBitOffset } }
    }
}

public enum ChecksumStatus: Hashable, Codable, Sendable {
    case notApplicable
    case valid(UInt16)
    case invalid(actual: UInt16, expected: UInt16)
    case disabledZero // e.g., UDP over IPv4 checksum = 0x0000
}

/// Data-link framing type matching BPF `BIOCGDLT` / PCAP link types.
public enum DataLinkType: UInt32, Codable, Sendable, CaseIterable {
    case nullLoopback = 0 // DLT_NULL (macOS lo0: 4-byte host-endian AF_INET/AF_INET6)
    case ethernet = 1     // DLT_EN10MB (14-byte Ethernet II)
    case rawIP = 101      // DLT_RAW (macOS utun* raw IPv4/IPv6)

    public var displayName: String {
        switch self {
        case .nullLoopback: return "BSD Loopback (DLT_NULL)"
        case .ethernet: return "Ethernet II (DLT_EN10MB)"
        case .rawIP: return "Raw IP (DLT_RAW)"
        }
    }
}
