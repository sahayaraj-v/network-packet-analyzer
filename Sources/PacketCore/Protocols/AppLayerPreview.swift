import Foundation

/// Lightweight Layer 7 helpers (DNS binary builder/dissector, HTTP/1.1 preview, TLS ClientHello SNI preview)
/// so developers and security learners can craft and inspect real L7 payloads inside L4 segments.
public enum AppLayerPreview {

    // MARK: - DNS (RFC 1035)

    public struct DNSQuerySpec: Hashable, Codable, Sendable {
        public var transactionID: UInt16
        public var flags: UInt16 // 0x0100 = standard recursive query
        public var domainName: String
        public var queryType: UInt16 // 1=A, 28=AAAA, 15=MX, 16=TXT, 5=CNAME
        public var queryClass: UInt16 // 1=IN

        public init(
            transactionID: UInt16 = 0xBEEF,
            flags: UInt16 = 0x0100,
            domainName: String = "example.com",
            queryType: UInt16 = 1,
            queryClass: UInt16 = 1
        ) {
            self.transactionID = transactionID
            self.flags = flags
            self.domainName = domainName
            self.queryType = queryType
            self.queryClass = queryClass
        }

        public func encode() -> Data {
            var writer = ByteWriter(capacity: 32)
            writer.writeUInt16BE(transactionID)
            writer.writeUInt16BE(flags)
            writer.writeUInt16BE(1) // QDCOUNT
            writer.writeUInt16BE(0) // ANCOUNT
            writer.writeUInt16BE(0) // NSCOUNT
            writer.writeUInt16BE(0) // ARCOUNT
            for label in domainName.split(separator: ".") {
                let utf8 = Array(label.utf8.prefix(63))
                writer.writeUInt8(UInt8(utf8.count))
                writer.writeBytes(utf8)
            }
            writer.writeUInt8(0) // root terminator
            writer.writeUInt16BE(queryType)
            writer.writeUInt16BE(queryClass)
            return writer.data
        }
    }

    public static func encodeDNSAResponse(transactionID: UInt16, domainName: String, ipv4: IPv4Address, ttl: UInt32 = 300) -> Data {
        var writer = ByteWriter(capacity: 64)
        writer.writeUInt16BE(transactionID)
        writer.writeUInt16BE(0x8180) // QR=1, RD=1, RA=1, NoError
        writer.writeUInt16BE(1) // QDCOUNT
        writer.writeUInt16BE(1) // ANCOUNT
        writer.writeUInt16BE(0) // NSCOUNT
        writer.writeUInt16BE(0) // ARCOUNT
        for label in domainName.split(separator: ".") {
            let utf8 = Array(label.utf8.prefix(63))
            writer.writeUInt8(UInt8(utf8.count))
            writer.writeBytes(utf8)
        }
        writer.writeUInt8(0)
        writer.writeUInt16BE(1) // QTYPE A
        writer.writeUInt16BE(1) // QCLASS IN
        // Answer section using compression pointer 0xC00C to offset 12
        writer.writeUInt16BE(0xC00C)
        writer.writeUInt16BE(1) // TYPE A
        writer.writeUInt16BE(1) // CLASS IN
        writer.writeUInt32BE(ttl)
        writer.writeUInt16BE(4) // RDLENGTH
        writer.writeBytes(ipv4.bytes)
        return writer.data
    }

    public static func dissectDNS(_ data: Data, at byteOffset: Int) -> DissectedLayer? {
        guard data.count >= 12 else { return nil }
        var reader = ByteReader(data)
        guard
            let txID = try? reader.readUInt16BE(),
            let flags = try? reader.readUInt16BE(),
            let qdCount = try? reader.readUInt16BE(),
            let anCount = try? reader.readUInt16BE(),
            let nsCount = try? reader.readUInt16BE(),
            let arCount = try? reader.readUInt16BE()
        else { return nil }

        let isResponse = (flags & 0x8000) != 0
        let rcode = flags & 0x000F
        let base = byteOffset * 8

        var questionName = ""
        var qtype: UInt16 = 0
        if qdCount >= 1 {
            questionName = readDNSName(from: data, offset: &reader) ?? "<malformed>"
            qtype = (try? reader.readUInt16BE()) ?? 0
            _ = try? reader.readUInt16BE() // qclass
        }

        // Try reading first A-record answer for friendly summary
        var firstAnswerIP: String?
        if anCount >= 1, reader.remaining >= 16 {
            _ = readDNSName(from: data, offset: &reader)
            let aType = (try? reader.readUInt16BE()) ?? 0
            _ = try? reader.readUInt16BE() // class
            _ = try? reader.readUInt32BE() // ttl
            let rdLen = Int((try? reader.readUInt16BE()) ?? 0)
            if aType == 1, rdLen == 4, let ipBytes = try? reader.readBytes(4), let ip = IPv4Address(bytes: ipBytes) {
                firstAnswerIP = ip.description
            }
        }

        let qtypeLabel: String = {
            switch qtype {
            case 1: return "A"
            case 2: return "NS"
            case 5: return "CNAME"
            case 15: return "MX"
            case 16: return "TXT"
            case 28: return "AAAA"
            default: return "TYPE(\(qtype))"
            }
        }()

        let fields: [PacketField] = [
            PacketField(
                id: "dns.txid", layerName: "DNS", layerKind: .application,
                name: "Transaction ID", shortLabel: "TxID",
                frameBitOffset: base + 0, headerBitOffset: 0, bitLength: 16,
                displayValue: String(format: "0x%04x", txID), hexValue: String(format: "0x%04x", txID),
                summary: "16-bit ID matching DNS responses to queries (must be randomized to resist Kaminsky-style cache poisoning).",
                rfcReference: "RFC 1035 §4.1.1"
            ),
            PacketField(
                id: "dns.flags", layerName: "DNS", layerKind: .application,
                name: "Flags", shortLabel: "Flags",
                frameBitOffset: base + 16, headerBitOffset: 16, bitLength: 16,
                displayValue: String(format: "0x%04x (%@, RCODE=%u)", flags, isResponse ? "Response" : "Query", rcode),
                hexValue: String(format: "0x%04x", flags),
                summary: "QR (Query/Response), Opcode, AA, TC, RD (Recursion Desired), RA, and 4-bit RCODE (0=NoError, 3=NXDOMAIN).",
                rfcReference: "RFC 1035 §4.1.1"
            ),
            PacketField(
                id: "dns.counts", layerName: "DNS", layerKind: .application,
                name: "Section Counts", shortLabel: "QD/AN/NS/AR",
                frameBitOffset: base + 32, headerBitOffset: 32, bitLength: 64,
                displayValue: "QD=\(qdCount) AN=\(anCount) NS=\(nsCount) AR=\(arCount)",
                hexValue: Data(data[(data.startIndex + 4)..<(data.startIndex + 12)]).hexSpaced,
                summary: "Record counts for Question, Answer, Authority, and Additional sections.",
                rfcReference: "RFC 1035 §4.1.1"
            ),
            PacketField(
                id: "dns.body", layerName: "DNS", layerKind: .application,
                name: "Question / Records", shortLabel: questionName.isEmpty ? "Body" : questionName,
                frameBitOffset: base + 96, headerBitOffset: 96, bitLength: max(0, (data.count - 12) * 8),
                displayValue: firstAnswerIP != nil ? "\(questionName) \(qtypeLabel) → \(firstAnswerIP!)" : "\(questionName) \(qtypeLabel)",
                hexValue: Data(data[(data.startIndex + 12)..<data.endIndex]).hexSpaced,
                summary: "Length-prefixed DNS labels and resource records.",
                rfcReference: "RFC 1035 §4.1.2"
            ),
        ]

        let summary: String
        if isResponse {
            summary = "DNS Response 0x\(String(format: "%04x", txID)): \(questionName) \(qtypeLabel)" + (firstAnswerIP.map { " → \($0)" } ?? " (AN=\(anCount))")
        } else {
            summary = "DNS Query 0x\(String(format: "%04x", txID)): \(qtypeLabel) \(questionName)"
        }

        return DissectedLayer(
            id: "l7.dns.\(byteOffset)",
            name: "DNS",
            kind: .application,
            summary: summary,
            byteOffset: byteOffset,
            byteLength: data.count,
            fields: fields
        )
    }

    private static func readDNSName(from data: Data, offset reader: inout ByteReader) -> String? {
        var labels: [String] = []
        var jumps = 0
        var cursor = reader.offset
        var jumped = false

        while cursor < data.count && jumps < 10 {
            let len = Int(data[data.startIndex + cursor])
            if len == 0 {
                if !jumped { reader = ByteReader(data, offset: cursor + 1) }
                return labels.joined(separator: ".")
            }
            if (len & 0xC0) == 0xC0 {
                guard cursor + 1 < data.count else { return nil }
                let ptr = ((len & 0x3F) << 8) | Int(data[data.startIndex + cursor + 1])
                if !jumped {
                    reader = ByteReader(data, offset: cursor + 2)
                    jumped = true
                }
                cursor = ptr
                jumps += 1
                continue
            }
            guard cursor + 1 + len <= data.count else { return nil }
            let slice = data[(data.startIndex + cursor + 1)..<(data.startIndex + cursor + 1 + len)]
            labels.append(String(decoding: slice, as: UTF8.self))
            cursor += 1 + len
            if !jumped { reader = ByteReader(data, offset: cursor) }
        }
        return labels.isEmpty ? nil : labels.joined(separator: ".")
    }

    // MARK: - HTTP/1.1 Preview

    public static func dissectHTTP(_ data: Data, at byteOffset: Int) -> DissectedLayer? {
        guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return nil }
        let prefixes = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1."]
        guard prefixes.contains(where: { text.hasPrefix($0) }) else { return nil }
        let firstLine = text.components(separatedBy: "\r\n").first ?? text.prefix(80).description
        let base = byteOffset * 8
        let field = PacketField(
            id: "http.message", layerName: "HTTP", layerKind: .application,
            name: "HTTP Message", shortLabel: "HTTP/1.x",
            frameBitOffset: base, headerBitOffset: 0, bitLength: data.count * 8,
            displayValue: firstLine,
            hexValue: data.hexSpaced,
            summary: "Cleartext HTTP/1.x application payload inside TCP stream.",
            rfcReference: "RFC 9112"
        )
        return DissectedLayer(
            id: "l7.http.\(byteOffset)",
            name: "HTTP",
            kind: .application,
            summary: firstLine,
            byteOffset: byteOffset,
            byteLength: data.count,
            fields: [field]
        )
    }

    // MARK: - TLS ClientHello Preview (Read-Only SNI & Version Dissector)

    public static func dissectTLSClientHello(_ data: Data, at byteOffset: Int) -> DissectedLayer? {
        // TLS Record: ContentType=0x16 (Handshake), Version=0x0301..0x0303, HandshakeType=0x01 (ClientHello)
        guard data.count >= 43,
              data[data.startIndex] == 0x16,
              data[data.startIndex + 1] == 0x03,
              data[data.startIndex + 5] == 0x01
        else { return nil }

        let recVerMajor = data[data.startIndex + 1]
        let recVerMinor = data[data.startIndex + 2]
        let sni = extractTLSSNI(from: data)
        let base = byteOffset * 8
        let versionStr = String(format: "TLS 1.%u (0x%02x%02x)", max(0, Int(recVerMinor) - 1), recVerMajor, recVerMinor)

        var fields: [PacketField] = [
            PacketField(
                id: "tls.record", layerName: "TLS", layerKind: .application,
                name: "TLS Record Header", shortLabel: "Record",
                frameBitOffset: base, headerBitOffset: 0, bitLength: 40,
                displayValue: "Handshake (\(versionStr))",
                hexValue: Data(data[data.startIndex..<(data.startIndex + 5)]).hexSpaced,
                summary: "TLS Record Layer (ContentType 0x16 = Handshake).",
                rfcReference: "RFC 8446 §5.1"
            ),
        ]
        if let sni {
            fields.append(
                PacketField(
                    id: "tls.sni", layerName: "TLS", layerKind: .application,
                    name: "Server Name (SNI)", shortLabel: "SNI",
                    frameBitOffset: base + 40, headerBitOffset: 40, bitLength: (data.count - 5) * 8,
                    displayValue: sni,
                    hexValue: Data(sni.utf8).hexSpaced,
                    summary: "Server Name Indication extension sent in cleartext during ClientHello (visible to passive network observers unless ECH is used).",
                    rfcReference: "RFC 6066 §3"
                )
            )
        }

        return DissectedLayer(
            id: "l7.tls.\(byteOffset)",
            name: "TLS",
            kind: .application,
            summary: "TLS ClientHello" + (sni.map { "  SNI=\($0)" } ?? ""),
            byteOffset: byteOffset,
            byteLength: data.count,
            fields: fields
        )
    }

    private static func extractTLSSNI(from data: Data) -> String? {
        var reader = ByteReader(data, offset: 5 + 4 + 2 + 32) // record(5)+hsHdr(4)+ver(2)+random(32)
        guard let sessionIDLen = try? reader.readUInt8(),
              (try? reader.readBytes(Int(sessionIDLen))) != nil,
              let cipherLen = try? reader.readUInt16BE(),
              (try? reader.readBytes(Int(cipherLen))) != nil,
              let compLen = try? reader.readUInt8(),
              (try? reader.readBytes(Int(compLen))) != nil,
              let extTotalLen = try? reader.readUInt16BE()
        else { return nil }

        let endOffset = min(data.count, reader.offset + Int(extTotalLen))
        while reader.offset + 4 <= endOffset {
            guard let extType = try? reader.readUInt16BE(),
                  let extLen = try? reader.readUInt16BE(),
                  let extData = try? reader.readData(Int(extLen))
            else { return nil }
            if extType == 0x0000, extData.count >= 5 { // server_name
                let nameType = extData[extData.startIndex + 2]
                let nameLen = Int((UInt16(extData[extData.startIndex + 3]) << 8) | UInt16(extData[extData.startIndex + 4]))
                if nameType == 0, 5 + nameLen <= extData.count {
                    let slice = extData[(extData.startIndex + 5)..<(extData.startIndex + 5 + nameLen)]
                    return String(data: slice, encoding: .utf8)
                }
            }
        }
        return nil
    }
}
