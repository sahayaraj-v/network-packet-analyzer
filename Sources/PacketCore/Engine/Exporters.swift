import Foundation

/// Exports crafted or captured packets into developer-friendly CLI equivalents:
/// runnable Scapy Python snippets, tcpdump BPF filter expressions, and formatted Hex/ASCII dumps.
public enum PacketExporters {

    /// Generates an immediately runnable Scapy Python script representing the `PacketStack`.
    public static func scapySnippet(for stack: PacketStack, interfaceName: String = "en0") -> String {
        var parts: [String] = []

        if stack.linkType == .ethernet, let eth = stack.ethernet {
            parts.append("Ether(dst=\"\(eth.destination)\", src=\"\(eth.source)\")")
            for tag in eth.vlanTags {
                parts.append("Dot1Q(vlan=\(tag.vid), prio=\(tag.pcp), id=\(tag.dei ? 1 : 0))")
            }
        }

        switch stack.network {
        case .none:
            break
        case .arp(let arp):
            parts.append(
                "ARP(op=\(arp.operation), hwsrc=\"\(arp.senderMAC)\", psrc=\"\(arp.senderIP)\", hwdst=\"\(arp.targetMAC)\", pdst=\"\(arp.targetIP)\")"
            )
        case .ipv4(let ip4):
            var args = ["src=\"\(ip4.source)\"", "dst=\"\(ip4.destination)\"", "ttl=\(ip4.ttl)", "id=\(ip4.identification)"]
            var flags: [String] = []
            if ip4.dontFragment { flags.append("DF") }
            if ip4.moreFragments { flags.append("MF") }
            if !flags.isEmpty { args.append("flags=\"\(flags.joined(separator: "+"))\"") }
            if ip4.fragmentOffset > 0 { args.append("frag=\(ip4.fragmentOffset)") }
            if let cs = ip4.checksumOverride { args.append(String(format: "chksum=0x%04x", cs)) }
            parts.append("IP(\(args.joined(separator: ", ")))")
        case .ipv6(let ip6):
            parts.append("IPv6(src=\"\(ip6.source)\", dst=\"\(ip6.destination)\", hlim=\(ip6.hopLimit))")
        }

        switch stack.transport {
        case .none:
            break
        case .icmp(let icmp):
            if icmp.isIPv6 {
                parts.append("ICMPv6Unknown(type=\(icmp.type), code=\(icmp.code))")
            } else {
                var args = ["type=\(icmp.type)", "code=\(icmp.code)", "id=\(icmp.identifier)", "seq=\(icmp.sequence)"]
                if let cs = icmp.checksumOverride { args.append(String(format: "chksum=0x%04x", cs)) }
                parts.append("ICMP(\(args.joined(separator: ", ")))")
                if !icmp.payload.isEmpty {
                    parts.append("Raw(load=bytes.fromhex(\"\(icmp.payload.map { String(format: "%02x", $0) }.joined())\"))")
                }
            }
        case .tcp(let tcp):
            var args = [
                "sport=\(tcp.sourcePort)",
                "dport=\(tcp.destinationPort)",
                "seq=\(tcp.sequenceNumber)",
                "ack=\(tcp.acknowledgmentNumber)",
                "flags=\"\(scapyTCPFlags(tcp.flags))\"",
                "window=\(tcp.windowSize)",
            ]
            if let cs = tcp.checksumOverride { args.append(String(format: "chksum=0x%04x", cs)) }
            parts.append("TCP(\(args.joined(separator: ", ")))")
        case .udp(let udp):
            var args = ["sport=\(udp.sourcePort)", "dport=\(udp.destinationPort)"]
            if let cs = udp.checksumOverride { args.append(String(format: "chksum=0x%04x", cs)) }
            parts.append("UDP(\(args.joined(separator: ", ")))")
        }

        if !stack.payload.isEmpty, case .icmp = stack.transport {
            // ICMP already emitted its payload above
        } else if !stack.payload.isEmpty {
            let hex = stack.payload.map { String(format: "%02x", $0) }.joined()
            parts.append("Raw(load=bytes.fromhex(\"\(hex)\"))")
        }

        let expr = parts.joined(separator: " / ")
        let sendFunc = stack.linkType == .ethernet ? "srp1" : "sr1"
        return """
        from scapy.all import *

        pkt = \(expr)
        ans = \(sendFunc)(pkt, iface="\(interfaceName)", timeout=2)
        if ans:
            ans.show()
        """
    }

    /// Generates a matching `tcpdump` command and BPF capture filter for observing this packet's exchange.
    public static func tcpdumpCommand(for stack: PacketStack, interfaceName: String = "en0") -> String {
        var clauses: [String] = []
        switch stack.network {
        case .arp(let arp):
            clauses.append("arp and (host \(arp.senderIP) or host \(arp.targetIP))")
        case .ipv4(let ip4):
            clauses.append("host \(ip4.destination)")
            switch stack.transport {
            case .icmp: clauses.append("icmp")
            case .tcp(let tcp): clauses.append("tcp and (port \(tcp.sourcePort) or port \(tcp.destinationPort))")
            case .udp(let udp): clauses.append("udp and (port \(udp.sourcePort) or port \(udp.destinationPort))")
            case .none: break
            }
        case .ipv6(let ip6):
            clauses.append("ip6 and host \(ip6.destination)")
            switch stack.transport {
            case .icmp: clauses.append("icmp6")
            case .tcp(let tcp): clauses.append("tcp and port \(tcp.destinationPort)")
            case .udp(let udp): clauses.append("udp and port \(udp.destinationPort)")
            case .none: break
            }
        case .none:
            if let eth = stack.ethernet {
                clauses.append("ether host \(eth.destination)")
            }
        }
        let filter = clauses.joined(separator: " and ")
        return "sudo tcpdump -i \(interfaceName) -nnvvX '\(filter.isEmpty ? "ip" : filter)'"
    }

    /// Formats wire bytes into a classic 16-byte/row Hex + ASCII dump.
    public static func hexASCIIDump(_ data: Data) -> String {
        var lines: [String] = []
        let bytes = Array(data)
        var offset = 0
        while offset < bytes.count {
            let end = min(bytes.count, offset + 16)
            let row = bytes[offset..<end]
            let hexPart = (0..<16).map { i -> String in
                if i < row.count {
                    return String(format: "%02x", row[row.startIndex + i])
                }
                return "  "
            }
            let leftHex = hexPart[0..<8].joined(separator: " ")
            let rightHex = hexPart[8..<16].joined(separator: " ")
            let ascii = row.map { b -> String in
                (0x20...0x7E).contains(b) ? String(UnicodeScalar(b)) : "."
            }.joined()
            lines.append(String(format: "%04x:  %@  %@  |%@|", offset, leftHex, rightHex, ascii))
            offset += 16
        }
        return lines.joined(separator: "\n")
    }

    private static func scapyTCPFlags(_ flags: TCPFlags) -> String {
        var s = ""
        if flags.contains(.fin) { s.append("F") }
        if flags.contains(.syn) { s.append("S") }
        if flags.contains(.rst) { s.append("R") }
        if flags.contains(.psh) { s.append("P") }
        if flags.contains(.ack) { s.append("A") }
        if flags.contains(.urg) { s.append("U") }
        if flags.contains(.ece) { s.append("E") }
        if flags.contains(.cwr) { s.append("C") }
        if flags.contains(.ns)  { s.append("N") }
        return s
    }
}
