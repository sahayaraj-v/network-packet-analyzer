#if os(macOS)
import Darwin
import Foundation
import PacketCore

/// Media classification used to warn developers about macOS Wi-Fi L2 MAC spoofing restrictions.
public enum InterfaceMediaKind: String, Codable, Sendable {
    case wifi = "Wi-Fi"
    case ethernet = "Ethernet"
    case loopback = "Loopback"
    case virtualWire = "Virtual L2 (feth)"
    case tunnel = "VPN / Tunnel"
    case bridge = "Bridge"
    case other = "Other"

    public var supportsRawL2Spoofing: Bool {
        switch self {
        case .ethernet, .virtualWire, .bridge: return true
        case .wifi, .loopback, .tunnel, .other: return false
        }
    }
}

/// Discovered macOS network interface descriptor.
public struct NetworkInterfaceInfo: Identifiable, Hashable, Codable, Sendable {
    public var id: String { name }
    public let name: String
    public let mediaKind: InterfaceMediaKind
    public let linkType: DataLinkType
    public let macAddress: MACAddress?
    public let ipv4Addresses: [IPv4Address]
    public let ipv6Addresses: [IPv6Address]
    public let isUp: Bool
    public let isRunning: Bool

    public init(
        name: String,
        mediaKind: InterfaceMediaKind,
        linkType: DataLinkType,
        macAddress: MACAddress?,
        ipv4Addresses: [IPv4Address],
        ipv6Addresses: [IPv6Address],
        isUp: Bool,
        isRunning: Bool
    ) {
        self.name = name
        self.mediaKind = mediaKind
        self.linkType = linkType
        self.macAddress = macAddress
        self.ipv4Addresses = ipv4Addresses
        self.ipv6Addresses = ipv6Addresses
        self.isUp = isUp
        self.isRunning = isRunning
    }

    public var subtitle: String {
        var parts: [String] = [mediaKind.rawValue]
        if let ip4 = ipv4Addresses.first { parts.append(ip4.description) }
        if let mac = macAddress { parts.append(mac.description) }
        return parts.joined(separator: " • ")
    }

    public var l2WarningNote: String? {
        if mediaKind == .wifi {
            return "Wi-Fi (\(name)): 802.11 APs typically drop frames with spoofed source MACs or 802.1Q VLAN tags. Use Local L2 Virtual Wire (feth) or wired Ethernet for full L2 crafting."
        }
        if mediaKind == .loopback {
            return "Loopback (\(name)): Uses BSD DLT_NULL (4-byte AF header) instead of 14-byte Ethernet II."
        }
        return nil
    }
}

/// Enumerates local macOS network interfaces using BSD `getifaddrs()`.
public enum InterfaceDiscovery {
    public static func listInterfaces() -> [NetworkInterfaceInfo] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        struct Builder {
            var mac: MACAddress?
            var ipv4: [IPv4Address] = []
            var ipv6: [IPv6Address] = []
            var flags: UInt32 = 0
        }

        var map: [String: Builder] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = first

        while let ptr = cursor {
            let ifa = ptr.pointee
            let name = String(cString: ifa.ifa_name)
            var entry = map[name] ?? Builder()
            entry.flags = ifa.ifa_flags

            if let addr = ifa.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_LINK {
                    addr.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { sdlPtr in
                        let sdl = sdlPtr.pointee
                        let alen = Int(sdl.sdl_alen)
                        let nlen = Int(sdl.sdl_nlen)
                        if alen == 6 {
                            var sdlCopy = sdl
                            let macBytes: [UInt8] = withUnsafeBytes(of: &sdlCopy.sdl_data) { raw in
                                guard nlen + 6 <= raw.count else { return [] }
                                return Array(raw[nlen..<(nlen + 6)])
                            }
                            if let mac = MACAddress(bytes: macBytes), mac != .zero {
                                entry.mac = mac
                            }
                        }
                    }
                } else if family == AF_INET {
                    addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                        let rawNetOrder = sinPtr.pointee.sin_addr.s_addr
                        let hostOrder = UInt32(bigEndian: rawNetOrder)
                        let ip = IPv4Address(rawValue: hostOrder)
                        if !entry.ipv4.contains(ip) { entry.ipv4.append(ip) }
                    }
                } else if family == AF_INET6 {
                    addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
                        var sin6 = sin6Ptr.pointee
                        let bytes = withUnsafeBytes(of: &sin6.sin6_addr) { Array($0) }
                        if let ip6 = IPv6Address(bytes: bytes), !entry.ipv6.contains(ip6) {
                            entry.ipv6.append(ip6)
                        }
                    }
                }
            }

            map[name] = entry
            cursor = ifa.ifa_next
        }

        return map.keys.sorted().compactMap { name -> NetworkInterfaceInfo? in
            guard let b = map[name] else { return nil }
            // Filter out internal Apple awdl/llw/anpi/ap interfaces unless active with IP
            if (name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("anpi")) && b.ipv4.isEmpty {
                return nil
            }
            let isUp = (b.flags & UInt32(IFF_UP)) != 0
            let isRunning = (b.flags & UInt32(IFF_RUNNING)) != 0
            let isLoop = (b.flags & UInt32(IFF_LOOPBACK)) != 0

            let (media, dlt): (InterfaceMediaKind, DataLinkType) = {
                if isLoop || name.hasPrefix("lo") { return (.loopback, .nullLoopback) }
                if name.hasPrefix("feth") { return (.virtualWire, .ethernet) }
                if name.hasPrefix("utun") || name.hasPrefix("ipsec") { return (.tunnel, .rawIP) }
                if name.hasPrefix("bridge") { return (.bridge, .ethernet) }
                if name == "en0" { return (.wifi, .ethernet) }
                if name.hasPrefix("en") { return (.ethernet, .ethernet) }
                return (.other, .ethernet)
            }()

            return NetworkInterfaceInfo(
                name: name,
                mediaKind: media,
                linkType: dlt,
                macAddress: b.mac,
                ipv4Addresses: b.ipv4,
                ipv6Addresses: b.ipv6,
                isUp: isUp,
                isRunning: isRunning
            )
        }
    }
}
#endif
