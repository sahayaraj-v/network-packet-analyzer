import XCTest
@testable import PacketCore

final class ProtocolCodecTests: XCTestCase {
    func testEthernetQinQAndARPRoundTrip() {
        let stack = PacketStack(
            ethernet: EthernetHeader(
                destination: .broadcast,
                source: MACAddress("aa:bb:cc:dd:ee:ff")!,
                vlanTags: [
                    VLANTag(tpid: EtherType.qinq8021AD.rawValue, pcp: 5, dei: true, vid: 200),
                    VLANTag(tpid: EtherType.vlan8021Q.rawValue, pcp: 2, dei: false, vid: 42),
                ],
                etherType: EtherType.arp.rawValue
            ),
            network: .arp(ARPHeader(
                operation: ARPOperation.request.rawValue,
                senderMAC: MACAddress("aa:bb:cc:dd:ee:ff")!,
                senderIP: IPv4Address("192.168.10.5")!,
                targetMAC: .zero,
                targetIP: IPv4Address("192.168.10.1")!
            )),
            transport: .none
        )

        let bytes = stack.encode()
        let pkt = PacketDissector.dissect(bytes)

        XCTAssertTrue(pkt.parseErrors.isEmpty)
        XCTAssertEqual(pkt.ethernet?.vlanTags.count, 2)
        XCTAssertEqual(pkt.ethernet?.vlanTags[0].vid, 200)
        XCTAssertEqual(pkt.ethernet?.vlanTags[1].vid, 42)
        XCTAssertEqual(pkt.arp?.senderIP, IPv4Address(192, 168, 10, 5))
        XCTAssertEqual(pkt.arp?.targetIP, IPv4Address(192, 168, 10, 1))
        XCTAssertEqual(pkt.layers.map(\.name), ["Ethernet II", "ARP"])
    }

    func testIPv4FragmentationSplitsCleanly() {
        let stack = PacketStack(
            ethernet: EthernetHeader(),
            network: .ipv4(IPv4Header(identification: 0x55AA, dontFragment: false, ttl: 64)),
            transport: .icmp(ICMPHeader(type: 8, code: 0, identifier: 1, sequence: 1, payload: Data(repeating: 0x42, count: 56))),
            ipv4FragmentChunkBytes: 24
        )

        let frames = stack.encodeFrames()
        // ICMP is 8 + 56 = 64 bytes -> 24 + 24 + 16 = 3 fragments
        XCTAssertEqual(frames.count, 3)

        let f0 = PacketDissector.dissect(frames[0])
        let f1 = PacketDissector.dissect(frames[1])
        let f2 = PacketDissector.dissect(frames[2])

        XCTAssertEqual(f0.ipv4?.fragmentOffset, 0)
        XCTAssertEqual(f0.ipv4?.moreFragments, true)
        XCTAssertEqual(f1.ipv4?.fragmentOffset, 3) // 24 / 8
        XCTAssertEqual(f1.ipv4?.moreFragments, true)
        XCTAssertEqual(f2.ipv4?.fragmentOffset, 6) // 48 / 8
        XCTAssertEqual(f2.ipv4?.moreFragments, false)
        XCTAssertEqual(f1.layers.last?.name, "IPv4 Fragment Data")
    }

    func testIPv6AndICMPv6RoundTrip() {
        let stack = PacketStack(
            ethernet: EthernetHeader(),
            network: .ipv6(IPv6Header(
                trafficClass: 0x20,
                flowLabel: 0x12345,
                nextHeader: IPProtocol.icmpv6.rawValue,
                hopLimit: 64,
                source: IPv6Address("2001:db8::1")!,
                destination: IPv6Address("2001:db8::2")!
            )),
            transport: .icmp(ICMPHeader(isIPv6: true, type: 128, code: 0, identifier: 0xABCD, sequence: 7))
        )

        let pkt = PacketDissector.dissect(stack.encode())
        XCTAssertTrue(pkt.parseErrors.isEmpty)
        XCTAssertFalse(pkt.hasChecksumError)
        XCTAssertEqual(pkt.ipv6?.source.description, "2001:db8::1")
        XCTAssertEqual(pkt.ipv6?.destination.description, "2001:db8::2")
        XCTAssertEqual(pkt.icmp?.isIPv6, true)
        XCTAssertEqual(pkt.icmp?.type, 128)
    }

    func testTCPOptionsHTTPAndLoopbackDLTNull() {
        let httpReq = Data("GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n".utf8)
        let stack = PacketStack(
            linkType: .nullLoopback,
            ethernet: nil,
            network: .ipv4(IPv4Header(source: .loopback, destination: .loopback)),
            transport: .tcp(TCPHeader(
                sourcePort: 50000,
                destinationPort: 8080,
                sequenceNumber: 1001,
                acknowledgmentNumber: 5001,
                flags: .pshAck,
                options: [.mss(1460), .nop, .windowScale(8), .sackPermitted, .timestamps(val: 111, ecr: 222)]
            )),
            payload: httpReq
        )

        let pkt = PacketDissector.dissect(stack.encode(), linkType: .nullLoopback)
        XCTAssertTrue(pkt.parseErrors.isEmpty)
        XCTAssertFalse(pkt.hasChecksumError)
        XCTAssertEqual(pkt.layers.map(\.name), ["BSD Loopback", "IPv4", "TCP", "HTTP"])
        XCTAssertEqual(pkt.tcp?.options.contains(.mss(1460)), true)
        XCTAssertEqual(pkt.tcp?.options.contains(.windowScale(8)), true)

        // Editable round-trip preserves structure
        let editable = pkt.toEditablePacketStack()
        XCTAssertEqual(editable.linkType, .nullLoopback)
        XCTAssertEqual(editable.payload, httpReq)
    }

    func testDNSQueryAndResponseDissection() {
        let query = AppLayerPreview.DNSQuerySpec(transactionID: 0x4242, domainName: "packetcraft.dev").encode()
        let stack = PacketStack(
            network: .ipv4(IPv4Header()),
            transport: .udp(UDPHeader(sourcePort: 51234, destinationPort: 53)),
            payload: query
        )
        let pkt = PacketDissector.dissect(stack.encode())
        XCTAssertEqual(pkt.layers.last?.name, "DNS")
        XCTAssertTrue(pkt.layers.last?.summary.contains("packetcraft.dev") == true)
    }

    func testAllBuiltInRecipesEncodeAndDissectCleanly() {
        for recipe in RecipeLibrary.all {
            let frames = recipe.stack.encodeFrames()
            XCTAssertFalse(frames.isEmpty, "Recipe \(recipe.id) encoded zero frames")
            let pkt = PacketDissector.dissect(frames[0], linkType: recipe.stack.linkType)
            XCTAssertTrue(pkt.parseErrors.isEmpty, "Recipe \(recipe.id) had parse errors: \(pkt.parseErrors)")
        }
    }
}
