import XCTest
@testable import PacketCore

final class PCAPNGAndExporterTests: XCTestCase {
    func testPCAPNGRoundTripWithMultipleLinkTypes() throws {
        let ethPkt = PacketDissector.dissect(
            RecipeLibrary.all[0].stack.encode(),
            linkType: .ethernet,
            timestamp: Date(timeIntervalSince1970: 1_700_000_123.456)
        )
        let loStack = PacketStack(
            linkType: .nullLoopback,
            ethernet: nil,
            network: .ipv4(IPv4Header(source: .loopback, destination: .loopback)),
            transport: .udp(UDPHeader(sourcePort: 4000, destinationPort: 53)),
            payload: AppLayerPreview.DNSQuerySpec().encode()
        )
        let loPkt = PacketDissector.dissect(
            loStack.encode(),
            linkType: .nullLoopback,
            timestamp: Date(timeIntervalSince1970: 1_700_000_124.789)
        )

        let pcapngData = PCAPNGCodec.encode(packets: [ethPkt, loPkt])
        let decoded = try PCAPNGCodec.decode(pcapngData)

        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(decoded[0].linkType, .ethernet)
        XCTAssertEqual(decoded[0].data, ethPkt.rawData)
        XCTAssertEqual(decoded[1].linkType, .nullLoopback)
        XCTAssertEqual(decoded[1].data, loPkt.rawData)
    }

    func testScapyAndTcpdumpExporters() {
        let synStack = RecipeLibrary.all.first { $0.id == "l4.tcp.syn" }!.stack
        let scapy = PacketExporters.scapySnippet(for: synStack, interfaceName: "en0")
        XCTAssertTrue(scapy.contains("Ether("))
        XCTAssertTrue(scapy.contains("IP("))
        XCTAssertTrue(scapy.contains("TCP("))
        XCTAssertTrue(scapy.contains("flags=\"S\""))
        XCTAssertTrue(scapy.contains("srp1"))

        let tcpdump = PacketExporters.tcpdumpCommand(for: synStack, interfaceName: "en0")
        XCTAssertTrue(tcpdump.contains("tcpdump -i en0"))
        XCTAssertTrue(tcpdump.contains("10.99.0.2"))

        let dump = PacketExporters.hexASCIIDump(synStack.encode())
        XCTAssertTrue(dump.hasPrefix("0000:  "))
    }
}
