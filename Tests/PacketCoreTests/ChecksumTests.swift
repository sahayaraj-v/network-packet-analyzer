import XCTest
@testable import PacketCore

final class ChecksumTests: XCTestCase {
    func testRFC1071ExampleVector() {
        // RFC 1071 §3 example: 00 01 f2 03 f4 f5 f6 f7 -> sum = ddf2, complement = 220d
        let data = Data([0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7])
        XCTAssertEqual(InternetChecksum.compute(data), 0x220D)
    }

    func testIPv4HeaderChecksumRoundTripAndCorruptionDetection() {
        let ip = IPv4Header(
            identification: 0x1C46,
            dontFragment: true,
            ttl: 64,
            protocolNumber: IPProtocol.tcp.rawValue,
            source: IPv4Address(172, 16, 10, 99),
            destination: IPv4Address(172, 16, 10, 12)
        )
        let encoded = ip.encode(payloadLength: 20)
        let validCheck = InternetChecksum.verifyIPv4Header(encoded)
        XCTAssertTrue(validCheck.valid)
        XCTAssertEqual(validCheck.actual, validCheck.expected)

        // Deliberate 1-bit flip in TTL must fail verification
        var corrupted = encoded
        corrupted[8] ^= 0x01
        let badCheck = InternetChecksum.verifyIPv4Header(corrupted)
        XCTAssertFalse(badCheck.valid)
    }

    func testTCPAndUDPIP4AndIP6PseudoHeaderChecksums() {
        let stackV4 = PacketStack(
            ethernet: EthernetHeader(),
            network: .ipv4(IPv4Header(source: IPv4Address(10, 0, 0, 1), destination: IPv4Address(10, 0, 0, 2))),
            transport: .tcp(TCPHeader(sourcePort: 12345, destinationPort: 443, sequenceNumber: 100, flags: .syn))
        )
        let pktV4 = PacketDissector.dissect(stackV4.encode())
        XCTAssertFalse(pktV4.hasChecksumError)
        XCTAssertEqual(pktV4.layers.first(where: { $0.name == "TCP" })?.checksumStatus != .notApplicable, true)

        // Bad TCP checksum override must be flagged
        let badStack = PacketStack(
            ethernet: EthernetHeader(),
            network: .ipv4(IPv4Header()),
            transport: .tcp(TCPHeader(checksumOverride: 0xDEAD))
        )
        let badPkt = PacketDissector.dissect(badStack.encode())
        XCTAssertTrue(badPkt.hasChecksumError)

        // UDP over IPv6 with 0x0000 checksum must be flagged as RFC 8200 violation
        let badUDPv6 = PacketStack(
            ethernet: EthernetHeader(),
            network: .ipv6(IPv6Header(nextHeader: IPProtocol.udp.rawValue)),
            transport: .udp(UDPHeader(checksumOverride: 0x0000)),
            payload: Data("hi".utf8)
        )
        let pktUDPv6 = PacketDissector.dissect(badUDPv6.encode())
        XCTAssertTrue(pktUDPv6.hasChecksumError)
    }
}
