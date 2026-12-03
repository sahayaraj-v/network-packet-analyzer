import XCTest
@testable import PacketCore

final class FlowCorrelatorAndVirtualWireTests: XCTestCase {
    func testVirtualWireEndToEndARPAndTCPHandshakeAndDiff() {
        let responder = VirtualL2Responder()
        var correlator = FlowCorrelator()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        // 1. ARP Who-Has -> ARP Reply
        let arpReqStack = RecipeLibrary.all.first { $0.id == "l2.arp.request" }!.stack
        let arpReqBytes = arpReqStack.encode()
        let txARP = PacketDissector.dissect(arpReqBytes, direction: .outbound, interfaceName: "feth0", timestamp: t0)
        correlator.ingest(txARP)

        let arpReplies = responder.handleFrame(arpReqBytes)
        XCTAssertEqual(arpReplies.count, 1)
        let rxARP = PacketDissector.dissect(arpReplies[0], direction: .inbound, interfaceName: "feth0", timestamp: t0.addingTimeInterval(0.0015))
        let arpEvent = correlator.ingest(rxARP)
        XCTAssertEqual(arpEvent.correlatedProbeID, txARP.id)
        XCTAssertEqual(arpEvent.rttMilliseconds ?? -1, 1.5, accuracy: 0.1)

        // 2. TCP SYN -> SYN-ACK -> ACK (3-Way Handshake)
        let synStack = RecipeLibrary.all.first { $0.id == "l4.tcp.syn" }!.stack
        let synBytes = synStack.encode()
        let txSYN = PacketDissector.dissect(synBytes, direction: .outbound, interfaceName: "feth0", timestamp: t0.addingTimeInterval(0.010))
        correlator.ingest(txSYN)

        let synAckFrames = responder.handleFrame(synBytes)
        XCTAssertEqual(synAckFrames.count, 1)
        let rxSYNACK = PacketDissector.dissect(synAckFrames[0], direction: .inbound, interfaceName: "feth0", timestamp: t0.addingTimeInterval(0.012))
        let synAckEvent = correlator.ingest(rxSYNACK)
        XCTAssertEqual(synAckEvent.correlatedProbeID, txSYN.id)
        XCTAssertEqual(rxSYNACK.tcp?.flags, .synAck)
        XCTAssertEqual(rxSYNACK.tcp?.acknowledgmentNumber, 1001)

        // Complete handshake with ACK
        let ackStack = PacketStack(
            ethernet: EthernetHeader(destination: responder.peerMAC, source: RecipeLibrary.defaultClientMAC),
            network: .ipv4(IPv4Header(source: RecipeLibrary.defaultClientIP, destination: responder.peerIPv4)),
            transport: .tcp(TCPHeader(
                sourcePort: 55100,
                destinationPort: 80,
                sequenceNumber: 1001,
                acknowledgmentNumber: (rxSYNACK.tcp?.sequenceNumber ?? 0) &+ 1,
                flags: .ack,
                options: []
            ))
        )
        let txACK = PacketDissector.dissect(ackStack.encode(), direction: .outbound, interfaceName: "feth0", timestamp: t0.addingTimeInterval(0.013))
        correlator.ingest(txACK)
        XCTAssertTrue(correlator.tcpStates.values.contains(.established))

        // Verify Request/Response Diff
        let diff = FlowCorrelator.diff(request: txSYN, response: rxSYNACK)
        XCTAssertTrue(diff.contains { $0.field == "Seq / Ack" && $0.insight.contains("Verified") })
    }

    func testTTL1TriggersICMPTimeExceededAndCorrelatesToProbe() {
        let responder = VirtualL2Responder()
        var correlator = FlowCorrelator()
        let t0 = Date()

        let ttlStack = RecipeLibrary.all.first { $0.id == "l3.ttl.traceroute" }!.stack
        let bytes = ttlStack.encode()
        let tx = PacketDissector.dissect(bytes, direction: .outbound, timestamp: t0)
        correlator.ingest(tx)

        let replies = responder.handleFrame(bytes)
        XCTAssertEqual(replies.count, 1)
        let rx = PacketDissector.dissect(replies[0], direction: .inbound, timestamp: t0.addingTimeInterval(0.002))
        XCTAssertEqual(rx.icmp?.type, 11)
        XCTAssertEqual(rx.icmp?.code, 0)
        XCTAssertNotNil(rx.icmp?.embeddedOriginalProbe)

        let event = correlator.ingest(rx)
        XCTAssertEqual(event.correlatedProbeID, tx.id)
        XCTAssertEqual(event.severity, .warning)
    }

    func testBadChecksumIsSilentlyDroppedByVirtualResponder() {
        let responder = VirtualL2Responder()
        let badStack = RecipeLibrary.all.first { $0.id == "sec.bad.checksum" }!.stack
        let replies = responder.handleFrame(badStack.encode())
        XCTAssertTrue(replies.isEmpty)
    }

    func testDNSQueryOverVirtualWire() {
        let responder = VirtualL2Responder()
        let dnsStack = RecipeLibrary.all.first { $0.id == "l4.udp.dns" }!.stack
        let replies = responder.handleFrame(dnsStack.encode())
        XCTAssertEqual(replies.count, 1)
        let rx = PacketDissector.dissect(replies[0], direction: .inbound)
        XCTAssertEqual(rx.layers.last?.name, "DNS")
        XCTAssertTrue(rx.layers.last?.summary.contains("10.99.0.2") == true)
    }
}
