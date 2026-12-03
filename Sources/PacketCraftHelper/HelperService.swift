#if os(macOS)
import BPFEngine
import Foundation
import HelperXPCProtocol
import PacketCore

/// Minimal privileged LaunchDaemon implementation.
/// Strictly limited to raw BPF TX/RX, scoped `pf` RST guard, and `feth` virtual wire lifecycle.
final class HelperService: NSObject, PacketCraftHelperXPCProtocol {
    private let lock = NSLock()
    private var activeBPF: BPFDevice?
    private weak var clientConnection: NSXPCConnection?
    private let pfManager = PFAnchorManager()
    private let fethManager = FethSandboxManager()
    private var virtualPeerBPF: BPFDevice?
    private let virtualResponder = VirtualL2Responder()

    func attachClientConnection(_ connection: NSXPCConnection) {
        lock.lock()
        clientConnection = connection
        lock.unlock()
    }

    func handleClientDisconnect() {
        stopCapture {}
        pfManager.flushAll()
        teardownVirtualL2Wire {}
    }

    func getVersion(reply: @escaping (NSString) -> Void) {
        reply("1.0.0")
    }

    func startCapture(
        onInterface interfaceName: NSString,
        promiscuous: Bool,
        seeSent: Bool,
        reply: @escaping (UInt32, NSString?) -> Void
    ) {
        stopCapture {}
        let iface = interfaceName as String
        let bpf = BPFDevice(interfaceName: iface)
        do {
            try bpf.open(promiscuous: promiscuous, headerComplete: true, seeSent: seeSent)
            try bpf.startCapture { [weak self] frame in
                guard let self else { return }
                let proxy = self.clientConnection?.remoteObjectProxy as? PacketCraftClientXPCProtocol
                proxy?.didCaptureFrame(
                    frame.data as NSData,
                    interfaceName: frame.interfaceName as NSString,
                    linkTypeRaw: frame.linkType.rawValue,
                    timestampEpochSeconds: frame.timestamp.timeIntervalSince1970
                )
            }
            lock.lock()
            activeBPF = bpf
            lock.unlock()
            reply(bpf.linkType.rawValue, nil)
        } catch {
            bpf.close()
            reply(1, error.localizedDescription as NSString)
        }
    }

    func stopCapture(reply: @escaping () -> Void) {
        lock.lock()
        let current = activeBPF
        activeBPF = nil
        lock.unlock()
        current?.close()
        reply()
    }

    func injectRawFrame(
        _ frameData: NSData,
        onInterface interfaceName: NSString,
        headerComplete: Bool,
        reply: @escaping (Int, NSString?) -> Void
    ) {
        let iface = interfaceName as String
        let data = frameData as Data

        // Reuse active BPF descriptor if bound to the same interface; otherwise open transient descriptor.
        lock.lock()
        let existing = (activeBPF?.interfaceName == iface) ? activeBPF : nil
        lock.unlock()

        if let existing {
            do {
                let n = try existing.injectFrame(data)
                reply(n, nil)
            } catch {
                reply(-1, error.localizedDescription as NSString)
            }
            return
        }

        let transient = BPFDevice(interfaceName: iface)
        do {
            try transient.open(promiscuous: false, headerComplete: headerComplete, seeSent: false)
            let n = try transient.injectFrame(data)
            transient.close()
            reply(n, nil)
        } catch {
            transient.close()
            reply(-1, error.localizedDescription as NSString)
        }
    }

    func setRSTGuard(
        sourcePort: UInt16,
        destinationIPv4: NSString,
        destinationPort: UInt16,
        reply: @escaping (NSString?) -> Void
    ) {
        guard let ip = IPv4Address(destinationIPv4 as String) else {
            reply("Invalid IPv4 address for RST guard")
            return
        }
        do {
            try pfManager.addRSTGuard(sourcePort: sourcePort, destinationIP: ip, destinationPort: destinationPort)
            reply(nil)
        } catch {
            reply(error.localizedDescription as NSString)
        }
    }

    func clearRSTGuard(reply: @escaping () -> Void) {
        pfManager.flushAll()
        reply()
    }

    func setupVirtualL2Wire(reply: @escaping (NSString?, NSString?, NSString?) -> Void) {
        do {
            try fethManager.setup()
            // Attach VirtualL2Responder to peer side (`feth51`) so crafted frames on `feth50` receive authentic L2/L3/L4 responses!
            let peerBPF = BPFDevice(interfaceName: fethManager.peerInterface)
            try peerBPF.open(promiscuous: true, headerComplete: true, seeSent: false)
            try peerBPF.startCapture { [weak self, weak peerBPF] frame in
                guard let self, let peerBPF else { return }
                let responses = self.virtualResponder.handleFrame(frame.data, linkType: frame.linkType)
                for resp in responses {
                    _ = try? peerBPF.injectFrame(resp)
                }
            }
            lock.lock()
            virtualPeerBPF?.close()
            virtualPeerBPF = peerBPF
            lock.unlock()
            reply(fethManager.clientInterface as NSString, fethManager.peerInterface as NSString, nil)
        } catch {
            reply(nil, nil, error.localizedDescription as NSString)
        }
    }

    func teardownVirtualL2Wire(reply: @escaping () -> Void) {
        lock.lock()
        virtualPeerBPF?.close()
        virtualPeerBPF = nil
        lock.unlock()
        fethManager.teardown()
        reply()
    }
}
#endif
