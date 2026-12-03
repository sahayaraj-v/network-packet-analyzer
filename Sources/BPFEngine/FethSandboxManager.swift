#if os(macOS)
import Foundation

/// Manages a native macOS Fake Ethernet (`feth`) virtual Layer 2 wire pair (`feth50` <-> `feth51`).
/// Frames written via BPF on `clientInterface` arrive verbatim at Layer 2 on `peerInterface` and vice versa,
/// enabling 100% real L2 Ethernet/802.1Q/ARP/IPv4/TCP/UDP experimentation with zero Wi-Fi or LAN interference.
public final class FethSandboxManager: @unchecked Sendable {
    public let clientInterface: String
    public let peerInterface: String
    public let clientIP: String
    public let peerIP: String

    private var isProvisioned = false
    private let lock = NSLock()

    public init(
        clientInterface: String = "feth50",
        peerInterface: String = "feth51",
        clientIP: String = "10.99.0.1",
        peerIP: String = "10.99.0.2"
    ) {
        self.clientInterface = clientInterface
        self.peerInterface = peerInterface
        self.clientIP = clientIP
        self.peerIP = peerIP
    }

    deinit {
        teardown()
    }

    /// Creates and peers `feth50 <-> feth51` using macOS `/sbin/ifconfig`. Requires root (run inside Privileged Helper).
    public func setup() throws {
        lock.lock()
        defer { lock.unlock() }

        guard !isProvisioned else { return }

        // Clean any stale interfaces from a prior crash.
        _ = runIfconfig([clientInterface, "destroy"])
        _ = runIfconfig([peerInterface, "destroy"])

        guard runIfconfig([clientInterface, "create"]) == 0,
              runIfconfig([peerInterface, "create"]) == 0,
              runIfconfig([clientInterface, "peer", peerInterface]) == 0,
              runIfconfig([clientInterface, "lladdr", "02:ca:fe:00:00:01"]) == 0,
              runIfconfig([peerInterface, "lladdr", "02:ca:fe:00:00:02"]) == 0,
              runIfconfig([clientInterface, "inet", clientIP, "netmask", "255.255.255.0", "up"]) == 0,
              runIfconfig([peerInterface, "up"]) == 0
        else {
            _ = runIfconfig([clientInterface, "destroy"])
            _ = runIfconfig([peerInterface, "destroy"])
            throw BPFError.ioctlFailed(name: "feth virtual wire setup", errno: EPERM)
        }

        isProvisioned = true
    }

    /// Destroys the virtual L2 wire interfaces cleanly.
    public func teardown() {
        lock.lock()
        defer { lock.unlock() }

        guard isProvisioned else { return }
        _ = runIfconfig([clientInterface, "destroy"])
        _ = runIfconfig([peerInterface, "destroy"])
        isProvisioned = false
    }

    @discardableResult
    private func runIfconfig(_ args: [String]) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/ifconfig")
        p.arguments = args
        p.standardOutput = Pipe()
        p.standardError = Pipe()
        do {
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        } catch {
            return -1
        }
    }
}
#endif
