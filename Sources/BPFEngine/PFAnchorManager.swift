#if os(macOS)
import Foundation
import PacketCore

/// Manages a surgical, temporary macOS `pf` anchor (`com.packetcraft/rst-guard`) inside the privileged helper.
/// Prevents XNU's kernel TCP stack from sending unsolicited `RST` packets when the user manually crafts
/// a raw TCP `SYN` via BPF and receives a `SYN-ACK`.
public final class PFAnchorManager: @unchecked Sendable {
    public static let anchorName = "com.packetcraft/rst-guard"
    private var activeRules: Set<String> = []
    private let lock = NSLock()

    public init() {}

    deinit {
        flushAll()
    }

    /// Blocks outbound kernel-generated TCP RSTs ONLY for the exact `(srcPort, dstIP, dstPort)` crafting tuple.
    public func addRSTGuard(sourcePort: UInt16, destinationIP: IPv4Address, destinationPort: UInt16) throws {
        lock.lock()
        defer { lock.unlock() }

        let rule = "block drop out quick proto tcp from any port \(sourcePort) to \(destinationIP) port \(destinationPort) flags R/R"
        activeRules.insert(rule)
        try applyCurrentRules()
    }

    /// Flushes all PacketCraft `pf` anchor rules (always called on session stop or XPC disconnect).
    public func flushAll() {
        lock.lock()
        defer { lock.unlock() }

        activeRules.removeAll()
        _ = runPFCTL(arguments: ["-a", Self.anchorName, "-F", "rules"], stdin: nil)
    }

    private func applyCurrentRules() throws {
        // Ensure pf is enabled (idempotent; non-fatal if already enabled).
        _ = runPFCTL(arguments: ["-e"], stdin: nil)
        let payload = activeRules.sorted().joined(separator: "\n") + "\n"
        let status = runPFCTL(arguments: ["-a", Self.anchorName, "-f", "-"], stdin: payload)
        if status != 0 {
            throw BPFError.invalidBPFFilter("pfctl anchor load exited with status \(status)")
        }
    }

    @discardableResult
    private func runPFCTL(arguments: [String], stdin: String?) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
        process.arguments = arguments

        let errPipe = Pipe()
        process.standardError = errPipe
        process.standardOutput = Pipe()

        if let stdin {
            let inPipe = Pipe()
            process.standardInput = inPipe
            try? process.run()
            if let data = stdin.data(using: .utf8) {
                inPipe.fileHandleForWriting.write(data)
            }
            try? inPipe.fileHandleForWriting.close()
        } else {
            try? process.run()
        }

        process.waitUntilExit()
        return process.terminationStatus
    }
}
#endif
