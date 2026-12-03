#if os(macOS)
import Foundation

/// Shared Mach service identifier for the PacketCraft SMAppService LaunchDaemon.
public enum PacketCraftHelperConstants {
    public static let machServiceName = "com.packetcraft.helper"
    public static let daemonPlistName = "com.packetcraft.helper.plist"
    public static let appBundleIdentifier = "com.packetcraft.app"
}

/// Callback protocol exported by the unprivileged macOS UI app to receive captured wire frames from the privileged helper.
@objc public protocol PacketCraftClientXPCProtocol {
    func didCaptureFrame(
        _ frameData: NSData,
        interfaceName: NSString,
        linkTypeRaw: UInt32,
        timestampEpochSeconds: Double
    )
    func captureDidError(_ message: NSString)
}

/// Privileged operations exposed by the root LaunchDaemon over `NSXPCConnection`.
/// Intentionally minimal: NO protocol dissection occurs in root—only raw BPF TX/RX, scoped `pf` RST guard, and `feth` setup.
@objc public protocol PacketCraftHelperXPCProtocol {
    func getVersion(reply: @escaping (NSString) -> Void)

    func startCapture(
        onInterface interfaceName: NSString,
        promiscuous: Bool,
        seeSent: Bool,
        reply: @escaping (UInt32, NSString?) -> Void
    )

    func stopCapture(reply: @escaping () -> Void)

    func injectRawFrame(
        _ frameData: NSData,
        onInterface interfaceName: NSString,
        headerComplete: Bool,
        reply: @escaping (Int, NSString?) -> Void
    )

    func setRSTGuard(
        sourcePort: UInt16,
        destinationIPv4: NSString,
        destinationPort: UInt16,
        reply: @escaping (NSString?) -> Void
    )

    func clearRSTGuard(reply: @escaping () -> Void)

    func setupVirtualL2Wire(reply: @escaping (NSString?, NSString?, NSString?) -> Void)
    func teardownVirtualL2Wire(reply: @escaping () -> Void)
}
#endif
