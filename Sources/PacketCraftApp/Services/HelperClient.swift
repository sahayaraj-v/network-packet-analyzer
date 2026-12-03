#if os(macOS)
import BPFEngine
import Foundation
import HelperXPCProtocol
import PacketCore
import ServiceManagement

/// Represents the current privilege/transport capability of PacketCraft on macOS 14+.
public enum PrivilegeStatus: Equatable, Sendable {
    case helperActive
    case helperRequiresApproval
    case directChmodBPF
    case sandboxOnly

    public var badgeTitle: String {
        switch self {
        case .helperActive: return "BPF Helper Active"
        case .helperRequiresApproval: return "Approve Helper in Settings"
        case .directChmodBPF: return "ChmodBPF Direct"
        case .sandboxOnly: return "Virtual Wire Only"
        }
    }

    public var canUseLiveBPF: Bool {
        self == .helperActive || self == .directChmodBPF
    }
}

/// Manages `SMAppService.daemon(plistName:)` lifecycle and `NSXPCConnection` communication with `com.packetcraft.helper`.
final class HelperClient: NSObject, PacketCraftClientXPCProtocol, @unchecked Sendable {
    var onCapturedFrame: (@Sendable (CapturedRawFrame) -> Void)?
    var onCaptureError: (@Sendable (String) -> Void)?

    private var connection: NSXPCConnection?
    private let service = SMAppService.daemon(plistName: PacketCraftHelperConstants.daemonPlistName)

    func currentPrivilegeStatus() -> PrivilegeStatus {
        switch service.status {
        case .enabled:
            return .helperActive
        case .requiresApproval:
            return .helperRequiresApproval
        default:
            if BPFDevice.hasDirectBPFAccess() {
                return .directChmodBPF
            }
            return .sandboxOnly
        }
    }

    /// Registers the bundled LaunchDaemon via `SMAppService` (macOS 13+/14+).
    func registerHelperDaemon() throws {
        try service.register()
    }

    func unregisterHelperDaemon() async throws {
        try await service.unregister()
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private func helperProxy(errorHandler: @escaping (Error) -> Void) -> PacketCraftHelperXPCProtocol? {
        if connection == nil {
            let conn = NSXPCConnection(machServiceName: PacketCraftHelperConstants.machServiceName, options: .privileged)
            conn.remoteObjectInterface = NSXPCInterface(with: PacketCraftHelperXPCProtocol.self)
            conn.exportedInterface = NSXPCInterface(with: PacketCraftClientXPCProtocol.self)
            conn.exportedObject = self
            conn.invalidationHandler = { [weak self] in
                self?.connection = nil
            }
            conn.resume()
            connection = conn
        }
        return connection?.remoteObjectProxyWithErrorHandler(errorHandler) as? PacketCraftHelperXPCProtocol
    }

    func startCapture(on interfaceName: String, promiscuous: Bool, seeSent: Bool) async throws -> DataLinkType {
        try await withCheckedThrowingContinuation { cont in
            guard let proxy = helperProxy(errorHandler: { cont.resume(throwing: $0) }) else {
                cont.resume(throwing: BPFError.permissionDenied)
                return
            }
            proxy.startCapture(onInterface: interfaceName as NSString, promiscuous: promiscuous, seeSent: seeSent) { dltRaw, err in
                if let err {
                    cont.resume(throwing: BPFError.invalidBPFFilter(err as String))
                } else {
                    cont.resume(returning: DataLinkType(rawValue: dltRaw) ?? .ethernet)
                }
            }
        }
    }

    func stopCapture() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            guard let proxy = helperProxy(errorHandler: { _ in cont.resume() }) else {
                cont.resume()
                return
            }
            proxy.stopCapture { cont.resume() }
        }
    }

    func injectRawFrame(_ data: Data, on interfaceName: String, headerComplete: Bool = true) async throws -> Int {
        try await withCheckedThrowingContinuation { cont in
            guard let proxy = helperProxy(errorHandler: { cont.resume(throwing: $0) }) else {
                cont.resume(throwing: BPFError.permissionDenied)
                return
            }
            proxy.injectRawFrame(data as NSData, onInterface: interfaceName as NSString, headerComplete: headerComplete) { written, err in
                if let err {
                    cont.resume(throwing: BPFError.invalidBPFFilter(err as String))
                } else {
                    cont.resume(returning: written)
                }
            }
        }
    }

    func enableRSTGuard(sourcePort: UInt16, destinationIPv4: IPv4Address, destinationPort: UInt16) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            guard let proxy = helperProxy(errorHandler: { cont.resume(throwing: $0) }) else {
                cont.resume(throwing: BPFError.permissionDenied)
                return
            }
            proxy.setRSTGuard(sourcePort: sourcePort, destinationIPv4: destinationIPv4.description as NSString, destinationPort: destinationPort) { err in
                if let err {
                    cont.resume(throwing: BPFError.invalidBPFFilter(err as String))
                } else {
                    cont.resume()
                }
            }
        }
    }

    func clearRSTGuard() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            guard let proxy = helperProxy(errorHandler: { _ in cont.resume() }) else {
                cont.resume()
                return
            }
            proxy.clearRSTGuard { cont.resume() }
        }
    }

    func setupVirtualL2Wire() async throws -> (client: String, peer: String) {
        try await withCheckedThrowingContinuation { cont in
            guard let proxy = helperProxy(errorHandler: { cont.resume(throwing: $0) }) else {
                cont.resume(throwing: BPFError.permissionDenied)
                return
            }
            proxy.setupVirtualL2Wire { client, peer, err in
                if let err {
                    cont.resume(throwing: BPFError.invalidBPFFilter(err as String))
                } else {
                    cont.resume(returning: ((client as String?) ?? "feth50", (peer as String?) ?? "feth51"))
                }
            }
        }
    }

    // MARK: - PacketCraftClientXPCProtocol

    func didCaptureFrame(_ frameData: NSData, interfaceName: NSString, linkTypeRaw: UInt32, timestampEpochSeconds: Double) {
        let frame = CapturedRawFrame(
            timestamp: Date(timeIntervalSince1970: timestampEpochSeconds),
            interfaceName: interfaceName as String,
            linkType: DataLinkType(rawValue: linkTypeRaw) ?? .ethernet,
            data: frameData as Data
        )
        onCapturedFrame?(frame)
    }

    func captureDidError(_ message: NSString) {
        onCaptureError?(message as String)
    }
}
#endif
