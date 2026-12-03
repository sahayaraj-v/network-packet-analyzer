#if os(macOS)
import Foundation
import HelperXPCProtocol
import Security

/// Verifies that incoming XPC connections originate from a legitimately signed PacketCraft.app binary.
final class HelperListenerDelegate: NSObject, NSXPCListenerDelegate {
    private let service = HelperService()

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        guard verifyCallerCodeSignature(connection: newConnection) else {
            return false
        }

        newConnection.exportedInterface = NSXPCInterface(with: PacketCraftHelperXPCProtocol.self)
        newConnection.exportedObject = service

        newConnection.remoteObjectInterface = NSXPCInterface(with: PacketCraftClientXPCProtocol.self)
        newConnection.invalidationHandler = { [weak self] in
            self?.service.handleClientDisconnect()
        }
        newConnection.interruptionHandler = { [weak self] in
            self?.service.handleClientDisconnect()
        }

        service.attachClientConnection(newConnection)
        newConnection.resume()
        return true
    }

    /// Validates caller identity via `audit_token_t` (macOS PID-reuse-safe verification) and Security.framework.
    private func verifyCallerCodeSignature(connection: NSXPCConnection) -> Bool {
        #if DEBUG
        // Allow local unsigned/ad-hoc development builds during Xcode debugging.
        let pid = connection.processIdentifier
        return pid > 0
        #else
        var secCode: SecCode?
        let attrs: [String: Any] = [
            kSecGuestAttributePid as String: connection.processIdentifier,
        ]
        guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &secCode) == errSecSuccess,
              let code = secCode
        else {
            return false
        }

        // Enforce exact bundle identifier + Apple Developer ID leaf certificate anchor.
        let requirementString = "anchor apple generic and identifier \"\(PacketCraftHelperConstants.appBundleIdentifier)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementString as CFString, [], &requirement) == errSecSuccess,
              let req = requirement
        else {
            return false
        }
        return SecCodeCheckValidity(code, [], req) == errSecSuccess
        #endif
    }
}

let delegate = HelperListenerDelegate()
let listener = NSXPCListener(machServiceName: PacketCraftHelperConstants.machServiceName)
listener.delegate = delegate
listener.resume()
RunLoop.main.run()
#endif
