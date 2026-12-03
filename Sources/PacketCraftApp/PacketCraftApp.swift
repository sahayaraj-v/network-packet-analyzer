#if os(macOS)
import SwiftUI

@main
struct PacketCraftApp: App {
    @State private var vm = WorkspaceViewModel()

    var body: some Scene {
        WindowGroup {
            MainWorkspaceView(vm: vm)
                .frame(minWidth: 1180, minHeight: 740)
        }
        .windowStyle(.titleBar)
        .windowToolbarStyle(.unified(showsTitle: true))
        .commands {
            CommandMenu("Packet") {
                Button("Send Crafted Packet") {
                    vm.sendCraftedPacket()
                }
                .keyboardShortcut(.return, modifiers: .command)

                Button("Clone & Increment Seq") {
                    vm.cloneAndIncrementSequence()
                }
                .keyboardShortcut("d", modifiers: .command)

                Divider()

                Button(vm.isCapturing ? "Stop Live Capture" : "Start Live Capture") {
                    vm.toggleCapture()
                }
                .keyboardShortcut("e", modifiers: .command)

                Button("Clear Session") {
                    vm.clearSession()
                }
                .keyboardShortcut("k", modifiers: .command)

                Divider()

                Button("Copy as Scapy Python") {
                    vm.copyScapyToClipboard()
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])

                Button("Copy tcpdump Filter") {
                    vm.copyTcpdumpToClipboard()
                }

                Divider()

                Button("Export Session (.pcapng)…") {
                    vm.exportPCAPNG()
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])

                Button("Import .pcapng…") {
                    vm.importPCAPNG()
                }
                .keyboardShortcut("i", modifiers: [.command, .shift])
            }
        }
    }
}
#endif
