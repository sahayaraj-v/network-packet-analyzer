#if os(macOS)
import SwiftUI

/// Guides the user through enabling the signed `SMAppService` privileged helper daemon
/// in macOS 14 System Settings → Login Items & Extensions (with zero root UI exposure).
struct HelperSetupSheet: View {
    @Bindable var vm: WorkspaceViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: vm.privilegeStatus.canUseLiveBPF ? "checkmark.shield.fill" : "lock.shield.fill")
                    .font(.largeTitle)
                    .foregroundStyle(vm.privilegeStatus.canUseLiveBPF ? .green : .blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("macOS BPF Privilege Architecture")
                        .font(.title3.weight(.semibold))
                    Text("Status: \(vm.privilegeStatus.badgeTitle)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Text("PacketCraft keeps the macOS UI completely unprivileged. To open `/dev/bpf*` on real interfaces (`en0`, `lo0`, `feth*`) and manage temporary `pf` RST-suppression rules, PacketCraft uses a tiny signed `SMAppService` LaunchDaemon helper with zero protocol parsing inside root.")
                .font(.callout)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 8) {
                Label("1. Virtual L2 Wire works immediately with zero privileges.", systemImage: "1.circle.fill")
                Label("2. Register the bundled helper daemon via SMAppService.", systemImage: "2.circle.fill")
                Label("3. Approve PacketCraft under System Settings → General → Login Items.", systemImage: "3.circle.fill")
            }
            .font(.caption)
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))

            HStack {
                Button("Register Helper Daemon") {
                    vm.registerHelper()
                }
                .buttonStyle(.borderedProminent)

                Button("Open Login Items Settings") {
                    vm.openLoginItemsSettings()
                }
                .buttonStyle(.bordered)

                Button("Refresh Status") {
                    vm.refreshSystemState()
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("Close") {
                    dismiss()
                }
                .keyboardShortcut(.escape)
            }
        }
        .padding(20)
        .frame(width: 540)
    }
}
#endif
