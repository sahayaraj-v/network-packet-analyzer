#if os(macOS)
import AppKit
import PacketCore
import SwiftUI

/// Passive Capture Mode view combining beginner-friendly visual protocol filter chips with a
/// native AppKit `NSTableView` for smooth 120Hz scrolling across tens of thousands of captured packets.
struct PassiveCaptureTableView: View {
    @Bindable var vm: WorkspaceViewModel
    private let quickProtocols = ["ALL", "ARP", "ICMP", "TCP", "UDP", "DNS", "HTTP", "TLS"]

    var body: some View {
        VStack(spacing: 0) {
            // Visual Filter Bar (Zero BPF memorization needed)
            HStack(spacing: 8) {
                Image(systemName: "line.3.horizontal.decrease.circle")
                    .foregroundStyle(.secondary)
                TextField("Filter by IP, port, flag, or summary…", text: $vm.passiveFilterText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 4) {
                        ForEach(quickProtocols, id: \.self) { proto in
                            Button(proto) {
                                vm.passiveProtocolFilter = proto
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .tint(vm.passiveProtocolFilter == proto ? .accentColor : .secondary)
                        }
                    }
                }

                Spacer()

                if let selected = vm.passivePackets.first(where: { $0.id == vm.selectedPacketID }) {
                    Button {
                        vm.openInCrafter(selected)
                    } label: {
                        Label("Open in Crafter", systemImage: "wand.and.stars")
                            .font(.caption)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
            }
            .padding(8)
            .background(.bar)

            Divider()

            NativePacketTableRepresentable(
                packets: vm.filteredPassivePackets,
                selectedPacketID: $vm.selectedPacketID,
                onOpenInCrafter: { pkt in vm.openInCrafter(pkt) }
            )
        }
    }
}

/// High-FPS AppKit `NSTableView` wrapper for passive packet capture streams.
struct NativePacketTableRepresentable: NSViewRepresentable {
    let packets: [DissectedPacket]
    @Binding var selectedPacketID: UUID?
    let onOpenInCrafter: (DissectedPacket) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSScrollView()
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = true
        scrollView.autohidesScrollers = true

        let table = NSTableView()
        table.usesAlternatingRowBackgroundColors = true
        table.rowHeight = 22
        table.allowsMultipleSelection = false
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.delegate = context.coordinator
        table.dataSource = context.coordinator

        let columns: [(id: String, title: String, width: CGFloat)] = [
            ("num", "#", 46),
            ("proto", "Proto", 64),
            ("src", "Source", 145),
            ("dst", "Destination", 145),
            ("len", "Bytes", 54),
            ("info", "Summary", 340),
        ]
        for col in columns {
            let tc = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(col.id))
            tc.title = col.title
            tc.width = col.width
            table.addTableColumn(tc)
        }

        let menu = NSMenu()
        let item = NSMenuItem(title: "Open in Crafter (Mutate & Replay)", action: #selector(Coordinator.openClickedRowInCrafter), keyEquivalent: "")
        item.target = context.coordinator
        menu.addItem(item)
        table.menu = menu

        context.coordinator.tableView = table
        scrollView.documentView = table
        return scrollView
    }

    func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.parent = self
        context.coordinator.tableView?.reloadData()
    }

    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        var parent: NativePacketTableRepresentable
        weak var tableView: NSTableView?

        init(_ parent: NativePacketTableRepresentable) {
            self.parent = parent
        }

        func numberOfRows(in tableView: NSTableView) -> Int {
            parent.packets.count
        }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            guard row < parent.packets.count, let colID = tableColumn?.identifier.rawValue else { return nil }
            let pkt = parent.packets[row]
            let cellID = NSUserInterfaceItemIdentifier("cell.\(colID)")
            let textField: NSTextField
            if let existing = tableView.makeView(withIdentifier: cellID, owner: nil) as? NSTextField {
                textField = existing
            } else {
                textField = NSTextField(labelWithString: "")
                textField.identifier = cellID
                textField.lineBreakMode = .byTruncatingTail
                textField.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
            }

            switch colID {
            case "num":   textField.stringValue = "\(row + 1)"
            case "proto": textField.stringValue = pkt.highestProtocolName
            case "src":   textField.stringValue = pkt.sourceEndpoint
            case "dst":   textField.stringValue = pkt.destinationEndpoint
            case "len":   textField.stringValue = "\(pkt.rawData.count)"
            case "info":  textField.stringValue = pkt.shortSummary
            default:      textField.stringValue = ""
            }
            textField.textColor = pkt.hasChecksumError ? .systemRed : .labelColor
            return textField
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard let table = tableView else { return }
            let row = table.selectedRow
            guard row >= 0 && row < parent.packets.count else { return }
            parent.selectedPacketID = parent.packets[row].id
        }

        @objc func openClickedRowInCrafter() {
            guard let table = tableView else { return }
            let row = table.clickedRow >= 0 ? table.clickedRow : table.selectedRow
            guard row >= 0 && row < parent.packets.count else { return }
            parent.onOpenInCrafter(parent.packets[row])
        }
    }
}
#endif
