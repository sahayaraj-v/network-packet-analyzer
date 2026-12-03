# PacketCraft — macOS Native L2/L3/L4 Packet Crafter & Flow Visualizer

> **Note:** This project is **100% vibecoded**.

A lightweight, educational, **Pure Swift (macOS 14+)** alternative to Wireshark + packet crafters built for **developers and security learners**. Compose raw Layer 2/3/4 frames interactively, inject them onto real macOS interfaces via `/dev/bpf*` (or safely over an isolated virtual wire), correlate responses, and inspect both **32-bit RFC packet anatomy** and **live packet flow diagrams**.

---

## Key Capabilities

- **True L2 / L3 / L4 Crafting & Dissection (`PacketCore`)**:
  - **L2**: Ethernet II (custom Src/Dst MAC, EtherType), stackable **IEEE 802.1Q / 802.1ad QinQ VLAN tags**, **ARP** (Request/Reply/Gratuitous), and macOS **BSD Loopback (`DLT_NULL`)**.
  - **L3**: **IPv4** (IHL, DSCP/ECN, Identification, DF/MF/Evil flags, Fragment Offset + automatic multi-fragment splitting, TTL, IP Options, auto/override RFC 1071 checksum), **IPv6**, **ICMPv4**, **ICMPv6** (including embedded original IPv4+8B dissection inside ICMP errors).
  - **L4**: **TCP** (all 9 flags `NS..FIN`, Seq/Ack, Window, auto/override checksum, TCP Options: MSS, WScale, SACK-Permitted, Timestamps, security probe annotations for NULL/FIN/XMAS), **UDP** (IPv4 zero-checksum vs. mandatory IPv6 checksum enforcement).
  - **L7 Helpers**: Binary **DNS** query/response builder & dissector, **HTTP/1.1** preview, and **TLS ClientHello SNI** preview.
- **Visualizations Built for Learning**:
  - **Proportional Encapsulation Bar** + interactive **32-bit RFC Header Bit-Grid**.
  - **Bidirectional Hex / Binary / ASCII Inspector** color-coded by OSI layer.
  - **Packet Flow Sequence Diagram** (SwiftUI `Canvas` swimlanes, RTT badges, live TCP State Machine pills, and **Request ↔ Response Diff**).
  - **Focused Passive Capture Mode**: 120Hz AppKit `NSTableView` with visual protocol filter chips and right-click **"Open in Crafter (Mutate & Replay)"**.
- **Developer Interop**:
  - Wireshark-compatible **`.pcapng`** import & export.
  - One-click **Copy as Scapy Python snippet** and **`tcpdump` BPF filter**.
  - **10 Built-In L2/L3/L4 & Security Recipes** (ARP, 802.1Q VLAN, ICMP Ping, TTL=1 Traceroute, IPv4 Fragmentation, TCP SYN/RST, Raw DNS, TCP XMAS Probe, Corrupted Checksum Fault Injection).

---

## macOS 14+ Privilege & Networking Architecture

1. **Direct `/dev/bpf*` Injection & Capture (`BPFEngine`)**: Uses `BIOCSHDRCMPLT`, `BIOCIMMEDIATE`, `BIOCSSEESENT`, and `DispatchSourceRead`—avoiding BSD `SOCK_RAW` byte-order limitations and giving exact L2/L3/L4 wire fidelity.
2. **Minimal-Root `SMAppService` LaunchDaemon (`PacketCraftHelper`)**: The SwiftUI UI runs completely unprivileged and talks to `com.packetcraft.helper` over `NSXPCConnection` with Security.framework code-signing verification. **Zero protocol dissection executes as root.**
3. **Scoped `pf` RST Guard (`PFAnchorManager`)**: Temporarily suppresses unsolicited macOS kernel TCP `RST` packets *only* for the active manual TCP crafting tuple (`com.packetcraft/rst-guard`), automatically flushing on stop or disconnect.
4. **Zero-Risk Local Virtual L2 Wire (`VirtualL2Responder` + `FethSandboxManager`)**: Works immediately offline with zero privileges (and supports real macOS `feth50 ↔ feth51` kernel virtual wires via the helper) so developers can test ARP, VLANs, TTL=1 router hops, fragmentation, and raw TCP handshakes without Wi-Fi AP MAC filtering or LAN impact.

---

## Repository Layout

```
├── Package.swift                  # Cross-platform PacketCore + Tests; macOS BPFEngine & App
├── project.yml                    # XcodeGen spec (App + SMAppService Helper + Frameworks)
├── Scripts/
│   ├── generate_xcode_project.sh  # Generates PacketCraft.xcodeproj on macOS
│   └── build_and_sign.sh          # Developer ID signing & Apple Notarization pipeline
├── Sources/
│   ├── PacketCore/                # Pure Swift L2/L3/L4/L7 codecs, dissector, correlator, PCAPNG
│   ├── BPFEngine/                 # macOS /dev/bpf*, InterfaceDiscovery, pf RST guard, feth sandbox
│   ├── HelperXPCProtocol/         # Shared NSXPCConnection protocols
│   ├── PacketCraftHelper/         # Minimal root SMAppService LaunchDaemon
│   └── PacketCraftApp/            # Native macOS 14+ SwiftUI + AppKit application
└── Tests/
    └── PacketCoreTests/           # Unit tests (RFC 1071, round-trip codecs, flow, PCAPNG, exporters)
```

---

## Quick Start

### Run Core Unit Tests (macOS or Linux)
```bash
swift test
```

### Build & Run Native macOS 14+ App (on macOS with Xcode 15.4+)
```bash
brew install xcodegen
./Scripts/generate_xcode_project.sh
open PacketCraft.xcodeproj
```
Select the **`PacketCraft`** scheme and press **`⌘R`**.
- **Virtual L2 Wire mode** works immediately on first launch with zero privileges.
- To enable **Live Interface (BPF)** capture/injection, click the shield button in the toolbar to register the `SMAppService` helper (or use existing Wireshark `ChmodBPF` permissions).
