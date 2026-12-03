// swift-tools-version: 5.10
// PacketCraft — Lightweight Educational L2/L3/L4 Packet Crafter & Flow Visualizer (macOS 14+)

import PackageDescription

var products: [Product] = [
    .library(
        name: "PacketCore",
        targets: ["PacketCore"]
    ),
]

var targets: [Target] = [
    .target(
        name: "PacketCore",
        path: "Sources/PacketCore"
    ),
    .testTarget(
        name: "PacketCoreTests",
        dependencies: ["PacketCore"],
        path: "Tests/PacketCoreTests"
    ),
]

#if os(macOS)
products.append(
    .library(
        name: "BPFEngine",
        targets: ["BPFEngine"]
    )
)
products.append(
    .library(
        name: "HelperXPCProtocol",
        targets: ["HelperXPCProtocol"]
    )
)
products.append(
    .executable(
        name: "PacketCraftApp",
        targets: ["PacketCraftApp"]
    )
)

targets.append(contentsOf: [
    .target(
        name: "BPFEngine",
        dependencies: ["PacketCore"],
        path: "Sources/BPFEngine",
        linkerSettings: [
            .linkedLibrary("pcap"),
        ]
    ),
    .target(
        name: "HelperXPCProtocol",
        path: "Sources/HelperXPCProtocol"
    ),
    .executableTarget(
        name: "PacketCraftApp",
        dependencies: ["PacketCore", "BPFEngine", "HelperXPCProtocol"],
        path: "Sources/PacketCraftApp",
        exclude: ["Resources"]
    ),
])
#endif

let package = Package(
    name: "PacketCraft",
    platforms: [
        .macOS(.v14),
    ],
    products: products,
    targets: targets
)
