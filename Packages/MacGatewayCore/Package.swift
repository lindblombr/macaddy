// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacGatewayCore",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "MacGatewayCore", targets: ["MacGatewayCore"]),
    ],
    targets: [
        .target(name: "MacGatewayCore"),
        .testTarget(name: "MacGatewayCoreTests", dependencies: ["MacGatewayCore"],
                    exclude: ["Fixtures"]),
    ]
)