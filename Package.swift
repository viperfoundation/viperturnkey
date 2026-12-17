// swift-tools-version:5.9
// TurnkeyLite: the part of Turnkey's client our email login needs (OTP through the Auth Proxy, stamped API
// requests, export bundle checks and HPKE), ported from the Apache-2.0 TypeScript SDK github.com/tkhq/sdk.
// Apple frameworks only (CryptoKit HPKE needs iOS 17 / macOS 14).
import PackageDescription

let package = Package(
    name: "viperturnkey",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "TurnkeyLite", targets: ["TurnkeyLite"])],
    targets: [
        .target(name: "TurnkeyLite", resources: [.copy("Resources/NOTICE-and-LICENSE.txt")]),
        .testTarget(name: "TurnkeyLiteTests", dependencies: ["TurnkeyLite"]),
    ]
)
