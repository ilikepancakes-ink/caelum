// swift-tools-version: 5.9
import PackageDescription

// The iOS companion half of Caelum's watch Messages feature. There is no
// iOS build of Anemo or Vireo yet, so this package is the Bluetooth link,
// the C1 protocol and the settings view a future iOS shell will show.
// See README.md in this folder, and docs/watch.md in the repository.
let package = Package(
    name: "CaelumWatch",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .library(name: "CaelumWatch", targets: ["CaelumWatch"])
    ],
    targets: [
        .target(name: "CaelumWatch"),
        .testTarget(name: "CaelumWatchTests", dependencies: ["CaelumWatch"])
    ]
)
