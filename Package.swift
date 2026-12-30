// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "LANscope",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        // xtool convierte esta librería en la app.
        .library(name: "LANscope", targets: ["LANscope"]),
    ],
    targets: [
        // Motor de red, sin interfaz. Se puede compilar y probar en Linux.
        .target(name: "LANscopeCore"),
        .target(
            name: "LANscope",
            dependencies: ["LANscopeCore"],
            resources: [.copy("Resources/oui.txt")]
        ),
        .testTarget(name: "LANscopeCoreTests", dependencies: ["LANscopeCore"]),
    ],
    swiftLanguageModes: [.v5]
)
