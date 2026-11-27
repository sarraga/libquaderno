// swift-tools-version: 5.9
// SPDX-License-Identifier: GPL-3.0-or-later
import PackageDescription

#if os(macOS)
let platformUSBSource = "src/platform/usb_macos.c"
#elseif os(Windows)
let platformUSBSource = "src/platform/usb_win32.c"
#else
let platformUSBSource = "src/platform/usb_linux.c"
#endif

let package = Package(
    name: "libquaderno",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(name: "CQuaderno", targets: ["CQuaderno"]),
    ],
    targets: [
        .target(
            name: "CQuaderno",
            path: ".",
            exclude: [
                ".github",
                "CHANGELOG.md",
                "CMakeLists.txt",
                "LICENSE",
                "Makefile",
                "README.md",
                "cmake",
                "completions",
                "contrib",
                "docs",
                "examples",
                "tests",
                "third_party/yyjson/LICENSE",
                "third_party/yyjson/yyjson.c",
                "src/platform/usb_bsd.c",
                "src/platform/usb_linux.c",
                "src/platform/usb_macos.c",
                "src/platform/usb_win32.c",
            ],
            sources: [
                "src/core",
                "src/transport",
                "src/platform/discovery.c",
                "src/platform/paths.c",
                "src/platform/usb_common.c",
                platformUSBSource,
            ],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("include"),
                .headerSearchPath("src"),
                .headerSearchPath("third_party/yyjson"),
                .define("_POSIX_C_SOURCE", to: "200809L", .when(platforms: [.linux])),
                .define("_DEFAULT_SOURCE", .when(platforms: [.linux])),
            ],
            linkerSettings: [
                .linkedLibrary("ssl"),
                .linkedLibrary("crypto"),
                .linkedFramework("IOKit", .when(platforms: [.macOS])),
                .linkedFramework("CoreFoundation", .when(platforms: [.macOS])),
            ]
        ),
    ],
    cLanguageStandard: .c11
)
