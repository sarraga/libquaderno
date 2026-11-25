# libquaderno

Cross-platform C11 library (with an optional header-only C++17 RAII wrapper) for the **Fujitsu QUADERNO** (Gen 2 / 3C, Sony DPT) Web API `v2.1`.

## Architecture

`libquaderno` separates the portable protocol core from OS-specific connectivity via two layers:

1. **Compile-time OS USB backends** (`src/platform/usb_*.c`) — automatically selected by CMake / Makefile:
   - **Linux** (`usb_linux.c`): `sysfs` (`/sys/bus/usb/devices`) + POSIX `termios` (`/dev/ttyACM*`) — sends the **ECM** switch frame (`0x01`).
   - **macOS** (`usb_macos.c`): `IOKit` (`IOUSBHostDevice`) + POSIX `termios` (`/dev/cu.usbmodem*`) — sends the **ECM** switch frame (`0x01`).
   - **Windows** (`usb_win32.c`): `SetupAPI` (`GUID_DEVCLASS_PORTS` / `GUID_DEVCLASS_NET`) + Win32 COM port (`CreateFileA`/`WriteFile`) + `IP Helper` (`GetAdaptersAddresses`) — sends the **RNDIS** switch frame (`0x00`).
2. **Runtime vtable plugins** (`include/quaderno_transport.h`):
   - `quaderno_transport_t`: byte-stream I/O (default: `quaderno_transport_openssl_new()`, OpenSSL 3 TLS 1.2/1.3 + leaf X.509 DER pinning over POSIX sockets / Winsock2). Swap in a custom transport for mocks, tunnels, or alternative TLS stacks.
   - `quaderno_discovery_t`: device discovery (built-in OS USB backend + portable UDP multicast mDNS `_dp_fujitsu._tcp.local` backend).

### USB mode-switch protocol

- **USB IDs**: VID `0x04C5` (Fujitsu), PID `0x1656` (CDC-ACM serial), PID `0x1657` (USB Ethernet — same PID for both ECM and RNDIS).
- **10-byte serial frame** (9600 8N1):

```text
01 00 00 01 00 00 00 01 <MODE> 04
│  │  └──┘  └─────────┘  │     └── EOT
│  │   │         │       └──────── 0x00 = RNDIS (Windows), 0x01 = ECM (macOS & Linux)
│  │   │         └──────────────── payload length = 1 (big-endian uint32)
│  │   └────────────────────────── command ID = 1 (big-endian uint16)
└──┴────────────────────────────── SOH + reserved
```

- **Deterministic USB Ethernet IPv6 link-local address**:
  `MAC = int("1" + serial) * 0x9E37FFFFFFFC0001 & 0xFCFFFFFFFFFFFFFF` → `fe80::xxxx:xxxx:xxxx:xxxx` (implemented by `quaderno_ipv6_from_serial()`).

## Dependencies

- **OpenSSL 3** (`libssl`, `libcrypto`)
- **JSON**: vendors [yyjson](https://github.com/ibireme/yyjson) `0.13.0` (MIT) in `third_party/yyjson/` with `yyjson_api` compiled `static` (zero exported `yyjson_*` symbols, no symbol collisions with host apps). Pass `-DQUADERNO_USE_SYSTEM_YYJSON=ON` in CMake to link a system `yyjson` instead.
- **System libraries**:
  - Linux: none extra
  - macOS: `IOKit`, `CoreFoundation`
  - Windows: `ws2_32`, `setupapi`, `iphlpapi`

## Building

### Make (Linux & macOS)

```bash
make          # builds libquaderno.a
make test     # builds and runs offline C and C++17 test suites
```

### CMake (Linux, macOS, Windows)

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

To build a shared library (`.so` / `.dylib` / `.dll`), configure with `-DBUILD_SHARED_LIBS=ON`.

### SwiftPM & macOS Finder Integration (`FileProvider`)

`libquaderno` ships a root [Package.swift](Package.swift) (`CQuaderno` product) and [include/module.modulemap](include/module.modulemap) for direct Swift import, plus a macOS `NSFileProviderReplicatedExtension` + menu-bar app project in [macos/QuadernoDrive/](macos/QuadernoDrive/README.md).

## Usage

### C11 (`quaderno.h`)

```c
#include "quaderno.h"
#include <stdio.h>

int main(void) {
    quaderno_options_t opts = {
        .conn_mode = QUADERNO_CONN_AUTO, /* USB first, then Wi-Fi mDNS */
    };
    quaderno_error_t err;
    quaderno_t *dev = quaderno_connect(&opts, &err);
    if (!dev) {
        fprintf(stderr, "connect failed: %s\n", err.message);
        return 1;
    }

    quaderno_battery_t bat;
    if (quaderno_battery(dev, &bat) == QUADERNO_OK)
        printf("Battery: %d%% (%s)\n", bat.level, bat.status);

    quaderno_entry_list_t entries;
    if (quaderno_list_folder(dev, "root", 1, NULL, NULL, &entries) == QUADERNO_OK) {
        for (size_t i = 0; i < entries.count; ++i)
            printf("[%s] %s\n", entries.items[i].type, entries.items[i].path);
        quaderno_entry_list_free(&entries);
    }

    quaderno_free(dev);
    return 0;
}
```

### C++17 (`quaderno.hpp`)

```cpp
#include "quaderno.hpp"
#include <iostream>

int main() {
    quaderno_options_t opts{};
    opts.conn_mode = QUADERNO_CONN_AUTO;
    quaderno::Device dev(opts);

    auto bat = dev.battery();
    std::cout << "Battery: " << bat.level << "%\n";

    for (const auto &e : dev.list_folder("root", true))
        std::cout << e.path << " (" << e.type << ")\n";
}
```

### Custom transport injection

Pass a custom `quaderno_transport_t *` via `opts.transport` to run over a tunnel, alternate TLS stack, or in-memory mock (see `tests/test_libquaderno.c` for a full HTTP/1.1 mock implementation).

## Credentials directory

Credentials (`deviceid.dat`, `privatekey.dat`, `publickey.dat`, `devicecert.bin`, `serial.dat`) are compatible with the Python `quaderno` client:

- `$QUADERNO_CONFIG` if set
- Linux / macOS: `~/.config/quaderno` (or `$XDG_CONFIG_HOME/quaderno`)
- Windows: `%APPDATA%\quaderno`

## License

`libquaderno` is licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
Vendored `yyjson` in `third_party/yyjson/` is MIT-licensed (see `third_party/yyjson/LICENSE`), which is GPL-3.0 compatible.
