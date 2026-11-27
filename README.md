# libquaderno

[![CI](https://github.com/sarraga/libquaderno/actions/workflows/ci.yml/badge.svg)](https://github.com/sarraga/libquaderno/actions/workflows/ci.yml)

A fast, native C11/C++17 library — and ready-to-use **`qd` command-line client** — for talking to **Fujitsu QUADERNO** (Gen 2 / 3C) and **Sony Digital Paper** (DPT) e-paper tablets over USB or Wi-Fi, without the official desktop app.

- **Works out of the box** on Linux, macOS, and Windows: automatically switches USB-connected tablets from serial to USB Ethernet mode, or finds them over Wi-Fi via cached IP and mDNS.
- **Full device control**: upload, download, move, copy, search, and mirror PDFs and folders; open documents to a specific page on the tablet; capture screenshots; manage note templates, Wi-Fi networks, stylus buttons, certificates, and device settings.
- **Secure by default**: pairs with the on-screen 8-digit PIN, stores the RSA-2048 key with `0600` permissions, and pins the tablet's X.509 certificate over TLS 1.2+.
- **Embeddable anywhere**: pure C11 shared/static library (`libquaderno`), header-only C++17 RAII wrapper (`quaderno.hpp`), and SwiftPM `CQuaderno` module (used by the companion macOS Finder app [QuadernoDrive](https://github.com/sarraga/QuadernoDrive)).

---

## Quick Start with the `qd` CLI

`libquaderno` includes **`qd`**, a full-featured native CLI client built on the C++17 API (compatible with the `~/.config/quaderno` credentials of the Python `quaderno` CLI).

### Install (Homebrew — macOS & Linux)

```bash
brew tap sarraga/tap
brew install libquaderno
```

This installs `libquaderno`, headers, `libquaderno.pc`, CMake config, the `qd` CLI, `qd(1)` man page, and zsh/bash completions.

### Build & pair from source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Plug in your QUADERNO over USB (or connect it to Wi-Fi) and pair once:
./build/qd pair
```

Enter the 8-digit PIN shown on the tablet's screen. Credentials are saved to `~/.config/quaderno` (`%APPDATA%\quaderno` on Windows) and reused automatically on future commands.

### Check device status & browse files

```bash
$ qd info
address        fe80::1234:56ff:fe78:9abc%en8
api version    2.1
firmware       2.2.09.11030FP (FMVDP41)
owner          alice@example.com
mac address    00:11:22:33:44:55
storage        4.4G used / 23.3G (18.9G free)
battery        100% (full, ac)
wifi           connected (HomeWiFi)

$ qd ls -l
       -  2024-04-08 12:01        Books/
       -  2024-04-08 11:18        Note/
       -  2024-04-08 11:18        Received/
       -  2024-04-08 11:18        Samples/
       -  2024-04-08 11:18        Schedule/
```

### Upload, download, search, and mirror folders

```bash
# Upload a PDF into an existing folder (or pass -d FOLDER/newname.pdf to rename)
qd put -d Books/Papers article.pdf

# Upload an entire local directory of PDFs
qd put -r -d Books ~/Papers

# Download a document or a whole folder tree (globs and -E regex supported)
qd get Books/Papers/article.pdf
qd get -r -o ~/Downloads Books/Papers

# Search by title/filename, full text (-t body), or handwritten/star marks (-t mark)
qd search -l "woodworking"
qd search -t body -f Books "joinery"
qd search -t mark --mark hand star

# Incrementally mirror a device folder to a local backup directory
qd sync --dry-run ~/quaderno-backup
qd sync ~/quaderno-backup Note
```

### Control the tablet screen & inspect settings

```bash
# See what is currently open on the QUADERNO
$ qd viewing
Document/Books/Woodworking/Making Traditional Wooden Planes.pdf  page 2 of 127

# Open a document directly to page 15 on the tablet
qd open -p 15 Books/Woodworking/Making\ Traditional\ Wooden\ Planes.pdf

# Capture the e-paper screen as PNG or JPEG
qd screenshot screen.png

# Sync the device clock, inspect Wi-Fi, templates, or stylus buttons
qd time
qd wifi status
qd templates ls
qd pen-buttons ls
```

### Verbose connection tracing (`-v` / `--verbose`)

Pass `-v` anywhere on the command line to trace discovery, TLS certificate pinning, HTTP requests, and timings on `stderr`:

```bash
$ qd -v ping
[qd +0ms] command: ping
[qd +0ms] config: ~/.config/quaderno (cert pin: yes, serial: 850000123456789, cached wifi: 192.168.1.42)
[qd +0ms] discovering device (mode: auto (USB -> Wi-Fi))...
[qd +4ms] connecting fe80::1234:56ff:fe78:9abc%en8:8443 (TLS 1.2+ pinned)
[qd +27ms] connected to fe80::1234:56ff:fe78:9abc%en8:8443 (23 ms)
[qd +27ms] >> GET /auth/nonce/00000000-0000-4000-8000-000000000000 HTTP/1.1
[qd +38ms] << HTTP/1.1 200 OK
[qd +39ms] >> PUT /auth HTTP/1.1
[qd +106ms] << HTTP/1.1 204 No Content
[qd +106ms] authenticated session ready on fe80::1234:56ff:fe78:9abc%en8
[qd +106ms] >> GET /ping HTTP/1.1
[qd +111ms] << HTTP/1.1 204 No Content
ok
```

### Available `qd` commands

| Category | Commands |
|---|---|
| **Files & sync** | `ls`, `get`, `put`, `mkdir`, `mv`, `cp`, `rm`, `replace`, `annotations`, `search`, `sync` |
| **Viewer & templates** | `open`, `viewing`, `marks`, `templates` (`ls`, `add`, `rename`, `rm`) |
| **Device & system** | `pair`, `addr`, `ping`, `info`, `screenshot`, `pastlog`, `config`, `time`, `wifi`, `power`, `firmware`, `pen-buttons`, `certs` |

Global flags: `--usb`, `--wifi`, `--addr HOST`, `--config DIR`, `-v`/`--verbose`, `--version`, `-h`/`--help`.

Shell tab completion with **live device path completion** is included for **zsh** ([`completions/_qd`](completions/_qd)) and **bash** ([`completions/qd.bash`](completions/qd.bash)), along with a [`qd(1)`](docs/qd.1) man page.

---

## Using `libquaderno` in Your Own Project

### C++17 (`quaderno.hpp`)

```cpp
#include <quaderno.hpp>
#include <iostream>

int main() {
    quaderno_options_t opts{};
    quaderno_options_init(&opts);
    opts.conn_mode = QUADERNO_CONN_AUTO; // USB first, then Wi-Fi
    quaderno::Device dev(opts);

    auto bat = dev.battery();
    std::cout << "Battery: " << bat.level << "% (" << bat.status << ")\n";

    for (const auto &e : dev.list_folder("root", true)) {
        std::cout << e.path << (e.is_folder() ? "/" : "") << "\n";
    }
}
```

### C11 (`quaderno.h`)

```c
#include <quaderno.h>
#include <stdio.h>

int main(void) {
    quaderno_options_t opts;
    quaderno_options_init(&opts);
    opts.conn_mode = QUADERNO_CONN_AUTO;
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

### Swift (`CQuaderno`)

Add `https://github.com/sarraga/libquaderno.git` via Swift Package Manager to import `CQuaderno` directly. See [QuadernoDrive](https://github.com/sarraga/QuadernoDrive) for a full macOS Finder `FileProvider` + menu-bar app built on it.

---

## Documentation

- **[Developer Guide (C11 & C++17)](docs/developer-guide.md)** — Architecture, USB/Wi-Fi discovery internals, security model, error handling, streaming transfers, and custom transport injection.
- **[Full API Reference](docs/api-reference.md)** — Complete reference for `quaderno.h`, `quaderno_transport.h`, and `quaderno.hpp`.
- **[Swift Developer Guide](docs/swift-guide.md)** — SwiftPM `CQuaderno` setup, Homebrew OpenSSL flags, `QuadernoSession` actor usage, and Swift/C ARC safety rules.
- **[`qd(1)` man page](docs/qd.1)** — CLI options, environment variables, and examples.

---

## Building, Installing & Packaging

### Dependencies

- **OpenSSL 3** (`libssl`, `libcrypto`)
- **JSON**: vendored [yyjson](https://github.com/ibireme/yyjson) `0.13.0` (MIT, compiled `static` with zero exported symbols), or link a system `libyyjson` via `-DQUADERNO_USE_SYSTEM_YYJSON=ON`.
- **Platform libraries**: none extra on Linux; `IOKit` + `CoreFoundation` on macOS; `ws2_32` + `setupapi` + `iphlpapi` on Windows.

### Build with CMake (Linux, macOS, Windows)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Or with GNU Make (Linux & macOS):

```bash
make          # builds libquaderno.a
make cli      # builds ./qd
make test     # builds and runs offline C11 and C++17 unit tests
```

### Install & Linux distro packaging

`CMakeLists.txt` supports `GNUInstallDirs`, `DESTDIR`, `SOVERSION 2` with `-fvisibility=hidden` (exporting only `quaderno_*`), `pkg-config` (`libquaderno.pc`), and CMake config packages (`find_package(libquaderno CONFIG)` -> `libquaderno::quaderno`):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON \
  -DQUADERNO_USE_SYSTEM_YYJSON=ON \
  -DQUADERNO_INSTALL_UDEV_RULES=ON
cmake --build build
sudo cmake --install build --prefix /usr/local
```

This installs the library, headers, `libquaderno.pc`, CMake package config, `qd` (renameable via `-DQUADERNO_CLI_NAME=...`), `qd(1)` man page, zsh/bash completions, and (when enabled on Linux) declarative udev rules ([`contrib/linux/60-quaderno.rules`](contrib/linux/60-quaderno.rules)) plus example NetworkManager ([`quaderno.nmconnection`](contrib/linux/quaderno.nmconnection)) and `systemd-networkd` ([`99-quaderno.network`](contrib/linux/99-quaderno.network)) profiles.

Linking an application via `pkg-config`:

```bash
cc -std=c11 app.c $(pkg-config --cflags --libs libquaderno) -o app
```

---

## Credentials Directory

Credentials (`deviceid.dat`, `privatekey.dat`, `publickey.dat`, `devicecert.bin`, `serial.dat`, `wifi_addr.dat`) are compatible with the Python `quaderno` CLI and stored in:

- `$QUADERNO_CONFIG` (if set)
- Linux / macOS: `~/.config/quaderno` (or `$XDG_CONFIG_HOME/quaderno`)
- Windows: `%APPDATA%\quaderno`

## License

`libquaderno` is licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`) — see [LICENSE](LICENSE).  
Vendored `yyjson` in `third_party/yyjson/` is MIT-licensed ([`third_party/yyjson/LICENSE`](third_party/yyjson/LICENSE)).
