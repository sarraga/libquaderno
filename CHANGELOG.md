# Changelog

All notable changes to `libquaderno` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-11-27

### Fixed
- **`qd put` validation, destination handling, and duplicate errors**:
  - Validate all local source arguments before uploading anything so a mistyped argument never uploads earlier files into `Document/`.
  - Accept a trailing existing remote folder argument when `-d` / `--dest` is omitted (e.g., `qd put book.pdf Books/Sailing`), and fail upfront with `did you mean:` folder suggestions when a non-existent destination is passed instead of silently creating typo folders.
  - Pre-check existing files (and translate firmware error `40007`) into a clear `already exists on the device (use 'qd replace' to overwrite)` message, while gracefully skipping existing files during recursive (`-r`) directory uploads.
  - Handle trailing slashes cleanly on local directory uploads (`qd put -r dir/`).
- **USB wake window (`usb_macos.c`, `usb_linux.c`, `usb_bsd.c`, `usb_win32.c`)**:
  - Increase the wait budget for devices already enumerated in USB Ethernet mode (`PID 0x1657`) from 3 s to 5 s so freshly woken tablets finish bringing up their link on the first attempt.
- **macOS shared installs**: set `INSTALL_RPATH` (`@loader_path/../lib`) on `qd` so shared-library installations resolve `libquaderno.1.dylib` out of the box.

## [1.0.1] - 2026-11-27

### Added
- **Native FreeBSD & OpenBSD support (`src/platform/usb_bsd.c`, `contrib/freebsd/quaderno.conf`)**:
  - FreeBSD USB discovery and CDC-ACM → CDC-ECM mode switching via base `sysctl` (`dev.umodem`, `dev.cdce`, `dev.ue`) plus example `devd(8)` configuration (`contrib/freebsd/quaderno.conf`).
  - OpenBSD USB discovery and mode switching via base `/dev/usb*` (`USB_DEVICEINFO`) and `cdce*` fallback for non-`wheel` users.
  - FreeBSD and OpenBSD (LibreSSL) build & test jobs in GitHub Actions CI.

### Fixed
- Gate `_POSIX_C_SOURCE=200809L` / `_DEFAULT_SOURCE` strictly to Linux in `CMakeLists.txt` and `Makefile` so BSD networking APIs remain visible on FreeBSD and OpenBSD.
- Add LibreSSL compatibility guards (`SSL_CTX_set_security_level`, `SSL_get_peer_certificate`) and switch Linux/BSD `MSG_NOSIGNAL` BIO initialization from `CRYPTO_ONCE` to POSIX `pthread_once`.

## [1.0.0] - 2026-11-27

### Added
- **Core C11 Library (`quaderno.h`, `quaderno_transport.h`)**:
  - Full Fujitsu QUADERNO / Sony DPT Web API v2.1 client covering authentication, 4-step Diffie-Hellman + PIN pairing, documents, folders, chunked streaming upload/download, search, annotations, custom attributes, viewer controls, note templates, Wi-Fi management, stylus buttons, CA/client certificates, firmware updates, screenshots, pastlog, and system controls.
  - Native OS USB discovery and CDC-ACM → CDC-ECM/RNDIS mode switching for Linux (`sysfs` + `termios`), macOS (`IOKit` + `termios`), and Windows (`SetupAPI` + COM + `IP Helper`).
  - Hardened Wi-Fi discovery with TLS-pinned `wifi_addr.dat` caching, macOS Bonjour (`<dns_sd.h>`), Linux Avahi (`posix_spawn` against absolute `/usr/bin/avahi-browse`), and LAN-pinned UDP multicast mDNS (`_dp_fujitsu._tcp.local`).
  - Pluggable `quaderno_transport_t` and `quaderno_discovery_t` vtables with built-in OpenSSL 3 TLS 1.2+ transport and constant-time X.509 DER certificate pinning.
  - Symbol visibility annotations (`QUADERNO_API`) and hidden internal symbols (`-fvisibility=hidden`, `SOVERSION 1`).
- **Header-Only C++17 Wrapper (`quaderno.hpp`)**:
  - RAII `quaderno::Device`, typed exception hierarchy, scope-guarded cleanup, and callback exception safety across the C ABI boundary.
- **Native CLI Client (`qd`)**:
  - Full-featured C++17 CLI mirroring Python `quaderno` 1.0.0 (`pair`, `addr`, `ping`, `info`, `ls`, `get`, `put`, `rm`, `mkdir`, `mv`, `cp`, `replace`, `annotations`, `search`, `sync`, `open`, `viewing`, `marks`, `screenshot`, `pastlog`, `config`, `time`, `templates`, `wifi`, `power`, `firmware`, `pen-buttons`, `certs`).
  - Live remote path tab completion (`qd __complete`) with zsh (`completions/_qd`) and bash (`completions/qd.bash`) scripts, plus `qd(1)` man page (`docs/qd.1`).
  - Timestamped `-v` / `--verbose` connection and HTTP diagnostics on `stderr`, `mkstemp` atomic writes, and O(1)-RAM streaming downloads.
- **Packaging, Security & Documentation**:
  - CMake `GNUInstallDirs`, `DESTDIR`, `pkg-config` (`libquaderno.pc`), CMake package config (`libquadernoConfig.cmake`), opt-in `QUADERNO_WERROR`, configurable `QUADERNO_CLI_NAME`, and optional system `yyjson` linkage (`QUADERNO_USE_SYSTEM_YYJSON`).
  - Declarative Linux udev rules (`contrib/linux/60-quaderno.rules`) plus NetworkManager (`quaderno.nmconnection`) and `systemd-networkd` (`99-quaderno.network`) profiles disabling IPv4 and IPv6 Router Advertisements.
  - Security hardening: atomic `0700`/`0600` credential storage, `OPENSSL_cleanse` on keys/cookies/passphrases, SSRF IP filtering, DNS compression-loop bounds, CRLF rejection, terminal escape sanitization, and Linux `MSG_NOSIGNAL` TLS `BIO_METHOD`.
  - Developer Guide (`docs/developer-guide.md`), Full API Reference (`docs/api-reference.md`), Swift Developer Guide (`docs/swift-guide.md`), SwiftPM `CQuaderno` (`Package.swift`), and GitHub Actions CI across Linux (GCC, Clang ASan/UBSan, system `libyyjson`), macOS, and Windows MSVC.
  - Companion macOS Finder FileProvider app extracted to [sarraga/QuadernoDrive](https://github.com/sarraga/QuadernoDrive).
