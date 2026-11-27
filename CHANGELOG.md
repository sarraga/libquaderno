# Changelog

All notable changes to `libquaderno` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-11-27

Major architectural, correctness, and ABI cleanup (`SOVERSION 2`).

### Breaking Changes
- **Typed C ABI & extensible option structs (`quaderno.h`, `quaderno_transport.h`)**:
  - Added `struct_size` + initializer functions (`quaderno_options_init()`, `quaderno_discover_opts_init()`, `quaderno_search_opts_init()`, `quaderno_wifi_config_init()`) for binary-compatible struct evolution.
  - Added `quaderno_transport_rc_t` (`QUADERNO_TRANSPORT_OK`, `QUADERNO_TRANSPORT_ERR`, `QUADERNO_TRANSPORT_ERR_CERT_PIN`) for `quaderno_transport_t::connect`.
  - Moved `quaderno_err_t` / `quaderno_error_t` to `quaderno_transport.h`, added `QUADERNO_ERR_EXISTS` (`-18`, firmware `40007`), `QUADERNO_ERR_WIFI_OFF` (`-19`, firmware `40304`), and `QUADERNO_ERR_BUFFER_TOO_SMALL` (`-20`).
  - Unified return types of `quaderno_discover_ex()`, `quaderno_discovery_t::discover`, `quaderno_ipv6_from_serial()`, `quaderno_decode_ssid()`, and `quaderno_sanitize_terminal()` to `quaderno_err_t`; removed error-erasing `quaderno_discover_addr()`.
  - Added `quaderno_tristate_t` (`DEFAULT`/`TRUE`/`FALSE`) for `quaderno_wifi_config_t::{dhcp,proxy}`, replaced raw `"ok"`/`"ng"` strings in `quaderno_firmware_precheck_t` with `battery_ok` / `image_file_ok` booleans, and normalized the firmware `"portlait"` typo to `"portrait"` in `quaderno_viewing_t::orientation`.
  - Made `opts->transport` and `opts->discovery` ownership uniform across `quaderno_new()`, `quaderno_connect()`, and `quaderno_pair()` (always consumed and destroyed, even on error).
  - Enforced the session authentication invariant: authenticated API calls on an unauthenticated `quaderno_new()` handle now fail immediately with `QUADERNO_ERR_AUTH` instead of sending unauthenticated requests.
- **C++17 exception hierarchy (`quaderno.hpp`)**:
  - Made `NotFoundError`, `ExistsError`, `WifiOffError`, `LockedError`, and `StorageFullError` inherit from `RequestError` (Liskov-substitutable HTTP domain errors); added `InvalidArgError`, `IoError`, `CryptoError`, and `BufferTooSmallError`.
  - Updated `quaderno::FirmwarePrecheck` to `bool battery_ok, image_file_ok`, added typed `EntryType` / `Entry::kind`, and made `quaderno::sanitize_terminal()` fail closed (escaping embedded NULs and growing buffers dynamically).
- **Unambiguous `qd put` syntax**:
  - `qd put [-r] [-d DEST] LOCAL...` now always treats positional arguments as local source paths and `-d` as the remote destination (eliminating filesystem-dependent syntax ambiguity), while retaining upfront local validation and actionable `-d` / `did you mean:` diagnostics when a remote folder is accidentally passed as a trailing positional argument.

### Fixed
- **Safe HTTP keep-alive retry policy (`src/core/http.c`, `src/core/client.c`)**:
  - Never retry streaming downloads after any body byte has been delivered to the caller callback (eliminating silent data duplication on mid-stream disconnect).
  - Distinguish write-callback aborts (`QUADERNO_ERR_IO`, never retried) from transport errors (`QUADERNO_ERR_UNREACHABLE`).
  - Never retry non-idempotent `POST` requests on stale keep-alive socket drops.
- **Transport LSP fixes (`src/core/pairing.c`, `src/core/client.c`)**:
  - `quaderno_pair()` now always runs post-pairing HTTPS + certificate-pin verification through the injected `opts->transport` (fixing a bug where `qd -v pair` and custom transports skipped verification).
  - `quaderno_device_info()` and `quaderno_serial_number()` now route `:8080` requests through `dev->transport` instead of bypassing to raw OpenSSL.
- **Fixed-buffer truncation**: `quaderno_api_version()`, `quaderno_serial_number()`, `quaderno_mac_address()`, `quaderno_get_config()`, `quaderno_norm_remote_path()`, `quaderno_decode_ssid()`, and `quaderno_sanitize_terminal()` now return `QUADERNO_ERR_BUFFER_TOO_SMALL` instead of silently truncating; `quaderno.hpp` retries with dynamic growth.
- **Command-aware `-v` flag parsing (`examples/quaderno_cli/cli_core.cpp`)**: fixed `qd mkdir -p -v Foo` (previously misparsed `-v` as `-p`'s value).
- **O(N) folder pagination deduplication (`src/core/api_docs.c`)**: replaced O(N²) linear duplicate scan with an open-addressed FNV-1a hash set.

### Changed
- **Modular decomposition**:
  - Encapsulated `struct quaderno_session` privately inside `src/core/client.c` behind `session_internal.h`, and decoupled `src/core/http.c` from session/auth logic.
  - Split `src/core/api.c` into `api_transfer.c`, `api_docs.c`, `api_viewer.c`, and `api_system.c`.
  - Consolidated the USB discovery state machine and POSIX `termios` mode switch into `src/platform/usb_common.c`, reducing OS USB backends (`usb_macos.c`, `usb_linux.c`, `usb_bsd.c`, `usb_win32.c`) to minimal enumeration drivers.
  - Split `src/transport/mdns_udp.c` into `mdns_discover.c`, `mdns_platform.c`, and `mdns_udp.c`, and wired `opts->discovery` injection into `quaderno_discover_ex()` and `quaderno_new()`.
  - Exported `quaderno_norm_remote_path()` as the single source of truth for `Document/` path normalization across C, C++, and `qd`.
  - Split `examples/quaderno_cli/main.cpp` into `cli_core.cpp` + lean `main.cpp` (removing the `QUADERNO_CLI_NO_MAIN` build hack).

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
