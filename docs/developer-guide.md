# libquaderno Developer Guide (C11 & C++17)

`libquaderno` is a portable C11 library (with an optional header-only C++17 RAII wrapper) for communicating with **Fujitsu QUADERNO** (Gen 2 / Gen 3C / Sony DPT) e-paper tablets over **Web API v2.1** (firmware `2.2.09.11030FP`).

- For exact signatures, struct fields, and error codes, see the [Full API Reference](api-reference.md).
- For SwiftPM / macOS Swift integration (`CQuaderno` and `QuadernoSession`), see the dedicated [Swift Developer Guide](swift-guide.md).

---

## Table of Contents

1. [Architecture & Security Model](#1-architecture--security-model)
2. [Building & Integrating](#2-building--integrating)
3. [Quickstart: Pairing a Device](#3-quickstart-pairing-a-device)
4. [Connecting & Discovery Modes](#4-connecting--discovery-modes)
5. [Error Handling & Recovery](#5-error-handling--recovery)
6. [Documents, Folders & Streaming Transfers](#6-documents-folders--streaming-transfers)
7. [Viewer Control, Templates, Settings & Diagnostics](#7-viewer-control-templates-settings--diagnostics)
8. [Using the C++17 RAII Wrapper](#8-using-the-c17-raii-wrapper)
9. [Custom Transports & Offline Testing](#9-custom-transports--offline-testing)
10. [Memory Ownership, Secrets & Thread Safety](#10-memory-ownership-secrets--thread-safety)

---

## 1. Architecture & Security Model

```text
+-------------------------------------------------------------------+
|  Your App  (C11: quaderno.h  |  C++17: quaderno.hpp)              |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|  Core Protocol (src/core/)                                        |
|   client.c       — encapsulated session, auth, safe retry/401     |
|   pairing.c      — 4-step RFC 3526 DH + PIN pairing (:8080)       |
|   api_transfer.c — streaming downloads & 8 MiB chunked uploads    |
|   api_docs.c     — resolve, O(N) paginated list/search, CRUD      |
|   api_viewer.c   — viewer controls, preset marks, note templates  |
|   api_system.c   — telemetry, configs, Wi-Fi, certs, firmware     |
|   http.c         — pure HTTP/1.1 wire client (chunked/streaming)  |
|   crypto.c       — OpenSSL 3 EVP/BN crypto & OPENSSL_cleanse()    |
|   credentials.c  — atomic 0700/0600 credential persistence        |
+----------------+--------------------------------+-----------------+
                 | quaderno_transport_t           | quaderno_discovery_t
                 v                                v
+----------------+--------------+  +--------------+---------------------+
|  transport_openssl.c          |  |  discovery.c + usb_common.c        |
|  TLS 1.2+ with leaf X.509 DER |  |  usb_{macos,linux,bsd,win32}.c     |
|  certificate pinning (:8443)  |  |  mdns_{discover,platform,udp}.c    |
+-------------------------------+  +------------------------------------+
```

### Key Security Properties

- **TLS 1.2+ with leaf X.509 DER pinning**: Pairing retrieves the tablet's self-signed certificate and saves canonical DER bytes to `devicecert.bin`. All subsequent HTTPS `:8443` connections verify the peer leaf certificate byte-for-byte in constant time (`CRYPTO_memcmp`). Corrupt `devicecert.bin` files fail closed (`QUADERNO_ERR_CERT`).
- **SSRF & mDNS hardening**: Wi-Fi discovery rejects loopback, unspecified, multicast, link-local, scoped (`%`), and reserved IPs (`quaderno_is_wifi_addr()`), enforces SRV port `8080`, bounds DNS compression loops / amplification (`<= 255 B`), and verifies both `/register/information` (`<= 64 KiB`) and the TLS pin on `:8443`.
- **Secret hygiene**: In-memory RSA private keys, pairing secrets (`zz`, `dk`, `pin`, `psk`, `rs`, `es_cert`), session cookies, and Wi-Fi/PKCS#12 password payloads are zeroized with `OPENSSL_cleanse()` before freeing. On POSIX, credential directories are tightened to `0700` and `privatekey.dat` is written atomically at `0600`.
- **Safe local paths & terminal output**: Use `quaderno_safe_local_name()` before saving remote names to disk (prevents `../` path traversal) and `quaderno_sanitize_terminal()` before printing untrusted device strings (SSIDs, titles) to a TTY.

---

## 2. Building & Integrating

### Dependencies

- **OpenSSL 3** (`libssl`, `libcrypto`)
- **JSON**: Vendored `yyjson` `0.13.0` (compiled `static`, zero exported symbols). Pass `-DQUADERNO_USE_SYSTEM_YYJSON=ON` in CMake to link a system `yyjson` instead.
- **OS frameworks/libs**:
  - **macOS**: `-framework IOKit -framework CoreFoundation`
  - **Linux**: none extra
  - **Windows**: `ws2_32`, `setupapi`, `iphlpapi`

### CMake (`add_subdirectory`)

```cmake
add_subdirectory(third_party/libquaderno)

add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE quaderno)
```

For C++17 consumers using `quaderno.hpp`:

```cmake
add_executable(my_cpp_app main.cpp)
target_compile_features(my_cpp_app PRIVATE cxx_std_17)
target_link_libraries(my_cpp_app PRIVATE quaderno)
```

On macOS with Homebrew OpenSSL 3:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release \
      -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build
ctest --test-dir build --output-on-failure
```

### Make (Linux & macOS)

```bash
make          # builds libquaderno.a
make test     # builds and runs offline C11 & C++17 tests
make clean    # removes built object files and static library
```

> Using `libquaderno` from Swift / SwiftPM? See the [Swift Developer Guide](swift-guide.md).

---

## 3. Quickstart: Pairing a Device

Before connecting to authenticated endpoints on port `8443`, pair once over HTTP port `8080`. Credentials are stored in `~/.config/quaderno` (`%APPDATA%\quaderno` on Windows, or `$QUADERNO_CONFIG`) and are 100% compatible with the Python `quaderno` 1.0.0 CLI.

### C11 Pairing Example

```c
#include "quaderno.h"
#include <stdio.h>
#include <string.h>

static int prompt_pin(char *pin_out, size_t pin_cap, void *userdata) {
    (void)userdata;
    printf("Enter the 8-digit PIN shown on your QUADERNO: ");
    fflush(stdout);
    if (!fgets(pin_out, (int)pin_cap, stdin)) return -1;
    return 0; /* leading/trailing whitespace is trimmed automatically */
}

int main(void) {
    quaderno_options_t opts;
    quaderno_options_init(&opts);
    opts.conn_mode = QUADERNO_CONN_AUTO; /* USB first, then Wi-Fi mDNS */
    quaderno_error_t err;
    quaderno_err_t rc = quaderno_pair(&opts, prompt_pin, NULL, /*force=*/0, &err);
    if (rc != QUADERNO_OK) {
        if (rc == QUADERNO_ERR_WRONG_PIN)
            fprintf(stderr, "Incorrect PIN (code %s)\n", err.device_code);
        else
            fprintf(stderr, "Pairing failed (%d): %s\n", (int)rc, err.message);
        return 1;
    }
    printf("Paired and verified successfully!\n");
    return 0;
}
```

> **Note:** `quaderno_pair()` refuses to overwrite existing credentials unless `force != 0`. It fails closed (`QUADERNO_ERR_CERT`) if the device omits or returns an invalid X.509 certificate, and verifies HTTPS `:8443` authentication + TLS certificate pinning in memory **before** persisting credentials to disk.

---

## 4. Connecting & Discovery Modes

| Mode (`conn_mode`) | Behavior |
|---|---|
| `QUADERNO_CONN_AUTO` | Tries USB first. If USB returns `DEVICE_NOT_FOUND`, falls back to cached Wi-Fi IP (`wifi_addr.dat`) and then mDNS (`Bonjour`/`Avahi` -> LAN-pinned UDP). Propagates `SERIAL_MODE` / `UNREACHABLE` USB errors immediately so plugged-in standby tablets aren't silently skipped. |
| `QUADERNO_CONN_USB` | Uses only OS-native USB discovery (auto-switches `PID 0x1656` serial -> `PID 0x1657` Ethernet and waits for `fe80::...%iface:8443`). |
| `QUADERNO_CONN_MDNS` | Uses only Wi-Fi discovery (cached IP probe -> OS mDNS cache -> UDP multicast). |
| `QUADERNO_CONN_DIRECT` | Connects directly to `opts.addr` without discovery. |

### Connecting with Explicit Overrides

```c
quaderno_options_t opts;
quaderno_options_init(&opts);
opts.addr        = NULL;               /* auto-discover */
opts.conn_mode   = QUADERNO_CONN_AUTO;
opts.config_dir  = "/path/to/creds";   /* NULL = OS default */
opts.serial_hint = "850000302014492";  /* disambiguate if >1 QUADERNO */
opts.timeout_ms  = 15000;
quaderno_error_t err;
quaderno_t *dev = quaderno_connect(&opts, &err);
if (!dev) {
    fprintf(stderr, "connect failed (%d): %s\n", (int)err.code, err.message);
    return 1;
}
printf("Connected to %s\n", quaderno_addr(dev));
/* ... use dev ... */
quaderno_free(dev);
```

### Pre-Auth Device Info (No Credentials Required)

Use `quaderno_new()` (which does not authenticate) to call the port `8080` info endpoints (calling authenticated endpoints before `quaderno_authenticate()` fails immediately with `QUADERNO_ERR_AUTH`):

```c
quaderno_options_t opts;
quaderno_options_init(&opts);
opts.conn_mode = QUADERNO_CONN_AUTO;
quaderno_error_t err;
quaderno_t *dev = quaderno_new(&opts, &err);
if (dev) {
    quaderno_device_info_t info;
    if (quaderno_device_info(dev, &info) == QUADERNO_OK) {
        printf("%s (S/N %s, SKU %s)\n",
               info.model_name, info.serial_number, info.sku_code);
    }
    quaderno_free(dev);
}
```

---

## 5. Error Handling & Recovery

Every function taking `quaderno_t *dev` returns a `quaderno_err_t` and records structured details on `dev` retrievable via `quaderno_last_error(dev)`:

```c
quaderno_err_t rc = quaderno_delete_document(dev, doc_id, NULL);
if (rc != QUADERNO_OK) {
    const quaderno_error_t *e = quaderno_last_error(dev);
    switch (rc) {
        case QUADERNO_ERR_LOCKED:
            fprintf(stderr, "Close the document on the QUADERNO first (HTTP %d, code %s)\n",
                    e->http_status, e->device_code);
            break;
        case QUADERNO_ERR_NOT_FOUND:
            fprintf(stderr, "Document no longer exists\n");
            break;
        default:
            fprintf(stderr, "Delete failed: %s\n", e->message);
            break;
    }
}
```

### Automatic Recovery Built Into `libquaderno`

- **Safe keep-alive drops**: If a *reused* keep-alive socket drops before any response body bytes are streamed on an idempotent method (`GET`/`HEAD`/`PUT`/`DELETE`), `client.c` closes it and retries once on a fresh TCP/TLS connection. Mid-stream drops, write-callback aborts (`QUADERNO_ERR_IO`), and non-idempotent `POST` requests are **never** retried.
- **30-minute session expiry**: If any authenticated call receives HTTP `401`, `client.c` automatically re-runs `quaderno_authenticate()` once and replays the request.
- **Stale cached Wi-Fi IP**: If `quaderno_connect()` hits `QUADERNO_ERR_CERT` on a cached Wi-Fi IP (e.g. DHCP lease reassigned to another host), it clears `wifi_addr.dat` automatically.

---

## 6. Documents, Folders & Streaming Transfers

### Resolving, Listing & Searching

```c
/* Resolve a path ("Document/" prefix is optional) */
quaderno_entry_t doc;
if (quaderno_resolve(dev, "Notes/Meeting.pdf", /*use_v2=*/1, &doc) == QUADERNO_OK) {
    printf("ID=%s pages=%d/%d size=%lld\n",
           doc.id, doc.current_page, doc.total_pages, (long long)doc.file_size);
    quaderno_entry_free(&doc);
}

/* List root folder (paginates and deduplicates automatically) */
quaderno_entry_list_t list;
if (quaderno_list_folder(dev, "root", 1, "entry_name_asc", NULL, &list) == QUADERNO_OK) {
    for (size_t i = 0; i < list.count; ++i) {
        printf("[%s] %s\n", list.items[i].type, list.items[i].path);
    }
    quaderno_entry_list_free(&list);
}

/* Full-text search inside a specific folder */
quaderno_search_opts_t sopts;
quaderno_search_opts_init(&sopts);
sopts.target           = "document_body";
sopts.entry_type       = "documents";
sopts.origin_folder_id = "root";
sopts.limit            = 50;
sopts.use_v2           = 1;
if (quaderno_search(dev, "architecture", &sopts, &list) == QUADERNO_OK) {
    printf("Matched %zu documents\n", list.count);
    quaderno_entry_list_free(&list);
}
```

### Streaming Download to a File (with Optional Byte Range)

```c
static size_t write_file_cb(const void *data, size_t len, void *ud) {
    return fwrite(data, 1, len, (FILE *)ud);
}

quaderno_err_t download_to_path(quaderno_t *dev, const char *doc_id,
                                const char *remote_name, const char *out_dir) {
    if (!quaderno_safe_local_name(remote_name)) {
        return QUADERNO_ERR_INVALID_ARG; /* blocks "../" path traversal */
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", out_dir, remote_name);
    FILE *f = fopen(path, "wb");
    if (!f) return QUADERNO_ERR_IO;

    int64_t total = 0;
    /* Pass range_start=-1, range_end=-1 for full file, or e.g. 0, 1023 for first 1 KiB */
    quaderno_err_t rc = quaderno_download(dev, doc_id, -1, -1, write_file_cb, f, &total);
    fclose(f);
    if (rc != QUADERNO_OK) remove(path);
    return rc;
}
```

### Uploading & Replacing Files

Local file uploads stream in 8 MiB chunks and automatically rewind `FILE *` if the device acknowledges a partial chunk:

```c
char new_id[128];
quaderno_err_t rc = quaderno_upload_file(dev, "root", "paper.pdf",
                                         /*ext_id=*/NULL, "/tmp/paper.pdf",
                                         new_id, sizeof(new_id));
if (rc == QUADERNO_OK) {
    printf("Uploaded as document_id=%s\n", new_id);
}

/* Replace an existing document with optimistic revision check */
quaderno_upload_result_t res;
rc = quaderno_replace_file(dev, new_id, "/tmp/paper_v2.pdf",
                           /*target_revision=*/NULL, /*file_hash=*/NULL, &res);
if (rc == QUADERNO_OK) {
    printf("Replaced! new revision=%s (%lld bytes)\n",
           res.file_revision, (long long)res.current_bytes);
}
```

### Uploading from an In-Memory Buffer (`quaderno_upload_stream`)

```c
typedef struct {
    const uint8_t *data;
    size_t         len;
    size_t         pos;
} mem_reader_t;

static quaderno_ssize_t mem_read_cb(void *buf, size_t want, void *ud) {
    mem_reader_t *m = (mem_reader_t *)ud;
    size_t rem = m->len - m->pos;
    size_t n = rem < want ? rem : want;
    if (n > 0) {
        memcpy(buf, m->data + m->pos, n);
        m->pos += n;
    }
    return (quaderno_ssize_t)n;
}
```

---

## 7. Viewer Control, Templates, Settings & Diagnostics

```c
/* Open a document directly to page 5 */
quaderno_open(dev, doc_id, 5);

/* Query active viewer panes */
quaderno_viewing_t vw;
if (quaderno_current_viewing(dev, &vw) == QUADERNO_OK) {
    for (size_t i = 0; i < vw.count; ++i)
        printf("Pane %s: %s (p.%d/%d)\n",
               vw.views[i].position, vw.views[i].title,
               vw.views[i].current_page, vw.views[i].total_pages);
    quaderno_viewing_free(&vw);
}

/* Read & safely print Wi-Fi SSID to terminal */
quaderno_wifi_ap_t ap;
if (quaderno_wifi_state(dev, &ap) == QUADERNO_OK) {
    char safe_ssid[256];
    quaderno_sanitize_terminal(ap.ssid, safe_ssid, sizeof(safe_ssid));
    printf("Wi-Fi: %s (%s, %s)\n", safe_ssid, ap.frequency_band, ap.state);
}

/* Read/write device configuration */
char owner[128];
if (quaderno_get_config(dev, "owner", owner, sizeof(owner)) == QUADERNO_OK)
    printf("Owner: %s\n", owner);
quaderno_set_time(dev, "2026-11-27T12:00:00Z");

/* Escape hatch for any unmodeled Web API v2.1 JSON endpoint */
char *raw_json = NULL;
if (quaderno_request_json(dev, "GET", "/system/status/document_process", NULL, &raw_json) == QUADERNO_OK) {
    printf("Raw JSON: %s\n", raw_json);
    quaderno_free_mem(raw_json);
}
```

---

## 8. Using the C++17 RAII Wrapper

Include `"quaderno.hpp"` for zero-leak RAII handles, `std::string` / `std::vector` / `std::optional` value types, cycle-safe recursive folder traversal (`walk()`), and a typed exception hierarchy matching `sarraga/quaderno`:

```cpp
#include "quaderno.hpp"
#include <fstream>
#include <iostream>

int main() {
    try {
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.conn_mode = QUADERNO_CONN_AUTO;
        quaderno::Device dev(opts); // connects & authenticates

        auto bat = dev.battery();
        auto st  = dev.storage();
        std::cout << "Connected to " << dev.addr()
                  << " | Battery: " << bat.level << "%"
                  << " | Free: " << (st.available / 1000000) << " MB\n";

        // Cycle-safe depth-first tree walk
        for (const auto &entry : dev.walk("root", /*v2=*/true)) {
            if (entry.is_document()) {
                std::cout << "  " << entry.relpath() << " (" << entry.file_size << " B)\n";
            }
        }

        // Optional lookup (returns std::nullopt on 404 instead of throwing)
        if (auto doc = dev.try_resolve("Notes/Meeting.pdf", true)) {
            auto pdf = dev.download(doc->id);
            if (quaderno::safe_local_name(doc->name)) {
                std::ofstream out(doc->name, std::ios::binary);
                out.write(reinterpret_cast<const char *>(pdf.data()),
                          static_cast<std::streamsize>(pdf.size()));
            }
        }
    } catch (const quaderno::NotPairedError &e) {
        std::cerr << "Run pairing first: " << e.what() << "\n";
        return 2;
    } catch (const quaderno::CertificateError &e) {
        std::cerr << "TLS certificate mismatch! " << e.what() << "\n";
        return 3;
    } catch (const quaderno::ConnectError &e) {
        std::cerr << "Could not reach QUADERNO: " << e.what() << "\n";
        return 4;
    } catch (const quaderno::Error &e) {
        std::cerr << "QUADERNO error (" << e.code << ", HTTP " << e.http_status
                  << ", device " << e.device_code << "): " << e.what() << "\n";
        return 1;
    }
}
```

### Pairing in C++17

```cpp
quaderno_options_t opts;
quaderno_options_init(&opts);
opts.conn_mode = QUADERNO_CONN_AUTO;

quaderno::pair(opts, []() -> std::optional<std::string> {
    std::string pin;
    std::cout << "PIN: ";
    if (!std::getline(std::cin, pin) || pin.empty()) return std::nullopt;
    return pin;
}, /*force=*/false);
```

---

## 9. Custom Transports & Offline Testing

`libquaderno` speaks standard HTTP/1.1 over `quaderno_transport_t`. To inject a custom transport (for unit tests, SSH tunnels, or a custom TLS stack):

1. Embed `quaderno_transport_t vtable;` as the first member of your context struct so a single `free(ctx)` frees both the context and the vtable.
2. Implement `connect`, `send`, `recv`, `close`, and `destroy`.
   - `connect()` must return `quaderno_transport_rc_t`: `QUADERNO_TRANSPORT_OK` (`0`), `QUADERNO_TRANSPORT_ERR_CERT_PIN` (`-2`) on TLS pin mismatch, or `QUADERNO_TRANSPORT_ERR` (`-1`) on other failure.
   - `recv()` must return `> 0` bytes read, `0` on clean EOF, or `-1` on error.
3. Pass `&my_ctx->vtable` in `opts.transport` (and optionally a custom `quaderno_discovery_t *` in `opts.discovery`).
   - **Uniform ownership with `quaderno_new()`, `quaderno_connect()`, and `quaderno_pair()`**: Transferred immediately! The library always calls `close()` + `destroy()` on `opts.transport` and `destroy()` on `opts.discovery`, even if the call fails early. `quaderno_pair()` also runs its post-pairing HTTPS + certificate-pin verification through the injected `opts.transport`.
   - **Low-level `quaderno_register()` & `quaderno_discover_ex()`**: Caller retains ownership of `transport` / `discovery` and destroys them after the call returns.

See [tests/test_libquaderno.c](../tests/test_libquaderno.c) for a complete in-memory HTTP/1.1 mock transport covering pairing, TLS pinning, 401 re-auth, chunked uploads, and protocol error injection.

---

## 10. Memory Ownership, Secrets & Thread Safety

| Resource | Allocator / Creator | Must Be Released With |
|---|---|---|
| `quaderno_t *` | `quaderno_new()`, `quaderno_connect()` | `quaderno_free(dev)` |
| `quaderno_entry_t` | `quaderno_resolve*()`, `quaderno_get_document()`, `quaderno_get_folder()` | `quaderno_entry_free(&e)` |
| `quaderno_entry_list_t` | `quaderno_list_folder()`, `quaderno_search()` | `quaderno_entry_list_free(&list)` |
| `quaderno_viewing_t` | `quaderno_current_viewing()` | `quaderno_viewing_free(&vw)` |
| `quaderno_template_t` | `quaderno_get_template()` | `quaderno_template_free(&tpl)` |
| `quaderno_template_list_t` | `quaderno_list_templates()` | `quaderno_template_list_free(&tlist)` |
| `quaderno_wifi_ap_list_t` | `quaderno_wifi_scan()` | `quaderno_wifi_ap_list_free(&aplist)` |
| `quaderno_creds_info_t` | `quaderno_creds_inspect()` | `quaderno_creds_info_free(&ci)` |
| `char **` + `size_t` | `quaderno_preset_marks()` | `quaderno_string_list_free(marks, count)` |
| Raw `char *` / `uint8_t *` | `*_json()`, `quaderno_default_config_dir()`, `quaderno_register()` outputs | `quaderno_free_mem(ptr)` |
| `quaderno_transport_t *` | `quaderno_transport_openssl_new()` | Transferred to `quaderno_new()` / `quaderno_connect()` / `quaderno_pair()`, or `t->destroy(t->ctx)` |
| `quaderno_discovery_t *` | `quaderno_discovery_{usb,mdns}_new()`, `quaderno_discovery_mdns_new_pinned()` | Transferred via `opts.discovery` to `quaderno_new()` / `quaderno_connect()` / `quaderno_pair()`, or `d->destroy(d->ctx)` |

### Thread Safety

- **Single `quaderno_t *` handle**: Not internally locked — use one handle per thread, or serialize access externally with a mutex.
- **Multiple `quaderno_t *` handles**: Independent and safe to use concurrently on separate threads (OpenSSL 3 is thread-safe).
- **Stateless utilities**: `quaderno_ipv6_from_serial()`, `quaderno_is_wifi_addr()`, `quaderno_decode_ssid()`, `quaderno_safe_local_name()`, and `quaderno_sanitize_terminal()` are fully re-entrant and thread-safe.
