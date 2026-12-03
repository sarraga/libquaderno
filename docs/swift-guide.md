# Swift Developer Guide (`CQuaderno` & `QuadernoSession`)

`libquaderno` exposes a pure C11 SwiftPM module (`CQuaderno`) with zero C++ runtime dependencies. A concurrency-safe Swift `actor` wrapper (`QuadernoSession`) and full macOS Finder integration live in the companion repository **[sarraga/QuadernoDrive](https://github.com/sarraga/QuadernoDrive)**.

- For C11 / C++17 usage, see the [Developer Guide](developer-guide.md) and [Full API Reference](api-reference.md).
- For building and signing the macOS Finder extension app (`QuadernoDrive.app` + `QuadernoFileProvider.appex`), see [QuadernoDrive](https://github.com/sarraga/QuadernoDrive).

---

## Table of Contents

1. [Adding `CQuaderno` via SwiftPM](#1-adding-cquaderno-via-swiftpm)
2. [Building with OpenSSL 3 on macOS](#2-building-with-openssl-3-on-macos)
3. [Using the `QuadernoSession` Actor](#3-using-the-quadernosession-actor)
4. [Discovery with Certificate Pinning](#4-discovery-with-certificate-pinning)
5. [Pairing from Swift](#5-pairing-from-swift)
6. [Direct `CQuaderno` Interop & ARC Safety Rules](#6-direct-cquaderno-interop--arc-safety-rules)
7. [`QuadernoSession` & Types Quick Reference](#7-quadernosession--types-quick-reference)

---

## 1. Adding `CQuaderno` via SwiftPM

The root [Package.swift](../Package.swift) exports the `CQuaderno` C target (backed by [include/module.modulemap](../include/module.modulemap)). Add `libquaderno` as a dependency in your `Package.swift`:

```swift
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyQuadernoApp",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(url: "https://github.com/sarraga/libquaderno.git", branch: "main"),
    ],
    targets: [
        .executableTarget(
            name: "MyQuadernoApp",
            dependencies: [
                .product(name: "CQuaderno", package: "libquaderno"),
            ]
        ),
    ]
)
```

> **Tip:** If you also run `make` in the `libquaderno` checkout, run `make clean` before `swift build` so leftover `.o` files inside `src/` are not picked up by SwiftPM.

---

## 2. Building with OpenSSL 3 on macOS

Install OpenSSL 3 via Homebrew (`brew install openssl@3`), then pass include/library search paths when building with `swift build`:

```bash
# Apple Silicon (/opt/homebrew)
swift build \
  -Xcc -I/opt/homebrew/opt/openssl@3/include \
  -Xlinker -L/opt/homebrew/opt/openssl@3/lib

# Intel Mac (/usr/local)
swift build \
  -Xcc -I/usr/local/opt/openssl@3/include \
  -Xlinker -L/usr/local/opt/openssl@3/lib
```

For Xcode projects (such as `QuadernoDrive`), add those paths to `HEADER_SEARCH_PATHS` and `LIBRARY_SEARCH_PATHS` (see [QuadernoDrive `project.yml`](https://github.com/sarraga/QuadernoDrive/blob/main/project.yml)).

---

## 3. Using the `QuadernoSession` Actor

`QuadernoSession` (in [QuadernoDrive `Shared/QuadernoClient.swift`](https://github.com/sarraga/QuadernoDrive/blob/main/Shared/QuadernoClient.swift)) wraps a single `quaderno_t` handle inside a Swift `actor`, providing:
- Serialized, `Sendable`-safe access to the underlying non-reentrant C handle.
- Automatic `quaderno_free()` in `deinit` and `defer { quaderno_*_free(...) }` on every out-struct.
- Structured Swift `QuadernoError` (conforming to `LocalizedError` and `Sendable`).

```swift
import Foundation

func syncExample() async throws {
    let session = try QuadernoSession(
        addr: nil,                // auto-discover (USB first, then Wi-Fi mDNS)
        mode: .auto,
        configDir: nil,           // default ~/.config/quaderno
        timeoutMs: 15_000
    )

    let bat = try await session.battery()
    let stor = try await session.storage()
    print("Connected to \(await session.address) — Battery \(bat.level)% (\(bat.status)), "
        + "free \(stor.available / 1_000_000) MB")

    let entries = try await session.listFolder(id: "root", v2: true)
    for entry in entries {
        print("[\(entry.type)] \(entry.path)")
    }

    // Download a document with progress reporting
    if let firstDoc = entries.first(where: \.isDocument) {
        let dest = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
            .appendingPathExtension("pdf")
        do {
            try await session.download(docId: firstDoc.id, to: dest) { bytes in
                print("Downloaded \(bytes) bytes...")
            }
            print("Saved to \(dest.path)")
        } catch {
            try? FileManager.default.removeItem(at: dest)
            throw error
        }
    }
}
```

### Handling Errors

```swift
do {
    try await session.deleteDocument(id: docId)
} catch let err as QuadernoError {
    switch err.code {
    case .locked:
        print("Close the document on QUADERNO first (HTTP \(err.httpStatus))")
    case .notFound:
        print("Already deleted")
    case .cert:
        print("TLS certificate mismatch: \(err.message)")
    case .notPaired, .auth:
        print("Authentication required: \(err.message)")
    default:
        print("QUADERNO error (\(err.code)): \(err.message)")
    }
}
```

---

## 4. Discovery with Certificate Pinning

When polling over Wi-Fi mDNS, inspect stored credentials with `QuadernoSession.inspectCredentials(configDir:)` and pass `pinnedCertDer` so discovery verifies the tablet's TLS 1.2 leaf certificate on port `8443` before accepting an address:

```swift
let creds = try? QuadernoSession.inspectCredentials(configDir: credentialsDir.path)

let addr = try QuadernoSession.discoverAddress(
    mode: .mdns,
    serialHint: creds?.serial,
    timeoutMs: 3_000,
    cachedWifiAddr: creds?.cachedWifiAddr,
    pinnedCertDer: creds?.pinnedCertDer
)
```

> Run USB/mDNS discovery off the main actor (e.g. inside `Task.detached(priority: .utility)`) because discovery performs blocking IOKit, `termios`, and socket polling.

---

## 5. Pairing from Swift

`QuadernoSession.pair(...)` invokes `pinProvider` synchronously on the calling thread during step 3 of the DH + PIN handshake. Dispatch UI prompts to `DispatchQueue.main` if running from a background task:

```swift
try await Task.detached {
    try QuadernoSession.pair(
        addr: nil,
        mode: .auto,
        configDir: credentialsDir.path,
        force: false
    ) {
        // Return the 8-digit PIN string, or nil to cancel pairing
        return readLine()?.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}.value
```

---

## 6. Direct `CQuaderno` Interop & ARC Safety Rules

If you call `CQuaderno` C functions directly instead of using `QuadernoSession`, follow these five Swift/C interop rules:

1. **Initialize versioned options structs with `*_init()`**:
   In v2.0.0+, `quaderno_options_t`, `quaderno_discover_opts_t`, `quaderno_search_opts_t`, and `quaderno_wifi_config_t` carry a `struct_size` ABI field (accepting `sizeof(*opts)` or `0` for defaults, and rejecting invalid sizes with `QUADERNO_ERR_INVALID_ARG`). Always initialize them via their `*_init()` helper before mutating fields:
   ```swift
   var opts = quaderno_options_t()
   quaderno_options_init(&opts)
   opts.conn_mode = QUADERNO_CONN_AUTO

   var dopts = quaderno_discover_opts_t()
   quaderno_discover_opts_init(&dopts)
   var addrBuf = [CChar](repeating: 0, count: 256)
   var errBuf = [CChar](repeating: 0, count: 256)
   // Note: quaderno_discover_ex returns quaderno_err_t (QUADERNO_OK on success)
   let rc = quaderno_discover_ex(&dopts, &addrBuf, addrBuf.count, &errBuf, errBuf.count)
   ```

2. **Extend object lifetime across C callbacks (`withExtendedLifetime`)**:
   When passing a Swift reference-type box via `Unmanaged.passUnretained(box).toOpaque()` into a C callback (`quaderno_download`, `quaderno_upload_stream`, `quaderno_pair`), **always** wrap the C call in `withExtendedLifetime(box) { ... }`. Without it, Release-mode ARC can deallocate `box` before the C function invokes the callback.

   ```swift
   let rc = withExtendedLifetime(box) {
       let ud = Unmanaged.passUnretained(box).toOpaque()
       return docId.withCString { quaderno_download(handle, $0, -1, -1, cb, ud, &total) }
   }
   ```

3. **Always pair C out-structs with `defer { quaderno_*_free(...) }`**:
   ```swift
   var entry = quaderno_entry_t()
   defer { quaderno_entry_free(&entry) }
   let rc = path.withCString { quaderno_resolve(handle, $0, 1, &entry) }
   ```

4. **Reading `UnsafeMutablePointer<CChar>?` struct fields**:
   C `char *` fields import into Swift as `UnsafeMutablePointer<CChar>?`, so convert via a helper taking `UnsafePointer<CChar>?`:
   ```swift
   func copyCString(_ ptr: UnsafePointer<CChar>?) -> String {
       ptr.map { String(cString: $0) } ?? ""
   }
   ```

5. **Reading fixed-size C `char[N]` tuple arrays safely (bounded)**:
   ```swift
   let msg = withUnsafeBytes(of: err.message) { raw in
       let len = raw.firstIndex(of: 0) ?? raw.count
       return String(decoding: raw[..<len], as: UTF8.self)
   }
   ```

---

## 7. `QuadernoSession` & Types Quick Reference

Defined in [QuadernoDrive `Shared/QuadernoClient.swift`](https://github.com/sarraga/QuadernoDrive/blob/main/Shared/QuadernoClient.swift):

### Types

- `QuadernoConnMode`: `.auto`, `.usb`, `.mdns`, `.direct`
- `QuadernoErrorCode`: `.ok`, `.invalidArg`, `.noMem`, `.io`, `.unreachable`, `.cert`, `.auth`, `.pairing`, `.wrongPin`, `.http`, `.notFound`, `.locked`, `.storageFull`, `.protocolError`, `.crypto`, `.notPaired`, `.serialMode`, `.deviceNotFound`, `.exists`, `.wifiOff`, `.bufferTooSmall`
- `QuadernoError`: `code: QuadernoErrorCode`, `httpStatus: Int`, `deviceCode: String`, `message: String`
- `QuadernoEntry`: `id`, `name`, `path`, `type`, `parentId`, `extId`, `title`, `author`, `documentType`, `revision`, `fileHash`, `createdDate`, `modifiedDate`, `readingDate`, `fileSize`, `totalPages`, `currentPage`, plus `isFolder`, `isDocument`, `createdAt`, `modifiedAt`
- `QuadernoBattery`: `level: Int`, `status: String`, `plugged: String`
- `QuadernoStorage`: `capacity: Int64`, `available: Int64`
- `QuadernoCredsInfo`: `hasCredentials: Bool`, `hasPinnedCert: Bool`, `serial: String?`, `cachedWifiAddr: String?`, `pinnedCertDer: Data?`

### `QuadernoSession` Actor Methods

| Method | Underlying C API |
|---|---|
| `init(addr:mode:configDir:serialHint:timeoutMs:authenticate:)` | `quaderno_connect()` / `quaderno_new()` |
| `var address: String` | `quaderno_addr()` |
| `ping()` | `quaderno_ping()` |
| `resolve(path:v2:)` | `quaderno_resolve()` |
| `getDocument(id:v2:)` / `getFolder(id:v2:)` | `quaderno_get_document()` / `quaderno_get_folder()` |
| `listFolder(id:v2:)` | `quaderno_list_folder()` |
| `download(docId:to:onProgress:)` | `quaderno_download()` *(atomic temp-file + replace)* |
| `uploadFile(parentId:fileName:localURL:)` | `quaderno_upload_file()` |
| `replaceFile(docId:localURL:targetRevision:)` | `quaderno_replace_file()` |
| `updateDocument(id:fileName:parentId:)` | `quaderno_update_document()` |
| `deleteDocument(id:targetRevision:)` | `quaderno_delete_document()` |
| `createFolder(parentId:name:)` | `quaderno_create_folder()` |
| `updateFolder(id:name:parentId:)` | `quaderno_update_folder()` |
| `deleteFolder(id:force:)` | `quaderno_delete_folder()` |
| `open(docId:page:)` | `quaderno_open()` |
| `battery()` / `storage()` | `quaderno_battery()` / `quaderno_storage()` |
| `static inspectCredentials(configDir:)` | `quaderno_creds_inspect()` |
| `static discoverAddress(mode:serialHint:timeoutMs:cachedWifiAddr:pinnedCertDer:)` | `quaderno_discover_ex()` |
| `static pair(addr:mode:configDir:force:pinProvider:)` | `quaderno_pair()` |
