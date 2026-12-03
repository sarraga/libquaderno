# libquaderno API Reference

Complete reference for **libquaderno `2.1.0`** targeting **Fujitsu QUADERNO Web API v2.1** (firmware `2.2.09.11030FP`).

For tutorials, architecture diagrams, and end-to-end examples, see the [Developer Guide](developer-guide.md).

---

## Table of Contents

- **Part 1 — Core C11 API (`include/quaderno.h`)**
  - [1.1 Version & Error Codes](#11-version--error-codes)
  - [1.2 Callbacks](#12-callbacks)
  - [1.3 Data Models](#13-data-models)
  - [1.4 Session Lifecycle](#14-session-lifecycle)
  - [1.5 Authentication, Pairing & Pre-Auth Info](#15-authentication-pairing--pre-auth-info)
  - [1.6 Version & Keep-Alive](#16-version--keep-alive)
  - [1.7 Lookup, Listing & Search](#17-lookup-listing--search)
  - [1.8 Documents, Folders, Transfers, Annotations & Attributes](#18-documents-folders-transfers-annotations--attributes)
  - [1.9 Viewer & Note Templates](#19-viewer--note-templates)
  - [1.10 System Status, Settings, Wi-Fi, Pen Buttons & Certificates](#110-system-status-settings-wi-fi-pen-buttons--certificates)
  - [1.11 Controls, Screenshots, Diagnostics, Firmware, Notify & Custom Apps](#111-controls-screenshots-diagnostics-firmware-notify--custom-apps)
  - [1.12 Raw JSON Escape Hatch](#112-raw-json-escape-hatch)
  - [1.13 String & Safety Helpers](#113-string--safety-helpers)
  - [1.14 Memory Cleanup Helpers](#114-memory-cleanup-helpers)
- **Part 2 — Transport & Discovery Plugin API (`include/quaderno_transport.h`)**
  - [2.1 Constants & Connection Modes](#21-constants--connection-modes)
  - [2.2 Transport & Discovery Vtables](#22-transport--discovery-vtables)
  - [2.3 Built-In Factories & Discovery Functions](#23-built-in-factories--discovery-functions)
- **Part 3 — C++17 Header-Only Wrapper (`include/quaderno.hpp`)**
  - [3.1 Exception Hierarchy](#31-exception-hierarchy)
  - [3.2 Value Models](#32-value-models)
  - [3.3 Free Functions](#33-free-functions)
  - [3.4 `quaderno::Device` Class](#34-quadernodevice-class)

---

# Part 1 — Core C11 API (`quaderno.h`)

### General Conventions

- **Required pointers**: Passing `NULL` for any required parameter returns `QUADERNO_ERR_INVALID_ARG`.
- **Error context**: Every function taking `quaderno_t *dev` populates `dev->last_error` (readable via `quaderno_last_error(dev)`) whenever it returns a non-OK error code.
- **Common network errors**: Unless noted otherwise, any HTTPS endpoint may return `QUADERNO_ERR_UNREACHABLE`, `QUADERNO_ERR_CERT`, `QUADERNO_ERR_AUTH` (401/403 after automatic single re-auth), `QUADERNO_ERR_NOT_FOUND` (404), `QUADERNO_ERR_LOCKED` (423), `QUADERNO_ERR_STORAGE_FULL` (507), `QUADERNO_ERR_HTTP` (other 4xx/5xx), `QUADERNO_ERR_PROTOCOL`, or `QUADERNO_ERR_NOMEM`.
- **Memory cleanup**: Every cleanup helper (`quaderno_*_free`) is `NULL`-safe and zeroes the struct after freeing its owned fields.

---

## 1.1 Version & Error Codes

```c
#define LIBQUADERNO_VERSION "2.1.0"
```

### `enum quaderno_err` (`quaderno_err_t`, declared in `quaderno_transport.h`)

| Code | Value | Meaning / Trigger |
|---|---:|---|
| `QUADERNO_OK` | `0` | Success. |
| `QUADERNO_ERR_INVALID_ARG` | `-1` | `NULL` required argument, invalid `struct_size`, negative size, `DIRECT` mode without `addr`, or CR/LF in request line/header. |
| `QUADERNO_ERR_NOMEM` | `-2` | Heap allocation failed. |
| `QUADERNO_ERR_IO` | `-3` | Local file open/read/seek/write error or streaming write-callback abort. |
| `QUADERNO_ERR_UNREACHABLE` | `-4` | Device unreachable, TCP connect/timeout failure, link down, mid-stream drop, or port `8443` silent. |
| `QUADERNO_ERR_CERT` | `-5` | Peer leaf X.509 DER cert mismatch or corrupt `devicecert.bin`. |
| `QUADERNO_ERR_AUTH` | `-6` | Unauthenticated handle, login rejected (HTTP 400/401/403/404 on `/auth`), or HTTP 401/403 after re-auth retry. |
| `QUADERNO_ERR_PAIRING` | `-7` | Pairing handshake mismatch, user cancellation, oversized DH `yb`, or already paired (`force == 0`). |
| `QUADERNO_ERR_WRONG_PIN` | `-8` | HTTP 403 with device `error_code` `"40301"` on `POST /register/ca`. |
| `QUADERNO_ERR_HTTP` | `-9` | Other HTTP 4xx/5xx error or stalled/uncompleted chunked upload. |
| `QUADERNO_ERR_NOT_FOUND` | `-10` | HTTP 404 (entry, document, folder, or template does not exist). |
| `QUADERNO_ERR_LOCKED` | `-11` | HTTP 423 (`42300`: document is currently open in the viewer). |
| `QUADERNO_ERR_STORAGE_FULL` | `-12` | HTTP 507 (`50700`/`50701`: insufficient storage on device). |
| `QUADERNO_ERR_PROTOCOL` | `-13` | Malformed/oversized HTTP framing, invalid JSON shape, missing required fields, or invalid upload offset. |
| `QUADERNO_ERR_CRYPTO` | `-14` | OpenSSL RSA keygen, signing, DH, PBKDF2, or AES-CBC wrap/unwrap error. |
| `QUADERNO_ERR_NOT_PAIRED` | `-15` | Missing `client_id` or `private_key_pem` when authenticating. |
| `QUADERNO_ERR_SERIAL_MODE` | `-16` | USB device stayed in or reverted to CDC-ACM serial mode (`PID 0x1656`). |
| `QUADERNO_ERR_DEVICE_NOT_FOUND` | `-17` | No matching QUADERNO found on USB or Wi-Fi (or multiple devices without `serial_hint`). |
| `QUADERNO_ERR_EXISTS` | `-18` | HTTP 400 with device `error_code` `"40007"` (conflicting filename/folder name already exists). |
| `QUADERNO_ERR_WIFI_OFF` | `-19` | HTTP 403 with device `error_code` `"40304"` (operation rejected because Wi-Fi is off). |
| `QUADERNO_ERR_BUFFER_TOO_SMALL` | `-20` | Caller-supplied output buffer too small to hold the full NUL-terminated result. |

### `struct quaderno_error` (`quaderno_error_t`)

| Field | Type | Description |
|---|---|---|
| `code` | `quaderno_err_t` | Machine-readable error category. |
| `http_status` | `int` | HTTP status code, or `0` if not an HTTP error. |
| `device_code` | `char[16]` | 5-digit firmware `error_code` (e.g. `"40301"`, `"40018"`), or `""`. |
| `message` | `char[256]` | NUL-terminated human-readable diagnostic message. |

---

## 1.2 Callbacks

```c
typedef size_t (*quaderno_write_cb)(const void *data, size_t len, void *userdata);
```
Sink for streaming downloads. Return the number of bytes consumed; returning `< len` aborts the transfer with an I/O error.

```c
typedef quaderno_ssize_t (*quaderno_read_cb)(void *buf, size_t len, void *userdata);
```
Source for streaming uploads. Fill up to `len` bytes into `buf` and return bytes written (`> 0`), `0` on EOF, or `-1` on error (aborts upload with `QUADERNO_ERR_IO`).

```c
typedef int (*quaderno_pin_cb)(char *pin_out, size_t pin_cap, void *userdata);
```
Interactive PIN provider invoked during step 3 of pairing. Write a NUL-terminated PIN into `pin_out` and return `0`, or return non-zero to cancel pairing (`QUADERNO_ERR_PAIRING`).

---

## 1.3 Data Models

| Struct | Cleanup Helper | Key Fields |
|---|---|---|
| `quaderno_entry_t` | `quaderno_entry_free()` | Heap strings: `id`, `name`, `path` (trailing `/` stripped), `type` (`"document"`/`"folder"`), `parent_id`, `ext_id`, `title`, `author`, `document_type` (`"normal"`/`"note"`), `revision`, `file_hash`, `created_date`, `modified_date`, `reading_date`. Numerics (`-1` if absent): `file_size`, `total_pages`, `current_page`. |
| `quaderno_entry_list_t` | `quaderno_entry_list_free()` | `quaderno_entry_t *items`, `size_t count`, `size_t total_count`. |
| `quaderno_upload_result_t` | *(value type)* | `int completed` (`1` if `"yes"`), `int64_t current_bytes`, `int64_t received_bytes`, `char file_revision[128]`. |
| `quaderno_device_info_t` | *(value type)* | `model_name[64]`, `serial_number[64]`, `sku_code[32]`, `device_color[32]`. |
| `quaderno_battery_t` | *(value type)* | `int level` (`0..100` or `-1`), `status[32]`, `health[32]`, `plugged[32]`, `pen[32]`, `icon_type[32]`. |
| `quaderno_storage_t` | *(value type)* | `int64_t capacity`, `int64_t available`. |
| `quaderno_view_pane_t` | *(owned by `quaderno_viewing_t`)* | `entry_id`, `entry_path`, `ext_id`, `title`, `display_mode`, `position`, `int current_page`, `int total_pages`. |
| `quaderno_viewing_t` | `quaderno_viewing_free()` | `orientation[32]` (`"portrait"`/`"landscape"`, wire `"portlait"` typo normalized), `view_mode[32]` (`"single"`/`"double"`), `quaderno_view_pane_t *views`, `size_t count`. |
| `quaderno_template_t` | `quaderno_template_free()` | `id`, `name`, `created_date`, `int is_modifiable` (`1`/`0`). |
| `quaderno_template_list_t` | `quaderno_template_list_free()` | `quaderno_template_t *items`, `size_t count`. |
| `quaderno_wifi_ap_t` | *(value type)* | `ssid[128]` (Base64-decoded), `security[32]`, `frequency_band[16]`, `rssi_level[16]`, `state[32]`. |
| `quaderno_wifi_ap_list_t` | `quaderno_wifi_ap_list_free()` | `quaderno_wifi_ap_t *items`, `size_t count`. |
| `quaderno_wifi_config_t` | `quaderno_wifi_config_init()` | `struct_size`; Required: `ssid`, `security` (`"nonsec"`/`"psk"`/`"eap"`). Optional: `passwd`, `quaderno_tristate_t dhcp`, `static_address`, `network_mask`, `gateway`, `dns1`, `dns2`, `quaderno_tristate_t proxy`, `proxy_host`, `proxy_port`, `eap`, `eap_phase2`, `eap_id`, `eap_anid`, `eap_cacert`, `eap_cert`. |
| `quaderno_firmware_precheck_t` | *(value type)* | `int battery_ok` (`1`/`0`), `int image_file_ok` (`1`/`0`). |
| `quaderno_dialog_t` | *(caller-owned strings)* | `title`, `message`, `button_caption`. |
| `quaderno_confirm_dialog_t` | *(caller-owned strings)* | `title`, `message`, `positive_button_caption`, `negative_button_caption`. |
| `quaderno_search_opts_t` | `quaderno_search_opts_init()` | `struct_size`, `target` (`"document_meta"` default, `"document_body"`, `"annotation_pattern"`), `entry_type` (`"all"` default, `"documents"`, `"notes"`), `annotation_type`, `origin_folder_id`, `order_type`, `fields`, `size_t limit` (`0` = all), `int use_v2`. |
| `quaderno_options_t` | `quaderno_options_init()` | `struct_size`, `addr`, `conn_mode`, `config_dir`, `client_id`, `private_key_pem`, `pinned_cert_der`, `pinned_cert_len`, `serial_hint`, `timeout_ms` (`<=0` -> `60000`), `transport` (owned), `discovery` (owned). |
| `quaderno_creds_info_t` | `quaderno_creds_info_free()` | `int has_credentials`, `int has_pinned_cert`, `char serial[64]`, `char wifi_addr[128]`, `uint8_t *pinned_cert_der`, `size_t pinned_cert_len`. |

---

## 1.4 Session Lifecycle

#### `quaderno_new`
```c
quaderno_t *quaderno_new(const quaderno_options_t *opts, quaderno_error_t *err);
```
Creates a session handle without authenticating. Loads credentials from `opts->config_dir` (or OS default) unless overridden in `opts`, and resolves `addr` via `quaderno_discover_ex()` if `opts->addr == NULL`.
- **Ownership**: If `opts && opts->transport`, ownership transfers **immediately** (always destroyed on failure or `quaderno_free()`).
- **Returns**: Handle (free via `quaderno_free()`), or `NULL` with `err` populated (`NOMEM`, `CERT`, or discovery errors).

#### `quaderno_connect`
```c
quaderno_t *quaderno_connect(const quaderno_options_t *opts, quaderno_error_t *err);
```
Calls `quaderno_new()` followed by `quaderno_authenticate()`. On `QUADERNO_ERR_CERT` against a cached Wi-Fi address, clears `wifi_addr.dat`. On success over Wi-Fi (when auto-discovered), persists the validated IP to `wifi_addr.dat`.
- **Returns**: Authenticated handle, or `NULL` on error (with `err` populated).

#### `quaderno_free`
```c
void quaderno_free(quaderno_t *dev);
```
Closes and destroys the transport, securely zeroizes `private_key_pem` and `cookie` via `OPENSSL_cleanse()`, and frees `dev`. Safe when `dev == NULL`.

#### `quaderno_last_error`
```c
const quaderno_error_t *quaderno_last_error(const quaderno_t *dev);
```
Returns pointer to the last error recorded on `dev` (valid until next call on `dev`), or `NULL` if `dev == NULL`.

#### `quaderno_addr`
```c
const char *quaderno_addr(const quaderno_t *dev);
```
Returns the resolved host/IP string owned by `dev` (or `""` if `dev == NULL`).

---

## 1.5 Authentication, Pairing & Pre-Auth Info

#### `quaderno_authenticate`
```c
quaderno_err_t quaderno_authenticate(quaderno_t *dev);
```
Performs `GET /auth/nonce/{client_id}`, signs the nonce with RSA-SHA256 using `private_key_pem`, and sends `PUT /auth`, saving the returned `Credentials=...` cookie.
- **Errors**: `INVALID_ARG`, `NOT_PAIRED`, `AUTH` (HTTP 400/401/403/404), `CERT`, `CRYPTO`, `PROTOCOL`, `UNREACHABLE`, `NOMEM`.

#### `quaderno_register`
```c
quaderno_err_t quaderno_register(const char *addr, quaderno_pin_cb pin_cb, void *pin_ud,
                                 quaderno_transport_t *transport,
                                 char **client_id_out, char **private_key_pem_out,
                                 char **public_key_pem_out,
                                 uint8_t **cert_der_out, size_t *cert_der_len_out,
                                 quaderno_error_t *err);
```
Runs the 4-step RFC 3526 Group 14 DH + PIN pairing protocol over HTTP `:8080`.
- **Parameters**: `addr`, `pin_cb`, `client_id_out`, and `private_key_pem_out` are required. `transport` is optional (caller retains ownership; `NULL` uses OpenSSL). `public_key_pem_out`, `cert_der_out`, `cert_der_len_out`, and `err` are optional.
- **Fail-closed certificate check**: Always validates the device's X.509 certificate before posting `/register`; missing or malformed certificates fail closed with `QUADERNO_ERR_CERT`.
- **Outputs**: Caller must free non-NULL `*client_id_out`, `*private_key_pem_out`, `*public_key_pem_out`, and `*cert_der_out` via `quaderno_free_mem()`.
- **Errors**: `INVALID_ARG`, `WRONG_PIN`, `CERT`, `PAIRING`, `CRYPTO`, `PROTOCOL`, `UNREACHABLE`, `NOMEM`.

#### `quaderno_pair`
```c
quaderno_err_t quaderno_pair(const quaderno_options_t *opts, quaderno_pin_cb pin_cb,
                             void *pin_ud, int force, quaderno_error_t *err);
```
High-level pairing orchestrator: discovers device (if `opts->addr == NULL`), runs `quaderno_register()`, **verifies HTTPS `:8443` login + TLS pin in memory first** through the same transport, and only then persists credentials atomically (`0700` dir, `0600` private key) and caches Wi-Fi IP. A failed verification never overwrites existing credentials on disk.
- **Ownership**: Uniform with `quaderno_new()`/`quaderno_connect()` — takes ownership of `opts->transport` and `opts->discovery` immediately and destroys them on both success and failure.
- **Errors**: `PAIRING` if already paired and `force == 0`, plus errors from discovery, `quaderno_register()`, `CERT`, `IO`, or post-pairing auth.

#### `quaderno_creds_inspect` / `quaderno_creds_info_free`
```c
quaderno_err_t quaderno_creds_inspect(const char *config_dir, quaderno_creds_info_t *out,
                                      quaderno_error_t *err);
void quaderno_creds_info_free(quaderno_creds_info_t *info);
```
Inspects stored credentials metadata in `config_dir` (`NULL` = OS default) without exposing raw on-disk filenames (never reads or exposes the private key). Populates `has_credentials`, `has_pinned_cert`, `serial`, `wifi_addr`, and `pinned_cert_der`/`pinned_cert_len`. Always release `out` with `quaderno_creds_info_free()`.

#### `quaderno_device_info`
```c
quaderno_err_t quaderno_device_info(quaderno_t *dev, quaderno_device_info_t *out);
```
Queries pre-auth `GET :8080/register/information` into `out` (routed through `dev->transport`).

#### `quaderno_serial_number`
```c
quaderno_err_t quaderno_serial_number(quaderno_t *dev, char *out, size_t out_cap);
```
Queries pre-auth `GET :8080/register/serial_number` into `out` (routed through `dev->transport`; returns `QUADERNO_ERR_BUFFER_TOO_SMALL` if `out_cap` is insufficient).

---

## 1.6 Version & Keep-Alive

| Function | Endpoint | Notes |
|---|---|---|
| `quaderno_ping(dev)` | `GET /ping` | Keep-alive / connectivity check (expects HTTP 204). |
| `quaderno_api_version(dev, out, out_cap)` | `GET /api_version` | Copies `"value"` (e.g. `"2.1"`) into `out` (`out_cap > 0`). |

---

## 1.7 Lookup, Listing & Search

| Function | Endpoint | Cleanup |
|---|---|---|
| `quaderno_resolve(dev, path, use_v2, out)` | `GET /resolve/entry/{path}` or `/resolve/entry/path/{path}` | `quaderno_entry_free(out)` |
| `quaderno_resolve_ext_id(dev, ext_id, out)` | `GET /resolve/entry/ext_id/{ext_id}` | `quaderno_entry_free(out)` |
| `quaderno_get_document(dev, doc_id, use_v2, out)` | `GET /documents/{id}` or `/documents2/{id}` | `quaderno_entry_free(out)` |
| `quaderno_get_folder(dev, folder_id, use_v2, out)` | `GET /folders/{id}` or `/folders2/{id}` | `quaderno_entry_free(out)` |
| `quaderno_list_folder(dev, folder_id, use_v2, order_type, fields, out)` | `GET /folders/{id}/entries[2]` (auto-paginated & deduped) | `quaderno_entry_list_free(out)` |
| `quaderno_search(dev, keyword, opts, out)` | `GET /documents[2]?...` (auto-paginated & deduped) | `quaderno_entry_list_free(out)` |

Notes:
- `quaderno_resolve()` normalizes `path` by stripping leading/trailing `/` and prepending `Document/` when absent.
- `order_type`, `fields`, and `opts` are optional (`NULL` uses defaults).

---

## 1.8 Documents, Folders, Transfers, Annotations & Attributes

#### `quaderno_download`
```c
quaderno_err_t quaderno_download(quaderno_t *dev, const char *doc_id,
                                 int64_t range_start, int64_t range_end,
                                 quaderno_write_cb cb, void *userdata, int64_t *bytes_out);
```
Streams `GET /documents/{doc_id}/file` into `cb`. Pass `range_start >= 0` (and optional `range_end >= 0`) to send an HTTP `Range: bytes=...` header, or `-1` for full download. `bytes_out` is optional.

#### `quaderno_upload_stream`
```c
quaderno_err_t quaderno_upload_stream(quaderno_t *dev, const char *parent_folder_id,
                                      const char *file_name, const char *ext_id,
                                      int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                                      char *doc_id_out, size_t doc_id_cap);
```
Creates a document (`POST /documents` or `/documents2` when `ext_id != NULL`) and uploads `total_bytes` (`>= 0`) from `cb` in ≤ 8 MiB multipart chunks. Deletes the placeholder automatically if upload fails. Returns `QUADERNO_ERR_PROTOCOL` if the device requests an offset rewind on a non-seekable stream. `ext_id` and `doc_id_out` are optional.

#### `quaderno_upload_file`
```c
quaderno_err_t quaderno_upload_file(quaderno_t *dev, const char *parent_folder_id,
                                    const char *file_name, const char *ext_id,
                                    const char *local_path,
                                    char *doc_id_out, size_t doc_id_cap);
```
Opens regular file `local_path` (64-bit size) and uploads in ≤ 8 MiB chunks with automatic `FILE *` rewind on partial server acknowledgments.

#### `quaderno_replace_file`
```c
quaderno_err_t quaderno_replace_file(quaderno_t *dev, const char *doc_id,
                                     const char *local_path, const char *target_revision,
                                     const char *file_hash, quaderno_upload_result_t *out);
```
Replaces contents of `doc_id` from regular file `local_path` (`PUT /documents/{doc_id}/file`). `target_revision`, `file_hash`, and `out` are optional. May return `QUADERNO_ERR_LOCKED` (423) or `QUADERNO_ERR_STORAGE_FULL` (507).

#### Remaining Document, Folder, Annotation & Attribute Operations

| Function | Endpoint | Optional Args |
|---|---|---|
| `quaderno_update_document(dev, doc_id, file_name, parent_folder_id, ext_id)` | `PUT /documents[2]/{id}` | `file_name`, `parent_folder_id`, `ext_id` |
| `quaderno_copy_document(dev, doc_id, parent_folder_id, file_name, new_doc_id_out, cap)` | `POST /documents/{id}/copy` | `new_doc_id_out` |
| `quaderno_delete_document(dev, doc_id, target_revision)` | `DELETE /documents/{id}` | `target_revision` |
| `quaderno_create_folder(dev, parent_folder_id, folder_name, ext_id, folder_id_out, cap)` | `POST /folders[2]` | `ext_id`, `folder_id_out` |
| `quaderno_update_folder(dev, folder_id, folder_name, parent_folder_id, ext_id)` | `PUT /folders[2]/{id}` | `folder_name`, `parent_folder_id`, `ext_id` |
| `quaderno_delete_folder(dev, folder_id, force)` | `DELETE /folders/{id}` | `force != 0` sends `force_delete_flag="true"` |
| `quaderno_download_annotation(dev, doc_id, page, cb, userdata, bytes_out)` | `GET /documents/{id}/annotations/{page}` | `bytes_out` (`page` must be `> 0`) |
| `quaderno_get_attribute_json(dev, doc_id, json_out)` | `GET /documents/{id}/attribute` | `json_out` (free via `quaderno_free_mem`) |
| `quaderno_set_attribute_json(dev, doc_id, json)` | `PUT /documents/{id}/attribute` | — |
| `quaderno_delete_attribute(dev, doc_id)` | `DELETE /documents/{id}/attribute` | — |

---

## 1.9 Viewer & Note Templates

| Function | Endpoint | Notes / Cleanup |
|---|---|---|
| `quaderno_open(dev, doc_id, page)` | `PUT /viewer/controls/open[2]` | `page <= 0` reopens last viewed page; `page > 0` opens 1-based page. |
| `quaderno_open_confirm(dev, doc_id, page, dialog)` | `PUT /viewer/controls/open2_confirm` | Shows confirmation dialog on device before opening. |
| `quaderno_show_documents_view(dev, view_type, order_type)` | `PUT /viewer/controls/transfer/documents_view` | Defaults: `"list"`, `"reading_date_desc"`. |
| `quaderno_show_folder_view(dev, folder_id, view_type, order_type)` | `PUT /viewer/controls/transfer/folder_view` | Defaults: `"list"`, `"entry_name_asc"`. |
| `quaderno_current_viewing(dev, out)` | `GET /viewer/status/current_viewing` | Free via `quaderno_viewing_free(out)`. |
| `quaderno_preset_marks(dev, marks_out, count_out)` | `GET /viewer/status/preset_marks` | Free via `quaderno_string_list_free(*marks_out, *count_out)`. |
| `quaderno_list_templates(dev, out)` | `GET /viewer/configs/note_templates` | Free via `quaderno_template_list_free(out)`. |
| `quaderno_get_template(dev, template_id, out)` | `GET /viewer/configs/note_templates/{id}` | Free via `quaderno_template_free(out)`. |
| `quaderno_upload_template(dev, template_name, local_pdf_path, id_out, cap)` | `POST` + chunked `PUT .../file` | Cleans up placeholder on upload failure. `id_out` optional. |
| `quaderno_rename_template(dev, template_id, new_name)` | `PUT /viewer/configs/note_templates/{id}` | — |
| `quaderno_delete_template(dev, template_id)` | `DELETE /viewer/configs/note_templates/{id}` | — |

---

## 1.10 System Status, Settings, Wi-Fi, Pen Buttons & Certificates

| Function | Endpoint | Notes / Cleanup |
|---|---|---|
| `quaderno_battery(dev, out)` | `GET /system/status/battery` | Value struct (`out->level == -1` if absent). |
| `quaderno_storage(dev, out)` | `GET /system/status/storage` | Value struct (bytes). |
| `quaderno_firmware_version(dev, ver_out, ver_cap, model_out, model_cap)` | `GET /system/status/firmware_version` | Either output buffer may be `NULL`. |
| `quaderno_mac_address(dev, out, out_cap)` | `GET /system/status/mac_address` | `out_cap > 0`. |
| `quaderno_document_process_json(dev, json_out)` | `GET /system/status/document_process` | Free `*json_out` via `quaderno_free_mem()`. |
| `quaderno_abort_document_process(dev, content_id)` | `PUT /system/controls/abort_document_process` | `content_id` optional (`NULL` aborts active job). |
| `quaderno_get_configs_json(dev, version, json_out)` | `GET /system/configs[2\|3]` | `version`: `1`, `2`, or `3` (default). Free via `quaderno_free_mem()`. |
| `quaderno_get_config(dev, key, out, out_cap)` | `GET /system/configs/{key}` | Maps wire keys `"use_mode"` and `"deletable"` automatically. |
| `quaderno_set_config(dev, key, value)` | `PUT /system/configs/{key}` | Maps wire keys automatically. |
| `quaderno_set_time(dev, iso8601_utc)` | `PUT /system/configs/datetime` | Convenience wrapper around `quaderno_set_config()`. |
| `quaderno_wifi_state(dev, out)` | `GET /system/status/wifi_state` | Base64-decodes `out->ssid` automatically. |
| `quaderno_wifi_scan(dev, out)` | `POST /system/controls/wifi_accesspoints/scan` | Free via `quaderno_wifi_ap_list_free(out)`. |
| `quaderno_wifi_list_json(dev, json_out)` | `GET /system/configs/wifi_accesspoints` | Free via `quaderno_free_mem()`. |
| `quaderno_wifi_add(dev, cfg)` | `PUT /system/controls/wifi_accesspoints/register` | Zeroizes request JSON body after send. |
| `quaderno_wifi_delete(dev, ssid, security)` | `DELETE /system/configs/wifi_accesspoints/{ssid}/{sec}` | — |
| `quaderno_pen_buttons_json(dev, assigning_only, choices_only, json_out)` | `GET /system/configs/pen_buttons_function` | Free via `quaderno_free_mem()`. |
| `quaderno_set_pen_buttons_json(dev, json)` | `PUT /system/configs/pen_buttons_function` | — |
| `quaderno_certs_json(dev, client_certs, json_out)` | `GET /system/configs/certificates/{ca\|client}` | Free via `quaderno_free_mem()`. |
| `quaderno_install_ca_cert(dev, name, filename, data, len)` | `POST /system/configs/certificates/ca` | Base64-encodes `data` automatically. |
| `quaderno_install_client_cert(dev, name, filename, data, len, password)` | `POST /system/configs/certificates/client` | `password` optional; zeroizes JSON body after send. |
| `quaderno_clear_certs(dev)` | `DELETE /system/configs/certificates` | Removes all CA & client certs. |

---

## 1.11 Controls, Screenshots, Diagnostics, Firmware, Notify & Custom Apps

| Function | Endpoint | Notes |
|---|---|---|
| `quaderno_screenshot(dev, fmt, cb, ud, bytes_out)` | `GET /system/controls/screen_shot[2?format=jpeg]` | `fmt`: `"jpeg"`/`"jpg"` or `"png"`/`NULL`. `bytes_out` optional. |
| `quaderno_download_pastlog(dev, cb, ud, bytes_out)` | `GET /system/controls/pastlog` | Streams log archive into `cb`. |
| `quaderno_sleep(dev)` / `quaderno_wake(dev)` | `PUT /system/controls/{sleep\|run}` | — |
| `quaderno_reboot(dev)` / `quaderno_shutdown(dev)` | `PUT /system/controls/{reboot\|shutdown}` | — |
| `quaderno_reset_configs(dev)` / `quaderno_clear_documents(dev)` | `PUT /system/controls/{reset_configs\|clear_documents}` | Destructive controls. |
| `quaderno_indicate(dev, dialog, show_anim, id_out, id_cap)` | `POST /system/controls/indicate` | `id_out` optional. |
| `quaderno_update_indication(dev, id, dialog, show_anim)` | `PUT /system/controls/indicate/{id}` | — |
| `quaderno_dismiss_indication(dev, id)` | `DELETE /system/controls/indicate/{id}` | — |
| `quaderno_firmware_precheck(dev, out)` | `GET /system/controls/update_firmware/precheck` | Populates `battery_ok` and `image_file_ok` booleans (`1` / `0`). |
| `quaderno_upload_firmware(dev, pkg_path, out)` | Chunked `PUT /system/controls/update_firmware/file` | `out` optional. |
| `quaderno_start_firmware_update(dev)` | `PUT /system/controls/update_firmware` | — |
| `quaderno_notify_login_result(dev, success)` | `PUT /notify/login_result` | `success != 0` -> `"success"`, else `"failure"`. |
| `quaderno_notify_logout_result(dev, success)` | `PUT /notify/logout_result` | `success != 0` -> `"success"`, else `"failure"`. |
| `quaderno_notify_force_assigned(dev, value)` | `PUT /notify/force_assigned` | — |
| `quaderno_install_custom_app(dev, pkg_path, app_id, sig, enc_key, iv)` | `POST /custom_apps/install?...` | Reads regular file `pkg_path` (`<= 64 MiB`). |

---

## 1.12 Raw JSON Escape Hatch

```c
quaderno_err_t quaderno_request_json(quaderno_t *dev, const char *method, const char *path,
                                     const char *json_body, char **json_out);
```
Sends an arbitrary authenticated JSON request over HTTPS `:8443`.
- Rejects CR/LF characters in `method` or `path` with `QUADERNO_ERR_INVALID_ARG`.
- If `json_out != NULL`, `*json_out` receives a heap-allocated NUL-terminated response string (free via `quaderno_free_mem()`).

---

## 1.13 String & Safety Helpers

| Function | Behavior & Return |
|---|---|
| `quaderno_norm_remote_path(raw, out, out_cap)` | Normalizes a remote path to `"Document"` or `"Document/..."` (stripping leading/trailing `/`, mapping `""` and `"."` to `"Document"`). Returns `QUADERNO_OK`, `QUADERNO_ERR_INVALID_ARG`, or `QUADERNO_ERR_BUFFER_TOO_SMALL`. |
| `quaderno_decode_ssid(raw, out, out_cap)` | Decodes canonical Base64 UTF-8 SSIDs; copies `raw` verbatim if plain text, non-canonical Base64, invalid UTF-8, or contains control characters. Returns `quaderno_err_t` (`QUADERNO_OK`, `INVALID_ARG`, `BUFFER_TOO_SMALL`). |
| `quaderno_safe_local_name(name)` | Returns `1` if `name` is a safe single filename component (non-empty, not `.`/`..`, no `/`, `\`, C0/DEL controls, or NUL; on Windows also rejects `< > : " | ? *`, trailing space/dot, and reserved DOS names); `0` otherwise. |
| `quaderno_sanitize_terminal(text, out, out_cap)` | Escapes C0/C1 control characters (including ANSI `ESC`, UTF-8 `U+0080..U+009F`, stray 8-bit `0x80..0x9F`, and Unicode BiDi/line-separator controls) to `\xNN` / `\uNNNN` while preserving `\n` and `\t`. Returns `quaderno_err_t` (`QUADERNO_OK`, `INVALID_ARG`, `BUFFER_TOO_SMALL`). |

---

## 1.14 Memory Cleanup Helpers

All helpers tolerate `NULL` pointers and zero-initialize the target struct after freeing:

- `quaderno_entry_free(quaderno_entry_t *e)`
- `quaderno_entry_list_free(quaderno_entry_list_t *list)`
- `quaderno_viewing_free(quaderno_viewing_t *v)`
- `quaderno_template_free(quaderno_template_t *t)`
- `quaderno_template_list_free(quaderno_template_list_t *list)`
- `quaderno_wifi_ap_list_free(quaderno_wifi_ap_list_t *list)`
- `quaderno_creds_info_free(quaderno_creds_info_t *info)`
- `quaderno_string_list_free(char **items, size_t count)`
- `quaderno_free_mem(void *ptr)`

---

# Part 2 — Transport & Discovery Plugin API (`quaderno_transport.h`)

## 2.1 Constants & Connection Modes

- `QUADERNO_USB_VID` (`0x04C5`), `QUADERNO_USB_PID_SERIAL` (`0x1656`), `QUADERNO_USB_PID_ETHERNET` (`0x1657`)
- `QUADERNO_HTTP_PORT` (`8080`), `QUADERNO_HTTPS_PORT` (`8443`)
- `QUADERNO_MDNS_SERVICE` (`"_dp_fujitsu._tcp.local"`)
- `QUADERNO_USB_MODE_RNDIS` (`0x00`), `QUADERNO_USB_MODE_ECM` (`0x01`)
- `quaderno_conn_mode_t`: `QUADERNO_CONN_AUTO` (`0`), `QUADERNO_CONN_USB` (`1`), `QUADERNO_CONN_MDNS` (`2`), `QUADERNO_CONN_DIRECT` (`3`)

## 2.2 Transport & Discovery Vtables

### `quaderno_transport_t`

| Method | Signature & Contract |
|---|---|
| `connect` | `quaderno_transport_rc_t (*)(void *ctx, const char *host, uint16_t port, int use_tls, const uint8_t *pinned_der, size_t pinned_len, int timeout_ms)` -> `QUADERNO_TRANSPORT_OK` (`0`), `QUADERNO_TRANSPORT_ERR_CERT_PIN` (`-2`), or `QUADERNO_TRANSPORT_ERR` (`-1`). |
| `send` | `quaderno_ssize_t (*)(void *ctx, const void *buf, size_t len)` -> bytes written (`> 0`) or `-1`. |
| `recv` | `quaderno_ssize_t (*)(void *ctx, void *buf, size_t len)` -> bytes read (`> 0`), `0` on EOF, or `-1`. |
| `close` | `void (*)(void *ctx)` -> closes active socket; handle stays reusable for next `connect()`. |
| `destroy` | `void (*)(void *ctx)` -> closes (if open) and frees context + vtable. |

### `quaderno_discovery_t`

| Field / Method | Contract |
|---|---|
| `name`, `ctx` | Backend label and opaque context. |
| `discover` | `quaderno_err_t (*)(void *ctx, const char *serial_hint, char *addr_out, size_t addr_cap, int timeout_ms, char *err_out, size_t err_cap)` -> `QUADERNO_OK` or negative `quaderno_err_t`. |
| `destroy` | `void (*)(void *ctx)` -> frees backend context + vtable. |

## 2.3 Built-In Factories & Discovery Functions

| Function | Returns / Ownership |
|---|---|
| `quaderno_transport_openssl_new()` | OpenSSL 3 TLS 1.2+/TCP transport (`NULL` on OOM). Free via `t->destroy(t->ctx)` or transfer to `quaderno_new()`/`quaderno_pair()`. |
| `quaderno_discovery_usb_new()` | OS-native USB discovery backend (`NULL` on OOM). Free via `d->destroy(d->ctx)` or transfer via `opts.discovery`. |
| `quaderno_discovery_mdns_new()` | Unpinned Wi-Fi mDNS discovery backend (`NULL` on OOM). Free via `d->destroy(d->ctx)` or transfer via `opts.discovery`. |
| `quaderno_discovery_mdns_new_pinned(der, len)` | Wi-Fi mDNS discovery backend verifying the peer TLS X.509 DER cert on `:8443` (copies `der`; `NULL`/`0` = unpinned). Free via `d->destroy(d->ctx)` or transfer via `opts.discovery`. |
| `quaderno_discover_opts_init(opts)` | Zero-initializes `quaderno_discover_opts_t` and sets `struct_size`. |
| `quaderno_ipv6_from_serial(serial, out, out_cap)` | Derives `fe80::xxxx:xxxx:xxxx:xxxx`. Returns `QUADERNO_OK`, `QUADERNO_ERR_INVALID_ARG`, or `QUADERNO_ERR_BUFFER_TOO_SMALL`. |
| `quaderno_is_wifi_addr(addr)` | Returns `1` for usable LAN/routable IPv4 or non-link-local IPv6, `0` otherwise. |
| `quaderno_discover_ex(opts, addr_out, addr_cap, err_out, err_cap)` | Runs USB/Wi-Fi (or injected `opts->discovery`) discovery with optional `cached_wifi_addr` and TLS pin. Returns `quaderno_err_t`. |
| `quaderno_default_config_dir()` | Returns heap-allocated OS default credentials directory (free via `quaderno_free_mem()`), or `NULL`. |

---

# Part 3 — C++17 Header-Only Wrapper (`quaderno.hpp`)

All symbols live in `namespace quaderno`.

## 3.1 Exception Hierarchy

All exceptions derive from `quaderno::Error : std::runtime_error`, carrying `quaderno_err_t code`, `int http_status`, and `std::string device_code`:

| C Error Code | C++ Exception Class | Base Class |
|---|---|---|
| `QUADERNO_ERR_INVALID_ARG` | `InvalidArgError` | `Error` |
| `QUADERNO_ERR_IO` | `IoError` | `Error` |
| `QUADERNO_ERR_CRYPTO` | `CryptoError` | `Error` |
| `QUADERNO_ERR_BUFFER_TOO_SMALL` | `BufferTooSmallError` | `Error` |
| `QUADERNO_ERR_PROTOCOL` | `ProtocolError` | `Error` |
| `QUADERNO_ERR_DEVICE_NOT_FOUND` | `DeviceNotFoundError` | `ConnectError` |
| `QUADERNO_ERR_SERIAL_MODE` | `SerialModeError` | `ConnectError` |
| `QUADERNO_ERR_UNREACHABLE` | `DeviceUnreachableError` | `ConnectError` |
| `QUADERNO_ERR_NOT_PAIRED` | `NotPairedError` | `AuthError` |
| `QUADERNO_ERR_AUTH` | `LoginError` | `AuthError` |
| `QUADERNO_ERR_CERT` | `CertificateError` | `AuthError` |
| `QUADERNO_ERR_PAIRING` | `PairingError` | `Error` |
| `QUADERNO_ERR_WRONG_PIN` | `WrongPinError` | `PairingError` |
| `QUADERNO_ERR_NOT_FOUND` | `NotFoundError` | `RequestError` |
| `QUADERNO_ERR_EXISTS` | `ExistsError` | `RequestError` |
| `QUADERNO_ERR_WIFI_OFF` | `WifiOffError` | `RequestError` |
| `QUADERNO_ERR_LOCKED` | `LockedError` | `RequestError` |
| `QUADERNO_ERR_STORAGE_FULL` | `StorageFullError` | `RequestError` |
| `QUADERNO_ERR_HTTP` | `RequestError` | `Error` |
| *(all others)* | `Error` | `std::runtime_error` |

## 3.2 Value Models

- `Entry`: owning C++ version of `quaderno_entry_t`, with typed `EntryType kind` (`Unknown`/`Document`/`Folder`), `is_folder()`, `is_document()`, and `relpath()` (strips leading `"Document/"`).
- `UploadResult`, `DeviceInfo`, `FirmwareVersion`, `ViewPane`, `Viewing`, `Template`, `WifiAp`, `FirmwarePrecheck` (`bool battery_ok, image_file_ok`), `Dialog`, `ConfirmDialog`, `CredsInfo`.

## 3.3 Free Functions

- `std::string norm_remote_path(const std::string &raw)`
- `std::string ipv6_from_serial(const std::string &serial)` *(throws `InvalidArgError` on invalid serial)*
- `bool is_wifi_addr(const std::string &addr)`
- `std::string decode_ssid(const std::string &raw)`
- `bool safe_local_name(const std::string &name)`
- `std::string sanitize_terminal(const std::string &text)` *(fail-closed, escapes embedded NULs)*
- `std::string default_config_dir()`
- `CredsInfo inspect_credentials(const std::string &config_dir = "")` *(wraps `quaderno_creds_inspect()` without exposing raw credential filenames)*
- `std::string discover(quaderno_conn_mode_t mode = QUADERNO_CONN_AUTO, const std::string &serial_hint = "", int timeout_ms = 0, const std::string &cached_wifi_addr = "", const std::vector<uint8_t> &pinned_cert = {}, quaderno_discovery_t *custom_discovery = nullptr)`
- `void pair(const quaderno_options_t &opts, std::function<std::optional<std::string>()> pin_provider, bool force = false)` *(exception-safe across C callback boundary; owns `opts.transport` & `opts.discovery`)*

## 3.4 `quaderno::Device` Class

Move-only RAII wrapper owning `std::unique_ptr<quaderno_t, detail::DeviceDeleter>`.
- `explicit Device(const quaderno_options_t &opts, bool auto_auth = true)`
- `explicit operator bool() const noexcept`, `quaderno_t *raw() const noexcept`, `std::string addr() const`
- Calling methods on a moved-from `Device` throws `quaderno::InvalidArgError` cleanly.

| Category | Methods |
|---|---|
| **Auth & info** | `authenticate()`, `ping()`, `api_version()`, `device_info()`, `serial_number()` |
| **Browse & search** | `resolve(path, v2=false)`, `try_resolve(path, v2=false)` *(returns `std::optional<Entry>`)*, `resolve_ext_id(ext_id)`, `get_document(id, v2=false)`, `get_folder(id, v2=false)`, `list_folder(id, v2=false, order="", fields="")`, `walk(id="root", v2=false)` *(cycle-safe DFS)*, `search(keyword, opts=nullptr)` |
| **Files & folders** | `download(id, start=-1, end=-1)`, `upload_stream(...)`, `upload_file(...)`, `replace_file(...)`, `update_document(...)`, `copy_document(...)`, `delete_document(id, rev="")`, `create_folder(...)`, `update_folder(...)`, `delete_folder(id, force=false)`, `download_annotation(id, page)`, `get_attribute_json(id)`, `set_attribute_json(id, json)`, `delete_attribute(id)` |
| **Viewer & templates** | `open(id, page=0)`, `open_confirm(id, page, dialog)`, `show_documents_view(...)`, `show_folder_view(...)`, `current_viewing()`, `preset_marks()`, `list_templates()`, `get_template(id)`, `upload_template(name, path)`, `rename_template(id, name)`, `delete_template(id)` |
| **System & Wi-Fi** | `battery()`, `storage()`, `firmware_version()`, `mac_address()`, `document_process_json()`, `abort_document_process(cid="")`, `get_configs_json(v=3)`, `get_config(key)`, `set_config(key, val)`, `set_time(iso8601)`, `wifi_state()`, `wifi_scan()`, `wifi_list_json()`, `wifi_add(cfg)`, `wifi_delete(ssid, sec)`, `pen_buttons_json(...)`, `set_pen_buttons_json(json)`, `certs_json(client=false)`, `install_ca_cert(...)`, `install_client_cert(...)`, `clear_certs()` |
| **Controls & raw** | `screenshot(fmt="png")`, `download_pastlog()`, `sleep()`, `wake()`, `reboot()`, `shutdown()`, `reset_configs()`, `clear_documents()`, `indicate(dlg, anim=false)`, `update_indication(...)`, `dismiss_indication(id)`, `firmware_precheck()`, `upload_firmware(path)`, `start_firmware_update()`, `notify_login_result(ok)`, `notify_logout_result(ok)`, `notify_force_assigned(val)`, `install_custom_app(...)`, `request_json(method, path, body="")` |
