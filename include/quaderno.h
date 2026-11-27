/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * quaderno.h — Public C11 ABI for the Fujitsu QUADERNO (Sony DPT) Web API v2.1.
 *
 * Protocol target: QUADERNO Web API v2.1 (firmware 2.2.09.11030FP).
 * Thread safety:   one quaderno_t handle per thread (or externally synchronized).
 *
 * Conventions across all API functions accepting `quaderno_t *dev`:
 *   - Passing a NULL required argument returns QUADERNO_ERR_INVALID_ARG.
 *   - On any non-OK return (when dev != NULL), detailed error context (code,
 *     HTTP status, 5-digit firmware error_code, and message) is recorded and
 *     retrievable via quaderno_last_error(dev).
 *   - Networked endpoints may return QUADERNO_ERR_UNREACHABLE, QUADERNO_ERR_CERT,
 *     QUADERNO_ERR_AUTH (401/403 after single automatic re-auth retry),
 *     QUADERNO_ERR_NOT_FOUND (404), QUADERNO_ERR_LOCKED (423),
 *     QUADERNO_ERR_STORAGE_FULL (507), QUADERNO_ERR_HTTP (other 4xx/5xx),
 *     QUADERNO_ERR_PROTOCOL (malformed/oversized response), or QUADERNO_ERR_NOMEM.
 *   - Heap-allocated outputs MUST be released with their matching *_free() helper
 *     (or quaderno_free_mem() for raw char* JSON strings).
 */

#ifndef QUADERNO_H
#define QUADERNO_H

#include "quaderno_transport.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LIBQUADERNO_VERSION "1.0.1"

/* --- Error codes --------------------------------------------------------------- */

typedef enum quaderno_err {
    QUADERNO_OK                   = 0,   /**< Operation succeeded. */
    QUADERNO_ERR_INVALID_ARG      = -1,  /**< NULL required pointer, negative size, or CRLF in header. */
    QUADERNO_ERR_NOMEM            = -2,  /**< Heap allocation failed. */
    QUADERNO_ERR_IO               = -3,  /**< Local file/stream I/O error or callback abort. */
    QUADERNO_ERR_UNREACHABLE      = -4,  /**< Device unreachable, link down, or TCP drop. */
    QUADERNO_ERR_CERT             = -5,  /**< TLS certificate pin mismatch or corrupt devicecert.bin. */
    QUADERNO_ERR_AUTH             = -6,  /**< Login rejected or HTTP 401/403 after re-auth attempt. */
    QUADERNO_ERR_PAIRING          = -7,  /**< Pairing handshake error, cancellation, or already paired. */
    QUADERNO_ERR_WRONG_PIN        = -8,  /**< HTTP 403 / device error_code 40301 during pairing. */
    QUADERNO_ERR_HTTP             = -9,  /**< Other HTTP 4xx/5xx error or stalled upload. */
    QUADERNO_ERR_NOT_FOUND        = -10, /**< HTTP 404 (entry, document, folder, or template absent). */
    QUADERNO_ERR_LOCKED           = -11, /**< HTTP 423 (42300: document open in viewer). */
    QUADERNO_ERR_STORAGE_FULL     = -12, /**< HTTP 507 (50700/50701: insufficient device storage). */
    QUADERNO_ERR_PROTOCOL         = -13, /**< Malformed/oversized HTTP framing, JSON, or upload offset. */
    QUADERNO_ERR_CRYPTO           = -14, /**< OpenSSL keygen, signing, DH, PBKDF2, or wrap error. */
    QUADERNO_ERR_NOT_PAIRED       = -15, /**< Missing client_id or private_key_pem credentials. */
    QUADERNO_ERR_SERIAL_MODE      = -16, /**< USB device stayed in or reverted to CDC-ACM serial mode. */
    QUADERNO_ERR_DEVICE_NOT_FOUND = -17  /**< No matching QUADERNO found on USB or Wi-Fi. */
} quaderno_err_t;

typedef struct quaderno_error {
    quaderno_err_t code;            /**< Machine-readable error category. */
    int            http_status;     /**< HTTP status code, or 0 if not an HTTP error. */
    char           device_code[16]; /**< 5-digit firmware error_code (e.g. "40007"), or "". */
    char           message[256];    /**< Human-readable diagnostic message (NUL-terminated). */
} quaderno_error_t;

/* --- Streaming & pairing callbacks --------------------------------------------- */

/**
 * Sink callback for streaming downloads.
 *
 * @param data     Non-NULL chunk of downloaded bytes.
 * @param len      Byte length of data (> 0).
 * @param userdata Opaque caller context.
 * @return Number of bytes consumed; returning any value < len aborts the transfer.
 */
typedef size_t (*quaderno_write_cb)(const void *data, size_t len, void *userdata);

/**
 * Source callback for streaming uploads.
 *
 * @param buf      Non-NULL destination buffer to fill.
 * @param len      Maximum bytes requested.
 * @param userdata Opaque caller context.
 * @return Bytes written into buf (> 0), 0 on EOF, or -1 on I/O error (aborts upload).
 */
typedef quaderno_ssize_t (*quaderno_read_cb)(void *buf, size_t len, void *userdata);

/**
 * Interactive PIN prompt callback invoked during step 3 of pairing.
 *
 * @param pin_out  [out] Buffer receiving the NUL-terminated 8-digit PIN shown on device.
 * @param pin_cap  Capacity of pin_out in bytes.
 * @param userdata Opaque caller context.
 * @return 0 on success, or non-zero to cancel pairing (returns QUADERNO_ERR_PAIRING).
 */
typedef int (*quaderno_pin_cb)(char *pin_out, size_t pin_cap, void *userdata);

/* --- Protocol data models ------------------------------------------------------ */

/** Document or folder metadata entry. Release with quaderno_entry_free(). */
typedef struct quaderno_entry {
    char   *id;
    char   *name;
    char   *path;           /**< Trailing '/' stripped (e.g. "Document/Notes/a.pdf"). */
    char   *type;           /**< "document" or "folder". */
    char   *parent_id;
    char   *ext_id;
    char   *title;
    char   *author;
    char   *document_type;  /**< "normal" or "note". */
    char   *revision;
    char   *file_hash;
    char   *created_date;
    char   *modified_date;
    char   *reading_date;
    int64_t file_size;      /**< Byte size, or -1 if absent. */
    int     total_pages;    /**< Total page count, or -1 if absent. */
    int     current_page;   /**< 1-based current page, or -1 if absent. */
} quaderno_entry_t;

/** List of entries returned by listing/search. Release with quaderno_entry_list_free(). */
typedef struct quaderno_entry_list {
    quaderno_entry_t *items;
    size_t            count;
    size_t            total_count;
} quaderno_entry_list_t;

/** Server acknowledgment returned by chunked file uploads. Value type (no free needed). */
typedef struct quaderno_upload_result {
    int     completed;          /**< 1 if device reported completed="yes", else 0. */
    int64_t current_bytes;      /**< Total bytes accepted by device so far. */
    int64_t received_bytes;     /**< Bytes accepted in the last chunk. */
    char    file_revision[128]; /**< New firmware file_revision string, if returned. */
} quaderno_upload_result_t;

/** Pre-auth hardware info returned by GET :8080/register/information. */
typedef struct quaderno_device_info {
    char model_name[64];
    char serial_number[64];
    char sku_code[32];
    char device_color[32];
} quaderno_device_info_t;

/** Battery telemetry returned by GET /system/status/battery. */
typedef struct quaderno_battery {
    int  level;             /**< Percentage 0..100, or -1 if absent. */
    char status[32];
    char health[32];
    char plugged[32];
    char pen[32];
    char icon_type[32];
} quaderno_battery_t;

/** Storage capacity and free bytes returned by GET /system/status/storage. */
typedef struct quaderno_storage {
    int64_t capacity;
    int64_t available;
} quaderno_storage_t;

/** Single open viewer pane inside quaderno_viewing_t. */
typedef struct quaderno_view_pane {
    char *entry_id;
    char *entry_path;
    char *ext_id;
    char *title;
    char *display_mode;     /**< "single", "two_page_spread", "thumbnail". */
    char *position;         /**< "left", "right". */
    int   current_page;
    int   total_pages;
} quaderno_view_pane_t;

/** Active viewer state. Release with quaderno_viewing_free(). */
typedef struct quaderno_viewing {
    char                  orientation[32]; /**< "portlait" [sic, firmware spelling] or "landscape". */
    char                  view_mode[32];   /**< "single" or "double". */
    quaderno_view_pane_t *views;
    size_t                count;
} quaderno_viewing_t;

/** Note template metadata. Release with quaderno_template_free(). */
typedef struct quaderno_template {
    char *id;
    char *name;
    char *created_date;
    int   is_modifiable;    /**< 1 if user-modifiable, 0 if built-in. */
} quaderno_template_t;

/** List of note templates. Release with quaderno_template_list_free(). */
typedef struct quaderno_template_list {
    quaderno_template_t *items;
    size_t               count;
} quaderno_template_list_t;

/** Wi-Fi access point status or scan entry. SSID is Base64-decoded automatically. */
typedef struct quaderno_wifi_ap {
    char ssid[128];
    char security[32];       /**< "nonsec", "psk", "eap". */
    char frequency_band[16]; /**< "2.4ghz", "5ghz". */
    char rssi_level[16];
    char state[32];          /**< "connected", "connecting", "disabled", "none", "saved". */
} quaderno_wifi_ap_t;

/** List of scanned Wi-Fi access points. Release with quaderno_wifi_ap_list_free(). */
typedef struct quaderno_wifi_ap_list {
    quaderno_wifi_ap_t *items;
    size_t              count;
} quaderno_wifi_ap_list_t;

/** Wi-Fi profile registration parameters for quaderno_wifi_add(). */
typedef struct quaderno_wifi_config {
    const char *ssid;           /**< Required SSID. */
    const char *security;       /**< Required: "nonsec", "psk", or "eap". */
    const char *passwd;         /**< Optional passphrase/password. */
    const char *dhcp;           /**< Optional: "true" (default) or "false". */
    const char *static_address;
    const char *network_mask;
    const char *gateway;
    const char *dns1;
    const char *dns2;
    const char *proxy;          /**< Optional: "true" or "false" (default). */
    const char *proxy_host;
    const char *proxy_port;
    const char *eap;            /**< Optional: "peap" or "tls". */
    const char *eap_phase2;     /**< Optional: "none", "pap", "mschap", "mschapv2", "gtc". */
    const char *eap_id;
    const char *eap_anid;
    const char *eap_cacert;
    const char *eap_cert;
} quaderno_wifi_config_t;

/** Firmware update precheck flags returned by quaderno_firmware_precheck(). */
typedef struct quaderno_firmware_precheck {
    char battery[16];        /**< "ok" or "ng". */
    char image_file[16];     /**< "ok" or "ng". */
} quaderno_firmware_precheck_t;

/** On-device notification dialog parameters for quaderno_indicate(). */
typedef struct quaderno_dialog {
    const char *title;
    const char *message;
    const char *button_caption;
} quaderno_dialog_t;

/** On-device confirmation dialog parameters for quaderno_open_confirm(). */
typedef struct quaderno_confirm_dialog {
    const char *title;
    const char *message;
    const char *positive_button_caption;
    const char *negative_button_caption;
} quaderno_confirm_dialog_t;

/** Optional filters for quaderno_search(). Zero-initialize before setting fields. */
typedef struct quaderno_search_opts {
    const char *target;           /**< "document_meta" (default), "document_body", "annotation_pattern". */
    const char *entry_type;       /**< "all" (default), "documents", "notes". */
    const char *annotation_type;  /**< "all", "highlights", "handwritings" (for annotation_pattern). */
    const char *origin_folder_id; /**< Optional folder ID restricting the search subtree. */
    const char *order_type;       /**< Optional sort key, e.g. "reading_date_desc". */
    const char *fields;           /**< Optional comma-separated response field projection. */
    size_t      limit;            /**< Maximum entries to return (0 = fetch all pages). */
    int         use_v2;           /**< 0 = GET /documents, 1 = GET /documents2. */
} quaderno_search_opts_t;

/* --- Session lifecycle ---------------------------------------------------------
 *
 *   quaderno_new(opts) ──> quaderno_authenticate(dev) ──> API calls... ──> quaderno_free(dev)
 *          ^                         ^
 *          +--- quaderno_connect() --+  (discovers, loads creds, authenticates, caches Wi-Fi IP)
 */

typedef struct quaderno_session quaderno_t;

/** Session initialization options. Zero-initialize before setting fields. */
typedef struct quaderno_options {
    const char           *addr;            /**< Explicit host/IP, or NULL to run discovery. */
    quaderno_conn_mode_t  conn_mode;       /**< AUTO / USB / MDNS / DIRECT. */
    const char           *config_dir;      /**< NULL = OS default ($QUADERNO_CONFIG / ~/.config/quaderno). */
    const char           *client_id;       /**< Optional override instead of loading config_dir. */
    const char           *private_key_pem; /**< Optional override instead of loading config_dir. */
    const uint8_t        *pinned_cert_der; /**< Optional DER X.509 cert pin override (copied). */
    size_t                pinned_cert_len; /**< Byte length of pinned_cert_der. */
    const char           *serial_hint;     /**< Optional serial for multi-device disambiguation. */
    int                   timeout_ms;      /**< Socket/discovery timeout in ms (<= 0 -> 60000 ms). */
    quaderno_transport_t *transport;       /**< Optional custom transport (ownership ALWAYS transferred). */
} quaderno_options_t;

/**
 * Create a session handle without performing authentication.
 *
 * Loads credentials from config_dir (unless overridden in opts) and resolves
 * the device address (running discovery if opts->addr is NULL).
 *
 * @param opts Optional configuration (NULL uses all defaults). If opts->transport is
 *             non-NULL, ownership transfers immediately and it is destroyed even on failure.
 * @param err  [out] Optional error details populated on failure (may be NULL).
 * @return Newly allocated handle (caller frees via quaderno_free()), or NULL on error
 *         (QUADERNO_ERR_NOMEM, QUADERNO_ERR_CERT, or discovery error codes).
 */
QUADERNO_API quaderno_t *quaderno_new(const quaderno_options_t *opts, quaderno_error_t *err);

/**
 * Create a session handle and authenticate immediately over HTTPS :8443.
 *
 * Clears stale cached Wi-Fi IP on QUADERNO_ERR_CERT, and saves the resolved
 * Wi-Fi IP to wifi_addr.dat only after TLS-pinned authentication succeeds.
 *
 * @param opts Optional configuration (same ownership rules as quaderno_new()).
 * @param err  [out] Optional error details populated on failure (may be NULL).
 * @return Authenticated handle (caller frees via quaderno_free()), or NULL on error.
 */
QUADERNO_API quaderno_t *quaderno_connect(const quaderno_options_t *opts, quaderno_error_t *err);

/**
 * Close the active connection, securely zeroize in-memory private key and session
 * cookie, destroy the transport, and free the handle. Safe when dev == NULL.
 */
QUADERNO_API void quaderno_free(quaderno_t *dev);

/**
 * Return the last error recorded on this handle.
 *
 * @param dev Session handle (may be NULL).
 * @return Pointer to internal error struct valid until the next call on dev, or NULL if dev == NULL.
 */
QUADERNO_API const quaderno_error_t *quaderno_last_error(const quaderno_t *dev);

/**
 * Return the resolved device address (e.g. "fe80::...%en8" or "192.168.1.42").
 *
 * @param dev Session handle (may be NULL).
 * @return Non-NULL NUL-terminated address string owned by dev ("" if dev == NULL).
 */
QUADERNO_API const char *quaderno_addr(const quaderno_t *dev);

/* --- Authentication & pairing -------------------------------------------------- */

/**
 * Authenticate the session via GET /auth/nonce/{client_id}, RSA-SHA256 signing,
 * and PUT /auth, storing the returned Credentials session cookie.
 *
 * @param dev Non-NULL session handle with client_id and private_key_pem loaded.
 * @return QUADERNO_OK, QUADERNO_ERR_NOT_PAIRED, QUADERNO_ERR_AUTH, QUADERNO_ERR_CERT,
 *         QUADERNO_ERR_CRYPTO, QUADERNO_ERR_PROTOCOL, or QUADERNO_ERR_UNREACHABLE.
 */
QUADERNO_API quaderno_err_t quaderno_authenticate(quaderno_t *dev);

/**
 * Execute the 4-step Diffie-Hellman + PIN pairing protocol over HTTP port 8080.
 *
 * Generates a fresh 2048-bit RSA keypair and UUID4 client_id, performs mutual
 * PIN verification, registers the public key, and extracts the device's X.509 cert.
 *
 * @param addr               Non-NULL device host/IP.
 * @param pin_cb             Non-NULL callback that supplies the 8-digit on-screen PIN.
 * @param pin_ud             Opaque userdata passed to pin_cb.
 * @param transport          Optional custom transport (caller retains ownership); NULL uses OpenSSL.
 * @param client_id_out      [out] Required; receives heap-allocated UUID4 (free with quaderno_free_mem).
 * @param private_key_pem_out [out] Required; receives heap-allocated PEM private key.
 * @param public_key_pem_out [out] Optional; receives heap-allocated PEM public key (may be NULL).
 * @param cert_der_out       [out] Optional; receives heap-allocated canonical X.509 DER cert (may be NULL).
 * @param cert_der_len_out   [out] Optional; receives byte length of *cert_der_out (may be NULL).
 * @param err                [out] Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, QUADERNO_ERR_WRONG_PIN, QUADERNO_ERR_PAIRING,
 *         QUADERNO_ERR_CRYPTO, QUADERNO_ERR_PROTOCOL, QUADERNO_ERR_UNREACHABLE, or QUADERNO_ERR_NOMEM.
 */
QUADERNO_API quaderno_err_t quaderno_register(const char *addr, quaderno_pin_cb pin_cb, void *pin_ud,
                                              quaderno_transport_t *transport,
                                              char **client_id_out, char **private_key_pem_out,
                                              char **public_key_pem_out,
                                              uint8_t **cert_der_out, size_t *cert_der_len_out,
                                              quaderno_error_t *err);

/**
 * High-level pairing orchestrator: discovers the device (if opts->addr == NULL),
 * runs quaderno_register(), persists credentials (0700 dir / 0600 private key),
 * and verifies HTTPS authentication with the saved credentials & pinned cert.
 *
 * @param opts   Optional configuration (config_dir, addr, conn_mode, serial_hint, transport).
 *               Caller retains ownership of opts->transport if supplied.
 * @param pin_cb Non-NULL PIN provider callback.
 * @param pin_ud Opaque userdata passed to pin_cb.
 * @param force  If 0 and credentials already exist in config_dir, fails with QUADERNO_ERR_PAIRING.
 * @param err    [out] Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK or error code from discovery, registration, credential save, or auth check.
 */
QUADERNO_API quaderno_err_t quaderno_pair(const quaderno_options_t *opts, quaderno_pin_cb pin_cb,
                                          void *pin_ud, int force, quaderno_error_t *err);

/**
 * Query pre-auth hardware metadata via GET :8080/register/information.
 *
 * @param dev Non-NULL session handle.
 * @param out [out] Non-NULL struct receiving model_name, serial_number, sku_code, device_color.
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, QUADERNO_ERR_UNREACHABLE, or QUADERNO_ERR_PROTOCOL.
 */
QUADERNO_API quaderno_err_t quaderno_device_info(quaderno_t *dev, quaderno_device_info_t *out);

/**
 * Query pre-auth device serial via GET :8080/register/serial_number.
 *
 * @param dev     Non-NULL session handle.
 * @param out     [out] Non-NULL destination buffer for the NUL-terminated serial string.
 * @param out_cap Capacity of out in bytes (> 0).
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, QUADERNO_ERR_UNREACHABLE, or QUADERNO_ERR_PROTOCOL.
 */
QUADERNO_API quaderno_err_t quaderno_serial_number(quaderno_t *dev, char *out, size_t out_cap);

/* --- Version & keep-alive ------------------------------------------------------ */

/** Keep-alive / connectivity check via GET /ping (expects HTTP 204). */
QUADERNO_API quaderno_err_t quaderno_ping(quaderno_t *dev);

/**
 * Fetch the Web API version string via GET /api_version (e.g. "2.1").
 *
 * @param dev     Non-NULL session handle.
 * @param out     [out] Non-NULL buffer for the NUL-terminated version string.
 * @param out_cap Capacity of out in bytes (> 0).
 */
QUADERNO_API quaderno_err_t quaderno_api_version(quaderno_t *dev, char *out, size_t out_cap);

/* --- Lookup, listing & search -------------------------------------------------- */

/**
 * Resolve a remote path (e.g. "Notes/a.pdf" or "Document/Notes/a.pdf") to its entry.
 *
 * @param dev    Non-NULL session handle.
 * @param path   Non-NULL remote path ("Document/" prefix is added automatically if omitted).
 * @param use_v2 0 = /resolve/entry/..., 1 = /resolve/entry/path/... (includes ext_id).
 * @param out    [out] Non-NULL entry struct; caller frees via quaderno_entry_free(out).
 * @return QUADERNO_OK, QUADERNO_ERR_NOT_FOUND (404), or protocol/network error.
 */
QUADERNO_API quaderno_err_t quaderno_resolve(quaderno_t *dev, const char *path, int use_v2,
                                             quaderno_entry_t *out);

/**
 * Resolve an entry by its external integration ID via GET /resolve/entry/ext_id/{ext_id}.
 *
 * @param dev    Non-NULL session handle.
 * @param ext_id Non-NULL external ID string.
 * @param out    [out] Non-NULL entry struct; caller frees via quaderno_entry_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_resolve_ext_id(quaderno_t *dev, const char *ext_id,
                                                    quaderno_entry_t *out);

/**
 * Fetch document metadata via GET /documents/{doc_id} or /documents2/{doc_id}.
 *
 * @param dev    Non-NULL session handle.
 * @param doc_id Non-NULL document ID.
 * @param use_v2 0 = v1 endpoint, 1 = v2 endpoint.
 * @param out    [out] Non-NULL entry struct; caller frees via quaderno_entry_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_get_document(quaderno_t *dev, const char *doc_id, int use_v2,
                                                  quaderno_entry_t *out);

/**
 * Fetch folder metadata via GET /folders/{folder_id} or /folders2/{folder_id}.
 *
 * @param dev       Non-NULL session handle.
 * @param folder_id Non-NULL folder ID (or "root").
 * @param use_v2    0 = v1 endpoint, 1 = v2 endpoint.
 * @param out       [out] Non-NULL entry struct; caller frees via quaderno_entry_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_get_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                                quaderno_entry_t *out);

/**
 * List all entries inside a folder, automatically paginating and deduplicating by entry_id.
 *
 * @param dev        Non-NULL session handle.
 * @param folder_id  Non-NULL folder ID (use "root" for the Document root).
 * @param use_v2     0 = /entries, 1 = /entries2.
 * @param order_type Optional sort order (e.g. "entry_name_asc"), or NULL.
 * @param fields     Optional comma-separated field projection, or NULL.
 * @param out        [out] Non-NULL list; caller frees via quaderno_entry_list_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_list_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                                 const char *order_type, const char *fields,
                                                 quaderno_entry_list_t *out);

/**
 * Search documents across metadata, full text, or annotation marks with automatic pagination.
 *
 * @param dev     Non-NULL session handle.
 * @param keyword Non-NULL search keyword.
 * @param opts    Optional search filters (NULL uses document_meta / all / unlimited / v1).
 * @param out     [out] Non-NULL list; caller frees via quaderno_entry_list_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_search(quaderno_t *dev, const char *keyword,
                                            const quaderno_search_opts_t *opts,
                                            quaderno_entry_list_t *out);

/* --- Documents & folders CRUD, transfer, annotations & attributes -------------- */

/**
 * Stream a document PDF from GET /documents/{doc_id}/file into a caller callback.
 *
 * @param dev         Non-NULL session handle.
 * @param doc_id      Non-NULL document ID.
 * @param range_start Inclusive start byte offset for HTTP Range, or -1 to download full file.
 * @param range_end   Inclusive end byte offset for HTTP Range, or -1 for open-ended/full.
 * @param cb          Non-NULL write sink callback.
 * @param userdata    Opaque context passed to cb.
 * @param bytes_out   [out] Optional total bytes delivered to cb (may be NULL).
 */
QUADERNO_API quaderno_err_t quaderno_download(quaderno_t *dev, const char *doc_id,
                                              int64_t range_start, int64_t range_end,
                                              quaderno_write_cb cb, void *userdata,
                                              int64_t *bytes_out);

/**
 * Create a new document and upload its PDF bytes from a streaming callback in 8 MiB chunks.
 * Automatically deletes the created placeholder document if the upload fails.
 *
 * @param dev              Non-NULL session handle.
 * @param parent_folder_id Non-NULL parent folder ID (e.g. "root").
 * @param file_name        Non-NULL remote filename (must end with ".pdf").
 * @param ext_id           Optional external ID (uses POST /documents2 when non-NULL).
 * @param total_bytes      Exact total byte size of the stream (must be >= 0).
 * @param cb               Non-NULL read callback supplying stream bytes.
 * @param userdata         Opaque context passed to cb.
 * @param doc_id_out       [out] Optional buffer receiving the new document_id (may be NULL).
 * @param doc_id_cap       Capacity of doc_id_out in bytes.
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, QUADERNO_ERR_STORAGE_FULL (507),
 *         QUADERNO_ERR_PROTOCOL (e.g. partial-chunk rewind on non-seekable stream), or I/O/HTTP error.
 */
QUADERNO_API quaderno_err_t quaderno_upload_stream(quaderno_t *dev, const char *parent_folder_id,
                                                   const char *file_name, const char *ext_id,
                                                   int64_t total_bytes, quaderno_read_cb cb,
                                                   void *userdata,
                                                   char *doc_id_out, size_t doc_id_cap);

/**
 * Create a new document and upload a local regular file in 8 MiB chunks (with automatic
 * file-offset rewind if the device acknowledges a partial chunk).
 *
 * @param dev              Non-NULL session handle.
 * @param parent_folder_id Non-NULL parent folder ID (e.g. "root").
 * @param file_name        Non-NULL remote filename.
 * @param ext_id           Optional external ID (uses POST /documents2 when non-NULL).
 * @param local_path       Non-NULL path to a readable local regular file.
 * @param doc_id_out       [out] Optional buffer receiving the new document_id (may be NULL).
 * @param doc_id_cap       Capacity of doc_id_out in bytes.
 * @return QUADERNO_OK, QUADERNO_ERR_IO (cannot open/non-regular file), or upload/HTTP error.
 */
QUADERNO_API quaderno_err_t quaderno_upload_file(quaderno_t *dev, const char *parent_folder_id,
                                                 const char *file_name, const char *ext_id,
                                                 const char *local_path,
                                                 char *doc_id_out, size_t doc_id_cap);

/**
 * Overwrite an existing document's PDF contents from a local regular file.
 *
 * @param dev             Non-NULL session handle.
 * @param doc_id          Non-NULL target document ID.
 * @param local_path      Non-NULL path to a readable local regular file.
 * @param target_revision Optional optimistic-concurrency revision guard, or NULL.
 * @param file_hash       Optional SHA/file hash guard, or NULL.
 * @param out             [out] Optional final upload acknowledgment (may be NULL).
 * @return QUADERNO_OK, QUADERNO_ERR_LOCKED (423), QUADERNO_ERR_STORAGE_FULL (507), or I/O/HTTP error.
 */
QUADERNO_API quaderno_err_t quaderno_replace_file(quaderno_t *dev, const char *doc_id,
                                                  const char *local_path,
                                                  const char *target_revision,
                                                  const char *file_hash,
                                                  quaderno_upload_result_t *out);

/**
 * Rename, move, and/or update ext_id on an existing document.
 *
 * @param dev              Non-NULL session handle.
 * @param doc_id           Non-NULL document ID.
 * @param file_name        Optional new filename, or NULL to leave unchanged.
 * @param parent_folder_id Optional destination folder ID, or NULL to leave unchanged.
 * @param ext_id           Optional new external ID (uses PUT /documents2 when non-NULL).
 */
QUADERNO_API quaderno_err_t quaderno_update_document(quaderno_t *dev, const char *doc_id,
                                                     const char *file_name,
                                                     const char *parent_folder_id,
                                                     const char *ext_id);

/**
 * Copy a document to a destination folder and filename via POST /documents/{doc_id}/copy.
 *
 * @param dev              Non-NULL session handle.
 * @param doc_id           Non-NULL source document ID.
 * @param parent_folder_id Non-NULL destination folder ID.
 * @param file_name        Non-NULL destination filename.
 * @param new_doc_id_out   [out] Optional buffer receiving the copied document_id (may be NULL).
 * @param new_doc_id_cap   Capacity of new_doc_id_out in bytes.
 */
QUADERNO_API quaderno_err_t quaderno_copy_document(quaderno_t *dev, const char *doc_id,
                                                   const char *parent_folder_id,
                                                   const char *file_name,
                                                   char *new_doc_id_out, size_t new_doc_id_cap);

/**
 * Delete a document via DELETE /documents/{doc_id}.
 *
 * @param dev             Non-NULL session handle.
 * @param doc_id          Non-NULL document ID.
 * @param target_revision Optional optimistic-concurrency revision guard, or NULL.
 * @return QUADERNO_OK, QUADERNO_ERR_NOT_FOUND (404), QUADERNO_ERR_LOCKED (423), or HTTP error.
 */
QUADERNO_API quaderno_err_t quaderno_delete_document(quaderno_t *dev, const char *doc_id,
                                                     const char *target_revision);

/**
 * Create a folder via POST /folders (or /folders2 when ext_id != NULL).
 *
 * @param dev              Non-NULL session handle.
 * @param parent_folder_id Non-NULL parent folder ID (e.g. "root").
 * @param folder_name      Non-NULL new folder name.
 * @param ext_id           Optional external ID, or NULL.
 * @param folder_id_out    [out] Optional buffer receiving the new folder_id (may be NULL).
 * @param folder_id_cap    Capacity of folder_id_out in bytes.
 */
QUADERNO_API quaderno_err_t quaderno_create_folder(quaderno_t *dev, const char *parent_folder_id,
                                                   const char *folder_name, const char *ext_id,
                                                   char *folder_id_out, size_t folder_id_cap);

/**
 * Rename, move, and/or update ext_id on a folder.
 *
 * @param dev              Non-NULL session handle.
 * @param folder_id        Non-NULL folder ID.
 * @param folder_name      Optional new folder name, or NULL.
 * @param parent_folder_id Optional destination parent folder ID, or NULL.
 * @param ext_id           Optional external ID (uses PUT /folders2 when non-NULL).
 */
QUADERNO_API quaderno_err_t quaderno_update_folder(quaderno_t *dev, const char *folder_id,
                                                   const char *folder_name,
                                                   const char *parent_folder_id,
                                                   const char *ext_id);

/**
 * Delete a folder via DELETE /folders/{folder_id}.
 *
 * @param dev       Non-NULL session handle.
 * @param folder_id Non-NULL folder ID.
 * @param force     Non-zero to send force_delete_flag="true" (recursive delete).
 */
QUADERNO_API quaderno_err_t quaderno_delete_folder(quaderno_t *dev, const char *folder_id,
                                                   int force);

/**
 * Stream the SVG/annotation overlay for a 1-based page via GET /documents/{doc_id}/annotations/{page}.
 *
 * @param dev       Non-NULL session handle.
 * @param doc_id    Non-NULL document ID.
 * @param page      1-based page number (must be > 0).
 * @param cb        Non-NULL write sink callback.
 * @param userdata  Opaque context passed to cb.
 * @param bytes_out [out] Optional total bytes delivered to cb (may be NULL).
 */
QUADERNO_API quaderno_err_t quaderno_download_annotation(quaderno_t *dev, const char *doc_id,
                                                         int page, quaderno_write_cb cb,
                                                         void *userdata, int64_t *bytes_out);

/**
 * Fetch custom JSON attributes for a document.
 *
 * @param dev      Non-NULL session handle.
 * @param doc_id   Non-NULL document ID.
 * @param json_out [out] Optional; receives heap-allocated JSON string (free via quaderno_free_mem).
 */
QUADERNO_API quaderno_err_t quaderno_get_attribute_json(quaderno_t *dev, const char *doc_id,
                                                        char **json_out);

/** Replace custom JSON attributes on a document via PUT /documents/{doc_id}/attribute. */
QUADERNO_API quaderno_err_t quaderno_set_attribute_json(quaderno_t *dev, const char *doc_id,
                                                        const char *json);

/** Delete custom attributes on a document via DELETE /documents/{doc_id}/attribute. */
QUADERNO_API quaderno_err_t quaderno_delete_attribute(quaderno_t *dev, const char *doc_id);

/* --- Viewer & note templates --------------------------------------------------- */

/**
 * Open a document on the QUADERNO screen.
 *
 * @param dev    Non-NULL session handle.
 * @param doc_id Non-NULL document ID.
 * @param page   1-based target page (uses /viewer/controls/open2), or <= 0 to reopen last page.
 */
QUADERNO_API quaderno_err_t quaderno_open(quaderno_t *dev, const char *doc_id, int page);

/**
 * Prompt the user on-screen with a confirmation dialog before opening a document.
 *
 * @param dev    Non-NULL session handle.
 * @param doc_id Non-NULL document ID.
 * @param page   1-based target page, or <= 0 for last page.
 * @param dialog Non-NULL confirmation dialog captions.
 */
QUADERNO_API quaderno_err_t quaderno_open_confirm(quaderno_t *dev, const char *doc_id, int page,
                                                  const quaderno_confirm_dialog_t *dialog);

/**
 * Switch the device viewer to the documents list/grid view.
 *
 * @param dev        Non-NULL session handle.
 * @param view_type  "list" or "grid" (NULL defaults to "list").
 * @param order_type Sort order (NULL defaults to "reading_date_desc").
 */
QUADERNO_API quaderno_err_t quaderno_show_documents_view(quaderno_t *dev, const char *view_type,
                                                         const char *order_type);

/**
 * Switch the device viewer to a specific folder view.
 *
 * @param dev        Non-NULL session handle.
 * @param folder_id  Non-NULL folder ID.
 * @param view_type  "list" or "grid" (NULL defaults to "list").
 * @param order_type Sort order (NULL defaults to "entry_name_asc").
 */
QUADERNO_API quaderno_err_t quaderno_show_folder_view(quaderno_t *dev, const char *folder_id,
                                                      const char *view_type,
                                                      const char *order_type);

/**
 * Query currently displayed viewer panes.
 *
 * @param dev Non-NULL session handle.
 * @param out [out] Non-NULL viewing state; caller frees via quaderno_viewing_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_current_viewing(quaderno_t *dev, quaderno_viewing_t *out);

/**
 * Fetch available annotation preset mark patterns (e.g. "star", "asterisk").
 *
 * @param dev       Non-NULL session handle.
 * @param marks_out [out] Non-NULL; receives heap-allocated string array
 *                        (free via quaderno_string_list_free(*marks_out, *count_out)).
 * @param count_out [out] Non-NULL; receives number of strings in *marks_out.
 */
QUADERNO_API quaderno_err_t quaderno_preset_marks(quaderno_t *dev, char ***marks_out,
                                                  size_t *count_out);

/**
 * List installed note templates.
 *
 * @param dev Non-NULL session handle.
 * @param out [out] Non-NULL list; caller frees via quaderno_template_list_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_list_templates(quaderno_t *dev,
                                                    quaderno_template_list_t *out);

/**
 * Fetch metadata for a single note template.
 *
 * @param dev         Non-NULL session handle.
 * @param template_id Non-NULL template ID.
 * @param out         [out] Non-NULL struct; caller frees via quaderno_template_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_get_template(quaderno_t *dev, const char *template_id,
                                                  quaderno_template_t *out);

/**
 * Register and upload a new note template PDF. Cleans up the placeholder if upload fails.
 *
 * @param dev             Non-NULL session handle.
 * @param template_name   Non-NULL display name for the template.
 * @param local_pdf_path  Non-NULL path to a readable local PDF file.
 * @param template_id_out [out] Optional buffer receiving the new note_template_id (may be NULL).
 * @param template_id_cap Capacity of template_id_out in bytes.
 */
QUADERNO_API quaderno_err_t quaderno_upload_template(quaderno_t *dev, const char *template_name,
                                                     const char *local_pdf_path,
                                                     char *template_id_out, size_t template_id_cap);

/** Rename an existing user-modifiable note template. */
QUADERNO_API quaderno_err_t quaderno_rename_template(quaderno_t *dev, const char *template_id,
                                                     const char *new_name);

/** Delete a user-modifiable note template. */
QUADERNO_API quaderno_err_t quaderno_delete_template(quaderno_t *dev, const char *template_id);

/* --- System status, settings, Wi-Fi, pen buttons & certs ----------------------- */

/** Query battery level, charging state, and pen battery status. */
QUADERNO_API quaderno_err_t quaderno_battery(quaderno_t *dev, quaderno_battery_t *out);

/** Query device storage capacity and available bytes. */
QUADERNO_API quaderno_err_t quaderno_storage(quaderno_t *dev, quaderno_storage_t *out);

/**
 * Query firmware version and model name.
 *
 * @param dev       Non-NULL session handle.
 * @param ver_out   [out] Optional buffer for firmware version string (may be NULL).
 * @param ver_cap   Capacity of ver_out in bytes.
 * @param model_out [out] Optional buffer for model name string (may be NULL).
 * @param model_cap Capacity of model_out in bytes.
 */
QUADERNO_API quaderno_err_t quaderno_firmware_version(quaderno_t *dev, char *ver_out,
                                                      size_t ver_cap, char *model_out,
                                                      size_t model_cap);

/** Query the device Wi-Fi MAC address into out (out_cap > 0). */
QUADERNO_API quaderno_err_t quaderno_mac_address(quaderno_t *dev, char *out, size_t out_cap);

/** Fetch raw JSON from GET /system/status/document_process (free *json_out via quaderno_free_mem). */
QUADERNO_API quaderno_err_t quaderno_document_process_json(quaderno_t *dev, char **json_out);

/** Abort an in-progress document job (content_id may be NULL to abort any active job). */
QUADERNO_API quaderno_err_t quaderno_abort_document_process(quaderno_t *dev,
                                                            const char *content_id);

/**
 * Fetch all device settings as raw JSON.
 *
 * @param dev      Non-NULL session handle.
 * @param version  1 = /system/configs, 2 = /system/configs2, anything else = /system/configs3.
 * @param json_out [out] Optional; receives heap-allocated JSON (free via quaderno_free_mem).
 */
QUADERNO_API quaderno_err_t quaderno_get_configs_json(quaderno_t *dev, int version,
                                                      char **json_out);

/**
 * Fetch a single config value by key (automatically maps wire keys for "use_mode" and
 * "annotations_permission").
 *
 * @param dev     Non-NULL session handle.
 * @param key     Non-NULL config key (e.g. "owner", "use_mode", "sleep_time").
 * @param out     [out] Non-NULL destination buffer.
 * @param out_cap Capacity of out in bytes (> 0).
 */
QUADERNO_API quaderno_err_t quaderno_get_config(quaderno_t *dev, const char *key,
                                                char *out, size_t out_cap);

/** Set a single config value via PUT /system/configs/{key}. */
QUADERNO_API quaderno_err_t quaderno_set_config(quaderno_t *dev, const char *key,
                                                const char *value);

/** Set device clock using an ISO-8601 UTC timestamp (e.g. "2026-11-27T12:00:00Z"). */
QUADERNO_API quaderno_err_t quaderno_set_time(quaderno_t *dev, const char *iso8601_utc);

/** Query current Wi-Fi association state (SSID is Base64-decoded automatically). */
QUADERNO_API quaderno_err_t quaderno_wifi_state(quaderno_t *dev, quaderno_wifi_ap_t *out);

/**
 * Trigger a Wi-Fi scan and return visible access points.
 *
 * @param dev Non-NULL session handle.
 * @param out [out] Non-NULL list; caller frees via quaderno_wifi_ap_list_free(out).
 */
QUADERNO_API quaderno_err_t quaderno_wifi_scan(quaderno_t *dev, quaderno_wifi_ap_list_t *out);

/** Fetch saved Wi-Fi profiles as raw JSON (free *json_out via quaderno_free_mem). */
QUADERNO_API quaderno_err_t quaderno_wifi_list_json(quaderno_t *dev, char **json_out);

/** Register a Wi-Fi network profile (request body is securely zeroized after send). */
QUADERNO_API quaderno_err_t quaderno_wifi_add(quaderno_t *dev, const quaderno_wifi_config_t *cfg);

/** Delete a saved Wi-Fi profile identified by (ssid, security). */
QUADERNO_API quaderno_err_t quaderno_wifi_delete(quaderno_t *dev, const char *ssid,
                                                 const char *security);

/**
 * Query stylus button assignments and/or available choices as raw JSON.
 *
 * @param dev            Non-NULL session handle.
 * @param assigning_only Non-zero to pass assigning_only=true.
 * @param choices_only   Non-zero to pass choices_only=true.
 * @param json_out       [out] Optional; receives heap-allocated JSON (free via quaderno_free_mem).
 */
QUADERNO_API quaderno_err_t quaderno_pen_buttons_json(quaderno_t *dev, int assigning_only,
                                                      int choices_only, char **json_out);

/** Update stylus button assignments via PUT /system/configs/pen_buttons_function. */
QUADERNO_API quaderno_err_t quaderno_set_pen_buttons_json(quaderno_t *dev, const char *json);

/**
 * List installed CA or client certificates as raw JSON.
 *
 * @param dev          Non-NULL session handle.
 * @param client_certs 0 = CA certs (/certificates/ca), non-zero = client certs (/certificates/client).
 * @param json_out     [out] Optional; receives heap-allocated JSON (free via quaderno_free_mem).
 */
QUADERNO_API quaderno_err_t quaderno_certs_json(quaderno_t *dev, int client_certs,
                                                char **json_out);

/** Install a CA certificate from raw DER/PEM bytes (Base64-encoded automatically). */
QUADERNO_API quaderno_err_t quaderno_install_ca_cert(quaderno_t *dev, const char *name,
                                                     const char *filename,
                                                     const uint8_t *data, size_t len);

/** Install a PKCS#12 client certificate (password may be NULL; JSON body is zeroized after send). */
QUADERNO_API quaderno_err_t quaderno_install_client_cert(quaderno_t *dev, const char *name,
                                                         const char *filename,
                                                         const uint8_t *data, size_t len,
                                                         const char *password);

/** Remove all installed CA and client certificates from the device. */
QUADERNO_API quaderno_err_t quaderno_clear_certs(quaderno_t *dev);

/* --- Controls, screenshots, diagnostics, firmware & misc ----------------------- */

/**
 * Capture a device screenshot and stream image bytes into cb.
 *
 * @param dev       Non-NULL session handle.
 * @param fmt       "jpeg"/"jpg" for JPEG (/screen_shot2), or "png"/NULL for PNG (/screen_shot).
 * @param cb        Non-NULL write sink callback.
 * @param userdata  Opaque context passed to cb.
 * @param bytes_out [out] Optional total bytes delivered to cb (may be NULL).
 */
QUADERNO_API quaderno_err_t quaderno_screenshot(quaderno_t *dev, const char *fmt,
                                                quaderno_write_cb cb, void *userdata,
                                                int64_t *bytes_out);

/** Stream the device diagnostic log archive from GET /system/controls/pastlog into cb. */
QUADERNO_API quaderno_err_t quaderno_download_pastlog(quaderno_t *dev, quaderno_write_cb cb,
                                                      void *userdata, int64_t *bytes_out);

QUADERNO_API quaderno_err_t quaderno_sleep(quaderno_t *dev);           /**< Put device into sleep mode. */
QUADERNO_API quaderno_err_t quaderno_wake(quaderno_t *dev);            /**< Wake device from sleep. */
QUADERNO_API quaderno_err_t quaderno_reboot(quaderno_t *dev);          /**< Reboot the device. */
QUADERNO_API quaderno_err_t quaderno_shutdown(quaderno_t *dev);        /**< Power off the device. */
QUADERNO_API quaderno_err_t quaderno_reset_configs(quaderno_t *dev);   /**< Reset device settings to defaults. */
QUADERNO_API quaderno_err_t quaderno_clear_documents(quaderno_t *dev); /**< Erase all documents on device. */

/**
 * Display a status indication dialog on the QUADERNO screen.
 *
 * @param dev            Non-NULL session handle.
 * @param dialog         Non-NULL dialog title, message, and button caption.
 * @param show_animation Non-zero to show progress animation.
 * @param id_out         [out] Optional buffer receiving the indication ID for update/dismiss.
 * @param id_cap         Capacity of id_out in bytes.
 */
QUADERNO_API quaderno_err_t quaderno_indicate(quaderno_t *dev, const quaderno_dialog_t *dialog,
                                              int show_animation, char *id_out, size_t id_cap);

/** Update an active indication dialog identified by indication_id. */
QUADERNO_API quaderno_err_t quaderno_update_indication(quaderno_t *dev, const char *indication_id,
                                                       const quaderno_dialog_t *dialog,
                                                       int show_animation);

/** Dismiss an active indication dialog identified by indication_id. */
QUADERNO_API quaderno_err_t quaderno_dismiss_indication(quaderno_t *dev,
                                                        const char *indication_id);

/** Check battery and uploaded image readiness before starting a firmware update. */
QUADERNO_API quaderno_err_t quaderno_firmware_precheck(quaderno_t *dev,
                                                       quaderno_firmware_precheck_t *out);

/** Upload a firmware update package (.pkg) from local_path in 8 MiB chunks. */
QUADERNO_API quaderno_err_t quaderno_upload_firmware(quaderno_t *dev, const char *pkg_path,
                                                     quaderno_upload_result_t *out);

/** Trigger installation of an uploaded firmware package. */
QUADERNO_API quaderno_err_t quaderno_start_firmware_update(quaderno_t *dev);

/** Notify the device of an external login result (success != 0 -> "success", else "failure"). */
QUADERNO_API quaderno_err_t quaderno_notify_login_result(quaderno_t *dev, int success);

/** Notify the device of an external logout result (success != 0 -> "success", else "failure"). */
QUADERNO_API quaderno_err_t quaderno_notify_logout_result(quaderno_t *dev, int success);

/** Send a /notify/force_assigned notification payload with the given value string. */
QUADERNO_API quaderno_err_t quaderno_notify_force_assigned(quaderno_t *dev, const char *value);

/** Install a signed custom application package (<= 64 MiB regular file) onto the device. */
QUADERNO_API quaderno_err_t quaderno_install_custom_app(quaderno_t *dev, const char *pkg_path,
                                                        const char *application_id,
                                                        const char *signature,
                                                        const char *encrypted_key_crypto,
                                                        const char *iv);

/**
 * Low-level escape hatch: issue an arbitrary authenticated JSON HTTP request.
 *
 * @param dev       Non-NULL session handle.
 * @param method    Non-NULL HTTP verb (must not contain CR or LF).
 * @param path      Non-NULL request path starting with '/' (must not contain CR or LF).
 * @param json_body Optional JSON request body string, or NULL.
 * @param json_out  [out] Optional; receives heap-allocated response body (free via quaderno_free_mem).
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG (e.g. CRLF injection), or HTTP/transport error.
 */
QUADERNO_API quaderno_err_t quaderno_request_json(quaderno_t *dev, const char *method,
                                                  const char *path, const char *json_body,
                                                  char **json_out);

/* --- String & safety helpers --------------------------------------------------- */

/**
 * Decode a canonical Base64 UTF-8 Wi-Fi SSID returned by the device API.
 * Copies raw unchanged if it is plain text, invalid Base64, or contains control chars.
 *
 * @param raw     Non-NULL raw SSID string.
 * @param out     [out] Non-NULL destination buffer.
 * @param out_cap Capacity of out in bytes (> 0).
 * @return 0 on success, -1 on invalid arguments.
 */
QUADERNO_API int quaderno_decode_ssid(const char *raw, char *out, size_t out_cap);

/**
 * Check whether name is a safe single local filename/folder component (path-traversal guard).
 * Rejects empty strings, ".", "..", '/', '\\', NUL, and (on Windows) ':', trailing space/dot,
 * and reserved DOS device names.
 *
 * @param name Candidate filename (may be NULL).
 * @return 1 if safe, 0 otherwise.
 */
QUADERNO_API int quaderno_safe_local_name(const char *name);

/**
 * Escape C0/C1 control characters (including ANSI ESC and UTF-8 C1 sequences) to `\xNN`,
 * preserving `\n` and `\t` for safe terminal printing.
 *
 * @param text    Non-NULL input string.
 * @param out     [out] Non-NULL destination buffer.
 * @param out_cap Capacity of out in bytes (> 0).
 * @return 0 on success, -1 on invalid arguments.
 */
QUADERNO_API int quaderno_sanitize_terminal(const char *text, char *out, size_t out_cap);

/* --- Memory cleanup helpers (all NULL-safe and zero-resetting) ----------------- */

QUADERNO_API void quaderno_entry_free(quaderno_entry_t *e);
QUADERNO_API void quaderno_entry_list_free(quaderno_entry_list_t *list);
QUADERNO_API void quaderno_viewing_free(quaderno_viewing_t *v);
QUADERNO_API void quaderno_template_free(quaderno_template_t *t);
QUADERNO_API void quaderno_template_list_free(quaderno_template_list_t *list);
QUADERNO_API void quaderno_wifi_ap_list_free(quaderno_wifi_ap_list_t *list);
QUADERNO_API void quaderno_string_list_free(char **items, size_t count);
QUADERNO_API void quaderno_free_mem(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* QUADERNO_H */
