/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * internal.h — Low-level private primitives shared across libquaderno modules.
 *
 * Notice what is intentionally NOT here:
 *   - struct quaderno_session (private to src/core/client.c via session_internal.h)
 *   - HTTP wire framing details (src/core/http_internal.h)
 *   - USB enumeration internals (src/platform/usb_internal.h)
 *   - mDNS browse state (src/transport/mdns_internal.h)
 */

#ifndef QUADERNO_INTERNAL_H
#define QUADERNO_INTERNAL_H

#include "quaderno.h"
#include "quaderno_transport.h"

#include <stddef.h>
#include <stdint.h>

/* --- Dynamic byte/string buffer with sticky OOM error ------------------------- */

typedef struct qbuf {
    char  *data;
    size_t len;
    size_t cap;
    int    err; /**< Sticky non-zero flag set on allocation/overflow failure. */
} qbuf_t;

/**
 * Zero-initialize a dynamic byte buffer.
 *
 * @param[out] b Buffer struct to initialize.
 */
void qbuf_init(qbuf_t *b);

/**
 * Free heap storage owned by b and reset its fields.
 *
 * @param b Buffer struct to release (safe when NULL).
 */
void qbuf_free(qbuf_t *b);

/**
 * Ensure b has capacity for at least extra additional bytes plus a NUL terminator.
 *
 * @param[in,out] b     Target buffer (sets b->err = 1 on allocation/overflow failure).
 * @param         extra Minimum additional bytes needed.
 * @return 0 on success, or -1 on allocation/overflow error.
 */
int qbuf_reserve(qbuf_t *b, size_t extra);

/**
 * Append n raw bytes from src to b, maintaining a trailing NUL byte.
 *
 * @param[in,out] b   Target buffer.
 * @param         src Source bytes (may be NULL when n == 0).
 * @param         n   Number of bytes to append.
 * @return 0 on success, or -1 on allocation/overflow error (b->err becomes 1).
 */
int qbuf_append(qbuf_t *b, const void *src, size_t n);

/**
 * Append a NUL-terminated string s to b.
 *
 * @param[in,out] b Target buffer.
 * @param         s NUL-terminated string to append (ignored if NULL).
 * @return 0 on success, or -1 on allocation/overflow error.
 */
int qbuf_append_str(qbuf_t *b, const char *s);

/**
 * Format and append a printf-style string to b.
 *
 * @param[in,out] b   Target buffer.
 * @param         fmt printf format string.
 * @return 0 on success, or -1 on format/allocation error.
 */
int qbuf_append_fmt(qbuf_t *b, const char *fmt, ...);

/**
 * Append s as a double-quoted, RFC 8259 escaped JSON string literal.
 *
 * @param[in,out] b Target buffer.
 * @param         s NUL-terminated string to escape (NULL appends `""`).
 * @return 0 on success, or -1 on allocation/overflow error.
 */
int qbuf_append_json_str(qbuf_t *b, const char *s);

/**
 * Append s with RFC 3986 percent-encoding suitable for URL path/query segments.
 *
 * @param[in,out] b Target buffer.
 * @param         s NUL-terminated string to encode (ignored if NULL).
 * @return 0 on success, or -1 on allocation/overflow error.
 */
int qbuf_append_url_enc(qbuf_t *b, const char *s);

/**
 * Check whether buffer b holds valid data without a sticky allocation error.
 *
 * @param b Buffer to test (may be NULL).
 * @return 1 if b is non-NULL, has b->err == 0, and has non-NULL data; 0 otherwise.
 */
static inline int qbuf_ok(const qbuf_t *b) {
    return b != NULL && !b->err && b->data != NULL;
}

/**
 * Duplicate a NUL-terminated string onto the heap.
 *
 * @param s String to copy (may be NULL).
 * @return Newly allocated copy (free with free()), or NULL on NULL input or OOM.
 */
char *q_strdup(const char *s);

/**
 * Copy up to cap - 1 bytes of src into dst and always NUL-terminate when cap > 0.
 *
 * @param[out] dst Destination buffer.
 * @param      src Source string (treated as "" if NULL).
 * @param      cap Destination buffer capacity in bytes.
 */
void q_strlcpy(char *dst, const char *src, size_t cap);

/**
 * Copy src into dst without truncation, failing if dst is too small.
 *
 * @param      src Source string (treated as "" if NULL).
 * @param[out] dst Destination buffer.
 * @param      cap Destination buffer capacity in bytes.
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, or QUADERNO_ERR_BUFFER_TOO_SMALL.
 */
quaderno_err_t q_copy_cstr(const char *src, char *dst, size_t cap);

/* --- JSON DOM (backed by yyjson) ---------------------------------------------- */

typedef struct qjson_doc qjson_doc_t;
typedef struct qjson_val qjson_val_t;

typedef struct qjson_arr_iter {
    size_t             idx;
    size_t             max;
    const qjson_val_t *cur;
} qjson_arr_iter_t;

/**
 * Parse a JSON byte buffer into an immutable DOM document.
 *
 * @param src JSON UTF-8 bytes.
 * @param len Byte length of src.
 * @return Newly allocated document handle (free with qjson_free()), or NULL on parse/OOM error.
 */
qjson_doc_t *qjson_parse(const char *src, size_t len);

/**
 * Free a parsed JSON document and all values belonging to it.
 *
 * @param doc Document handle to release (safe when NULL).
 */
void qjson_free(qjson_doc_t *doc);

/**
 * Return the root value of a parsed JSON document.
 *
 * @param doc Document handle (may be NULL).
 * @return Root JSON value pointer, or NULL if doc is NULL.
 */
const qjson_val_t *qjson_root(const qjson_doc_t *doc);

/**
 * Test whether a JSON value is an object.
 *
 * @param v JSON value (may be NULL).
 * @return 1 if v is a JSON object, 0 otherwise.
 */
int qjson_is_obj(const qjson_val_t *v);

/**
 * Test whether a JSON value is an array.
 *
 * @param v JSON value (may be NULL).
 * @return 1 if v is a JSON array, 0 otherwise.
 */
int qjson_is_arr(const qjson_val_t *v);

/**
 * Return the element count of a JSON array.
 *
 * @param arr JSON array value (may be NULL).
 * @return Number of elements, or 0 if arr is NULL or not an array.
 */
size_t qjson_arr_len(const qjson_val_t *arr);

/**
 * Initialize a linear-time forward iterator over a JSON array.
 *
 * @param      arr JSON array value (may be NULL).
 * @param[out] it  Iterator state to initialize.
 */
void qjson_arr_iter_init(const qjson_val_t *arr, qjson_arr_iter_t *it);

/**
 * Advance a JSON array iterator and return the next element.
 *
 * @param[in,out] it Iterator initialized by qjson_arr_iter_init().
 * @return Next element pointer, or NULL when iteration completes.
 */
const qjson_val_t *qjson_arr_iter_next(qjson_arr_iter_t *it);

/**
 * Look up a member by key inside a JSON object.
 *
 * @param obj JSON object value (may be NULL).
 * @param key Member name (may be NULL).
 * @return Member value pointer, or NULL if absent or obj is not an object.
 */
const qjson_val_t *qjson_get(const qjson_val_t *obj, const char *key);

/**
 * Extract a string member from a JSON object.
 *
 * @param obj JSON object value (may be NULL).
 * @param key Member name.
 * @return Borrowed NUL-terminated string, or NULL if absent or not a string.
 */
const char *qjson_str(const qjson_val_t *obj, const char *key);

/**
 * Extract a string member from a JSON object into *out when present.
 *
 * @param      obj JSON object value (may be NULL).
 * @param      key Member name.
 * @param[out] out Receives borrowed NUL-terminated string when present.
 * @return 1 if key exists as a string, 0 otherwise.
 */
int qjson_opt_str(const qjson_val_t *obj, const char *key, const char **out);

/**
 * Extract a 64-bit integer member (also accepting decimal numeric strings) from a JSON object.
 *
 * @param      obj JSON object value (may be NULL).
 * @param      key Member name.
 * @param[out] out Receives parsed int64_t on success.
 * @return 1 if key was parsed as an integer, 0 otherwise.
 */
int qjson_int64(const qjson_val_t *obj, const char *key, int64_t *out);

/* --- Error helpers ------------------------------------------------------------ */

/**
 * Zero-reset a quaderno_error_t struct to QUADERNO_OK.
 *
 * @param[out] e Error struct to clear (safe when NULL).
 */
void q_err_clear(quaderno_error_t *e);

/**
 * Populate a quaderno_error_t with code, HTTP status, firmware code, and formatted message.
 *
 * @param[out] e           Optional error struct to fill (may be NULL).
 * @param      code        Negative quaderno_err_t code to record and return.
 * @param      http_status HTTP status code (0 if not applicable).
 * @param      device_code Optional firmware error code string (may be NULL).
 * @param      fmt         printf-style format string for e->message.
 * @return The code parameter unchanged.
 */
quaderno_err_t q_err_set(quaderno_error_t *e, quaderno_err_t code, int http_status,
                         const char *device_code, const char *fmt, ...);

/* --- Crypto (src/core/crypto.c) ----------------------------------------------- */

/**
 * Generate a fresh 2048-bit RSA keypair encoded as PEM strings.
 *
 * @param[out] priv_pem_out Receives heap-allocated private key PEM (wipe via q_free_secret_str()).
 * @param[out] pub_pem_out  Receives heap-allocated public key PEM (free with free()).
 * @return 0 on success, or -1 on OpenSSL/allocation error.
 */
int q_crypto_generate_keypair(char **priv_pem_out, char **pub_pem_out);

/**
 * Compute an RSASSA-PKCS1-v1_5 SHA-256 signature over data using a PEM private key.
 *
 * @param      priv_pem    PEM-encoded RSA private key.
 * @param      data        Input bytes to sign.
 * @param      data_len    Length of data in bytes.
 * @param[out] sig_out     Receives heap-allocated signature bytes (free with free()).
 * @param[out] sig_len_out Receives byte length of *sig_out.
 * @return 0 on success, or -1 on OpenSSL/invalid-key/allocation error.
 */
int q_crypto_rsa_sign_sha256(const char *priv_pem, const uint8_t *data, size_t data_len,
                             uint8_t **sig_out, size_t *sig_len_out);

/**
 * Perform the QUADERNO 2048-bit MODP Diffie-Hellman key exchange for PIN pairing.
 *
 * @param      peer_yb  Peer public value bytes from `/register/information`.
 * @param      peer_len Byte length of peer_yb.
 * @param[out] ya_out   Receives our 257-byte public value (leading sign/zero byte + 256 bytes).
 * @param[out] zz_out   Receives the 256-byte shared secret (caller must cleanse after use).
 * @return 0 on success, or -1 on invalid peer value or OpenSSL error.
 */
int q_crypto_dh_exchange(const uint8_t *peer_yb, size_t peer_len,
                         uint8_t ya_out[257], uint8_t zz_out[256]);

/**
 * Derive key material using PBKDF2-HMAC-SHA256.
 *
 * @param      pass       Password/secret input bytes.
 * @param      pass_len   Length of pass in bytes.
 * @param      salt       Salt bytes.
 * @param      salt_len   Length of salt in bytes.
 * @param      iterations Iteration count (> 0).
 * @param[out] out        Destination buffer for derived key bytes.
 * @param      out_len    Number of derived bytes requested.
 * @return 0 on success, or -1 on OpenSSL error.
 */
int q_crypto_pbkdf2_sha256(const uint8_t *pass, size_t pass_len,
                           const uint8_t *salt, size_t salt_len,
                           int iterations, uint8_t *out, size_t out_len);

/**
 * Compute a 32-byte HMAC-SHA256 authentication tag.
 *
 * @param      key      HMAC key bytes.
 * @param      key_len  Length of key in bytes.
 * @param      data     Input message bytes.
 * @param      data_len Length of data in bytes.
 * @param[out] out      32-byte destination buffer receiving the HMAC digest.
 * @return 0 on success, or -1 on OpenSSL error.
 */
int q_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len, uint8_t out[32]);

/**
 * Compare two n-byte buffers in constant time.
 *
 * @param a First buffer.
 * @param b Second buffer.
 * @param n Number of bytes to compare.
 * @return 1 if equal, 0 otherwise.
 */
int q_crypto_memeq(const void *a, const void *b, size_t n);

/**
 * Securely zero n bytes of memory without dead-store elimination.
 *
 * @param ptr Buffer to cleanse (safe when NULL or n == 0).
 * @param n   Number of bytes to overwrite.
 */
void q_cleanse(void *ptr, size_t n);

/**
 * Securely cleanse a heap-allocated NUL-terminated secret string and free it.
 *
 * @param s Secret string to wipe and free (safe when NULL).
 */
void q_free_secret_str(char *s);

/**
 * Securely cleanse an n-byte heap-allocated secret buffer and free it.
 *
 * @param p Secret buffer to wipe and free (safe when NULL).
 * @param n Byte length to cleanse.
 */
void q_free_secret_buf(void *p, size_t n);

/**
 * Encrypt and authenticate a pairing payload using AES-128 Key Wrap + HMAC-SHA256.
 *
 * @param      plain     Plaintext bytes to wrap.
 * @param      plain_len Byte length of plain.
 * @param      auth_key  32-byte HMAC-SHA256 authentication key.
 * @param      kw_key    16-byte AES-128 Key Wrap key.
 * @param[out] out       Receives heap-allocated wrapped blob (free with free()).
 * @param[out] out_len   Receives byte length of *out.
 * @return 0 on success, or -1 on crypto/allocation error.
 */
int q_crypto_wrap(const uint8_t *plain, size_t plain_len,
                  const uint8_t auth_key[32], const uint8_t kw_key[16],
                  uint8_t **out, size_t *out_len);

/**
 * Verify HMAC-SHA256 and decrypt a pairing payload wrapped with AES-128 Key Wrap.
 *
 * @param      wrapped       Wrapped ciphertext+MAC blob.
 * @param      wrapped_len   Byte length of wrapped.
 * @param      auth_key      32-byte HMAC-SHA256 authentication key.
 * @param      kw_key        16-byte AES-128 Key Wrap key.
 * @param[out] plain_out     Receives heap-allocated plaintext (wipe via q_free_secret_buf()).
 * @param[out] plain_len_out Receives byte length of *plain_out.
 * @return 0 on success, or -1 on MAC mismatch, decrypt error, or OOM.
 */
int q_crypto_unwrap(const uint8_t *wrapped, size_t wrapped_len,
                    const uint8_t auth_key[32], const uint8_t kw_key[16],
                    uint8_t **plain_out, size_t *plain_len_out);

/**
 * Fill buf with n cryptographically secure random bytes.
 *
 * @param[out] buf Destination buffer.
 * @param      n   Number of random bytes requested.
 * @return 0 on success, or -1 if the CSPRNG fails.
 */
int q_crypto_rand_bytes(uint8_t *buf, size_t n);

/**
 * Generate a random RFC 4122 version-4 UUID string ("xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx").
 *
 * @param[out] out 37-byte destination buffer receiving the NUL-terminated UUID4.
 * @return 0 on success, or -1 on CSPRNG failure.
 */
int q_crypto_uuid4(char out[37]);

/**
 * Encode binary bytes into a standard Base64 NUL-terminated string (without line breaks).
 *
 * @param data Input bytes.
 * @param len  Byte length of data.
 * @return Heap-allocated Base64 string (free with free()), or NULL on OOM/overflow.
 */
char *q_base64_encode(const uint8_t *data, size_t len);

/**
 * Decode a Base64 string (ignoring ASCII whitespace) into newly allocated bytes.
 *
 * @param      b64     NUL-terminated Base64 input string.
 * @param[out] out     Receives heap-allocated decoded bytes (free with free()).
 * @param[out] out_len Receives decoded byte count.
 * @return 0 on success, or -1 on malformed Base64 or OOM.
 */
int q_base64_decode(const char *b64, uint8_t **out, size_t *out_len);

/**
 * Parse an X.509 certificate in DER or PEM format and re-encode it to canonical DER.
 *
 * @param      in          Input DER or PEM certificate bytes.
 * @param      in_len      Byte length of in.
 * @param[out] der_out     Receives heap-allocated canonical X.509 DER bytes (free with free()).
 * @param[out] der_len_out Receives byte length of *der_out.
 * @return 0 on success, or -1 if the input is not a valid X.509 certificate or on OOM.
 */
int q_cert_to_der(const uint8_t *in, size_t in_len, uint8_t **der_out, size_t *der_len_out);

/* --- Timing & safety limits (milliseconds / counts) --------------------------- */

#define Q_SESSION_DEFAULT_TIMEOUT_MS    60000 /* Default socket/request timeout */
#define Q_PAIR_HTTP_TIMEOUT_MS         150000 /* Interactive PIN pairing POST budget */
#define Q_PAIR_CLEANUP_TIMEOUT_MS       10000 /* /register/cleanup & /register/information budget */
#define Q_USB_SWITCH_TIMEOUT_MS         15000 /* CDC-ACM -> CDC-ECM/RNDIS switch & bring-up budget */
#define Q_USB_WAKE_TIMEOUT_MS            5000 /* Link-ready budget when already in PID 0x1657 */
#define Q_USB_SWITCH_RESEND_MS           3000 /* Interval between serial mode-switch retries */
#define Q_USB_PROBE_TIMEOUT_MS           1500 /* Per-attempt TCP probe timeout on port 8443 */
#define Q_USB_POLL_INTERVAL_MS            500 /* Poll sleep interval while waiting on USB link */
#define Q_MDNS_DISCOVER_TIMEOUT_MS       5000 /* Default Wi-Fi mDNS discovery budget */
#define Q_MDNS_FAST_PATH_TIMEOUT_MS      2000 /* Bonjour/Avahi cache fast-path cap */
#define Q_MDNS_PROBE_TIMEOUT_MS          2000 /* Chosen Wi-Fi device :8443 reachability probe */
#define Q_WIFI_PROBE_TIMEOUT_MS          1000 /* Cached Wi-Fi IP TLS/TCP reachability probe */
#define Q_WIFI_SERIAL_TIMEOUT_MS         1500 /* Cached Wi-Fi HTTP :8080 serial fetch timeout */
#define Q_TCP_PROBE_DEFAULT_TIMEOUT_MS   1500 /* Default q_probe_tcp() timeout */
#define Q_TLS_PROBE_DEFAULT_TIMEOUT_MS   2000 /* Default q_probe_tls_pin() timeout */
#define Q_API_MAX_PAGES                  1000u /* Hard upper bound on pagination iterations */
#define Q_API_MAX_ENTRIES              100000u /* Hard upper bound on entries accumulated */

typedef enum q_discover_detail {
    Q_DISC_DETAIL_NONE            = 0,
    Q_DISC_DETAIL_SERIAL_MISMATCH = 1,
    Q_DISC_DETAIL_AMBIGUOUS       = 2
} q_discover_detail_t;

/**
 * Compute the wait budget in milliseconds for a USB device to answer on TCP port 8443.
 *
 * @param switched   Non-zero if the device was just switched from CDC-ACM serial mode.
 * @param timeout_ms Caller timeout override in ms (<= 0 uses built-in defaults).
 * @return Wait budget in milliseconds.
 */
static inline int q_usb_answer_budget_ms(int switched, int timeout_ms) {
    if (switched) return timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    return (timeout_ms > 0 && timeout_ms < Q_USB_WAKE_TIMEOUT_MS)
        ? timeout_ms
        : Q_USB_WAKE_TIMEOUT_MS;
}

/**
 * Perform one-time thread-safe Winsock2 initialization (no-op on POSIX platforms).
 */
void q_ensure_winsock(void);

/**
 * Probe whether a TCP connection to addr:port can be established within timeout_ms.
 *
 * @param addr       Target IPv4/IPv6 literal (with optional brackets or `%iface` scope).
 * @param port       Target TCP port.
 * @param timeout_ms Connect timeout in milliseconds (<= 0 uses Q_TCP_PROBE_DEFAULT_TIMEOUT_MS).
 * @return 1 if reachable, 0 otherwise.
 */
int q_probe_tcp(const char *addr, uint16_t port, int timeout_ms);

/**
 * Perform a TLS 1.2+ handshake to addr:8443 and verify the peer leaf certificate pin.
 *
 * @param addr       Target host/IP address.
 * @param pinned_der Expected peer leaf X.509 certificate in canonical DER format.
 * @param pinned_len Byte length of pinned_der (> 0).
 * @param timeout_ms Handshake timeout in milliseconds (<= 0 uses Q_TLS_PROBE_DEFAULT_TIMEOUT_MS).
 * @return 1 if the TLS handshake succeeds and the leaf cert matches pinned_der; 0 otherwise.
 */
int q_probe_tls_pin(const char *addr, const uint8_t *pinned_der, size_t pinned_len, int timeout_ms);

/**
 * Query the structured failure detail from the last built-in USB discovery attempt.
 *
 * @param d USB discovery backend instance (safe when NULL).
 * @return Last q_discover_detail_t recorded by d.
 */
q_discover_detail_t q_usb_last_detail(const quaderno_discovery_t *d);

/**
 * Query the structured failure detail from the last built-in mDNS discovery attempt.
 *
 * @param d mDNS discovery backend instance (safe when NULL).
 * @return Last q_discover_detail_t recorded by d.
 */
q_discover_detail_t q_mdns_last_detail(const quaderno_discovery_t *d);

/**
 * Fetch the device serial number from plaintext HTTP `/register/information` on addr:port.
 *
 * @param      addr       Target device IP address.
 * @param      port       HTTP registration port (typically 8080).
 * @param      timeout_ms Request timeout in milliseconds.
 * @param[out] serial_out Destination buffer receiving the NUL-terminated serial string.
 * @param      serial_cap Capacity of serial_out in bytes.
 * @return 0 on success, or -1 on network, HTTP, JSON, or buffer failure.
 */
int q_mdns_fetch_serial(const char *addr, uint16_t port, int timeout_ms,
                        char *serial_out, size_t serial_cap);

/**
 * Discover a Wi-Fi QUADERNO device via Bonjour/Avahi and UDP mDNS with optional serial and TLS pin checks.
 *
 * @param      serial_hint Optional device serial filter (may be NULL).
 * @param      pinned_der  Optional X.509 DER certificate for TLS 1.2 pin check on :8443 (may be NULL).
 * @param      pinned_len  Byte length of pinned_der.
 * @param[out] addr_out    Destination buffer receiving the discovered IP address.
 * @param      addr_cap    Capacity of addr_out in bytes.
 * @param      timeout_ms  Discovery timeout in milliseconds (<= 0 uses Q_MDNS_DISCOVER_TIMEOUT_MS).
 * @param[out] err_out     Optional diagnostic error message buffer (may be NULL).
 * @param      err_cap     Capacity of err_out in bytes.
 * @param[out] detail_out  Optional structured failure detail (may be NULL).
 * @return QUADERNO_OK on success, or QUADERNO_ERR_DEVICE_NOT_FOUND / QUADERNO_ERR_UNREACHABLE / QUADERNO_ERR_BUFFER_TOO_SMALL.
 */
quaderno_err_t q_mdns_discover_ex(const char *serial_hint,
                                  const uint8_t *pinned_der, size_t pinned_len,
                                  char *addr_out, size_t addr_cap, int timeout_ms,
                                  char *err_out, size_t err_cap,
                                  q_discover_detail_t *detail_out);

/**
 * Decode a DNS wire-format domain name (with RFC 1035 compression pointer loop protection).
 *
 * @param      pkt     Raw DNS packet bytes.
 * @param      len     Total byte length of pkt.
 * @param      offset  Starting byte offset of the encoded name inside pkt.
 * @param[out] out     Destination buffer receiving the dotted domain name.
 * @param      out_cap Capacity of out in bytes.
 * @param[out] end_out Optional offset immediately following the wire name in pkt (may be NULL).
 * @return 0 on success, or -1 on truncated packet, invalid label, or compression loop.
 */
int q_mdns_read_name(const uint8_t *pkt, size_t len, size_t offset,
                     char *out, size_t out_cap, size_t *end_out);

/* --- Credentials & platform helpers ------------------------------------------- */

typedef struct q_creds {
    char    *client_id;
    char    *private_key_pem;
    uint8_t *pinned_cert_der;
    size_t   pinned_cert_len;
    char    *serial;
} q_creds_t;

/**
 * Securely wipe private key material, free all buffers in c, and zero-reset the struct.
 *
 * @param c Credentials struct to release (safe when NULL).
 */
void q_creds_free(q_creds_t *c);

/**
 * Load client_id, private key, certificate pin, and optional serial from credentials directory dir.
 *
 * @param      dir Credentials directory path.
 * @param[out] out Populated credentials struct on success (release with q_creds_free()).
 * @param[out] err Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK, QUADERNO_ERR_NOT_PAIRED, QUADERNO_ERR_CERT, QUADERNO_ERR_IO, or QUADERNO_ERR_NOMEM.
 */
quaderno_err_t q_creds_load(const char *dir, q_creds_t *out, quaderno_error_t *err);

/**
 * Check whether credentials files already exist in dir.
 *
 * @param dir Credentials directory path (may be NULL).
 * @return 1 if credentials exist, 0 otherwise.
 */
int q_creds_exists(const char *dir);

/**
 * Atomically persist pairing credentials, certificate pin, and serial to dir with 0600 permissions on keys.
 *
 * @param      dir       Target credentials directory (created with 0700 if absent).
 * @param      client_id Non-NULL UUID4 client identifier.
 * @param      priv_pem  Non-NULL PEM private key string.
 * @param      pub_pem   Optional PEM public key string (may be NULL).
 * @param      cert_der  Optional canonical X.509 DER certificate bytes (may be NULL).
 * @param      cert_len  Byte length of cert_der.
 * @param      serial    Optional device serial string (may be NULL).
 * @param[out] err       Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK on success, or QUADERNO_ERR_IO / QUADERNO_ERR_INVALID_ARG / QUADERNO_ERR_NOMEM.
 */
quaderno_err_t q_creds_save(const char *dir, const char *client_id,
                            const char *priv_pem, const char *pub_pem,
                            const uint8_t *cert_der, size_t cert_len,
                            const char *serial, quaderno_error_t *err);

/**
 * Load and validate the cached Wi-Fi IP address from dir/wifi_addr.dat.
 *
 * @param      dir     Credentials directory path.
 * @param[out] out     Destination buffer receiving the validated IP string.
 * @param      out_cap Capacity of out in bytes.
 * @return 1 if a valid Wi-Fi IP was loaded, 0 otherwise.
 */
int q_creds_load_wifi_addr(const char *dir, char *out, size_t out_cap);

/**
 * Best-effort atomic persistence of a validated Wi-Fi IP address to dir/wifi_addr.dat.
 *
 * @param dir  Credentials directory path.
 * @param addr Wi-Fi IP address to cache (ignored if invalid).
 */
void q_creds_save_wifi_addr(const char *dir, const char *addr);

/**
 * Remove any cached Wi-Fi IP file (dir/wifi_addr.dat) if present.
 *
 * @param dir Credentials directory path (safe when NULL).
 */
void q_creds_clear_wifi_addr(const char *dir);

/* Platform helpers (src/platform/paths.c) */

/**
 * Recursively create directory path and any missing parents with POSIX permissions mode.
 *
 * @param path Directory path to create.
 * @param mode POSIX directory permission bits (e.g. 0700).
 * @return 0 on success, or -1 on filesystem error.
 */
int q_mkdir_p(const char *path, int mode);

/**
 * Atomically write data to path via a unique temp file with symlink/permission hardening.
 *
 * @param path         Destination file path.
 * @param data         Bytes to write.
 * @param len          Byte length of data.
 * @param private_mode Non-zero to enforce 0600 permissions (0 uses 0644).
 * @return 0 on success, or -1 on I/O, symlink, or permission error.
 */
int q_write_file_secure(const char *path, const void *data, size_t len, int private_mode);

/**
 * Read an entire regular local file into a newly allocated NUL-terminated buffer.
 *
 * @param      path    Local filesystem path.
 * @param[out] out     Receives heap-allocated buffer (free with free()).
 * @param[out] len_out Receives byte length of file content (excluding trailing NUL).
 * @return 0 on success, or -1 on open/stat/read/size-cap/OOM error.
 */
int q_read_file_all(const char *path, uint8_t **out, size_t *len_out);

/**
 * Sleep the calling thread for at least ms milliseconds.
 *
 * @param ms Duration in milliseconds (<= 0 returns immediately).
 */
void q_sleep_ms(int ms);

/**
 * Return the current monotonic clock timestamp in milliseconds.
 *
 * @return Monotonic millisecond timestamp.
 */
int64_t q_now_ms(void);

#endif /* QUADERNO_INTERNAL_H */
