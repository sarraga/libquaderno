/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * internal.h — Private helpers shared across libquaderno translation units.
 */

#ifndef QUADERNO_INTERNAL_H
#define QUADERNO_INTERNAL_H

#include "quaderno.h"
#include "quaderno_transport.h"

#include <stddef.h>
#include <stdint.h>

/* --- Dynamic byte/string buffer ----------------------------------------------- */

typedef struct qbuf {
    char  *data;
    size_t len;
    size_t cap;
} qbuf_t;

void qbuf_init(qbuf_t *b);
void qbuf_free(qbuf_t *b);
int  qbuf_reserve(qbuf_t *b, size_t extra);
int  qbuf_append(qbuf_t *b, const void *src, size_t n);
int  qbuf_append_str(qbuf_t *b, const char *s);
int  qbuf_append_fmt(qbuf_t *b, const char *fmt, ...);
int  qbuf_append_json_str(qbuf_t *b, const char *s);
int  qbuf_append_url_enc(qbuf_t *b, const char *s);

char *q_strdup(const char *s);
void  q_strlcpy(char *dst, const char *src, size_t cap);

/* --- JSON DOM (backed by yyjson) ---------------------------------------------- */

typedef struct qjson_doc qjson_doc_t;
typedef struct qjson_val qjson_val_t;

typedef struct qjson_arr_iter {
    size_t             idx;
    size_t             max;
    const qjson_val_t *cur;
} qjson_arr_iter_t;

qjson_doc_t       *qjson_parse(const char *src, size_t len);
void               qjson_free(qjson_doc_t *doc);
const qjson_val_t *qjson_root(const qjson_doc_t *doc);
int                qjson_is_obj(const qjson_val_t *v);
int                qjson_is_arr(const qjson_val_t *v);
size_t             qjson_arr_len(const qjson_val_t *arr);
void               qjson_arr_iter_init(const qjson_val_t *arr, qjson_arr_iter_t *it);
const qjson_val_t *qjson_arr_iter_next(qjson_arr_iter_t *it);
const qjson_val_t *qjson_get(const qjson_val_t *obj, const char *key);
const char        *qjson_str(const qjson_val_t *obj, const char *key);
int                qjson_opt_str(const qjson_val_t *obj, const char *key, const char **out);
int                qjson_int64(const qjson_val_t *obj, const char *key, int64_t *out);

/* --- Error helper ------------------------------------------------------------- */

void q_err_clear(quaderno_error_t *e);
quaderno_err_t q_err_set(quaderno_error_t *e, quaderno_err_t code, int http_status,
                         const char *device_code, const char *fmt, ...);

/* --- Session handle ----------------------------------------------------------- */

struct quaderno_session {
    char                 *addr;
    char                 *config_dir;
    char                 *client_id;
    char                 *private_key_pem;
    uint8_t              *pinned_cert_der;
    size_t                pinned_cert_len;
    char                 *cookie;         /* "Credentials=..." value */
    int                   timeout_ms;
    int                   connected;
    int                   explicit_addr;
    int                   used_cached_wifi;
    quaderno_conn_mode_t  conn_mode;
    quaderno_transport_t *transport;
    quaderno_error_t      last_error;
};

/* --- Crypto (src/core/crypto.c) ----------------------------------------------- */

int q_crypto_generate_keypair(char **priv_pem_out, char **pub_pem_out);
int q_crypto_rsa_sign_sha256(const char *priv_pem, const uint8_t *data, size_t data_len,
                             uint8_t **sig_out, size_t *sig_len_out);
int q_crypto_dh_exchange(const uint8_t *peer_yb, size_t peer_len,
                         uint8_t ya_out[257], uint8_t zz_out[256]);
int q_crypto_pbkdf2_sha256(const uint8_t *pass, size_t pass_len,
                           const uint8_t *salt, size_t salt_len,
                           int iterations, uint8_t *out, size_t out_len);
int q_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len, uint8_t out[32]);
int q_crypto_memeq(const void *a, const void *b, size_t n);
void q_cleanse(void *ptr, size_t n);
void q_free_secret_str(char *s);
void q_free_secret_buf(void *p, size_t n);
int q_crypto_wrap(const uint8_t *plain, size_t plain_len,
                  const uint8_t auth_key[32], const uint8_t kw_key[16],
                  uint8_t **out, size_t *out_len);
int q_crypto_unwrap(const uint8_t *wrapped, size_t wrapped_len,
                    const uint8_t auth_key[32], const uint8_t kw_key[16],
                    uint8_t **plain_out, size_t *plain_len_out);
int q_crypto_rand_bytes(uint8_t *buf, size_t n);
void q_crypto_uuid4(char out[37]);

char *q_base64_encode(const uint8_t *data, size_t len);
int   q_base64_decode(const char *b64, uint8_t **out, size_t *out_len);
int   q_cert_to_der(const uint8_t *in, size_t in_len, uint8_t **der_out, size_t *der_len_out);

/* --- HTTP/1.1 client (src/core/http.c) ---------------------------------------- */

typedef struct qhttp_resp {
    int   status;
    qbuf_t body;
    int   will_close;
    char *set_cookie; /* raw "Credentials=..." if received */
} qhttp_resp_t;

void qhttp_resp_free(qhttp_resp_t *r);

quaderno_err_t qhttp_call(quaderno_t *dev, const char *method, const char *path,
                          const char *content_type, const void *body, size_t body_len,
                          const char *extra_headers,
                          quaderno_write_cb stream_cb, void *stream_ud,
                          qhttp_resp_t *resp_out, int allow_reauth);

/* One-shot plain HTTP call on port 8080 (for /register/ endpoints, capped at 1 MiB). */
quaderno_err_t qhttp_reg_call(quaderno_transport_t *transport, const char *addr,
                              int timeout_ms, const char *method, const char *path,
                              const char *json_body, qhttp_resp_t *resp_out,
                              quaderno_error_t *err);

/* One-shot plain HTTP call with explicit port and response byte cap. */
quaderno_err_t qhttp_reg_call_ex(quaderno_transport_t *transport, const char *addr,
                                 uint16_t port, int timeout_ms, size_t max_body_bytes,
                                 const char *method, const char *path,
                                 const char *json_body, qhttp_resp_t *resp_out,
                                 quaderno_error_t *err);

/* --- Discovery timing defaults (milliseconds) --------------------------------- */

#define Q_USB_SWITCH_TIMEOUT_MS    15000 /* CDC-ACM -> CDC-ECM/RNDIS switch & bring-up budget */
#define Q_USB_WAKE_TIMEOUT_MS       5000 /* Link-ready budget when already in PID 0x1657 */
#define Q_USB_SWITCH_RESEND_MS      3000 /* Interval between serial mode-switch retries */
#define Q_USB_PROBE_TIMEOUT_MS      1500 /* Per-attempt TCP probe timeout on port 8443 */
#define Q_USB_POLL_INTERVAL_MS       500 /* Poll sleep interval while waiting on USB link */
#define Q_MDNS_DISCOVER_TIMEOUT_MS  5000 /* Default Wi-Fi mDNS discovery budget */
#define Q_WIFI_PROBE_TIMEOUT_MS     1000 /* Cached Wi-Fi IP TLS/TCP reachability probe */
#define Q_WIFI_SERIAL_TIMEOUT_MS    1500 /* Cached Wi-Fi HTTP :8080 serial fetch timeout */

static inline int q_usb_answer_budget_ms(int switched, int timeout_ms) {
    if (switched) return timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    return (timeout_ms > 0 && timeout_ms < Q_USB_WAKE_TIMEOUT_MS)
        ? timeout_ms
        : Q_USB_WAKE_TIMEOUT_MS;
}

/* TLS 1.2+ certificate pin probe and TCP reachability probe on port 8443. */
int q_probe_tcp(const char *addr, uint16_t port, int timeout_ms);
int q_probe_tls_pin(const char *addr, const uint8_t *pinned_der, size_t pinned_len, int timeout_ms);

/* mDNS / Bonjour / Avahi discovery helpers (src/transport/mdns_udp.c) */
int q_mdns_fetch_serial(const char *addr, uint16_t port, int timeout_ms,
                        char *serial_out, size_t serial_cap);
int q_mdns_discover_ex(const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len,
                       char *addr_out, size_t addr_cap, int timeout_ms,
                       char *err_out, size_t err_cap);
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

void           q_creds_free(q_creds_t *c);
quaderno_err_t q_creds_load(const char *dir, q_creds_t *out, quaderno_error_t *err);
int            q_creds_exists(const char *dir);
quaderno_err_t q_creds_save(const char *dir, const char *client_id,
                            const char *priv_pem, const char *pub_pem,
                            const uint8_t *cert_der, size_t cert_len,
                            const char *serial, quaderno_error_t *err);
int            q_creds_load_wifi_addr(const char *dir, char *out, size_t out_cap);
void           q_creds_save_wifi_addr(const char *dir, const char *addr);
void           q_creds_clear_wifi_addr(const char *dir);

/* Platform helpers (src/platform/paths.c) */
int   q_mkdir_p(const char *path, int mode);
int   q_write_file_secure(const char *path, const void *data, size_t len, int private_mode);
int   q_read_file_all(const char *path, uint8_t **out, size_t *len_out);
void  q_sleep_ms(int ms);
int64_t q_now_ms(void);

#endif /* QUADERNO_INTERNAL_H */
