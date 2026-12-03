/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * client.c — Session handle lifecycle (private struct quaderno_session),
 * option struct initializers, authentication, safe HTTP retry/re-auth policy,
 * pre-auth info (routed through dev->transport), and memory cleanup helpers.
 */

#include "session_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Private session representation — visible ONLY inside client.c. */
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
    int                   authenticated;
    int                   explicit_addr;
    int                   used_cached_wifi;
    quaderno_conn_mode_t  conn_mode;
    quaderno_transport_t *transport;
    quaderno_error_t      last_error;
};

/* --- Extensible option struct initializers & reader --------------------------- */

void quaderno_options_init(quaderno_options_t *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
}

void quaderno_search_opts_init(quaderno_search_opts_t *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
}

void quaderno_wifi_config_init(quaderno_wifi_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->struct_size = sizeof(*cfg);
}

quaderno_err_t q_read_extensible_opts(const void *src, size_t src_size_field,
                                      void *dst, size_t dst_size) {
    memset(dst, 0, dst_size);
    if (!src) return QUADERNO_OK;
    size_t n = (src_size_field == 0) ? dst_size : src_size_field;
    if (n < sizeof(size_t) || n > dst_size)
        return QUADERNO_ERR_INVALID_ARG;
    memcpy(dst, src, n);
    return QUADERNO_OK;
}

/* --- Internal error/copy helpers exposed via session_internal.h --------------- */

quaderno_err_t q_session_set_error(quaderno_t *dev, quaderno_err_t code, int http_status,
                                   const char *device_code, const char *fmt, ...) {
    if (!dev) return code;
    dev->last_error.code = code;
    dev->last_error.http_status = http_status;
    q_strlcpy(dev->last_error.device_code, device_code ? device_code : "",
              sizeof(dev->last_error.device_code));
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(dev->last_error.message, sizeof(dev->last_error.message), fmt, ap);
        va_end(ap);
    } else {
        dev->last_error.message[0] = '\0';
    }
    return code;
}

quaderno_err_t q_session_invalid_arg(quaderno_t *dev, const char *detail) {
    return q_session_set_error(dev, QUADERNO_ERR_INVALID_ARG, 0, NULL, "%s",
                               detail ? detail : "invalid argument");
}

void q_session_save_error(const quaderno_t *dev, quaderno_error_t *saved_out) {
    if (dev && saved_out) *saved_out = dev->last_error;
}

void q_session_restore_error(quaderno_t *dev, const quaderno_error_t *saved) {
    if (dev && saved) dev->last_error = *saved;
}

quaderno_err_t q_session_copy_out(quaderno_t *dev, const char *src, char *out, size_t out_cap) {
    quaderno_err_t rc = q_copy_cstr(src, out, out_cap);
    if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL)
        return q_session_set_error(dev, rc, 0, NULL, "output buffer too small");
    return rc;
}

/* --- Session construction & teardown ------------------------------------------ */

static char *strip_brackets(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    if (n >= 2 && s[0] == '[' && s[n - 1] == ']') {
        char *out = malloc(n - 1);
        if (out) { memcpy(out, s + 1, n - 2); out[n - 2] = '\0'; }
        return out;
    }
    return q_strdup(s);
}

static quaderno_err_t init_config_dir(quaderno_t *dev, const quaderno_options_t *opts,
                                      quaderno_error_t *err) {
    char *def_dir = NULL;
    const char *dir = opts->config_dir ? opts->config_dir
                                       : (def_dir = quaderno_default_config_dir());
    if (dir && dir[0]) {
        dev->config_dir = q_strdup(dir);
        free(def_dir);
        if (!dev->config_dir)
            return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        return QUADERNO_OK;
    }
    free(def_dir);
    return QUADERNO_OK;
}

static quaderno_err_t load_disk_creds_if_needed(const quaderno_t *dev,
                                                const quaderno_options_t *opts,
                                                q_creds_t *loaded, quaderno_error_t *err) {
    memset(loaded, 0, sizeof(*loaded));
    int has_explicit_pair = (opts->client_id && opts->private_key_pem);
    int has_partial_id = (opts->client_id && !opts->private_key_pem);
    if (has_explicit_pair || has_partial_id || !dev->config_dir || !q_creds_exists(dev->config_dir))
        return QUADERNO_OK;

    quaderno_error_t cerr;
    quaderno_err_t lrc = q_creds_load(dev->config_dir, loaded, &cerr);
    if (lrc == QUADERNO_ERR_CERT) {
        if (err) *err = cerr;
        return QUADERNO_ERR_CERT;
    }
    return QUADERNO_OK;
}

static quaderno_err_t apply_session_creds(quaderno_t *dev, const quaderno_options_t *opts,
                                          q_creds_t *loaded, quaderno_error_t *err) {
    const char *cid_src = opts->client_id ? opts->client_id : loaded->client_id;
    const char *key_src = opts->private_key_pem ? opts->private_key_pem
                                                : loaded->private_key_pem;
    if (cid_src) {
        dev->client_id = q_strdup(cid_src);
        if (!dev->client_id)
            return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (key_src) {
        dev->private_key_pem = q_strdup(key_src);
        if (!dev->private_key_pem)
            return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (opts->pinned_cert_der && opts->pinned_cert_len > 0) {
        dev->pinned_cert_der = malloc(opts->pinned_cert_len);
        if (!dev->pinned_cert_der) {
            return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL,
                             "out of memory allocating certificate pin");
        }
        memcpy(dev->pinned_cert_der, opts->pinned_cert_der, opts->pinned_cert_len);
        dev->pinned_cert_len = opts->pinned_cert_len;
    } else if (loaded->pinned_cert_der && loaded->pinned_cert_len > 0) {
        dev->pinned_cert_der = loaded->pinned_cert_der;
        dev->pinned_cert_len = loaded->pinned_cert_len;
        loaded->pinned_cert_der = NULL;
    }
    return QUADERNO_OK;
}

static quaderno_err_t resolve_session_addr(quaderno_t *dev, const quaderno_options_t *opts,
                                           const char *loaded_serial, quaderno_error_t *err) {
    if (opts->addr && opts->addr[0]) {
        dev->addr = strip_brackets(opts->addr);
        dev->explicit_addr = 1;
        return dev->addr ? QUADERNO_OK : q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    char addr_buf[256] = { 0 };
    char derr[200] = { 0 };
    char cached_wifi[128] = { 0 };
    int has_cached = (dev->config_dir
                      && q_creds_load_wifi_addr(dev->config_dir, cached_wifi, sizeof(cached_wifi)) == 0);

    quaderno_discover_opts_t dopts;
    quaderno_discover_opts_init(&dopts);
    dopts.mode = dev->conn_mode;
    dopts.serial_hint = opts->serial_hint ? opts->serial_hint : loaded_serial;
    dopts.cached_wifi_addr = has_cached ? cached_wifi : NULL;
    dopts.pinned_cert_der = dev->pinned_cert_der;
    dopts.pinned_cert_len = dev->pinned_cert_len;
    dopts.timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : 0;
    dopts.discovery = opts->discovery;

    quaderno_err_t drc = quaderno_discover_ex(&dopts, addr_buf, sizeof(addr_buf), derr, sizeof(derr));
    if (drc != QUADERNO_OK)
        return q_err_set(err, drc, 0, NULL, "%s", derr[0] ? derr : "device discovery failed");

    dev->addr = q_strdup(addr_buf);
    if (!dev->addr) return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    if (has_cached && strcmp(addr_buf, cached_wifi) == 0)
        dev->used_cached_wifi = 1;
    return QUADERNO_OK;
}

static void destroy_owned_opts_resources(quaderno_transport_t *t, quaderno_discovery_t *d) {
    if (t) {
        t->close(t->ctx);
        t->destroy(t->ctx);
    }
    if (d) d->destroy(d->ctx);
}

quaderno_t *quaderno_new(const quaderno_options_t *raw_opts, quaderno_error_t *err) {
    q_err_clear(err);

    quaderno_options_t opts;
    if (q_read_extensible_opts(raw_opts, raw_opts ? raw_opts->struct_size : 0,
                               &opts, sizeof(opts)) != QUADERNO_OK) {
        q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL, "invalid quaderno_options_t struct_size");
        return NULL;
    }

    quaderno_t *dev = calloc(1, sizeof(*dev));
    if (!dev) {
        destroy_owned_opts_resources(opts.transport, opts.discovery);
        q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }

    /* Take ownership of transport immediately; discovery is destroyed right after address resolution */
    dev->transport = opts.transport;
    dev->timeout_ms = opts.timeout_ms > 0 ? opts.timeout_ms : Q_SESSION_DEFAULT_TIMEOUT_MS;
    dev->conn_mode = opts.conn_mode;

    q_creds_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    quaderno_err_t rc = init_config_dir(dev, &opts, err);
    if (rc == QUADERNO_OK) rc = load_disk_creds_if_needed(dev, &opts, &loaded, err);
    if (rc == QUADERNO_OK) rc = apply_session_creds(dev, &opts, &loaded, err);
    if (rc == QUADERNO_OK) rc = resolve_session_addr(dev, &opts, loaded.serial, err);
    if (opts.discovery) opts.discovery->destroy(opts.discovery->ctx);
    q_creds_free(&loaded);

    if (rc != QUADERNO_OK) {
        quaderno_free(dev);
        return NULL;
    }
    if (!dev->transport) dev->transport = quaderno_transport_openssl_new();
    if (!dev->transport) {
        q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "failed to initialize transport");
        quaderno_free(dev);
        return NULL;
    }
    return dev;
}

quaderno_t *quaderno_connect(const quaderno_options_t *opts, quaderno_error_t *err) {
    quaderno_t *dev = quaderno_new(opts, err);
    if (!dev) return NULL;
    quaderno_err_t rc = quaderno_authenticate(dev);
    if (rc != QUADERNO_OK) {
        if (rc == QUADERNO_ERR_CERT && !dev->explicit_addr && dev->used_cached_wifi && dev->config_dir) {
            q_creds_clear_wifi_addr(dev->config_dir);
        }
        if (err) *err = dev->last_error;
        quaderno_free(dev);
        return NULL;
    }
    if (!dev->explicit_addr && dev->conn_mode != QUADERNO_CONN_USB
        && dev->config_dir && quaderno_is_wifi_addr(dev->addr)) {
        q_creds_save_wifi_addr(dev->config_dir, dev->addr);
    }
    return dev;
}

void quaderno_free(quaderno_t *dev) {
    if (!dev) return;
    if (dev->transport) {
        dev->transport->close(dev->transport->ctx);
        dev->transport->destroy(dev->transport->ctx);
    }
    free(dev->addr);
    free(dev->config_dir);
    free(dev->client_id);
    q_free_secret_str(dev->private_key_pem);
    free(dev->pinned_cert_der);
    q_free_secret_str(dev->cookie);
    free(dev);
}

const quaderno_error_t *quaderno_last_error(const quaderno_t *dev) {
    return dev ? &dev->last_error : NULL;
}

const char *quaderno_addr(const quaderno_t *dev) {
    return (dev && dev->addr) ? dev->addr : "";
}

/* --- Session-level HTTPS execution (safe retry + 401 re-auth) ----------------- */

static quaderno_err_t ensure_https_connected(quaderno_t *dev) {
    if (dev->connected) return QUADERNO_OK;
    quaderno_transport_rc_t rc = dev->transport->connect(
        dev->transport->ctx, dev->addr, QUADERNO_HTTPS_PORT,
        1, dev->pinned_cert_der, dev->pinned_cert_len, dev->timeout_ms);
    if (rc == QUADERNO_TRANSPORT_ERR_CERT_PIN) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_CERT, 0, NULL,
                         "device TLS certificate does not match pinned certificate");
    }
    if (rc != QUADERNO_TRANSPORT_OK) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "failed to connect to %s:%u", dev->addr, QUADERNO_HTTPS_PORT);
    }
    dev->connected = 1;
    return QUADERNO_OK;
}

static int method_is_retry_safe(const char *method) {
    /* Only retry idempotent methods on a stale keep-alive drop before any body bytes stream. */
    return strcmp(method, "GET") == 0
        || strcmp(method, "HEAD") == 0
        || strcmp(method, "PUT") == 0
        || strcmp(method, "DELETE") == 0;
}

static quaderno_err_t session_https_call(quaderno_t *dev, const char *method, const char *path,
                                         const char *content_type, const void *body, size_t body_len,
                                         const char *extra_headers,
                                         quaderno_write_cb stream_cb, void *stream_ud,
                                         qhttp_resp_t *resp_out, int allow_reauth, int require_auth) {
    q_err_clear(&dev->last_error);
    if (require_auth && !dev->authenticated) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_AUTH, 0, NULL,
                         "session is not authenticated; call quaderno_authenticate() first");
    }

    qbuf_t hdrs;
    int hrc = qhttp_build_headers(&hdrs, method, path, QUADERNO_HTTPS_PORT,
                                  dev->cookie, content_type, body_len, extra_headers);
    if (hrc != 0) {
        q_cleanse(hdrs.data, hdrs.cap);
        qbuf_free(&hdrs);
        return q_err_set(&dev->last_error,
                         hrc == -2 ? QUADERNO_ERR_INVALID_ARG : QUADERNO_ERR_NOMEM,
                         0, NULL,
                         hrc == -2 ? "invalid HTTP request line or header" : "out of memory");
    }

    qhttp_io_rc_t io_rc = QHTTP_IO_NET_ERR;
    for (int attempt = 0; attempt < 2; ++attempt) {
        int reused = dev->connected;
        quaderno_err_t crc = ensure_https_connected(dev);
        if (crc != QUADERNO_OK) {
            q_cleanse(hdrs.data, hdrs.cap);
            qbuf_free(&hdrs);
            return crc;
        }

        io_rc = qhttp_exchange(dev->transport, &hdrs, body, body_len,
                               stream_cb, stream_ud, QHTTP_MAX_JSON_BYTES, resp_out);
        if (io_rc == QHTTP_IO_OK) break;

        qhttp_resp_free(resp_out);
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;

        /* Never retry OOM, sink abort, mid-stream drop (would corrupt stream!), protocol error,
         * non-idempotent POST, or a failure on a freshly opened socket. */
        if (io_rc != QHTTP_IO_NET_ERR || !reused || !method_is_retry_safe(method)) break;
    }
    q_cleanse(hdrs.data, hdrs.cap);
    qbuf_free(&hdrs);

    if (io_rc == QHTTP_IO_NOMEM) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (io_rc == QHTTP_IO_SINK_ABORT) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL,
                         "%s %s: download aborted by write callback", method, path);
    }
    if (io_rc == QHTTP_IO_PROTO_ERR) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 0, NULL,
                         "%s %s: malformed or oversized HTTP response", method, path);
    }
    if (io_rc != QHTTP_IO_OK) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "%s %s: lost contact with device", method, path);
    }

    if (resp_out->set_cookie) {
        q_free_secret_str(dev->cookie);
        dev->cookie = resp_out->set_cookie;
        resp_out->set_cookie = NULL;
    }
    if (resp_out->will_close) {
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;
    }

    if (resp_out->status == 401 && allow_reauth && dev->private_key_pem && dev->authenticated
        && strncmp(path, "/auth", 5) != 0) {
        qhttp_resp_free(resp_out);
        quaderno_err_t aerr = quaderno_authenticate(dev);
        if (aerr != QUADERNO_OK) return aerr;
        return session_https_call(dev, method, path, content_type, body, body_len,
                                  extra_headers, stream_cb, stream_ud, resp_out, 0, 1);
    }

    if (resp_out->status < 200 || resp_out->status >= 300) {
        quaderno_err_t rc = qhttp_map_error(&dev->last_error, method, path,
                                            resp_out->status, &resp_out->body);
        qhttp_resp_free(resp_out);
        return rc;
    }
    return QUADERNO_OK;
}

quaderno_err_t q_session_call_raw(quaderno_t *dev, const char *method, const char *path,
                                  const char *content_type, const void *body, size_t body_len,
                                  const char *extra_headers,
                                  quaderno_write_cb stream_cb, void *stream_ud,
                                  qhttp_resp_t *resp_out) {
    return session_https_call(dev, method, path, content_type, body, body_len,
                              extra_headers, stream_cb, stream_ud, resp_out, 1, 1);
}

quaderno_err_t q_session_call_json(quaderno_t *dev, const char *method, const char *path,
                                   const char *body, qjson_doc_t **doc_out,
                                   const qjson_val_t **root_out) {
    if (!path)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = q_session_call_raw(dev, method, path,
                                           body ? "application/json" : NULL,
                                           body, body ? strlen(body) : 0,
                                           NULL, NULL, NULL, &r);
    if (rc != QUADERNO_OK) return rc;
    qjson_doc_t *doc = qjson_parse(r.body.data ? r.body.data : "", r.body.len);
    qhttp_resp_free(&r);
    const qjson_val_t *root = qjson_root(doc);
    if (!doc || !qjson_is_obj(root)) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "%s %s: expected JSON object", method, path);
    }
    *doc_out = doc;
    *root_out = root;
    return QUADERNO_OK;
}

quaderno_err_t q_session_call_empty(quaderno_t *dev, const char *method, const char *path,
                                    const char *body) {
    if (!path)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = q_session_call_raw(dev, method, path,
                                           body ? "application/json" : NULL,
                                           body, body ? strlen(body) : 0,
                                           NULL, NULL, NULL, &r);
    qhttp_resp_free(&r);
    return rc;
}

/* --- Authentication ----------------------------------------------------------- */

static int is_auth_rejection_status(int status) {
    return status == 400 || status == 401 || status == 403 || status == 404;
}

static quaderno_err_t fetch_auth_nonce(quaderno_t *dev, char **nonce_out) {
    qbuf_t path;
    qbuf_init(&path);
    qbuf_append_str(&path, "/auth/nonce/");
    qbuf_append_url_enc(&path, dev->client_id);
    if (!qbuf_ok(&path)) {
        qbuf_free(&path);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = session_https_call(dev, "GET", path.data, NULL, NULL, 0,
                                           NULL, NULL, NULL, &r, 0, 0);
    qbuf_free(&path);
    if (rc != QUADERNO_OK) {
        if (is_auth_rejection_status(dev->last_error.http_status)) {
            dev->last_error.code = QUADERNO_ERR_AUTH;
            return QUADERNO_ERR_AUTH;
        }
        return rc;
    }

    qjson_doc_t *j = qjson_parse(r.body.data ? r.body.data : "", r.body.len);
    qhttp_resp_free(&r);
    const char *nonce = j ? qjson_str(qjson_root(j), "nonce") : NULL;
    if (!nonce) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "GET /auth/nonce: missing nonce field");
    }
    *nonce_out = q_strdup(nonce);
    qjson_free(j);
    if (!*nonce_out)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    return QUADERNO_OK;
}

static quaderno_err_t submit_signed_nonce(quaderno_t *dev, const char *sig_b64) {
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"client_id\":");
    qbuf_append_json_str(&body, dev->client_id);
    qbuf_append_str(&body, ",\"nonce_signed\":");
    qbuf_append_json_str(&body, sig_b64);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = session_https_call(dev, "PUT", "/auth", "application/json",
                                           body.data, body.len, NULL, NULL, NULL, &r, 0, 0);
    qbuf_free(&body);
    qhttp_resp_free(&r);
    if (rc != QUADERNO_OK && is_auth_rejection_status(dev->last_error.http_status)) {
        dev->last_error.code = QUADERNO_ERR_AUTH;
        return QUADERNO_ERR_AUTH;
    }
    return rc;
}

quaderno_err_t quaderno_authenticate(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    if (!dev->client_id || !dev->private_key_pem)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOT_PAIRED, 0, NULL,
                         "missing client_id or private_key_pem");

    char *nonce = NULL;
    quaderno_err_t rc = fetch_auth_nonce(dev, &nonce);
    if (rc != QUADERNO_OK) return rc;

    uint8_t *sig = NULL;
    size_t sig_len = 0;
    int s_rc = q_crypto_rsa_sign_sha256(dev->private_key_pem, (const uint8_t *)nonce,
                                        strlen(nonce), &sig, &sig_len);
    free(nonce);
    if (s_rc != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_CRYPTO, 0, NULL, "failed to sign nonce");

    char *sig_b64 = q_base64_encode(sig, sig_len);
    free(sig);
    if (!sig_b64)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    rc = submit_signed_nonce(dev, sig_b64);
    free(sig_b64);
    if (rc == QUADERNO_OK) dev->authenticated = 1;
    return rc;
}

/* --- Pre-auth info (routed through dev->transport, never bypassing it!) ------- */

static quaderno_err_t session_reg_get(quaderno_t *dev, const char *path, qhttp_resp_t *r) {
    if (dev->connected) {
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;
    }
    return qhttp_reg_call(dev->transport, dev->addr, dev->timeout_ms,
                          "GET", path, NULL, r, &dev->last_error);
}

quaderno_err_t quaderno_device_info(quaderno_t *dev, quaderno_device_info_t *out) {
    if (!dev || !out) return q_session_invalid_arg(dev, "quaderno_device_info: invalid arguments");
    memset(out, 0, sizeof(*out));
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = session_reg_get(dev, "/register/information", &r);
    if (rc != QUADERNO_OK) return rc;
    if (r.status != 200) {
        rc = qhttp_map_error(&dev->last_error, "GET", "/register/information", r.status, &r.body);
        qhttp_resp_free(&r);
        return rc;
    }
    qjson_doc_t *j = r.body.data ? qjson_parse(r.body.data, r.body.len) : NULL;
    qhttp_resp_free(&r);
    const qjson_val_t *root = qjson_root(j);
    if (!j || !qjson_is_obj(root)) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "invalid /register/information response");
    }
    q_strlcpy(out->model_name, qjson_str(root, "model_name"), sizeof(out->model_name));
    q_strlcpy(out->serial_number, qjson_str(root, "serial_number"), sizeof(out->serial_number));
    q_strlcpy(out->sku_code, qjson_str(root, "sku_code"), sizeof(out->sku_code));
    q_strlcpy(out->device_color, qjson_str(root, "device_color"), sizeof(out->device_color));
    qjson_free(j);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_serial_number(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0)
        return q_session_invalid_arg(dev, "quaderno_serial_number: invalid arguments");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = session_reg_get(dev, "/register/serial_number", &r);
    if (rc != QUADERNO_OK) return rc;
    if (r.status != 200) {
        rc = qhttp_map_error(&dev->last_error, "GET", "/register/serial_number", r.status, &r.body);
        qhttp_resp_free(&r);
        return rc;
    }
    qjson_doc_t *j = r.body.data ? qjson_parse(r.body.data, r.body.len) : NULL;
    qhttp_resp_free(&r);
    const char *v = j ? qjson_str(qjson_root(j), "value") : NULL;
    if (!v) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing serial value");
    }
    rc = q_session_copy_out(dev, v, out, out_cap);
    qjson_free(j);
    return rc;
}

quaderno_err_t quaderno_ping(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "GET", "/ping", NULL);
}

quaderno_err_t quaderno_api_version(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0)
        return q_session_invalid_arg(dev, "quaderno_api_version: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/api_version", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const char *v = qjson_str(j, "value");
    if (!v) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing api_version");
    }
    rc = q_session_copy_out(dev, v, out, out_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_request_json(quaderno_t *dev, const char *method, const char *path,
                                     const char *json_body, char **json_out) {
    if (!dev || !method || !path)
        return q_session_invalid_arg(dev, "quaderno_request_json: invalid arguments");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = q_session_call_raw(dev, method, path,
                                           json_body ? "application/json" : NULL,
                                           json_body, json_body ? strlen(json_body) : 0,
                                           NULL, NULL, NULL, &r);
    if (rc != QUADERNO_OK) return rc;
    if (json_out) {
        *json_out = r.body.data ? q_strdup(r.body.data) : q_strdup("");
        if (!*json_out) {
            qhttp_resp_free(&r);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
    }
    qhttp_resp_free(&r);
    return QUADERNO_OK;
}

/* --- Cleanup helpers ---------------------------------------------------------- */

void quaderno_entry_free(quaderno_entry_t *e) {
    if (!e) return;
    free(e->id); free(e->name); free(e->path); free(e->type);
    free(e->parent_id); free(e->ext_id); free(e->title); free(e->author);
    free(e->document_type); free(e->revision); free(e->file_hash);
    free(e->created_date); free(e->modified_date); free(e->reading_date);
    memset(e, 0, sizeof(*e));
}

void quaderno_entry_list_free(quaderno_entry_list_t *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; ++i) quaderno_entry_free(&list->items[i]);
    free(list->items);
    memset(list, 0, sizeof(*list));
}

void quaderno_viewing_free(quaderno_viewing_t *v) {
    if (!v) return;
    for (size_t i = 0; i < v->count; ++i) {
        free(v->views[i].entry_id);
        free(v->views[i].entry_path);
        free(v->views[i].ext_id);
        free(v->views[i].title);
        free(v->views[i].display_mode);
        free(v->views[i].position);
    }
    free(v->views);
    memset(v, 0, sizeof(*v));
}

void quaderno_template_free(quaderno_template_t *t) {
    if (!t) return;
    free(t->id); free(t->name); free(t->created_date);
    memset(t, 0, sizeof(*t));
}

void quaderno_template_list_free(quaderno_template_list_t *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; ++i) quaderno_template_free(&list->items[i]);
    free(list->items);
    memset(list, 0, sizeof(*list));
}

void quaderno_wifi_ap_list_free(quaderno_wifi_ap_list_t *list) {
    if (!list) return;
    free(list->items);
    memset(list, 0, sizeof(*list));
}

void quaderno_string_list_free(char **items, size_t count) {
    if (!items) return;
    for (size_t i = 0; i < count; ++i) free(items[i]);
    free(items);
}

void quaderno_free_mem(void *ptr) {
    free(ptr);
}
