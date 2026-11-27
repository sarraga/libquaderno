/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * client.c — Session handle lifecycle, authentication, pre-auth info, and cleanup.
 */

#include "internal.h"

#include <stdlib.h>
#include <string.h>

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
    const char *dir = (opts && opts->config_dir) ? opts->config_dir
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
    int has_explicit_pair = (opts && opts->client_id && opts->private_key_pem);
    int has_partial_id = (opts && opts->client_id && !opts->private_key_pem);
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
    const char *cid_src = (opts && opts->client_id) ? opts->client_id : loaded->client_id;
    const char *key_src = (opts && opts->private_key_pem) ? opts->private_key_pem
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
    if (opts && opts->pinned_cert_der && opts->pinned_cert_len > 0) {
        dev->pinned_cert_der = malloc(opts->pinned_cert_len);
        if (!dev->pinned_cert_der) {
            /* Never fail open without the requested certificate pin */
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
    if (opts && opts->addr && opts->addr[0]) {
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
    memset(&dopts, 0, sizeof(dopts));
    dopts.mode = dev->conn_mode;
    dopts.serial_hint = (opts && opts->serial_hint) ? opts->serial_hint : loaded_serial;
    dopts.cached_wifi_addr = has_cached ? cached_wifi : NULL;
    dopts.pinned_cert_der = dev->pinned_cert_der;
    dopts.pinned_cert_len = dev->pinned_cert_len;
    dopts.timeout_ms = (opts && opts->timeout_ms > 0) ? opts->timeout_ms : 0;

    int drc = quaderno_discover_ex(&dopts, addr_buf, sizeof(addr_buf), derr, sizeof(derr));
    if (drc != 0) {
        quaderno_err_t code = (drc < 0) ? (quaderno_err_t)drc : QUADERNO_ERR_UNREACHABLE;
        return q_err_set(err, code, 0, NULL, "%s", derr);
    }
    dev->addr = q_strdup(addr_buf);
    if (!dev->addr) return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    if (has_cached && strcmp(addr_buf, cached_wifi) == 0)
        dev->used_cached_wifi = 1;
    return QUADERNO_OK;
}

/**
 * Construct a session handle without performing authentication.
 *
 * Initialization pipeline & ownership invariants:
 *
 *   calloc(dev) --(fail)--> destroy(opts->transport) if provided, return NULL (NOMEM)
 *        |
 *        +-- immediately take ownership of opts->transport (every error path frees it)
 *        |
 *        v
 *   1. init_config_dir()           -- opts->config_dir > quaderno_default_config_dir()
 *   2. load_disk_creds_if_needed() -- fail-closed on corrupt devicecert.bin (ERR_CERT)
 *   3. apply_session_creds()       -- opts overrides > loaded creds; fail-closed on pin OOM
 *   4. resolve_session_addr()      -- opts->addr (explicit) > quaderno_discover_ex()
 *   5. default OpenSSL transport   -- allocated if opts->transport was NULL
 */
quaderno_t *quaderno_new(const quaderno_options_t *opts, quaderno_error_t *err) {
    q_err_clear(err);
    quaderno_t *dev = calloc(1, sizeof(*dev));
    if (!dev) {
        if (opts && opts->transport) {
            opts->transport->close(opts->transport->ctx);
            opts->transport->destroy(opts->transport->ctx);
        }
        q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    /* Take ownership of custom transport immediately so every error path frees it */
    if (opts && opts->transport) dev->transport = opts->transport;
    dev->timeout_ms = (opts && opts->timeout_ms > 0) ? opts->timeout_ms : 60000;
    dev->conn_mode = opts ? opts->conn_mode : QUADERNO_CONN_AUTO;

    q_creds_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    quaderno_err_t rc = init_config_dir(dev, opts, err);
    if (rc == QUADERNO_OK) rc = load_disk_creds_if_needed(dev, opts, &loaded, err);
    if (rc == QUADERNO_OK) rc = apply_session_creds(dev, opts, &loaded, err);
    if (rc == QUADERNO_OK) rc = resolve_session_addr(dev, opts, loaded.serial, err);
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
    /* Cache Wi-Fi address only after TLS-pinned authentication succeeds */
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

static int is_auth_rejection_status(int status) {
    return status == 400 || status == 401 || status == 403 || status == 404;
}

static quaderno_err_t fetch_auth_nonce(quaderno_t *dev, char **nonce_out) {
    qbuf_t path;
    qbuf_init(&path);
    if (qbuf_append_str(&path, "/auth/nonce/") != 0
        || qbuf_append_url_enc(&path, dev->client_id) != 0) {
        qbuf_free(&path);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "GET", path.data, NULL, NULL, 0, NULL, NULL, NULL, &r, 0);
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
    int brc = qbuf_append_str(&body, "{\"client_id\":")
            | qbuf_append_json_str(&body, dev->client_id)
            | qbuf_append_str(&body, ",\"nonce_signed\":")
            | qbuf_append_json_str(&body, sig_b64)
            | qbuf_append_str(&body, "}");
    if (brc != 0 || !body.data) {
        qbuf_free(&body);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "PUT", "/auth", "application/json", body.data, body.len,
                                   NULL, NULL, NULL, &r, 0);
    qbuf_free(&body);
    qhttp_resp_free(&r);
    if (rc != QUADERNO_OK && is_auth_rejection_status(dev->last_error.http_status)) {
        dev->last_error.code = QUADERNO_ERR_AUTH;
        return QUADERNO_ERR_AUTH;
    }
    return rc;
}

/**
 * Authenticate the session against the QUADERNO challenge-response login endpoint:
 *   1. GET /auth/nonce/{client_id}  -> JSON { "nonce": "..." }
 *   2. RSA-SHA256 sign(private_key_pem, nonce) -> Base64 signature
 *   3. PUT /auth { client_id, nonce_signed }   -> Set-Cookie: Credentials=...
 *
 * Maps HTTP 400/401/403/404 during login to QUADERNO_ERR_AUTH.
 */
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
    return rc;
}

quaderno_err_t quaderno_device_info(quaderno_t *dev, quaderno_device_info_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_reg_call(NULL, dev->addr, dev->timeout_ms,
                                       "GET", "/register/information", NULL, &r, &dev->last_error);
    if (rc != QUADERNO_OK) return rc;
    qjson_doc_t *j = (r.status == 200 && r.body.data) ? qjson_parse(r.body.data, r.body.len) : NULL;
    qhttp_resp_free(&r);
    if (!j) return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 0, NULL,
                             "invalid /register/information response");
    const qjson_val_t *root = qjson_root(j);
    q_strlcpy(out->model_name, qjson_str(root, "model_name"), sizeof(out->model_name));
    q_strlcpy(out->serial_number, qjson_str(root, "serial_number"), sizeof(out->serial_number));
    q_strlcpy(out->sku_code, qjson_str(root, "sku_code"), sizeof(out->sku_code));
    q_strlcpy(out->device_color, qjson_str(root, "device_color"), sizeof(out->device_color));
    qjson_free(j);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_serial_number(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_reg_call(NULL, dev->addr, dev->timeout_ms,
                                       "GET", "/register/serial_number", NULL, &r, &dev->last_error);
    if (rc != QUADERNO_OK) return rc;
    qjson_doc_t *j = (r.status == 200 && r.body.data) ? qjson_parse(r.body.data, r.body.len) : NULL;
    qhttp_resp_free(&r);
    const char *v = j ? qjson_str(qjson_root(j), "value") : NULL;
    if (!v) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 0, NULL, "missing serial value");
    }
    q_strlcpy(out, v, out_cap);
    qjson_free(j);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_ping(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "GET", "/ping", NULL, NULL, 0, NULL, NULL, NULL, &r, 1);
    qhttp_resp_free(&r);
    return rc;
}

quaderno_err_t quaderno_api_version(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "GET", "/api_version", NULL, NULL, 0, NULL, NULL, NULL, &r, 1);
    if (rc != QUADERNO_OK) return rc;
    qjson_doc_t *j = qjson_parse(r.body.data ? r.body.data : "", r.body.len);
    qhttp_resp_free(&r);
    const char *v = j ? qjson_str(qjson_root(j), "value") : NULL;
    if (!v) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing api_version");
    }
    q_strlcpy(out, v, out_cap);
    qjson_free(j);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_request_json(quaderno_t *dev, const char *method, const char *path,
                                     const char *json_body, char **json_out) {
    if (!dev || !method || !path) return QUADERNO_ERR_INVALID_ARG;
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, method, path,
                                   json_body ? "application/json" : NULL,
                                   json_body, json_body ? strlen(json_body) : 0,
                                   NULL, NULL, NULL, &r, 1);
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
