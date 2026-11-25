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

quaderno_t *quaderno_new(const quaderno_options_t *opts, quaderno_error_t *err) {
    q_err_clear(err);
    quaderno_t *dev = calloc(1, sizeof(*dev));
    if (!dev) {
        q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        return NULL;
    }
    dev->timeout_ms = (opts && opts->timeout_ms > 0) ? opts->timeout_ms : 60000;

    q_creds_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    int need_creds = !(opts && opts->client_id && opts->private_key_pem);
    if (need_creds && !(opts && opts->client_id && !opts->private_key_pem)) {
        char *def_dir = NULL;
        const char *dir = (opts && opts->config_dir) ? opts->config_dir : (def_dir = quaderno_default_config_dir());
        if (dir && q_creds_exists(dir)) {
            q_creds_load(dir, &loaded, NULL);
        }
        free(def_dir);
    }

    dev->client_id = q_strdup((opts && opts->client_id) ? opts->client_id : loaded.client_id);
    dev->private_key_pem = q_strdup((opts && opts->private_key_pem) ? opts->private_key_pem : loaded.private_key_pem);
    if (opts && opts->pinned_cert_der && opts->pinned_cert_len > 0) {
        dev->pinned_cert_der = malloc(opts->pinned_cert_len);
        if (dev->pinned_cert_der) {
            memcpy(dev->pinned_cert_der, opts->pinned_cert_der, opts->pinned_cert_len);
            dev->pinned_cert_len = opts->pinned_cert_len;
        }
    } else if (loaded.pinned_cert_der && loaded.pinned_cert_len > 0) {
        dev->pinned_cert_der = loaded.pinned_cert_der;
        dev->pinned_cert_len = loaded.pinned_cert_len;
        loaded.pinned_cert_der = NULL;
    }

    if (opts && opts->addr && opts->addr[0]) {
        dev->addr = strip_brackets(opts->addr);
    } else {
        char addr_buf[256] = { 0 };
        char derr[200] = { 0 };
        const char *serial = (opts && opts->serial_hint) ? opts->serial_hint : loaded.serial;
        quaderno_conn_mode_t mode = opts ? opts->conn_mode : QUADERNO_CONN_AUTO;
        if (quaderno_discover_addr(mode, serial, addr_buf, sizeof(addr_buf),
                                   dev->timeout_ms, derr, sizeof(derr)) != 0) {
            q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL, "%s", derr);
            q_creds_free(&loaded);
            quaderno_free(dev);
            return NULL;
        }
        dev->addr = q_strdup(addr_buf);
    }
    q_creds_free(&loaded);

    dev->transport = (opts && opts->transport) ? opts->transport : quaderno_transport_openssl_new();
    if (!dev->transport || !dev->addr) {
        q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "failed to initialize transport");
        quaderno_free(dev);
        return NULL;
    }
    return dev;
}

quaderno_t *quaderno_connect(const quaderno_options_t *opts, quaderno_error_t *err) {
    quaderno_t *dev = quaderno_new(opts, err);
    if (!dev) return NULL;
    if (quaderno_authenticate(dev) != QUADERNO_OK) {
        if (err) *err = dev->last_error;
        quaderno_free(dev);
        return NULL;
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
    free(dev->client_id);
    free(dev->private_key_pem);
    free(dev->pinned_cert_der);
    free(dev->cookie);
    free(dev);
}

const quaderno_error_t *quaderno_last_error(const quaderno_t *dev) {
    return dev ? &dev->last_error : NULL;
}

const char *quaderno_addr(const quaderno_t *dev) {
    return (dev && dev->addr) ? dev->addr : "";
}

quaderno_err_t quaderno_authenticate(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    if (!dev->client_id || !dev->private_key_pem)
        return q_err_set(&dev->last_error, QUADERNO_ERR_AUTH, 0, NULL,
                         "missing client_id or private_key_pem");

    qbuf_t path;
    qbuf_init(&path);
    qbuf_append_str(&path, "/auth/nonce/");
    qbuf_append_url_enc(&path, dev->client_id);

    qhttp_resp_t r1;
    memset(&r1, 0, sizeof(r1));
    quaderno_err_t rc = qhttp_call(dev, "GET", path.data, NULL, NULL, 0, NULL, NULL, NULL, &r1, 0);
    qbuf_free(&path);
    if (rc != QUADERNO_OK) return rc;

    qjson_doc_t *j = qjson_parse(r1.body.data ? r1.body.data : "", r1.body.len);
    qhttp_resp_free(&r1);
    const char *nonce = j ? qjson_str(qjson_root(j), "nonce") : NULL;
    if (!nonce) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "GET /auth/nonce: missing nonce field");
    }

    uint8_t *sig = NULL;
    size_t sig_len = 0;
    if (q_crypto_rsa_sign_sha256(dev->private_key_pem, (const uint8_t *)nonce, strlen(nonce),
                                 &sig, &sig_len) != 0) {
        qjson_free(j);
        return q_err_set(&dev->last_error, QUADERNO_ERR_CRYPTO, 0, NULL, "failed to sign nonce");
    }
    qjson_free(j);

    char *sig_b64 = q_base64_encode(sig, sig_len);
    free(sig);
    if (!sig_b64) return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"client_id\":");
    qbuf_append_json_str(&body, dev->client_id);
    qbuf_append_str(&body, ",\"nonce_signed\":");
    qbuf_append_json_str(&body, sig_b64);
    qbuf_append_str(&body, "}");
    free(sig_b64);

    qhttp_resp_t r2;
    memset(&r2, 0, sizeof(r2));
    rc = qhttp_call(dev, "PUT", "/auth", "application/json", body.data, body.len,
                    NULL, NULL, NULL, &r2, 0);
    qbuf_free(&body);
    qhttp_resp_free(&r2);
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
