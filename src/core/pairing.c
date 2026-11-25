/*
 * pairing.c — 4-step Diffie-Hellman + PIN pairing protocol over HTTP port 8080.
 */

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int decode_b64_field(const qjson_doc_t *doc, const char *key,
                            uint8_t **out, size_t *len_out) {
    const char *s = qjson_str(qjson_root(doc), key);
    if (!s) return -1;
    return q_base64_decode(s, out, len_out);
}

static quaderno_err_t reg_post_json(quaderno_transport_t *transport, const char *addr,
                                    const char *path, const char *body_json, int want_status,
                                    qjson_doc_t **json_out, quaderno_error_t *err) {
    qhttp_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    quaderno_err_t rc = qhttp_reg_call(transport, addr, 150000, "POST", path, body_json, &resp, err);
    if (rc != QUADERNO_OK) return rc;

    if (resp.status != want_status) {
        qjson_doc_t *ej = resp.body.len ? qjson_parse(resp.body.data, resp.body.len) : NULL;
        const char *dc = ej ? qjson_str(qjson_root(ej), "error_code") : NULL;
        quaderno_err_t code = QUADERNO_ERR_PAIRING;
        if (strcmp(path, "/register/ca") == 0 && resp.status == 403 && dc && strcmp(dc, "40301") == 0)
            code = QUADERNO_ERR_WRONG_PIN;
        q_err_set(err, code, resp.status, dc, "pairing: POST %s -> HTTP %d", path, resp.status);
        qjson_free(ej);
        qhttp_resp_free(&resp);
        return code;
    }

    if (want_status == 204) {
        qhttp_resp_free(&resp);
        if (json_out) *json_out = NULL;
        return QUADERNO_OK;
    }

    qjson_doc_t *j = qjson_parse(resp.body.data ? resp.body.data : "", resp.body.len);
    qhttp_resp_free(&resp);
    if (!j || !qjson_is_obj(qjson_root(j))) {
        qjson_free(j);
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, want_status, NULL,
                         "pairing: POST %s returned non-JSON", path);
    }
    if (json_out) *json_out = j; else qjson_free(j);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_register(const char *addr, quaderno_pin_cb pin_cb, void *pin_ud,
                                 quaderno_transport_t *transport,
                                 char **client_id_out, char **private_key_pem_out,
                                 char **public_key_pem_out,
                                 uint8_t **cert_der_out, size_t *cert_der_len_out,
                                 quaderno_error_t *err) {
    q_err_clear(err);
    if (!addr || !pin_cb || !client_id_out || !private_key_pem_out)
        return q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL, "invalid pairing arguments");

    char *priv_pem = NULL, *pub_pem = NULL;
    char client_id[37];
    q_crypto_uuid4(client_id);
    if (q_crypto_generate_keypair(&priv_pem, &pub_pem) != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "RSA key generation failed");

    qjson_doc_t *m1 = NULL, *m3 = NULL, *m5 = NULL;
    uint8_t *n1 = NULL, *mac = NULL, *yb = NULL;
    size_t n1_len = 0, mac_len = 0, yb_len = 0;
    uint8_t *m3_a = NULL, *e_hash = NULL, *m3hmac = NULL;
    size_t m3_a_len = 0, e_hash_len = 0, m3hmac_len = 0;
    uint8_t *wrapped_rs = NULL, *m5_a = NULL, *wrapped_es_cert = NULL, *m5hmac = NULL;
    size_t wrapped_rs_len = 0, m5_a_len = 0, wrapped_es_cert_len = 0, m5hmac_len = 0;
    uint8_t *es_cert = NULL, *wrapped_id = NULL, *cert_der = NULL;
    size_t es_cert_len = 0, wrapped_id_len = 0, cert_der_len = 0;
    qbuf_t tmp, body;
    qbuf_init(&tmp);
    qbuf_init(&body);

    quaderno_err_t rc = QUADERNO_OK;

    /* Cleanup any stale pairing UI first */
    {
        qhttp_resp_t cr;
        memset(&cr, 0, sizeof(cr));
        if (qhttp_reg_call(transport, addr, 10000, "PUT", "/register/cleanup", NULL, &cr, NULL) == QUADERNO_OK)
            qhttp_resp_free(&cr);
    }

    /* Step 1: POST /register/pin */
    rc = reg_post_json(transport, addr, "/register/pin", NULL, 200, &m1, err);
    if (rc != QUADERNO_OK) goto cleanup;
    if (decode_b64_field(m1, "a", &n1, &n1_len) != 0
        || decode_b64_field(m1, "b", &mac, &mac_len) != 0
        || decode_b64_field(m1, "c", &yb, &yb_len) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "pairing: malformed m1");
        goto cleanup;
    }

    uint8_t ya[257], zz[256], n2[16], dk[48];
    if (q_crypto_dh_exchange(yb, yb_len, ya, zz) != 0
        || q_crypto_rand_bytes(n2, sizeof(n2)) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: DH exchange failed");
        goto cleanup;
    }

    /* salt = n1 || mac || n2 */
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, mac, mac_len);
    qbuf_append(&tmp, n2, sizeof(n2));
    if (q_crypto_pbkdf2_sha256(zz, sizeof(zz), (const uint8_t *)tmp.data, tmp.len, 10000, dk, 48) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: PBKDF2 failed");
        goto cleanup;
    }
    const uint8_t *auth_key = dk;
    const uint8_t *kw_key = dk + 32;

    /* Step 2: POST /register/hash */
    uint8_t m2hmac[32];
    tmp.len = 0;
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, mac, mac_len);
    qbuf_append(&tmp, yb, yb_len);
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, mac, mac_len);
    qbuf_append(&tmp, ya, sizeof(ya));
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, m2hmac);

    {
        char *b_n1 = q_base64_encode(n1, n1_len);
        char *b_n2 = q_base64_encode(n2, sizeof(n2));
        char *b_mac = q_base64_encode(mac, mac_len);
        char *b_ya = q_base64_encode(ya, sizeof(ya));
        char *b_h = q_base64_encode(m2hmac, 32);
        body.len = 0;
        qbuf_append_fmt(&body, "{\"a\":\"%s\",\"b\":\"%s\",\"c\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}",
                        b_n1, b_n2, b_mac, b_ya, b_h);
        free(b_n1); free(b_n2); free(b_mac); free(b_ya); free(b_h);
    }

    rc = reg_post_json(transport, addr, "/register/hash", body.data, 200, &m3, err);
    if (rc != QUADERNO_OK) goto cleanup;
    if (decode_b64_field(m3, "a", &m3_a, &m3_a_len) != 0
        || decode_b64_field(m3, "b", &e_hash, &e_hash_len) != 0
        || decode_b64_field(m3, "e", &m3hmac, &m3hmac_len) != 0
        || m3_a_len != sizeof(n2) || !q_crypto_memeq(m3_a, n2, sizeof(n2))) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m3 nonce mismatch");
        goto cleanup;
    }

    uint8_t want_m3[32];
    tmp.len = 0;
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, mac, mac_len);
    qbuf_append(&tmp, ya, sizeof(ya));
    qbuf_append(&tmp, m2hmac, 32);
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, e_hash, e_hash_len);
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, want_m3);
    if (m3hmac_len != 32 || !q_crypto_memeq(m3hmac, want_m3, 32)) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m3 HMAC check failed");
        goto cleanup;
    }

    /* Step 3: read PIN and POST /register/ca */
    char pin[64] = { 0 };
    if (pin_cb(pin, sizeof(pin), pin_ud) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 0, NULL, "pairing cancelled by user");
        goto cleanup;
    }
    /* Trim whitespace from PIN */
    size_t plen = strlen(pin);
    while (plen > 0 && (pin[plen - 1] == '\n' || pin[plen - 1] == '\r' || pin[plen - 1] == ' '))
        pin[--plen] = '\0';

    uint8_t psk[32], rs[16], r_hash[32], m4hmac[32];
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)pin, plen, psk);
    if (q_crypto_rand_bytes(rs, sizeof(rs)) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: RNG failed");
        goto cleanup;
    }
    tmp.len = 0;
    qbuf_append(&tmp, rs, sizeof(rs));
    qbuf_append(&tmp, psk, 32);
    qbuf_append(&tmp, yb, yb_len);
    qbuf_append(&tmp, ya, sizeof(ya));
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, r_hash);

    if (q_crypto_wrap(rs, sizeof(rs), auth_key, kw_key, &wrapped_rs, &wrapped_rs_len) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: wrap failed");
        goto cleanup;
    }
    tmp.len = 0;
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, e_hash, e_hash_len);
    qbuf_append(&tmp, m3hmac, m3hmac_len);
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, r_hash, 32);
    qbuf_append(&tmp, wrapped_rs, wrapped_rs_len);
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, m4hmac);

    {
        char *b_n1 = q_base64_encode(n1, n1_len);
        char *b_rh = q_base64_encode(r_hash, 32);
        char *b_wr = q_base64_encode(wrapped_rs, wrapped_rs_len);
        char *b_h = q_base64_encode(m4hmac, 32);
        body.len = 0;
        qbuf_append_fmt(&body, "{\"a\":\"%s\",\"b\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}",
                        b_n1, b_rh, b_wr, b_h);
        free(b_n1); free(b_rh); free(b_wr); free(b_h);
    }

    rc = reg_post_json(transport, addr, "/register/ca", body.data, 200, &m5, err);
    if (rc != QUADERNO_OK) goto cleanup;
    if (decode_b64_field(m5, "a", &m5_a, &m5_a_len) != 0
        || decode_b64_field(m5, "d", &wrapped_es_cert, &wrapped_es_cert_len) != 0
        || decode_b64_field(m5, "e", &m5hmac, &m5hmac_len) != 0
        || m5_a_len != sizeof(n2) || !q_crypto_memeq(m5_a, n2, sizeof(n2))) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m5 nonce mismatch");
        goto cleanup;
    }

    uint8_t want_m5[32];
    tmp.len = 0;
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, r_hash, 32);
    qbuf_append(&tmp, wrapped_rs, wrapped_rs_len);
    qbuf_append(&tmp, m4hmac, 32);
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, wrapped_es_cert, wrapped_es_cert_len);
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, want_m5);
    if (m5hmac_len != 32 || !q_crypto_memeq(m5hmac, want_m5, 32)) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m5 HMAC check failed");
        goto cleanup;
    }

    if (q_crypto_unwrap(wrapped_es_cert, wrapped_es_cert_len, auth_key, kw_key,
                        &es_cert, &es_cert_len) != 0 || es_cert_len < 16) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: failed to unwrap cert");
        goto cleanup;
    }

    /* Verify device PIN proof: e_hash == HMAC(auth_key, es || psk || yb || ya) */
    uint8_t want_eh[32];
    tmp.len = 0;
    qbuf_append(&tmp, es_cert, 16);
    qbuf_append(&tmp, psk, 32);
    qbuf_append(&tmp, yb, yb_len);
    qbuf_append(&tmp, ya, sizeof(ya));
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, want_eh);
    if (e_hash_len != 32 || !q_crypto_memeq(e_hash, want_eh, 32)) {
        rc = q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: device failed PIN proof");
        goto cleanup;
    }

    /* Step 4: wrap(client_id || pub_pem) and POST /register */
    tmp.len = 0;
    qbuf_append(&tmp, client_id, 36);
    qbuf_append_str(&tmp, pub_pem);
    if (q_crypto_wrap((const uint8_t *)tmp.data, tmp.len, auth_key, kw_key,
                      &wrapped_id, &wrapped_id_len) != 0) {
        rc = q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: wrap client key failed");
        goto cleanup;
    }

    uint8_t m6hmac[32];
    tmp.len = 0;
    qbuf_append(&tmp, n2, sizeof(n2));
    qbuf_append(&tmp, wrapped_es_cert, wrapped_es_cert_len);
    qbuf_append(&tmp, m5hmac, m5hmac_len);
    qbuf_append(&tmp, n1, n1_len);
    qbuf_append(&tmp, wrapped_id, wrapped_id_len);
    q_crypto_hmac_sha256(auth_key, 32, (const uint8_t *)tmp.data, tmp.len, m6hmac);

    {
        char *b_n1 = q_base64_encode(n1, n1_len);
        char *b_wd = q_base64_encode(wrapped_id, wrapped_id_len);
        char *b_h = q_base64_encode(m6hmac, 32);
        body.len = 0;
        qbuf_append_fmt(&body, "{\"a\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}", b_n1, b_wd, b_h);
        free(b_n1); free(b_wd); free(b_h);
    }

    rc = reg_post_json(transport, addr, "/register", body.data, 204, NULL, err);
    if (rc != QUADERNO_OK) goto cleanup;

    /* Convert returned device cert (PEM or DER) to canonical DER if valid */
    if (es_cert_len > 16) {
        if (q_cert_to_der(es_cert + 16, es_cert_len - 16, &cert_der, &cert_der_len) != 0) {
            /* Keep raw bytes if unreadable (caller can check) */
            cert_der = NULL;
            cert_der_len = 0;
        }
    }

    *client_id_out = q_strdup(client_id);
    *private_key_pem_out = priv_pem; priv_pem = NULL;
    if (public_key_pem_out) { *public_key_pem_out = pub_pem; pub_pem = NULL; }
    if (cert_der_out) { *cert_der_out = cert_der; cert_der = NULL; }
    if (cert_der_len_out) *cert_der_len_out = cert_der_len;

cleanup:
    {
        qhttp_resp_t cr;
        memset(&cr, 0, sizeof(cr));
        if (qhttp_reg_call(transport, addr, 10000, "PUT", "/register/cleanup", NULL, &cr, NULL) == QUADERNO_OK)
            qhttp_resp_free(&cr);
    }
    qjson_free(m1); qjson_free(m3); qjson_free(m5);
    free(n1); free(mac); free(yb);
    free(m3_a); free(e_hash); free(m3hmac);
    free(wrapped_rs); free(m5_a); free(wrapped_es_cert); free(m5hmac);
    free(es_cert); free(wrapped_id); free(cert_der);
    free(priv_pem); free(pub_pem);
    qbuf_free(&tmp); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_pair(const quaderno_options_t *opts, quaderno_pin_cb pin_cb,
                             void *pin_ud, int force, quaderno_error_t *err) {
    q_err_clear(err);
    char *def_dir = NULL;
    const char *dir = (opts && opts->config_dir) ? opts->config_dir : (def_dir = quaderno_default_config_dir());
    if (!dir) return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "cannot determine config directory");

    if (!force && q_creds_exists(dir)) {
        free(def_dir);
        return q_err_set(err, QUADERNO_ERR_PAIRING, 0, NULL,
                         "already paired in %s (pass force=1 to replace)", dir);
    }

    char addr_buf[256] = { 0 };
    const char *addr = (opts && opts->addr) ? opts->addr : NULL;
    if (!addr) {
        char derr[200] = { 0 };
        quaderno_conn_mode_t mode = opts ? opts->conn_mode : QUADERNO_CONN_AUTO;
        if (quaderno_discover_addr(mode, opts ? opts->serial_hint : NULL,
                                   addr_buf, sizeof(addr_buf),
                                   opts && opts->timeout_ms > 0 ? opts->timeout_ms : 15000,
                                   derr, sizeof(derr)) != 0) {
            free(def_dir);
            return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL, "%s", derr);
        }
        addr = addr_buf;
    }

    /* Fetch serial from /register/information if available */
    char serial[64] = { 0 };
    {
        qhttp_resp_t r;
        memset(&r, 0, sizeof(r));
        if (qhttp_reg_call(opts ? opts->transport : NULL, addr, 10000,
                           "GET", "/register/information", NULL, &r, NULL) == QUADERNO_OK) {
            if (r.status == 200 && r.body.data) {
                qjson_doc_t *j = qjson_parse(r.body.data, r.body.len);
                const char *s = j ? qjson_str(qjson_root(j), "serial_number") : NULL;
                if (s) q_strlcpy(serial, s, sizeof(serial));
                qjson_free(j);
            }
            qhttp_resp_free(&r);
        }
    }

    char *cid = NULL, *priv = NULL, *pub = NULL;
    uint8_t *cert = NULL;
    size_t cert_len = 0;
    quaderno_err_t rc = quaderno_register(addr, pin_cb, pin_ud, opts ? opts->transport : NULL,
                                          &cid, &priv, &pub, &cert, &cert_len, err);
    if (rc == QUADERNO_OK) {
        rc = q_creds_save(dir, cid, priv, pub, cert, cert_len, serial, err);
    }
    free(cid); free(priv); free(pub); free(cert); free(def_dir);
    return rc;
}
