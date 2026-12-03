/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * pairing.c — 4-step Diffie-Hellman + PIN pairing protocol over HTTP port 8080.
 */

#include "session_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct pairing_ctx {
    char     client_id[37];
    char    *priv_pem;
    char    *pub_pem;

    /* Step 1: device challenge + DH key agreement */
    uint8_t *n1;
    size_t   n1_len;
    uint8_t *mac;
    size_t   mac_len;
    uint8_t *yb;
    size_t   yb_len;
    uint8_t  ya[257];
    uint8_t  zz[256];
    uint8_t  n2[16];
    uint8_t  dk[48]; /* auth_key[0..31] || kw_key[32..47] */

    /* Step 2: mutual hash exchange */
    uint8_t  m2hmac[32];
    uint8_t *e_hash;
    size_t   e_hash_len;
    uint8_t *m3hmac;
    size_t   m3hmac_len;

    /* Step 3: PIN proof & certificate unwrap */
    uint8_t  psk[32];
    uint8_t  rs[16];
    uint8_t  r_hash[32];
    uint8_t *wrapped_rs;
    size_t   wrapped_rs_len;
    uint8_t  m4hmac[32];
    uint8_t *wrapped_es_cert;
    size_t   wrapped_es_cert_len;
    uint8_t *m5hmac;
    size_t   m5hmac_len;
    uint8_t *es_cert;
    size_t   es_cert_len;

    /* Step 4: client key registration & canonical device cert */
    uint8_t *wrapped_id;
    size_t   wrapped_id_len;
    uint8_t *cert_der;
    size_t   cert_der_len;
} pairing_ctx_t;

static const uint8_t *pair_auth_key(const pairing_ctx_t *p) { return p->dk; }
static const uint8_t *pair_kw_key(const pairing_ctx_t *p)   { return p->dk + 32; }

static void pairing_ctx_cleanup(pairing_ctx_t *p) {
    q_cleanse(p->zz, sizeof(p->zz));
    q_cleanse(p->dk, sizeof(p->dk));
    q_cleanse(p->psk, sizeof(p->psk));
    q_cleanse(p->rs, sizeof(p->rs));
    free(p->n1);
    free(p->mac);
    free(p->yb);
    free(p->e_hash);
    free(p->m3hmac);
    free(p->wrapped_rs);
    free(p->wrapped_es_cert);
    free(p->m5hmac);
    q_free_secret_buf(p->es_cert, p->es_cert_len);
    free(p->wrapped_id);
    free(p->cert_der);
    q_free_secret_str(p->priv_pem);
    free(p->pub_pem);
    memset(p, 0, sizeof(*p));
}

static int decode_b64_field(const qjson_doc_t *doc, const char *key,
                            uint8_t **out, size_t *len_out) {
    const char *s = qjson_str(qjson_root(doc), key);
    if (!s) return -1;
    return q_base64_decode(s, out, len_out);
}

static const char *trim_pin(const char *pin, size_t *len_out) {
    const char *s = pin;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r'
                       || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        len--;
    }
    *len_out = len;
    return s;
}

static void reg_cleanup_best_effort(quaderno_transport_t *transport, const char *addr) {
    qhttp_resp_t cr;
    memset(&cr, 0, sizeof(cr));
    if (qhttp_reg_call(transport, addr, Q_PAIR_CLEANUP_TIMEOUT_MS,
                       "PUT", "/register/cleanup", NULL, &cr, NULL) == QUADERNO_OK)
        qhttp_resp_free(&cr);
}

static quaderno_err_t reg_post_json(quaderno_transport_t *transport, const char *addr,
                                    const char *path, const char *body_json, int want_status,
                                    qjson_doc_t **json_out, quaderno_error_t *err) {
    qhttp_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    quaderno_err_t rc = qhttp_reg_call(transport, addr, Q_PAIR_HTTP_TIMEOUT_MS,
                                       "POST", path, body_json, &resp, err);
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

static quaderno_err_t pair_step1_pin_and_dh(pairing_ctx_t *p, quaderno_transport_t *transport,
                                            const char *addr, quaderno_error_t *err) {
    qjson_doc_t *m1 = NULL;
    quaderno_err_t rc = reg_post_json(transport, addr, "/register/pin", NULL, 200, &m1, err);
    if (rc != QUADERNO_OK) return rc;

    int ok = (decode_b64_field(m1, "a", &p->n1, &p->n1_len) == 0
              && decode_b64_field(m1, "b", &p->mac, &p->mac_len) == 0
              && decode_b64_field(m1, "c", &p->yb, &p->yb_len) == 0);
    qjson_free(m1);
    if (!ok)
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "pairing: malformed m1");
    if (p->yb_len > 512)
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL,
                         "pairing: device sent an oversized DH value");

    if (q_crypto_dh_exchange(p->yb, p->yb_len, p->ya, p->zz) != 0
        || q_crypto_rand_bytes(p->n2, sizeof(p->n2)) != 0) {
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: DH exchange failed");
    }

    /* Derive auth_key (32 B) || kw_key (16 B) from zz with salt = n1 || mac || n2 */
    qbuf_t salt;
    qbuf_init(&salt);
    if (qbuf_append(&salt, p->n1, p->n1_len) != 0
        || qbuf_append(&salt, p->mac, p->mac_len) != 0
        || qbuf_append(&salt, p->n2, sizeof(p->n2)) != 0) {
        qbuf_free(&salt);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    int kdf_rc = q_crypto_pbkdf2_sha256(p->zz, sizeof(p->zz),
                                        (const uint8_t *)salt.data, salt.len,
                                        10000, p->dk, sizeof(p->dk));
    qbuf_free(&salt);
    if (kdf_rc != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: PBKDF2 failed");
    return QUADERNO_OK;
}

static quaderno_err_t pair_step2_hash_exchange(pairing_ctx_t *p, quaderno_transport_t *transport,
                                               const char *addr, quaderno_error_t *err) {
    qbuf_t tmp, body;
    qbuf_init(&tmp);
    qbuf_init(&body);

    if (qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->mac, p->mac_len) != 0
        || qbuf_append(&tmp, p->yb, p->yb_len) != 0
        || qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->mac, p->mac_len) != 0
        || qbuf_append(&tmp, p->ya, sizeof(p->ya)) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, p->m2hmac) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: HMAC failed");
    }

    char *b_n1 = q_base64_encode(p->n1, p->n1_len);
    char *b_n2 = q_base64_encode(p->n2, sizeof(p->n2));
    char *b_mac = q_base64_encode(p->mac, p->mac_len);
    char *b_ya = q_base64_encode(p->ya, sizeof(p->ya));
    char *b_h = q_base64_encode(p->m2hmac, 32);
    int ok = (b_n1 && b_n2 && b_mac && b_ya && b_h
              && qbuf_append_fmt(&body, "{\"a\":\"%s\",\"b\":\"%s\",\"c\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}",
                                 b_n1, b_n2, b_mac, b_ya, b_h) == 0);
    free(b_n1); free(b_n2); free(b_mac); free(b_ya); free(b_h);
    if (!ok || !body.data) {
        qbuf_free(&tmp); qbuf_free(&body);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qjson_doc_t *m3 = NULL;
    quaderno_err_t rc = reg_post_json(transport, addr, "/register/hash", body.data, 200, &m3, err);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) { qbuf_free(&tmp); return rc; }

    uint8_t *m3_a = NULL;
    size_t m3_a_len = 0;
    int m3_ok = (decode_b64_field(m3, "a", &m3_a, &m3_a_len) == 0
                 && decode_b64_field(m3, "b", &p->e_hash, &p->e_hash_len) == 0
                 && decode_b64_field(m3, "e", &p->m3hmac, &p->m3hmac_len) == 0
                 && m3_a_len == sizeof(p->n2)
                 && q_crypto_memeq(m3_a, p->n2, sizeof(p->n2)));
    free(m3_a);
    qjson_free(m3);
    if (!m3_ok) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m3 nonce mismatch");
    }

    uint8_t want_m3[32];
    tmp.len = 0;
    if (qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->mac, p->mac_len) != 0
        || qbuf_append(&tmp, p->ya, sizeof(p->ya)) != 0
        || qbuf_append(&tmp, p->m2hmac, 32) != 0
        || qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->e_hash, p->e_hash_len) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, want_m3) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: HMAC failed");
    }
    qbuf_free(&tmp);
    if (p->m3hmac_len != 32 || !q_crypto_memeq(p->m3hmac, want_m3, 32))
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m3 HMAC check failed");
    return QUADERNO_OK;
}

static quaderno_err_t pair_build_ca_request(pairing_ctx_t *p, quaderno_pin_cb pin_cb,
                                            void *pin_ud, qbuf_t *body, quaderno_error_t *err) {
    char pin[64] = { 0 };
    if (pin_cb(pin, sizeof(pin), pin_ud) != 0) {
        q_cleanse(pin, sizeof(pin));
        return q_err_set(err, QUADERNO_ERR_PAIRING, 0, NULL, "pairing cancelled by user");
    }
    pin[sizeof(pin) - 1] = '\0';
    size_t plen = 0;
    const char *pstart = trim_pin(pin, &plen);
    if (plen == 0) {
        q_cleanse(pin, sizeof(pin));
        return q_err_set(err, QUADERNO_ERR_PAIRING, 0, NULL, "pairing: empty PIN");
    }
    int psk_rc = q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)pstart, plen, p->psk);
    q_cleanse(pin, sizeof(pin));
    if (psk_rc != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: PIN HMAC failed");

    if (q_crypto_rand_bytes(p->rs, sizeof(p->rs)) != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: RNG failed");

    qbuf_t tmp;
    qbuf_init(&tmp);
    if (qbuf_append(&tmp, p->rs, sizeof(p->rs)) != 0
        || qbuf_append(&tmp, p->psk, 32) != 0
        || qbuf_append(&tmp, p->yb, p->yb_len) != 0
        || qbuf_append(&tmp, p->ya, sizeof(p->ya)) != 0) {
        q_cleanse(tmp.data, tmp.cap);
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, p->r_hash) != 0) {
        q_cleanse(tmp.data, tmp.cap);
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: r_hash HMAC failed");
    }

    if (q_crypto_wrap(p->rs, sizeof(p->rs), pair_auth_key(p), pair_kw_key(p),
                      &p->wrapped_rs, &p->wrapped_rs_len) != 0) {
        q_cleanse(tmp.data, tmp.cap);
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: wrap failed");
    }

    tmp.len = 0;
    if (qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->e_hash, p->e_hash_len) != 0
        || qbuf_append(&tmp, p->m3hmac, p->m3hmac_len) != 0
        || qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->r_hash, 32) != 0
        || qbuf_append(&tmp, p->wrapped_rs, p->wrapped_rs_len) != 0) {
        q_cleanse(tmp.data, tmp.cap);
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    int m4_rc = q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, p->m4hmac);
    q_cleanse(tmp.data, tmp.cap);
    qbuf_free(&tmp);
    if (m4_rc != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: m4 HMAC failed");

    char *b_n1 = q_base64_encode(p->n1, p->n1_len);
    char *b_rh = q_base64_encode(p->r_hash, 32);
    char *b_wr = q_base64_encode(p->wrapped_rs, p->wrapped_rs_len);
    char *b_h = q_base64_encode(p->m4hmac, 32);
    int ok = (b_n1 && b_rh && b_wr && b_h
              && qbuf_append_fmt(body, "{\"a\":\"%s\",\"b\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}",
                                 b_n1, b_rh, b_wr, b_h) == 0);
    free(b_n1); free(b_rh); free(b_wr); free(b_h);
    if (!ok || !body->data)
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    return QUADERNO_OK;
}

static quaderno_err_t pair_step3_pin_and_ca(pairing_ctx_t *p, quaderno_transport_t *transport,
                                            const char *addr, quaderno_pin_cb pin_cb,
                                            void *pin_ud, quaderno_error_t *err) {
    qbuf_t body;
    qbuf_init(&body);
    quaderno_err_t rc = pair_build_ca_request(p, pin_cb, pin_ud, &body, err);
    if (rc != QUADERNO_OK) { qbuf_free(&body); return rc; }

    qjson_doc_t *m5 = NULL;
    rc = reg_post_json(transport, addr, "/register/ca", body.data, 200, &m5, err);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;

    uint8_t *m5_a = NULL;
    size_t m5_a_len = 0;
    int m5_ok = (decode_b64_field(m5, "a", &m5_a, &m5_a_len) == 0
                 && decode_b64_field(m5, "d", &p->wrapped_es_cert, &p->wrapped_es_cert_len) == 0
                 && decode_b64_field(m5, "e", &p->m5hmac, &p->m5hmac_len) == 0
                 && m5_a_len == sizeof(p->n2)
                 && q_crypto_memeq(m5_a, p->n2, sizeof(p->n2)));
    free(m5_a);
    qjson_free(m5);
    if (!m5_ok)
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m5 nonce mismatch");

    qbuf_t tmp;
    qbuf_init(&tmp);
    if (qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->r_hash, 32) != 0
        || qbuf_append(&tmp, p->wrapped_rs, p->wrapped_rs_len) != 0
        || qbuf_append(&tmp, p->m4hmac, 32) != 0
        || qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->wrapped_es_cert, p->wrapped_es_cert_len) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    uint8_t want_m5[32];
    if (q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, want_m5) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: m5 HMAC failed");
    }
    if (p->m5hmac_len != 32 || !q_crypto_memeq(p->m5hmac, want_m5, 32)) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: m5 HMAC check failed");
    }

    if (q_crypto_unwrap(p->wrapped_es_cert, p->wrapped_es_cert_len,
                        pair_auth_key(p), pair_kw_key(p),
                        &p->es_cert, &p->es_cert_len) != 0 || p->es_cert_len < 16) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: failed to unwrap cert");
    }

    /* Verify device PIN proof: e_hash == HMAC(auth_key, es || psk || yb || ya) */
    uint8_t want_eh[32];
    tmp.len = 0;
    if (qbuf_append(&tmp, p->es_cert, 16) != 0
        || qbuf_append(&tmp, p->psk, 32) != 0
        || qbuf_append(&tmp, p->yb, p->yb_len) != 0
        || qbuf_append(&tmp, p->ya, sizeof(p->ya)) != 0) {
        q_cleanse(tmp.data, tmp.cap);
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    int eh_rc = q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, want_eh);
    q_cleanse(tmp.data, tmp.cap);
    qbuf_free(&tmp);
    if (eh_rc != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: e_hash HMAC failed");
    if (p->e_hash_len != 32 || !q_crypto_memeq(p->e_hash, want_eh, 32))
        return q_err_set(err, QUADERNO_ERR_PAIRING, 200, NULL, "pairing: device failed PIN proof");
    return QUADERNO_OK;
}

static quaderno_err_t pair_step4_register_key(pairing_ctx_t *p, quaderno_transport_t *transport,
                                              const char *addr, quaderno_error_t *err) {
    /* Fail closed before registering our public key if the device's X.509 cert is missing/corrupt */
    if (p->es_cert_len <= 16
        || q_cert_to_der(p->es_cert + 16, p->es_cert_len - 16, &p->cert_der, &p->cert_der_len) != 0) {
        return q_err_set(err, QUADERNO_ERR_CERT, 200, NULL,
                         "pairing: device returned missing or invalid X.509 certificate");
    }

    qbuf_t tmp, body;
    qbuf_init(&tmp);
    qbuf_init(&body);

    if (qbuf_append(&tmp, p->client_id, 36) != 0
        || qbuf_append_str(&tmp, p->pub_pem) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (q_crypto_wrap((const uint8_t *)tmp.data, tmp.len, pair_auth_key(p), pair_kw_key(p),
                      &p->wrapped_id, &p->wrapped_id_len) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: wrap client key failed");
    }

    uint8_t m6hmac[32];
    tmp.len = 0;
    if (qbuf_append(&tmp, p->n2, sizeof(p->n2)) != 0
        || qbuf_append(&tmp, p->wrapped_es_cert, p->wrapped_es_cert_len) != 0
        || qbuf_append(&tmp, p->m5hmac, p->m5hmac_len) != 0
        || qbuf_append(&tmp, p->n1, p->n1_len) != 0
        || qbuf_append(&tmp, p->wrapped_id, p->wrapped_id_len) != 0) {
        qbuf_free(&tmp);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    int m6_rc = q_crypto_hmac_sha256(pair_auth_key(p), 32, (const uint8_t *)tmp.data, tmp.len, m6hmac);
    qbuf_free(&tmp);
    if (m6_rc != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "pairing: m6 HMAC failed");

    char *b_n1 = q_base64_encode(p->n1, p->n1_len);
    char *b_wd = q_base64_encode(p->wrapped_id, p->wrapped_id_len);
    char *b_h = q_base64_encode(m6hmac, 32);
    int ok = (b_n1 && b_wd && b_h
              && qbuf_append_fmt(&body, "{\"a\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}", b_n1, b_wd, b_h) == 0);
    free(b_n1); free(b_wd); free(b_h);
    if (!ok || !body.data) {
        qbuf_free(&body);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    quaderno_err_t rc = reg_post_json(transport, addr, "/register", body.data, 204, NULL, err);
    qbuf_free(&body);
    return rc;
}

/**
 * Orchestrate the 4-step Diffie-Hellman + PIN pairing handshake over HTTP :8080:
 *
 *   Host                                          QUADERNO (:8080)
 *    |--- PUT /register/cleanup (best-effort) ------->|
 *    |                                                |
 *    |--- [Step 1] POST /register/pin --------------->|
 *    |<-- m1: { n1, mac, yb } ------------------------| (displays 8-digit PIN)
 *    |  DH(yb) -> (ya, zz); PBKDF2(zz, n1||mac||n2) -> (auth_key, kw_key)
 *    |                                                |
 *    |--- [Step 2] POST /register/hash (m2 + hmac) -->|
 *    |<-- m3: { n2, e_hash, m3hmac } -----------------|
 *    |  verify n2 & m3hmac                            |
 *    |                                                |
 *    |  pin_cb() -> psk = HMAC(auth_key, PIN)         |
 *    |--- [Step 3] POST /register/ca (r_hash, rs) --->| (403/40301 => WRONG_PIN)
 *    |<-- m5: { n2, wrap(es || cert), m5hmac } -------|
 *    |  verify m5hmac, unwrap es||cert, verify e_hash |
 *    |                                                |
 *    |--- [Step 4] POST /register (wrap(id||pub)) --->|
 *    |<-- HTTP 204 -----------------------------------|
 *    |                                                |
 *    |--- PUT /register/cleanup (always) ------------>|
 *    |  pairing_ctx_cleanup(): cleanse zz, dk, psk, rs, es_cert, priv_pem
 *
 * Errors: INVALID_ARG, CRYPTO, PROTOCOL, WRONG_PIN, PAIRING, UNREACHABLE, NOMEM.
 */
quaderno_err_t quaderno_register(const char *addr, quaderno_pin_cb pin_cb, void *pin_ud,
                                 quaderno_transport_t *transport,
                                 char **client_id_out, char **private_key_pem_out,
                                 char **public_key_pem_out,
                                 uint8_t **cert_der_out, size_t *cert_der_len_out,
                                 quaderno_error_t *err) {
    q_err_clear(err);
    if (!addr || !pin_cb || !client_id_out || !private_key_pem_out)
        return q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL, "invalid pairing arguments");

    pairing_ctx_t p;
    memset(&p, 0, sizeof(p));
    if (q_crypto_uuid4(p.client_id) != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "UUID RNG failed");
    if (q_crypto_generate_keypair(&p.priv_pem, &p.pub_pem) != 0)
        return q_err_set(err, QUADERNO_ERR_CRYPTO, 0, NULL, "RSA key generation failed");

    reg_cleanup_best_effort(transport, addr);

    quaderno_err_t rc = pair_step1_pin_and_dh(&p, transport, addr, err);
    if (rc == QUADERNO_OK) rc = pair_step2_hash_exchange(&p, transport, addr, err);
    if (rc == QUADERNO_OK) rc = pair_step3_pin_and_ca(&p, transport, addr, pin_cb, pin_ud, err);
    if (rc == QUADERNO_OK) rc = pair_step4_register_key(&p, transport, addr, err);

    if (rc == QUADERNO_OK) {
        char *cid_dup = q_strdup(p.client_id);
        if (!cid_dup) {
            rc = q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        } else {
            *client_id_out = cid_dup;
            *private_key_pem_out = p.priv_pem; p.priv_pem = NULL;
            if (public_key_pem_out) { *public_key_pem_out = p.pub_pem; p.pub_pem = NULL; }
            if (cert_der_out) { *cert_der_out = p.cert_der; p.cert_der = NULL; }
            if (cert_der_len_out) *cert_der_len_out = p.cert_der_len;
        }
    }

    reg_cleanup_best_effort(transport, addr);
    pairing_ctx_cleanup(&p);
    return rc;
}

static quaderno_err_t resolve_pair_addr(const quaderno_options_t *opts, char *addr_buf,
                                        size_t addr_cap, const char **addr_out,
                                        quaderno_error_t *err) {
    if (opts->addr && opts->addr[0]) {
        const char *s = opts->addr;
        size_t n = strlen(s);
        if (n >= 2 && s[0] == '[' && s[n - 1] == ']') {
            if (n - 2 >= addr_cap) {
                return q_err_set(err, QUADERNO_ERR_BUFFER_TOO_SMALL, 0, NULL,
                                 "explicit address too long");
            }
            memcpy(addr_buf, s + 1, n - 2);
            addr_buf[n - 2] = '\0';
            *addr_out = addr_buf;
            return QUADERNO_OK;
        }
        *addr_out = s;
        return QUADERNO_OK;
    }
    char derr[200] = { 0 };
    quaderno_discover_opts_t dopts;
    quaderno_discover_opts_init(&dopts);
    dopts.mode = opts->conn_mode;
    dopts.serial_hint = opts->serial_hint;
    dopts.timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : 0;
    dopts.discovery = opts->discovery;
    quaderno_err_t drc = quaderno_discover_ex(&dopts, addr_buf, addr_cap, derr, sizeof(derr));
    if (drc != QUADERNO_OK)
        return q_err_set(err, drc, 0, NULL, "%s", derr[0] ? derr : "device discovery failed");
    *addr_out = addr_buf;
    return QUADERNO_OK;
}

static void fetch_pair_serial(quaderno_transport_t *transport, const char *addr,
                              char *serial_out, size_t serial_cap) {
    serial_out[0] = '\0';
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    if (qhttp_reg_call(transport, addr, Q_PAIR_CLEANUP_TIMEOUT_MS, "GET", "/register/information",
                       NULL, &r, NULL) != QUADERNO_OK) {
        return;
    }
    if (r.status == 200 && r.body.data) {
        qjson_doc_t *j = qjson_parse(r.body.data, r.body.len);
        const char *s = j ? qjson_str(qjson_root(j), "serial_number") : NULL;
        if (s) q_strlcpy(serial_out, s, serial_cap);
        qjson_free(j);
    }
    qhttp_resp_free(&r);
}

static quaderno_err_t verify_paired_session(const char *addr, const char *cid,
                                            const char *priv_pem,
                                            const uint8_t *cert_der, size_t cert_len,
                                            quaderno_transport_t *owned_transport,
                                            int timeout_ms, quaderno_error_t *err) {
    quaderno_options_t vopts;
    quaderno_options_init(&vopts);
    vopts.addr = addr;
    vopts.conn_mode = QUADERNO_CONN_DIRECT;
    vopts.client_id = cid;
    vopts.private_key_pem = priv_pem;
    vopts.pinned_cert_der = cert_der;
    vopts.pinned_cert_len = cert_len;
    vopts.timeout_ms = timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    vopts.transport = owned_transport; /* ownership transfers into quaderno_connect */
    quaderno_t *verify = quaderno_connect(&vopts, err);
    if (!verify)
        return (err && err->code != QUADERNO_OK) ? err->code : QUADERNO_ERR_AUTH;
    quaderno_free(verify);
    return QUADERNO_OK;
}

/**
 * High-level pairing orchestrator:
 *   1. Validate extensible quaderno_options_t and take ownership of transport & discovery.
 *   2. Resolve config_dir and guard against overwriting existing creds (unless force != 0).
 *   3. Discover device address if opts->addr is NULL, and opportunistically fetch serial.
 *   4. Run quaderno_register() over HTTP :8080.
 *   5. Persist credentials atomically (0700 dir, 0600 privatekey.dat, canonical DER cert).
 *   6. ALWAYS verify HTTPS :8443 login + cert pinning through the same transport (LSP!).
 *   7. Cache validated Wi-Fi address into wifi_addr.dat.
 */
quaderno_err_t quaderno_pair(const quaderno_options_t *raw_opts, quaderno_pin_cb pin_cb,
                             void *pin_ud, int force, quaderno_error_t *err) {
    q_err_clear(err);

    quaderno_options_t opts;
    if (q_read_extensible_opts(raw_opts, raw_opts ? raw_opts->struct_size : 0,
                               &opts, sizeof(opts)) != QUADERNO_OK) {
        return q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL,
                         "invalid quaderno_options_t struct_size");
    }

    quaderno_transport_t *transport = opts.transport;
    quaderno_discovery_t *discovery = opts.discovery;

    char *def_dir = NULL;
    const char *dir = opts.config_dir ? opts.config_dir : (def_dir = quaderno_default_config_dir());
    if (!dir) {
        if (transport) { transport->close(transport->ctx); transport->destroy(transport->ctx); }
        if (discovery) discovery->destroy(discovery->ctx);
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "cannot determine config directory");
    }

    if (!force && q_creds_exists(dir)) {
        if (transport) { transport->close(transport->ctx); transport->destroy(transport->ctx); }
        if (discovery) discovery->destroy(discovery->ctx);
        free(def_dir);
        return q_err_set(err, QUADERNO_ERR_PAIRING, 0, NULL,
                         "already paired in %s (pass force=1 to replace)", dir);
    }

    char addr_buf[256] = { 0 };
    const char *addr = NULL;
    quaderno_err_t rc = resolve_pair_addr(&opts, addr_buf, sizeof(addr_buf), &addr, err);
    if (discovery) {
        discovery->destroy(discovery->ctx);
        discovery = NULL;
    }
    if (rc != QUADERNO_OK) {
        if (transport) { transport->close(transport->ctx); transport->destroy(transport->ctx); }
        free(def_dir);
        return rc;
    }

    char serial[64] = { 0 };
    fetch_pair_serial(transport, addr, serial, sizeof(serial));

    char *cid = NULL, *priv = NULL, *pub = NULL;
    uint8_t *cert = NULL;
    size_t cert_len = 0;
    rc = quaderno_register(addr, pin_cb, pin_ud, transport,
                           &cid, &priv, &pub, &cert, &cert_len, err);
    if (rc == QUADERNO_OK) {
        /* Verify HTTPS :8443 auth + TLS cert pinning in memory BEFORE writing to disk so
         * failed verification never clobbers existing working credentials. */
        rc = verify_paired_session(addr, cid, priv, cert, cert_len,
                                   transport, opts.timeout_ms, err);
        transport = NULL;
    }
    if (rc == QUADERNO_OK)
        rc = q_creds_save(dir, cid, priv, pub, cert, cert_len, serial, err);
    if (rc == QUADERNO_OK && quaderno_is_wifi_addr(addr))
        q_creds_save_wifi_addr(dir, addr);

    if (transport) {
        transport->close(transport->ctx);
        transport->destroy(transport->ctx);
    }
    free(cid); q_free_secret_str(priv); free(pub); free(cert); free(def_dir);
    return rc;
}
