/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_libquaderno.c — Comprehensive offline C11 test suite for libquaderno.
 *
 * Uses an in-memory mock quaderno_transport_t speaking real HTTP/1.1 bytes so
 * every protocol layer (HTTP framing, cookies, re-auth, TLS cert pinning,
 * 4-step DH+PIN pairing, credential storage, and API v2.1 endpoints) is tested
 * deterministically without network or hardware.
 */

#include "internal.h"
#include "quaderno.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#  include <direct.h>
#  include <process.h>
#else
#  include <sys/stat.h>
#  include <unistd.h>
#endif

/* ==========================================================================
 * Portable temp dir/file helpers (MSVC has no mkdtemp/mkstemp/unistd.h)
 * ========================================================================== */

#if defined(_WIN32)
#  define test_rmdir _rmdir
static void test_tmp_path(char *buf, size_t cap, const char *prefix) {
    static unsigned counter = 0;
    const char *base = getenv("TEMP");
    if (!base || !base[0]) base = getenv("TMP");
    if (!base || !base[0]) base = ".";
    snprintf(buf, cap, "%s\\%s_%d_%u", base, prefix, _getpid(), counter++);
}
#else
#  define test_rmdir rmdir
#endif

/* Create a fresh, empty temp directory named after `prefix`; returns `buf` or NULL. */
static char *test_mkdtemp(char *buf, size_t cap, const char *prefix) {
#if defined(_WIN32)
    for (int i = 0; i < 100; ++i) {
        test_tmp_path(buf, cap, prefix);
        if (_mkdir(buf) == 0) return buf;
        if (errno != EEXIST) return NULL;
    }
    return NULL;
#else
    snprintf(buf, cap, "/tmp/%s_XXXXXX", prefix);
    return mkdtemp(buf);
#endif
}

/* Create a fresh temp file holding `data`; its path is written to `buf`. */
static void test_write_tmpfile(char *buf, size_t cap, const char *prefix,
                               const char *data, size_t len) {
#if defined(_WIN32)
    FILE *f = NULL;
    for (int i = 0; i < 100 && !f; ++i) {
        test_tmp_path(buf, cap, prefix);
        f = fopen(buf, "wbx");
    }
    assert(f != NULL);
    assert(fwrite(data, 1, len, f) == len);
    assert(fclose(f) == 0);
#else
    snprintf(buf, cap, "/tmp/%s_XXXXXX", prefix);
    int fd = mkstemp(buf);
    assert(fd >= 0);
    assert(write(fd, data, len) == (ssize_t)len);
    assert(close(fd) == 0);
#endif
}

/* ==========================================================================
 * Generic in-memory HTTP/1.1 mock transport
 * ========================================================================== */

typedef struct mock_req {
    char   method[16];
    char   path[1024];
    char   headers[4096];
    char  *body;
    size_t body_len;
} mock_req_t;

typedef void (*mock_handler_fn)(const mock_req_t *req, void *ud,
                                int *status, char *extra_hdrs, size_t extra_cap,
                                qbuf_t *resp_body);

typedef struct mock_transport {
    quaderno_transport_t vtable;
    qbuf_t               rx;
    qbuf_t               tx;
    size_t               tx_off;
    mock_handler_fn      handler;
    void                *ud;
    const uint8_t       *server_cert_der;
    size_t               server_cert_len;
    int                  connect_calls;
    int                  last_port;
    int                  last_use_tls;
} mock_transport_t;

static quaderno_transport_rc_t mock_connect(void *ctx, const char *host, uint16_t port, int use_tls,
                                            const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    (void)host; (void)timeout_ms;
    mock_transport_t *m = (mock_transport_t *)ctx;
    m->connect_calls++;
    m->last_port = port;
    m->last_use_tls = use_tls;
    if (use_tls && pinned_der && pinned_len > 0 && m->server_cert_der) {
        if (pinned_len != m->server_cert_len
            || memcmp(pinned_der, m->server_cert_der, pinned_len) != 0)
            return QUADERNO_TRANSPORT_ERR_CERT_PIN;
    }
    return QUADERNO_TRANSPORT_OK;
}

static size_t parse_content_length(const char *hdrs) {
    const char *p = hdrs;
    while (p && *p) {
        if (strncmp(p, "Content-Length:", 15) == 0 || strncmp(p, "content-length:", 15) == 0) {
            return (size_t)strtoull(p + 15, NULL, 10);
        }
        p = strstr(p, "\r\n");
        if (p) p += 2;
    }
    return 0;
}

static const char *find_header(const char *hdrs, const char *name, char *out, size_t cap) {
    size_t nlen = strlen(name);
    const char *p = hdrs;
    while (p && *p) {
        if (strncmp(p, name, nlen) == 0 && p[nlen] == ':') {
            p += nlen + 1;
            while (*p == ' ' || *p == '\t') p++;
            const char *eol = strstr(p, "\r\n");
            size_t len = eol ? (size_t)(eol - p) : strlen(p);
            if (len >= cap) len = cap - 1;
            memcpy(out, p, len);
            out[len] = '\0';
            return out;
        }
        p = strstr(p, "\r\n");
        if (p) p += 2;
    }
    return NULL;
}

static void mock_try_dispatch(mock_transport_t *m) {
    if (!m->rx.data || m->rx.len == 0) return;
    char *sep = strstr(m->rx.data, "\r\n\r\n");
    if (!sep) return;
    size_t hdr_len = (size_t)(sep - m->rx.data);
    char hdr_copy[4096];
    size_t copy_len = hdr_len < sizeof(hdr_copy) - 1 ? hdr_len : sizeof(hdr_copy) - 1;
    memcpy(hdr_copy, m->rx.data, copy_len);
    hdr_copy[copy_len] = '\0';

    size_t cl = parse_content_length(hdr_copy);
    size_t total = hdr_len + 4 + cl;
    if (m->rx.len < total) return;

    mock_req_t req;
    memset(&req, 0, sizeof(req));
    sscanf(hdr_copy, "%15s %1023s", req.method, req.path);
    q_strlcpy(req.headers, hdr_copy, sizeof(req.headers));
    req.body = malloc(cl + 1);
    assert(req.body != NULL);
    if (cl > 0) memcpy(req.body, m->rx.data + hdr_len + 4, cl);
    req.body[cl] = '\0';
    req.body_len = cl;

    /* Shift rx buffer */
    size_t rem = m->rx.len - total;
    if (rem > 0) memmove(m->rx.data, m->rx.data + total, rem);
    m->rx.len = rem;
    m->rx.data[rem] = '\0';

    int status = 200;
    char extra[512] = { 0 };
    qbuf_t rbody;
    qbuf_init(&rbody);
    m->handler(&req, m->ud, &status, extra, sizeof(extra), &rbody);
    free(req.body);

    m->tx.len = 0;
    m->tx_off = 0;
    qbuf_append_fmt(&m->tx, "HTTP/1.1 %d Mock\r\n%sContent-Length: %zu\r\n\r\n",
                    status, extra, rbody.len);
    if (rbody.len > 0) qbuf_append(&m->tx, rbody.data, rbody.len);
    qbuf_free(&rbody);
}

static quaderno_ssize_t mock_send(void *ctx, const void *buf, size_t len) {
    mock_transport_t *m = (mock_transport_t *)ctx;
    qbuf_append(&m->rx, buf, len);
    mock_try_dispatch(m);
    return (quaderno_ssize_t)len;
}

static quaderno_ssize_t mock_recv(void *ctx, void *buf, size_t len) {
    mock_transport_t *m = (mock_transport_t *)ctx;
    if (m->tx_off >= m->tx.len) return 0;
    size_t avail = m->tx.len - m->tx_off;
    size_t n = avail < len ? avail : len;
    memcpy(buf, m->tx.data + m->tx_off, n);
    m->tx_off += n;
    return (quaderno_ssize_t)n;
}

static void mock_close(void *ctx) {
    mock_transport_t *m = (mock_transport_t *)ctx;
    m->rx.len = 0;
    m->tx.len = 0;
    m->tx_off = 0;
}

static void mock_destroy(void *ctx) {
    mock_transport_t *m = (mock_transport_t *)ctx;
    qbuf_free(&m->rx);
    qbuf_free(&m->tx);
    free(m);
}

static mock_transport_t *mock_transport_new(mock_handler_fn fn, void *ud,
                                            const uint8_t *cert_der, size_t cert_len) {
    mock_transport_t *m = calloc(1, sizeof(*m));
    assert(m != NULL);
    qbuf_init(&m->rx);
    qbuf_init(&m->tx);
    m->handler = fn;
    m->ud = ud;
    m->server_cert_der = cert_der;
    m->server_cert_len = cert_len;
    m->vtable.ctx = m;
    m->vtable.connect = mock_connect;
    m->vtable.send = mock_send;
    m->vtable.recv = mock_recv;
    m->vtable.close = mock_close;
    m->vtable.destroy = mock_destroy;
    return m;
}

/* Generate a real self-signed X.509 DER cert for pairing & TLS pin tests */
static void make_self_signed_cert_der(uint8_t **der_out, size_t *len_out) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    assert(pctx && EVP_PKEY_keygen_init(pctx) == 1);
    assert(EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) == 1);
    EVP_PKEY *pkey = NULL;
    assert(EVP_PKEY_keygen(pctx, &pkey) == 1);
    EVP_PKEY_CTX_free(pctx);

    X509 *x = X509_new();
    assert(x != NULL);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), 0);
    X509_gmtime_adj(X509_get_notAfter(x), 31536000L);
    X509_set_pubkey(x, pkey);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"digitalpaper.local", -1, -1, 0);
    X509_set_issuer_name(x, name);
    assert(X509_sign(x, pkey, EVP_sha256()) > 0);

    int len = i2d_X509(x, NULL);
    assert(len > 0);
    uint8_t *buf = malloc((size_t)len);
    uint8_t *p = buf;
    assert(i2d_X509(x, &p) == len);
    *der_out = buf;
    *len_out = (size_t)len;
    X509_free(x);
    EVP_PKEY_free(pkey);
}

/* ==========================================================================
 * Test 1: IPv6 serial derivation & JSON/URL utilities
 * ========================================================================== */

static void test_ipv6_and_utils(void) {
    char ip[64];
    assert(quaderno_ipv6_from_serial("850000302014492", ip, sizeof(ip)) == QUADERNO_OK);
    assert(strcmp(ip, "fe80::00e3:87ff:fe38:c266") == 0);
    assert(quaderno_ipv6_from_serial("850000302014492", ip, 8) == QUADERNO_ERR_BUFFER_TOO_SMALL);
    assert(quaderno_ipv6_from_serial("not-a-number", ip, sizeof(ip)) == QUADERNO_ERR_INVALID_ARG);
    assert(quaderno_ipv6_from_serial("", ip, sizeof(ip)) == QUADERNO_ERR_INVALID_ARG);

    /* Canonical remote path normalization (single source of truth) */
    char npath[64];
    assert(quaderno_norm_remote_path("", npath, sizeof(npath)) == QUADERNO_OK
           && strcmp(npath, "Document") == 0);
    assert(quaderno_norm_remote_path(".", npath, sizeof(npath)) == QUADERNO_OK
           && strcmp(npath, "Document") == 0);
    assert(quaderno_norm_remote_path("/Books/Sailing/", npath, sizeof(npath)) == QUADERNO_OK
           && strcmp(npath, "Document/Books/Sailing") == 0);
    assert(quaderno_norm_remote_path("Document/Books/", npath, sizeof(npath)) == QUADERNO_OK
           && strcmp(npath, "Document/Books") == 0);
    assert(quaderno_norm_remote_path("Books", npath, 6) == QUADERNO_ERR_BUFFER_TOO_SMALL);

    const char *sample = "{\"a\":\"hi\\n\\\"world\\\"\",\"n\":42,\"big\":9007199254740993,\"b\":true,\"arr\":[1,2]}";
    qjson_doc_t *doc = qjson_parse(sample, strlen(sample));
    const qjson_val_t *j = qjson_root(doc);
    assert(doc && qjson_is_obj(j));
    assert(strcmp(qjson_str(j, "a"), "hi\n\"world\"") == 0);
    int64_t n = 0;
    assert(qjson_int64(j, "n", &n) == 0 && n == 42);
    assert(qjson_int64(j, "big", &n) == 0 && n == 9007199254740993LL);
    const qjson_val_t *arr = qjson_get(j, "arr");
    assert(arr && qjson_is_arr(arr) && qjson_arr_len(arr) == 2);
    qjson_free(doc);

    qbuf_t enc;
    qbuf_init(&enc);
    qbuf_append_url_enc(&enc, "Document/My Notes (1).pdf");
    assert(qbuf_ok(&enc) && strcmp(enc.data, "Document%2FMy%20Notes%20%281%29.pdf") == 0);
    /* Sticky error flag stops further appends cleanly */
    enc.err = -1;
    assert(!qbuf_ok(&enc));
    assert(qbuf_append_str(&enc, "ignored") == -1);
    qbuf_free(&enc);

    printf("  [PASS] ipv6 derivation, path norm, sticky qbuf & json/url helpers\n");
}

/* ==========================================================================
 * Test 2: Full 4-step DH + PIN pairing handshake & wrong-PIN rejection
 * ========================================================================== */

/* RFC 3526 Group 14 prime (same as device) for the mock pairing server */
static const char *PAIR_DH_P_HEX =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

typedef struct mock_pair_server {
    const char    *pin;
    int            reject_pin;
    const uint8_t *cert_der;
    size_t         cert_len;
    uint8_t        n1[16];
    uint8_t        mac[6];
    uint8_t        xb[32];
    uint8_t        yb[257];
    uint8_t        n2[16];
    uint8_t        ya[257];
    uint8_t        auth_key[32];
    uint8_t        kw_key[16];
    uint8_t        es[16];
    uint8_t        e_hash[32];
    uint8_t        m3hmac[32];
    uint8_t        m5hmac[32];
    uint8_t       *wrapped_es_cert;
    size_t         wrapped_es_cert_len;
    char           registered_client_id[64];
    int            registered_ok;
} mock_pair_server_t;

static void pair_server_init(mock_pair_server_t *s, const char *pin, int reject_pin,
                             const uint8_t *cert_der, size_t cert_len) {
    memset(s, 0, sizeof(*s));
    s->pin = pin;
    s->reject_pin = reject_pin;
    s->cert_der = cert_der;
    s->cert_len = cert_len;
    assert(q_crypto_rand_bytes(s->n1, sizeof(s->n1)) == 0);
    assert(q_crypto_rand_bytes(s->mac, sizeof(s->mac)) == 0);
    assert(q_crypto_rand_bytes(s->xb, sizeof(s->xb)) == 0);
    assert(q_crypto_rand_bytes(s->es, sizeof(s->es)) == 0);

    BIGNUM *p = NULL, *g = BN_new(), *x = BN_bin2bn(s->xb, sizeof(s->xb), NULL), *yb = BN_new();
    BN_CTX *bctx = BN_CTX_new();
    assert(BN_hex2bn(&p, PAIR_DH_P_HEX) > 0);
    BN_set_word(g, 2);
    assert(BN_mod_exp(yb, g, x, p, bctx) == 1);
    s->yb[0] = 0;
    assert(BN_bn2binpad(yb, s->yb + 1, 256) == 256);
    BN_free(p); BN_free(g); BN_free(x); BN_free(yb); BN_CTX_free(bctx);
}

static void pair_server_handler(const mock_req_t *req, void *ud, int *status,
                                char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    (void)extra_hdrs; (void)extra_cap;
    mock_pair_server_t *s = (mock_pair_server_t *)ud;

    if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/register/cleanup") == 0) {
        *status = 204;
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/register/pin") == 0) {
        char *a = q_base64_encode(s->n1, sizeof(s->n1));
        char *b = q_base64_encode(s->mac, sizeof(s->mac));
        char *c = q_base64_encode(s->yb, sizeof(s->yb));
        qbuf_append_fmt(resp, "{\"a\":\"%s\",\"b\":\"%s\",\"c\":\"%s\"}", a, b, c);
        free(a); free(b); free(c);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/register/hash") == 0) {
        qjson_doc_t *doc = qjson_parse(req->body, req->body_len);
        const qjson_val_t *j = qjson_root(doc);
        assert(doc != NULL);
        uint8_t *n2 = NULL, *ya = NULL, *m2h = NULL;
        size_t n2l = 0, yal = 0, m2hl = 0;
        assert(q_base64_decode(qjson_str(j, "b"), &n2, &n2l) == 0 && n2l == 16);
        assert(q_base64_decode(qjson_str(j, "d"), &ya, &yal) == 0 && yal == 257);
        assert(q_base64_decode(qjson_str(j, "e"), &m2h, &m2hl) == 0 && m2hl == 32);
        memcpy(s->n2, n2, 16);
        memcpy(s->ya, ya, 257);

        /* Compute shared secret zz = ya^xb mod p */
        BIGNUM *p = NULL, *x = BN_bin2bn(s->xb, sizeof(s->xb), NULL);
        BIGNUM *ya_bn = BN_bin2bn(ya, (int)yal, NULL), *zz_bn = BN_new();
        BN_CTX *bctx = BN_CTX_new();
        assert(BN_hex2bn(&p, PAIR_DH_P_HEX) > 0);
        assert(BN_mod_exp(zz_bn, ya_bn, x, p, bctx) == 1);
        uint8_t zz[256];
        assert(BN_bn2binpad(zz_bn, zz, 256) == 256);
        BN_free(p); BN_free(x); BN_free(ya_bn); BN_free(zz_bn); BN_CTX_free(bctx);

        uint8_t salt[16 + 6 + 16];
        memcpy(salt, s->n1, 16); memcpy(salt + 16, s->mac, 6); memcpy(salt + 22, s->n2, 16);
        uint8_t dk[48];
        assert(q_crypto_pbkdf2_sha256(zz, 256, salt, sizeof(salt), 10000, dk, 48) == 0);
        memcpy(s->auth_key, dk, 32);
        memcpy(s->kw_key, dk + 32, 16);

        /* e_hash = HMAC(auth_key, es || HMAC(auth_key, pin) || yb || ya) */
        uint8_t psk[32];
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)s->pin, strlen(s->pin), psk);
        qbuf_t tmp; qbuf_init(&tmp);
        qbuf_append(&tmp, s->es, 16); qbuf_append(&tmp, psk, 32);
        qbuf_append(&tmp, s->yb, 257); qbuf_append(&tmp, s->ya, 257);
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)tmp.data, tmp.len, s->e_hash);

        /* m3hmac */
        tmp.len = 0;
        qbuf_append(&tmp, s->n1, 16); qbuf_append(&tmp, s->n2, 16); qbuf_append(&tmp, s->mac, 6);
        qbuf_append(&tmp, s->ya, 257); qbuf_append(&tmp, m2h, 32);
        qbuf_append(&tmp, s->n2, 16); qbuf_append(&tmp, s->e_hash, 32);
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)tmp.data, tmp.len, s->m3hmac);
        qbuf_free(&tmp);

        char *a = q_base64_encode(s->n2, 16);
        char *b = q_base64_encode(s->e_hash, 32);
        char *e = q_base64_encode(s->m3hmac, 32);
        qbuf_append_fmt(resp, "{\"a\":\"%s\",\"b\":\"%s\",\"e\":\"%s\"}", a, b, e);
        free(a); free(b); free(e);
        free(n2); free(ya); free(m2h);
        qjson_free(doc);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/register/ca") == 0) {
        if (s->reject_pin) {
            *status = 403;
            qbuf_append_str(resp, "{\"error_code\":\"40301\",\"message\":\"wrong pin\"}");
            return;
        }
        qjson_doc_t *doc = qjson_parse(req->body, req->body_len);
        const qjson_val_t *j = qjson_root(doc);
        uint8_t *rh = NULL, *wrs = NULL, *m4h = NULL;
        size_t rhl = 0, wrsl = 0, m4hl = 0;
        assert(q_base64_decode(qjson_str(j, "b"), &rh, &rhl) == 0);
        assert(q_base64_decode(qjson_str(j, "d"), &wrs, &wrsl) == 0);
        assert(q_base64_decode(qjson_str(j, "e"), &m4h, &m4hl) == 0);

        /* Verify client's PIN proof */
        uint8_t *rs = NULL; size_t rsl = 0;
        assert(q_crypto_unwrap(wrs, wrsl, s->auth_key, s->kw_key, &rs, &rsl) == 0 && rsl == 16);
        uint8_t psk[32], want_rh[32];
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)s->pin, strlen(s->pin), psk);
        qbuf_t tmp; qbuf_init(&tmp);
        qbuf_append(&tmp, rs, 16); qbuf_append(&tmp, psk, 32);
        qbuf_append(&tmp, s->yb, 257); qbuf_append(&tmp, s->ya, 257);
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)tmp.data, tmp.len, want_rh);
        assert(rhl == 32 && memcmp(rh, want_rh, 32) == 0);

        /* Wrap es || cert_der */
        tmp.len = 0;
        qbuf_append(&tmp, s->es, 16);
        qbuf_append(&tmp, s->cert_der, s->cert_len);
        assert(q_crypto_wrap((const uint8_t *)tmp.data, tmp.len, s->auth_key, s->kw_key,
                             &s->wrapped_es_cert, &s->wrapped_es_cert_len) == 0);

        tmp.len = 0;
        qbuf_append(&tmp, s->n1, 16); qbuf_append(&tmp, rh, rhl);
        qbuf_append(&tmp, wrs, wrsl); qbuf_append(&tmp, m4h, m4hl);
        qbuf_append(&tmp, s->n2, 16); qbuf_append(&tmp, s->wrapped_es_cert, s->wrapped_es_cert_len);
        q_crypto_hmac_sha256(s->auth_key, 32, (const uint8_t *)tmp.data, tmp.len, s->m5hmac);
        qbuf_free(&tmp);

        char *a = q_base64_encode(s->n2, 16);
        char *d = q_base64_encode(s->wrapped_es_cert, s->wrapped_es_cert_len);
        char *e = q_base64_encode(s->m5hmac, 32);
        qbuf_append_fmt(resp, "{\"a\":\"%s\",\"d\":\"%s\",\"e\":\"%s\"}", a, d, e);
        free(a); free(d); free(e);
        free(rs); free(rh); free(wrs); free(m4h);
        qjson_free(doc);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/register") == 0) {
        qjson_doc_t *doc = qjson_parse(req->body, req->body_len);
        const qjson_val_t *j = qjson_root(doc);
        uint8_t *wd = NULL, *plain = NULL;
        size_t wdl = 0, plain_len = 0;
        assert(q_base64_decode(qjson_str(j, "d"), &wd, &wdl) == 0);
        assert(q_crypto_unwrap(wd, wdl, s->auth_key, s->kw_key, &plain, &plain_len) == 0);
        assert(plain_len > 36);
        memcpy(s->registered_client_id, plain, 36);
        s->registered_client_id[36] = '\0';
        plain[plain_len] = '\0';
        assert(strstr((const char *)plain + 36, "BEGIN RSA PUBLIC KEY") != NULL);
        s->registered_ok = 1;
        free(wd); free(plain); qjson_free(doc);
        *status = 204;
        return;
    }
    *status = 500;
}

static int test_pin_cb(char *pin_out, size_t pin_cap, void *ud) {
    q_strlcpy(pin_out, (const char *)ud, pin_cap);
    return 0;
}

static void test_pairing_and_credentials(const uint8_t *cert_der, size_t cert_len) {
    /* 1. Happy path pairing */
    mock_pair_server_t srv;
    pair_server_init(&srv, "12345678", 0, cert_der, cert_len);
    mock_transport_t *mt = mock_transport_new(pair_server_handler, &srv, cert_der, cert_len);

    char *cid = NULL, *priv = NULL, *pub = NULL;
    uint8_t *got_cert = NULL;
    size_t got_cert_len = 0;
    quaderno_error_t err;
    quaderno_err_t rc = quaderno_register("127.0.0.1", test_pin_cb, (void *)"12345678\n",
                                          &mt->vtable, &cid, &priv, &pub,
                                          &got_cert, &got_cert_len, &err);
    assert(rc == QUADERNO_OK);
    assert(srv.registered_ok == 1);
    assert(strcmp(cid, srv.registered_client_id) == 0);
    assert(got_cert_len == cert_len && memcmp(got_cert, cert_der, cert_len) == 0);

    /* 2. Credentials save/load round-trip in temp dir */
    char tmpl[512];
    char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "libquaderno_test");
    assert(dir != NULL);
    assert(q_creds_exists(dir) == 0);
    assert(q_creds_save(dir, cid, priv, pub, got_cert, got_cert_len, "850000302014492", &err) == QUADERNO_OK);
    assert(q_creds_exists(dir) == 1);

    char keypath[256];
    snprintf(keypath, sizeof(keypath), "%s/privatekey.dat", dir);
#if !defined(_WIN32) /* POSIX permission bits */
    struct stat st;
    assert(stat(keypath, &st) == 0 && (st.st_mode & 0777) == 0600);
#endif

    q_creds_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    assert(q_creds_load(dir, &loaded, &err) == QUADERNO_OK);
    assert(strcmp(loaded.client_id, cid) == 0);
    assert(strcmp(loaded.private_key_pem, priv) == 0);
    assert(strcmp(loaded.serial, "850000302014492") == 0);
    assert(loaded.pinned_cert_len == cert_len && memcmp(loaded.pinned_cert_der, cert_der, cert_len) == 0);
    q_creds_free(&loaded);

    /* Cleanup temp dir */
    const char *files[] = { "deviceid.dat", "privatekey.dat", "publickey.dat", "devicecert.bin", "serial.dat" };
    for (size_t i = 0; i < 5; ++i) {
        snprintf(keypath, sizeof(keypath), "%s/%s", dir, files[i]);
        remove(keypath);
    }
    test_rmdir(dir);

    free(cid); free(priv); free(pub); free(got_cert);
    free(srv.wrapped_es_cert);
    mock_destroy(mt);

    /* 3. Wrong PIN -> QUADERNO_ERR_WRONG_PIN */
    pair_server_init(&srv, "12345678", 1, cert_der, cert_len);
    mt = mock_transport_new(pair_server_handler, &srv, cert_der, cert_len);
    rc = quaderno_register("127.0.0.1", test_pin_cb, (void *)"00000000",
                           &mt->vtable, &cid, &priv, NULL, NULL, NULL, &err);
    assert(rc == QUADERNO_ERR_WRONG_PIN);
    assert(err.http_status == 403 && strcmp(err.device_code, "40301") == 0);
    mock_destroy(mt);

    printf("  [PASS] 4-step DH+PIN pairing, wrong-PIN mapping & 0600 credential persistence\n");
}

/* ==========================================================================
 * Test 3: Auth, automatic 401 re-auth, cert pinning, error mapping & API v2.1
 * ========================================================================== */

typedef struct api_mock_state {
    int  auth_count;
    int  force_401_once;
    int  seen_range_header;
    int  seen_open2_string_page;
    int  seen_use_mode_wire;
    int  seen_annot_perm_wire;
    int  seen_force_delete_folder;
} api_mock_state_t;

static void api_mock_handler(const mock_req_t *req, void *ud, int *status,
                             char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    api_mock_state_t *s = (api_mock_state_t *)ud;

    if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(resp, "{\"nonce\":\"nonce-xyz\"}");
        return;
    }
    if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/auth") == 0) {
        s->auth_count++;
        *status = 204;
        snprintf(extra_hdrs, extra_cap, "Set-Cookie: Credentials=tok-%d; Path=/\r\n", s->auth_count);
        return;
    }

    if (s->force_401_once) {
        s->force_401_once = 0;
        *status = 401;
        qbuf_append_str(resp, "{\"error_code\":\"40100\",\"message\":\"expired\"}");
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/ping") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api_version") == 0) {
        qbuf_append_str(resp, "{\"value\":\"2.1\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/resolve/entry/Document%2Fa.pdf") == 0) {
        qbuf_append_str(resp, "{\"entry_id\":\"d1\",\"entry_name\":\"a.pdf\",\"entry_path\":\"Document/a.pdf\",\"entry_type\":\"document\",\"file_size\":\"100\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/resolve/entry/path/Document%2Fa.pdf") == 0) {
        qbuf_append_str(resp, "{\"entry_id\":\"d1\",\"entry_name\":\"a.pdf\",\"entry_path\":\"Document/a.pdf\",\"entry_type\":\"document\",\"ext_id\":\"ext-1\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/resolve/entry/ext_id/ext-1") == 0) {
        qbuf_append_str(resp, "{\"entry_id\":\"d1\",\"entry_name\":\"a.pdf\",\"entry_path\":\"Document/a.pdf\",\"entry_type\":\"document\",\"ext_id\":\"ext-1\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/documents2/d1") == 0) {
        qbuf_append_str(resp, "{\"entry_id\":\"d1\",\"entry_name\":\"a.pdf\",\"entry_type\":\"document\",\"total_page\":\"10\",\"current_page\":\"3\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/folders2/f1") == 0) {
        qbuf_append_str(resp, "{\"entry_id\":\"f1\",\"entry_name\":\"Books\",\"entry_path\":\"Document/Books/\",\"entry_type\":\"folder\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/folders/root/entries2?offset=0&limit=500") == 0) {
        qbuf_append_str(resp, "{\"count\":\"3\",\"entry_list\":["
                              "{\"entry_id\":\"e1\",\"entry_name\":\"1.pdf\",\"entry_type\":\"document\"},"
                              "{\"entry_id\":\"e2\",\"entry_name\":\"2.pdf\",\"entry_type\":\"document\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/folders/root/entries2?offset=2&limit=500") == 0) {
        qbuf_append_str(resp, "{\"count\":\"3\",\"entry_list\":["
                              "{\"entry_id\":\"e3\",\"entry_name\":\"3.pdf\",\"entry_type\":\"document\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/documents2?", 12) == 0) {
        assert(strstr(req->path, "origin_folder_id=f1") != NULL);
        assert(strstr(req->path, "fields=entry_id%2Ctitle") != NULL);
        qbuf_append_str(resp, "{\"count\":\"1\",\"entry_list\":[{\"entry_id\":\"d1\",\"title\":\"Paper\",\"entry_type\":\"document\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/documents/d1/file") == 0) {
        char rng[64] = { 0 };
        if (find_header(req->headers, "Range", rng, sizeof(rng))) {
            assert(strcmp(rng, "bytes=2-5") == 0);
            s->seen_range_header = 1;
            *status = 206;
            qbuf_append_str(resp, "DF-1");
        } else {
            qbuf_append_str(resp, "%PDF-1.7");
        }
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/documents2") == 0) {
        assert(strstr(req->body, "\"ext_id\":\"ext-up\"") != NULL);
        qbuf_append_str(resp, "{\"document_id\":\"d-new\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/documents/d-new/file?", 22) == 0) {
        assert(strstr(req->body, "HELLO-PDF") != NULL);
        qbuf_append_str(resp, "{\"completed\":\"yes\",\"current_bytes\":\"9\",\"received_bytes\":\"9\",\"file_revision\":\"rev1\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/documents/d1/file?", 19) == 0) {
        assert(strstr(req->path, "target_revision=rev1") != NULL);
        assert(strstr(req->path, "file_hash=abc") != NULL);
        qbuf_append_str(resp, "{\"completed\":\"yes\",\"current_bytes\":\"9\",\"received_bytes\":\"9\",\"file_revision\":\"rev2\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/documents2/d1") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/documents/d1/copy") == 0) {
        qbuf_append_str(resp, "{\"document_id\":\"d-copy\"}");
    } else if (strcmp(req->method, "DELETE") == 0
               && (strcmp(req->path, "/documents/d1") == 0 || strcmp(req->path, "/documents/d-new") == 0)) {
        *status = 204;
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/folders") == 0) {
        qbuf_append_str(resp, "{\"folder_id\":\"f-new\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/folders/f-new") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/folders/f-new") == 0) {
        if (strstr(req->body, "\"force_delete_flag\":\"true\"") != NULL) {
            s->seen_force_delete_folder = 1;
            *status = 204;
        } else {
            *status = 400;
            qbuf_append_str(resp, "{\"error_code\":\"40018\",\"message\":\"folder not empty\"}");
        }
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/documents/d1/annotations/2") == 0) {
        qbuf_append_str(resp, "<svg/>");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/documents/d1/attribute") == 0) {
        qbuf_append_str(resp, "{\"tag\":\"work\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/documents/d1/attribute") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/documents/d1/attribute") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/viewer/controls/open2") == 0) {
        assert(strstr(req->body, "\"page\":\"3\"") != NULL);
        s->seen_open2_string_page = 1;
        *status = 204;
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/viewer/controls/open2_confirm") == 0) {
        assert(strstr(req->body, "confirm_dialog_params") != NULL);
        *status = 204;
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/viewer/controls/transfer/documents_view") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/viewer/controls/transfer/folder_view") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/viewer/status/current_viewing") == 0) {
        qbuf_append_str(resp, "{\"orientation\":\"portlait\",\"view_mode\":\"single\",\"views\":[{\"entry_id\":\"d1\",\"title\":\"A\",\"display_mode\":\"single\",\"position\":\"left\",\"current_page\":\"3\",\"total_page\":\"10\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/viewer/status/preset_marks") == 0) {
        qbuf_append_str(resp, "{\"pattern_list\":[{\"pattern\":\"star\"},{\"pattern\":\"asterisk\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/viewer/configs/note_templates") == 0) {
        qbuf_append_str(resp, "{\"template_list\":[{\"note_template_id\":\"t1\",\"template_name\":\"Grid\",\"is_modifiable\":\"true\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/viewer/configs/note_templates/t1") == 0) {
        qbuf_append_str(resp, "{\"note_template_id\":\"t1\",\"template_name\":\"Grid\",\"is_modifiable\":\"false\"}");
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/viewer/configs/note_templates") == 0) {
        qbuf_append_str(resp, "{\"note_template_id\":\"t-new\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/viewer/configs/note_templates/t-new/file?", 42) == 0) {
        qbuf_append_str(resp, "{\"completed\":\"yes\",\"current_bytes\":\"9\",\"received_bytes\":\"9\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/viewer/configs/note_templates/t-new") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/viewer/configs/note_templates/t-new") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/battery") == 0) {
        qbuf_append_str(resp, "{\"level\":\"75\",\"status\":\"charging\",\"health\":\"good\",\"plugged\":\"usb\",\"pen\":\"none\",\"icon_type\":\"normal\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/storage") == 0) {
        qbuf_append_str(resp, "{\"capacity\":\"16000\",\"available\":\"12000\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/firmware_version") == 0) {
        qbuf_append_str(resp, "{\"value\":\"2.2.09.11030FP\",\"model_name\":\"QUADERNO A4\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/mac_address") == 0) {
        qbuf_append_str(resp, "{\"value\":\"aa:bb:cc:dd:ee:ff\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/document_process") == 0) {
        qbuf_append_str(resp, "{\"status\":\"idle\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/controls/abort_document_process?content_id=c1") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs3") == 0) {
        qbuf_append_str(resp, "{\"owner\":{\"value\":\"Ada\"}}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs/use_mode") == 0) {
        qbuf_append_str(resp, "{\"use_mode\":\"normal\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/configs/use_mode") == 0) {
        assert(strcmp(req->body, "{\"use_mode\":\"kiosk\"}") == 0);
        s->seen_use_mode_wire = 1;
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs/annotations_permission") == 0) {
        qbuf_append_str(resp, "{\"deletable\":\"yes\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/configs/annotations_permission") == 0) {
        assert(strcmp(req->body, "{\"deletable\":\"no\"}") == 0);
        s->seen_annot_perm_wire = 1;
        *status = 204;
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/configs/datetime") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/status/wifi_state") == 0) {
        qbuf_append_str(resp, "{\"ssid\":\"HomeWiFi\",\"security\":\"psk\",\"frequency_band\":\"5ghz\",\"rssi_level\":\"4\",\"state\":\"connected\"}");
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/system/controls/wifi_accesspoints/scan") == 0) {
        qbuf_append_str(resp, "{\"aplist\":[{\"ssid\":\"Net1\",\"security\":\"psk\",\"frequency_band\":\"2.4ghz\",\"rssi_level\":\"3\",\"state\":\"none\"}]}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs/wifi_accesspoints") == 0) {
        qbuf_append_str(resp, "{\"aplist\":[]}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/controls/wifi_accesspoints/register") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/system/configs/wifi_accesspoints/HomeWiFi/psk") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs/pen_buttons_function?assigning_only=true") == 0) {
        qbuf_append_str(resp, "{\"buttons\":[]}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/configs/pen_buttons_function") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/configs/certificates/ca") == 0) {
        qbuf_append_str(resp, "{\"certificate_list\":[]}");
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/system/configs/certificates/ca") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/system/configs/certificates/client") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/system/configs/certificates") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/controls/screen_shot") == 0) {
        qbuf_append_str(resp, "PNGDATA");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/controls/screen_shot2?format=jpeg") == 0) {
        qbuf_append_str(resp, "JPGDATA");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/controls/pastlog") == 0) {
        qbuf_append_str(resp, "LOGDATA");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/system/controls/update_firmware/file?", 38) == 0) {
        qbuf_append_str(resp, "{\"completed\":\"yes\",\"current_bytes\":\"9\",\"received_bytes\":\"9\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/system/controls/", 17) == 0
               && strcmp(req->path, "/system/controls/indicate/ind-1") != 0) {
        *status = 204;
    } else if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/system/controls/indicate") == 0) {
        qbuf_append_str(resp, "{\"value\":\"ind-1\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/system/controls/indicate/ind-1") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "DELETE") == 0 && strcmp(req->path, "/system/controls/indicate/ind-1") == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/system/controls/update_firmware/precheck") == 0) {
        qbuf_append_str(resp, "{\"battery\":\"ok\",\"image_file\":\"ok\"}");
    } else if (strcmp(req->method, "PUT") == 0 && strncmp(req->path, "/notify/", 8) == 0) {
        *status = 204;
    } else if (strcmp(req->method, "POST") == 0 && strncmp(req->path, "/custom_apps/install?", 21) == 0) {
        *status = 204;
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/register/information") == 0) {
        qbuf_append_str(resp, "{\"model_name\":\"FMVDP41\",\"serial_number\":\"850000302014492\",\"sku_code\":\"A4\",\"device_color\":\"white\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/register/serial_number") == 0) {
        qbuf_append_str(resp, "{\"value\":\"850000302014492\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/err/40007") == 0) {
        *status = 400; qbuf_append_str(resp, "{\"error_code\":\"40007\",\"message\":\"conflict\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/err/40304") == 0) {
        *status = 403; qbuf_append_str(resp, "{\"error_code\":\"40304\",\"message\":\"wifi off\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/err/404") == 0) {
        *status = 404; qbuf_append_str(resp, "{\"error_code\":\"40400\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/err/423") == 0) {
        *status = 423; qbuf_append_str(resp, "{\"error_code\":\"42300\"}");
    } else if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/err/507") == 0) {
        *status = 507; qbuf_append_str(resp, "{\"error_code\":\"50700\"}");
    } else {
        fprintf(stderr, "UNEXPECTED ROUTE: %s %s\n", req->method, req->path);
        *status = 500;
    }
}

static size_t collect_buf_cb(const void *data, size_t len, void *ud) {
    qbuf_t *b = (qbuf_t *)ud;
    qbuf_append(b, data, len);
    return len;
}

static void test_api_and_auth(const uint8_t *cert_der, size_t cert_len) {
    char *priv = NULL, *pub = NULL;
    assert(q_crypto_generate_keypair(&priv, &pub) == 0);
    free(pub);

    /* 1. Cert pin mismatch -> QUADERNO_ERR_CERT */
    api_mock_state_t st;
    memset(&st, 0, sizeof(st));
    uint8_t bad_pin[4] = { 1, 2, 3, 4 };
    mock_transport_t *mt_bad = mock_transport_new(api_mock_handler, &st, cert_der, cert_len);
    quaderno_options_t opts;
    quaderno_options_init(&opts);
    opts.addr = "127.0.0.1";
    opts.conn_mode = QUADERNO_CONN_DIRECT;
    opts.client_id = "cid-1";
    opts.private_key_pem = priv;
    opts.pinned_cert_der = bad_pin;
    opts.pinned_cert_len = sizeof(bad_pin);
    opts.transport = &mt_bad->vtable;
    quaderno_error_t err;
    assert(quaderno_connect(&opts, &err) == NULL);
    assert(err.code == QUADERNO_ERR_CERT);

    /* 2. Valid cert pin + full API v2.1 coverage */
    memset(&st, 0, sizeof(st));
    mock_transport_t *mt = mock_transport_new(api_mock_handler, &st, cert_der, cert_len);
    opts.pinned_cert_der = cert_der;
    opts.pinned_cert_len = cert_len;
    opts.transport = &mt->vtable;
    quaderno_t *dev = quaderno_connect(&opts, &err);
    assert(dev != NULL && st.auth_count == 1);

    /* Automatic single re-auth on HTTP 401 */
    st.force_401_once = 1;
    assert(quaderno_ping(dev) == QUADERNO_OK);
    assert(st.auth_count == 2);

    /* Pre-auth :8080 endpoints route through dev->transport (no bypass!) */
    quaderno_device_info_t dinfo;
    assert(quaderno_device_info(dev, &dinfo) == QUADERNO_OK);
    assert(strcmp(dinfo.model_name, "FMVDP41") == 0
           && strcmp(dinfo.serial_number, "850000302014492") == 0);
    assert(mt->last_port == QUADERNO_HTTP_PORT && mt->last_use_tls == 0);
    char serbuf[32];
    assert(quaderno_serial_number(dev, serbuf, 4) == QUADERNO_ERR_BUFFER_TOO_SMALL);
    assert(quaderno_serial_number(dev, serbuf, sizeof(serbuf)) == QUADERNO_OK
           && strcmp(serbuf, "850000302014492") == 0);
    /* Subsequent HTTPS call reconnects on :8443 TLS */
    assert(quaderno_ping(dev) == QUADERNO_OK);
    assert(mt->last_port == QUADERNO_HTTPS_PORT && mt->last_use_tls == 1);

    /* Error code mapping */
    char *raw = NULL;
    assert(quaderno_request_json(dev, "GET", "/err/40007", NULL, &raw) == QUADERNO_ERR_EXISTS);
    assert(quaderno_request_json(dev, "GET", "/err/40304", NULL, &raw) == QUADERNO_ERR_WIFI_OFF);
    assert(quaderno_request_json(dev, "GET", "/err/404", NULL, &raw) == QUADERNO_ERR_NOT_FOUND);
    assert(quaderno_request_json(dev, "GET", "/err/423", NULL, &raw) == QUADERNO_ERR_LOCKED);
    assert(quaderno_request_json(dev, "GET", "/err/507", NULL, &raw) == QUADERNO_ERR_STORAGE_FULL);

    char ver[32];
    assert(quaderno_api_version(dev, ver, 2) == QUADERNO_ERR_BUFFER_TOO_SMALL);
    assert(quaderno_api_version(dev, ver, sizeof(ver)) == QUADERNO_OK && strcmp(ver, "2.1") == 0);

    /* Resolve, get, list_folder pagination, search */
    quaderno_entry_t e;
    assert(quaderno_resolve(dev, "a.pdf", 0, &e) == QUADERNO_OK && strcmp(e.id, "d1") == 0);
    quaderno_entry_free(&e);
    assert(quaderno_resolve(dev, "a.pdf", 1, &e) == QUADERNO_OK && strcmp(e.ext_id, "ext-1") == 0);
    quaderno_entry_free(&e);
    assert(quaderno_resolve_ext_id(dev, "ext-1", &e) == QUADERNO_OK && strcmp(e.id, "d1") == 0);
    quaderno_entry_free(&e);
    assert(quaderno_get_document(dev, "d1", 1, &e) == QUADERNO_OK && e.total_pages == 10 && e.current_page == 3);
    quaderno_entry_free(&e);
    assert(quaderno_get_folder(dev, "f1", 1, &e) == QUADERNO_OK && strcmp(e.path, "Document/Books") == 0);
    quaderno_entry_free(&e);

    quaderno_entry_list_t list;
    assert(quaderno_list_folder(dev, "root", 1, NULL, NULL, &list) == QUADERNO_OK);
    assert(list.count == 3 && list.total_count == 3 && strcmp(list.items[2].id, "e3") == 0);
    quaderno_entry_list_free(&list);

    quaderno_search_opts_t sopts;
    quaderno_search_opts_init(&sopts);
    sopts.origin_folder_id = "f1";
    sopts.fields = "entry_id,title";
    sopts.use_v2 = 1;
    assert(quaderno_search(dev, "Paper", &sopts, &list) == QUADERNO_OK && list.count == 1);
    quaderno_entry_list_free(&list);

    /* Download full & Range 206 */
    qbuf_t dl; qbuf_init(&dl);
    int64_t dl_bytes = 0;
    assert(quaderno_download(dev, "d1", -1, -1, collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK);
    assert(dl_bytes == 8 && strcmp(dl.data, "%PDF-1.7") == 0);
    dl.len = 0;
    assert(quaderno_download(dev, "d1", 2, 5, collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK);
    assert(st.seen_range_header == 1 && dl_bytes == 4 && strcmp(dl.data, "DF-1") == 0);

    /* Temp local file for upload/replace/template/firmware/custom_app */
    char fpath[512];
    test_write_tmpfile(fpath, sizeof(fpath), "libquaderno_up", "HELLO-PDF", 9);

    char idbuf[64];
    assert(quaderno_upload_file(dev, "root", "up.pdf", "ext-up", fpath, idbuf, sizeof(idbuf)) == QUADERNO_OK);
    assert(strcmp(idbuf, "d-new") == 0);
    quaderno_upload_result_t ures;
    assert(quaderno_replace_file(dev, "d1", fpath, "rev1", "abc", &ures) == QUADERNO_OK);
    assert(ures.completed == 1 && strcmp(ures.file_revision, "rev2") == 0);
    assert(quaderno_update_document(dev, "d1", "b.pdf", NULL, "ext-2") == QUADERNO_OK);
    assert(quaderno_copy_document(dev, "d1", "root", "c.pdf", idbuf, sizeof(idbuf)) == QUADERNO_OK);
    assert(strcmp(idbuf, "d-copy") == 0);
    assert(quaderno_delete_document(dev, "d1", "rev2") == QUADERNO_OK);

    /* Folders */
    assert(quaderno_create_folder(dev, "root", "Sub", NULL, idbuf, sizeof(idbuf)) == QUADERNO_OK);
    assert(strcmp(idbuf, "f-new") == 0);
    assert(quaderno_update_folder(dev, "f-new", "Sub2", NULL, NULL) == QUADERNO_OK);
    assert(quaderno_delete_folder(dev, "f-new", 0) == QUADERNO_ERR_HTTP);
    assert(strcmp(quaderno_last_error(dev)->device_code, "40018") == 0);
    assert(quaderno_delete_folder(dev, "f-new", 1) == QUADERNO_OK && st.seen_force_delete_folder == 1);

    /* Annotations & attributes */
    dl.len = 0;
    assert(quaderno_download_annotation(dev, "d1", 2, collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK);
    assert(strcmp(dl.data, "<svg/>") == 0);
    assert(quaderno_get_attribute_json(dev, "d1", &raw) == QUADERNO_OK && strstr(raw, "work") != NULL);
    quaderno_free_mem(raw);
    assert(quaderno_set_attribute_json(dev, "d1", "{\"tag\":\"new\"}") == QUADERNO_OK);
    assert(quaderno_delete_attribute(dev, "d1") == QUADERNO_OK);

    /* Viewer & templates */
    assert(quaderno_open(dev, "d1", 3) == QUADERNO_OK && st.seen_open2_string_page == 1);
    quaderno_confirm_dialog_t cdlg = { "Open?", "Proceed", "Yes", "No" };
    assert(quaderno_open_confirm(dev, "d1", 3, &cdlg) == QUADERNO_OK);
    assert(quaderno_show_documents_view(dev, "list", "reading_date_desc") == QUADERNO_OK);
    assert(quaderno_show_folder_view(dev, "root", "grid", "entry_name_asc") == QUADERNO_OK);

    quaderno_viewing_t vw;
    assert(quaderno_current_viewing(dev, &vw) == QUADERNO_OK);
    assert(strcmp(vw.orientation, "portrait") == 0 && vw.count == 1 && vw.views[0].current_page == 3);
    quaderno_viewing_free(&vw);

    char **marks = NULL; size_t mcount = 0;
    assert(quaderno_preset_marks(dev, &marks, &mcount) == QUADERNO_OK && mcount == 2);
    quaderno_string_list_free(marks, mcount);

    quaderno_template_list_t tlist;
    assert(quaderno_list_templates(dev, &tlist) == QUADERNO_OK && tlist.count == 1 && tlist.items[0].is_modifiable == 1);
    quaderno_template_list_free(&tlist);
    quaderno_template_t tpl;
    assert(quaderno_get_template(dev, "t1", &tpl) == QUADERNO_OK && tpl.is_modifiable == 0);
    quaderno_template_free(&tpl);
    assert(quaderno_upload_template(dev, "MyGrid", fpath, idbuf, sizeof(idbuf)) == QUADERNO_OK);
    assert(strcmp(idbuf, "t-new") == 0);
    assert(quaderno_rename_template(dev, "t-new", "MyGrid2") == QUADERNO_OK);
    assert(quaderno_delete_template(dev, "t-new") == QUADERNO_OK);

    /* System status, configs, Wi-Fi, pen buttons, certs */
    quaderno_battery_t bat;
    assert(quaderno_battery(dev, &bat) == QUADERNO_OK && bat.level == 75);
    quaderno_storage_t stor;
    assert(quaderno_storage(dev, &stor) == QUADERNO_OK && stor.capacity == 16000 && stor.available == 12000);
    char fwv[64], mod[64], mac[32], cfg[64];
    assert(quaderno_firmware_version(dev, fwv, sizeof(fwv), mod, sizeof(mod)) == QUADERNO_OK);
    assert(strcmp(fwv, "2.2.09.11030FP") == 0 && strcmp(mod, "QUADERNO A4") == 0);
    assert(quaderno_mac_address(dev, mac, sizeof(mac)) == QUADERNO_OK && strcmp(mac, "aa:bb:cc:dd:ee:ff") == 0);
    assert(quaderno_document_process_json(dev, &raw) == QUADERNO_OK); quaderno_free_mem(raw);
    assert(quaderno_abort_document_process(dev, "c1") == QUADERNO_OK);
    assert(quaderno_get_configs_json(dev, 3, &raw) == QUADERNO_OK); quaderno_free_mem(raw);
    assert(quaderno_get_config(dev, "use_mode", cfg, 3) == QUADERNO_ERR_BUFFER_TOO_SMALL);
    assert(quaderno_get_config(dev, "use_mode", cfg, sizeof(cfg)) == QUADERNO_OK && strcmp(cfg, "normal") == 0);
    assert(quaderno_set_config(dev, "use_mode", "kiosk") == QUADERNO_OK && st.seen_use_mode_wire == 1);
    assert(quaderno_get_config(dev, "annotations_permission", cfg, sizeof(cfg)) == QUADERNO_OK && strcmp(cfg, "yes") == 0);
    assert(quaderno_set_config(dev, "annotations_permission", "no") == QUADERNO_OK && st.seen_annot_perm_wire == 1);
    assert(quaderno_set_time(dev, "2026-11-25T12:00:00Z") == QUADERNO_OK);

    quaderno_wifi_ap_t ap;
    assert(quaderno_wifi_state(dev, &ap) == QUADERNO_OK && strcmp(ap.ssid, "HomeWiFi") == 0);
    quaderno_wifi_ap_list_t aplist;
    assert(quaderno_wifi_scan(dev, &aplist) == QUADERNO_OK && aplist.count == 1);
    quaderno_wifi_ap_list_free(&aplist);
    assert(quaderno_wifi_list_json(dev, &raw) == QUADERNO_OK); quaderno_free_mem(raw);
    quaderno_wifi_config_t wcfg;
    quaderno_wifi_config_init(&wcfg);
    wcfg.ssid = "HomeWiFi"; wcfg.security = "psk"; wcfg.passwd = "secret";
    wcfg.dhcp = QUADERNO_TRISTATE_TRUE; wcfg.proxy = QUADERNO_TRISTATE_FALSE;
    assert(quaderno_wifi_add(dev, &wcfg) == QUADERNO_OK);
    assert(quaderno_wifi_delete(dev, "HomeWiFi", "psk") == QUADERNO_OK);

    assert(quaderno_pen_buttons_json(dev, 1, 0, &raw) == QUADERNO_OK); quaderno_free_mem(raw);
    assert(quaderno_set_pen_buttons_json(dev, "{\"buttons\":[]}") == QUADERNO_OK);
    assert(quaderno_certs_json(dev, 0, &raw) == QUADERNO_OK); quaderno_free_mem(raw);
    assert(quaderno_install_ca_cert(dev, "CorpCA", "ca.pem", cert_der, cert_len) == QUADERNO_OK);
    assert(quaderno_install_client_cert(dev, "Client", "c.p12", cert_der, cert_len, "pw") == QUADERNO_OK);
    assert(quaderno_clear_certs(dev) == QUADERNO_OK);

    /* Controls, screenshots, indications, firmware, notify & custom app */
    dl.len = 0;
    assert(quaderno_screenshot(dev, "png", collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK && strcmp(dl.data, "PNGDATA") == 0);
    dl.len = 0;
    assert(quaderno_screenshot(dev, "jpeg", collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK && strcmp(dl.data, "JPGDATA") == 0);
    dl.len = 0;
    assert(quaderno_download_pastlog(dev, collect_buf_cb, &dl, &dl_bytes) == QUADERNO_OK && strcmp(dl.data, "LOGDATA") == 0);
    qbuf_free(&dl);

    assert(quaderno_sleep(dev) == QUADERNO_OK);
    assert(quaderno_wake(dev) == QUADERNO_OK);
    assert(quaderno_reboot(dev) == QUADERNO_OK);
    assert(quaderno_shutdown(dev) == QUADERNO_OK);
    assert(quaderno_reset_configs(dev) == QUADERNO_OK);
    assert(quaderno_clear_documents(dev) == QUADERNO_OK);

    quaderno_dialog_t dlg = { "Sync", "Working...", "Cancel" };
    assert(quaderno_indicate(dev, &dlg, 1, idbuf, sizeof(idbuf)) == QUADERNO_OK && strcmp(idbuf, "ind-1") == 0);
    assert(quaderno_update_indication(dev, "ind-1", &dlg, 0) == QUADERNO_OK);
    assert(quaderno_dismiss_indication(dev, "ind-1") == QUADERNO_OK);

    quaderno_firmware_precheck_t pre;
    assert(quaderno_firmware_precheck(dev, &pre) == QUADERNO_OK && pre.battery_ok == 1 && pre.image_file_ok == 1);
    assert(quaderno_upload_firmware(dev, fpath, &ures) == QUADERNO_OK && ures.completed == 1);
    assert(quaderno_start_firmware_update(dev) == QUADERNO_OK);

    assert(quaderno_notify_login_result(dev, 1) == QUADERNO_OK);
    assert(quaderno_notify_logout_result(dev, 0) == QUADERNO_OK);
    assert(quaderno_notify_force_assigned(dev, "true") == QUADERNO_OK);
    assert(quaderno_install_custom_app(dev, fpath, "app1", "sig", "ek", "iv") == QUADERNO_OK);

    remove(fpath);
    quaderno_free(dev);
    free(priv);
    printf("  [PASS] auth, 401 re-auth, cert pinning, error mapping & all API v2.1 endpoints\n");
}

/* ==========================================================================
 * Test 4: Security & protocol hardening regressions (sarraga/quaderno 1.0.0)
 * ========================================================================== */

static void bad_dh_handler(const mock_req_t *req, void *ud, int *status,
                           char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    (void)ud; (void)extra_hdrs; (void)extra_cap;
    if (strcmp(req->path, "/register/cleanup") == 0) { *status = 204; return; }
    if (strcmp(req->path, "/register/pin") == 0) {
        uint8_t huge[600];
        memset(huge, 0x01, sizeof(huge));
        char *b_yb = q_base64_encode(huge, sizeof(huge));
        qbuf_append_fmt(resp, "{\"a\":\"MTExMTExMTExMTExMTExMQ==\",\"b\":\"MjIyMjIy\",\"c\":\"%s\"}", b_yb);
        free(b_yb);
        return;
    }
    *status = 500;
}

typedef struct {
    int page_calls;
    int upload_offset;
} hardening_mock_t;

static void hardening_api_handler(const mock_req_t *req, void *ud, int *status,
                                  char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    (void)extra_cap;
    hardening_mock_t *h = (hardening_mock_t *)ud;
    if (strncmp(req->path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(resp, "{\"nonce\":\"hn-1\"}");
    } else if (strcmp(req->path, "/auth") == 0) {
        *status = 204;
        q_strlcpy(extra_hdrs, "Set-Cookie: Credentials=htok; Path=/\r\n", extra_cap);
    } else if (strcmp(req->path, "/resolve/entry/Document%2Fbad1.pdf") == 0) {
        /* Missing entry_id */
        qbuf_append_str(resp, "{\"entry_name\":\"no-id\"}");
    } else if (strcmp(req->path, "/resolve/entry/Document%2Fbad2.pdf") == 0) {
        /* Non-string entry_path */
        qbuf_append_str(resp, "{\"entry_id\":\"1\",\"entry_path\":12345}");
    } else if (strncmp(req->path, "/folders/loop/entries?", 22) == 0) {
        h->page_calls++;
        assert(h->page_calls <= 3);
        qbuf_append_str(resp, "{\"count\":\"999999\",\"entry_list\":[{\"entry_id\":\"e1\",\"entry_name\":\"Loop\",\"entry_path\":\"Document/Loop\",\"entry_type\":\"folder\"}]}");
    } else if (strncmp(req->path, "/documents/up1/file?", 20) == 0) {
        qbuf_append_fmt(resp, "{\"current_bytes\":\"%d\",\"completed\":\"no\"}", h->upload_offset);
    } else if (strcmp(req->path, "/system/status/wifi_state") == 0) {
        /* Base64("HomeWiFi") == "SG9tZVdpRmk=" */
        qbuf_append_str(resp, "{\"ssid\":\"SG9tZVdpRmk=\",\"security\":\"psk\",\"state\":\"connected\"}");
    } else if (strcmp(req->path, "/test/403_policy") == 0) {
        *status = 403;
        qbuf_append_str(resp, "{\"error_code\":\"40304\",\"message\":\"Rejected because Wi-Fi is off.\"}");
    } else if (strcmp(req->path, "/test/403_bare") == 0) {
        *status = 403;
        qbuf_append_str(resp, "Forbidden");
    } else {
        *status = 500;
    }
}

static void test_hardening(const uint8_t *cert_der, size_t cert_len) {
    /* 1. Wi-Fi address filtering (SSRF defense) */
    const char *bad_ips[] = {
        "127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "::",
        "224.0.0.251", "ff02::fb", "169.254.169.254", "fe80::1",
        "fe80::1%en0", "240.0.0.1", "not-an-ip", ""
    };
    for (size_t i = 0; i < sizeof(bad_ips) / sizeof(bad_ips[0]); ++i) {
        assert(quaderno_is_wifi_addr(bad_ips[i]) == 0);
    }
    const char *good_ips[] = { "192.168.0.99", "10.0.0.5", "fd00::1", "2a02:8084::1" };
    for (size_t i = 0; i < sizeof(good_ips) / sizeof(good_ips[0]); ++i) {
        assert(quaderno_is_wifi_addr(good_ips[i]) == 1);
    }

    /* 2. DNS name compression loop & amplification > 255 bytes */
    {
        uint8_t loop_pkt[16];
        memset(loop_pkt, 0, sizeof(loop_pkt));
        loop_pkt[12] = 0xC0; loop_pkt[13] = 0x0E;
        loop_pkt[14] = 0xC0; loop_pkt[15] = 0x0C;
        char name[260];
        assert(q_mdns_read_name(loop_pkt, sizeof(loop_pkt), 12, name, sizeof(name), NULL) != 0);

        uint8_t amp[400];
        memset(amp, 0, sizeof(amp));
        size_t pos = 12, prev_off = 12;
        for (int i = 0; i < 5; ++i) {
            size_t start = pos;
            amp[pos++] = 60;
            memset(amp + pos, 'a', 60);
            pos += 60;
            if (i == 0) {
                amp[pos++] = 0;
            } else {
                amp[pos++] = (uint8_t)(0xC0 | (prev_off >> 8));
                amp[pos++] = (uint8_t)(prev_off & 0xFF);
            }
            prev_off = start;
        }
        assert(q_mdns_read_name(amp, pos, prev_off, name, sizeof(name), NULL) != 0);
    }

    /* 3. Base64 SSID decoding, safe local names, terminal sanitization */
    {
        char buf[128];
        assert(quaderno_decode_ssid("SG9tZVdpRmk=", buf, sizeof(buf)) == QUADERNO_OK
               && strcmp(buf, "HomeWiFi") == 0);
        assert(quaderno_decode_ssid("SG9tZVdpRmk=", buf, 4) == QUADERNO_ERR_BUFFER_TOO_SMALL);
        assert(quaderno_decode_ssid("PlainSSID", buf, sizeof(buf)) == QUADERNO_OK
               && strcmp(buf, "PlainSSID") == 0);
        /* Base64("\x1b[31m") = "G1szMW0=" -> control char rejected, kept verbatim */
        assert(quaderno_decode_ssid("G1szMW0=", buf, sizeof(buf)) == QUADERNO_OK
               && strcmp(buf, "G1szMW0=") == 0);

        assert(quaderno_safe_local_name("Notes (1).pdf") == 1);
        assert(quaderno_safe_local_name("") == 0);
        assert(quaderno_safe_local_name(".") == 0);
        assert(quaderno_safe_local_name("..") == 0);
        assert(quaderno_safe_local_name("a/b.pdf") == 0);
        assert(quaderno_safe_local_name("..\\evil.pdf") == 0);

        const char *dirty = "Evil\x1b]52;c;YQ==\x07\r\xc2\x9b" "31mSSID\tOK\n";
        assert(quaderno_sanitize_terminal(dirty, buf, 4) == QUADERNO_ERR_BUFFER_TOO_SMALL);
        assert(quaderno_sanitize_terminal(dirty, buf, sizeof(buf)) == QUADERNO_OK);
        assert(strchr(buf, '\x1b') == NULL && strchr(buf, '\x07') == NULL && strchr(buf, '\r') == NULL);
        assert(strstr(buf, "\\x9b") != NULL && strstr(buf, "\tOK\n") != NULL);
    }

    /* 4. Strict X.509 DER validation & corrupt devicecert.bin rejection */
    {
        uint8_t *out = NULL; size_t out_len = 0;
        assert(q_cert_to_der((const uint8_t *)"\x30not-a-valid-certificate", 24, &out, &out_len) != 0);
        assert(q_cert_to_der((const uint8_t *)"0123456789", 10, &out, &out_len) != 0);

        char tmpl[512];
        char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "libquaderno_hard");
        assert(dir != NULL);
        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        quaderno_error_t err;
        assert(q_creds_save(dir, "cid-1", priv, pub, cert_der, cert_len, "123", &err) == QUADERNO_OK);

        /* Corrupt devicecert.bin -> q_creds_load must fail with QUADERNO_ERR_CERT */
        char cpath[256];
        snprintf(cpath, sizeof(cpath), "%s/devicecert.bin", dir);
        assert(q_write_file_secure(cpath, "\x30garbage", 8, 0) == 0);
        q_creds_t loaded;
        assert(q_creds_load(dir, &loaded, &err) == QUADERNO_ERR_CERT);

        /* Wi-Fi address cache round-trip + invalid rejection */
        q_creds_save_wifi_addr(dir, "127.0.0.1");
        char wbuf[64];
        assert(q_creds_load_wifi_addr(dir, wbuf, sizeof(wbuf)) != 0);
        q_creds_save_wifi_addr(dir, "192.168.1.50");
        assert(q_creds_load_wifi_addr(dir, wbuf, sizeof(wbuf)) == 0 && strcmp(wbuf, "192.168.1.50") == 0);
        q_creds_clear_wifi_addr(dir);
        assert(q_creds_load_wifi_addr(dir, wbuf, sizeof(wbuf)) != 0);

        const char *files[] = { "deviceid.dat", "privatekey.dat", "publickey.dat", "devicecert.bin", "serial.dat", "wifi_addr.dat" };
        for (size_t i = 0; i < 6; ++i) {
            snprintf(cpath, sizeof(cpath), "%s/%s", dir, files[i]);
            remove(cpath);
        }
        test_rmdir(dir);
        free(priv); free(pub);
    }

    /* 5. Oversized DH yb rejected during pairing */
    {
        mock_transport_t *mt = mock_transport_new(bad_dh_handler, NULL, cert_der, cert_len);
        char *cid = NULL, *priv = NULL;
        quaderno_error_t err;
        quaderno_err_t rc = quaderno_register("127.0.0.1", test_pin_cb, (void *)"12345678",
                                              &mt->vtable, &cid, &priv, NULL, NULL, NULL, &err);
        assert(rc == QUADERNO_ERR_PAIRING);
        mock_destroy(mt);
    }

    /* 6. Malformed Entry, infinite pagination loop, stalled/negative upload, Base64 SSID */
    {
        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        free(pub);
        hardening_mock_t hm = { 0, 0 };
        mock_transport_t *mt = mock_transport_new(hardening_api_handler, &hm, cert_der, cert_len);
        quaderno_options_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.client_id = "cid-h";
        opts.private_key_pem = priv;
        opts.pinned_cert_der = cert_der;
        opts.pinned_cert_len = cert_len;
        opts.transport = &mt->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_connect(&opts, &err);
        assert(dev != NULL);

        quaderno_entry_t e;
        assert(quaderno_resolve(dev, "bad1.pdf", 0, &e) == QUADERNO_ERR_PROTOCOL);
        assert(quaderno_resolve(dev, "bad2.pdf", 0, &e) == QUADERNO_ERR_PROTOCOL);

        quaderno_entry_list_t list;
        assert(quaderno_list_folder(dev, "loop", 0, NULL, NULL, &list) == QUADERNO_OK);
        assert(list.count == 1 && hm.page_calls == 2);
        quaderno_entry_list_free(&list);

        /* Base64 SSID decoded automatically in quaderno_wifi_state */
        quaderno_wifi_ap_t ap;
        assert(quaderno_wifi_state(dev, &ap) == QUADERNO_OK && strcmp(ap.ssid, "HomeWiFi") == 0);

        /* HTTP 403 with 40304 (Wi-Fi off) -> ERR_WIFI_OFF; bare 403 -> ERR_AUTH */
        assert(quaderno_request_json(dev, "GET", "/test/403_policy", NULL, NULL) == QUADERNO_ERR_WIFI_OFF);
        assert(quaderno_last_error(dev)->http_status == 403
               && strcmp(quaderno_last_error(dev)->device_code, "40304") == 0);
        assert(quaderno_request_json(dev, "GET", "/test/403_bare", NULL, NULL) == QUADERNO_ERR_AUTH);
        assert(quaderno_last_error(dev)->http_status == 403);

        /* Stalled and negative upload offsets */
        char fpath[512];
        test_write_tmpfile(fpath, sizeof(fpath), "libquaderno_uphard", "%PDF-1.4\nhello", 14);
        hm.upload_offset = 0;
        assert(quaderno_replace_file(dev, "up1", fpath, NULL, NULL, NULL) == QUADERNO_ERR_HTTP);
        hm.upload_offset = -5;
        assert(quaderno_replace_file(dev, "up1", fpath, NULL, NULL, NULL) == QUADERNO_ERR_PROTOCOL);
        remove(fpath);

        quaderno_free(dev);
        free(priv);
    }

    printf("  [PASS] security & protocol hardening (SSRF, DNS, SSID, cert, bounds, loops)\n");
}

/* ==========================================================================
 * Test 5: Audit regressions (transport leak/ownership, HTTP overflow/CRLF,
 *         partial-ack upload rewind, directory permission tightening)
 * ========================================================================== */

typedef struct raw_http_mock {
    quaderno_transport_t vtable;
    const char          *raw_resp;
    size_t               off;
    int                 *destroy_count;
} raw_http_mock_t;

static quaderno_transport_rc_t raw_connect(void *ctx, const char *host, uint16_t port, int use_tls,
                                           const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)use_tls; (void)pinned_der; (void)pinned_len; (void)timeout_ms;
    return QUADERNO_TRANSPORT_OK;
}

static quaderno_ssize_t raw_send(void *ctx, const void *buf, size_t len) {
    raw_http_mock_t *m = (raw_http_mock_t *)ctx;
    (void)buf;
    m->off = 0;
    return (quaderno_ssize_t)len;
}

static quaderno_ssize_t raw_recv(void *ctx, void *buf, size_t len) {
    raw_http_mock_t *m = (raw_http_mock_t *)ctx;
    size_t rlen = m->raw_resp ? strlen(m->raw_resp) : 0;
    if (m->off >= rlen) return 0;
    size_t avail = rlen - m->off;
    size_t n = avail < len ? avail : len;
    memcpy(buf, m->raw_resp + m->off, n);
    m->off += n;
    return (quaderno_ssize_t)n;
}

static void raw_close(void *ctx) { (void)ctx; }

static void raw_destroy(void *ctx) {
    raw_http_mock_t *m = (raw_http_mock_t *)ctx;
    if (m->destroy_count) (*m->destroy_count)++;
    free(m);
}

static raw_http_mock_t *raw_mock_new(const char *raw_resp, int *destroy_count) {
    raw_http_mock_t *m = calloc(1, sizeof(*m));
    assert(m != NULL);
    m->raw_resp = raw_resp;
    m->destroy_count = destroy_count;
    m->vtable.ctx = m;
    m->vtable.connect = raw_connect;
    m->vtable.send = raw_send;
    m->vtable.recv = raw_recv;
    m->vtable.close = raw_close;
    m->vtable.destroy = raw_destroy;
    return m;
}

typedef struct partial_upload_state {
    int calls;
} partial_upload_state_t;

static void partial_upload_handler(const mock_req_t *req, void *ud, int *status,
                                   char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    partial_upload_state_t *ps = (partial_upload_state_t *)ud;
    if (strncmp(req->path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(resp, "{\"nonce\":\"pn-1\"}");
    } else if (strcmp(req->path, "/auth") == 0) {
        *status = 204;
        q_strlcpy(extra_hdrs, "Set-Cookie: Credentials=ptok; Path=/\r\n", extra_cap);
    } else if (strncmp(req->path, "/documents/rewind1/file?", 24) == 0) {
        ps->calls++;
        if (ps->calls == 1) {
            assert(strstr(req->path, "offset_bytes=0&total_bytes=10") != NULL);
            assert(strstr(req->body, "0123456789") != NULL);
            qbuf_append_str(resp, "{\"completed\":\"no\",\"current_bytes\":\"4\",\"received_bytes\":\"4\"}");
        } else if (ps->calls == 2) {
            assert(strstr(req->path, "offset_bytes=4&total_bytes=10") != NULL);
            assert(strstr(req->body, "456789") != NULL);
            assert(strstr(req->body, "0123") == NULL);
            qbuf_append_str(resp, "{\"completed\":\"yes\",\"current_bytes\":\"10\",\"received_bytes\":\"6\",\"file_revision\":\"rev-seek\"}");
        } else {
            *status = 500;
        }
    } else {
        *status = 500;
    }
}

static quaderno_ssize_t dummy_read_cb(void *buf, size_t len, void *ud) {
    (void)buf; (void)len; (void)ud;
    return 0;
}

static void test_audit_regressions(const uint8_t *cert_der, size_t cert_len) {
    /* 1. Real OpenSSL transport create + destroy must not leak vtable */
    {
        quaderno_transport_t *ot = quaderno_transport_openssl_new();
        assert(ot != NULL);
        ot->close(ot->ctx);
        ot->destroy(ot->ctx);

        quaderno_options_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_new(&opts, &err);
        assert(dev != NULL);
        quaderno_free(dev);
    }

    /* 2. Custom opts->transport must be destroyed on early quaderno_new() failure */
    {
        char tmpl[512];
        char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "libquaderno_own");
        assert(dir != NULL);
#if !defined(_WIN32)
        assert(chmod(dir, 0755) == 0);
#endif

        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        quaderno_error_t err;
        assert(q_creds_save(dir, "cid-own", priv, pub, cert_der, cert_len, "999", &err) == QUADERNO_OK);

#if !defined(_WIN32)
        /* Also verify existing 0755 creds dir was tightened to 0700 */
        struct stat st;
        assert(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700);
#endif

        /* Corrupt devicecert.bin to force early QUADERNO_ERR_CERT in quaderno_new() */
        char p[256];
        snprintf(p, sizeof(p), "%s/devicecert.bin", dir);
        assert(q_write_file_secure(p, "\x30" "badcert", 8, 0) == 0);

        int destroyed = 0;
        raw_http_mock_t *rm = raw_mock_new("", &destroyed);
        quaderno_options_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.addr = "127.0.0.1";
        opts.config_dir = dir;
        opts.transport = &rm->vtable;
        assert(quaderno_new(&opts, &err) == NULL);
        assert(err.code == QUADERNO_ERR_CERT);
        assert(destroyed == 1);

        const char *files[] = { "deviceid.dat", "privatekey.dat", "publickey.dat", "devicecert.bin", "serial.dat" };
        for (size_t i = 0; i < 5; ++i) {
            snprintf(p, sizeof(p), "%s/%s", dir, files[i]);
            remove(p);
        }
        test_rmdir(dir);
        free(priv); free(pub);
    }

    /* 3. HTTP chunked overflow, garbage Content-Length, and CRLF header injection */
    {
        const char *bad_responses[] = {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 12abc\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n"
        };
        for (size_t i = 0; i < 3; ++i) {
            raw_http_mock_t *rm = raw_mock_new(bad_responses[i], NULL);
            quaderno_options_t opts;
            quaderno_options_init(&opts);
            opts.addr = "127.0.0.1";
            opts.conn_mode = QUADERNO_CONN_DIRECT;
            opts.transport = &rm->vtable;
            quaderno_error_t err;
            quaderno_t *dev = quaderno_new(&opts, &err);
            assert(dev != NULL);
            quaderno_device_info_t dinfo;
            quaderno_err_t rc = quaderno_device_info(dev, &dinfo);
            assert(rc == QUADERNO_ERR_PROTOCOL);
            quaderno_free(dev);
        }

        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        free(pub);
        api_mock_state_t st;
        memset(&st, 0, sizeof(st));
        mock_transport_t *mt = mock_transport_new(api_mock_handler, &st, cert_der, cert_len);
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.client_id = "cid-crlf";
        opts.private_key_pem = priv;
        opts.pinned_cert_der = cert_der;
        opts.pinned_cert_len = cert_len;
        opts.transport = &mt->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_connect(&opts, &err);
        assert(dev != NULL);
        char *out = NULL;
        assert(quaderno_request_json(dev, "GET", "/ping HTTP/1.1\r\nX-Injected: 1", NULL, &out) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_request_json(dev, "GET\r\n", "/ping", NULL, &out) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_upload_stream(dev, "root", "x.pdf", NULL, -1, dummy_read_cb, NULL, NULL, 0) == QUADERNO_ERR_INVALID_ARG);
        quaderno_free(dev);
        free(priv);
    }

    /* 4. Partial-ack chunked upload rewinds FILE * to current_bytes */
    {
        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        free(pub);
        partial_upload_state_t ps = { 0 };
        mock_transport_t *mt = mock_transport_new(partial_upload_handler, &ps, cert_der, cert_len);
        quaderno_options_t opts;
        memset(&opts, 0, sizeof(opts));
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.client_id = "cid-seek";
        opts.private_key_pem = priv;
        opts.pinned_cert_der = cert_der;
        opts.pinned_cert_len = cert_len;
        opts.transport = &mt->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_connect(&opts, &err);
        assert(dev != NULL);

        char fpath[512];
        test_write_tmpfile(fpath, sizeof(fpath), "libquaderno_seek", "0123456789", 10);

        quaderno_upload_result_t ures;
        assert(quaderno_replace_file(dev, "rewind1", fpath, NULL, NULL, &ures) == QUADERNO_OK);
        assert(ps.calls == 2 && ures.completed == 1 && strcmp(ures.file_revision, "rev-seek") == 0);
        remove(fpath);
        quaderno_free(dev);
        free(priv);
    }

    printf("  [PASS] audit regressions (transport lifecycle, HTTP overflow/CRLF, upload rewind, 0700)\n");
}

/* ==========================================================================
 * Test 6: v2.0.0 Parnas/Liskov contracts (auth invariant, safe retry policy,
 *         pair LSP verification + ownership, custom discovery, struct_size)
 * ========================================================================== */

typedef struct fault_mock {
    quaderno_transport_t vtable;
    qbuf_t               rx;
    qbuf_t               tx;
    size_t               tx_off;
    int                  connect_calls;
    int                  req_calls;
    int                  drop_next_read_zero;     /* simulate stale keep-alive drop before headers */
    int                  truncate_body_after_4;   /* send CL=10 headers + 4 bytes then EOF */
    int                  drop_post_eof;           /* drop POST before headers */
} fault_mock_t;

static quaderno_transport_rc_t fm_connect(void *ctx, const char *host, uint16_t port, int use_tls,
                                          const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    (void)host; (void)port; (void)use_tls; (void)pinned_der; (void)pinned_len; (void)timeout_ms;
    fault_mock_t *f = (fault_mock_t *)ctx;
    f->connect_calls++;
    return QUADERNO_TRANSPORT_OK;
}

static quaderno_ssize_t fm_send(void *ctx, const void *buf, size_t len) {
    fault_mock_t *f = (fault_mock_t *)ctx;
    qbuf_append(&f->rx, buf, len);
    char *sep = f->rx.data ? strstr(f->rx.data, "\r\n\r\n") : NULL;
    if (!sep) return (quaderno_ssize_t)len;
    size_t hdr_len = (size_t)(sep - f->rx.data);
    char hdr[1024];
    size_t clen = hdr_len < sizeof(hdr) - 1 ? hdr_len : sizeof(hdr) - 1;
    memcpy(hdr, f->rx.data, clen);
    hdr[clen] = '\0';
    size_t body_len = parse_content_length(hdr);
    if (f->rx.len < hdr_len + 4 + body_len) return (quaderno_ssize_t)len;
    f->rx.len = 0;

    char method[16] = { 0 }, path[256] = { 0 };
    sscanf(hdr, "%15s %255s", method, path);
    f->tx.len = 0;
    f->tx_off = 0;

    if (strncmp(path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(&f->tx, "HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"nonce\":\"f-n-1\"}");
        return (quaderno_ssize_t)len;
    }
    if (strcmp(path, "/auth") == 0) {
        qbuf_append_str(&f->tx, "HTTP/1.1 204 No Content\r\nSet-Cookie: Credentials=ftok; Path=/\r\nContent-Length: 0\r\n\r\n");
        return (quaderno_ssize_t)len;
    }

    f->req_calls++;
    if (f->drop_next_read_zero) {
        f->drop_next_read_zero = 0;
        /* Return empty tx -> recv() immediately yields 0 (stale keep-alive EOF) */
        return (quaderno_ssize_t)len;
    }
    if (strcmp(method, "POST") == 0 && f->drop_post_eof) {
        f->drop_post_eof = 0;
        return (quaderno_ssize_t)len;
    }
    if (strcmp(path, "/documents/mid/file") == 0 && f->truncate_body_after_4) {
        qbuf_append_str(&f->tx, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nABCD");
        return (quaderno_ssize_t)len;
    }
    if (strcmp(path, "/documents/sink/file") == 0) {
        qbuf_append_str(&f->tx, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678");
        return (quaderno_ssize_t)len;
    }
    qbuf_append_str(&f->tx, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    return (quaderno_ssize_t)len;
}

static quaderno_ssize_t fm_recv(void *ctx, void *buf, size_t len) {
    fault_mock_t *f = (fault_mock_t *)ctx;
    if (f->tx_off >= f->tx.len) return 0;
    size_t avail = f->tx.len - f->tx_off;
    size_t n = avail < len ? avail : len;
    memcpy(buf, f->tx.data + f->tx_off, n);
    f->tx_off += n;
    return (quaderno_ssize_t)n;
}

static void fm_close(void *ctx) {
    fault_mock_t *f = (fault_mock_t *)ctx;
    f->rx.len = 0; f->tx.len = 0; f->tx_off = 0;
}

static void fm_destroy(void *ctx) {
    fault_mock_t *f = (fault_mock_t *)ctx;
    qbuf_free(&f->rx);
    qbuf_free(&f->tx);
    free(f);
}

static fault_mock_t *fault_mock_new(void) {
    fault_mock_t *f = calloc(1, sizeof(*f));
    assert(f != NULL);
    qbuf_init(&f->rx);
    qbuf_init(&f->tx);
    f->vtable.ctx = f;
    f->vtable.connect = fm_connect;
    f->vtable.send = fm_send;
    f->vtable.recv = fm_recv;
    f->vtable.close = fm_close;
    f->vtable.destroy = fm_destroy;
    return f;
}

static size_t abort_write_cb(const void *data, size_t len, void *ud) {
    (void)data; (void)len;
    int *calls = (int *)ud;
    (*calls)++;
    return 0; /* signal write failure */
}

/* Mock pairing server + HTTPS post-pair verification handler */
typedef struct full_pair_mock {
    mock_pair_server_t pair_srv;
    int                seen_info_8080;
    int                seen_auth_8443;
    int               *destroy_count;
} full_pair_mock_t;

typedef struct tracked_mock_transport {
    mock_transport_t base;
    int             *destroy_count;
    int             *seen_tls_8443;
} tracked_mock_transport_t;

static quaderno_transport_rc_t tracked_connect(void *ctx, const char *host, uint16_t port, int use_tls,
                                               const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    tracked_mock_transport_t *tm = (tracked_mock_transport_t *)ctx;
    quaderno_transport_rc_t rc = mock_connect(&tm->base, host, port, use_tls, pinned_der, pinned_len, timeout_ms);
    if (rc == QUADERNO_TRANSPORT_OK && use_tls && port == QUADERNO_HTTPS_PORT
        && pinned_der && pinned_len > 0 && tm->seen_tls_8443) {
        (*tm->seen_tls_8443)++;
    }
    return rc;
}

static void tracked_destroy(void *ctx) {
    tracked_mock_transport_t *tm = (tracked_mock_transport_t *)ctx;
    if (tm->destroy_count) (*tm->destroy_count)++;
    qbuf_free(&tm->base.rx);
    qbuf_free(&tm->base.tx);
    free(tm);
}

static void full_pair_handler(const mock_req_t *req, void *ud, int *status,
                              char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    full_pair_mock_t *fp = (full_pair_mock_t *)ud;
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/register/information") == 0) {
        fp->seen_info_8080++;
        qbuf_append_str(resp, "{\"serial_number\":\"850000302014492\"}");
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(resp, "{\"nonce\":\"verify-nonce\"}");
        return;
    }
    if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/auth") == 0) {
        fp->seen_auth_8443++;
        *status = 204;
        q_strlcpy(extra_hdrs, "Set-Cookie: Credentials=vtok; Path=/\r\n", extra_cap);
        return;
    }
    pair_server_handler(req, &fp->pair_srv, status, extra_hdrs, extra_cap, resp);
}

typedef struct mock_discovery {
    quaderno_discovery_t vtable;
    const char          *addr;
    int                 *destroy_count;
} mock_discovery_t;

static quaderno_err_t mock_disc_fn(void *ctx, const char *serial_hint,
                                   char *addr_out, size_t addr_cap, int timeout_ms,
                                   char *err_out, size_t err_cap) {
    (void)serial_hint; (void)timeout_ms; (void)err_out; (void)err_cap;
    mock_discovery_t *d = (mock_discovery_t *)ctx;
    return q_copy_cstr(d->addr, addr_out, addr_cap);
}

static void mock_disc_destroy(void *ctx) {
    mock_discovery_t *d = (mock_discovery_t *)ctx;
    if (d->destroy_count) (*d->destroy_count)++;
    free(d);
}

static quaderno_discovery_t *mock_discovery_new(const char *addr, int *destroy_count) {
    mock_discovery_t *d = calloc(1, sizeof(*d));
    assert(d != NULL);
    d->addr = addr;
    d->destroy_count = destroy_count;
    d->vtable.ctx = d;
    d->vtable.discover = mock_disc_fn;
    d->vtable.destroy = mock_disc_destroy;
    return &d->vtable;
}

static void test_v2_contracts(const uint8_t *cert_der, size_t cert_len) {
    char *priv = NULL, *pub = NULL;
    assert(q_crypto_generate_keypair(&priv, &pub) == 0);
    free(pub);

    /* 1. Unauthenticated quaderno_new() fails closed with QUADERNO_ERR_AUTH and 0 network calls */
    {
        fault_mock_t *fm = fault_mock_new();
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.transport = &fm->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_new(&opts, &err);
        assert(dev != NULL);
        assert(quaderno_ping(dev) == QUADERNO_ERR_AUTH);
        assert(fm->connect_calls == 0 && fm->req_calls == 0);
        quaderno_free(dev);
    }

    /* 2. Retry policy: stale keep-alive GET retries once; mid-stream drop, sink abort & POST NEVER retry */
    {
        fault_mock_t *fm = fault_mock_new();
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.client_id = "cid-retry";
        opts.private_key_pem = priv;
        opts.transport = &fm->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_connect(&opts, &err);
        assert(dev != NULL && fm->connect_calls == 1);

        /* 2a. Stale keep-alive drop before headers on idempotent GET retries once and succeeds */
        fm->req_calls = 0;
        fm->drop_next_read_zero = 1;
        assert(quaderno_ping(dev) == QUADERNO_OK);
        assert(fm->req_calls == 2 && fm->connect_calls == 2);

        /* 2b. Mid-stream drop after 4 bytes MUST NOT retry (no duplicated output!) */
        fm->req_calls = 0;
        fm->truncate_body_after_4 = 1;
        qbuf_t dl;
        qbuf_init(&dl);
        int64_t dl_bytes = 0;
        assert(quaderno_download(dev, "mid", -1, -1, collect_buf_cb, &dl, &dl_bytes)
               == QUADERNO_ERR_UNREACHABLE);
        assert(fm->req_calls == 1);
        assert(dl.len == 4 && memcmp(dl.data, "ABCD", 4) == 0);
        qbuf_free(&dl);
        fm->truncate_body_after_4 = 0;

        /* Re-establish keep-alive connection */
        assert(quaderno_ping(dev) == QUADERNO_OK);

        /* 2c. Write callback abort returns QUADERNO_ERR_IO and NEVER retries */
        fm->req_calls = 0;
        int cb_calls = 0;
        assert(quaderno_download(dev, "sink", -1, -1, abort_write_cb, &cb_calls, NULL)
               == QUADERNO_ERR_IO);
        assert(fm->req_calls == 1 && cb_calls == 1);

        /* Re-establish keep-alive connection */
        assert(quaderno_ping(dev) == QUADERNO_OK);

        /* 2d. Non-idempotent POST MUST NOT retry on stale keep-alive drop */
        fm->req_calls = 0;
        fm->drop_post_eof = 1;
        char fid[32];
        assert(quaderno_create_folder(dev, "root", "NoDup", NULL, fid, sizeof(fid))
               == QUADERNO_ERR_UNREACHABLE);
        assert(fm->req_calls == 1);

        quaderno_free(dev);
    }

    /* 3. quaderno_pair() runs HTTPS+cert-pin verification through custom transport & owns it */
    {
        char tmpl[512];
        char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "libquaderno_pair_v2");
        assert(dir != NULL);

        full_pair_mock_t fp;
        memset(&fp, 0, sizeof(fp));
        pair_server_init(&fp.pair_srv, "87654321", 0, cert_der, cert_len);

        int destroyed = 0, seen_tls_8443 = 0;
        tracked_mock_transport_t *tm = calloc(1, sizeof(*tm));
        assert(tm != NULL);
        qbuf_init(&tm->base.rx);
        qbuf_init(&tm->base.tx);
        tm->base.handler = full_pair_handler;
        tm->base.ud = &fp;
        tm->base.server_cert_der = cert_der;
        tm->base.server_cert_len = cert_len;
        tm->destroy_count = &destroyed;
        tm->seen_tls_8443 = &seen_tls_8443;
        tm->base.vtable.ctx = tm;
        tm->base.vtable.connect = tracked_connect;
        tm->base.vtable.send = mock_send;
        tm->base.vtable.recv = mock_recv;
        tm->base.vtable.close = mock_close;
        tm->base.vtable.destroy = tracked_destroy;

        quaderno_options_t popts;
        quaderno_options_init(&popts);
        popts.addr = "127.0.0.1";
        popts.conn_mode = QUADERNO_CONN_DIRECT;
        popts.config_dir = dir;
        popts.transport = &tm->base.vtable;

        quaderno_error_t err;
        quaderno_err_t rc = quaderno_pair(&popts, test_pin_cb, (void *)"87654321", 1, &err);
        assert(rc == QUADERNO_OK);
        assert(fp.seen_info_8080 == 1);
        assert(fp.seen_auth_8443 == 1);
        assert(seen_tls_8443 == 1);
        assert(destroyed == 1);

        free(fp.pair_srv.wrapped_es_cert);
        const char *files[] = { "deviceid.dat", "privatekey.dat", "publickey.dat", "devicecert.bin", "serial.dat" };
        char p[256];
        for (size_t i = 0; i < 5; ++i) {
            snprintf(p, sizeof(p), "%s/%s", dir, files[i]);
            remove(p);
        }
        test_rmdir(dir);
    }

    /* 4. Custom quaderno_discovery_t injection + struct_size validation */
    {
        int disc_destroyed = 0;
        quaderno_discovery_t *disc = mock_discovery_new("192.0.2.77", &disc_destroyed);

        quaderno_discover_opts_t dopts;
        quaderno_discover_opts_init(&dopts);
        dopts.discovery = disc;
        char addr[64] = { 0 };
        assert(quaderno_discover_ex(&dopts, addr, sizeof(addr), NULL, 0) == QUADERNO_OK);
        assert(strcmp(addr, "192.0.2.77") == 0);
        assert(disc_destroyed == 0); /* discover_ex borrows discovery */
        disc->destroy(disc->ctx);
        assert(disc_destroyed == 1);

        /* Via quaderno_options_t (owned & destroyed by quaderno_new) */
        disc_destroyed = 0;
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.discovery = mock_discovery_new("192.0.2.88", &disc_destroyed);
        quaderno_error_t err;
        quaderno_t *dev = quaderno_new(&opts, &err);
        assert(dev != NULL);
        assert(strcmp(quaderno_addr(dev), "192.0.2.88") == 0);
        assert(disc_destroyed == 1);
        quaderno_free(dev);

        /* Invalid struct_size rejected cleanly */
        quaderno_options_t bad_opts;
        quaderno_options_init(&bad_opts);
        bad_opts.struct_size = 4;
        assert(quaderno_new(&bad_opts, &err) == NULL && err.code == QUADERNO_ERR_INVALID_ARG);

        quaderno_discover_opts_t bad_dopts;
        quaderno_discover_opts_init(&bad_dopts);
        bad_dopts.struct_size = 4;
        assert(quaderno_discover_ex(&bad_dopts, addr, sizeof(addr), NULL, 0) == QUADERNO_ERR_INVALID_ARG);
    }

    free(priv);
    printf("  [PASS] v2.0 contracts (auth invariant, safe retry, pair LSP, custom discovery, struct_size)\n");
}

/* ==========================================================================
 * Test 7: v2.1.0 security, reliability & encapsulation hardening
 * ========================================================================== */

static void bad_cert_pair_handler(const mock_req_t *req, void *ud, int *status,
                                  char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    /* Force pair_server_handler to return invalid X.509 bytes in /register/ca */
    pair_server_handler(req, (mock_pair_server_t *)ud, status, extra_hdrs, extra_cap, resp);
}

static void fail_verify_pair_handler(const mock_req_t *req, void *ud, int *status,
                                     char *extra_hdrs, size_t extra_cap, qbuf_t *resp) {
    full_pair_mock_t *fp = (full_pair_mock_t *)ud;
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/register/information") == 0) {
        qbuf_append_str(resp, "{\"serial_number\":\"850000302014492\"}");
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strncmp(req->path, "/auth/nonce/", 12) == 0) {
        qbuf_append_str(resp, "{\"nonce\":\"fail-verify-nonce\"}");
        return;
    }
    if (strcmp(req->method, "PUT") == 0 && strcmp(req->path, "/auth") == 0) {
        *status = 401;
        qbuf_append_str(resp, "{\"error_code\":\"40100\",\"message\":\"unauthorized\"}");
        return;
    }
    pair_server_handler(req, &fp->pair_srv, status, extra_hdrs, extra_cap, resp);
}

static void test_v21_hardening(const uint8_t *cert_der, size_t cert_len) {
    /* 1. HTTP framing hardening (duplicate Content-Length, bad status line, bad chunk CRLF, header cap) */
    {
        qbuf_t many_hdrs;
        qbuf_init(&many_hdrs);
        qbuf_append_str(&many_hdrs, "HTTP/1.1 200 OK\r\n");
        for (int i = 0; i < 270; ++i)
            qbuf_append_fmt(&many_hdrs, "X-H-%d: v\r\n", i);
        qbuf_append_str(&many_hdrs, "Content-Length: 2\r\n\r\n{}");

        const char *bad_resps[] = {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhi",
            "HTTP/2.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 999 Weird\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nAXX0\r\n\r\n",
            many_hdrs.data
        };
        for (size_t i = 0; i < sizeof(bad_resps) / sizeof(bad_resps[0]); ++i) {
            raw_http_mock_t *rm = raw_mock_new(bad_resps[i], NULL);
            quaderno_options_t opts;
            quaderno_options_init(&opts);
            opts.addr = "127.0.0.1";
            opts.conn_mode = QUADERNO_CONN_DIRECT;
            opts.transport = &rm->vtable;
            quaderno_error_t err;
            quaderno_t *dev = quaderno_new(&opts, &err);
            assert(dev != NULL);
            quaderno_device_info_t dinfo;
            assert(quaderno_device_info(dev, &dinfo) == QUADERNO_ERR_PROTOCOL);
            quaderno_free(dev);
        }
        qbuf_free(&many_hdrs);
    }

    /* 2. qjson_int64 range/overflow safety */
    {
        qjson_doc_t *d = qjson_parse("{\"huge\":1e300,\"neghuge\":-1e300,\"ok\":42.0}", 41);
        assert(d != NULL);
        const qjson_val_t *r = qjson_root(d);
        int64_t v = 0;
        assert(qjson_int64(r, "huge", &v) != 0);
        assert(qjson_int64(r, "neghuge", &v) != 0);
        assert(qjson_int64(r, "ok", &v) == 0 && v == 42);
        qjson_free(d);
    }

    /* 3. Safe local names (C0/DEL) & BiDi/8-bit C1 terminal sanitization */
    {
        assert(quaderno_safe_local_name("bad\x01name.pdf") == 0);
        assert(quaderno_safe_local_name("bad\x7fname.pdf") == 0);
        assert(quaderno_safe_local_name("bad\nname.pdf") == 0);

        const char *bidi = "doc\xe2\x80\xae" "fdp.exe\xe2\x81\xa6\xd8\x9c\xe2\x80\xa8\x9b" "日本語.pdf";
        char out[256];
        assert(quaderno_sanitize_terminal(bidi, out, sizeof(out)) == QUADERNO_OK);
        assert(strstr(out, "\\u202e") != NULL);
        assert(strstr(out, "\\u2066") != NULL);
        assert(strstr(out, "\\u061c") != NULL);
        assert(strstr(out, "\\u2028") != NULL);
        assert(strstr(out, "\\x9b") != NULL);
        assert(strstr(out, "日本語.pdf") != NULL);
    }

    /* 4. Fail-closed pairing when device returns malformed X.509 cert */
    {
        const uint8_t garbage_cert[12] = { 0x30, 'n', 'o', 't', '-', 'a', '-', 'c', 'e', 'r', 't', '!' };
        mock_pair_server_t srv;
        pair_server_init(&srv, "12345678", 0, garbage_cert, sizeof(garbage_cert));
        mock_transport_t *mt = mock_transport_new(bad_cert_pair_handler, &srv, cert_der, cert_len);
        char *cid = NULL, *priv = NULL;
        quaderno_error_t err;
        quaderno_err_t rc = quaderno_register("127.0.0.1", test_pin_cb, (void *)"12345678",
                                              &mt->vtable, &cid, &priv, NULL, NULL, NULL, &err);
        assert(rc == QUADERNO_ERR_CERT);
        assert(cid == NULL && priv == NULL);
        mock_destroy(mt);
        free(srv.wrapped_es_cert);
    }

    /* 5. Verify-before-save in quaderno_pair() never clobbers existing creds on verify failure,
     *    plus quaderno_creds_inspect() & quaderno_creds_info_free() */
    {
        char tmpl[512];
        char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "libquaderno_v21_creds");
        assert(dir != NULL);

        /* Empty dir -> unpaired */
        quaderno_creds_info_t ci;
        quaderno_error_t err;
        assert(quaderno_creds_inspect(dir, &ci, &err) == QUADERNO_OK);
        assert(ci.has_credentials == 0 && ci.has_pinned_cert == 0
               && ci.serial[0] == '\0' && ci.wifi_addr[0] == '\0' && ci.pinned_cert_der == NULL);
        quaderno_creds_info_free(&ci);

        /* Save initial working credentials */
        char *orig_priv = NULL, *orig_pub = NULL;
        assert(q_crypto_generate_keypair(&orig_priv, &orig_pub) == 0);
        assert(q_creds_save(dir, "existing-cid", orig_priv, orig_pub,
                            cert_der, cert_len, "999888777", &err) == QUADERNO_OK);
        q_creds_save_wifi_addr(dir, "192.168.1.99");

        /* Inspect populated dir */
        assert(quaderno_creds_inspect(dir, &ci, &err) == QUADERNO_OK);
        assert(ci.has_credentials == 1 && ci.has_pinned_cert == 1);
        assert(strcmp(ci.serial, "999888777") == 0);
        assert(strcmp(ci.wifi_addr, "192.168.1.99") == 0);
        assert(ci.pinned_cert_der != NULL && ci.pinned_cert_len == cert_len
               && memcmp(ci.pinned_cert_der, cert_der, cert_len) == 0);
        quaderno_creds_info_free(&ci);
        assert(ci.serial[0] == '\0' && ci.pinned_cert_der == NULL);

        /* Force re-pair where :8443 verification returns 401 -> must NOT overwrite existing-cid */
        full_pair_mock_t fp;
        memset(&fp, 0, sizeof(fp));
        pair_server_init(&fp.pair_srv, "22223333", 0, cert_der, cert_len);
        mock_transport_t *mt = mock_transport_new(fail_verify_pair_handler, &fp, cert_der, cert_len);
        quaderno_options_t popts;
        quaderno_options_init(&popts);
        popts.addr = "127.0.0.1";
        popts.conn_mode = QUADERNO_CONN_DIRECT;
        popts.config_dir = dir;
        popts.transport = &mt->vtable;
        assert(quaderno_pair(&popts, test_pin_cb, (void *)"22223333", 1, &err) == QUADERNO_ERR_AUTH);

        /* Verify original credentials on disk were untouched */
        q_creds_t still;
        assert(q_creds_load(dir, &still, &err) == QUADERNO_OK);
        assert(strcmp(still.client_id, "existing-cid") == 0);
        assert(strcmp(still.serial, "999888777") == 0);
        q_creds_free(&still);

        free(fp.pair_srv.wrapped_es_cert);
        free(orig_priv);
        free(orig_pub);
        const char *files[] = { "deviceid.dat", "privatekey.dat", "publickey.dat",
                                "devicecert.bin", "serial.dat", "wifi_addr.dat" };
        char p[600];
        for (size_t i = 0; i < 6; ++i) {
            snprintf(p, sizeof(p), "%s/%s", dir, files[i]);
            remove(p);
        }
        test_rmdir(dir);
    }

    /* 6. Pinned mDNS factory & discover_ex enum/arg validation */
    {
        assert(quaderno_discovery_mdns_new_pinned(NULL, 10) == NULL);
        quaderno_discovery_t *md = quaderno_discovery_mdns_new_pinned(cert_der, cert_len);
        assert(md != NULL);
        md->destroy(md->ctx);

        quaderno_discover_opts_t dopts;
        quaderno_discover_opts_init(&dopts);
        dopts.mode = (quaderno_conn_mode_t)99;
        char addr[64];
        assert(quaderno_discover_ex(&dopts, addr, sizeof(addr), NULL, 0) == QUADERNO_ERR_INVALID_ARG);

        quaderno_discover_opts_init(&dopts);
        dopts.pinned_cert_der = NULL;
        dopts.pinned_cert_len = 4;
        assert(quaderno_discover_ex(&dopts, addr, sizeof(addr), NULL, 0) == QUADERNO_ERR_INVALID_ARG);
    }

    /* 7. Session last_error updated on INVALID_ARG, uninitialized out-struct safe free,
     *    HTTP space/non-slash rejection, invalid download range & short upload EOF */
    {
        char *priv = NULL, *pub = NULL;
        assert(q_crypto_generate_keypair(&priv, &pub) == 0);
        free(pub);
        api_mock_state_t st;
        memset(&st, 0, sizeof(st));
        mock_transport_t *mt = mock_transport_new(api_mock_handler, &st, cert_der, cert_len);
        quaderno_options_t opts;
        quaderno_options_init(&opts);
        opts.addr = "127.0.0.1";
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.client_id = "cid-v21";
        opts.private_key_pem = priv;
        opts.pinned_cert_der = cert_der;
        opts.pinned_cert_len = cert_len;
        opts.transport = &mt->vtable;
        quaderno_error_t err;
        quaderno_t *dev = quaderno_connect(&opts, &err);
        assert(dev != NULL);

        /* Trigger a 404 first so last_error is NOT_FOUND */
        assert(quaderno_request_json(dev, "GET", "/err/404", NULL, NULL) == QUADERNO_ERR_NOT_FOUND);
        assert(quaderno_last_error(dev)->code == QUADERNO_ERR_NOT_FOUND);

        /* Garbage-filled out-struct + invalid arg -> must zero out-struct AND update last_error! */
        quaderno_entry_t e;
        memset(&e, 0xAA, sizeof(e));
        assert(quaderno_get_document(dev, NULL, 1, &e) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_last_error(dev)->code == QUADERNO_ERR_INVALID_ARG);
        quaderno_entry_free(&e); /* Must not crash on garbage pointers! */

        /* HTTP method/path injection checks */
        assert(quaderno_request_json(dev, "GET", "no-leading-slash", NULL, NULL) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_request_json(dev, "GET", "/ping extra", NULL, NULL) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_request_json(dev, "G ET", "/ping", NULL, NULL) == QUADERNO_ERR_INVALID_ARG);

        /* Invalid byte ranges rejected upfront */
        qbuf_t dl; qbuf_init(&dl);
        assert(quaderno_download(dev, "d1", 10, 5, collect_buf_cb, &dl, NULL) == QUADERNO_ERR_INVALID_ARG);
        assert(quaderno_download(dev, "d1", -1, 5, collect_buf_cb, &dl, NULL) == QUADERNO_ERR_INVALID_ARG);
        qbuf_free(&dl);

        /* Premature EOF from upload stream fails immediately with QUADERNO_ERR_IO */
        assert(quaderno_upload_stream(dev, "root", "short.pdf", "ext-up", 10,
                                      dummy_read_cb, NULL, NULL, 0) == QUADERNO_ERR_IO);

        quaderno_free(dev);
        free(priv);
    }

#if !defined(_WIN32)
    /* 8. q_mkdir_p() rejects symlinks pointing to directories */
    {
        char tmpl[] = "/tmp/libquaderno_sym_XXXXXX";
        char *dir = mkdtemp(tmpl);
        assert(dir != NULL);
        char target[256], linkp[256];
        snprintf(target, sizeof(target), "%s/real", dir);
        snprintf(linkp, sizeof(linkp), "%s/link", dir);
        assert(mkdir(target, 0700) == 0);
        assert(symlink(target, linkp) == 0);
        assert(q_mkdir_p(linkp, 0700) != 0);
        unlink(linkp);
        rmdir(target);
        rmdir(dir);
    }
#endif

    printf("  [PASS] v2.1 hardening (HTTP framing, BiDi, fail-closed cert, verify-before-save, creds_inspect, last_error)\n");
}

int main(void) {
    printf("Running libquaderno C11 test suite...\n");
    uint8_t *cert_der = NULL;
    size_t cert_len = 0;
    make_self_signed_cert_der(&cert_der, &cert_len);

    test_ipv6_and_utils();
    test_pairing_and_credentials(cert_der, cert_len);
    test_api_and_auth(cert_der, cert_len);
    test_hardening(cert_der, cert_len);
    test_audit_regressions(cert_der, cert_len);
    test_v2_contracts(cert_der, cert_len);
    test_v21_hardening(cert_der, cert_len);

    free(cert_der);
    printf("test_libquaderno: ALL PASSED\n");
    return 0;
}
