/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * crypto.c — OpenSSL 3 cryptography for QUADERNO login, pairing, and cert pinning.
 *
 * Uses EVP / BN APIs exclusively (zero deprecated RSA_* or DH_* calls).
 */

#include "internal.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RFC 3526 Group 14 (2048-bit MODP), generator 2 */
static const char DH_P_HEX[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

int q_crypto_rand_bytes(uint8_t *buf, size_t n) {
    if ((!buf && n > 0) || n > (size_t)INT_MAX) return -1;
    if (n == 0) return 0;
    return RAND_bytes(buf, (int)n) == 1 ? 0 : -1;
}

int q_crypto_uuid4(char out[37]) {
    uint8_t b[16];
    if (RAND_bytes(b, 16) != 1) return -1;
    b[6] = (uint8_t)((b[6] & 0x0Fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u);
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return 0;
}

char *q_base64_encode(const uint8_t *data, size_t len) {
    if (len == 0) {
        char *empty = calloc(1, 1);
        return empty;
    }
    if (!data || len > ((size_t)INT_MAX / 4u) * 3u) return NULL;
    size_t out_cap = ((len + 2u) / 3u) * 4u + 1u;
    char *out = malloc(out_cap);
    if (!out) return NULL;
    int n = EVP_EncodeBlock((unsigned char *)out, data, (int)len);
    if (n < 0) { free(out); return NULL; }
    out[n] = '\0';
    return out;
}

int q_base64_decode(const char *b64, uint8_t **out, size_t *out_len) {
    if (!b64 || !out || !out_len) return -1;
    /* Strip whitespace before decoding */
    size_t slen = strlen(b64);
    if (slen > (size_t)INT_MAX) return -1;
    char *clean = malloc(slen + 1);
    if (!clean) return -1;
    size_t clen = 0;
    for (size_t i = 0; i < slen; ++i) {
        if (b64[i] != '\r' && b64[i] != '\n' && b64[i] != ' ' && b64[i] != '\t')
            clean[clen++] = b64[i];
    }
    clean[clen] = '\0';
    if (clen == 0) {
        free(clean);
        *out = calloc(1, 1);
        *out_len = 0;
        return *out ? 0 : -1;
    }
    if (clen % 4 != 0 || clen > (size_t)INT_MAX) { free(clean); return -1; }
    size_t pad = 0;
    if (clean[clen - 1] == '=') pad++;
    if (clen >= 2 && clean[clen - 2] == '=') pad++;
    for (size_t i = 0; i < clen - pad; ++i) {
        unsigned char c = (unsigned char)clean[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (!ok) { free(clean); return -1; }
    }
    uint8_t *buf = malloc((clen / 4) * 3 + 1);
    if (!buf) { free(clean); return -1; }
    int n = EVP_DecodeBlock(buf, (const unsigned char *)clean, (int)clen);
    free(clean);
    if (n < 0 || (size_t)n < pad) { free(buf); return -1; }
    *out = buf;
    *out_len = (size_t)n - pad;
    return 0;
}

static EVP_PKEY *generate_rsa_2048(void) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!kctx) return NULL;
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0
        || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

int q_crypto_generate_keypair(char **priv_pem_out, char **pub_pem_out) {
    EVP_PKEY *pkey = generate_rsa_2048();
    if (!pkey) return -1;

    /* Private key PEM */
    BIO *pbio = BIO_new(BIO_s_mem());
    if (!pbio || PEM_write_bio_PrivateKey(pbio, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        if (pbio) {
            char *tmp_p = NULL;
            long tmp_l = BIO_get_mem_data(pbio, &tmp_p);
            if (tmp_p && tmp_l > 0) OPENSSL_cleanse(tmp_p, (size_t)tmp_l);
            BIO_free(pbio);
        }
        EVP_PKEY_free(pkey);
        return -1;
    }
    char *pdata = NULL;
    long plen = BIO_get_mem_data(pbio, &pdata);
    if (plen <= 0 || !pdata) { BIO_free(pbio); EVP_PKEY_free(pkey); return -1; }
    char *priv_pem = malloc((size_t)plen + 1);
    if (!priv_pem) {
        OPENSSL_cleanse(pdata, (size_t)plen);
        BIO_free(pbio);
        EVP_PKEY_free(pkey);
        return -1;
    }
    memcpy(priv_pem, pdata, (size_t)plen);
    priv_pem[plen] = '\0';
    OPENSSL_cleanse(pdata, (size_t)plen);
    BIO_free(pbio);

    /* Public key: X.509 SPKI DER wrapped in "RSA PUBLIC KEY" PEM label */
    unsigned char *spki = NULL;
    int spki_len = i2d_PUBKEY(pkey, &spki);
    EVP_PKEY_free(pkey);
    if (spki_len <= 0 || !spki) { q_free_secret_str(priv_pem); return -1; }

    char *b64 = q_base64_encode(spki, (size_t)spki_len);
    OPENSSL_free(spki);
    if (!b64) { q_free_secret_str(priv_pem); return -1; }

    qbuf_t pub;
    qbuf_init(&pub);
    int rc = qbuf_append_str(&pub, "-----BEGIN RSA PUBLIC KEY-----\n");
    size_t blen = strlen(b64);
    for (size_t i = 0; rc == 0 && i < blen; i += 64) {
        size_t chunk = (blen - i < 64) ? (blen - i) : 64;
        rc = qbuf_append(&pub, b64 + i, chunk);
        if (rc == 0) rc = qbuf_append(&pub, "\n", 1);
    }
    if (rc == 0) rc = qbuf_append_str(&pub, "-----END RSA PUBLIC KEY-----\n");
    free(b64);
    if (rc != 0) { q_free_secret_str(priv_pem); qbuf_free(&pub); return -1; }

    *priv_pem_out = priv_pem;
    *pub_pem_out = pub.data;
    return 0;
}

int q_crypto_rsa_sign_sha256(const char *priv_pem, const uint8_t *data, size_t data_len,
                             uint8_t **sig_out, size_t *sig_len_out) {
    BIO *bio = BIO_new_mem_buf(priv_pem, -1);
    if (!bio) return -1;
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return -1;

    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t sig_len = 0;
    uint8_t *sig = NULL;
    int ok = 0;
    if (mctx
        && EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) == 1
        && EVP_DigestSignUpdate(mctx, data, data_len) == 1
        && EVP_DigestSignFinal(mctx, NULL, &sig_len) == 1) {
        sig = malloc(sig_len);
        if (sig && EVP_DigestSignFinal(mctx, sig, &sig_len) == 1) ok = 1;
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (!ok) { free(sig); return -1; }
    *sig_out = sig;
    *sig_len_out = sig_len;
    return 0;
}

int q_crypto_dh_exchange(const uint8_t *peer_yb, size_t peer_len,
                         uint8_t ya_out[257], uint8_t zz_out[256]) {
    if (!peer_yb || peer_len == 0 || peer_len > 512) return -1;
    BIGNUM *p = NULL, *g = BN_new(), *yb = BN_bin2bn(peer_yb, (int)peer_len, NULL);
    BIGNUM *x = BN_new(), *ya = BN_new(), *zz = BN_new(), *p_minus_1 = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    int rc = -1;

    if (!g || !yb || !x || !ya || !zz || !p_minus_1 || !ctx) goto cleanup;
    if (BN_hex2bn(&p, DH_P_HEX) == 0 || BN_set_word(g, 2) != 1) goto cleanup;
    if (BN_copy(p_minus_1, p) == NULL || BN_sub_word(p_minus_1, 1) != 1) goto cleanup;

    /* Validate 1 < yb < p - 1 */
    if (BN_cmp(yb, BN_value_one()) <= 0 || BN_cmp(yb, p_minus_1) >= 0) goto cleanup;

    BN_set_flags(x, BN_FLG_CONSTTIME);
    for (int tries = 0; tries < 64; ++tries) {
        if (BN_rand(x, 2048, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) != 1) goto cleanup;
        BN_set_flags(x, BN_FLG_CONSTTIME);
        if (BN_mod_exp(ya, g, x, p, ctx) != 1) goto cleanup;
        if (BN_mod_exp(zz, yb, x, p, ctx) != 1) goto cleanup;
        if (BN_num_bits(ya) > 2040 && BN_num_bits(zz) > 2040) {
            ya_out[0] = 0x00;
            if (BN_bn2binpad(ya, ya_out + 1, 256) == 256
                && BN_bn2binpad(zz, zz_out, 256) == 256) {
                rc = 0;
                break;
            }
        }
    }

cleanup:
    BN_free(p); BN_free(g); BN_free(yb); BN_clear_free(x);
    BN_free(ya); BN_clear_free(zz); BN_free(p_minus_1); BN_CTX_free(ctx);
    return rc;
}

int q_crypto_pbkdf2_sha256(const uint8_t *pass, size_t pass_len,
                           const uint8_t *salt, size_t salt_len,
                           int iterations, uint8_t *out, size_t out_len) {
    if (pass_len > (size_t)INT_MAX || salt_len > (size_t)INT_MAX || out_len > (size_t)INT_MAX)
        return -1;
    return PKCS5_PBKDF2_HMAC((const char *)pass, (int)pass_len,
                             salt, (int)salt_len, iterations,
                             EVP_sha256(), (int)out_len, out) == 1 ? 0 : -1;
}

int q_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len, uint8_t out[32]) {
    if (key_len > (size_t)INT_MAX) return -1;
    unsigned int out_len = 32;
    return HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out, &out_len) ? 0 : -1;
}

int q_crypto_memeq(const void *a, const void *b, size_t n) {
    return CRYPTO_memcmp(a, b, n) == 0 ? 1 : 0;
}

void q_cleanse(void *ptr, size_t n) {
    if (ptr && n > 0) OPENSSL_cleanse(ptr, n);
}

void q_free_secret_str(char *s) {
    if (!s) return;
    OPENSSL_cleanse(s, strlen(s));
    free(s);
}

void q_free_secret_buf(void *p, size_t n) {
    if (!p) return;
    if (n > 0) OPENSSL_cleanse(p, n);
    free(p);
}

int q_crypto_wrap(const uint8_t *plain, size_t plain_len,
                  const uint8_t auth_key[32], const uint8_t kw_key[16],
                  uint8_t **out, size_t *out_len) {
    if ((plain_len > 0 && !plain) || plain_len > (size_t)INT_MAX - 64u) return -1;
    uint8_t tag[32], iv[16];
    if (q_crypto_hmac_sha256(auth_key, 32, plain, plain_len, tag) != 0) return -1;
    if (q_crypto_rand_bytes(iv, 16) != 0) {
        OPENSSL_cleanse(tag, sizeof(tag));
        return -1;
    }

    size_t tagged_len = plain_len + 8u;
    uint8_t *tagged = malloc(tagged_len);
    uint8_t *ct = malloc(tagged_len + 32u); /* cipher + padding + 16-byte IV */
    if (!tagged || !ct) {
        OPENSSL_cleanse(tag, sizeof(tag));
        free(tagged);
        free(ct);
        return -1;
    }
    if (plain_len > 0) memcpy(tagged, plain, plain_len);
    memcpy(tagged + plain_len, tag, 8);
    OPENSSL_cleanse(tag, sizeof(tag));

    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0, ok = 0;
    if (cctx
        && EVP_EncryptInit_ex(cctx, EVP_aes_128_cbc(), NULL, kw_key, iv) == 1
        && EVP_EncryptUpdate(cctx, ct, &len1, tagged, (int)tagged_len) == 1
        && EVP_EncryptFinal_ex(cctx, ct + len1, &len2) == 1) {
        memcpy(ct + len1 + len2, iv, 16);
        *out = ct;
        *out_len = (size_t)(len1 + len2 + 16);
        ok = 1;
    }
    EVP_CIPHER_CTX_free(cctx);
    OPENSSL_cleanse(tagged, tagged_len);
    free(tagged);
    if (!ok) { free(ct); return -1; }
    return 0;
}

int q_crypto_unwrap(const uint8_t *wrapped, size_t wrapped_len,
                    const uint8_t auth_key[32], const uint8_t kw_key[16],
                    uint8_t **plain_out, size_t *plain_len_out) {
    if (!wrapped || wrapped_len < 32 || wrapped_len > (size_t)INT_MAX
        || (wrapped_len - 16) % 16 != 0) {
        return -1;
    }
    size_t ct_len = wrapped_len - 16;
    const uint8_t *iv = wrapped + ct_len;

    uint8_t *pt = malloc(ct_len + 16);
    if (!pt) return -1;
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    int len1 = 0, len2 = 0, ok = 0;
    if (cctx
        && EVP_DecryptInit_ex(cctx, EVP_aes_128_cbc(), NULL, kw_key, iv) == 1
        && EVP_DecryptUpdate(cctx, pt, &len1, wrapped, (int)ct_len) == 1
        && EVP_DecryptFinal_ex(cctx, pt + len1, &len2) == 1) {
        size_t total = (size_t)(len1 + len2);
        if (total >= 8) {
            size_t body_len = total - 8;
            uint8_t want_tag[32];
            if (q_crypto_hmac_sha256(auth_key, 32, pt, body_len, want_tag) == 0
                && q_crypto_memeq(pt + body_len, want_tag, 8)) {
                OPENSSL_cleanse(pt + body_len, (ct_len + 16) - body_len);
                *plain_out = pt;
                *plain_len_out = body_len;
                ok = 1;
            }
            OPENSSL_cleanse(want_tag, sizeof(want_tag));
        }
    }
    EVP_CIPHER_CTX_free(cctx);
    if (!ok) {
        OPENSSL_cleanse(pt, ct_len + 16);
        free(pt);
        return -1;
    }
    return 0;
}

int q_cert_to_der(const uint8_t *in, size_t in_len, uint8_t **der_out, size_t *der_len_out) {
    if (!in || in_len == 0 || in_len > (size_t)INT_MAX) return -1;
    X509 *x = NULL;
    if (in_len >= 10 && memcmp(in, "-----BEGIN", 10) == 0) {
        BIO *bio = BIO_new_mem_buf(in, (int)in_len);
        if (bio) {
            x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
            BIO_free(bio);
        }
    } else if (in[0] == 0x30) {
        const unsigned char *p = in;
        x = d2i_X509(NULL, &p, (long)in_len);
        if (x && p != in + in_len) {
            X509_free(x);
            x = NULL;
        }
    }
    if (!x) return -1;
    unsigned char *der = NULL;
    int der_len = i2d_X509(x, &der);
    X509_free(x);
    if (der_len <= 0 || !der) return -1;
    uint8_t *copy = malloc((size_t)der_len);
    if (!copy) { OPENSSL_free(der); return -1; }
    memcpy(copy, der, (size_t)der_len);
    OPENSSL_free(der);
    *der_out = copy;
    *der_len_out = (size_t)der_len;
    return 0;
}
