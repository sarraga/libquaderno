/*
 * credentials.c — Load and save QUADERNO pairing credentials (compatible with
 * the Python quaderno CLI's ~/.config/quaderno directory layout).
 */

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void q_creds_free(q_creds_t *c) {
    if (!c) return;
    free(c->client_id);
    free(c->private_key_pem);
    free(c->pinned_cert_der);
    free(c->serial);
    memset(c, 0, sizeof(*c));
}

static char *join_path(const char *dir, const char *file) {
    qbuf_t b;
    qbuf_init(&b);
    qbuf_append_fmt(&b, "%s/%s", dir, file);
    return b.data;
}

static char *read_trimmed_text(const char *path) {
    uint8_t *raw = NULL;
    size_t len = 0;
    if (q_read_file_all(path, &raw, &len) != 0) return NULL;
    while (len > 0 && (raw[len - 1] == '\n' || raw[len - 1] == '\r'
                       || raw[len - 1] == ' ' || raw[len - 1] == '\t'))
        len--;
    char *s = malloc(len + 1);
    if (s) {
        memcpy(s, raw, len);
        s[len] = '\0';
    }
    free(raw);
    return s;
}

int q_creds_exists(const char *dir) {
    if (!dir) return 0;
    char *p1 = join_path(dir, "deviceid.dat");
    char *p2 = join_path(dir, "privatekey.dat");
    uint8_t *b1 = NULL, *b2 = NULL;
    size_t l1 = 0, l2 = 0;
    int ok = (p1 && p2 && q_read_file_all(p1, &b1, &l1) == 0
              && q_read_file_all(p2, &b2, &l2) == 0 && l1 > 0 && l2 > 0);
    free(p1); free(p2); free(b1); free(b2);
    return ok;
}

quaderno_err_t q_creds_load(const char *dir, q_creds_t *out, quaderno_error_t *err) {
    memset(out, 0, sizeof(*out));
    if (!dir || !dir[0])
        return q_err_set(err, QUADERNO_ERR_AUTH, 0, NULL, "no credentials directory");

    char *id_p = join_path(dir, "deviceid.dat");
    char *key_p = join_path(dir, "privatekey.dat");
    char *cert_p = join_path(dir, "devicecert.bin");
    char *ser_p = join_path(dir, "serial.dat");

    out->client_id = id_p ? read_trimmed_text(id_p) : NULL;
    uint8_t *kraw = NULL;
    size_t klen = 0;
    if (key_p && q_read_file_all(key_p, &kraw, &klen) == 0 && klen > 0) {
        out->private_key_pem = malloc(klen + 1);
        if (out->private_key_pem) {
            memcpy(out->private_key_pem, kraw, klen);
            out->private_key_pem[klen] = '\0';
        }
    }
    free(kraw);

    uint8_t *craw = NULL;
    size_t clen = 0;
    if (cert_p && q_read_file_all(cert_p, &craw, &clen) == 0 && clen > 0) {
        if (q_cert_to_der(craw, clen, &out->pinned_cert_der, &out->pinned_cert_len) != 0) {
            out->pinned_cert_der = NULL;
            out->pinned_cert_len = 0;
        }
    }
    free(craw);

    out->serial = ser_p ? read_trimmed_text(ser_p) : NULL;
    free(id_p); free(key_p); free(cert_p); free(ser_p);

    if (!out->client_id || !out->client_id[0] || !out->private_key_pem) {
        q_creds_free(out);
        return q_err_set(err, QUADERNO_ERR_AUTH, 0, NULL,
                         "no pairing credentials found in %s", dir);
    }
    return QUADERNO_OK;
}

quaderno_err_t q_creds_save(const char *dir, const char *client_id,
                            const char *priv_pem, const char *pub_pem,
                            const uint8_t *cert_der, size_t cert_len,
                            const char *serial, quaderno_error_t *err) {
    if (q_mkdir_p(dir, 0700) != 0)
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "cannot create directory %s", dir);

    char *id_p = join_path(dir, "deviceid.dat");
    char *key_p = join_path(dir, "privatekey.dat");
    char *pub_p = join_path(dir, "publickey.dat");
    char *cert_p = join_path(dir, "devicecert.bin");
    char *ser_p = join_path(dir, "serial.dat");

    int rc = 0;
    if (id_p) rc |= q_write_file_secure(id_p, client_id, strlen(client_id), 0);
    if (key_p) rc |= q_write_file_secure(key_p, priv_pem, strlen(priv_pem), 1);
    if (pub_p && pub_pem) rc |= q_write_file_secure(pub_p, pub_pem, strlen(pub_pem), 0);
    if (cert_p && cert_der && cert_len > 0)
        rc |= q_write_file_secure(cert_p, cert_der, cert_len, 0);
    if (ser_p && serial && serial[0])
        rc |= q_write_file_secure(ser_p, serial, strlen(serial), 0);

    free(id_p); free(key_p); free(pub_p); free(cert_p); free(ser_p);
    if (rc != 0)
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "failed to write credentials to %s", dir);
    return QUADERNO_OK;
}
