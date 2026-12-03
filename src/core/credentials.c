/* SPDX-License-Identifier: GPL-3.0-or-later */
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
    q_free_secret_str(c->private_key_pem);
    free(c->pinned_cert_der);
    free(c->serial);
    memset(c, 0, sizeof(*c));
}

static char *join_path(const char *dir, const char *file) {
    qbuf_t b;
    qbuf_init(&b);
    qbuf_append_fmt(&b, "%s/%s", dir, file);
    if (!qbuf_ok(&b)) {
        qbuf_free(&b);
        return NULL;
    }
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
    free(p1); free(p2); free(b1); q_free_secret_buf(b2, l2);
    return ok;
}

quaderno_err_t q_creds_load(const char *dir, q_creds_t *out, quaderno_error_t *err) {
    memset(out, 0, sizeof(*out));
    if (!dir || !dir[0])
        return q_err_set(err, QUADERNO_ERR_NOT_PAIRED, 0, NULL, "no credentials directory");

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
    q_free_secret_buf(kraw, klen);

    /* If devicecert.bin exists on disk, it MUST parse as a valid X.509 certificate */
    int cert_corrupt = 0;
    uint8_t *craw = NULL;
    size_t clen = 0;
    if (cert_p && q_read_file_all(cert_p, &craw, &clen) == 0) {
        if (clen == 0 || q_cert_to_der(craw, clen, &out->pinned_cert_der, &out->pinned_cert_len) != 0) {
            cert_corrupt = 1;
        }
    }
    free(craw);

    out->serial = ser_p ? read_trimmed_text(ser_p) : NULL;
    free(id_p); free(key_p); free(cert_p); free(ser_p);

    if (cert_corrupt) {
        q_creds_free(out);
        return q_err_set(err, QUADERNO_ERR_CERT, 0, NULL,
                         "%s/devicecert.bin is not a valid X.509 certificate", dir);
    }
    if (!out->client_id || !out->client_id[0] || !out->private_key_pem) {
        q_creds_free(out);
        return q_err_set(err, QUADERNO_ERR_NOT_PAIRED, 0, NULL,
                         "no pairing credentials found in %s", dir);
    }
    return QUADERNO_OK;
}

quaderno_err_t q_creds_save(const char *dir, const char *client_id,
                            const char *priv_pem, const char *pub_pem,
                            const uint8_t *cert_der, size_t cert_len,
                            const char *serial, quaderno_error_t *err) {
    if (!dir || !client_id || !priv_pem)
        return q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL, "invalid credential save arguments");
    if (q_mkdir_p(dir, 0700) != 0)
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "cannot create directory %s", dir);

    char *id_p = join_path(dir, "deviceid.dat");
    char *key_p = join_path(dir, "privatekey.dat");
    char *pub_p = join_path(dir, "publickey.dat");
    char *cert_p = join_path(dir, "devicecert.bin");
    char *ser_p = join_path(dir, "serial.dat");
    if (!id_p || !key_p || !pub_p || !cert_p || !ser_p) {
        free(id_p); free(key_p); free(pub_p); free(cert_p); free(ser_p);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    int rc = 0;
    rc |= q_write_file_secure(key_p, priv_pem, strlen(priv_pem), 1);
    if (pub_pem) rc |= q_write_file_secure(pub_p, pub_pem, strlen(pub_pem), 0);
    {
        uint8_t *valid_der = NULL;
        size_t valid_len = 0;
        if (cert_der && cert_len > 0 && q_cert_to_der(cert_der, cert_len, &valid_der, &valid_len) == 0) {
            rc |= q_write_file_secure(cert_p, valid_der, valid_len, 0);
            free(valid_der);
        } else {
            /* Never keep a pin from an earlier pairing */
            remove(cert_p);
        }
    }
    if (serial && serial[0]) {
        qbuf_t sb;
        qbuf_init(&sb);
        if (qbuf_append_fmt(&sb, "%s\n", serial) == 0 && qbuf_ok(&sb))
            rc |= q_write_file_secure(ser_p, sb.data, sb.len, 0);
        else
            rc = -1;
        qbuf_free(&sb);
    }
    {
        qbuf_t ib;
        qbuf_init(&ib);
        if (qbuf_append_fmt(&ib, "%s\n", client_id) == 0 && qbuf_ok(&ib))
            rc |= q_write_file_secure(id_p, ib.data, ib.len, 0);
        else
            rc = -1;
        qbuf_free(&ib);
    }

    free(id_p); free(key_p); free(pub_p); free(cert_p); free(ser_p);
    if (rc != 0)
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL, "failed to write credentials to %s", dir);
    return QUADERNO_OK;
}

int q_creds_load_wifi_addr(const char *dir, char *out, size_t out_cap) {
    if (!dir || !dir[0] || !out || out_cap == 0) return -1;
    out[0] = '\0';
    char *p = join_path(dir, "wifi_addr.dat");
    if (!p) return -1;
    char *addr = read_trimmed_text(p);
    free(p);
    if (!addr) return -1;
    int ok = quaderno_is_wifi_addr(addr) ? 0 : -1;
    if (ok == 0) q_strlcpy(out, addr, out_cap);
    free(addr);
    return ok;
}

void q_creds_save_wifi_addr(const char *dir, const char *addr) {
    if (!dir || !dir[0] || !addr || !quaderno_is_wifi_addr(addr)) return;
    char *p = join_path(dir, "wifi_addr.dat");
    if (!p) return;
    qbuf_t b;
    qbuf_init(&b);
    /* Strip brackets if present */
    size_t n = strlen(addr);
    if (n >= 2 && addr[0] == '[' && addr[n - 1] == ']') {
        qbuf_append(&b, addr + 1, n - 2);
        qbuf_append(&b, "\n", 1);
    } else {
        qbuf_append_fmt(&b, "%s\n", addr);
    }
    if (qbuf_ok(&b)) (void)q_write_file_secure(p, b.data, b.len, 0);
    qbuf_free(&b);
    free(p);
}

void q_creds_clear_wifi_addr(const char *dir) {
    if (!dir || !dir[0]) return;
    char *p = join_path(dir, "wifi_addr.dat");
    if (!p) return;
    remove(p);
    free(p);
}

void quaderno_creds_info_free(quaderno_creds_info_t *info) {
    if (!info) return;
    free(info->pinned_cert_der);
    memset(info, 0, sizeof(*info));
}

quaderno_err_t quaderno_creds_inspect(const char *config_dir, quaderno_creds_info_t *out,
                                      quaderno_error_t *err) {
    q_err_clear(err);
    if (!out)
        return q_err_set(err, QUADERNO_ERR_INVALID_ARG, 0, NULL, "out must not be NULL");
    memset(out, 0, sizeof(*out));

    char *def_dir = NULL;
    const char *dir = (config_dir && config_dir[0])
                    ? config_dir
                    : (def_dir = quaderno_default_config_dir());
    if (!dir || !dir[0]) {
        free(def_dir);
        return QUADERNO_OK;
    }

    out->has_credentials = q_creds_exists(dir);

    char *ser_p = join_path(dir, "serial.dat");
    if (ser_p) {
        char *ser = read_trimmed_text(ser_p);
        if (ser) {
            q_strlcpy(out->serial, ser, sizeof(out->serial));
            free(ser);
        }
        free(ser_p);
    }

    (void)q_creds_load_wifi_addr(dir, out->wifi_addr, sizeof(out->wifi_addr));

    char *cert_p = join_path(dir, "devicecert.bin");
    if (!cert_p) {
        free(def_dir);
        quaderno_creds_info_free(out);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    uint8_t *craw = NULL;
    size_t clen = 0;
    if (q_read_file_all(cert_p, &craw, &clen) == 0) {
        if (clen == 0
            || q_cert_to_der(craw, clen, &out->pinned_cert_der, &out->pinned_cert_len) != 0) {
            free(craw);
            free(cert_p);
            quaderno_creds_info_free(out);
            quaderno_err_t rc = q_err_set(err, QUADERNO_ERR_CERT, 0, NULL,
                                          "%s/devicecert.bin is not a valid X.509 certificate", dir);
            free(def_dir);
            return rc;
        }
        out->has_pinned_cert = 1;
        free(craw);
    }
    free(cert_p);
    free(def_dir);
    return QUADERNO_OK;
}
