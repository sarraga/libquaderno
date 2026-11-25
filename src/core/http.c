/*
 * http.c — Portable HTTP/1.1 client layered directly over quaderno_transport_t.
 *
 * Supports keep-alive reuse, single retry on stale drop, Content-Length,
 * Transfer-Encoding: chunked, streaming download callbacks, Set-Cookie capture,
 * firmware error_code decoding, and automatic 401 session re-authentication.
 */

#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void qhttp_resp_free(qhttp_resp_t *r) {
    if (!r) return;
    qbuf_free(&r->body);
    free(r->set_cookie);
    r->set_cookie = NULL;
    r->status = 0;
    r->will_close = 0;
}

static int ci_startswith(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static int ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;
    for (; *hay; ++hay) {
        size_t i = 0;
        while (i < nlen && hay[i] && tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nlen) return 1;
    }
    return 0;
}

static int send_all(quaderno_transport_t *t, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        quaderno_ssize_t n = t->send(t->ctx, p + sent, len - sent);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

/* Buffered reader over quaderno_transport_t */
typedef struct {
    quaderno_transport_t *t;
    uint8_t buf[8192];
    size_t  pos;
    size_t  len;
} qreader_t;

static quaderno_ssize_t qr_fill(qreader_t *r) {
    r->pos = 0;
    quaderno_ssize_t n = r->t->recv(r->t->ctx, r->buf, sizeof(r->buf));
    if (n <= 0) { r->len = 0; return n; }
    r->len = (size_t)n;
    return n;
}

static int qr_readline(qreader_t *r, qbuf_t *line) {
    line->len = 0;
    if (line->data) line->data[0] = '\0';
    while (1) {
        if (r->pos == r->len) {
            if (qr_fill(r) <= 0) return -1;
        }
        while (r->pos < r->len) {
            char c = (char)r->buf[r->pos++];
            if (c == '\n') {
                if (line->len > 0 && line->data[line->len - 1] == '\r') {
                    line->len--;
                    line->data[line->len] = '\0';
                }
                return 0;
            }
            if (qbuf_append(line, &c, 1) != 0) return -1;
            if (line->len > 65536) return -1;
        }
    }
}

static int qr_read_exact(qreader_t *r, size_t n, quaderno_write_cb cb, void *ud, qbuf_t *dst) {
    size_t rem = n;
    while (rem > 0) {
        if (r->pos == r->len) {
            if (qr_fill(r) <= 0) return -1;
        }
        size_t avail = r->len - r->pos;
        size_t take = avail < rem ? avail : rem;
        if (cb) {
            if (cb(r->buf + r->pos, take, ud) != take) return -1;
        } else if (dst) {
            if (qbuf_append(dst, r->buf + r->pos, take) != 0) return -1;
        }
        r->pos += take;
        rem -= take;
    }
    return 0;
}

static int read_http_response(quaderno_transport_t *t, quaderno_write_cb stream_cb,
                              void *stream_ud, qhttp_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    qbuf_init(&resp->body);

    qreader_t r;
    r.t = t; r.pos = 0; r.len = 0;

    qbuf_t line;
    qbuf_init(&line);
    if (qr_readline(&r, &line) != 0) { qbuf_free(&line); return -1; }

    /* Status line: HTTP/1.1 200 OK */
    const char *sp = strchr(line.data ? line.data : "", ' ');
    if (!sp) { qbuf_free(&line); return -1; }
    resp->status = atoi(sp + 1);

    int64_t content_len = -1;
    int chunked = 0;
    while (1) {
        if (qr_readline(&r, &line) != 0) { qbuf_free(&line); return -1; }
        if (line.len == 0) break;
        const char *hdr = line.data;
        if (ci_startswith(hdr, "Content-Length:")) {
            const char *v = hdr + 15;
            while (*v == ' ' || *v == '\t') v++;
            content_len = strtoll(v, NULL, 10);
        } else if (ci_startswith(hdr, "Transfer-Encoding:")) {
            if (ci_contains(hdr + 18, "chunked")) chunked = 1;
        } else if (ci_startswith(hdr, "Connection:")) {
            if (ci_contains(hdr + 11, "close")) resp->will_close = 1;
        } else if (ci_startswith(hdr, "Set-Cookie:")) {
            const char *v = hdr + 11;
            while (*v == ' ' || *v == '\t') v++;
            const char *semi = strchr(v, ';');
            size_t clen = semi ? (size_t)(semi - v) : strlen(v);
            free(resp->set_cookie);
            resp->set_cookie = malloc(clen + 1);
            if (resp->set_cookie) {
                memcpy(resp->set_cookie, v, clen);
                resp->set_cookie[clen] = '\0';
            }
        }
    }

    /* Stream only on 2xx responses; error bodies go into resp->body for JSON parsing */
    quaderno_write_cb cb = (resp->status >= 200 && resp->status < 300) ? stream_cb : NULL;
    qbuf_t *dst = cb ? NULL : &resp->body;

    int rc = 0;
    if (resp->status == 204 || resp->status == 304) {
        rc = 0;
    } else if (chunked) {
        while (1) {
            if (qr_readline(&r, &line) != 0) { rc = -1; break; }
            size_t csz = (size_t)strtoull(line.data ? line.data : "0", NULL, 16);
            if (csz == 0) {
                /* trailing CRLF / trailers */
                while (qr_readline(&r, &line) == 0 && line.len > 0) {}
                break;
            }
            if (qr_read_exact(&r, csz, cb, stream_ud, dst) != 0) { rc = -1; break; }
            if (qr_readline(&r, &line) != 0) { rc = -1; break; }
        }
    } else if (content_len >= 0) {
        rc = qr_read_exact(&r, (size_t)content_len, cb, stream_ud, dst);
    } else {
        /* Read until EOF */
        resp->will_close = 1;
        while (1) {
            if (r.pos < r.len) {
                size_t take = r.len - r.pos;
                if (cb) {
                    if (cb(r.buf + r.pos, take, stream_ud) != take) { rc = -1; break; }
                } else if (qbuf_append(dst, r.buf + r.pos, take) != 0) {
                    rc = -1; break;
                }
                r.pos = r.len;
            }
            quaderno_ssize_t n = qr_fill(&r);
            if (n == 0) break;
            if (n < 0) { rc = -1; break; }
        }
    }

    qbuf_free(&line);
    return rc;
}

static quaderno_err_t map_http_error(quaderno_error_t *err, const char *method,
                                     const char *path, int status, const qbuf_t *body) {
    char dcode[16] = { 0 };
    char dmsg[180] = { 0 };
    if (body && body->data && body->len > 0) {
        qjson_doc_t *j = qjson_parse(body->data, body->len);
        if (j) {
            const qjson_val_t *root = qjson_root(j);
            const char *c = qjson_str(root, "error_code");
            const char *m = qjson_str(root, "message");
            if (c) q_strlcpy(dcode, c, sizeof(dcode));
            if (m) q_strlcpy(dmsg, m, sizeof(dmsg));
            qjson_free(j);
        } else {
            size_t take = body->len < sizeof(dmsg) - 1 ? body->len : sizeof(dmsg) - 1;
            memcpy(dmsg, body->data, take);
            dmsg[take] = '\0';
        }
    }
    quaderno_err_t code = QUADERNO_ERR_HTTP;
    if (status == 404) code = QUADERNO_ERR_NOT_FOUND;
    else if (status == 401 || status == 403) code = QUADERNO_ERR_AUTH;
    else if (status == 423) code = QUADERNO_ERR_LOCKED;
    else if (status == 507) code = QUADERNO_ERR_STORAGE_FULL;

    return q_err_set(err, code, status, dcode, "%s %s -> HTTP %d: %s%s%s",
                     method, path, status, dcode, dcode[0] ? " " : "", dmsg);
}

static int build_request_headers(qbuf_t *req, const char *method, const char *path,
                                 uint16_t port, const char *cookie,
                                 const char *content_type, size_t body_len,
                                 const char *extra_headers) {
    qbuf_init(req);
    if (qbuf_append_fmt(req, "%s %s HTTP/1.1\r\n"
                             "Host: digitalpaper.local:%u\r\n"
                             "Accept: application/json\r\n",
                        method, path, (unsigned)port) != 0)
        return -1;
    if (cookie && cookie[0]) {
        if (qbuf_append_fmt(req, "Cookie: %s\r\n", cookie) != 0) return -1;
    }
    if (content_type && content_type[0]) {
        if (qbuf_append_fmt(req, "Content-Type: %s\r\n", content_type) != 0) return -1;
    }
    if (body_len > 0 || (content_type && content_type[0])) {
        if (qbuf_append_fmt(req, "Content-Length: %zu\r\n", body_len) != 0) return -1;
    }
    if (extra_headers && extra_headers[0]) {
        if (qbuf_append_str(req, extra_headers) != 0) return -1;
    }
    return qbuf_append_str(req, "\r\n");
}

quaderno_err_t qhttp_call(quaderno_t *dev, const char *method, const char *path,
                          const char *content_type, const void *body, size_t body_len,
                          const char *extra_headers,
                          quaderno_write_cb stream_cb, void *stream_ud,
                          qhttp_resp_t *resp_out, int allow_reauth) {
    q_err_clear(&dev->last_error);
    qbuf_t hdrs;
    if (build_request_headers(&hdrs, method, path, QUADERNO_HTTPS_PORT,
                              dev->cookie, content_type, body_len, extra_headers) != 0) {
        qbuf_free(&hdrs);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    int attempt_ok = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        int reused = dev->connected;
        if (!dev->connected) {
            int rc = dev->transport->connect(dev->transport->ctx, dev->addr, QUADERNO_HTTPS_PORT,
                                             1, dev->pinned_cert_der, dev->pinned_cert_len,
                                             dev->timeout_ms);
            if (rc == -2) {
                qbuf_free(&hdrs);
                return q_err_set(&dev->last_error, QUADERNO_ERR_CERT, 0, NULL,
                                 "device TLS certificate does not match pinned certificate");
            }
            if (rc != 0) {
                qbuf_free(&hdrs);
                return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                                 "failed to connect to %s:%u", dev->addr, QUADERNO_HTTPS_PORT);
            }
            dev->connected = 1;
        }
        int io_err = send_all(dev->transport, hdrs.data, hdrs.len);
        if (io_err == 0 && body && body_len > 0)
            io_err = send_all(dev->transport, body, body_len);
        if (io_err == 0)
            io_err = read_http_response(dev->transport, stream_cb, stream_ud, resp_out);
        if (io_err == 0) {
            attempt_ok = 1;
            break;
        }
        qhttp_resp_free(resp_out);
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;
        if (!reused) break; /* fresh connection dropped: do not retry */
    }
    qbuf_free(&hdrs);

    if (!attempt_ok) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "%s %s: lost contact with device", method, path);
    }

    if (resp_out->set_cookie) {
        free(dev->cookie);
        dev->cookie = resp_out->set_cookie;
        resp_out->set_cookie = NULL;
    }
    if (resp_out->will_close) {
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;
    }

    /* Automatic single re-authentication on 30-min session expiry (HTTP 401) */
    if (resp_out->status == 401 && allow_reauth && dev->private_key_pem && dev->cookie
        && strncmp(path, "/auth", 5) != 0) {
        qhttp_resp_free(resp_out);
        quaderno_err_t aerr = quaderno_authenticate(dev);
        if (aerr != QUADERNO_OK) return aerr;
        return qhttp_call(dev, method, path, content_type, body, body_len,
                          extra_headers, stream_cb, stream_ud, resp_out, 0);
    }

    if (resp_out->status < 200 || resp_out->status >= 300) {
        quaderno_err_t rc = map_http_error(&dev->last_error, method, path,
                                           resp_out->status, &resp_out->body);
        qhttp_resp_free(resp_out);
        return rc;
    }
    return QUADERNO_OK;
}

quaderno_err_t qhttp_reg_call(quaderno_transport_t *transport, const char *addr,
                              int timeout_ms, const char *method, const char *path,
                              const char *json_body, qhttp_resp_t *resp_out,
                              quaderno_error_t *err) {
    q_err_clear(err);
    quaderno_transport_t *t = transport ? transport : quaderno_transport_openssl_new();
    if (!t) return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    size_t blen = json_body ? strlen(json_body) : 0;
    qbuf_t hdrs;
    if (build_request_headers(&hdrs, method, path, QUADERNO_HTTP_PORT, NULL,
                              json_body ? "application/json" : NULL, blen,
                              "Connection: close\r\n") != 0) {
        qbuf_free(&hdrs);
        if (!transport) t->destroy(t->ctx);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    int rc = t->connect(t->ctx, addr, QUADERNO_HTTP_PORT, 0, NULL, 0,
                        timeout_ms > 0 ? timeout_ms : 150000);
    if (rc != 0) {
        qbuf_free(&hdrs);
        if (!transport) t->destroy(t->ctx);
        return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "pairing: failed to connect to %s:%u", addr, QUADERNO_HTTP_PORT);
    }

    int io_err = send_all(t, hdrs.data, hdrs.len);
    if (io_err == 0 && blen > 0) io_err = send_all(t, json_body, blen);
    if (io_err == 0) io_err = read_http_response(t, NULL, NULL, resp_out);
    t->close(t->ctx);
    qbuf_free(&hdrs);
    if (!transport) t->destroy(t->ctx);

    if (io_err != 0) {
        qhttp_resp_free(resp_out);
        return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "pairing: lost contact during %s %s", method, path);
    }
    return QUADERNO_OK;
}
