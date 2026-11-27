/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * http.c — Portable HTTP/1.1 client layered directly over quaderno_transport_t.
 *
 * Supports keep-alive reuse, single retry on stale drop, Content-Length,
 * Transfer-Encoding: chunked, streaming download callbacks, Set-Cookie capture,
 * firmware error_code decoding, and automatic 401 session re-authentication.
 */

#include "internal.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QHTTP_MAX_JSON_BYTES (32u * 1024u * 1024u)
#define QHTTP_MAX_ERR_BYTES  65536u
#define QHTTP_MAX_REG_BYTES  (1024u * 1024u)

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

static int has_crlf(const char *s) {
    if (!s) return 0;
    for (; *s; ++s) {
        if (*s == '\r' || *s == '\n') return 1;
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

static int parse_content_length(const char *v, int64_t *out) {
    while (*v == ' ' || *v == '\t') v++;
    if (!isdigit((unsigned char)*v)) return -1;
    char *end = NULL;
    errno = 0;
    long long val = strtoll(v, &end, 10);
    if (errno != 0 || end == v || val < 0) return -1;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') return -1;
    *out = (int64_t)val;
    return 0;
}

static int parse_chunk_size(const char *s, size_t *out) {
    if (!s || !isxdigit((unsigned char)*s)) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 16);
    if (errno != 0 || end == s) return -1;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0' && *end != ';') return -1;
    if (val > (unsigned long long)SIZE_MAX) return -1;
    *out = (size_t)val;
    return 0;
}

static char *parse_set_cookie_value(const char *hdr_val) {
    while (*hdr_val == ' ' || *hdr_val == '\t') hdr_val++;
    const char *semi = strchr(hdr_val, ';');
    size_t clen = semi ? (size_t)(semi - hdr_val) : strlen(hdr_val);
    for (size_t i = 0; i < clen; ++i) {
        if (hdr_val[i] == '\r' || hdr_val[i] == '\n') return NULL;
    }
    char *out = malloc(clen + 1);
    if (!out) return NULL;
    memcpy(out, hdr_val, clen);
    out[clen] = '\0';
    return out;
}

typedef struct {
    int64_t content_len;
    int     chunked;
} qhttp_framing_t;

static int read_http_headers(qreader_t *r, qhttp_resp_t *resp, qhttp_framing_t *framing) {
    framing->content_len = -1;
    framing->chunked = 0;

    qbuf_t line;
    qbuf_init(&line);
    if (qr_readline(r, &line) != 0) { qbuf_free(&line); return -1; }

    /* Status line: HTTP/1.1 200 OK */
    const char *sp = strchr(line.data ? line.data : "", ' ');
    if (!sp) { qbuf_free(&line); return -1; }
    resp->status = atoi(sp + 1);

    while (1) {
        if (qr_readline(r, &line) != 0) { qbuf_free(&line); return -1; }
        if (line.len == 0) break;
        const char *hdr = line.data;
        if (ci_startswith(hdr, "Content-Length:")) {
            int64_t parsed = -1;
            if (parse_content_length(hdr + 15, &parsed) != 0) {
                qbuf_free(&line);
                return -2;
            }
            framing->content_len = parsed;
        } else if (ci_startswith(hdr, "Transfer-Encoding:")) {
            if (ci_contains(hdr + 18, "chunked")) framing->chunked = 1;
        } else if (ci_startswith(hdr, "Connection:")) {
            if (ci_contains(hdr + 11, "close")) resp->will_close = 1;
        } else if (ci_startswith(hdr, "Set-Cookie:")) {
            char *cookie = parse_set_cookie_value(hdr + 11);
            if (cookie) {
                free(resp->set_cookie);
                resp->set_cookie = cookie;
            }
        }
    }
    qbuf_free(&line);
    return 0;
}

static int deliver_body_bytes(const uint8_t *data, size_t n, quaderno_write_cb cb,
                              void *ud, qbuf_t *dst, size_t max_bytes) {
    if (cb) return cb(data, n, ud) == n ? 0 : -1;
    if (!dst) return 0;
    if (max_bytes > 0 && (n > max_bytes || dst->len > max_bytes - n)) return -2;
    return qbuf_append(dst, data, n) == 0 ? 0 : -1;
}

static int qr_read_exact(qreader_t *r, size_t n, quaderno_write_cb cb, void *ud,
                         qbuf_t *dst, size_t max_bytes) {
    if (!cb && dst && max_bytes > 0 && (n > max_bytes || dst->len > max_bytes - n))
        return -2;
    size_t rem = n;
    while (rem > 0) {
        if (r->pos == r->len && qr_fill(r) <= 0) return -1;
        size_t avail = r->len - r->pos;
        size_t take = avail < rem ? avail : rem;
        int rc = deliver_body_bytes(r->buf + r->pos, take, cb, ud, dst, max_bytes);
        if (rc != 0) return rc;
        r->pos += take;
        rem -= take;
    }
    return 0;
}

static int read_chunked_body(qreader_t *r, quaderno_write_cb cb, void *ud,
                             qbuf_t *dst, size_t max_bytes) {
    qbuf_t line;
    qbuf_init(&line);
    int rc = 0;
    while (1) {
        if (qr_readline(r, &line) != 0) { rc = -1; break; }
        size_t csz = 0;
        if (parse_chunk_size(line.data, &csz) != 0) { rc = -2; break; }
        if (csz == 0) {
            while (qr_readline(r, &line) == 0 && line.len > 0) {}
            break;
        }
        rc = qr_read_exact(r, csz, cb, ud, dst, max_bytes);
        if (rc != 0) break;
        if (qr_readline(r, &line) != 0) { rc = -1; break; }
    }
    qbuf_free(&line);
    return rc;
}

static int read_eof_body(qreader_t *r, quaderno_write_cb cb, void *ud,
                         qbuf_t *dst, size_t max_bytes) {
    while (1) {
        if (r->pos < r->len) {
            size_t take = r->len - r->pos;
            int rc = deliver_body_bytes(r->buf + r->pos, take, cb, ud, dst, max_bytes);
            if (rc != 0) return rc;
            r->pos = r->len;
        }
        quaderno_ssize_t n = qr_fill(r);
        if (n == 0) return 0;
        if (n < 0) return -1;
    }
}

/**
 * Parse a complete HTTP/1.1 response from transport `t` into `resp` (or stream 2xx
 * payload chunks into `stream_cb`).
 *
 * @param t              Active connected transport.
 * @param stream_cb      Optional write sink used only for 2xx responses (NULL buffers in resp->body).
 * @param stream_ud      Opaque context forwarded to stream_cb.
 * @param max_body_bytes Hard cap on buffered 2xx body bytes (0 = uncapped; errors capped at 64 KiB).
 * @param resp           [out] Populated response status, cookie, will_close flag, and buffered body.
 * @return  0 on success,
 *         -1 on transport I/O error, EOF mid-response, or write-callback abort,
 *         -2 on protocol/framing violation (invalid Content-Length/chunk size or cap exceeded).
 */
static int read_http_response(quaderno_transport_t *t, quaderno_write_cb stream_cb,
                              void *stream_ud, size_t max_body_bytes, qhttp_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    qbuf_init(&resp->body);

    qreader_t r;
    r.t = t; r.pos = 0; r.len = 0;

    qhttp_framing_t framing;
    int rc = read_http_headers(&r, resp, &framing);
    if (rc != 0) return rc;

    /* Stream only on 2xx responses; error bodies go into resp->body (capped at 64 KiB) */
    int is_2xx = (resp->status >= 200 && resp->status < 300);
    quaderno_write_cb cb = is_2xx ? stream_cb : NULL;
    qbuf_t *dst = cb ? NULL : &resp->body;
    size_t body_cap = is_2xx ? max_body_bytes : QHTTP_MAX_ERR_BYTES;

    if (resp->status == 204 || resp->status == 304) return 0;
    if (framing.chunked) return read_chunked_body(&r, cb, stream_ud, dst, body_cap);
    if (framing.content_len >= 0) {
        if ((uint64_t)framing.content_len > (uint64_t)SIZE_MAX) return -2;
        return qr_read_exact(&r, (size_t)framing.content_len, cb, stream_ud, dst, body_cap);
    }
    resp->will_close = 1;
    return read_eof_body(&r, cb, stream_ud, dst, body_cap);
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
    else if (status == 401 || (status == 403 && dcode[0] == '\0')) code = QUADERNO_ERR_AUTH;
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
    if (!method || !method[0] || !path || !path[0]
        || has_crlf(method) || has_crlf(path)
        || has_crlf(cookie) || has_crlf(content_type)) {
        return -2;
    }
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

static quaderno_err_t ensure_https_connected(quaderno_t *dev) {
    if (dev->connected) return QUADERNO_OK;
    int rc = dev->transport->connect(dev->transport->ctx, dev->addr, QUADERNO_HTTPS_PORT,
                                     1, dev->pinned_cert_der, dev->pinned_cert_len,
                                     dev->timeout_ms);
    if (rc == -2) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_CERT, 0, NULL,
                         "device TLS certificate does not match pinned certificate");
    }
    if (rc != 0) {
        return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "failed to connect to %s:%u", dev->addr, QUADERNO_HTTPS_PORT);
    }
    dev->connected = 1;
    return QUADERNO_OK;
}

static quaderno_err_t send_and_read_with_retry(quaderno_t *dev, const char *method,
                                               const char *path, const qbuf_t *hdrs,
                                               const void *body, size_t body_len,
                                               quaderno_write_cb stream_cb, void *stream_ud,
                                               qhttp_resp_t *resp_out) {
    for (int attempt = 0; attempt < 2; ++attempt) {
        int reused = dev->connected;
        quaderno_err_t crc = ensure_https_connected(dev);
        if (crc != QUADERNO_OK) return crc;

        int io_err = send_all(dev->transport, hdrs->data, hdrs->len);
        if (io_err == 0 && body && body_len > 0)
            io_err = send_all(dev->transport, body, body_len);
        if (io_err == 0)
            io_err = read_http_response(dev->transport, stream_cb, stream_ud,
                                        QHTTP_MAX_JSON_BYTES, resp_out);
        if (io_err == 0) return QUADERNO_OK;

        qhttp_resp_free(resp_out);
        dev->transport->close(dev->transport->ctx);
        dev->connected = 0;
        if (io_err == -2) {
            return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 0, NULL,
                             "%s %s: malformed or oversized HTTP response", method, path);
        }
        if (!reused) break; /* fresh connection dropped: do not retry */
    }
    return q_err_set(&dev->last_error, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                     "%s %s: lost contact with device", method, path);
}

/**
 * Execute an authenticated HTTPS :8443 request with keep-alive reuse and automatic recovery:
 *
 *   build_request_headers() --(CRLF/OOM)--> INVALID_ARG / NOMEM
 *            |
 *            v
 *   send_and_read_with_retry()
 *     |-- connect if closed (TLS 1.2+ + optional DER cert pin -> ERR_CERT)
 *     |-- send headers + body, read_http_response()
 *     +-- if I/O error on a REUSED keep-alive socket: close & retry ONCE on fresh socket
 *            |
 *            v
 *   capture Set-Cookie (cleanse old cookie) & close if Connection: close
 *            |
 *            +-- status == 401 && allow_reauth && path != "/auth*" -->
 *            |       quaderno_authenticate(dev) --> retry ONCE with allow_reauth=0
 *            |
 *            +-- status not 2xx --> map_http_error() (404/401/403/423/507/HTTP)
 *            +-- status 2xx     --> QUADERNO_OK
 */
quaderno_err_t qhttp_call(quaderno_t *dev, const char *method, const char *path,
                          const char *content_type, const void *body, size_t body_len,
                          const char *extra_headers,
                          quaderno_write_cb stream_cb, void *stream_ud,
                          qhttp_resp_t *resp_out, int allow_reauth) {
    q_err_clear(&dev->last_error);
    qbuf_t hdrs;
    int hrc = build_request_headers(&hdrs, method, path, QUADERNO_HTTPS_PORT,
                                    dev->cookie, content_type, body_len, extra_headers);
    if (hrc != 0) {
        qbuf_free(&hdrs);
        return q_err_set(&dev->last_error,
                         hrc == -2 ? QUADERNO_ERR_INVALID_ARG : QUADERNO_ERR_NOMEM,
                         0, NULL,
                         hrc == -2 ? "invalid HTTP request line or header" : "out of memory");
    }

    quaderno_err_t rc = send_and_read_with_retry(dev, method, path, &hdrs, body, body_len,
                                                 stream_cb, stream_ud, resp_out);
    qbuf_free(&hdrs);
    if (rc != QUADERNO_OK) return rc;

    if (resp_out->set_cookie) {
        q_free_secret_str(dev->cookie);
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
        rc = map_http_error(&dev->last_error, method, path, resp_out->status, &resp_out->body);
        qhttp_resp_free(resp_out);
        return rc;
    }
    return QUADERNO_OK;
}

quaderno_err_t qhttp_reg_call_ex(quaderno_transport_t *transport, const char *addr,
                                 uint16_t port, int timeout_ms, size_t max_body_bytes,
                                 const char *method, const char *path,
                                 const char *json_body, qhttp_resp_t *resp_out,
                                 quaderno_error_t *err) {
    quaderno_transport_t *own = NULL;
    if (!transport) {
        own = quaderno_transport_openssl_new();
        if (!own) return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        transport = own;
    }

    if (transport->connect(transport->ctx, addr, port, 0, NULL, 0, timeout_ms) != 0) {
        if (own) own->destroy(own->ctx);
        return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "failed to connect to %s:%u", addr, (unsigned)port);
    }

    size_t blen = json_body ? strlen(json_body) : 0;
    qbuf_t hdrs;
    int hrc = build_request_headers(&hdrs, method, path, port, NULL,
                                    json_body ? "application/json" : NULL, blen,
                                    "Connection: close\r\n");
    if (hrc != 0) {
        qbuf_free(&hdrs);
        transport->close(transport->ctx);
        if (own) own->destroy(own->ctx);
        return q_err_set(err, hrc == -2 ? QUADERNO_ERR_INVALID_ARG : QUADERNO_ERR_NOMEM,
                         0, NULL, hrc == -2 ? "invalid HTTP request" : "out of memory");
    }

    int io_err = send_all(transport, hdrs.data, hdrs.len);
    if (io_err == 0 && blen > 0) io_err = send_all(transport, json_body, blen);
    if (io_err == 0) io_err = read_http_response(transport, NULL, NULL, max_body_bytes, resp_out);
    qbuf_free(&hdrs);
    transport->close(transport->ctx);
    if (own) own->destroy(own->ctx);

    if (io_err != 0) {
        qhttp_resp_free(resp_out);
        if (io_err == -2) {
            return q_err_set(err, QUADERNO_ERR_PROTOCOL, 0, NULL,
                             "%s %s: malformed or oversized HTTP response", method, path);
        }
        return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "%s %s: I/O error on port %u", method, path, (unsigned)port);
    }
    return QUADERNO_OK;
}

quaderno_err_t qhttp_reg_call(quaderno_transport_t *transport, const char *addr,
                              int timeout_ms, const char *method, const char *path,
                              const char *json_body, qhttp_resp_t *resp_out,
                              quaderno_error_t *err) {
    return qhttp_reg_call_ex(transport, addr, QUADERNO_HTTP_PORT, timeout_ms,
                             QHTTP_MAX_REG_BYTES, method, path, json_body, resp_out, err);
}
