/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * http.c — Pure, session-agnostic HTTP/1.1 wire client over quaderno_transport_t.
 *
 * Handles request serialization (with CRLF rejection), buffered response header
 * parsing, Content-Length / chunked / EOF body framing, streaming sink delivery
 * with distinct sink-abort and mid-stream drop detection, and firmware error
 * decoding (including 40007 -> EXISTS and 40304 -> WIFI_OFF).
 */

#include "http_internal.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void qhttp_resp_free(qhttp_resp_t *r) {
    if (!r) return;
    qbuf_free(&r->body);
    q_free_secret_str(r->set_cookie);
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

static int is_http_token_char(unsigned char c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return 1;
    return strchr("!#$%&'*+-.^_`|~", (int)c) != NULL;
}

static int is_valid_http_method(const char *m) {
    if (!m || !m[0]) return 0;
    for (; *m; ++m) {
        if (!is_http_token_char((unsigned char)*m)) return 0;
    }
    return 1;
}

static int is_valid_http_path(const char *p) {
    if (!p || p[0] != '/') return 0;
    for (; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20u || c >= 0x7Fu) return 0;
    }
    return 1;
}

static int has_header_ctl(const char *s) {
    if (!s) return 0;
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if ((c < 0x20u && c != '\t') || c == 0x7Fu) return 1;
    }
    return 0;
}

static int is_valid_extra_headers(const char *s) {
    if (!s) return 1;
    for (size_t i = 0; s[i]; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r') {
            if (s[i + 1] != '\n') return 0;
            i++;
        } else if (c == '\n') {
            return 0;
        } else if ((c < 0x20u && c != '\t') || c == 0x7Fu) {
            return 0;
        }
    }
    return 1;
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

/* Returns 0 on line, -1 on transport error/EOF, -2 on oversized line, -3 on OOM. */
static int qr_readline(qreader_t *r, qbuf_t *line) {
    line->len = 0;
    line->err = 0;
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
            if (line->len >= 65536u) return -2;
            if (qbuf_append(line, &c, 1) != 0) return -3;
        }
    }
}

static qhttp_io_rc_t map_readline_err(int lrc, int streamed_any) {
    if (lrc == -3) return QHTTP_IO_NOMEM;
    if (lrc == -2) return QHTTP_IO_PROTO_ERR;
    return streamed_any ? QHTTP_IO_MID_STREAM : QHTTP_IO_NET_ERR;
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
        unsigned char c = (unsigned char)hdr_val[i];
        if (c < 0x20u || c == 0x7Fu) return NULL;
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

static int parse_status_line(const char *s, int *status_out) {
    if (!s) return -1;
    if (strncmp(s, "HTTP/1.", 7) != 0) return -1;
    if (s[7] != '0' && s[7] != '1') return -1;
    if (s[8] != ' ') return -1;
    if (!isdigit((unsigned char)s[9]) || !isdigit((unsigned char)s[10])
        || !isdigit((unsigned char)s[11])) {
        return -1;
    }
    if (s[12] != '\0' && s[12] != ' ') return -1;
    int st = (s[9] - '0') * 100 + (s[10] - '0') * 10 + (s[11] - '0');
    if (st < 100 || st > 599) return -1;
    *status_out = st;
    return 0;
}

static qhttp_io_rc_t read_http_headers(qreader_t *r, qhttp_resp_t *resp, qhttp_framing_t *framing) {
    framing->content_len = -1;
    framing->chunked = 0;

    qbuf_t line;
    qbuf_init(&line);
    int lrc = qr_readline(r, &line);
    if (lrc != 0) {
        qbuf_free(&line);
        return map_readline_err(lrc, 0);
    }

    if (parse_status_line(line.data, &resp->status) != 0) {
        qbuf_free(&line);
        return QHTTP_IO_PROTO_ERR;
    }

    size_t hdr_count = 0;
    size_t hdr_bytes = line.len;
    while (1) {
        lrc = qr_readline(r, &line);
        if (lrc != 0) {
            qbuf_free(&line);
            return map_readline_err(lrc, 0);
        }
        if (line.len == 0) break;
        hdr_count++;
        hdr_bytes += line.len + 2u;
        if (hdr_count > QHTTP_MAX_HEADERS || hdr_bytes > QHTTP_MAX_HEADER_BYTES) {
            qbuf_free(&line);
            return QHTTP_IO_PROTO_ERR;
        }
        const char *hdr = line.data;
        if (ci_startswith(hdr, "Content-Length:")) {
            int64_t parsed = -1;
            if (parse_content_length(hdr + 15, &parsed) != 0) {
                qbuf_free(&line);
                return QHTTP_IO_PROTO_ERR;
            }
            if (framing->content_len >= 0 && framing->content_len != parsed) {
                qbuf_free(&line);
                return QHTTP_IO_PROTO_ERR;
            }
            framing->content_len = parsed;
        } else if (ci_startswith(hdr, "Transfer-Encoding:")) {
            if (ci_contains(hdr + 18, "chunked")) framing->chunked = 1;
        } else if (ci_startswith(hdr, "Connection:")) {
            if (ci_contains(hdr + 11, "close")) resp->will_close = 1;
        } else if (ci_startswith(hdr, "Set-Cookie:")) {
            char *cookie = parse_set_cookie_value(hdr + 11);
            if (cookie) {
                q_free_secret_str(resp->set_cookie);
                resp->set_cookie = cookie;
            }
        }
    }
    q_cleanse(line.data, line.cap);
    qbuf_free(&line);
    return QHTTP_IO_OK;
}

static qhttp_io_rc_t deliver_body_bytes(const uint8_t *data, size_t n, quaderno_write_cb cb,
                                        void *ud, qbuf_t *dst, size_t max_bytes,
                                        int *streamed_any) {
    if (cb) {
        if (n == 0) return QHTTP_IO_OK;
        size_t wrote = cb(data, n, ud);
        if (wrote > 0) *streamed_any = 1;
        return wrote == n ? QHTTP_IO_OK : QHTTP_IO_SINK_ABORT;
    }
    if (!dst) return QHTTP_IO_OK;
    if (max_bytes > 0 && (n > max_bytes || dst->len > max_bytes - n))
        return QHTTP_IO_PROTO_ERR;
    return qbuf_append(dst, data, n) == 0 ? QHTTP_IO_OK : QHTTP_IO_NOMEM;
}

static qhttp_io_rc_t qr_read_exact(qreader_t *r, size_t n, quaderno_write_cb cb, void *ud,
                                   qbuf_t *dst, size_t max_bytes, int *streamed_any) {
    if (!cb && dst && max_bytes > 0 && (n > max_bytes || dst->len > max_bytes - n))
        return QHTTP_IO_PROTO_ERR;
    size_t rem = n;
    while (rem > 0) {
        if (r->pos == r->len && qr_fill(r) <= 0)
            return *streamed_any ? QHTTP_IO_MID_STREAM : QHTTP_IO_NET_ERR;
        size_t avail = r->len - r->pos;
        size_t take = avail < rem ? avail : rem;
        qhttp_io_rc_t rc = deliver_body_bytes(r->buf + r->pos, take, cb, ud, dst,
                                              max_bytes, streamed_any);
        if (rc != QHTTP_IO_OK) return rc;
        r->pos += take;
        rem -= take;
    }
    return QHTTP_IO_OK;
}

static qhttp_io_rc_t read_chunked_body(qreader_t *r, quaderno_write_cb cb, void *ud,
                                       qbuf_t *dst, size_t max_bytes, int *streamed_any) {
    qbuf_t line;
    qbuf_init(&line);
    qhttp_io_rc_t rc = QHTTP_IO_OK;
    while (1) {
        int lrc = qr_readline(r, &line);
        if (lrc != 0) {
            rc = map_readline_err(lrc, *streamed_any);
            break;
        }
        size_t csz = 0;
        if (parse_chunk_size(line.data, &csz) != 0) {
            rc = QHTTP_IO_PROTO_ERR;
            break;
        }
        if (csz == 0) {
            size_t trailers = 0;
            while (1) {
                lrc = qr_readline(r, &line);
                if (lrc != 0) {
                    rc = map_readline_err(lrc, *streamed_any);
                    break;
                }
                if (line.len == 0) break;
                if (++trailers > QHTTP_MAX_TRAILERS) {
                    rc = QHTTP_IO_PROTO_ERR;
                    break;
                }
            }
            break;
        }
        rc = qr_read_exact(r, csz, cb, ud, dst, max_bytes, streamed_any);
        if (rc != QHTTP_IO_OK) break;
        lrc = qr_readline(r, &line);
        if (lrc != 0) {
            rc = map_readline_err(lrc, *streamed_any);
            break;
        }
        if (line.len != 0) {
            rc = QHTTP_IO_PROTO_ERR;
            break;
        }
    }
    qbuf_free(&line);
    return rc;
}

static qhttp_io_rc_t read_eof_body(qreader_t *r, quaderno_write_cb cb, void *ud,
                                   qbuf_t *dst, size_t max_bytes, int *streamed_any) {
    while (1) {
        if (r->pos < r->len) {
            size_t take = r->len - r->pos;
            qhttp_io_rc_t rc = deliver_body_bytes(r->buf + r->pos, take, cb, ud, dst,
                                                  max_bytes, streamed_any);
            if (rc != QHTTP_IO_OK) return rc;
            r->pos = r->len;
        }
        quaderno_ssize_t n = qr_fill(r);
        if (n == 0) return QHTTP_IO_OK;
        if (n < 0) return *streamed_any ? QHTTP_IO_MID_STREAM : QHTTP_IO_NET_ERR;
    }
}

static qhttp_io_rc_t read_http_response(quaderno_transport_t *t, quaderno_write_cb stream_cb,
                                        void *stream_ud, size_t max_body_bytes,
                                        qhttp_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    qbuf_init(&resp->body);

    qreader_t r;
    r.t = t; r.pos = 0; r.len = 0;

    qhttp_framing_t framing;
    qhttp_io_rc_t rc = read_http_headers(&r, resp, &framing);
    if (rc == QHTTP_IO_OK && resp->status != 204 && resp->status != 304) {
        int is_2xx = (resp->status >= 200 && resp->status < 300);
        quaderno_write_cb cb = is_2xx ? stream_cb : NULL;
        qbuf_t *dst = cb ? NULL : &resp->body;
        size_t body_cap = is_2xx ? max_body_bytes : QHTTP_MAX_ERR_BYTES;
        int streamed_any = 0;

        if (framing.chunked) {
            rc = read_chunked_body(&r, cb, stream_ud, dst, body_cap, &streamed_any);
        } else if (framing.content_len >= 0) {
            if ((uint64_t)framing.content_len > (uint64_t)SIZE_MAX)
                rc = QHTTP_IO_PROTO_ERR;
            else
                rc = qr_read_exact(&r, (size_t)framing.content_len, cb, stream_ud, dst,
                                   body_cap, &streamed_any);
        } else {
            resp->will_close = 1;
            rc = read_eof_body(&r, cb, stream_ud, dst, body_cap, &streamed_any);
        }
    }
    q_cleanse(r.buf, sizeof(r.buf));
    return rc;
}

int qhttp_build_headers(qbuf_t *req, const char *method, const char *path,
                        uint16_t port, const char *cookie,
                        const char *content_type, size_t body_len,
                        const char *extra_headers) {
    qbuf_init(req);
    if (!is_valid_http_method(method) || !is_valid_http_path(path)
        || has_header_ctl(cookie) || has_header_ctl(content_type)
        || !is_valid_extra_headers(extra_headers)) {
        return -2;
    }
    qbuf_append_fmt(req, "%s %s HTTP/1.1\r\n"
                         "Host: digitalpaper.local:%u\r\n"
                         "Accept: application/json\r\n",
                    method, path, (unsigned)port);
    if (cookie && cookie[0]) qbuf_append_fmt(req, "Cookie: %s\r\n", cookie);
    if (content_type && content_type[0]) qbuf_append_fmt(req, "Content-Type: %s\r\n", content_type);
    if (body_len > 0 || (content_type && content_type[0]))
        qbuf_append_fmt(req, "Content-Length: %zu\r\n", body_len);
    if (extra_headers && extra_headers[0]) qbuf_append_str(req, extra_headers);
    qbuf_append_str(req, "\r\n");
    return req->err ? -1 : 0;
}

qhttp_io_rc_t qhttp_exchange(quaderno_transport_t *t, const qbuf_t *hdrs,
                             const void *body, size_t body_len,
                             quaderno_write_cb stream_cb, void *stream_ud,
                             size_t max_body_bytes, qhttp_resp_t *resp_out) {
    if (send_all(t, hdrs->data, hdrs->len) != 0) return QHTTP_IO_NET_ERR;
    if (body && body_len > 0 && send_all(t, body, body_len) != 0) return QHTTP_IO_NET_ERR;
    return read_http_response(t, stream_cb, stream_ud, max_body_bytes, resp_out);
}

quaderno_err_t qhttp_map_error(quaderno_error_t *err, const char *method,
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
    if (status == 404) {
        code = QUADERNO_ERR_NOT_FOUND;
    } else if (status == 400 && strcmp(dcode, "40007") == 0) {
        code = QUADERNO_ERR_EXISTS;
    } else if (status == 403 && strcmp(dcode, "40304") == 0) {
        code = QUADERNO_ERR_WIFI_OFF;
    } else if (status == 401 || (status == 403 && dcode[0] == '\0')) {
        code = QUADERNO_ERR_AUTH;
    } else if (status == 423) {
        code = QUADERNO_ERR_LOCKED;
    } else if (status == 507) {
        code = QUADERNO_ERR_STORAGE_FULL;
    }

    return q_err_set(err, code, status, dcode, "%s %s -> HTTP %d: %s%s%s",
                     method, path, status, dcode, dcode[0] ? " " : "", dmsg);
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

    if (transport->connect(transport->ctx, addr, port, 0, NULL, 0, timeout_ms) != QUADERNO_TRANSPORT_OK) {
        if (own) own->destroy(own->ctx);
        return q_err_set(err, QUADERNO_ERR_UNREACHABLE, 0, NULL,
                         "failed to connect to %s:%u", addr, (unsigned)port);
    }

    size_t blen = json_body ? strlen(json_body) : 0;
    qbuf_t hdrs;
    int hrc = qhttp_build_headers(&hdrs, method, path, port, NULL,
                                  json_body ? "application/json" : NULL, blen,
                                  "Connection: close\r\n");
    if (hrc != 0) {
        qbuf_free(&hdrs);
        transport->close(transport->ctx);
        if (own) own->destroy(own->ctx);
        return q_err_set(err, hrc == -2 ? QUADERNO_ERR_INVALID_ARG : QUADERNO_ERR_NOMEM,
                         0, NULL, hrc == -2 ? "invalid HTTP request" : "out of memory");
    }

    qhttp_io_rc_t io_rc = qhttp_exchange(transport, &hdrs, json_body, blen,
                                         NULL, NULL, max_body_bytes, resp_out);
    qbuf_free(&hdrs);
    transport->close(transport->ctx);
    if (own) own->destroy(own->ctx);

    if (io_rc != QHTTP_IO_OK) {
        qhttp_resp_free(resp_out);
        if (io_rc == QHTTP_IO_NOMEM) {
            return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        if (io_rc == QHTTP_IO_PROTO_ERR) {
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
