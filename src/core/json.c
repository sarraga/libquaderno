/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * json.c — Sticky-error dynamic byte buffer, bounds-checked string/path helpers,
 * and yyjson-backed JSON DOM.
 */

#include "internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(QUADERNO_USE_SYSTEM_YYJSON)
#  include <yyjson.h>
#else
#  define yyjson_api static
#  define YYJSON_DISABLE_WRITER 1
#  define YYJSON_DISABLE_INCR_READER 1
#  define YYJSON_DISABLE_FILE 1
#  define YYJSON_DISABLE_UTILS 1
#  define YYJSON_DISABLE_NON_STANDARD 1
#  define YYJSON_READER_DEPTH_LIMIT 64
#  if defined(__GNUC__) || defined(__clang__)
#    pragma GCC diagnostic push
#    pragma GCC diagnostic ignored "-Wunused-function"
#    pragma GCC diagnostic ignored "-Wunused-parameter"
#    pragma GCC diagnostic ignored "-Wsign-compare"
#    pragma GCC diagnostic ignored "-Wtype-limits"
#  elif defined(_MSC_VER)
#    pragma warning(push)
#    pragma warning(disable : 4505)
#  endif
#  include "yyjson.c"
#  if defined(__GNUC__) || defined(__clang__)
#    pragma GCC diagnostic pop
#  elif defined(_MSC_VER)
#    pragma warning(pop)
#  endif
#endif

/* --- String & error helpers --------------------------------------------------- */

char *q_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

void q_strlcpy(char *dst, const char *src, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

quaderno_err_t q_copy_cstr(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return QUADERNO_ERR_INVALID_ARG;
    if (!src) {
        dst[0] = '\0';
        return QUADERNO_OK;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        dst[0] = '\0';
        return QUADERNO_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(dst, src, n + 1);
    return QUADERNO_OK;
}

void q_err_clear(quaderno_error_t *e) {
    if (!e) return;
    memset(e, 0, sizeof(*e));
    e->code = QUADERNO_OK;
}

quaderno_err_t q_err_set(quaderno_error_t *e, quaderno_err_t code, int http_status,
                         const char *device_code, const char *fmt, ...) {
    if (!e) return code;
    e->code = code;
    e->http_status = http_status;
    q_strlcpy(e->device_code, device_code ? device_code : "", sizeof(e->device_code));
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(e->message, sizeof(e->message), fmt, ap);
        va_end(ap);
    } else {
        e->message[0] = '\0';
    }
    return code;
}

/* --- Dynamic buffer with sticky allocation error ------------------------------ */

void qbuf_init(qbuf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->err = 0;
}

void qbuf_free(qbuf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->err = 0;
}

int qbuf_reserve(qbuf_t *b, size_t extra) {
    if (b->err) return -1;
    if (extra > SIZE_MAX - 1u - b->len) {
        b->err = 1;
        return -1;
    }
    size_t need = b->len + extra + 1u;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 128u;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2u) {
            ncap = need;
            break;
        }
        ncap *= 2u;
    }
    char *p = realloc(b->data, ncap);
    if (!p) {
        b->err = 1;
        return -1;
    }
    b->data = p;
    b->cap = ncap;
    return 0;
}

int qbuf_append(qbuf_t *b, const void *src, size_t n) {
    if (b->err || qbuf_reserve(b, n) != 0) return -1;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

int qbuf_append_str(qbuf_t *b, const char *s) {
    if (b->err) return -1;
    return s ? qbuf_append(b, s, strlen(s)) : 0;
}

int qbuf_append_fmt(qbuf_t *b, const char *fmt, ...) {
    if (b->err) return -1;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        b->err = 1;
        return -1;
    }
    if (qbuf_reserve(b, (size_t)n) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)n;
    return 0;
}

int qbuf_append_json_str(qbuf_t *b, const char *s) {
    if (b->err || qbuf_append(b, "\"", 1) != 0) return -1;
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; ++p) {
        unsigned char c = *p;
        if (c == '"') { if (qbuf_append(b, "\\\"", 2) != 0) return -1; }
        else if (c == '\\') { if (qbuf_append(b, "\\\\", 2) != 0) return -1; }
        else if (c == '\b') { if (qbuf_append(b, "\\b", 2) != 0) return -1; }
        else if (c == '\f') { if (qbuf_append(b, "\\f", 2) != 0) return -1; }
        else if (c == '\n') { if (qbuf_append(b, "\\n", 2) != 0) return -1; }
        else if (c == '\r') { if (qbuf_append(b, "\\r", 2) != 0) return -1; }
        else if (c == '\t') { if (qbuf_append(b, "\\t", 2) != 0) return -1; }
        else if (c < 0x20) { if (qbuf_append_fmt(b, "\\u%04x", c) != 0) return -1; }
        else { if (qbuf_append(b, &c, 1) != 0) return -1; }
    }
    return qbuf_append(b, "\"", 1);
}

int qbuf_append_url_enc(qbuf_t *b, const char *s) {
    static const char HEX[] = "0123456789ABCDEF";
    if (b->err) return -1;
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; ++p) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '-' || c == '_' || c == '.' || c == '~') {
            if (qbuf_append(b, &c, 1) != 0) return -1;
        } else {
            char esc[3] = { '%', HEX[c >> 4], HEX[c & 0x0f] };
            if (qbuf_append(b, esc, 3) != 0) return -1;
        }
    }
    return 0;
}

/* --- yyjson-backed DOM wrapper ------------------------------------------------ */

qjson_doc_t *qjson_parse(const char *src, size_t len) {
    if (!src) return NULL;
    return (qjson_doc_t *)yyjson_read(src, len, 0);
}

void qjson_free(qjson_doc_t *doc) {
    if (doc) yyjson_doc_free((yyjson_doc *)doc);
}

const qjson_val_t *qjson_root(const qjson_doc_t *doc) {
    return doc ? (const qjson_val_t *)yyjson_doc_get_root((yyjson_doc *)doc) : NULL;
}

int qjson_is_obj(const qjson_val_t *v) {
    return yyjson_is_obj((yyjson_val *)v) ? 1 : 0;
}

int qjson_is_arr(const qjson_val_t *v) {
    return yyjson_is_arr((yyjson_val *)v) ? 1 : 0;
}

size_t qjson_arr_len(const qjson_val_t *arr) {
    return yyjson_arr_size((yyjson_val *)arr);
}

void qjson_arr_iter_init(const qjson_val_t *arr, qjson_arr_iter_t *it) {
    yyjson_arr_iter yit = yyjson_arr_iter_with((yyjson_val *)arr);
    it->idx = yit.idx;
    it->max = yit.max;
    it->cur = (const qjson_val_t *)yit.cur;
}

const qjson_val_t *qjson_arr_iter_next(qjson_arr_iter_t *it) {
    yyjson_arr_iter yit;
    yit.idx = it->idx;
    yit.max = it->max;
    yit.cur = (yyjson_val *)it->cur;
    yyjson_val *v = yyjson_arr_iter_next(&yit);
    it->idx = yit.idx;
    it->max = yit.max;
    it->cur = (const qjson_val_t *)yit.cur;
    return (const qjson_val_t *)v;
}

const qjson_val_t *qjson_get(const qjson_val_t *obj, const char *key) {
    if (!obj || !key) return NULL;
    return (const qjson_val_t *)yyjson_obj_get((yyjson_val *)obj, key);
}

const char *qjson_str(const qjson_val_t *obj, const char *key) {
    const qjson_val_t *v = qjson_get(obj, key);
    return yyjson_get_str((yyjson_val *)v);
}

int qjson_opt_str(const qjson_val_t *obj, const char *key, const char **out) {
    if (out) *out = NULL;
    const qjson_val_t *v = qjson_get(obj, key);
    if (!v || yyjson_is_null((yyjson_val *)v)) return 0;
    if (!yyjson_is_str((yyjson_val *)v)) return -1;
    if (out) *out = yyjson_get_str((yyjson_val *)v);
    return 0;
}

int qjson_int64(const qjson_val_t *obj, const char *key, int64_t *out) {
    if (!out) return -1;
    yyjson_val *v = (yyjson_val *)qjson_get(obj, key);
    if (!v) return -1;
    if (yyjson_is_sint(v)) {
        *out = yyjson_get_sint(v);
        return 0;
    }
    if (yyjson_is_uint(v)) {
        uint64_t u = yyjson_get_uint(v);
        if (u > (uint64_t)INT64_MAX) return -1;
        *out = (int64_t)u;
        return 0;
    }
    if (yyjson_is_real(v)) {
        double d = yyjson_get_real(v);
        if (d != d || d < -9223372036854775808.0 || d >= 9223372036854775808.0)
            return -1;
        *out = (int64_t)d;
        return 0;
    }
    if (yyjson_is_str(v)) {
        const char *s = yyjson_get_str(v);
        if (s && s[0] != '\0') {
            char *end = NULL;
            errno = 0;
            long long val = strtoll(s, &end, 10);
            if (errno == 0 && end && *end == '\0') {
                *out = (int64_t)val;
                return 0;
            }
        }
    }
    return -1;
}

/* --- Public path, string & safety helpers ------------------------------------- */

quaderno_err_t quaderno_norm_remote_path(const char *path, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    if (!path) return q_copy_cstr("Document", out, out_cap);

    while (*path == '/') path++;
    size_t len = strlen(path);
    while (len > 0 && path[len - 1] == '/') len--;

    if (len == 0 || (len == 1 && path[0] == '.'))
        return q_copy_cstr("Document", out, out_cap);

    int has_prefix = (len == 8 && memcmp(path, "Document", 8) == 0)
                  || (len > 8 && memcmp(path, "Document/", 9) == 0);
    size_t need = has_prefix ? len : (9u + len);
    if (need >= out_cap) {
        out[0] = '\0';
        return QUADERNO_ERR_BUFFER_TOO_SMALL;
    }
    if (has_prefix) {
        memcpy(out, path, len);
        out[len] = '\0';
    } else {
        memcpy(out, "Document/", 9);
        memcpy(out + 9, path, len);
        out[9 + len] = '\0';
    }
    return QUADERNO_OK;
}

static int valid_utf8_no_ctrl(const uint8_t *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t c = s[i];
        if (c < 0x80u) {
            if (c < 0x20u || c == 0x7Fu) return 0;
            i += 1;
        } else if ((c & 0xE0u) == 0xC0u) {
            if (i + 1 >= len) return 0;
            uint8_t c1 = s[i + 1];
            if ((c1 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(c1 & 0x3Fu);
            if (cp < 0x80u) return 0;
            if (cp >= 0x80u && cp <= 0x9Fu) return 0;
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u) {
            if (i + 2 >= len) return 0;
            uint8_t c1 = s[i + 1], c2 = s[i + 2];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c & 0x0Fu) << 12) | ((uint32_t)(c1 & 0x3Fu) << 6) | (uint32_t)(c2 & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) return 0;
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u) {
            if (i + 3 >= len) return 0;
            uint8_t c1 = s[i + 1], c2 = s[i + 2], c3 = s[i + 3];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return 0;
            uint32_t cp = ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(c1 & 0x3Fu) << 12)
                        | ((uint32_t)(c2 & 0x3Fu) << 6) | (uint32_t)(c3 & 0x3Fu);
            if (cp < 0x10000u || cp > 0x10FFFFu) return 0;
            i += 4;
        } else {
            return 0;
        }
    }
    return 1;
}

quaderno_err_t quaderno_decode_ssid(const char *raw, char *out, size_t out_cap) {
    if (!raw || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    size_t slen = strlen(raw);
    if (slen == 0 || (slen % 4) != 0)
        return q_copy_cstr(raw, out, out_cap);

    for (size_t i = 0; i < slen; ++i) {
        unsigned char c = (unsigned char)raw[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
        if (!ok) return q_copy_cstr(raw, out, out_cap);
    }

    uint8_t *dec = NULL;
    size_t dec_len = 0;
    if (q_base64_decode(raw, &dec, &dec_len) != 0 || dec_len == 0) {
        free(dec);
        return q_copy_cstr(raw, out, out_cap);
    }
    char *reenc = q_base64_encode(dec, dec_len);
    int canonical = (reenc && strcmp(reenc, raw) == 0 && valid_utf8_no_ctrl(dec, dec_len));
    free(reenc);

    quaderno_err_t rc;
    if (canonical) {
        if (dec_len >= out_cap) {
            out[0] = '\0';
            rc = QUADERNO_ERR_BUFFER_TOO_SMALL;
        } else {
            memcpy(out, dec, dec_len);
            out[dec_len] = '\0';
            rc = QUADERNO_OK;
        }
    } else {
        rc = q_copy_cstr(raw, out, out_cap);
    }
    free(dec);
    return rc;
}

int quaderno_safe_local_name(const char *name) {
    if (!name || !name[0]) return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    size_t len = strlen(name);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\') return 0;
    }
#if defined(_WIN32)
    for (size_t i = 0; i < len; ++i) {
        char c = name[i];
        if (c == ':' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*')
            return 0;
    }
    if (name[len - 1] == ' ' || name[len - 1] == '.') return 0;
    size_t stem_len = 0;
    while (stem_len < len && name[stem_len] != '.') stem_len++;
    while (stem_len > 0 && name[stem_len - 1] == ' ') stem_len--;
    if (stem_len >= 3 && stem_len <= 4) {
        char low[5];
        for (size_t i = 0; i < stem_len; ++i) {
            unsigned char c = (unsigned char)name[i];
            low[i] = (char)((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
        }
        low[stem_len] = '\0';
        if (strcmp(low, "con") == 0 || strcmp(low, "prn") == 0
            || strcmp(low, "aux") == 0 || strcmp(low, "nul") == 0)
            return 0;
        if (stem_len == 4 && low[3] >= '0' && low[3] <= '9'
            && (memcmp(low, "com", 3) == 0 || memcmp(low, "lpt", 3) == 0))
            return 0;
    }
#endif
    return 1;
}

static int is_bidi_or_line_sep(uint32_t cp) {
    return (cp == 0x200Eu || cp == 0x200Fu
            || (cp >= 0x2028u && cp <= 0x202Eu)
            || (cp >= 0x2066u && cp <= 0x2069u));
}

quaderno_err_t quaderno_sanitize_terminal(const char *text, char *out, size_t out_cap) {
    if (!text || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t b;
    qbuf_init(&b);
    const uint8_t *p = (const uint8_t *)text;
    size_t len = strlen(text);
    size_t i = 0;
    while (i < len && !b.err) {
        uint8_t c = p[i];
        if (c == '\n' || c == '\t') {
            qbuf_append(&b, &c, 1);
            i += 1;
        } else if (c < 0x20u || c == 0x7Fu) {
            qbuf_append_fmt(&b, "\\x%02x", (unsigned)c);
            i += 1;
        } else if (c < 0x80u) {
            qbuf_append(&b, &c, 1);
            i += 1;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < len && (p[i + 1] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(p[i + 1] & 0x3Fu);
            if (cp >= 0x80u && cp <= 0x9Fu) {
                qbuf_append_fmt(&b, "\\x%02x", (unsigned)cp);
                i += 2;
            } else if (cp == 0x061Cu) {
                qbuf_append_fmt(&b, "\\u%04x", (unsigned)cp);
                i += 2;
            } else if (cp >= 0xA0u) {
                qbuf_append(&b, p + i, 2);
                i += 2;
            } else {
                qbuf_append_fmt(&b, "\\x%02x", (unsigned)c);
                i += 1;
            }
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < len
                   && (p[i + 1] & 0xC0u) == 0x80u && (p[i + 2] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(c & 0x0Fu) << 12)
                        | ((uint32_t)(p[i + 1] & 0x3Fu) << 6)
                        | (uint32_t)(p[i + 2] & 0x3Fu);
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) {
                qbuf_append_fmt(&b, "\\x%02x", (unsigned)c);
                i += 1;
            } else if (is_bidi_or_line_sep(cp)) {
                qbuf_append_fmt(&b, "\\u%04x", (unsigned)cp);
                i += 3;
            } else {
                qbuf_append(&b, p + i, 3);
                i += 3;
            }
        } else if ((c & 0xF8u) == 0xF0u && i + 3 < len
                   && (p[i + 1] & 0xC0u) == 0x80u && (p[i + 2] & 0xC0u) == 0x80u
                   && (p[i + 3] & 0xC0u) == 0x80u) {
            uint32_t cp = ((uint32_t)(c & 0x07u) << 18)
                        | ((uint32_t)(p[i + 1] & 0x3Fu) << 12)
                        | ((uint32_t)(p[i + 2] & 0x3Fu) << 6)
                        | (uint32_t)(p[i + 3] & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                qbuf_append(&b, p + i, 4);
                i += 4;
            } else {
                qbuf_append_fmt(&b, "\\x%02x", (unsigned)c);
                i += 1;
            }
        } else {
            /* Invalid/stray UTF-8 byte (including raw 8-bit C1 0x80..0x9F) */
            qbuf_append_fmt(&b, "\\x%02x", (unsigned)c);
            i += 1;
        }
    }
    if (b.err) {
        qbuf_free(&b);
        out[0] = '\0';
        return QUADERNO_ERR_NOMEM;
    }
    quaderno_err_t rc = q_copy_cstr(b.data ? b.data : "", out, out_cap);
    qbuf_free(&b);
    return rc;
}
