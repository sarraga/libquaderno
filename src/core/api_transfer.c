/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * api_transfer.c — Streaming downloads and 8 MiB chunked multipart uploads
 * (with seekable local-file rewind support).
 */

#include "transfer_internal.h"

#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#  include <sys/stat.h>
#endif

#define QUADERNO_UPLOAD_CHUNK (8u * 1024u * 1024u)

typedef struct {
    quaderno_write_cb cb;
    void             *ud;
    int64_t           total;
} count_stream_t;

static size_t count_write_cb(const void *data, size_t len, void *ud) {
    count_stream_t *cs = (count_stream_t *)ud;
    size_t n = cs->cb(data, len, cs->ud);
    cs->total += (int64_t)n;
    return n;
}

quaderno_err_t q_transfer_download_stream(quaderno_t *dev, const char *path,
                                          int64_t range_start, int64_t range_end,
                                          quaderno_write_cb cb, void *userdata,
                                          int64_t *bytes_out) {
    if (!dev || !cb || !path)
        return q_session_invalid_arg(dev, "download: invalid arguments");
    if ((range_start < 0 && range_end >= 0)
        || (range_start >= 0 && range_end >= 0 && range_end < range_start)) {
        return q_session_invalid_arg(dev, "download: invalid byte range");
    }
    qbuf_t extra;
    qbuf_init(&extra);
    qbuf_append_str(&extra, "Accept: */*\r\n");
    if (range_start >= 0) {
        if (range_end >= 0)
            qbuf_append_fmt(&extra, "Range: bytes=%lld-%lld\r\n",
                            (long long)range_start, (long long)range_end);
        else
            qbuf_append_fmt(&extra, "Range: bytes=%lld-\r\n", (long long)range_start);
    }
    if (!qbuf_ok(&extra)) {
        qbuf_free(&extra);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    count_stream_t cs = { cb, userdata, 0 };
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = q_session_call_raw(dev, "GET", path, NULL, NULL, 0, extra.data,
                                           count_write_cb, &cs, &r);
    qbuf_free(&extra);
    qhttp_resp_free(&r);
    if (rc == QUADERNO_OK && bytes_out) *bytes_out = cs.total;
    return rc;
}

static int seek_upload_file(FILE *f, int64_t offset) {
#if defined(_WIN32)
    return _fseeki64(f, offset, SEEK_SET);
#else
    return fseeko(f, (off_t)offset, SEEK_SET);
#endif
}

int q_transfer_open_file(const char *path, FILE **f_out, int64_t *size_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
#if defined(_WIN32)
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    int64_t sz = _ftelli64(f);
    if (sz < 0 || _fseeki64(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
#else
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        fclose(f);
        return -1;
    }
    int64_t sz = (int64_t)st.st_size;
#endif
    *f_out = f;
    *size_out = sz;
    return 0;
}

quaderno_ssize_t q_transfer_file_read_cb(void *buf, size_t len, void *ud) {
    FILE *f = (FILE *)ud;
    size_t n = fread(buf, 1, len, f);
    if (n == 0 && ferror(f)) return -1;
    return (quaderno_ssize_t)n;
}

static int read_upload_chunk(uint8_t *buf, size_t max_len, int64_t remaining,
                             quaderno_read_cb rcb, void *rud, size_t *got_out) {
    size_t got = 0;
    while (got < max_len && (int64_t)got < remaining) {
        size_t want = max_len - got;
        if ((int64_t)want > remaining - (int64_t)got)
            want = (size_t)(remaining - (int64_t)got);
        quaderno_ssize_t n = rcb(buf + got, want, rud);
        if (n < 0) return -1;
        if (n == 0) break;
        got += (size_t)n;
    }
    *got_out = got;
    return 0;
}

static int build_multipart_chunk(const char *base_path, const char *filename,
                                 const char *extra_qs, int64_t offset, int64_t total_bytes,
                                 const uint8_t *chunk, size_t chunk_len,
                                 qbuf_t *url, qbuf_t *ctype, qbuf_t *body) {
    qbuf_init(url);
    qbuf_init(ctype);
    qbuf_init(body);
    char boundary[37];
    if (q_crypto_uuid4(boundary) != 0) return -2;
    qbuf_append_fmt(ctype, "multipart/form-data; boundary=%s", boundary);
    qbuf_append_fmt(body,
                    "--%s\r\n"
                    "Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                    "Content-Type: application/octet-stream\r\n\r\n",
                    boundary, filename ? filename : "altair.pdf");
    qbuf_append(body, chunk, chunk_len);
    qbuf_append_fmt(body, "\r\n--%s--\r\n", boundary);
    qbuf_append_fmt(url, "%s?offset_bytes=%lld&total_bytes=%lld",
                    base_path, (long long)offset, (long long)total_bytes);
    if (extra_qs && extra_qs[0]) qbuf_append_fmt(url, "&%s", extra_qs);
    return (qbuf_ok(url) && qbuf_ok(ctype) && qbuf_ok(body)) ? 0 : -1;
}

static quaderno_err_t parse_upload_ack(quaderno_t *dev, const qhttp_resp_t *r,
                                       quaderno_upload_result_t *ack) {
    memset(ack, 0, sizeof(*ack));
    qjson_doc_t *doc = qjson_parse(r->body.data ? r->body.data : "", r->body.len);
    const qjson_val_t *j = qjson_root(doc);
    if (!doc || !qjson_is_obj(j)) {
        qjson_free(doc);
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "invalid upload response JSON");
    }
    if (qjson_int64(j, "current_bytes", &ack->current_bytes) != 0) {
        qjson_free(doc);
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "upload response missing current_bytes");
    }
    qjson_int64(j, "received_bytes", &ack->received_bytes);
    const char *comp = qjson_str(j, "completed");
    const char *rev = qjson_str(j, "file_revision");
    ack->completed = (comp && strcmp(comp, "yes") == 0) ? 1 : 0;
    q_strlcpy(ack->file_revision, rev ? rev : "", sizeof(ack->file_revision));
    qjson_free(doc);
    return QUADERNO_OK;
}

static quaderno_err_t validate_and_sync_offset(quaderno_t *dev, FILE *seek_file,
                                               int64_t prev_offset, size_t got,
                                               const quaderno_upload_result_t *ack,
                                               int64_t total_bytes, int *done_out) {
    *done_out = 0;
    if (ack->current_bytes < 0 || ack->current_bytes > total_bytes) {
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "upload returned out-of-range offset %lld (size %lld)",
                                   (long long)ack->current_bytes, (long long)total_bytes);
    }
    if (ack->current_bytes >= total_bytes) {
        *done_out = 1;
        if (!ack->completed) {
            return q_session_set_error(dev, QUADERNO_ERR_HTTP, 200, NULL,
                                       "upload finished but device did not mark completed=yes");
        }
        return QUADERNO_OK;
    }
    if (got == 0 || ack->current_bytes <= prev_offset)
        return q_session_set_error(dev, QUADERNO_ERR_HTTP, 200, NULL, "upload stalled");
    if (ack->current_bytes == prev_offset + (int64_t)got) return QUADERNO_OK;

    if (!seek_file) {
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "device acknowledged partial chunk (%lld vs %lld) on non-seekable stream",
                                   (long long)ack->current_bytes, (long long)(prev_offset + (int64_t)got));
    }
    if (seek_upload_file(seek_file, ack->current_bytes) != 0) {
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL,
                                   "failed to seek upload file to offset %lld",
                                   (long long)ack->current_bytes);
    }
    return QUADERNO_OK;
}

quaderno_err_t q_transfer_send_chunked_multipart(quaderno_t *dev, const char *base_path,
                                                 const char *filename, const char *extra_qs,
                                                 int64_t total_bytes, quaderno_read_cb rcb,
                                                 void *rud, FILE *seek_file,
                                                 quaderno_upload_result_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!base_path)
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    if (total_bytes < 0)
        return q_session_set_error(dev, QUADERNO_ERR_INVALID_ARG, 0, NULL, "negative total_bytes");
    uint8_t *chunk = malloc(QUADERNO_UPLOAD_CHUNK);
    if (!chunk)
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    int64_t offset = 0;
    quaderno_err_t rc = QUADERNO_OK;

    while (1) {
        size_t got = 0;
        if (read_upload_chunk(chunk, QUADERNO_UPLOAD_CHUNK, total_bytes - offset,
                              rcb, rud, &got) != 0) {
            rc = q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "upload read callback failed");
            break;
        }
        if (got == 0 && offset < total_bytes) {
            rc = q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL,
                                     "unexpected EOF from upload source at offset %lld of %lld",
                                     (long long)offset, (long long)total_bytes);
            break;
        }

        qbuf_t url, ctype, body;
        int brc = build_multipart_chunk(base_path, filename, extra_qs, offset, total_bytes,
                                        chunk, got, &url, &ctype, &body);
        if (brc != 0) {
            qbuf_free(&url); qbuf_free(&ctype); qbuf_free(&body);
            rc = q_session_set_error(dev, brc == -2 ? QUADERNO_ERR_CRYPTO : QUADERNO_ERR_NOMEM,
                                     0, NULL,
                                     brc == -2 ? "multipart boundary RNG failed" : "out of memory");
            break;
        }

        qhttp_resp_t r;
        memset(&r, 0, sizeof(r));
        rc = q_session_call_raw(dev, "PUT", url.data, ctype.data, body.data, body.len,
                                NULL, NULL, NULL, &r);
        qbuf_free(&url); qbuf_free(&ctype); qbuf_free(&body);
        if (rc != QUADERNO_OK) break;

        quaderno_upload_result_t ack;
        rc = parse_upload_ack(dev, &r, &ack);
        qhttp_resp_free(&r);
        if (rc != QUADERNO_OK) break;
        if (out) *out = ack;

        int done = 0;
        rc = validate_and_sync_offset(dev, seek_file, offset, got, &ack, total_bytes, &done);
        if (rc != QUADERNO_OK || done) break;
        offset = ack.current_bytes;
    }

    free(chunk);
    return rc;
}
