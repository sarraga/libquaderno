/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * api.c — All QUADERNO Web API v2.1 endpoints (documents, folders, search,
 * streaming transfer, annotations, attributes, viewer, note templates,
 * configs, Wi-Fi, pen buttons, certs, power, indications, firmware, notify).
 */

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#  include <sys/stat.h>
#endif

#define QUADERNO_UPLOAD_CHUNK (8u * 1024u * 1024u)

/* --- JSON parsing helpers ----------------------------------------------------- */

static int dup_opt_str(const char *src, char **dst) {
    if (!src) { *dst = NULL; return 0; }
    *dst = q_strdup(src);
    return *dst ? 0 : -1;
}

static quaderno_err_t parse_entry(const qjson_val_t *j, quaderno_entry_t *out,
                                  quaderno_error_t *err) {
    memset(out, 0, sizeof(*out));
    out->file_size = -1;
    out->total_pages = -1;
    out->current_page = -1;
    if (!qjson_is_obj(j)) {
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "entry is not a JSON object");
    }
    const char *eid = qjson_str(j, "entry_id");
    if (!eid) {
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "entry missing text 'entry_id'");
    }

    const char *s_name = NULL, *s_path = NULL, *s_type = NULL, *s_parent = NULL;
    const char *s_ext = NULL, *s_title = NULL, *s_author = NULL, *s_dtype = NULL;
    const char *s_rev = NULL, *s_hash = NULL, *s_cdate = NULL, *s_mdate = NULL, *s_rdate = NULL;
    if (qjson_opt_str(j, "entry_name", &s_name) != 0
        || qjson_opt_str(j, "entry_path", &s_path) != 0
        || qjson_opt_str(j, "entry_type", &s_type) != 0
        || qjson_opt_str(j, "parent_folder_id", &s_parent) != 0
        || qjson_opt_str(j, "ext_id", &s_ext) != 0
        || qjson_opt_str(j, "title", &s_title) != 0
        || qjson_opt_str(j, "author", &s_author) != 0
        || qjson_opt_str(j, "document_type", &s_dtype) != 0
        || qjson_opt_str(j, "file_revision", &s_rev) != 0
        || qjson_opt_str(j, "file_hash", &s_hash) != 0
        || qjson_opt_str(j, "created_date", &s_cdate) != 0
        || qjson_opt_str(j, "modified_date", &s_mdate) != 0
        || qjson_opt_str(j, "reading_date", &s_rdate) != 0) {
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "entry has non-text metadata field");
    }

    if (dup_opt_str(eid, &out->id) != 0
        || dup_opt_str(s_name, &out->name) != 0
        || dup_opt_str(s_path, &out->path) != 0
        || dup_opt_str(s_type, &out->type) != 0
        || dup_opt_str(s_parent, &out->parent_id) != 0
        || dup_opt_str(s_ext, &out->ext_id) != 0
        || dup_opt_str(s_title, &out->title) != 0
        || dup_opt_str(s_author, &out->author) != 0
        || dup_opt_str(s_dtype, &out->document_type) != 0
        || dup_opt_str(s_rev, &out->revision) != 0
        || dup_opt_str(s_hash, &out->file_hash) != 0
        || dup_opt_str(s_cdate, &out->created_date) != 0
        || dup_opt_str(s_mdate, &out->modified_date) != 0
        || dup_opt_str(s_rdate, &out->reading_date) != 0) {
        quaderno_entry_free(out);
        return q_err_set(err, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    if (out->path) {
        size_t n = strlen(out->path);
        while (n > 0 && out->path[n - 1] == '/') out->path[--n] = '\0';
    }
    int64_t v = 0;
    if (qjson_int64(j, "file_size", &v) == 0) out->file_size = v;
    if (qjson_int64(j, "total_page", &v) == 0) out->total_pages = (int)v;
    if (qjson_int64(j, "current_page", &v) == 0) out->current_page = (int)v;
    return QUADERNO_OK;
}

static quaderno_err_t call_json_obj(quaderno_t *dev, const char *method, const char *path,
                                    const char *body, qjson_doc_t **doc_out,
                                    const qjson_val_t **root_out) {
    if (!path)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, method, path,
                                   body ? "application/json" : NULL,
                                   body, body ? strlen(body) : 0,
                                   NULL, NULL, NULL, &r, 1);
    if (rc != QUADERNO_OK) return rc;
    qjson_doc_t *doc = qjson_parse(r.body.data ? r.body.data : "", r.body.len);
    qhttp_resp_free(&r);
    const qjson_val_t *root = qjson_root(doc);
    if (!doc || !qjson_is_obj(root)) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "%s %s: expected JSON object", method, path);
    }
    *doc_out = doc;
    *root_out = root;
    return QUADERNO_OK;
}

static quaderno_err_t call_empty(quaderno_t *dev, const char *method, const char *path,
                                 const char *body) {
    if (!path)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, method, path,
                                   body ? "application/json" : NULL,
                                   body, body ? strlen(body) : 0,
                                   NULL, NULL, NULL, &r, 1);
    qhttp_resp_free(&r);
    return rc;
}

static void norm_remote_path(const char *path, qbuf_t *out) {
    qbuf_init(out);
    if (!path) { qbuf_append_str(out, "Document"); return; }
    while (*path == '/') path++;
    size_t len = strlen(path);
    while (len > 0 && path[len - 1] == '/') len--;
    if (len == 0) { qbuf_append_str(out, "Document"); return; }
    if ((len == 8 && memcmp(path, "Document", 8) == 0)
        || (len > 8 && memcmp(path, "Document/", 9) == 0)) {
        qbuf_append(out, path, len);
    } else {
        qbuf_append_str(out, "Document/");
        qbuf_append(out, path, len);
    }
}

/* --- Lookup, listing & search ------------------------------------------------- */

quaderno_err_t quaderno_resolve(quaderno_t *dev, const char *path, int use_v2,
                                quaderno_entry_t *out) {
    if (!dev || !path || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t np, url;
    norm_remote_path(path, &np);
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/resolve/entry/path/" : "/resolve/entry/");
    qbuf_append_url_enc(&url, np.data);
    qbuf_free(&np);

    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(j, out, &dev->last_error);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_resolve_ext_id(quaderno_t *dev, const char *ext_id,
                                       quaderno_entry_t *out) {
    if (!dev || !ext_id || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/resolve/entry/ext_id/");
    qbuf_append_url_enc(&url, ext_id);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(j, out, &dev->last_error);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_get_document(quaderno_t *dev, const char *doc_id, int use_v2,
                                     quaderno_entry_t *out) {
    if (!dev || !doc_id || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/documents2/" : "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(j, out, &dev->last_error);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_get_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                   quaderno_entry_t *out) {
    if (!dev || !folder_id || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/folders2/" : "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(j, out, &dev->last_error);
    qjson_free(doc);
    return rc;
}

static int entry_list_contains_id(const quaderno_entry_list_t *list, const char *id) {
    if (!id) return 0;
    for (size_t k = 0; k < list->count; ++k) {
        if (list->items[k].id && strcmp(list->items[k].id, id) == 0) return 1;
    }
    return 0;
}

static int entry_list_append(quaderno_entry_list_t *list, size_t *cap,
                             const quaderno_entry_t *entry) {
    if (list->count == *cap) {
        size_t ncap = *cap ? *cap * 2 : 16;
        quaderno_entry_t *ni = realloc(list->items, ncap * sizeof(*ni));
        if (!ni) return -1;
        list->items = ni;
        *cap = ncap;
    }
    list->items[list->count++] = *entry;
    return 0;
}

static quaderno_err_t ingest_entry_page(quaderno_t *dev, const qjson_val_t *arr,
                                        size_t max_limit, quaderno_entry_list_t *out,
                                        size_t *cap, size_t *added_out) {
    *added_out = 0;
    qjson_arr_iter_t it;
    qjson_arr_iter_init(arr, &it);
    const qjson_val_t *elem;
    while ((elem = qjson_arr_iter_next(&it)) != NULL) {
        if (max_limit > 0 && out->count >= max_limit) break;
        quaderno_entry_t parsed;
        quaderno_err_t rc = parse_entry(elem, &parsed, &dev->last_error);
        if (rc != QUADERNO_OK) return rc;
        if (entry_list_contains_id(out, parsed.id)) {
            quaderno_entry_free(&parsed);
            continue;
        }
        if (entry_list_append(out, cap, &parsed) != 0) {
            quaderno_entry_free(&parsed);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        (*added_out)++;
    }
    return QUADERNO_OK;
}

/**
 * Paginate through a listing or search endpoint in 500-item slices until
 * exhausted, max_limit is reached, or a page adds zero unseen entry_ids
 * (deduplication guards against firmware infinite-pagination bugs).
 *
 * @param dev       Active session handle.
 * @param base_url  Endpoint path with optional existing query string.
 * @param max_limit Maximum entries to collect (0 = unlimited).
 * @param out       [out] Populated list; cleared and freed automatically on error.
 */
static quaderno_err_t fetch_paged_entries(quaderno_t *dev, const char *base_url,
                                          size_t max_limit, quaderno_entry_list_t *out) {
    memset(out, 0, sizeof(*out));
    if (!base_url)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    size_t cap = 0;
    const char *sep = strchr(base_url, '?') ? "&" : "?";

    while (1) {
        qbuf_t page;
        qbuf_init(&page);
        qbuf_append_fmt(&page, "%s%soffset=%zu&limit=500", base_url, sep, out->count);
        qjson_doc_t *doc = NULL;
        const qjson_val_t *j = NULL;
        quaderno_err_t rc = call_json_obj(dev, "GET", page.data, NULL, &doc, &j);
        qbuf_free(&page);
        if (rc != QUADERNO_OK) { quaderno_entry_list_free(out); return rc; }

        const qjson_val_t *arr = qjson_get(j, "entry_list");
        if (!qjson_is_arr(arr)) {
            qjson_free(doc);
            quaderno_entry_list_free(out);
            return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                             "missing entry_list array");
        }
        size_t got = qjson_arr_len(arr);
        int64_t total = (int64_t)(out->count + got);
        qjson_int64(j, "count", &total);
        out->total_count = total > 0 ? (size_t)total : 0;

        size_t added = 0;
        rc = ingest_entry_page(dev, arr, max_limit, out, &cap, &added);
        qjson_free(doc);
        if (rc != QUADERNO_OK) { quaderno_entry_list_free(out); return rc; }
        if (got == 0 || added == 0 || out->count >= out->total_count
            || (max_limit > 0 && out->count >= max_limit))
            break;
    }
    return QUADERNO_OK;
}

quaderno_err_t quaderno_list_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                    const char *order_type, const char *fields,
                                    quaderno_entry_list_t *out) {
    if (!dev || !folder_id || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    qbuf_append_str(&url, use_v2 ? "/entries2" : "/entries");
    int has_q = 0;
    if (order_type && order_type[0]) {
        qbuf_append_str(&url, has_q++ ? "&order_type=" : "?order_type=");
        qbuf_append_url_enc(&url, order_type);
    }
    if (fields && fields[0]) {
        qbuf_append_str(&url, has_q++ ? "&fields=" : "?fields=");
        qbuf_append_url_enc(&url, fields);
    }
    quaderno_err_t rc = fetch_paged_entries(dev, url.data, 0, out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_search(quaderno_t *dev, const char *keyword,
                               const quaderno_search_opts_t *opts,
                               quaderno_entry_list_t *out) {
    if (!dev || !keyword || !out) return QUADERNO_ERR_INVALID_ARG;
    const char *target = (opts && opts->target) ? opts->target : "document_meta";
    const char *etype = (opts && opts->entry_type) ? opts->entry_type : "all";
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, (opts && opts->use_v2) ? "/documents2?" : "/documents?");
    qbuf_append_str(&url, "entry_type="); qbuf_append_url_enc(&url, etype);
    qbuf_append_str(&url, "&search_target="); qbuf_append_url_enc(&url, target);
    qbuf_append_str(&url, "&search_keyword="); qbuf_append_url_enc(&url, keyword);
    if (opts && opts->annotation_type) {
        qbuf_append_str(&url, "&annotation_type=");
        qbuf_append_url_enc(&url, opts->annotation_type);
    }
    if (opts && opts->origin_folder_id) {
        qbuf_append_str(&url, "&origin_folder_id=");
        qbuf_append_url_enc(&url, opts->origin_folder_id);
    }
    if (opts && opts->order_type) {
        qbuf_append_str(&url, "&order_type=");
        qbuf_append_url_enc(&url, opts->order_type);
    }
    if (opts && opts->fields) {
        qbuf_append_str(&url, "&fields=");
        qbuf_append_url_enc(&url, opts->fields);
    }
    quaderno_err_t rc = fetch_paged_entries(dev, url.data, opts ? opts->limit : 0, out);
    qbuf_free(&url);
    return rc;
}

/* --- Streaming download & multipart upload ------------------------------------ */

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

static quaderno_err_t download_stream(quaderno_t *dev, const char *path,
                                      int64_t range_start, int64_t range_end,
                                      quaderno_write_cb cb, void *ud, int64_t *bytes_out) {
    if (!dev || !cb) return QUADERNO_ERR_INVALID_ARG;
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
    count_stream_t cs = { cb, ud, 0 };
    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "GET", path, NULL, NULL, 0, extra.data,
                                   count_write_cb, &cs, &r, 1);
    qbuf_free(&extra);
    qhttp_resp_free(&r);
    if (rc == QUADERNO_OK && bytes_out) *bytes_out = cs.total;
    return rc;
}

quaderno_err_t quaderno_download(quaderno_t *dev, const char *doc_id,
                                 int64_t range_start, int64_t range_end,
                                 quaderno_write_cb cb, void *userdata, int64_t *bytes_out) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/file");
    quaderno_err_t rc = download_stream(dev, url.data, range_start, range_end, cb, userdata, bytes_out);
    qbuf_free(&url);
    return rc;
}

static int seek_upload_file(FILE *f, int64_t offset) {
#if defined(_WIN32)
    return _fseeki64(f, offset, SEEK_SET);
#else
    return fseeko(f, (off_t)offset, SEEK_SET);
#endif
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
    char boundary[37];
    q_crypto_uuid4(boundary);
    qbuf_init(url); qbuf_init(ctype); qbuf_init(body);
    int berr = 0;
    berr |= qbuf_append_fmt(ctype, "multipart/form-data; boundary=%s", boundary);
    berr |= qbuf_append_fmt(body,
                            "--%s\r\n"
                            "Content-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                            "Content-Type: application/octet-stream\r\n\r\n",
                            boundary, filename ? filename : "altair.pdf");
    berr |= qbuf_append(body, chunk, chunk_len);
    berr |= qbuf_append_fmt(body, "\r\n--%s--\r\n", boundary);
    berr |= qbuf_append_fmt(url, "%s?offset_bytes=%lld&total_bytes=%lld",
                            base_path, (long long)offset, (long long)total_bytes);
    if (extra_qs && extra_qs[0]) berr |= qbuf_append_fmt(url, "&%s", extra_qs);
    return (berr == 0 && url->data && ctype->data && body->data) ? 0 : -1;
}

static quaderno_err_t parse_upload_ack(const qhttp_resp_t *r, quaderno_upload_result_t *ack,
                                       quaderno_error_t *err) {
    memset(ack, 0, sizeof(*ack));
    qjson_doc_t *doc = qjson_parse(r->body.data ? r->body.data : "", r->body.len);
    const qjson_val_t *j = qjson_root(doc);
    if (!doc || !qjson_is_obj(j)) {
        qjson_free(doc);
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL, "invalid upload response JSON");
    }
    if (qjson_int64(j, "current_bytes", &ack->current_bytes) != 0) {
        qjson_free(doc);
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL,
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

static quaderno_err_t validate_and_sync_offset(FILE *seek_file, int64_t prev_offset, size_t got,
                                               const quaderno_upload_result_t *ack,
                                               int64_t total_bytes, int *done_out,
                                               quaderno_error_t *err) {
    *done_out = 0;
    if (ack->current_bytes < 0 || ack->current_bytes > total_bytes) {
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "upload returned out-of-range offset %lld (size %lld)",
                         (long long)ack->current_bytes, (long long)total_bytes);
    }
    if (ack->current_bytes >= total_bytes) {
        *done_out = 1;
        if (!ack->completed) {
            return q_err_set(err, QUADERNO_ERR_HTTP, 200, NULL,
                             "upload finished but device did not mark completed=yes");
        }
        return QUADERNO_OK;
    }
    if (got == 0 || ack->current_bytes <= prev_offset)
        return q_err_set(err, QUADERNO_ERR_HTTP, 200, NULL, "upload stalled");
    if (ack->current_bytes == prev_offset + (int64_t)got) return QUADERNO_OK;

    if (!seek_file) {
        return q_err_set(err, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "device acknowledged partial chunk (%lld vs %lld) on non-seekable stream",
                         (long long)ack->current_bytes, (long long)(prev_offset + (int64_t)got));
    }
    if (seek_upload_file(seek_file, ack->current_bytes) != 0) {
        return q_err_set(err, QUADERNO_ERR_IO, 0, NULL,
                         "failed to seek upload file to offset %lld",
                         (long long)ack->current_bytes);
    }
    return QUADERNO_OK;
}

/**
 * Upload a payload in <= 8 MiB multipart/form-data chunks with offset verification:
 *
 *   offset = 0
 *   +--> read_upload_chunk(<= 8 MiB) --> build_multipart_chunk(offset, total)
 *   |            |
 *   |            v
 *   |    PUT base_path?offset_bytes=...&total_bytes=...  -->  parse_upload_ack()
 *   |            |
 *   |            v
 *   |    validate_and_sync_offset():
 *   |      - cur < 0 || cur > total        --> QUADERNO_ERR_PROTOCOL
 *   |      - cur >= total                  --> check completed=="yes", finish
 *   |      - got == 0 || cur <= prev       --> QUADERNO_ERR_HTTP ("upload stalled")
 *   |      - cur != prev + got (partial):
 *   |          * seek_file != NULL         --> fseeko(seek_file, cur) & loop
 *   |          * seek_file == NULL         --> QUADERNO_ERR_PROTOCOL (cannot rewind)
 *   +---- offset = cur --------------------+
 *
 * @param seek_file Backing FILE* for local-file uploads (enables rewind), or NULL for streams.
 * @param out       [out] Optional final server acknowledgment (may be NULL).
 */
static quaderno_err_t send_chunked_multipart(quaderno_t *dev, const char *base_path,
                                             const char *filename, const char *extra_qs,
                                             int64_t total_bytes, quaderno_read_cb rcb, void *rud,
                                             FILE *seek_file, quaderno_upload_result_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!base_path)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    if (total_bytes < 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_INVALID_ARG, 0, NULL, "negative total_bytes");
    uint8_t *chunk = malloc(QUADERNO_UPLOAD_CHUNK);
    if (!chunk) return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    int64_t offset = 0;
    quaderno_err_t rc = QUADERNO_OK;

    while (1) {
        size_t got = 0;
        if (read_upload_chunk(chunk, QUADERNO_UPLOAD_CHUNK, total_bytes - offset, rcb, rud, &got) != 0) {
            rc = q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "upload read callback failed");
            break;
        }

        qbuf_t url, ctype, body;
        if (build_multipart_chunk(base_path, filename, extra_qs, offset, total_bytes,
                                  chunk, got, &url, &ctype, &body) != 0) {
            qbuf_free(&url); qbuf_free(&ctype); qbuf_free(&body);
            rc = q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
            break;
        }

        qhttp_resp_t r;
        memset(&r, 0, sizeof(r));
        rc = qhttp_call(dev, "PUT", url.data, ctype.data, body.data, body.len,
                        NULL, NULL, NULL, &r, 1);
        qbuf_free(&url); qbuf_free(&ctype); qbuf_free(&body);
        if (rc != QUADERNO_OK) break;

        quaderno_upload_result_t ack;
        rc = parse_upload_ack(&r, &ack, &dev->last_error);
        qhttp_resp_free(&r);
        if (rc != QUADERNO_OK) break;
        if (out) *out = ack;

        int done = 0;
        rc = validate_and_sync_offset(seek_file, offset, got, &ack, total_bytes,
                                      &done, &dev->last_error);
        if (rc != QUADERNO_OK || done) break;
        offset = ack.current_bytes;
    }

    free(chunk);
    return rc;
}

static quaderno_ssize_t file_read_cb(void *buf, size_t len, void *ud) {
    FILE *f = (FILE *)ud;
    size_t n = fread(buf, 1, len, f);
    if (n == 0 && ferror(f)) return -1;
    return (quaderno_ssize_t)n;
}

static int open_file_for_upload(const char *path, FILE **f_out, int64_t *size_out) {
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

static quaderno_err_t upload_stream_internal(quaderno_t *dev, const char *parent_folder_id,
                                             const char *file_name, const char *ext_id,
                                             int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                                             FILE *seek_file, char *doc_id_out, size_t doc_id_cap) {
    if (!dev || !parent_folder_id || !file_name || !cb || total_bytes < 0)
        return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    int berr = 0;
    berr |= qbuf_append_str(&body, "{\"parent_folder_id\":");
    berr |= qbuf_append_json_str(&body, parent_folder_id);
    berr |= qbuf_append_str(&body, ",\"file_name\":");
    berr |= qbuf_append_json_str(&body, file_name);
    if (ext_id) {
        berr |= qbuf_append_str(&body, ",\"ext_id\":");
        berr |= qbuf_append_json_str(&body, ext_id);
    } else {
        berr |= qbuf_append_str(&body, ",\"document_source\":\"\"");
    }
    berr |= qbuf_append_str(&body, "}");
    if (berr != 0 || !body.data) {
        qbuf_free(&body);
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", ext_id ? "/documents2" : "/documents",
                                      body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;

    const char *did = qjson_str(j, "document_id");
    if (!did) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing document_id");
    }
    char *doc_id = q_strdup(did);
    qjson_free(doc);
    if (!doc_id)
        return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    qbuf_t path;
    qbuf_init(&path);
    qbuf_append_str(&path, "/documents/");
    qbuf_append_url_enc(&path, doc_id);
    qbuf_append_str(&path, "/file");

    rc = send_chunked_multipart(dev, path.data, "altair.pdf", NULL, total_bytes, cb, userdata,
                                seek_file, NULL);
    qbuf_free(&path);
    if (rc != QUADERNO_OK) {
        quaderno_error_t saved = dev->last_error;
        quaderno_delete_document(dev, doc_id, NULL);
        dev->last_error = saved;
        free(doc_id);
        return rc;
    }
    if (doc_id_out && doc_id_cap > 0) q_strlcpy(doc_id_out, doc_id, doc_id_cap);
    free(doc_id);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_upload_stream(quaderno_t *dev, const char *parent_folder_id,
                                      const char *file_name, const char *ext_id,
                                      int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                                      char *doc_id_out, size_t doc_id_cap) {
    return upload_stream_internal(dev, parent_folder_id, file_name, ext_id,
                                  total_bytes, cb, userdata, NULL, doc_id_out, doc_id_cap);
}

quaderno_err_t quaderno_upload_file(quaderno_t *dev, const char *parent_folder_id,
                                    const char *file_name, const char *ext_id,
                                    const char *local_path,
                                    char *doc_id_out, size_t doc_id_cap) {
    if (!dev || !local_path) return QUADERNO_ERR_INVALID_ARG;
    FILE *f = NULL;
    int64_t sz = 0;
    if (open_file_for_upload(local_path, &f, &sz) != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_path);
    quaderno_err_t rc = upload_stream_internal(dev, parent_folder_id, file_name, ext_id,
                                               sz, file_read_cb, f, f, doc_id_out, doc_id_cap);
    fclose(f);
    return rc;
}

quaderno_err_t quaderno_replace_file(quaderno_t *dev, const char *doc_id,
                                     const char *local_path, const char *target_revision,
                                     const char *file_hash, quaderno_upload_result_t *out) {
    if (!dev || !doc_id || !local_path) return QUADERNO_ERR_INVALID_ARG;
    FILE *f = NULL;
    int64_t sz = 0;
    if (open_file_for_upload(local_path, &f, &sz) != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_path);
    qbuf_t path, eqs;
    qbuf_init(&path); qbuf_init(&eqs);
    qbuf_append_str(&path, "/documents/");
    qbuf_append_url_enc(&path, doc_id);
    qbuf_append_str(&path, "/file");
    if (target_revision) {
        qbuf_append_str(&eqs, "target_revision=");
        qbuf_append_url_enc(&eqs, target_revision);
    }
    if (file_hash) {
        if (eqs.len > 0) qbuf_append_str(&eqs, "&");
        qbuf_append_str(&eqs, "file_hash=");
        qbuf_append_url_enc(&eqs, file_hash);
    }
    quaderno_err_t rc = send_chunked_multipart(dev, path.data, "altair.pdf",
                                               eqs.len ? eqs.data : NULL,
                                               sz, file_read_cb, f, f, out);
    fclose(f);
    qbuf_free(&path); qbuf_free(&eqs);
    return rc;
}

quaderno_err_t quaderno_update_document(quaderno_t *dev, const char *doc_id,
                                        const char *file_name, const char *parent_folder_id,
                                        const char *ext_id) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, ext_id ? "/documents2/" : "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&body, "{");
    int first = 1;
    if (file_name) {
        qbuf_append_str(&body, first ? "\"file_name\":" : ",\"file_name\":");
        qbuf_append_json_str(&body, file_name); first = 0;
    }
    if (parent_folder_id) {
        qbuf_append_str(&body, first ? "\"parent_folder_id\":" : ",\"parent_folder_id\":");
        qbuf_append_json_str(&body, parent_folder_id); first = 0;
    }
    if (ext_id) {
        qbuf_append_str(&body, first ? "\"ext_id\":" : ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    }
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_copy_document(quaderno_t *dev, const char *doc_id,
                                      const char *parent_folder_id, const char *file_name,
                                      char *new_doc_id_out, size_t new_doc_id_cap) {
    if (!dev || !doc_id || !parent_folder_id || !file_name) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/copy");
    qbuf_append_str(&body, "{\"parent_folder_id\":");
    qbuf_append_json_str(&body, parent_folder_id);
    qbuf_append_str(&body, ",\"file_name\":");
    qbuf_append_json_str(&body, file_name);
    qbuf_append_str(&body, "}");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", url.data, body.data, &doc, &j);
    qbuf_free(&url); qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    const char *nid = qjson_str(j, "document_id");
    if (new_doc_id_out && new_doc_id_cap > 0) q_strlcpy(new_doc_id_out, nid ? nid : "", new_doc_id_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_delete_document(quaderno_t *dev, const char *doc_id,
                                        const char *target_revision) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    if (target_revision) {
        qbuf_append_str(&body, "{\"target_revision\":");
        qbuf_append_json_str(&body, target_revision);
        qbuf_append_str(&body, "}");
    }
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data, target_revision ? body.data : NULL);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_create_folder(quaderno_t *dev, const char *parent_folder_id,
                                      const char *folder_name, const char *ext_id,
                                      char *folder_id_out, size_t folder_id_cap) {
    if (!dev || !parent_folder_id || !folder_name) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"parent_folder_id\":");
    qbuf_append_json_str(&body, parent_folder_id);
    qbuf_append_str(&body, ",\"folder_name\":");
    qbuf_append_json_str(&body, folder_name);
    if (ext_id) {
        qbuf_append_str(&body, ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    }
    qbuf_append_str(&body, "}");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", ext_id ? "/folders2" : "/folders", body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    const char *fid = qjson_str(j, "folder_id");
    if (!fid) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing folder_id");
    }
    if (folder_id_out && folder_id_cap > 0) q_strlcpy(folder_id_out, fid, folder_id_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_update_folder(quaderno_t *dev, const char *folder_id,
                                      const char *folder_name, const char *parent_folder_id,
                                      const char *ext_id) {
    if (!dev || !folder_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, ext_id ? "/folders2/" : "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    qbuf_append_str(&body, "{");
    int first = 1;
    if (folder_name) {
        qbuf_append_str(&body, first ? "\"folder_name\":" : ",\"folder_name\":");
        qbuf_append_json_str(&body, folder_name); first = 0;
    }
    if (parent_folder_id) {
        qbuf_append_str(&body, first ? "\"parent_folder_id\":" : ",\"parent_folder_id\":");
        qbuf_append_json_str(&body, parent_folder_id); first = 0;
    }
    if (ext_id) {
        qbuf_append_str(&body, first ? "\"ext_id\":" : ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    }
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_delete_folder(quaderno_t *dev, const char *folder_id, int force) {
    if (!dev || !folder_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data,
                                   force ? "{\"force_delete_flag\":\"true\"}" : NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_download_annotation(quaderno_t *dev, const char *doc_id, int page,
                                            quaderno_write_cb cb, void *userdata,
                                            int64_t *bytes_out) {
    if (!dev || !doc_id || page <= 0) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_fmt(&url, "/annotations/%d", page);
    quaderno_err_t rc = download_stream(dev, url.data, -1, -1, cb, userdata, bytes_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_get_attribute_json(quaderno_t *dev, const char *doc_id, char **json_out) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    quaderno_err_t rc = quaderno_request_json(dev, "GET", url.data, NULL, json_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_set_attribute_json(quaderno_t *dev, const char *doc_id, const char *json) {
    if (!dev || !doc_id || !json) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, json);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_delete_attribute(quaderno_t *dev, const char *doc_id) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

/* --- Viewer & note templates -------------------------------------------------- */

quaderno_err_t quaderno_open(quaderno_t *dev, const char *doc_id, int page) {
    if (!dev || !doc_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"document_id\":");
    qbuf_append_json_str(&body, doc_id);
    if (page > 0) qbuf_append_fmt(&body, ",\"page\":\"%d\"", page);
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT",
                                   page > 0 ? "/viewer/controls/open2" : "/viewer/controls/open",
                                   body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_open_confirm(quaderno_t *dev, const char *doc_id, int page,
                                     const quaderno_confirm_dialog_t *dialog) {
    if (!dev || !doc_id || !dialog) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"document_id\":");
    qbuf_append_json_str(&body, doc_id);
    if (page > 0) qbuf_append_fmt(&body, ",\"page\":\"%d\"", page);
    qbuf_append_str(&body, ",\"confirm_dialog_params\":{\"title\":");
    qbuf_append_json_str(&body, dialog->title);
    qbuf_append_str(&body, ",\"message\":");
    qbuf_append_json_str(&body, dialog->message);
    qbuf_append_str(&body, ",\"positive_button_caption\":");
    qbuf_append_json_str(&body, dialog->positive_button_caption);
    qbuf_append_str(&body, ",\"negative_button_caption\":");
    qbuf_append_json_str(&body, dialog->negative_button_caption);
    qbuf_append_str(&body, "}}");
    quaderno_err_t rc = call_empty(dev, "PUT", "/viewer/controls/open2_confirm", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_show_documents_view(quaderno_t *dev, const char *view_type,
                                            const char *order_type) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"view_type\":");
    qbuf_append_json_str(&body, view_type ? view_type : "list");
    qbuf_append_str(&body, ",\"order_type\":");
    qbuf_append_json_str(&body, order_type ? order_type : "reading_date_desc");
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", "/viewer/controls/transfer/documents_view", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_show_folder_view(quaderno_t *dev, const char *folder_id,
                                         const char *view_type, const char *order_type) {
    if (!dev || !folder_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"folder_id\":");
    qbuf_append_json_str(&body, folder_id);
    qbuf_append_str(&body, ",\"view_type\":");
    qbuf_append_json_str(&body, view_type ? view_type : "list");
    qbuf_append_str(&body, ",\"order_type\":");
    qbuf_append_json_str(&body, order_type ? order_type : "entry_name_asc");
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", "/viewer/controls/transfer/folder_view", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_current_viewing(quaderno_t *dev, quaderno_viewing_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/viewer/status/current_viewing", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    q_strlcpy(out->orientation, qjson_str(j, "orientation"), sizeof(out->orientation));
    q_strlcpy(out->view_mode, qjson_str(j, "view_mode"), sizeof(out->view_mode));
    const qjson_val_t *arr = qjson_get(j, "views");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->views = calloc(acount, sizeof(*out->views));
        if (!out->views) {
            qjson_free(doc);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *v;
        size_t i = 0;
        while ((v = qjson_arr_iter_next(&it)) != NULL && i < acount) {
            out->views[i].entry_id = q_strdup(qjson_str(v, "entry_id"));
            out->views[i].entry_path = q_strdup(qjson_str(v, "entry_path"));
            out->views[i].ext_id = q_strdup(qjson_str(v, "ext_id"));
            out->views[i].title = q_strdup(qjson_str(v, "title"));
            out->views[i].display_mode = q_strdup(qjson_str(v, "display_mode"));
            out->views[i].position = q_strdup(qjson_str(v, "position"));
            int64_t n = 0;
            if (qjson_int64(v, "current_page", &n) == 0) out->views[i].current_page = (int)n;
            if (qjson_int64(v, "total_page", &n) == 0) out->views[i].total_pages = (int)n;
            i++;
        }
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_preset_marks(quaderno_t *dev, char ***marks_out, size_t *count_out) {
    if (!dev || !marks_out || !count_out) return QUADERNO_ERR_INVALID_ARG;
    *marks_out = NULL; *count_out = 0;
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/viewer/status/preset_marks", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "pattern_list");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        char **list = calloc(acount, sizeof(char *));
        if (!list) {
            qjson_free(doc);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        size_t n = 0;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *elem;
        while ((elem = qjson_arr_iter_next(&it)) != NULL && n < acount) {
            const char *p = qjson_str(elem, "pattern");
            if (p) {
                char *dup = q_strdup(p);
                if (!dup) {
                    quaderno_string_list_free(list, n);
                    qjson_free(doc);
                    return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
                }
                list[n++] = dup;
            }
        }
        *marks_out = list;
        *count_out = n;
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

static void parse_template(const qjson_val_t *j, quaderno_template_t *out) {
    memset(out, 0, sizeof(*out));
    out->id = q_strdup(qjson_str(j, "note_template_id"));
    out->name = q_strdup(qjson_str(j, "template_name"));
    out->created_date = q_strdup(qjson_str(j, "created_date"));
    const char *m = qjson_str(j, "is_modifiable");
    out->is_modifiable = (m && strcmp(m, "true") == 0) ? 1 : 0;
}

quaderno_err_t quaderno_list_templates(quaderno_t *dev, quaderno_template_list_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/viewer/configs/note_templates", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "template_list");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->items = calloc(acount, sizeof(*out->items));
        if (!out->items) {
            qjson_free(doc);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *elem;
        size_t i = 0;
        while ((elem = qjson_arr_iter_next(&it)) != NULL && i < acount)
            parse_template(elem, &out->items[i++]);
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_get_template(quaderno_t *dev, const char *template_id,
                                     quaderno_template_t *out) {
    if (!dev || !template_id || !out) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    parse_template(j, out);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_upload_template(quaderno_t *dev, const char *template_name,
                                        const char *local_pdf_path,
                                        char *template_id_out, size_t template_id_cap) {
    if (!dev || !template_name || !local_pdf_path) return QUADERNO_ERR_INVALID_ARG;
    FILE *f = NULL;
    int64_t sz = 0;
    if (open_file_for_upload(local_pdf_path, &f, &sz) != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_pdf_path);

    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"template_name\":");
    qbuf_append_json_str(&body, template_name);
    qbuf_append_str(&body, "}");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", "/viewer/configs/note_templates", body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) { fclose(f); return rc; }

    const char *tid_s = qjson_str(j, "note_template_id");
    char *tid = q_strdup(tid_s);
    qjson_free(doc);
    if (!tid) { fclose(f); return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing note_template_id"); }

    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, tid);
    qbuf_append_str(&url, "/file");
    rc = send_chunked_multipart(dev, url.data, "template.pdf", NULL, sz, file_read_cb, f, f, NULL);
    fclose(f);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) {
        quaderno_error_t saved = dev->last_error;
        quaderno_delete_template(dev, tid);
        dev->last_error = saved;
        free(tid);
        return rc;
    }
    if (template_id_out && template_id_cap > 0) q_strlcpy(template_id_out, tid, template_id_cap);
    free(tid);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_rename_template(quaderno_t *dev, const char *template_id,
                                        const char *new_name) {
    if (!dev || !template_id || !new_name) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    qbuf_append_str(&body, "{\"template_name\":");
    qbuf_append_json_str(&body, new_name);
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_delete_template(quaderno_t *dev, const char *template_id) {
    if (!dev || !template_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

/* --- System status, configs, Wi-Fi, pen buttons & certs ----------------------- */

quaderno_err_t quaderno_battery(quaderno_t *dev, quaderno_battery_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->level = -1;
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/status/battery", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    int64_t lvl = -1;
    if (qjson_int64(j, "level", &lvl) == 0) out->level = (int)lvl;
    q_strlcpy(out->status, qjson_str(j, "status"), sizeof(out->status));
    q_strlcpy(out->health, qjson_str(j, "health"), sizeof(out->health));
    q_strlcpy(out->plugged, qjson_str(j, "plugged"), sizeof(out->plugged));
    q_strlcpy(out->pen, qjson_str(j, "pen"), sizeof(out->pen));
    q_strlcpy(out->icon_type, qjson_str(j, "icon_type"), sizeof(out->icon_type));
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_storage(quaderno_t *dev, quaderno_storage_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/status/storage", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    qjson_int64(j, "capacity", &out->capacity);
    qjson_int64(j, "available", &out->available);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_firmware_version(quaderno_t *dev, char *ver_out, size_t ver_cap,
                                         char *model_out, size_t model_cap) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/status/firmware_version", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    if (ver_out && ver_cap > 0) q_strlcpy(ver_out, qjson_str(j, "value"), ver_cap);
    if (model_out && model_cap > 0) q_strlcpy(model_out, qjson_str(j, "model_name"), model_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_mac_address(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/status/mac_address", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    q_strlcpy(out, qjson_str(j, "value"), out_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_document_process_json(quaderno_t *dev, char **json_out) {
    return quaderno_request_json(dev, "GET", "/system/status/document_process", NULL, json_out);
}

quaderno_err_t quaderno_abort_document_process(quaderno_t *dev, const char *content_id) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/abort_document_process");
    if (content_id) {
        qbuf_append_str(&url, "?content_id=");
        qbuf_append_url_enc(&url, content_id);
    }
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

static const char *config_wire_key(const char *key) {
    if (strcmp(key, "use_mode") == 0) return "use_mode";
    if (strcmp(key, "annotations_permission") == 0) return "deletable";
    return "value";
}

quaderno_err_t quaderno_get_configs_json(quaderno_t *dev, int version, char **json_out) {
    const char *path = (version == 1) ? "/system/configs"
                     : (version == 2) ? "/system/configs2"
                     : "/system/configs3";
    return quaderno_request_json(dev, "GET", path, NULL, json_out);
}

quaderno_err_t quaderno_get_config(quaderno_t *dev, const char *key, char *out, size_t out_cap) {
    if (!dev || !key || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/");
    qbuf_append_url_enc(&url, key);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    const char *v = qjson_str(j, config_wire_key(key));
    if (!v) {
        qjson_free(doc);
        return q_err_set(&dev->last_error, QUADERNO_ERR_PROTOCOL, 200, NULL,
                         "config %s missing expected field", key);
    }
    q_strlcpy(out, v, out_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_set_config(quaderno_t *dev, const char *key, const char *value) {
    if (!dev || !key || !value) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url); qbuf_init(&body);
    qbuf_append_str(&url, "/system/configs/");
    qbuf_append_url_enc(&url, key);
    qbuf_append_fmt(&body, "{\"%s\":", config_wire_key(key));
    qbuf_append_json_str(&body, value);
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_set_time(quaderno_t *dev, const char *iso8601_utc) {
    return quaderno_set_config(dev, "datetime", iso8601_utc);
}

static void parse_wifi_ap(const qjson_val_t *j, quaderno_wifi_ap_t *out) {
    memset(out, 0, sizeof(*out));
    const char *raw_ssid = qjson_str(j, "ssid");
    if (raw_ssid) quaderno_decode_ssid(raw_ssid, out->ssid, sizeof(out->ssid));
    q_strlcpy(out->security, qjson_str(j, "security"), sizeof(out->security));
    q_strlcpy(out->frequency_band, qjson_str(j, "frequency_band"), sizeof(out->frequency_band));
    q_strlcpy(out->rssi_level, qjson_str(j, "rssi_level"), sizeof(out->rssi_level));
    q_strlcpy(out->state, qjson_str(j, "state"), sizeof(out->state));
}

quaderno_err_t quaderno_wifi_state(quaderno_t *dev, quaderno_wifi_ap_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/status/wifi_state", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    parse_wifi_ap(j, out);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_wifi_scan(quaderno_t *dev, quaderno_wifi_ap_list_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", "/system/controls/wifi_accesspoints/scan", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "aplist");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->items = calloc(acount, sizeof(*out->items));
        if (!out->items) {
            qjson_free(doc);
            return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *elem;
        size_t i = 0;
        while ((elem = qjson_arr_iter_next(&it)) != NULL && i < acount)
            parse_wifi_ap(elem, &out->items[i++]);
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_wifi_list_json(quaderno_t *dev, char **json_out) {
    return quaderno_request_json(dev, "GET", "/system/configs/wifi_accesspoints", NULL, json_out);
}

static void add_opt_field(qbuf_t *b, const char *k, const char *v) {
    if (!v) return;
    qbuf_append_fmt(b, ",\"%s\":", k);
    qbuf_append_json_str(b, v);
}

quaderno_err_t quaderno_wifi_add(quaderno_t *dev, const quaderno_wifi_config_t *cfg) {
    if (!dev || !cfg || !cfg->ssid || !cfg->security) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"ssid\":"); qbuf_append_json_str(&body, cfg->ssid);
    qbuf_append_str(&body, ",\"security\":"); qbuf_append_json_str(&body, cfg->security);
    add_opt_field(&body, "passwd", cfg->passwd);
    add_opt_field(&body, "dhcp", cfg->dhcp ? cfg->dhcp : "true");
    add_opt_field(&body, "static_address", cfg->static_address);
    add_opt_field(&body, "network_mask", cfg->network_mask);
    add_opt_field(&body, "gateway", cfg->gateway);
    add_opt_field(&body, "dns1", cfg->dns1);
    add_opt_field(&body, "dns2", cfg->dns2);
    add_opt_field(&body, "proxy", cfg->proxy ? cfg->proxy : "false");
    add_opt_field(&body, "proxy_host", cfg->proxy_host);
    add_opt_field(&body, "proxy_port", cfg->proxy_port);
    add_opt_field(&body, "eap", cfg->eap);
    add_opt_field(&body, "eap_phase2", cfg->eap_phase2);
    add_opt_field(&body, "eap_id", cfg->eap_id);
    add_opt_field(&body, "eap_anid", cfg->eap_anid);
    add_opt_field(&body, "eap_cacert", cfg->eap_cacert);
    add_opt_field(&body, "eap_cert", cfg->eap_cert);
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", "/system/controls/wifi_accesspoints/register", body.data);
    q_cleanse(body.data, body.cap);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_wifi_delete(quaderno_t *dev, const char *ssid, const char *security) {
    if (!dev || !ssid || !security) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/wifi_accesspoints/");
    qbuf_append_url_enc(&url, ssid);
    qbuf_append_str(&url, "/");
    qbuf_append_url_enc(&url, security);
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_pen_buttons_json(quaderno_t *dev, int assigning_only, int choices_only,
                                         char **json_out) {
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/pen_buttons_function");
    if (assigning_only || choices_only) {
        qbuf_append_str(&url, "?");
        if (assigning_only) qbuf_append_str(&url, "assigning_only=true");
        if (assigning_only && choices_only) qbuf_append_str(&url, "&");
        if (choices_only) qbuf_append_str(&url, "choices_only=true");
    }
    quaderno_err_t rc = quaderno_request_json(dev, "GET", url.data, NULL, json_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_set_pen_buttons_json(quaderno_t *dev, const char *json) {
    return call_empty(dev, "PUT", "/system/configs/pen_buttons_function", json);
}

quaderno_err_t quaderno_certs_json(quaderno_t *dev, int client_certs, char **json_out) {
    return quaderno_request_json(dev, "GET",
                                 client_certs ? "/system/configs/certificates/client"
                                              : "/system/configs/certificates/ca",
                                 NULL, json_out);
}

quaderno_err_t quaderno_install_ca_cert(quaderno_t *dev, const char *name, const char *filename,
                                        const uint8_t *data, size_t len) {
    if (!dev || !name || !filename || !data) return QUADERNO_ERR_INVALID_ARG;
    char *b64 = q_base64_encode(data, len);
    if (!b64) return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"name\":"); qbuf_append_json_str(&body, name);
    qbuf_append_str(&body, ",\"filename\":"); qbuf_append_json_str(&body, filename);
    qbuf_append_str(&body, ",\"file\":"); qbuf_append_json_str(&body, b64);
    qbuf_append_str(&body, "}");
    free(b64);
    quaderno_err_t rc = call_empty(dev, "POST", "/system/configs/certificates/ca", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_install_client_cert(quaderno_t *dev, const char *name,
                                            const char *filename, const uint8_t *data, size_t len,
                                            const char *password) {
    if (!dev || !name || !filename || !data) return QUADERNO_ERR_INVALID_ARG;
    char *b64 = q_base64_encode(data, len);
    if (!b64) return q_err_set(&dev->last_error, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"name\":"); qbuf_append_json_str(&body, name);
    qbuf_append_str(&body, ",\"filename\":"); qbuf_append_json_str(&body, filename);
    qbuf_append_str(&body, ",\"file\":"); qbuf_append_json_str(&body, b64);
    qbuf_append_str(&body, ",\"password\":"); qbuf_append_json_str(&body, password ? password : "");
    qbuf_append_str(&body, "}");
    free(b64);
    quaderno_err_t rc = call_empty(dev, "POST", "/system/configs/certificates/client", body.data);
    q_cleanse(body.data, body.cap);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_clear_certs(quaderno_t *dev) {
    return call_empty(dev, "DELETE", "/system/configs/certificates", NULL);
}

/* --- Controls, diagnostics, firmware, notify & custom apps -------------------- */

quaderno_err_t quaderno_screenshot(quaderno_t *dev, const char *fmt,
                                   quaderno_write_cb cb, void *userdata, int64_t *bytes_out) {
    int jpeg = (fmt && (strcmp(fmt, "jpeg") == 0 || strcmp(fmt, "jpg") == 0));
    const char *path = jpeg ? "/system/controls/screen_shot2?format=jpeg"
                            : "/system/controls/screen_shot";
    return download_stream(dev, path, -1, -1, cb, userdata, bytes_out);
}

quaderno_err_t quaderno_download_pastlog(quaderno_t *dev, quaderno_write_cb cb,
                                         void *userdata, int64_t *bytes_out) {
    return download_stream(dev, "/system/controls/pastlog", -1, -1, cb, userdata, bytes_out);
}

quaderno_err_t quaderno_sleep(quaderno_t *dev)           { return call_empty(dev, "PUT", "/system/controls/sleep", NULL); }
quaderno_err_t quaderno_wake(quaderno_t *dev)            { return call_empty(dev, "PUT", "/system/controls/run", NULL); }
quaderno_err_t quaderno_reboot(quaderno_t *dev)          { return call_empty(dev, "PUT", "/system/controls/reboot", NULL); }
quaderno_err_t quaderno_shutdown(quaderno_t *dev)        { return call_empty(dev, "PUT", "/system/controls/shutdown", NULL); }
quaderno_err_t quaderno_reset_configs(quaderno_t *dev)   { return call_empty(dev, "PUT", "/system/controls/reset_configs", NULL); }
quaderno_err_t quaderno_clear_documents(quaderno_t *dev) { return call_empty(dev, "PUT", "/system/controls/clear_documents", NULL); }

static void build_indication_body(qbuf_t *body, const quaderno_dialog_t *d, int show_anim) {
    qbuf_init(body);
    qbuf_append_str(body, "{\"dialog_params\":{\"title\":");
    qbuf_append_json_str(body, d->title);
    qbuf_append_str(body, ",\"message\":");
    qbuf_append_json_str(body, d->message);
    qbuf_append_str(body, ",\"button_caption\":");
    qbuf_append_json_str(body, d->button_caption);
    qbuf_append_fmt(body, "},\"show_animation\":\"%s\"}", show_anim ? "true" : "false");
}

quaderno_err_t quaderno_indicate(quaderno_t *dev, const quaderno_dialog_t *dialog,
                                 int show_animation, char *id_out, size_t id_cap) {
    if (!dev || !dialog) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    build_indication_body(&body, dialog, show_animation);
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "POST", "/system/controls/indicate", body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    if (id_out && id_cap > 0) q_strlcpy(id_out, qjson_str(j, "value"), id_cap);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_update_indication(quaderno_t *dev, const char *indication_id,
                                          const quaderno_dialog_t *dialog, int show_animation) {
    if (!dev || !indication_id || !dialog) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/indicate/");
    qbuf_append_url_enc(&url, indication_id);
    build_indication_body(&body, dialog, show_animation);
    quaderno_err_t rc = call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url); qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_dismiss_indication(quaderno_t *dev, const char *indication_id) {
    if (!dev || !indication_id) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/indicate/");
    qbuf_append_url_enc(&url, indication_id);
    quaderno_err_t rc = call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_firmware_precheck(quaderno_t *dev, quaderno_firmware_precheck_t *out) {
    if (!dev || !out) return QUADERNO_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = call_json_obj(dev, "GET", "/system/controls/update_firmware/precheck", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    q_strlcpy(out->battery, qjson_str(j, "battery"), sizeof(out->battery));
    q_strlcpy(out->image_file, qjson_str(j, "image_file"), sizeof(out->image_file));
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_upload_firmware(quaderno_t *dev, const char *pkg_path,
                                        quaderno_upload_result_t *out) {
    if (!dev || !pkg_path) return QUADERNO_ERR_INVALID_ARG;
    FILE *f = NULL;
    int64_t sz = 0;
    if (open_file_for_upload(pkg_path, &f, &sz) != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", pkg_path);
    quaderno_err_t rc = send_chunked_multipart(dev, "/system/controls/update_firmware/file",
                                               "FwUpdater.pkg", NULL, sz, file_read_cb, f, f, out);
    fclose(f);
    return rc;
}

quaderno_err_t quaderno_start_firmware_update(quaderno_t *dev) {
    return call_empty(dev, "PUT", "/system/controls/update_firmware", NULL);
}

quaderno_err_t quaderno_notify_login_result(quaderno_t *dev, int success) {
    return call_empty(dev, "PUT", "/notify/login_result",
                      success ? "{\"value\":\"success\"}" : "{\"value\":\"failure\"}");
}

quaderno_err_t quaderno_notify_logout_result(quaderno_t *dev, int success) {
    return call_empty(dev, "PUT", "/notify/logout_result",
                      success ? "{\"value\":\"success\"}" : "{\"value\":\"failure\"}");
}

quaderno_err_t quaderno_notify_force_assigned(quaderno_t *dev, const char *value) {
    if (!dev || !value) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"value\":");
    qbuf_append_json_str(&body, value);
    qbuf_append_str(&body, "}");
    quaderno_err_t rc = call_empty(dev, "PUT", "/notify/force_assigned", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_install_custom_app(quaderno_t *dev, const char *pkg_path,
                                           const char *application_id, const char *signature,
                                           const char *encrypted_key_crypto, const char *iv) {
    if (!dev || !pkg_path || !application_id || !signature || !encrypted_key_crypto || !iv)
        return QUADERNO_ERR_INVALID_ARG;
    uint8_t *raw = NULL;
    size_t len = 0;
    if (q_read_file_all(pkg_path, &raw, &len) != 0)
        return q_err_set(&dev->last_error, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", pkg_path);

    char boundary[37];
    q_crypto_uuid4(boundary);
    qbuf_t body, ctype, url;
    qbuf_init(&body); qbuf_init(&ctype); qbuf_init(&url);
    qbuf_append_fmt(&ctype, "multipart/form-data; boundary=%s", boundary);
    qbuf_append_fmt(&body,
                    "--%s\r\n"
                    "Content-Disposition: form-data; name=\"file\"; filename=\"app.pkg\"\r\n"
                    "Content-Type: application/octet-stream\r\n\r\n", boundary);
    qbuf_append(&body, raw, len);
    qbuf_append_fmt(&body, "\r\n--%s--\r\n", boundary);
    free(raw);

    qbuf_append_str(&url, "/custom_apps/install?application_id=");
    qbuf_append_url_enc(&url, application_id);
    qbuf_append_str(&url, "&signature="); qbuf_append_url_enc(&url, signature);
    qbuf_append_str(&url, "&encrypted_key_crypto="); qbuf_append_url_enc(&url, encrypted_key_crypto);
    qbuf_append_str(&url, "&iv="); qbuf_append_url_enc(&url, iv);

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = qhttp_call(dev, "POST", url.data, ctype.data, body.data, body.len,
                                   NULL, NULL, NULL, &r, 1);
    qhttp_resp_free(&r);
    qbuf_free(&body); qbuf_free(&ctype); qbuf_free(&url);
    return rc;
}
