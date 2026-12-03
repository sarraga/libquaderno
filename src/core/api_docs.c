/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * api_docs.c — Resolve, O(N)-deduplicated paginated listing/search, documents &
 * folders CRUD, streaming uploads/downloads, annotations, and custom attributes.
 */

#include "transfer_internal.h"

#include <stdlib.h>
#include <string.h>

/* --- Entry parsing ------------------------------------------------------------ */

static int dup_opt_str(const char *src, char **dst) {
    if (!src) { *dst = NULL; return 0; }
    *dst = q_strdup(src);
    return *dst ? 0 : -1;
}

static quaderno_err_t parse_entry(quaderno_t *dev, const qjson_val_t *j, quaderno_entry_t *out) {
    memset(out, 0, sizeof(*out));
    out->file_size = -1;
    out->total_pages = -1;
    out->current_page = -1;
    if (!qjson_is_obj(j))
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL, "entry is not a JSON object");

    const char *eid = qjson_str(j, "entry_id");
    if (!eid)
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL, "entry missing text 'entry_id'");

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
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "entry has non-text metadata field");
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
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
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

/* --- O(N) open-addressed FNV-1a ID set for pagination deduplication ----------- */

typedef struct {
    const char **slots; /* non-owning pointers into quaderno_entry_list_t::items[*].id */
    size_t       cap;
    size_t       used;
} id_set_t;

static uint64_t fnv1a_str(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    return h;
}

static void id_set_free(id_set_t *s) {
    free(s->slots);
    s->slots = NULL;
    s->cap = 0;
    s->used = 0;
}

static int id_set_grow(id_set_t *s, size_t new_cap) {
    const char **ns = calloc(new_cap, sizeof(*ns));
    if (!ns) return -1;
    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < s->cap; ++i) {
        if (!s->slots[i]) continue;
        size_t pos = (size_t)(fnv1a_str(s->slots[i]) & mask);
        while (ns[pos]) pos = (pos + 1u) & mask;
        ns[pos] = s->slots[i];
    }
    free(s->slots);
    s->slots = ns;
    s->cap = new_cap;
    return 0;
}

static int id_set_contains(const id_set_t *s, const char *id) {
    if (!s->slots || s->cap == 0 || !id) return 0;
    size_t mask = s->cap - 1u;
    size_t pos = (size_t)(fnv1a_str(id) & mask);
    while (s->slots[pos]) {
        if (strcmp(s->slots[pos], id) == 0) return 1;
        pos = (pos + 1u) & mask;
    }
    return 0;
}

static int id_set_insert(id_set_t *s, const char *id) {
    if (!id) return 0;
    if (s->cap == 0 || (s->used + 1u) * 10u >= s->cap * 7u) {
        if (s->cap > SIZE_MAX / (2u * sizeof(*s->slots))) return -1;
        size_t ncap = s->cap ? s->cap * 2u : 64u;
        if (id_set_grow(s, ncap) != 0) return -1;
    }
    size_t mask = s->cap - 1u;
    size_t pos = (size_t)(fnv1a_str(id) & mask);
    while (s->slots[pos]) {
        if (strcmp(s->slots[pos], id) == 0) return 0;
        pos = (pos + 1u) & mask;
    }
    s->slots[pos] = id;
    s->used++;
    return 0;
}

static int entry_list_append(quaderno_entry_list_t *list, size_t *cap,
                             const quaderno_entry_t *entry) {
    if (list->count == *cap) {
        if (*cap > SIZE_MAX / (2u * sizeof(*list->items))) return -1;
        size_t ncap = *cap ? *cap * 2u : 16u;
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
                                        size_t *cap, id_set_t *seen, size_t *added_out) {
    *added_out = 0;
    qjson_arr_iter_t it;
    qjson_arr_iter_init(arr, &it);
    const qjson_val_t *elem;
    while ((elem = qjson_arr_iter_next(&it)) != NULL) {
        if (max_limit > 0 && out->count >= max_limit) break;
        if (out->count >= Q_API_MAX_ENTRIES) {
            return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                       "entry list exceeded safety cap (%u)", Q_API_MAX_ENTRIES);
        }
        quaderno_entry_t parsed;
        quaderno_err_t rc = parse_entry(dev, elem, &parsed);
        if (rc != QUADERNO_OK) return rc;
        if (id_set_contains(seen, parsed.id)) {
            quaderno_entry_free(&parsed);
            continue;
        }
        if (entry_list_append(out, cap, &parsed) != 0) {
            quaderno_entry_free(&parsed);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        if (id_set_insert(seen, out->items[out->count - 1].id) != 0)
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        (*added_out)++;
    }
    return QUADERNO_OK;
}

static quaderno_err_t fetch_paged_entries(quaderno_t *dev, const char *base_url,
                                          size_t max_limit, quaderno_entry_list_t *out) {
    memset(out, 0, sizeof(*out));
    if (!base_url)
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    size_t cap = 0;
    id_set_t seen = { NULL, 0, 0 };
    const char *sep = strchr(base_url, '?') ? "&" : "?";

    for (size_t page_num = 0; page_num < Q_API_MAX_PAGES; ++page_num) {
        qbuf_t page;
        qbuf_init(&page);
        qbuf_append_fmt(&page, "%s%soffset=%zu&limit=500", base_url, sep, out->count);
        if (!qbuf_ok(&page)) {
            qbuf_free(&page);
            id_set_free(&seen);
            quaderno_entry_list_free(out);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        qjson_doc_t *doc = NULL;
        const qjson_val_t *j = NULL;
        quaderno_err_t rc = q_session_call_json(dev, "GET", page.data, NULL, &doc, &j);
        qbuf_free(&page);
        if (rc != QUADERNO_OK) {
            id_set_free(&seen);
            quaderno_entry_list_free(out);
            return rc;
        }

        const qjson_val_t *arr = qjson_get(j, "entry_list");
        if (!qjson_is_arr(arr)) {
            qjson_free(doc);
            id_set_free(&seen);
            quaderno_entry_list_free(out);
            return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                       "missing entry_list array");
        }
        size_t got = qjson_arr_len(arr);
        int64_t total = (int64_t)(out->count + got);
        qjson_int64(j, "count", &total);
        out->total_count = total > 0 ? (size_t)total : 0;

        size_t added = 0;
        rc = ingest_entry_page(dev, arr, max_limit, out, &cap, &seen, &added);
        qjson_free(doc);
        if (rc != QUADERNO_OK) {
            id_set_free(&seen);
            quaderno_entry_list_free(out);
            return rc;
        }
        if (got == 0 || added == 0 || out->count >= out->total_count
            || (max_limit > 0 && out->count >= max_limit)) {
            id_set_free(&seen);
            return QUADERNO_OK;
        }
    }
    id_set_free(&seen);
    quaderno_entry_list_free(out);
    return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                               "pagination exceeded safety cap (%u pages)", Q_API_MAX_PAGES);
}

/* --- Lookup, listing & search ------------------------------------------------- */

quaderno_err_t quaderno_resolve(quaderno_t *dev, const char *path, int use_v2,
                                quaderno_entry_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !path || !out)
        return q_session_invalid_arg(dev, "quaderno_resolve: invalid arguments");
    size_t ncap = strlen(path) + 16u;
    char *norm = malloc(ncap);
    if (!norm) return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    quaderno_err_t nrc = quaderno_norm_remote_path(path, norm, ncap);
    if (nrc != QUADERNO_OK) {
        free(norm);
        return q_session_set_error(dev, nrc, 0, NULL, "failed to normalize remote path");
    }

    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/resolve/entry/path/" : "/resolve/entry/");
    qbuf_append_url_enc(&url, norm);
    free(norm);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(dev, j, out);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_resolve_ext_id(quaderno_t *dev, const char *ext_id,
                                       quaderno_entry_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !ext_id || !out)
        return q_session_invalid_arg(dev, "quaderno_resolve_ext_id: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/resolve/entry/ext_id/");
    qbuf_append_url_enc(&url, ext_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(dev, j, out);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_get_document(quaderno_t *dev, const char *doc_id, int use_v2,
                                     quaderno_entry_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !doc_id || !out)
        return q_session_invalid_arg(dev, "quaderno_get_document: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/documents2/" : "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(dev, j, out);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_get_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                   quaderno_entry_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !folder_id || !out)
        return q_session_invalid_arg(dev, "quaderno_get_folder: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, use_v2 ? "/folders2/" : "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    rc = parse_entry(dev, j, out);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_list_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                    const char *order_type, const char *fields,
                                    quaderno_entry_list_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !folder_id || !out)
        return q_session_invalid_arg(dev, "quaderno_list_folder: invalid arguments");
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
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = fetch_paged_entries(dev, url.data, 0, out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_search(quaderno_t *dev, const char *keyword,
                               const quaderno_search_opts_t *raw_opts,
                               quaderno_entry_list_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !keyword || !out)
        return q_session_invalid_arg(dev, "quaderno_search: invalid arguments");
    quaderno_search_opts_t opts;
    if (q_read_extensible_opts(raw_opts, raw_opts ? raw_opts->struct_size : 0,
                               &opts, sizeof(opts)) != QUADERNO_OK) {
        return q_session_set_error(dev, QUADERNO_ERR_INVALID_ARG, 0, NULL,
                                   "invalid quaderno_search_opts_t struct_size");
    }

    const char *target = opts.target ? opts.target : "document_meta";
    const char *etype = opts.entry_type ? opts.entry_type : "all";
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, opts.use_v2 ? "/documents2?" : "/documents?");
    qbuf_append_str(&url, "entry_type="); qbuf_append_url_enc(&url, etype);
    qbuf_append_str(&url, "&search_target="); qbuf_append_url_enc(&url, target);
    qbuf_append_str(&url, "&search_keyword="); qbuf_append_url_enc(&url, keyword);
    if (opts.annotation_type) {
        qbuf_append_str(&url, "&annotation_type=");
        qbuf_append_url_enc(&url, opts.annotation_type);
    }
    if (opts.origin_folder_id) {
        qbuf_append_str(&url, "&origin_folder_id=");
        qbuf_append_url_enc(&url, opts.origin_folder_id);
    }
    if (opts.order_type) {
        qbuf_append_str(&url, "&order_type=");
        qbuf_append_url_enc(&url, opts.order_type);
    }
    if (opts.fields) {
        qbuf_append_str(&url, "&fields=");
        qbuf_append_url_enc(&url, opts.fields);
    }
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = fetch_paged_entries(dev, url.data, opts.limit, out);
    qbuf_free(&url);
    return rc;
}

/* --- Documents & folders CRUD, transfer, annotations & attributes ------------- */

quaderno_err_t quaderno_download(quaderno_t *dev, const char *doc_id,
                                 int64_t range_start, int64_t range_end,
                                 quaderno_write_cb cb, void *userdata, int64_t *bytes_out) {
    if (!dev || !doc_id)
        return q_session_invalid_arg(dev, "quaderno_download: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/file");
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_transfer_download_stream(dev, url.data, range_start, range_end,
                                                   cb, userdata, bytes_out);
    qbuf_free(&url);
    return rc;
}

static quaderno_err_t upload_stream_internal(quaderno_t *dev, const char *parent_folder_id,
                                             const char *file_name, const char *ext_id,
                                             int64_t total_bytes, quaderno_read_cb cb,
                                             void *userdata, FILE *seek_file,
                                             char *doc_id_out, size_t doc_id_cap) {
    if (!dev || !parent_folder_id || !file_name || !cb || total_bytes < 0
        || (doc_id_out && doc_id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_upload: invalid arguments");

    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"parent_folder_id\":");
    qbuf_append_json_str(&body, parent_folder_id);
    qbuf_append_str(&body, ",\"file_name\":");
    qbuf_append_json_str(&body, file_name);
    if (ext_id) {
        qbuf_append_str(&body, ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    } else {
        qbuf_append_str(&body, ",\"document_source\":\"\"");
    }
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", ext_id ? "/documents2" : "/documents",
                                            body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;

    const char *did = qjson_str(j, "document_id");
    if (!did) {
        qjson_free(doc);
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL, "missing document_id");
    }
    char *doc_id = q_strdup(did);
    qjson_free(doc);
    if (!doc_id)
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");

    qbuf_t path;
    qbuf_init(&path);
    qbuf_append_str(&path, "/documents/");
    qbuf_append_url_enc(&path, doc_id);
    qbuf_append_str(&path, "/file");
    if (!qbuf_ok(&path)) {
        qbuf_free(&path);
        quaderno_delete_document(dev, doc_id, NULL);
        free(doc_id);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = q_transfer_send_chunked_multipart(dev, path.data, "altair.pdf", NULL, total_bytes,
                                           cb, userdata, seek_file, NULL);
    qbuf_free(&path);
    if (rc != QUADERNO_OK) {
        quaderno_error_t saved;
        q_session_save_error(dev, &saved);
        quaderno_delete_document(dev, doc_id, NULL);
        q_session_restore_error(dev, &saved);
        free(doc_id);
        return rc;
    }
    if (doc_id_out && doc_id_cap > 0)
        rc = q_session_copy_out(dev, doc_id, doc_id_out, doc_id_cap);
    free(doc_id);
    return rc;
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
    if (!dev || !parent_folder_id || !file_name || !local_path
        || (doc_id_out && doc_id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_upload_file: invalid arguments");
    FILE *f = NULL;
    int64_t sz = 0;
    if (q_transfer_open_file(local_path, &f, &sz) != 0)
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_path);
    quaderno_err_t rc = upload_stream_internal(dev, parent_folder_id, file_name, ext_id,
                                               sz, q_transfer_file_read_cb, f, f,
                                               doc_id_out, doc_id_cap);
    fclose(f);
    return rc;
}

quaderno_err_t quaderno_replace_file(quaderno_t *dev, const char *doc_id,
                                     const char *local_path, const char *target_revision,
                                     const char *file_hash, quaderno_upload_result_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !doc_id || !local_path)
        return q_session_invalid_arg(dev, "quaderno_replace_file: invalid arguments");
    FILE *f = NULL;
    int64_t sz = 0;
    if (q_transfer_open_file(local_path, &f, &sz) != 0)
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_path);

    qbuf_t path, eqs;
    qbuf_init(&path);
    qbuf_init(&eqs);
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
    if (!qbuf_ok(&path) || eqs.err) {
        fclose(f);
        qbuf_free(&path); qbuf_free(&eqs);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    quaderno_err_t rc = q_transfer_send_chunked_multipart(dev, path.data, "altair.pdf",
                                                          eqs.len ? eqs.data : NULL,
                                                          sz, q_transfer_file_read_cb, f, f, out);
    fclose(f);
    qbuf_free(&path);
    qbuf_free(&eqs);
    return rc;
}

quaderno_err_t quaderno_update_document(quaderno_t *dev, const char *doc_id,
                                        const char *file_name, const char *parent_folder_id,
                                        const char *ext_id) {
    if (!dev || !doc_id)
        return q_session_invalid_arg(dev, "quaderno_update_document: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, ext_id ? "/documents2/" : "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&body, "{");
    int first = 1;
    if (file_name) {
        qbuf_append_str(&body, first ? "\"file_name\":" : ",\"file_name\":");
        qbuf_append_json_str(&body, file_name);
        first = 0;
    }
    if (parent_folder_id) {
        qbuf_append_str(&body, first ? "\"parent_folder_id\":" : ",\"parent_folder_id\":");
        qbuf_append_json_str(&body, parent_folder_id);
        first = 0;
    }
    if (ext_id) {
        qbuf_append_str(&body, first ? "\"ext_id\":" : ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    }
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&url) || !qbuf_ok(&body)) {
        qbuf_free(&url); qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_copy_document(quaderno_t *dev, const char *doc_id,
                                      const char *parent_folder_id, const char *file_name,
                                      char *new_doc_id_out, size_t new_doc_id_cap) {
    if (!dev || !doc_id || !parent_folder_id || !file_name
        || (new_doc_id_out && new_doc_id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_copy_document: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/copy");
    qbuf_append_str(&body, "{\"parent_folder_id\":");
    qbuf_append_json_str(&body, parent_folder_id);
    qbuf_append_str(&body, ",\"file_name\":");
    qbuf_append_json_str(&body, file_name);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&url) || !qbuf_ok(&body)) {
        qbuf_free(&url); qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", url.data, body.data, &doc, &j);
    qbuf_free(&url);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    const char *nid = qjson_str(j, "document_id");
    if (new_doc_id_out && new_doc_id_cap > 0)
        rc = q_session_copy_out(dev, nid ? nid : "", new_doc_id_out, new_doc_id_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_delete_document(quaderno_t *dev, const char *doc_id,
                                        const char *target_revision) {
    if (!dev || !doc_id)
        return q_session_invalid_arg(dev, "quaderno_delete_document: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    if (target_revision) {
        qbuf_append_str(&body, "{\"target_revision\":");
        qbuf_append_json_str(&body, target_revision);
        qbuf_append_str(&body, "}");
    }
    if (!qbuf_ok(&url) || (target_revision && !qbuf_ok(&body))) {
        qbuf_free(&url);
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data,
                                             target_revision ? body.data : NULL);
    qbuf_free(&url);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_create_folder(quaderno_t *dev, const char *parent_folder_id,
                                      const char *folder_name, const char *ext_id,
                                      char *folder_id_out, size_t folder_id_cap) {
    if (!dev || !parent_folder_id || !folder_name
        || (folder_id_out && folder_id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_create_folder: invalid arguments");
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
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", ext_id ? "/folders2" : "/folders",
                                            body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    const char *fid = qjson_str(j, "folder_id");
    if (folder_id_out && folder_id_cap > 0)
        rc = q_session_copy_out(dev, fid ? fid : "", folder_id_out, folder_id_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_update_folder(quaderno_t *dev, const char *folder_id,
                                      const char *folder_name, const char *parent_folder_id,
                                      const char *ext_id) {
    if (!dev || !folder_id)
        return q_session_invalid_arg(dev, "quaderno_update_folder: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, ext_id ? "/folders2/" : "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    qbuf_append_str(&body, "{");
    int first = 1;
    if (folder_name) {
        qbuf_append_str(&body, first ? "\"folder_name\":" : ",\"folder_name\":");
        qbuf_append_json_str(&body, folder_name);
        first = 0;
    }
    if (parent_folder_id) {
        qbuf_append_str(&body, first ? "\"parent_folder_id\":" : ",\"parent_folder_id\":");
        qbuf_append_json_str(&body, parent_folder_id);
        first = 0;
    }
    if (ext_id) {
        qbuf_append_str(&body, first ? "\"ext_id\":" : ",\"ext_id\":");
        qbuf_append_json_str(&body, ext_id);
    }
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&url) || !qbuf_ok(&body)) {
        qbuf_free(&url); qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_delete_folder(quaderno_t *dev, const char *folder_id, int force) {
    if (!dev || !folder_id)
        return q_session_invalid_arg(dev, "quaderno_delete_folder: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/folders/");
    qbuf_append_url_enc(&url, folder_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data,
                                             force ? "{\"force_delete_flag\":\"true\"}" : NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_download_annotation(quaderno_t *dev, const char *doc_id, int page,
                                            quaderno_write_cb cb, void *userdata,
                                            int64_t *bytes_out) {
    if (!dev || !doc_id || page <= 0)
        return q_session_invalid_arg(dev, "quaderno_download_annotation: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_fmt(&url, "/annotations/%d", page);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_transfer_download_stream(dev, url.data, -1, -1, cb, userdata, bytes_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_get_attribute_json(quaderno_t *dev, const char *doc_id, char **json_out) {
    if (!dev || !doc_id)
        return q_session_invalid_arg(dev, "quaderno_get_attribute_json: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = quaderno_request_json(dev, "GET", url.data, NULL, json_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_set_attribute_json(quaderno_t *dev, const char *doc_id, const char *json) {
    if (!dev || !doc_id || !json)
        return q_session_invalid_arg(dev, "quaderno_set_attribute_json: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, json);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_delete_attribute(quaderno_t *dev, const char *doc_id) {
    if (!dev || !doc_id)
        return q_session_invalid_arg(dev, "quaderno_delete_attribute: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/documents/");
    qbuf_append_url_enc(&url, doc_id);
    qbuf_append_str(&url, "/attribute");
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}
