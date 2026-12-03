/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * api_viewer.c — Viewer controls, active pane status (normalizing firmware
 * quirks like "portlait" -> "portrait"), preset marks, and note templates.
 */

#include "transfer_internal.h"

#include <stdlib.h>
#include <string.h>

static int dup_opt_str(const char *src, char **dst) {
    if (!src) { *dst = NULL; return 0; }
    *dst = q_strdup(src);
    return *dst ? 0 : -1;
}

quaderno_err_t quaderno_open(quaderno_t *dev, const char *doc_id, int page) {
    if (!dev || !doc_id) return q_session_invalid_arg(dev, "quaderno_open: invalid arguments");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"document_id\":");
    qbuf_append_json_str(&body, doc_id);
    if (page > 0) qbuf_append_fmt(&body, ",\"page\":\"%d\"", page);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT",
                                             page > 0 ? "/viewer/controls/open2"
                                                      : "/viewer/controls/open",
                                             body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_open_confirm(quaderno_t *dev, const char *doc_id, int page,
                                     const quaderno_confirm_dialog_t *dialog) {
    if (!dev || !doc_id || !dialog)
        return q_session_invalid_arg(dev, "quaderno_open_confirm: invalid arguments");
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
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", "/viewer/controls/open2_confirm", body.data);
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
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT",
                                             "/viewer/controls/transfer/documents_view", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_show_folder_view(quaderno_t *dev, const char *folder_id,
                                         const char *view_type, const char *order_type) {
    if (!dev || !folder_id)
        return q_session_invalid_arg(dev, "quaderno_show_folder_view: invalid arguments");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"folder_id\":");
    qbuf_append_json_str(&body, folder_id);
    qbuf_append_str(&body, ",\"view_type\":");
    qbuf_append_json_str(&body, view_type ? view_type : "list");
    qbuf_append_str(&body, ",\"order_type\":");
    qbuf_append_json_str(&body, order_type ? order_type : "entry_name_asc");
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT",
                                             "/viewer/controls/transfer/folder_view", body.data);
    qbuf_free(&body);
    return rc;
}

static const char *normalize_orientation(const char *raw) {
    if (!raw) return "";
    /* Firmware spells "portrait" as "portlait"; hide the wire quirk behind the API. */
    if (strcmp(raw, "portlait") == 0) return "portrait";
    return raw;
}

quaderno_err_t quaderno_current_viewing(quaderno_t *dev, quaderno_viewing_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out)
        return q_session_invalid_arg(dev, "quaderno_current_viewing: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/viewer/status/current_viewing",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    q_strlcpy(out->orientation, normalize_orientation(qjson_str(j, "orientation")),
              sizeof(out->orientation));
    q_strlcpy(out->view_mode, qjson_str(j, "view_mode"), sizeof(out->view_mode));

    const qjson_val_t *arr = qjson_get(j, "views");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->views = calloc(acount, sizeof(*out->views));
        if (!out->views) {
            qjson_free(doc);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *v;
        size_t i = 0;
        while ((v = qjson_arr_iter_next(&it)) != NULL && i < acount) {
            if (dup_opt_str(qjson_str(v, "entry_id"), &out->views[i].entry_id) != 0
                || dup_opt_str(qjson_str(v, "entry_path"), &out->views[i].entry_path) != 0
                || dup_opt_str(qjson_str(v, "ext_id"), &out->views[i].ext_id) != 0
                || dup_opt_str(qjson_str(v, "title"), &out->views[i].title) != 0
                || dup_opt_str(qjson_str(v, "display_mode"), &out->views[i].display_mode) != 0
                || dup_opt_str(qjson_str(v, "position"), &out->views[i].position) != 0) {
                quaderno_viewing_free(out);
                qjson_free(doc);
                return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
            }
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
    if (marks_out) *marks_out = NULL;
    if (count_out) *count_out = 0;
    if (!dev || !marks_out || !count_out)
        return q_session_invalid_arg(dev, "quaderno_preset_marks: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/viewer/status/preset_marks",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "pattern_list");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        char **list = calloc(acount, sizeof(char *));
        if (!list) {
            qjson_free(doc);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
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
                    return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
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

static int parse_template(const qjson_val_t *j, quaderno_template_t *out) {
    memset(out, 0, sizeof(*out));
    if (dup_opt_str(qjson_str(j, "note_template_id"), &out->id) != 0
        || dup_opt_str(qjson_str(j, "template_name"), &out->name) != 0
        || dup_opt_str(qjson_str(j, "created_date"), &out->created_date) != 0) {
        quaderno_template_free(out);
        return -1;
    }
    const char *m = qjson_str(j, "is_modifiable");
    out->is_modifiable = (m && strcmp(m, "true") == 0) ? 1 : 0;
    return 0;
}

quaderno_err_t quaderno_list_templates(quaderno_t *dev, quaderno_template_list_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out)
        return q_session_invalid_arg(dev, "quaderno_list_templates: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/viewer/configs/note_templates",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "template_list");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->items = calloc(acount, sizeof(*out->items));
        if (!out->items) {
            qjson_free(doc);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *elem;
        size_t i = 0;
        while ((elem = qjson_arr_iter_next(&it)) != NULL && i < acount) {
            if (parse_template(elem, &out->items[i++]) != 0) {
                quaderno_template_list_free(out);
                qjson_free(doc);
                return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
            }
        }
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_get_template(quaderno_t *dev, const char *template_id,
                                     quaderno_template_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !template_id || !out)
        return q_session_invalid_arg(dev, "quaderno_get_template: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    if (parse_template(j, out) != 0) {
        qjson_free(doc);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_upload_template(quaderno_t *dev, const char *template_name,
                                        const char *local_pdf_path,
                                        char *template_id_out, size_t template_id_cap) {
    if (!dev || !template_name || !local_pdf_path
        || (template_id_out && template_id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_upload_template: invalid arguments");
    FILE *f = NULL;
    int64_t sz = 0;
    if (q_transfer_open_file(local_pdf_path, &f, &sz) != 0)
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", local_pdf_path);

    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"template_name\":");
    qbuf_append_json_str(&body, template_name);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        fclose(f);
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", "/viewer/configs/note_templates",
                                            body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) { fclose(f); return rc; }

    const char *tid_s = qjson_str(j, "note_template_id");
    char *tid = q_strdup(tid_s);
    qjson_free(doc);
    if (!tid) {
        fclose(f);
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "missing note_template_id");
    }

    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, tid);
    qbuf_append_str(&url, "/file");
    if (!qbuf_ok(&url)) {
        fclose(f);
        qbuf_free(&url);
        quaderno_delete_template(dev, tid);
        free(tid);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    rc = q_transfer_send_chunked_multipart(dev, url.data, "template.pdf", NULL, sz,
                                           q_transfer_file_read_cb, f, f, NULL);
    fclose(f);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) {
        quaderno_error_t saved;
        q_session_save_error(dev, &saved);
        quaderno_delete_template(dev, tid);
        q_session_restore_error(dev, &saved);
        free(tid);
        return rc;
    }
    if (template_id_out && template_id_cap > 0)
        rc = q_session_copy_out(dev, tid, template_id_out, template_id_cap);
    free(tid);
    return rc;
}

quaderno_err_t quaderno_rename_template(quaderno_t *dev, const char *template_id,
                                        const char *new_name) {
    if (!dev || !template_id || !new_name)
        return q_session_invalid_arg(dev, "quaderno_rename_template: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    qbuf_append_str(&body, "{\"template_name\":");
    qbuf_append_json_str(&body, new_name);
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

quaderno_err_t quaderno_delete_template(quaderno_t *dev, const char *template_id) {
    if (!dev || !template_id)
        return q_session_invalid_arg(dev, "quaderno_delete_template: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/viewer/configs/note_templates/");
    qbuf_append_url_enc(&url, template_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}
