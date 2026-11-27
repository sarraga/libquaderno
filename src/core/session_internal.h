/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * session_internal.h — Narrow internal boundary between client.c (which owns
 * struct quaderno_session privately) and domain API modules (api_*.c, pairing.c).
 */

#ifndef QUADERNO_SESSION_INTERNAL_H
#define QUADERNO_SESSION_INTERNAL_H

#include "http_internal.h"

/**
 * Validate and copy a caller-supplied extensible option struct (with struct_size
 * as its first size_t field) into a zero-initialized local destination struct.
 * Accepts src->struct_size == 0 as full dst_size; rejects undersized/oversized values.
 */
quaderno_err_t q_read_extensible_opts(const void *src, size_t src_size_field,
                                      void *dst, size_t dst_size);

/** Execute an authenticated HTTPS request with safe keep-alive retry and 401 re-auth. */
quaderno_err_t q_session_call_raw(quaderno_t *dev, const char *method, const char *path,
                                  const char *content_type, const void *body, size_t body_len,
                                  const char *extra_headers,
                                  quaderno_write_cb stream_cb, void *stream_ud,
                                  qhttp_resp_t *resp_out);

/** Authenticated request expecting a JSON object response (rejects errored qbufs). */
quaderno_err_t q_session_call_json(quaderno_t *dev, const char *method, const char *path,
                                   const char *body, qjson_doc_t **doc_out,
                                   const qjson_val_t **root_out);

/** Authenticated request expecting a 2xx response with discarded/empty body. */
quaderno_err_t q_session_call_empty(quaderno_t *dev, const char *method, const char *path,
                                    const char *body);

/** Record an error directly on dev's private last_error without exposing struct layout. */
quaderno_err_t q_session_set_error(quaderno_t *dev, quaderno_err_t code, int http_status,
                                   const char *device_code, const char *fmt, ...);

/** Save and restore dev's last_error around best-effort rollback/cleanup calls. */
void q_session_save_error(const quaderno_t *dev, quaderno_error_t *saved_out);
void q_session_restore_error(quaderno_t *dev, const quaderno_error_t *saved);

/** Bounds-checked copy into caller buffer, recording QUADERNO_ERR_BUFFER_TOO_SMALL on dev. */
quaderno_err_t q_session_copy_out(quaderno_t *dev, const char *src, char *out, size_t out_cap);

#endif /* QUADERNO_SESSION_INTERNAL_H */
