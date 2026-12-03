/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * session_internal.h — Narrow internal boundary between client.c (which owns
 * struct quaderno_session privately) and domain API modules (api_*.c, pairing.c).
 */

#ifndef QUADERNO_SESSION_INTERNAL_H
#define QUADERNO_SESSION_INTERNAL_H

#include "http_internal.h"

/**
 * Validate and copy a caller-supplied extensible option struct into a zeroed local struct.
 *
 * Accepts src_size_field == 0 as full dst_size; rejects undersized (< sizeof(size_t))
 * or oversized (> dst_size) values to preserve forward/backward ABI compatibility.
 *
 * @param      src            Caller-supplied options struct pointer (may be NULL).
 * @param      src_size_field Value of the caller struct's leading struct_size field.
 * @param[out] dst            Zero-initialized destination buffer of size dst_size.
 * @param      dst_size       Size of the library's version of the options struct in bytes.
 * @return QUADERNO_OK on success, or QUADERNO_ERR_INVALID_ARG if src_size_field is invalid.
 */
quaderno_err_t q_read_extensible_opts(const void *src, size_t src_size_field,
                                      void *dst, size_t dst_size);

/**
 * Execute an authenticated HTTPS request with safe keep-alive retry and 401 re-auth.
 *
 * @param      dev           Non-NULL session handle.
 * @param      method        HTTP method (e.g. "GET", "POST", "PUT", "DELETE").
 * @param      path          Endpoint path starting with '/'.
 * @param      content_type  Optional Content-Type header (may be NULL).
 * @param      body          Optional request body bytes (may be NULL when body_len == 0).
 * @param      body_len      Byte length of body.
 * @param      extra_headers Optional CRLF-terminated extra headers (may be NULL).
 * @param      stream_cb     Optional response streaming callback (NULL buffers into resp_out->body).
 * @param      stream_ud     Opaque userdata passed to stream_cb.
 * @param[out] resp_out      Receives the parsed HTTP response (caller must call qhttp_resp_free()).
 * @return QUADERNO_OK on 2xx response, or a negative quaderno_err_t code on failure.
 */
quaderno_err_t q_session_call_raw(quaderno_t *dev, const char *method, const char *path,
                                  const char *content_type, const void *body, size_t body_len,
                                  const char *extra_headers,
                                  quaderno_write_cb stream_cb, void *stream_ud,
                                  qhttp_resp_t *resp_out);

/**
 * Execute an authenticated request expecting a JSON object response.
 *
 * @param      dev      Non-NULL session handle.
 * @param      method   HTTP method.
 * @param      path     Endpoint path.
 * @param      body     Optional JSON request body string (may be NULL).
 * @param[out] doc_out  Receives parsed JSON document (caller must call qjson_free()).
 * @param[out] root_out Receives root JSON object value owned by *doc_out.
 * @return QUADERNO_OK on success, or a negative quaderno_err_t code on HTTP/parse failure.
 */
quaderno_err_t q_session_call_json(quaderno_t *dev, const char *method, const char *path,
                                   const char *body, qjson_doc_t **doc_out,
                                   const qjson_val_t **root_out);

/**
 * Execute an authenticated request expecting a 2xx response with an ignored/empty body.
 *
 * @param dev    Non-NULL session handle.
 * @param method HTTP method.
 * @param path   Endpoint path.
 * @param body   Optional JSON request body string (may be NULL).
 * @return QUADERNO_OK on 2xx response, or a negative quaderno_err_t code on failure.
 */
quaderno_err_t q_session_call_empty(quaderno_t *dev, const char *method, const char *path,
                                    const char *body);

/**
 * Record an error directly on dev's private last_error without exposing struct layout.
 *
 * @param dev         Session handle (safe when NULL).
 * @param code        Negative quaderno_err_t code to record and return.
 * @param http_status HTTP status code (0 if not applicable).
 * @param device_code Optional firmware error code string (may be NULL).
 * @param fmt         printf-style format string for the diagnostic message.
 * @return The code parameter unchanged.
 */
quaderno_err_t q_session_set_error(quaderno_t *dev, quaderno_err_t code, int http_status,
                                   const char *device_code, const char *fmt, ...);

/**
 * Record QUADERNO_ERR_INVALID_ARG on dev (when non-NULL) and return QUADERNO_ERR_INVALID_ARG.
 *
 * @param dev    Session handle (safe when NULL).
 * @param detail Human-readable detail string describing the invalid argument.
 * @return QUADERNO_ERR_INVALID_ARG.
 */
quaderno_err_t q_session_invalid_arg(quaderno_t *dev, const char *detail);

/**
 * Snapshot dev's current last_error before running best-effort rollback/cleanup calls.
 *
 * @param      dev       Session handle (may be NULL).
 * @param[out] saved_out Receives a copy of dev's last_error (zeroed if dev is NULL).
 */
void q_session_save_error(const quaderno_t *dev, quaderno_error_t *saved_out);

/**
 * Restore a previously saved quaderno_error_t onto dev after best-effort cleanup.
 *
 * @param dev   Session handle (safe when NULL).
 * @param saved Previously saved error snapshot (safe when NULL).
 */
void q_session_restore_error(quaderno_t *dev, const quaderno_error_t *saved);

/**
 * Bounds-checked copy of src into a caller buffer, recording QUADERNO_ERR_BUFFER_TOO_SMALL on overflow.
 *
 * @param      dev     Session handle for error reporting (may be NULL).
 * @param      src     Source NUL-terminated string (treated as "" if NULL).
 * @param[out] out     Destination buffer.
 * @param      out_cap Capacity of out in bytes.
 * @return QUADERNO_OK, QUADERNO_ERR_INVALID_ARG, or QUADERNO_ERR_BUFFER_TOO_SMALL.
 */
quaderno_err_t q_session_copy_out(quaderno_t *dev, const char *src, char *out, size_t out_cap);

#endif /* QUADERNO_SESSION_INTERNAL_H */
