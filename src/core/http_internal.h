/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * http_internal.h — Pure, session-agnostic HTTP/1.1 wire client over quaderno_transport_t.
 *
 * Intentionally has ZERO dependency on struct quaderno_session, cookies policy,
 * or authentication; session lifecycle lives in client.c.
 */

#ifndef QUADERNO_HTTP_INTERNAL_H
#define QUADERNO_HTTP_INTERNAL_H

#include "internal.h"

typedef struct qhttp_resp {
    int    status;
    qbuf_t body;
    int    will_close;
    char  *set_cookie; /* raw "Credentials=..." if received */
} qhttp_resp_t;

typedef enum qhttp_io_rc {
    QHTTP_IO_OK         =  0, /**< Complete HTTP response received cleanly. */
    QHTTP_IO_NET_ERR    = -1, /**< Transport send/recv error before any body bytes streamed. */
    QHTTP_IO_PROTO_ERR  = -2, /**< Malformed or oversized HTTP framing/headers/body. */
    QHTTP_IO_SINK_ABORT = -3, /**< Caller write callback returned < len (never retry). */
    QHTTP_IO_MID_STREAM = -4  /**< Transport dropped AFTER >=1 byte delivered to stream_cb (never retry). */
} qhttp_io_rc_t;

#define QHTTP_MAX_JSON_BYTES (32u * 1024u * 1024u)
#define QHTTP_MAX_ERR_BYTES  65536u
#define QHTTP_MAX_REG_BYTES  (1024u * 1024u)

void qhttp_resp_free(qhttp_resp_t *r);

/**
 * Serialize an HTTP/1.1 request head into `req`.
 * Returns 0 on success, -2 on invalid/CRLF-bearing inputs, -1 on OOM.
 */
int qhttp_build_headers(qbuf_t *req, const char *method, const char *path,
                        uint16_t port, const char *cookie,
                        const char *content_type, size_t body_len,
                        const char *extra_headers);

/**
 * Send serialized request headers + optional body over an already-connected
 * transport `t`, and read/stream the complete HTTP/1.1 response into `resp_out`.
 */
qhttp_io_rc_t qhttp_exchange(quaderno_transport_t *t, const qbuf_t *hdrs,
                             const void *body, size_t body_len,
                             quaderno_write_cb stream_cb, void *stream_ud,
                             size_t max_body_bytes, qhttp_resp_t *resp_out);

/** Map a non-2xx HTTP status and firmware JSON error body into quaderno_error_t. */
quaderno_err_t qhttp_map_error(quaderno_error_t *err, const char *method,
                               const char *path, int status, const qbuf_t *body);

/** One-shot plaintext HTTP call on port 8080 (for /register/ endpoints, capped at 1 MiB). */
quaderno_err_t qhttp_reg_call(quaderno_transport_t *transport, const char *addr,
                              int timeout_ms, const char *method, const char *path,
                              const char *json_body, qhttp_resp_t *resp_out,
                              quaderno_error_t *err);

/** One-shot plaintext HTTP call with explicit port and response byte cap. */
quaderno_err_t qhttp_reg_call_ex(quaderno_transport_t *transport, const char *addr,
                                 uint16_t port, int timeout_ms, size_t max_body_bytes,
                                 const char *method, const char *path,
                                 const char *json_body, qhttp_resp_t *resp_out,
                                 quaderno_error_t *err);

#endif /* QUADERNO_HTTP_INTERNAL_H */
