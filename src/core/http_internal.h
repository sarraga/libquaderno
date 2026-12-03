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
    QHTTP_IO_MID_STREAM = -4, /**< Transport dropped AFTER >=1 byte delivered to stream_cb (never retry). */
    QHTTP_IO_NOMEM      = -5  /**< Heap allocation failed while buffering response (never retry). */
} qhttp_io_rc_t;

#define QHTTP_MAX_JSON_BYTES    (32u * 1024u * 1024u)
#define QHTTP_MAX_ERR_BYTES     65536u
#define QHTTP_MAX_REG_BYTES     (1024u * 1024u)
#define QHTTP_MAX_HEADERS       256u
#define QHTTP_MAX_HEADER_BYTES  (128u * 1024u)
#define QHTTP_MAX_TRAILERS      64u

/**
 * Release heap buffers owned by an HTTP response struct and reset its fields.
 *
 * @param r Response struct to free (safe when NULL).
 */
void qhttp_resp_free(qhttp_resp_t *r);

/**
 * Serialize an HTTP/1.1 request head into req.
 *
 * @param[in,out] req           Destination buffer receiving serialized request line and headers.
 * @param         method        HTTP method token (e.g. "GET", "POST"); must not contain CR/LF/spaces.
 * @param         path          Request path starting with '/'; must not contain CR/LF/spaces.
 * @param         port          Target port included in the Host header.
 * @param         cookie        Optional Cookie header value (may be NULL).
 * @param         content_type  Optional Content-Type header value (may be NULL).
 * @param         body_len      Request body byte length (used for Content-Length).
 * @param         extra_headers Optional pre-formatted CRLF-terminated headers (may be NULL).
 * @return 0 on success, -2 on invalid/CRLF-bearing inputs, or -1 on OOM.
 */
int qhttp_build_headers(qbuf_t *req, const char *method, const char *path,
                        uint16_t port, const char *cookie,
                        const char *content_type, size_t body_len,
                        const char *extra_headers);

/**
 * Send serialized request headers and optional body over a connected transport and read the HTTP/1.1 response.
 *
 * @param      t              Connected transport handle.
 * @param      hdrs           Serialized HTTP/1.1 request head buffer.
 * @param      body           Optional request body bytes (may be NULL when body_len == 0).
 * @param      body_len       Length of body in bytes.
 * @param      stream_cb      Optional sink callback for streaming response bodies (NULL buffers into resp_out->body).
 * @param      stream_ud      Opaque userdata passed to stream_cb.
 * @param      max_body_bytes Maximum buffered response size when stream_cb is NULL (0 disables cap).
 * @param[out] resp_out       Populated with HTTP status, Set-Cookie, close flag, and buffered body.
 * @return QHTTP_IO_OK on success, or a negative qhttp_io_rc_t indicating network, protocol, sink, or memory failure.
 */
qhttp_io_rc_t qhttp_exchange(quaderno_transport_t *t, const qbuf_t *hdrs,
                             const void *body, size_t body_len,
                             quaderno_write_cb stream_cb, void *stream_ud,
                             size_t max_body_bytes, qhttp_resp_t *resp_out);

/**
 * Map a non-2xx HTTP status and optional firmware JSON error body into quaderno_error_t.
 *
 * @param[out] err    Optional error struct to populate (may be NULL).
 * @param      method HTTP method used for diagnostic context.
 * @param      path   Request path used for diagnostic context.
 * @param      status HTTP status code returned by the device.
 * @param      body   Response body buffer (parsed as JSON when present).
 * @return Mapped negative quaderno_err_t code (e.g. QUADERNO_ERR_NOT_FOUND, QUADERNO_ERR_AUTH, QUADERNO_ERR_HTTP).
 */
quaderno_err_t qhttp_map_error(quaderno_error_t *err, const char *method,
                               const char *path, int status, const qbuf_t *body);

/**
 * Perform a one-shot plaintext HTTP call on port 8080 for /register/ endpoints (capped at 1 MiB).
 *
 * @param      transport Optional transport to use (caller retains ownership); NULL uses a temporary OpenSSL transport.
 * @param      addr      Device host or IP address.
 * @param      timeout_ms Connect/I/O timeout in milliseconds.
 * @param      method    HTTP method (e.g. "GET", "POST").
 * @param      path      Request path (e.g. "/register/information").
 * @param      json_body Optional JSON request body (may be NULL).
 * @param[out] resp_out  Populated response struct on success (caller must call qhttp_resp_free()).
 * @param[out] err       Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK on 2xx response, or a negative quaderno_err_t code on failure.
 */
quaderno_err_t qhttp_reg_call(quaderno_transport_t *transport, const char *addr,
                              int timeout_ms, const char *method, const char *path,
                              const char *json_body, qhttp_resp_t *resp_out,
                              quaderno_error_t *err);

/**
 * Perform a one-shot plaintext HTTP call with an explicit port and response byte cap.
 *
 * @param      transport      Optional transport to use (caller retains ownership); NULL uses a temporary OpenSSL transport.
 * @param      addr           Device host or IP address.
 * @param      port           TCP port to connect to.
 * @param      timeout_ms     Connect/I/O timeout in milliseconds.
 * @param      max_body_bytes Maximum permitted response body size in bytes.
 * @param      method         HTTP method.
 * @param      path           Request path.
 * @param      json_body      Optional JSON request body (may be NULL).
 * @param[out] resp_out       Populated response struct on success (caller must call qhttp_resp_free()).
 * @param[out] err            Optional error details populated on failure (may be NULL).
 * @return QUADERNO_OK on 2xx response, or a negative quaderno_err_t code on failure.
 */
quaderno_err_t qhttp_reg_call_ex(quaderno_transport_t *transport, const char *addr,
                                 uint16_t port, int timeout_ms, size_t max_body_bytes,
                                 const char *method, const char *path,
                                 const char *json_body, qhttp_resp_t *resp_out,
                                 quaderno_error_t *err);

#endif /* QUADERNO_HTTP_INTERNAL_H */
