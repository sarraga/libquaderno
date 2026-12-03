/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * transfer_internal.h — Shared streaming download and 8 MiB chunked multipart
 * upload helpers used by api_docs.c, api_viewer.c, and api_system.c.
 */

#ifndef QUADERNO_TRANSFER_INTERNAL_H
#define QUADERNO_TRANSFER_INTERNAL_H

#include "session_internal.h"

#include <stdio.h>

/**
 * Stream a binary download (with optional byte range) directly to a caller write callback.
 *
 * @param      dev         Non-NULL authenticated session handle.
 * @param      path        Download endpoint path.
 * @param      range_start Inclusive start byte offset (-1 for full file).
 * @param      range_end   Inclusive end byte offset (-1 for open-ended range).
 * @param      cb          Non-NULL sink callback receiving streamed chunks.
 * @param      userdata    Opaque userdata forwarded to cb.
 * @param[out] bytes_out   Optional total streamed byte count (may be NULL).
 * @return QUADERNO_OK on success, or a negative quaderno_err_t code on I/O, HTTP, or sink abort failure.
 */
quaderno_err_t q_transfer_download_stream(quaderno_t *dev, const char *path,
                                          int64_t range_start, int64_t range_end,
                                          quaderno_write_cb cb, void *userdata,
                                          int64_t *bytes_out);

/**
 * Open a local regular file in binary read mode and query its exact byte size.
 *
 * @param      path     Local filesystem path.
 * @param[out] f_out    Receives the opened FILE stream on success.
 * @param[out] size_out Receives the file size in bytes on success.
 * @return 0 on success, or -1 if the file cannot be opened or is not a regular file.
 */
int q_transfer_open_file(const char *path, FILE **f_out, int64_t *size_out);

/**
 * Built-in quaderno_read_cb implementation reading sequentially from a FILE stream.
 *
 * @param[out] buf Destination buffer to fill.
 * @param      len Maximum bytes to read.
 * @param      ud  Pointer to an open `FILE` handle.
 * @return Bytes read (> 0), 0 on clean EOF, or -1 on read error.
 */
quaderno_ssize_t q_transfer_file_read_cb(void *buf, size_t len, void *ud);

/**
 * Upload a payload in 8 MiB multipart/form-data chunks with SHA-256 finalization.
 *
 * @param      dev         Non-NULL authenticated session handle.
 * @param      base_path   Upload endpoint base path (e.g. "/documents/<id>/file").
 * @param      filename    Sanitized filename used in the multipart Content-Disposition header.
 * @param      extra_qs    Optional extra query string suffix (may be NULL).
 * @param      total_bytes Total payload byte size (>= 0).
 * @param      rcb         Non-NULL read callback supplying payload bytes.
 * @param      rud         Opaque userdata forwarded to rcb.
 * @param      seek_file   Optional FILE pointer (used for fstat/rewind validation, may be NULL).
 * @param[out] out         Optional upload result metadata (caller must free with quaderno_upload_result_free()).
 * @return QUADERNO_OK on success, or a negative quaderno_err_t code on I/O, HTTP, or protocol failure.
 */
quaderno_err_t q_transfer_send_chunked_multipart(quaderno_t *dev, const char *base_path,
                                                 const char *filename, const char *extra_qs,
                                                 int64_t total_bytes, quaderno_read_cb rcb,
                                                 void *rud, FILE *seek_file,
                                                 quaderno_upload_result_t *out);

#endif /* QUADERNO_TRANSFER_INTERNAL_H */
