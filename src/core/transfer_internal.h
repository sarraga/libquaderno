/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * transfer_internal.h — Shared streaming download and 8 MiB chunked multipart
 * upload helpers used by api_docs.c, api_viewer.c, and api_system.c.
 */

#ifndef QUADERNO_TRANSFER_INTERNAL_H
#define QUADERNO_TRANSFER_INTERNAL_H

#include "session_internal.h"

#include <stdio.h>

quaderno_err_t q_transfer_download_stream(quaderno_t *dev, const char *path,
                                          int64_t range_start, int64_t range_end,
                                          quaderno_write_cb cb, void *userdata,
                                          int64_t *bytes_out);

int q_transfer_open_file(const char *path, FILE **f_out, int64_t *size_out);

quaderno_ssize_t q_transfer_file_read_cb(void *buf, size_t len, void *ud);

quaderno_err_t q_transfer_send_chunked_multipart(quaderno_t *dev, const char *base_path,
                                                 const char *filename, const char *extra_qs,
                                                 int64_t total_bytes, quaderno_read_cb rcb,
                                                 void *rud, FILE *seek_file,
                                                 quaderno_upload_result_t *out);

#endif /* QUADERNO_TRANSFER_INTERNAL_H */
