/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * paths.c — Cross-platform config directories, secure file I/O, and sleep.
 */

#include "internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <direct.h>
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <time.h>
#  include <unistd.h>
#endif

char *quaderno_default_config_dir(void) {
    const char *env = getenv("QUADERNO_CONFIG");
    if (env && env[0]) return q_strdup(env);
    qbuf_t b;
    qbuf_init(&b);
#if defined(_WIN32)
    const char *appdata = getenv("APPDATA");
    if (!appdata || !appdata[0]) return NULL;
    qbuf_append_fmt(&b, "%s\\quaderno", appdata);
#else
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0]) {
        qbuf_append_fmt(&b, "%s/quaderno", xdg);
    } else {
        const char *home = getenv("HOME");
        if (!home || !home[0]) return NULL;
        qbuf_append_fmt(&b, "%s/.config/quaderno", home);
    }
#endif
    return b.data;
}

int q_mkdir_p(const char *path, int mode) {
#if defined(_WIN32)
    (void)mode; /* _mkdir() takes no permission bits */
#endif
    if (!path || !path[0]) return -1;
    char *copy = q_strdup(path);
    if (!copy) return -1;
    for (char *p = copy + 1; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            char saved = *p;
            *p = '\0';
#if defined(_WIN32)
            _mkdir(copy);
#else
            mkdir(copy, (mode_t)mode);
#endif
            *p = saved;
        }
    }
#if defined(_WIN32)
    int rc = (_mkdir(copy) == 0 || errno == EEXIST) ? 0 : -1;
#else
    int rc = (mkdir(copy, (mode_t)mode) == 0 || errno == EEXIST) ? 0 : -1;
    if (rc == 0) {
        struct stat st;
        if (stat(copy, &st) != 0 || !S_ISDIR(st.st_mode)) {
            rc = -1;
        } else if ((mode & 0777) == 0700) {
            (void)chmod(copy, (mode_t)mode);
        }
    }
#endif
    free(copy);
    return rc;
}

int q_write_file_secure(const char *path, const void *data, size_t len, int private_mode) {
    if (!path || !path[0]) return -1;
#if defined(_WIN32)
    (void)private_mode;
    qbuf_t tmp;
    qbuf_init(&tmp);
    qbuf_append_fmt(&tmp, "%s.tmp", path);
    if (!tmp.data) return -1;
    FILE *f = fopen(tmp.data, "wb");
    if (!f) { qbuf_free(&tmp); return -1; }
    size_t w = len > 0 ? fwrite(data, 1, len, f) : 0;
    int ferr = ferror(f);
    fclose(f);
    if (w != len || ferr) {
        remove(tmp.data);
        qbuf_free(&tmp);
        return -1;
    }
    int ok = MoveFileExA(tmp.data, path, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
    if (ok != 0) remove(tmp.data);
    qbuf_free(&tmp);
    return ok;
#else
    /* Atomic write via mkstemp in target's parent directory (never world-readable first) */
    const char *slash = strrchr(path, '/');
    qbuf_t tmpl;
    qbuf_init(&tmpl);
    if (slash) {
        size_t dir_len = (size_t)(slash - path);
        if (dir_len == 0) dir_len = 1; /* "/" */
        qbuf_append(&tmpl, path, dir_len);
        qbuf_append_fmt(&tmpl, "/.%s.XXXXXX", slash + 1);
    } else {
        qbuf_append_fmt(&tmpl, ".%s.XXXXXX", path);
    }
    if (!tmpl.data) return -1;

    int fd = mkstemp(tmpl.data);
    if (fd < 0) { qbuf_free(&tmpl); return -1; }
    mode_t mode = private_mode ? 0600 : 0644;
    if (fchmod(fd, mode) != 0) {
        close(fd);
        unlink(tmpl.data);
        qbuf_free(&tmpl);
        return -1;
    }

    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            unlink(tmpl.data);
            qbuf_free(&tmpl);
            return -1;
        }
        written += (size_t)n;
    }
    if (close(fd) != 0 || rename(tmpl.data, path) != 0) {
        unlink(tmpl.data);
        qbuf_free(&tmpl);
        return -1;
    }
    qbuf_free(&tmpl);
    return 0;
#endif
}

#define Q_READ_FILE_MAX (64u * 1024u * 1024u)

int q_read_file_all(const char *path, uint8_t **out, size_t *len_out) {
    if (!path || !out || !len_out) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
#if defined(_WIN32)
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    int64_t sz = _ftelli64(f);
    if (sz < 0 || (uint64_t)sz > Q_READ_FILE_MAX || _fseeki64(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
#else
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode)
        || st.st_size < 0 || (uint64_t)st.st_size > Q_READ_FILE_MAX) {
        fclose(f);
        return -1;
    }
    int64_t sz = (int64_t)st.st_size;
#endif
    uint8_t *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    int ferr = ferror(f);
    fclose(f);
    if (ferr || rd != (size_t)sz) { free(buf); return -1; }
    buf[rd] = 0;
    *out = buf;
    *len_out = rd;
    return 0;
}

void q_sleep_ms(int ms) {
    if (ms <= 0) return;
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

int64_t q_now_ms(void) {
#if defined(_WIN32)
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
    }
    return (int64_t)time(NULL) * 1000;
#endif
}
