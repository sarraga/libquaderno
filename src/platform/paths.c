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
#endif
    free(copy);
    return rc;
}

int q_write_file_secure(const char *path, const void *data, size_t len, int private_mode) {
#if defined(_WIN32)
    (void)private_mode;
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = len > 0 ? fwrite(data, 1, len, f) : 0;
    fclose(f);
    return w == len ? 0 : -1;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, private_mode ? 0600 : 0644);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n <= 0) { close(fd); return -1; }
        written += (size_t)n;
    }
    if (private_mode) fchmod(fd, 0600);
    close(fd);
    return 0;
#endif
}

int q_read_file_all(const char *path, uint8_t **out, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    uint8_t *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (rd != (size_t)sz) { free(buf); return -1; }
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
