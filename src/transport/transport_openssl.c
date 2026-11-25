/*
 * transport_openssl.c — Default quaderno_transport_t using OpenSSL over TCP
 * (POSIX sockets on Linux/macOS, Winsock2 on Windows).
 */

#include "internal.h"

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <winsock2.h>
#  include <ws2tcpip.h>
   typedef SOCKET qsock_t;
#  define QSOCK_INVALID INVALID_SOCKET
#  define qsock_close(s) closesocket(s)
#else
#  include <netdb.h>
#  include <sys/socket.h>
#  include <sys/time.h>
#  include <unistd.h>
   typedef int qsock_t;
#  define QSOCK_INVALID (-1)
#  define qsock_close(s) close(s)
#endif

typedef struct {
    qsock_t  fd;
    SSL_CTX *ssl_ctx;
    SSL     *ssl;
} openssl_ctx_t;

static void set_timeouts(qsock_t fd, int timeout_ms) {
    if (timeout_ms <= 0) return;
#if defined(_WIN32)
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static void ossl_close(void *vctx) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c) return;
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd != QSOCK_INVALID) {
        qsock_close(c->fd);
        c->fd = QSOCK_INVALID;
    }
}

static int ossl_connect(void *vctx, const char *host, uint16_t port, int use_tls,
                        const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    ossl_close(c);

#if defined(_WIN32)
    static int wsa_ready = 0;
    if (!wsa_ready) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) wsa_ready = 1;
    }
#endif

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) return -1;

    qsock_t fd = QSOCK_INVALID;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == QSOCK_INVALID) continue;
        set_timeouts(fd, timeout_ms);
        if (connect(fd, ai->ai_addr, (int)ai->ai_addrlen) == 0) break;
        qsock_close(fd);
        fd = QSOCK_INVALID;
    }
    freeaddrinfo(res);
    if (fd == QSOCK_INVALID) return -1;
    c->fd = fd;

    if (!use_tls) return 0;

    if (!c->ssl_ctx) {
        c->ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!c->ssl_ctx) { ossl_close(c); return -1; }
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_security_level(c->ssl_ctx, 0);
    }

    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) { ossl_close(c); return -1; }
    SSL_set_fd(c->ssl, (int)c->fd);
    SSL_set_tlsext_host_name(c->ssl, "digitalpaper.local");
    if (SSL_connect(c->ssl) != 1) { ossl_close(c); return -1; }

    if (pinned_der && pinned_len > 0) {
        X509 *peer = SSL_get1_peer_certificate(c->ssl);
        if (!peer) { ossl_close(c); return -2; }
        unsigned char *der = NULL;
        int der_len = i2d_X509(peer, &der);
        X509_free(peer);
        int match = (der_len > 0 && (size_t)der_len == pinned_len
                     && CRYPTO_memcmp(der, pinned_der, pinned_len) == 0);
        OPENSSL_free(der);
        if (!match) { ossl_close(c); return -2; }
    }
    return 0;
}

static quaderno_ssize_t ossl_send(void *vctx, const void *buf, size_t len) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (c->ssl) {
        int n = SSL_write(c->ssl, buf, (int)(len > 0x7fffffff ? 0x7fffffff : len));
        return n > 0 ? (quaderno_ssize_t)n : -1;
    }
    if (c->fd == QSOCK_INVALID) return -1;
#if defined(_WIN32)
    int n = send(c->fd, (const char *)buf, (int)len, 0);
    return n > 0 ? (quaderno_ssize_t)n : -1;
#else
    return send(c->fd, buf, len, 0);
#endif
}

static quaderno_ssize_t ossl_recv(void *vctx, void *buf, size_t len) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (c->ssl) {
        int n = SSL_read(c->ssl, buf, (int)(len > 0x7fffffff ? 0x7fffffff : len));
        if (n > 0) return (quaderno_ssize_t)n;
        int err = SSL_get_error(c->ssl, n);
        return (err == SSL_ERROR_ZERO_RETURN) ? 0 : -1;
    }
    if (c->fd == QSOCK_INVALID) return -1;
#if defined(_WIN32)
    int n = recv(c->fd, (char *)buf, (int)len, 0);
    return n >= 0 ? (quaderno_ssize_t)n : -1;
#else
    return recv(c->fd, buf, len, 0);
#endif
}

static void ossl_destroy(void *vctx) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c) return;
    ossl_close(c);
    if (c->ssl_ctx) SSL_CTX_free(c->ssl_ctx);
    free(c);
}

quaderno_transport_t *quaderno_transport_openssl_new(void) {
    quaderno_transport_t *t = calloc(1, sizeof(*t));
    openssl_ctx_t *c = calloc(1, sizeof(*c));
    if (!t || !c) { free(t); free(c); return NULL; }
    c->fd = QSOCK_INVALID;
    t->ctx = c;
    t->connect = ossl_connect;
    t->send = ossl_send;
    t->recv = ossl_recv;
    t->close = ossl_close;
    t->destroy = ossl_destroy;
    return t;
}
