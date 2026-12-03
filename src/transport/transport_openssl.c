/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * transport_openssl.c — Default quaderno_transport_t using OpenSSL over TCP
 * (POSIX sockets on Linux/macOS, Winsock2 on Windows).
 */

#include "internal.h"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
   typedef SOCKET qsock_t;
#  define QSOCK_INVALID INVALID_SOCKET
#  define qsock_close(s) closesocket(s)

static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK wsa_init_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wd;
    return WSAStartup(MAKEWORD(2, 2), &wd) == 0 ? TRUE : FALSE;
}

void q_ensure_winsock(void) {
    (void)InitOnceExecuteOnce(&g_wsa_once, wsa_init_once, NULL, NULL);
}
#else
#  include <sys/types.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <netdb.h>
#  include <poll.h>
#  include <pthread.h>
#  include <sys/socket.h>
#  include <sys/time.h>
#  include <unistd.h>
   typedef int qsock_t;
#  define QSOCK_INVALID (-1)
#  define qsock_close(s) close(s)

void q_ensure_winsock(void) {}
#endif

/* Embed quaderno_transport_t as the first member so a single calloc/free owns
 * both the vtable and the OpenSSL state (zero leaks on destroy). */
typedef struct {
    quaderno_transport_t vtable;
    qsock_t              fd;
    SSL_CTX             *ssl_ctx;
    SSL                 *ssl;
    int                  io_failed;
} openssl_ctx_t;

static void set_cloexec(qsock_t fd) {
#if !defined(_WIN32) && defined(FD_CLOEXEC)
    int fl = fcntl(fd, F_GETFD, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
#else
    (void)fd;
#endif
}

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

static void disable_sigpipe(qsock_t fd) {
#if defined(SO_NOSIGPIPE)
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

static void ossl_close(void *vctx) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c) return;
    if (c->ssl) {
        /* Only attempt TLS close_notify if socket didn't already fatal-error */
        if (!c->io_failed && SSL_get_shutdown(c->ssl) == 0) {
            (void)SSL_shutdown(c->ssl);
        }
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd != QSOCK_INVALID) {
        qsock_close(c->fd);
        c->fd = QSOCK_INVALID;
    }
    c->io_failed = 0;
}

static int connect_with_timeout(qsock_t fd, const struct sockaddr *sa, int salen, int timeout_ms) {
    if (timeout_ms <= 0) {
        return connect(fd, sa, (socklen_t)salen) == 0 ? 0 : -1;
    }
#if defined(_WIN32)
    u_long nb = 1;
    ioctlsocket(fd, FIONBIO, &nb);
    int rc = connect(fd, sa, salen);
    if (rc != 0 && WSAGetLastError() != WSAEWOULDBLOCK) return -1;
    if (rc != 0) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        if (select(0, NULL, &wfds, NULL, &tv) <= 0) return -1;
        int so_err = 0;
        int slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0 || so_err != 0)
            return -1;
    }
    nb = 0;
    ioctlsocket(fd, FIONBIO, &nb);
    return 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, sa, (socklen_t)salen);
    if (rc != 0 && errno != EINPROGRESS) return -1;
    if (rc != 0) {
        int64_t deadline = q_now_ms() + timeout_ms;
        while (1) {
            int64_t rem = deadline - q_now_ms();
            if (rem <= 0) return -1;
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, (int)rem);
            if (prc < 0 && errno == EINTR) continue;
            if (prc <= 0) return -1;
            break;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0)
            return -1;
    }
    if (flags >= 0) fcntl(fd, F_SETFL, flags);
    return 0;
#endif
}

static const char *strip_ipv6_brackets(const char *host, char *buf, size_t buf_cap) {
    if (host[0] != '[') return host;
    size_t n = strlen(host);
    if (n >= 2 && host[n - 1] == ']' && n - 2 < buf_cap) {
        memcpy(buf, host + 1, n - 2);
        buf[n - 2] = '\0';
        return buf;
    }
    return host;
}

static qsock_t dial_tcp(const char *host, uint16_t port, int timeout_ms) {
    char host_buf[256];
    const char *bare = strip_ipv6_brackets(host, host_buf, sizeof(host_buf));

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(bare, port_s, &hints, &res) != 0 || !res) return QSOCK_INVALID;

    int64_t deadline = timeout_ms > 0 ? (q_now_ms() + timeout_ms) : 0;
    qsock_t fd = QSOCK_INVALID;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int step_ms = timeout_ms;
        if (timeout_ms > 0) {
            int64_t rem = deadline - q_now_ms();
            if (rem <= 0) break;
            step_ms = (int)rem;
        }
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == QSOCK_INVALID) continue;
        set_cloexec(fd);
        disable_sigpipe(fd);
        if (connect_with_timeout(fd, ai->ai_addr, (int)ai->ai_addrlen, step_ms) == 0) {
            set_timeouts(fd, timeout_ms);
            break;
        }
        qsock_close(fd);
        fd = QSOCK_INVALID;
    }
    freeaddrinfo(res);
    return fd;
}

#if defined(MSG_NOSIGNAL) && !defined(SO_NOSIGPIPE) && !defined(_WIN32)
#  ifndef BIO_FLAGS_IN_EOF
#    define BIO_FLAGS_IN_EOF 0x800
#  endif
static pthread_once_t g_nosigpipe_bio_once = PTHREAD_ONCE_INIT;
static BIO_METHOD *g_nosigpipe_bio_meth = NULL;

static int nosigpipe_fd(BIO *b) {
    return BIO_get_init(b) ? (int)(intptr_t)BIO_get_data(b) : -1;
}

static int nosigpipe_sock_write(BIO *b, const char *in, int inl) {
    int fd = nosigpipe_fd(b);
    if (fd < 0 || !in || inl <= 0) return -1;
    ssize_t ret;
    do {
        errno = 0;
        ret = send(fd, in, (size_t)inl, MSG_NOSIGNAL);
    } while (ret < 0 && errno == EINTR);
    BIO_clear_retry_flags(b);
    return (int)ret;
}

static int nosigpipe_sock_read(BIO *b, char *out, int outl) {
    int fd = nosigpipe_fd(b);
    if (fd < 0 || !out || outl <= 0) return -1;
    ssize_t ret;
    do {
        errno = 0;
        ret = recv(fd, out, (size_t)outl, 0);
    } while (ret < 0 && errno == EINTR);
    BIO_clear_retry_flags(b);
    if (ret == 0) {
        BIO_set_flags(b, BIO_FLAGS_IN_EOF);
    }
    return (int)ret;
}

static long nosigpipe_sock_ctrl(BIO *b, int cmd, long num, void *ptr) {
    switch (cmd) {
    case BIO_C_SET_FD:
        if (!ptr) return 0;
        BIO_set_data(b, (void *)(intptr_t)(*(int *)ptr));
        BIO_set_shutdown(b, (int)num);
        BIO_set_init(b, 1);
        return 1;
    case BIO_C_GET_FD:
        if (!BIO_get_init(b)) return -1;
        if (ptr) *(int *)ptr = nosigpipe_fd(b);
        return (long)nosigpipe_fd(b);
    case BIO_CTRL_GET_CLOSE:
        return (long)BIO_get_shutdown(b);
    case BIO_CTRL_SET_CLOSE:
        BIO_set_shutdown(b, (int)num);
        return 1;
    case BIO_CTRL_EOF:
        return (BIO_test_flags(b, BIO_FLAGS_IN_EOF) != 0) ? 1L : 0L;
    case BIO_CTRL_FLUSH:
    case BIO_CTRL_DUP:
        return 1;
    default:
        return 0;
    }
}

static int nosigpipe_sock_create(BIO *b) {
    BIO_set_init(b, 0);
    BIO_set_data(b, (void *)(intptr_t)-1);
    return 1;
}

static int nosigpipe_sock_destroy(BIO *b) {
    if (!b) return 0;
    if (BIO_get_shutdown(b) && BIO_get_init(b)) {
        int fd = nosigpipe_fd(b);
        if (fd >= 0) close(fd);
    }
    BIO_set_init(b, 0);
    return 1;
}

static void init_nosigpipe_bio(void) {
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOCKET, "quaderno_socket");
    if (!m) return;
    BIO_meth_set_write(m, nosigpipe_sock_write);
    BIO_meth_set_read(m, nosigpipe_sock_read);
    BIO_meth_set_ctrl(m, nosigpipe_sock_ctrl);
    BIO_meth_set_create(m, nosigpipe_sock_create);
    BIO_meth_set_destroy(m, nosigpipe_sock_destroy);
    g_nosigpipe_bio_meth = m;
}
#endif

static int setup_tls_session(openssl_ctx_t *c) {
    if (!c->ssl_ctx) {
        c->ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!c->ssl_ctx) return -1;
        SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
        SSL_CTX_set_mode(c->ssl_ctx, SSL_MODE_AUTO_RETRY);
#if !defined(LIBRESSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
        SSL_CTX_set_security_level(c->ssl_ctx, 0);
#endif
        if (SSL_CTX_set_cipher_list(c->ssl_ctx,
                                    "DEFAULT:!aNULL:!eNULL:!MD5:!DES:!RC4:!EXPORT") != 1) {
            SSL_CTX_free(c->ssl_ctx);
            c->ssl_ctx = NULL;
            return -1;
        }
    }
    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) return -1;
#if defined(MSG_NOSIGNAL) && !defined(SO_NOSIGPIPE) && !defined(_WIN32)
    pthread_once(&g_nosigpipe_bio_once, init_nosigpipe_bio);
    if (g_nosigpipe_bio_meth) {
        BIO *bio = BIO_new(g_nosigpipe_bio_meth);
        if (!bio) return -1;
        BIO_set_fd(bio, (int)c->fd, BIO_NOCLOSE);
        SSL_set_bio(c->ssl, bio, bio);
    } else {
        SSL_set_fd(c->ssl, (int)c->fd);
    }
#else
    SSL_set_fd(c->ssl, (int)c->fd);
#endif
    SSL_set_tlsext_host_name(c->ssl, "digitalpaper.local");
    while (1) {
#if !defined(_WIN32)
        errno = 0;
#endif
        int rc = SSL_connect(c->ssl);
        if (rc == 1) return 0;
#if !defined(_WIN32)
        int err = SSL_get_error(c->ssl, rc);
        if ((err == SSL_ERROR_SYSCALL || err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
            && errno == EINTR) {
            continue;
        }
#endif
        c->io_failed = 1;
        return -1;
    }
}

static int verify_pinned_cert(SSL *ssl, const uint8_t *pinned_der, size_t pinned_len) {
#if !defined(LIBRESSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509 *peer = SSL_get1_peer_certificate(ssl);
#else
    X509 *peer = SSL_get_peer_certificate(ssl);
#endif
    if (!peer) return -2;
    unsigned char *der = NULL;
    int der_len = i2d_X509(peer, &der);
    X509_free(peer);
    int match = (der_len > 0 && (size_t)der_len == pinned_len
                 && CRYPTO_memcmp(der, pinned_der, pinned_len) == 0);
    OPENSSL_free(der);
    return match ? 0 : -2;
}

static quaderno_transport_rc_t ossl_connect(void *vctx, const char *host, uint16_t port,
                                            int use_tls, const uint8_t *pinned_der,
                                            size_t pinned_len, int timeout_ms) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c) return QUADERNO_TRANSPORT_ERR;
    ossl_close(c);
    if (!host || !host[0]) return QUADERNO_TRANSPORT_ERR;

    q_ensure_winsock();

    c->fd = dial_tcp(host, port, timeout_ms);
    if (c->fd == QSOCK_INVALID) return QUADERNO_TRANSPORT_ERR;
    if (!use_tls) return QUADERNO_TRANSPORT_OK;

    if (setup_tls_session(c) != 0) {
        ossl_close(c);
        return QUADERNO_TRANSPORT_ERR;
    }
    if (pinned_der && pinned_len > 0 && verify_pinned_cert(c->ssl, pinned_der, pinned_len) != 0) {
        c->io_failed = 1;
        ossl_close(c);
        return QUADERNO_TRANSPORT_ERR_CERT_PIN;
    }
    return QUADERNO_TRANSPORT_OK;
}

static quaderno_ssize_t ossl_send(void *vctx, const void *buf, size_t len) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c || (!buf && len > 0)) return -1;
    if (len == 0) return (c->ssl || c->fd != QSOCK_INVALID) ? 0 : -1;
    if (c->ssl) {
        while (1) {
#if !defined(_WIN32)
            errno = 0;
#endif
            int n = SSL_write(c->ssl, buf, (int)(len > 0x7fffffff ? 0x7fffffff : len));
            if (n > 0) return (quaderno_ssize_t)n;
#if !defined(_WIN32)
            int err = SSL_get_error(c->ssl, n);
            if ((err == SSL_ERROR_SYSCALL || err == SSL_ERROR_WANT_READ
                 || err == SSL_ERROR_WANT_WRITE) && errno == EINTR) {
                continue;
            }
#endif
            c->io_failed = 1;
            return -1;
        }
    }
    if (c->fd == QSOCK_INVALID) return -1;
#if defined(_WIN32)
    int n = send(c->fd, (const char *)buf, (int)(len > 0x7fffffff ? 0x7fffffff : len), 0);
    return n > 0 ? (quaderno_ssize_t)n : -1;
#else
    ssize_t n;
    do {
#  if defined(MSG_NOSIGNAL)
        n = send(c->fd, buf, len, MSG_NOSIGNAL);
#  else
        n = send(c->fd, buf, len, 0);
#  endif
    } while (n < 0 && errno == EINTR);
    return n > 0 ? (quaderno_ssize_t)n : -1;
#endif
}

static quaderno_ssize_t ossl_recv(void *vctx, void *buf, size_t len) {
    openssl_ctx_t *c = (openssl_ctx_t *)vctx;
    if (!c || (!buf && len > 0)) return -1;
    if (len == 0) return (c->ssl || c->fd != QSOCK_INVALID) ? 0 : -1;
    if (c->ssl) {
        while (1) {
#if !defined(_WIN32)
            errno = 0;
#endif
            int n = SSL_read(c->ssl, buf, (int)(len > 0x7fffffff ? 0x7fffffff : len));
            if (n > 0) return (quaderno_ssize_t)n;
            int err = SSL_get_error(c->ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN) return 0;
#if !defined(_WIN32)
            if ((err == SSL_ERROR_SYSCALL || err == SSL_ERROR_WANT_READ
                 || err == SSL_ERROR_WANT_WRITE) && errno == EINTR) {
                continue;
            }
#endif
            c->io_failed = 1;
            return -1;
        }
    }
    if (c->fd == QSOCK_INVALID) return -1;
#if defined(_WIN32)
    int n = recv(c->fd, (char *)buf, (int)(len > 0x7fffffff ? 0x7fffffff : len), 0);
    return n >= 0 ? (quaderno_ssize_t)n : -1;
#else
    ssize_t n;
    do {
        n = recv(c->fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n >= 0 ? (quaderno_ssize_t)n : -1;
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
    openssl_ctx_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->fd = QSOCK_INVALID;
    c->vtable.ctx = c;
    c->vtable.connect = ossl_connect;
    c->vtable.send = ossl_send;
    c->vtable.recv = ossl_recv;
    c->vtable.close = ossl_close;
    c->vtable.destroy = ossl_destroy;
    return &c->vtable;
}

int q_probe_tcp(const char *addr, uint16_t port, int timeout_ms) {
    if (!addr || !addr[0]) return 0;
    quaderno_transport_t *t = quaderno_transport_openssl_new();
    if (!t) return 0;
    int ok = (t->connect(t->ctx, addr, port, 0, NULL, 0,
                         timeout_ms > 0 ? timeout_ms : Q_TCP_PROBE_DEFAULT_TIMEOUT_MS)
              == QUADERNO_TRANSPORT_OK);
    t->destroy(t->ctx);
    return ok;
}

int q_probe_tls_pin(const char *addr, const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    if (!addr || !addr[0] || !pinned_der || pinned_len == 0) return 0;
    quaderno_transport_t *t = quaderno_transport_openssl_new();
    if (!t) return 0;
    int ok = (t->connect(t->ctx, addr, QUADERNO_HTTPS_PORT, 1,
                         pinned_der, pinned_len,
                         timeout_ms > 0 ? timeout_ms : Q_TLS_PROBE_DEFAULT_TIMEOUT_MS)
              == QUADERNO_TRANSPORT_OK);
    t->destroy(t->ctx);
    return ok;
}
