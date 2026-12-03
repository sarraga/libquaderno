/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * mdns_platform.c — OS-native mDNS cache fast-paths:
 *   - macOS: Bonjour (mDNSResponder) via <dns_sd.h>
 *   - Linux: Avahi cache via posix_spawn("/usr/bin/avahi-browse", ...)
 *   - Other platforms: no-op (falls straight through to mdns_udp.c)
 */

#include "mdns_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#  include <arpa/inet.h>
#  include <dns_sd.h>
#  include <errno.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>

typedef struct {
    uint32_t ifidx;
    char     name[128];
    char     regtype[128];
    char     domain[128];
} bonjour_inst_t;

typedef struct {
    bonjour_inst_t items[MDNS_MAX_PROBES];
    size_t         count;
    int            more_coming;
} bonjour_browse_ctx_t;

static void DNSSD_API on_bonjour_browse(DNSServiceRef sd, DNSServiceFlags flags,
                                        uint32_t ifidx, DNSServiceErrorType err,
                                        const char *name, const char *regtype,
                                        const char *domain, void *ctx) {
    (void)sd;
    bonjour_browse_ctx_t *bc = (bonjour_browse_ctx_t *)ctx;
    if (err == kDNSServiceErr_NoError && (flags & kDNSServiceFlagsAdd)
        && name && regtype && domain && bc->count < MDNS_MAX_PROBES) {
        int dup = 0;
        for (size_t i = 0; i < bc->count; ++i) {
            if (bc->items[i].ifidx == ifidx && strcmp(bc->items[i].name, name) == 0
                && strcmp(bc->items[i].regtype, regtype) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            bonjour_inst_t *it = &bc->items[bc->count++];
            it->ifidx = ifidx;
            q_strlcpy(it->name, name, sizeof(it->name));
            q_strlcpy(it->regtype, regtype, sizeof(it->regtype));
            q_strlcpy(it->domain, domain, sizeof(it->domain));
        }
    }
    bc->more_coming = (flags & kDNSServiceFlagsMoreComing) ? 1 : 0;
}

typedef struct {
    int      resolved;
    char     host[260];
    uint16_t port;
} bonjour_resolve_ctx_t;

static void DNSSD_API on_bonjour_resolve(DNSServiceRef sd, DNSServiceFlags flags,
                                         uint32_t ifidx, DNSServiceErrorType err,
                                         const char *fullname, const char *hosttarget,
                                         uint16_t port_be, uint16_t txtLen,
                                         const unsigned char *txtRecord, void *ctx) {
    (void)sd; (void)flags; (void)ifidx; (void)fullname; (void)txtLen; (void)txtRecord;
    bonjour_resolve_ctx_t *rc = (bonjour_resolve_ctx_t *)ctx;
    if (err == kDNSServiceErr_NoError && hosttarget) {
        q_strlcpy(rc->host, hosttarget, sizeof(rc->host));
        size_t n = strlen(rc->host);
        while (n > 0 && rc->host[n - 1] == '.') rc->host[--n] = '\0';
        rc->port = ntohs(port_be);
        rc->resolved = 1;
    }
}

typedef struct {
    char   ips[MDNS_MAX_PROBES][64];
    size_t count;
    int    more_coming;
} bonjour_addr_ctx_t;

static void DNSSD_API on_bonjour_addr(DNSServiceRef sd, DNSServiceFlags flags,
                                      uint32_t ifidx, DNSServiceErrorType err,
                                      const char *hostname, const struct sockaddr *sa,
                                      uint32_t ttl, void *ctx) {
    (void)sd; (void)ifidx; (void)hostname; (void)ttl;
    bonjour_addr_ctx_t *ac = (bonjour_addr_ctx_t *)ctx;
    if (err == kDNSServiceErr_NoError && (flags & kDNSServiceFlagsAdd) && sa
        && ac->count < MDNS_MAX_PROBES) {
        char ip[64] = { 0 };
        if (sa->sa_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        } else if (sa->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
            inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
        }
        if (ip[0] && quaderno_is_wifi_addr(ip)) {
            int dup = 0;
            for (size_t i = 0; i < ac->count; ++i) {
                if (strcmp(ac->ips[i], ip) == 0) { dup = 1; break; }
            }
            if (!dup) q_strlcpy(ac->ips[ac->count++], ip, 64);
        }
    }
    ac->more_coming = (flags & kDNSServiceFlagsMoreComing) ? 1 : 0;
}

static void wait_sdref(DNSServiceRef ref, int64_t deadline_ms,
                       int (*is_done)(const void *), const void *ctx) {
    int fd = DNSServiceRefSockFD(ref);
    while (fd >= 0 && q_now_ms() < deadline_ms && !is_done(ctx)) {
        int64_t rem = deadline_ms - q_now_ms();
        if (rem <= 0) break;
        if (rem > MDNS_POLL_SLICE_MS) rem = MDNS_POLL_SLICE_MS;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc > 0 && (pfd.revents & POLLIN)) {
            if (DNSServiceProcessResult(ref) != kDNSServiceErr_NoError) break;
        }
    }
    DNSServiceRefDeallocate(ref);
}

static int browse_done(const void *p) {
    const bonjour_browse_ctx_t *bc = (const bonjour_browse_ctx_t *)p;
    return bc->count > 0 && !bc->more_coming;
}
static int resolve_done(const void *p) {
    return ((const bonjour_resolve_ctx_t *)p)->resolved;
}
static int addr_done(const void *p) {
    const bonjour_addr_ctx_t *ac = (const bonjour_addr_ctx_t *)p;
    return ac->count > 0 && !ac->more_coming;
}

void q_mdns_browse_platform(q_mdns_state_t *st, int timeout_ms, const char *serial_hint,
                            const uint8_t *pinned_der, size_t pinned_len) {
    if (timeout_ms <= 0) return;
    int64_t now = q_now_ms();
    int64_t deadline = now + timeout_ms;
    int64_t browse_dl = now + (timeout_ms < MDNS_BONJOUR_BROWSE_MS
                               ? timeout_ms : MDNS_BONJOUR_BROWSE_MS);

    bonjour_browse_ctx_t bc;
    memset(&bc, 0, sizeof(bc));
    bc.more_coming = 1;
    DNSServiceRef bref = NULL;
    if (DNSServiceBrowse(&bref, 0, 0, "_dp_fujitsu._tcp.", "local.",
                         on_bonjour_browse, &bc) != kDNSServiceErr_NoError || !bref) {
        return;
    }
    wait_sdref(bref, browse_dl, browse_done, &bc);

    for (size_t i = 0; i < bc.count; ++i) {
        if (q_now_ms() >= deadline || st->n_checked >= MDNS_MAX_PROBES) break;
        bonjour_resolve_ctx_t rc;
        memset(&rc, 0, sizeof(rc));
        DNSServiceRef rref = NULL;
        if (DNSServiceResolve(&rref, 0, bc.items[i].ifidx, bc.items[i].name,
                              bc.items[i].regtype, bc.items[i].domain,
                              on_bonjour_resolve, &rc) != kDNSServiceErr_NoError || !rref)
            continue;
        int64_t rdl = q_now_ms() + MDNS_BONJOUR_STEP_MS;
        if (rdl > deadline) rdl = deadline;
        wait_sdref(rref, rdl, resolve_done, &rc);
        if (!rc.resolved || rc.port != QUADERNO_HTTP_PORT) continue;

        bonjour_addr_ctx_t ac;
        memset(&ac, 0, sizeof(ac));
        ac.more_coming = 1;
        char fqhost[264];
        snprintf(fqhost, sizeof(fqhost), "%s.", rc.host);
        DNSServiceRef aref = NULL;
        if (DNSServiceGetAddrInfo(&aref, 0, bc.items[i].ifidx,
                                  kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6,
                                  fqhost, on_bonjour_addr, &ac) != kDNSServiceErr_NoError || !aref)
            continue;
        int64_t adl = q_now_ms() + MDNS_BONJOUR_STEP_MS;
        if (adl > deadline) adl = deadline;
        wait_sdref(aref, adl, addr_done, &ac);

        char full_inst[384];
        snprintf(full_inst, sizeof(full_inst), "%s.%s%s",
                 bc.items[i].name, bc.items[i].regtype, bc.items[i].domain);
        if (q_mdns_verify_candidates(full_inst, rc.host, rc.port, ac.ips, ac.count, st,
                                     deadline, serial_hint, pinned_der, pinned_len))
            return;
    }
}

#elif defined(__linux__)
#  include <errno.h>
#  include <fcntl.h>
#  include <poll.h>
#  include <signal.h>
#  include <spawn.h>
#  include <sys/wait.h>
#  include <unistd.h>

static void unescape_avahi(const char *src, char *out, size_t cap) {
    size_t pos = 0;
    for (size_t i = 0; src[i] && pos + 1 < cap; ) {
        if (src[i] == '\\' && isdigit((unsigned char)src[i + 1])
            && isdigit((unsigned char)src[i + 2]) && isdigit((unsigned char)src[i + 3])) {
            int val = (src[i + 1] - '0') * 100 + (src[i + 2] - '0') * 10 + (src[i + 3] - '0');
            if (val > 0 && val <= 255) {
                out[pos++] = (char)(uint8_t)val;
                i += 4;
                continue;
            }
        }
        out[pos++] = src[i++];
    }
    out[pos] = '\0';
}

static const char *find_avahi_browse_bin(void) {
    static const char *const kPaths[] = {
        "/usr/bin/avahi-browse",
        "/bin/avahi-browse",
    };
    for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
        if (access(kPaths[i], X_OK) == 0) return kPaths[i];
    }
    return NULL;
}

void q_mdns_browse_platform(q_mdns_state_t *st, int timeout_ms, const char *serial_hint,
                            const uint8_t *pinned_der, size_t pinned_len) {
    if (timeout_ms <= 0) return;
    const char *avahi_bin = find_avahi_browse_bin();
    if (!avahi_bin) return;

    int64_t deadline = q_now_ms() + timeout_ms;
    int pipefd[2];
    if (pipe(pipefd) != 0) return;
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return;
    }
    int act_rc = 0;
    act_rc |= posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    act_rc |= posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    act_rc |= posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (pipefd[0] != STDOUT_FILENO)
        act_rc |= posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    if (pipefd[1] != STDOUT_FILENO)
        act_rc |= posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    char *const argv[] = {
        "avahi-browse", "-c", "-r", "-t", "-p", "-d", "local", "_dp_fujitsu._tcp", NULL
    };
    char *const envp[] = { "LANG=C", "LC_ALL=C", NULL };

    pid_t pid = -1;
    int spawn_rc = (act_rc == 0) ? posix_spawn(&pid, avahi_bin, &actions, NULL, argv, envp) : -1;
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (spawn_rc != 0 || pid <= 0) {
        close(pipefd[0]);
        return;
    }
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags >= 0) fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

    qbuf_t out;
    qbuf_init(&out);
    int64_t read_dl = q_now_ms() + (timeout_ms < MDNS_AVAHI_READ_MS
                                    ? timeout_ms : MDNS_AVAHI_READ_MS);
    while (q_now_ms() < read_dl && out.len < 65536 && !out.err) {
        int64_t rem = read_dl - q_now_ms();
        if (rem <= 0) break;
        if (rem > MDNS_POLL_SLICE_MS) rem = MDNS_POLL_SLICE_MS;
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[1024];
            ssize_t n = read(pipefd[0], buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                break;
            }
            if (n == 0) break;
            qbuf_append(&out, buf, (size_t)n);
        }
    }
    int truncated = (out.len >= 65536);
    close(pipefd[0]);
    int status = 0;
    int64_t wait_dl = q_now_ms() + 50;
    while (1) {
        pid_t wrc = waitpid(pid, &status, WNOHANG);
        if (wrc != 0) {
            if (wrc < 0 && errno == EINTR) continue;
            break;
        }
        if (q_now_ms() >= wait_dl) {
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            break;
        }
        q_sleep_ms(5);
    }
    int exited_ok = (WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if ((!exited_ok && !truncated) || !qbuf_ok(&out)) {
        qbuf_free(&out);
        return;
    }
    if (truncated && out.data && out.len > 0) {
        char *last_nl = strrchr(out.data, '\n');
        if (last_nl) *last_nl = '\0';
        else out.data[0] = '\0';
    }

    typedef struct {
        char     inst[260];
        char     inst_key[260];
        char     host[260];
        uint16_t port;
        char     ips[MDNS_MAX_PROBES][64];
        size_t   n_ips;
    } avahi_row_t;
    avahi_row_t rows[MDNS_MAX_PROBES];
    size_t n_rows = 0;

    char *saveptr = NULL;
    for (char *line = strtok_r(out.data, "\r\n", &saveptr); line;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        char *fields[10];
        int nf = 0;
        char *p = line;
        while (nf < 10) {
            fields[nf++] = p;
            char *semi = strchr(p, ';');
            if (!semi) break;
            *semi = '\0';
            p = semi + 1;
        }
        if (nf < 9 || strcmp(fields[0], "=") != 0) continue;
        int port = atoi(fields[8]);
        if (port != (int)QUADERNO_HTTP_PORT) continue;
        char name[128], regtype[128], domain[128], host[260];
        unescape_avahi(fields[3], name, sizeof(name));
        unescape_avahi(fields[4], regtype, sizeof(regtype));
        unescape_avahi(fields[5], domain, sizeof(domain));
        unescape_avahi(fields[6], host, sizeof(host));
        const char *addr = fields[7];
        if (!name[0] || !host[0] || !addr[0]) continue;
        size_t hlen = strlen(host);
        while (hlen > 0 && host[hlen - 1] == '.') host[--hlen] = '\0';
        char inst[392], inst_key[260];
        snprintf(inst, sizeof(inst), "%s.%s.%s", name, regtype, domain);
        q_mdns_norm_dns(inst, inst_key, sizeof(inst_key));

        int idx = -1;
        for (size_t i = 0; i < n_rows; ++i) {
            if (strcmp(rows[i].inst_key, inst_key) == 0) { idx = (int)i; break; }
        }
        if (idx < 0) {
            if (n_rows >= MDNS_MAX_PROBES) continue;
            idx = (int)n_rows++;
            memset(&rows[idx], 0, sizeof(rows[idx]));
            q_strlcpy(rows[idx].inst, inst, sizeof(rows[idx].inst));
            q_strlcpy(rows[idx].inst_key, inst_key, sizeof(rows[idx].inst_key));
            q_strlcpy(rows[idx].host, host, sizeof(rows[idx].host));
            rows[idx].port = (uint16_t)port;
        }
        if (rows[idx].n_ips < MDNS_MAX_PROBES) {
            int dup = 0;
            for (size_t j = 0; j < rows[idx].n_ips; ++j) {
                if (strcmp(rows[idx].ips[j], addr) == 0) { dup = 1; break; }
            }
            if (!dup) q_strlcpy(rows[idx].ips[rows[idx].n_ips++], addr, 64);
        }
    }
    qbuf_free(&out);

    for (size_t i = 0; i < n_rows; ++i) {
        if (q_now_ms() >= deadline || st->n_checked >= MDNS_MAX_PROBES) break;
        if (q_mdns_verify_candidates(rows[i].inst, rows[i].host, rows[i].port,
                                     rows[i].ips, rows[i].n_ips, st, deadline,
                                     serial_hint, pinned_der, pinned_len))
            return;
    }
}

#else

void q_mdns_browse_platform(q_mdns_state_t *st, int timeout_ms, const char *serial_hint,
                            const uint8_t *pinned_der, size_t pinned_len) {
    (void)st; (void)timeout_ms; (void)serial_hint; (void)pinned_der; (void)pinned_len;
}

#endif
