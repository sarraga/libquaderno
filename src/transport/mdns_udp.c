/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * mdns_udp.c — Hardened Wi-Fi mDNS / DNS-SD discovery for `_dp_fujitsu._tcp.local`.
 *
 * Mirrors sarraga/quaderno's mdns.py + bonjour.py:
 *  - macOS: queries mDNSResponder via <dns_sd.h> (libSystem) first for ~15 ms warm-cache
 *    resolution while tablets are in Wi-Fi power-save, falling back to raw UDP multicast.
 *  - Linux: queries avahi-daemon cache via `avahi-browse -c -r -t -p` when available,
 *    falling back silently to raw UDP multicast.
 *  - Raw UDP multicast (224.0.0.251:5353): enumerates active non-loopback, non-PTP LAN
 *    IPv4 interfaces via getifaddrs() and pins IP_MULTICAST_IF / IP_ADD_MEMBERSHIP so
 *    VPN tunnels (e.g. utun*) cannot hijack mDNS; opens both :5353 (QM) and ephemeral
 *    (QU) sockets; performs full PTR -> SRV -> A/AAAA resolution with 500 ms resends.
 *  - Hardening: rejects non-LAN IPs (loopback, multicast, unspecified, reserved, link-local),
 *    enforces SRV port 8080, verifies GET /register/information (capped at 64 KiB) +
 *    optional TLS 1.2 certificate pin on port 8443, deduplicates dual-stack by serial
 *    (upgrading IPv6 -> IPv4), and bounds DNS name length (255 B), compression loops,
 *    records/packet (128), packets/tick (64), and probes (16).
 */

#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <winsock2.h>
#  include <ws2tcpip.h>
   typedef SOCKET msock_t;
#  define MSOCK_BAD INVALID_SOCKET
#  define msock_close(s) closesocket(s)
#else
#  include <sys/types.h>
#  include <arpa/inet.h>
#  include <errno.h>
#  include <fcntl.h>
#  include <ifaddrs.h>
#  include <net/if.h>
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
   typedef int msock_t;
#  define MSOCK_BAD (-1)
#  define msock_close(s) close(s)
#endif

#if defined(__APPLE__)
#  include <dns_sd.h>
#endif

#if defined(__linux__)
#  include <signal.h>
#  include <spawn.h>
#  include <sys/wait.h>
#endif

#define MDNS_PORT             5353u
#define MDNS_ADDR_V4          "224.0.0.251"
#define MDNS_MAX_DNS_NAME     255u
#define MDNS_MAX_RECORDS      128u
#define MDNS_MAX_PROBES       16u
#define MDNS_MAX_PACKETS_TICK 64u
#define MDNS_MAX_INFO_BYTES   65536u
#define MDNS_RESEND_MS        500

#define DNS_TYPE_A    1u
#define DNS_TYPE_PTR  12u
#define DNS_TYPE_AAAA 28u
#define DNS_TYPE_SRV  33u
#define DNS_CLASS_IN  1u
#define DNS_FLAG_RESP 0x8000u
#define DNS_FLAG_QU   0x8000u

/* --- Case-insensitive DNS name normalization ---------------------------------- */

static void norm_dns(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    while (len > 0 && src[len - 1] == '.') len--;
    if (len >= cap) len = cap - 1;
    for (size_t i = 0; i < len; ++i)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[len] = '\0';
}

/* --- Strict DNS wire encoding & decoding -------------------------------------- */

static int encode_dns_name(const char *name, uint8_t *out, size_t cap, size_t *len_out) {
    size_t pos = 0;
    const char *p = name;
    while (*p) {
        while (*p == '.') p++;
        if (!*p) break;
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || pos + 1 + llen + 1 > cap) return -1;
        out[pos++] = (uint8_t)llen;
        memcpy(out + pos, p, llen);
        pos += llen;
        p += llen;
    }
    if (pos + 1 > cap) return -1;
    out[pos++] = 0;
    *len_out = pos;
    return 0;
}

static int build_dns_query(const char *name, uint16_t qtype, int unicast,
                           uint8_t *out, size_t cap, size_t *len_out) {
    if (cap < 18) return -1;
    memset(out, 0, 12);
    out[5] = 1; /* QDCOUNT = 1 */
    size_t nlen = 0;
    if (encode_dns_name(name, out + 12, cap - 16, &nlen) != 0) return -1;
    size_t pos = 12 + nlen;
    uint16_t qclass = (uint16_t)(DNS_CLASS_IN | (unicast ? DNS_FLAG_QU : 0u));
    out[pos++] = (uint8_t)(qtype >> 8);
    out[pos++] = (uint8_t)(qtype & 0xFFu);
    out[pos++] = (uint8_t)(qclass >> 8);
    out[pos++] = (uint8_t)(qclass & 0xFFu);
    *len_out = pos;
    return 0;
}

static int read_dns_name_rec(const uint8_t *pkt, size_t len, size_t offset,
                             int depth, size_t *visited, size_t *nvisited,
                             char *out, size_t out_cap, size_t *out_len,
                             size_t *end_out) {
    if (depth > 16) return -1;
    size_t pos = offset;
    int jumped = 0;
    size_t end_pos = offset;

    while (1) {
        if (pos >= len) return -1;
        /* Cycle check across all visited offsets */
        for (size_t i = 0; i < *nvisited; ++i) {
            if (visited[i] == pos) return -1;
        }
        if (*nvisited >= 256) return -1;
        visited[(*nvisited)++] = pos;

        uint8_t c = pkt[pos];
        if (c == 0) {
            if (!jumped) end_pos = pos + 1;
            break;
        }
        if ((c & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) return -1;
            size_t ptr = (size_t)(((c & 0x3Fu) << 8) | pkt[pos + 1]);
            if (ptr >= len) return -1;
            for (size_t i = 0; i < *nvisited; ++i) {
                if (visited[i] == ptr) return -1;
            }
            if (!jumped) {
                end_pos = pos + 2;
                jumped = 1;
            }
            if (read_dns_name_rec(pkt, len, ptr, depth + 1, visited, nvisited,
                                  out, out_cap, out_len, NULL) != 0)
                return -1;
            break;
        }
        if ((c & 0xC0u) != 0) return -1; /* unsupported label flags */
        pos++;
        if (pos + c > len) return -1;
        size_t need = c + (*out_len > 0 ? 1u : 0u);
        if (*out_len + need > MDNS_MAX_DNS_NAME || *out_len + need + 1 > out_cap)
            return -1;
        if (*out_len > 0) out[(*out_len)++] = '.';
        memcpy(out + *out_len, pkt + pos, c);
        *out_len += c;
        out[*out_len] = '\0';
        pos += c;
    }
    if (end_out) *end_out = end_pos;
    return 0;
}

int q_mdns_read_name(const uint8_t *pkt, size_t len, size_t offset,
                     char *out, size_t out_cap, size_t *end_out) {
    if (!pkt || !out || out_cap == 0) return -1;
    out[0] = '\0';
    size_t visited[256];
    size_t nvisited = 0;
    size_t out_len = 0;
    return read_dns_name_rec(pkt, len, offset, 0, visited, &nvisited,
                             out, out_cap, &out_len, end_out);
}

/* --- Device info check on port 8080 ------------------------------------------- */

int q_mdns_fetch_serial(const char *addr, uint16_t port, int timeout_ms,
                        char *serial_out, size_t serial_cap) {
    if (serial_out && serial_cap > 0) serial_out[0] = '\0';
    if (!addr || !addr[0]) return -1;
    qhttp_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    if (qhttp_reg_call_ex(NULL, addr, port, timeout_ms > 0 ? timeout_ms : 1500,
                          MDNS_MAX_INFO_BYTES, "GET", "/register/information",
                          NULL, &resp, NULL) != QUADERNO_OK) {
        return -1;
    }
    if (resp.status != 200 || !resp.body.data || resp.body.len == 0) {
        qhttp_resp_free(&resp);
        return -1;
    }
    qjson_doc_t *j = qjson_parse(resp.body.data, resp.body.len);
    qhttp_resp_free(&resp);
    const qjson_val_t *root = qjson_root(j);
    if (!j || !qjson_is_obj(root)) {
        qjson_free(j);
        return -1;
    }
    const char *ser = qjson_str(root, "serial_number");
    if (ser && ser[0] && serial_out && serial_cap > 0) {
        q_strlcpy(serial_out, ser, serial_cap);
    }
    qjson_free(j);
    return 0;
}

/* --- Shared browse state & candidate verification ----------------------------- */

typedef struct {
    char addr[64];
    uint16_t port;
    char serial[64];
    char inst_key[260];
    char host[260];
} wifi_dev_t;

typedef struct {
    char key[260];
    char orig[260];
    int  queried_srv;
} inst_entry_t;

typedef struct {
    char inst_key[260];
    char host[260];
    char host_key[260];
    uint16_t port;
} srv_entry_t;

typedef struct {
    char host_key[260];
    char ips[MDNS_MAX_PROBES][64];
    size_t n_ips;
    int queried;
} host_entry_t;

typedef struct {
    char ip[64];
    uint16_t port;
} probed_ep_t;

typedef struct {
    inst_entry_t instances[MDNS_MAX_PROBES];
    size_t n_instances;
    srv_entry_t srvs[MDNS_MAX_PROBES * 2];
    size_t n_srvs;
    host_entry_t hosts[MDNS_MAX_PROBES * 2];
    size_t n_hosts;
    probed_ep_t checked[MDNS_MAX_PROBES];
    size_t n_checked;
    wifi_dev_t found[MDNS_MAX_PROBES];
    size_t n_found;
} mdns_state_t;

static int state_has_checked(const mdns_state_t *st, const char *ip, uint16_t port) {
    for (size_t i = 0; i < st->n_checked; ++i) {
        if (st->checked[i].port == port && strcmp(st->checked[i].ip, ip) == 0) return 1;
    }
    return 0;
}

static void state_mark_checked(mdns_state_t *st, const char *ip, uint16_t port) {
    if (st->n_checked < MDNS_MAX_PROBES) {
        q_strlcpy(st->checked[st->n_checked].ip, ip, sizeof(st->checked[st->n_checked].ip));
        st->checked[st->n_checked].port = port;
        st->n_checked++;
    }
}

static int state_inst_has_v4(const mdns_state_t *st, const char *inst_key) {
    for (size_t i = 0; i < st->n_found; ++i) {
        if (strcmp(st->found[i].inst_key, inst_key) == 0 && strchr(st->found[i].addr, ':') == NULL)
            return 1;
    }
    return 0;
}

static void state_record_device(mdns_state_t *st, const wifi_dev_t *dev) {
    int idx = -1;
    for (size_t i = 0; i < st->n_found; ++i) {
        if (dev->serial[0] && st->found[i].serial[0]
            && strcmp(st->found[i].serial, dev->serial) == 0) {
            idx = (int)i;
            break;
        }
        if (!dev->serial[0] && strcmp(st->found[i].inst_key, dev->inst_key) == 0) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0) {
        if (st->n_found < MDNS_MAX_PROBES) {
            st->found[st->n_found++] = *dev;
        }
    } else if (strchr(st->found[idx].addr, ':') != NULL && strchr(dev->addr, ':') == NULL) {
        /* Upgrade IPv6 -> IPv4 for dual-stack device */
        st->found[idx] = *dev;
    }
}

/* Filter usable Wi-Fi IPs, deduplicate, and rank IPv4 before IPv6. */
static size_t rank_ips(char raw_ips[][64], size_t n_raw, char out_ips[][64], size_t cap) {
    size_t n = 0;
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < n_raw && n < cap; ++i) {
            if (!quaderno_is_wifi_addr(raw_ips[i])) continue;
            int is_v6 = (strchr(raw_ips[i], ':') != NULL);
            if ((pass == 0 && is_v6) || (pass == 1 && !is_v6)) continue;
            int dup = 0;
            for (size_t j = 0; j < n; ++j) {
                if (strcmp(out_ips[j], raw_ips[i]) == 0) { dup = 1; break; }
            }
            if (!dup) q_strlcpy(out_ips[n++], raw_ips[i], 64);
        }
    }
    return n;
}

/* Probe ranked candidate IPs for one instance. Returns 1 if serial_hint matched. */
static int verify_candidates(const char *inst_name, const char *host, uint16_t port,
                             char raw_ips[][64], size_t n_raw, mdns_state_t *st,
                             int64_t deadline_ms, const char *serial_hint,
                             const uint8_t *pinned_der, size_t pinned_len) {
    if (port != QUADERNO_HTTP_PORT) return 0;
    char inst_key[260];
    norm_dns(inst_name, inst_key, sizeof(inst_key));
    if (state_inst_has_v4(st, inst_key)) return 0;

    char ranked[MDNS_MAX_PROBES][64];
    size_t n_ranked = rank_ips(raw_ips, n_raw, ranked, MDNS_MAX_PROBES);
    for (size_t i = 0; i < n_ranked; ++i) {
        if (q_now_ms() >= deadline_ms || st->n_checked >= MDNS_MAX_PROBES) break;
        if (state_has_checked(st, ranked[i], port)) continue;
        state_mark_checked(st, ranked[i], port);

        char serial[64] = { 0 };
        if (q_mdns_fetch_serial(ranked[i], port, 1500, serial, sizeof(serial)) != 0)
            continue;
        if (pinned_der && pinned_len > 0
            && !q_probe_tls_pin(ranked[i], pinned_der, pinned_len, 1500))
            continue;

        wifi_dev_t dev;
        memset(&dev, 0, sizeof(dev));
        q_strlcpy(dev.addr, ranked[i], sizeof(dev.addr));
        dev.port = port;
        q_strlcpy(dev.serial, serial, sizeof(dev.serial));
        q_strlcpy(dev.inst_key, inst_key, sizeof(dev.inst_key));
        q_strlcpy(dev.host, host ? host : "", sizeof(dev.host));
        state_record_device(st, &dev);

        if (serial_hint && serial_hint[0] && serial[0] && strcmp(serial, serial_hint) == 0)
            return 1;
        break;
    }
    return 0;
}

/* --- macOS Bonjour (mDNSResponder) fast-path via <dns_sd.h> ------------------- */

#if defined(__APPLE__)
typedef struct {
    uint32_t ifidx;
    char name[128];
    char regtype[128];
    char domain[128];
} bonjour_inst_t;

typedef struct {
    bonjour_inst_t items[MDNS_MAX_PROBES];
    size_t count;
    int more_coming;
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
    int resolved;
    char host[260];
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
    char ips[MDNS_MAX_PROBES][64];
    size_t count;
    int more_coming;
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
        if (rem > 200) rem = 200;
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

static void browse_bonjour(mdns_state_t *st, int timeout_ms, const char *serial_hint,
                           const uint8_t *pinned_der, size_t pinned_len) {
    if (timeout_ms <= 0) return;
    int64_t now = q_now_ms();
    int64_t deadline = now + timeout_ms;
    int64_t browse_dl = now + (timeout_ms < 1500 ? timeout_ms : 1500);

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
        int64_t rdl = q_now_ms() + 1000;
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
        int64_t adl = q_now_ms() + 1000;
        if (adl > deadline) adl = deadline;
        wait_sdref(aref, adl, addr_done, &ac);

        char full_inst[384];
        snprintf(full_inst, sizeof(full_inst), "%s.%s%s",
                 bc.items[i].name, bc.items[i].regtype, bc.items[i].domain);
        if (verify_candidates(full_inst, rc.host, rc.port, ac.ips, ac.count, st,
                              deadline, serial_hint, pinned_der, pinned_len))
            return;
    }
}
#endif

/* --- Linux Avahi cache fast-path via `avahi-browse -c -r -t -p` --------------- */

#if defined(__linux__)
static void unescape_avahi(const char *src, char *out, size_t cap) {
    size_t pos = 0;
    for (size_t i = 0; src[i] && pos + 1 < cap; ) {
        if (src[i] == '\\' && isdigit((unsigned char)src[i + 1])
            && isdigit((unsigned char)src[i + 2]) && isdigit((unsigned char)src[i + 3])) {
            int val = (src[i + 1] - '0') * 100 + (src[i + 2] - '0') * 10 + (src[i + 3] - '0');
            if (val >= 0 && val <= 255) {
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

static void browse_avahi(mdns_state_t *st, int timeout_ms, const char *serial_hint,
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
    char *const envp[] = {
        "LANG=C", "LC_ALL=C", NULL
    };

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
    int64_t read_dl = q_now_ms() + (timeout_ms < 2000 ? timeout_ms : 2000);
    while (q_now_ms() < read_dl && out.len < 65536) {
        int64_t rem = read_dl - q_now_ms();
        if (rem <= 0) break;
        if (rem > 200) rem = 200;
        struct pollfd pfd;
        pfd.fd = pipefd[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)rem);
        if (prc < 0 && errno == EINTR) continue;
        if (prc > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
            char buf[1024];
            ssize_t n = read(pipefd[0], buf, sizeof(buf));
            if (n <= 0) break;
            qbuf_append(&out, buf, (size_t)n);
        }
    }
    close(pipefd[0]);
    int status = 0;
    pid_t wrc = 0;
    int64_t wait_dl = q_now_ms() + 50;
    while (1) {
        wrc = waitpid(pid, &status, WNOHANG);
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
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || !out.data) {
        qbuf_free(&out);
        return;
    }

    typedef struct {
        char inst[260];
        char inst_key[260];
        char host[260];
        uint16_t port;
        char ips[MDNS_MAX_PROBES][64];
        size_t n_ips;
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
        norm_dns(inst, inst_key, sizeof(inst_key));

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
        if (verify_candidates(rows[i].inst, rows[i].host, rows[i].port,
                              rows[i].ips, rows[i].n_ips, st, deadline,
                              serial_hint, pinned_der, pinned_len))
            return;
    }
}
#endif

/* --- Raw UDP multicast browse (LAN-pinned, QM + QU, PTR -> SRV -> A/AAAA) ----- */

typedef struct {
    msock_t fd;
    int     unicast;
} mdns_sock_t;

static size_t enum_lan_ipv4(struct in_addr out[], size_t cap) {
    size_t n = 0;
#if !defined(_WIN32)
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0 && ifa) {
        /* Pass 0: routable LAN; Pass 1: 169.254/16 link-local fallback */
        for (int pass = 0; pass < 2; ++pass) {
            for (struct ifaddrs *cur = ifa; cur && n < cap; cur = cur->ifa_next) {
                if (!cur->ifa_addr || cur->ifa_addr->sa_family != AF_INET) continue;
                unsigned int fl = cur->ifa_flags;
                if ((fl & IFF_UP) == 0 || (fl & IFF_MULTICAST) == 0) continue;
                if ((fl & (IFF_LOOPBACK | IFF_POINTOPOINT)) != 0) continue;
#if defined(__APPLE__)
                if ((fl & IFF_RUNNING) == 0) continue;
#endif
                struct in_addr addr = ((struct sockaddr_in *)cur->ifa_addr)->sin_addr;
                const uint8_t *b = (const uint8_t *)&addr;
                if (b[0] == 127) continue;
                int is_ll = (b[0] == 169 && b[1] == 254);
                if ((pass == 0 && is_ll) || (pass == 1 && !is_ll)) continue;
                int dup = 0;
                for (size_t j = 0; j < n; ++j) {
                    if (out[j].s_addr == addr.s_addr) { dup = 1; break; }
                }
                if (!dup) out[n++] = addr;
            }
        }
        freeifaddrs(ifa);
    }
#endif
    if (n == 0 && cap > 0) {
        out[0].s_addr = htonl(INADDR_ANY);
        n = 1;
    }
    return n;
}

static void set_sock_nonblock(msock_t fd) {
#if defined(_WIN32)
    u_long nb = 1;
    ioctlsocket(fd, FIONBIO, &nb);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
#endif
}

static msock_t open_mcast_socket(struct in_addr mcast_grp, struct in_addr if_addr,
                                 msock_t *first_mcast) {
    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr = mcast_grp;
    mreq.imr_interface = if_addr;

    msock_t m = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (m == MSOCK_BAD) return MSOCK_BAD;

    int one = 1;
    setsockopt(m, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#if defined(SO_REUSEPORT)
    setsockopt(m, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#endif
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(MDNS_PORT);
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    unsigned char ttl = 255;
    if (bind(m, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0
        && setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char *)&mreq, sizeof(mreq)) == 0) {
        setsockopt(m, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof(ttl));
        if (if_addr.s_addr != htonl(INADDR_ANY)) {
            setsockopt(m, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&if_addr, sizeof(if_addr));
        }
        set_sock_nonblock(m);
        if (*first_mcast == MSOCK_BAD) *first_mcast = m;
        return m;
    }

    msock_close(m);
    if (*first_mcast != MSOCK_BAD) {
        setsockopt(*first_mcast, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                   (const char *)&mreq, sizeof(mreq));
    }
    return MSOCK_BAD;
}

static msock_t open_unicast_socket(struct in_addr if_addr) {
    msock_t u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u == MSOCK_BAD) return MSOCK_BAD;

    unsigned char ttl = 255;
    setsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof(ttl));
    if (if_addr.s_addr != htonl(INADDR_ANY)) {
        setsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&if_addr, sizeof(if_addr));
    }
    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = 0;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(u, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        msock_close(u);
        return MSOCK_BAD;
    }
    set_sock_nonblock(u);
    return u;
}

static size_t open_mdns_sockets(mdns_sock_t socks[], size_t cap) {
    struct in_addr if_addrs[16];
    size_t n_ifs = enum_lan_ipv4(if_addrs, 16);
    size_t n_socks = 0;
    msock_t first_mcast = MSOCK_BAD;

    struct in_addr mcast_grp;
    inet_pton(AF_INET, MDNS_ADDR_V4, &mcast_grp);

    for (size_t i = 0; i < n_ifs && n_socks < cap; ++i) {
        msock_t m = open_mcast_socket(mcast_grp, if_addrs[i], &first_mcast);
        if (m != MSOCK_BAD) {
            socks[n_socks].fd = m;
            socks[n_socks].unicast = 0;
            n_socks++;
        }
        if (n_socks < cap) {
            msock_t u = open_unicast_socket(if_addrs[i]);
            if (u != MSOCK_BAD) {
                socks[n_socks].fd = u;
                socks[n_socks].unicast = 1;
                n_socks++;
            }
        }
    }
    return n_socks;
}

static void send_mdns_query(const mdns_sock_t socks[], size_t n_socks,
                            const char *name, uint16_t qtype) {
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(MDNS_PORT);
    inet_pton(AF_INET, MDNS_ADDR_V4, &dst.sin_addr);

    for (size_t i = 0; i < n_socks; ++i) {
        uint8_t pkt[300];
        size_t plen = 0;
        if (build_dns_query(name, qtype, socks[i].unicast, pkt, sizeof(pkt), &plen) == 0) {
            sendto(socks[i].fd, (const char *)pkt, (int)plen, 0,
                   (struct sockaddr *)&dst, sizeof(dst));
        }
    }
}

static srv_entry_t *find_srv(mdns_state_t *st, const char *inst_key) {
    for (size_t i = 0; i < st->n_srvs; ++i) {
        if (strcmp(st->srvs[i].inst_key, inst_key) == 0) return &st->srvs[i];
    }
    return NULL;
}

static host_entry_t *find_host(mdns_state_t *st, const char *host_key) {
    for (size_t i = 0; i < st->n_hosts; ++i) {
        if (strcmp(st->hosts[i].host_key, host_key) == 0) return &st->hosts[i];
    }
    return NULL;
}

static void ingest_ptr_record(const uint8_t *pkt, size_t len, size_t rdata, mdns_state_t *st) {
    char target[260], tkey[260];
    if (q_mdns_read_name(pkt, len, rdata, target, sizeof(target), NULL) != 0) return;
    norm_dns(target, tkey, sizeof(tkey));
    for (size_t k = 0; k < st->n_instances; ++k) {
        if (strcmp(st->instances[k].key, tkey) == 0) return;
    }
    if (st->n_instances < MDNS_MAX_PROBES) {
        q_strlcpy(st->instances[st->n_instances].key, tkey, 260);
        q_strlcpy(st->instances[st->n_instances].orig, target, 260);
        st->instances[st->n_instances].queried_srv = 0;
        st->n_instances++;
    }
}

static void ingest_srv_record(const uint8_t *pkt, size_t len, size_t rdata,
                              const char *rname, mdns_state_t *st) {
    uint16_t port = (uint16_t)((pkt[rdata + 4] << 8) | pkt[rdata + 5]);
    char target[260], hkey[260];
    if (q_mdns_read_name(pkt, len, rdata + 6, target, sizeof(target), NULL) != 0) return;
    norm_dns(target, hkey, sizeof(hkey));
    srv_entry_t *se = find_srv(st, rname);
    if (!se && st->n_srvs < MDNS_MAX_PROBES * 2) se = &st->srvs[st->n_srvs++];
    if (se) {
        q_strlcpy(se->inst_key, rname, sizeof(se->inst_key));
        q_strlcpy(se->host, target, sizeof(se->host));
        q_strlcpy(se->host_key, hkey, sizeof(se->host_key));
        se->port = port;
    }
}

static void ingest_addr_record(const uint8_t *pkt, size_t rdata, uint16_t rtype,
                               const char *rname, mdns_state_t *st) {
    char ip[64] = { 0 };
    inet_ntop(rtype == DNS_TYPE_A ? AF_INET : AF_INET6, pkt + rdata, ip, sizeof(ip));
    if (!ip[0]) return;
    host_entry_t *he = find_host(st, rname);
    if (!he && st->n_hosts < MDNS_MAX_PROBES * 2) {
        he = &st->hosts[st->n_hosts++];
        memset(he, 0, sizeof(*he));
        q_strlcpy(he->host_key, rname, sizeof(he->host_key));
    }
    if (!he || he->n_ips >= MDNS_MAX_PROBES) return;
    for (size_t k = 0; k < he->n_ips; ++k) {
        if (strcmp(he->ips[k], ip) == 0) return;
    }
    q_strlcpy(he->ips[he->n_ips++], ip, 64);
}

static void ingest_mdns_packet(const uint8_t *pkt, size_t len, const char *wanted_svc_key,
                               mdns_state_t *st) {
    if (len < 12) return;
    uint16_t flags = (uint16_t)((pkt[2] << 8) | pkt[3]);
    if ((flags & DNS_FLAG_RESP) == 0) return;

    uint16_t qd = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t an = (uint16_t)((pkt[6] << 8) | pkt[7]);
    uint16_t ns = (uint16_t)((pkt[8] << 8) | pkt[9]);
    uint16_t ar = (uint16_t)((pkt[10] << 8) | pkt[11]);
    if (qd > MDNS_MAX_RECORDS) return;

    size_t pos = 12;
    char tmp_name[260];
    for (uint16_t i = 0; i < qd; ++i) {
        if (q_mdns_read_name(pkt, len, pos, tmp_name, sizeof(tmp_name), &pos) != 0) return;
        if (pos + 4 > len) return;
        pos += 4;
    }

    uint32_t total_rr = (uint32_t)an + ns + ar;
    if (total_rr > MDNS_MAX_RECORDS) total_rr = MDNS_MAX_RECORDS;

    for (uint32_t i = 0; i < total_rr; ++i) {
        char rname_raw[260], rname[260];
        if (q_mdns_read_name(pkt, len, pos, rname_raw, sizeof(rname_raw), &pos) != 0) break;
        if (pos + 10 > len) break;
        uint16_t rtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint32_t ttl = ((uint32_t)pkt[pos + 4] << 24) | ((uint32_t)pkt[pos + 5] << 16)
                     | ((uint32_t)pkt[pos + 6] << 8) | (uint32_t)pkt[pos + 7];
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        size_t rdata = pos;
        if (rdata + rdlen > len) break;
        pos = rdata + rdlen;

        if (ttl == 0) continue;
        norm_dns(rname_raw, rname, sizeof(rname));

        if (rtype == DNS_TYPE_PTR && strcmp(rname, wanted_svc_key) == 0)
            ingest_ptr_record(pkt, len, rdata, st);
        else if (rtype == DNS_TYPE_SRV && rdlen >= 6)
            ingest_srv_record(pkt, len, rdata, rname, st);
        else if ((rtype == DNS_TYPE_A && rdlen == 4) || (rtype == DNS_TYPE_AAAA && rdlen == 16))
            ingest_addr_record(pkt, rdata, rtype, rname, st);
    }
}

static void send_pending_queries(const mdns_sock_t socks[], size_t n_socks, mdns_state_t *st) {
    send_mdns_query(socks, n_socks, QUADERNO_MDNS_SERVICE, DNS_TYPE_PTR);
    for (size_t i = 0; i < st->n_instances; ++i) {
        srv_entry_t *se = find_srv(st, st->instances[i].key);
        if (!se) {
            send_mdns_query(socks, n_socks, st->instances[i].orig, DNS_TYPE_SRV);
            continue;
        }
        host_entry_t *he = find_host(st, se->host_key);
        char ranked[MDNS_MAX_PROBES][64];
        if (!he || rank_ips(he->ips, he->n_ips, ranked, MDNS_MAX_PROBES) == 0) {
            send_mdns_query(socks, n_socks, se->host, DNS_TYPE_A);
            send_mdns_query(socks, n_socks, se->host, DNS_TYPE_AAAA);
        }
    }
}

static int resolve_ready_udp(const mdns_sock_t socks[], size_t n_socks, mdns_state_t *st,
                             int64_t deadline_ms, const char *serial_hint,
                             const uint8_t *pinned_der, size_t pinned_len) {
    for (size_t i = 0; i < st->n_instances; ++i) {
        if (q_now_ms() >= deadline_ms || st->n_checked >= MDNS_MAX_PROBES) break;
        srv_entry_t *se = find_srv(st, st->instances[i].key);
        if (!se) {
            if (!st->instances[i].queried_srv) {
                st->instances[i].queried_srv = 1;
                send_mdns_query(socks, n_socks, st->instances[i].orig, DNS_TYPE_SRV);
            }
            continue;
        }
        if (se->port != QUADERNO_HTTP_PORT) continue;
        host_entry_t *he = find_host(st, se->host_key);
        char ranked[MDNS_MAX_PROBES][64];
        if (!he || rank_ips(he->ips, he->n_ips, ranked, MDNS_MAX_PROBES) == 0) {
            if (!he && st->n_hosts < MDNS_MAX_PROBES * 2) {
                he = &st->hosts[st->n_hosts++];
                memset(he, 0, sizeof(*he));
                q_strlcpy(he->host_key, se->host_key, sizeof(he->host_key));
            }
            if (he && !he->queried) {
                he->queried = 1;
                send_mdns_query(socks, n_socks, se->host, DNS_TYPE_A);
                send_mdns_query(socks, n_socks, se->host, DNS_TYPE_AAAA);
            }
            continue;
        }
        if (verify_candidates(st->instances[i].orig, se->host, se->port,
                              he->ips, he->n_ips, st, deadline_ms,
                              serial_hint, pinned_der, pinned_len))
            return 1;
    }
    return 0;
}

static void drain_mdns_socket(msock_t fd, uint8_t *buf, size_t buf_cap,
                              int64_t deadline_ms, const char *wanted_key, mdns_state_t *st) {
    for (size_t p = 0; p < MDNS_MAX_PACKETS_TICK; ++p) {
        if (q_now_ms() >= deadline_ms) break;
        int n = (int)recvfrom(fd, (char *)buf, (int)buf_cap, 0, NULL, NULL);
        if (n <= 0) break;
        ingest_mdns_packet(buf, (size_t)n, wanted_key, st);
    }
}

static int poll_and_drain_mdns(const mdns_sock_t socks[], size_t n_socks, uint8_t *buf,
                               size_t buf_cap, int step_ms, int64_t deadline_ms,
                               const char *wanted_key, mdns_state_t *st) {
#if defined(_WIN32)
    fd_set rfds;
    FD_ZERO(&rfds);
    for (size_t i = 0; i < n_socks; ++i) FD_SET(socks[i].fd, &rfds);
    struct timeval tv = { (long)(step_ms / 1000), (int)((step_ms % 1000) * 1000) };
    int sel = select(0, &rfds, NULL, NULL, &tv);
    if (sel < 0) return -1;
    if (sel > 0) {
        for (size_t i = 0; i < n_socks; ++i) {
            if (FD_ISSET(socks[i].fd, &rfds))
                drain_mdns_socket(socks[i].fd, buf, buf_cap, deadline_ms, wanted_key, st);
        }
    }
    return 0;
#else
    struct pollfd pfds[32];
    for (size_t i = 0; i < n_socks; ++i) {
        pfds[i].fd = socks[i].fd;
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    int sel = poll(pfds, (nfds_t)n_socks, step_ms);
    if (sel < 0) return (errno == EINTR) ? 0 : -1;
    if (sel > 0) {
        for (size_t i = 0; i < n_socks; ++i) {
            if (pfds[i].revents & POLLIN)
                drain_mdns_socket(socks[i].fd, buf, buf_cap, deadline_ms, wanted_key, st);
        }
    }
    return 0;
#endif
}

static void browse_udp(mdns_state_t *st, int64_t deadline_ms, const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len) {
    mdns_sock_t socks[32];
    size_t n_socks = open_mdns_sockets(socks, 32);
    if (n_socks == 0) return;

    char wanted_key[260];
    norm_dns(QUADERNO_MDNS_SERVICE, wanted_key, sizeof(wanted_key));

    send_mdns_query(socks, n_socks, QUADERNO_MDNS_SERVICE, DNS_TYPE_PTR);
    int64_t next_resend = q_now_ms() + MDNS_RESEND_MS;
    int64_t first_found_ms = 0;

    uint8_t *buf = malloc(9000);
    if (buf) {
        while (1) {
            int64_t now = q_now_ms();
            if (now >= deadline_ms) break;
            if (first_found_ms > 0 && now - first_found_ms >= 500) break;

            if (st->n_found == 0 && now >= next_resend) {
                send_pending_queries(socks, n_socks, st);
                next_resend = now + MDNS_RESEND_MS;
            }

            int64_t step = deadline_ms - now;
            if (step > 200) step = 200;
            if (poll_and_drain_mdns(socks, n_socks, buf, 9000, (int)step,
                                    deadline_ms, wanted_key, st) != 0)
                break;

            if (resolve_ready_udp(socks, n_socks, st, deadline_ms, serial_hint,
                                  pinned_der, pinned_len))
                break;
            if (st->n_found > 0 && first_found_ms == 0)
                first_found_ms = q_now_ms();
        }
        free(buf);
    }

    for (size_t i = 0; i < n_socks; ++i) msock_close(socks[i].fd);
}

/* --- Public mDNS discovery entry point ---------------------------------------- */

static int has_serial_match(const mdns_state_t *st, const char *serial_hint) {
    if (!serial_hint || !serial_hint[0]) return st->n_found > 0;
    for (size_t i = 0; i < st->n_found; ++i) {
        if (st->found[i].serial[0] && strcmp(st->found[i].serial, serial_hint) == 0) return 1;
    }
    return 0;
}

static int choose_wifi_device(const mdns_state_t *st, const char *serial_hint,
                              const wifi_dev_t **chosen_out, char *err_out, size_t err_cap) {
    if (st->n_found == 0) {
        q_strlcpy(err_out,
                  "no QUADERNO found on Wi-Fi via mDNS (_dp_fujitsu._tcp.local)", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (serial_hint && serial_hint[0]) {
        for (size_t i = 0; i < st->n_found; ++i) {
            if (st->found[i].serial[0] && strcmp(st->found[i].serial, serial_hint) == 0) {
                *chosen_out = &st->found[i];
                return 0;
            }
        }
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "the QUADERNO on Wi-Fi (serial %s) isn't the one these credentials "
                     "were paired with (%s)",
                     st->found[0].serial[0] ? st->found[0].serial : st->found[0].addr,
                     serial_hint);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (st->n_found > 1) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "%zu QUADERNOs on Wi-Fi: pass explicit addr or serial_hint to pick one",
                     st->n_found);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    *chosen_out = &st->found[0];
    return 0;
}

static int probe_chosen_wifi_device(const wifi_dev_t *chosen, const uint8_t *pinned_der,
                                    size_t pinned_len, char *err_out, size_t err_cap) {
    int reachable = (pinned_der && pinned_len > 0)
                  ? q_probe_tls_pin(chosen->addr, pinned_der, pinned_len, 2000)
                  : q_probe_tcp(chosen->addr, QUADERNO_HTTPS_PORT, 2000);
    if (!reachable) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "found QUADERNO (%s) on Wi-Fi at %s, but port 8443 did not answer",
                     chosen->serial[0] ? chosen->serial : chosen->host, chosen->addr);
        }
        return QUADERNO_ERR_UNREACHABLE;
    }
    return 0;
}

/**
 * Discover and verify a QUADERNO over Wi-Fi mDNS (`_dp_fujitsu._tcp.local`):
 *
 *   1. OS cache fast-path (<= 2 s):
 *        macOS: <dns_sd.h> Bonjour (mDNSResponder)
 *        Linux: `avahi-browse -c -r -t -p`
 *   2. Fallback (if no serial match yet & time remains):
 *        LAN-pinned UDP multicast (224.0.0.251:5353, QM + QU sockets)
 *        PTR -> SRV (must be port 8080) -> A/AAAA
 *   3. Per-candidate verification (bounded to 16 probes):
 *        quaderno_is_wifi_addr() SSRF filter -> IPv4 before IPv6 ->
 *        GET :8080/register/information (<= 64 KiB) -> optional TLS 1.2 pin (:8443)
 *   4. Device selection & final reachability probe:
 *        choose_wifi_device(serial_hint) -> probe_chosen_wifi_device(:8443)
 *
 * @return 0 on success, or QUADERNO_ERR_INVALID_ARG / NOMEM / DEVICE_NOT_FOUND / UNREACHABLE.
 */
int q_mdns_discover_ex(const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len,
                       char *addr_out, size_t addr_cap, int timeout_ms,
                       char *err_out, size_t err_cap) {
    if (!addr_out || addr_cap == 0) return QUADERNO_ERR_INVALID_ARG;
#if defined(_WIN32)
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
#endif
    int total_ms = timeout_ms > 0 ? timeout_ms : 5000;
    int64_t deadline = q_now_ms() + total_ms;

    mdns_state_t *st = calloc(1, sizeof(*st));
    if (!st) {
        q_strlcpy(err_out, "out of memory", err_cap);
        return QUADERNO_ERR_NOMEM;
    }

    int fast_ms = total_ms < 2000 ? total_ms : 2000;
#if defined(__APPLE__)
    browse_bonjour(st, fast_ms, serial_hint, pinned_der, pinned_len);
#elif defined(__linux__)
    browse_avahi(st, fast_ms, serial_hint, pinned_der, pinned_len);
#else
    (void)fast_ms;
#endif

    if (!has_serial_match(st, serial_hint) && q_now_ms() < deadline)
        browse_udp(st, deadline, serial_hint, pinned_der, pinned_len);

    const wifi_dev_t *chosen = NULL;
    int rc = choose_wifi_device(st, serial_hint, &chosen, err_out, err_cap);
    if (rc == 0) rc = probe_chosen_wifi_device(chosen, pinned_der, pinned_len, err_out, err_cap);
    if (rc == 0) q_strlcpy(addr_out, chosen->addr, addr_cap);
    free(st);
    return rc;
}

static int mdns_discover(void *ctx, const char *serial_hint,
                         char *addr_out, size_t addr_cap, int timeout_ms,
                         char *err_out, size_t err_cap) {
    (void)ctx;
    return q_mdns_discover_ex(serial_hint, NULL, 0, addr_out, addr_cap,
                              timeout_ms, err_out, err_cap);
}

static void mdns_destroy(void *ctx) {
    free(ctx);
}

quaderno_discovery_t *quaderno_discovery_mdns_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->name = "mdns";
    d->ctx = d;
    d->discover = mdns_discover;
    d->destroy = mdns_destroy;
    return d;
}
