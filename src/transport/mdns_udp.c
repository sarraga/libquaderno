/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * mdns_udp.c — Strict DNS wire codec and LAN-pinned raw UDP multicast mDNS
 * browser (224.0.0.251:5353, QM + QU sockets, PTR -> SRV -> A/AAAA).
 */

#include "mdns_internal.h"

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

#define DNS_TYPE_A    1u
#define DNS_TYPE_PTR  12u
#define DNS_TYPE_AAAA 28u
#define DNS_TYPE_SRV  33u
#define DNS_CLASS_IN  1u
#define DNS_FLAG_RESP 0x8000u
#define DNS_FLAG_QU   0x8000u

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
        if ((c & 0xC0u) != 0) return -1;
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

/* --- LAN-pinned UDP multicast browse ------------------------------------------ */

typedef struct {
    msock_t fd;
    int     unicast;
} mdns_sock_t;

static size_t enum_lan_ipv4(struct in_addr out[], size_t cap) {
    size_t n = 0;
#if !defined(_WIN32)
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0 && ifa) {
        for (int pass = 0; pass < 2; ++pass) {
            for (struct ifaddrs *cur = ifa; cur && n < cap; cur = cur->ifa_next) {
                if (!cur->ifa_addr || cur->ifa_addr->sa_family != AF_INET) continue;
                unsigned int fl = cur->ifa_flags;
                if ((fl & IFF_UP) == 0 || (fl & IFF_MULTICAST) == 0) continue;
                if ((fl & (IFF_LOOPBACK | IFF_POINTOPOINT)) != 0) continue;
#  if defined(__APPLE__)
                if ((fl & IFF_RUNNING) == 0) continue;
#  endif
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
#  if defined(FD_CLOEXEC)
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
#  endif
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
        if (if_addr.s_addr != htonl(INADDR_ANY))
            setsockopt(m, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&if_addr, sizeof(if_addr));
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
    if (if_addr.s_addr != htonl(INADDR_ANY))
        setsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&if_addr, sizeof(if_addr));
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

static q_mdns_srv_t *find_srv(q_mdns_state_t *st, const char *inst_key) {
    for (size_t i = 0; i < st->n_srvs; ++i) {
        if (strcmp(st->srvs[i].inst_key, inst_key) == 0) return &st->srvs[i];
    }
    return NULL;
}

static q_mdns_host_t *find_host(q_mdns_state_t *st, const char *host_key) {
    for (size_t i = 0; i < st->n_hosts; ++i) {
        if (strcmp(st->hosts[i].host_key, host_key) == 0) return &st->hosts[i];
    }
    return NULL;
}

static void ingest_ptr_record(const uint8_t *pkt, size_t len, size_t rdata, size_t rdlen,
                              q_mdns_state_t *st) {
    if (rdlen == 0) return;
    char target[260], tkey[260];
    size_t name_end = 0;
    if (q_mdns_read_name(pkt, len, rdata, target, sizeof(target), &name_end) != 0) return;
    if (name_end > rdata + rdlen) return;
    q_mdns_norm_dns(target, tkey, sizeof(tkey));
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

static void ingest_srv_record(const uint8_t *pkt, size_t len, size_t rdata, size_t rdlen,
                              const char *rname, q_mdns_state_t *st) {
    if (rdlen <= 6) return;
    uint16_t port = (uint16_t)((pkt[rdata + 4] << 8) | pkt[rdata + 5]);
    char target[260], hkey[260];
    size_t name_end = 0;
    if (q_mdns_read_name(pkt, len, rdata + 6, target, sizeof(target), &name_end) != 0) return;
    if (name_end > rdata + rdlen) return;
    q_mdns_norm_dns(target, hkey, sizeof(hkey));
    q_mdns_srv_t *se = find_srv(st, rname);
    if (!se && st->n_srvs < MDNS_MAX_PROBES * 2) se = &st->srvs[st->n_srvs++];
    if (se) {
        q_strlcpy(se->inst_key, rname, sizeof(se->inst_key));
        q_strlcpy(se->host, target, sizeof(se->host));
        q_strlcpy(se->host_key, hkey, sizeof(se->host_key));
        se->port = port;
    }
}

static void ingest_addr_record(const uint8_t *pkt, size_t rdata, uint16_t rtype,
                               const char *rname, q_mdns_state_t *st) {
    char ip[64] = { 0 };
    inet_ntop(rtype == DNS_TYPE_A ? AF_INET : AF_INET6, pkt + rdata, ip, sizeof(ip));
    if (!ip[0]) return;
    q_mdns_host_t *he = find_host(st, rname);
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
                               q_mdns_state_t *st) {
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
        q_mdns_norm_dns(rname_raw, rname, sizeof(rname));

        if (rtype == DNS_TYPE_PTR && strcmp(rname, wanted_svc_key) == 0)
            ingest_ptr_record(pkt, len, rdata, rdlen, st);
        else if (rtype == DNS_TYPE_SRV && rdlen > 6)
            ingest_srv_record(pkt, len, rdata, rdlen, rname, st);
        else if ((rtype == DNS_TYPE_A && rdlen == 4) || (rtype == DNS_TYPE_AAAA && rdlen == 16))
            ingest_addr_record(pkt, rdata, rtype, rname, st);
    }
}

static void send_pending_queries(const mdns_sock_t socks[], size_t n_socks, q_mdns_state_t *st) {
    send_mdns_query(socks, n_socks, QUADERNO_MDNS_SERVICE, DNS_TYPE_PTR);
    for (size_t i = 0; i < st->n_instances; ++i) {
        q_mdns_srv_t *se = find_srv(st, st->instances[i].key);
        if (!se) {
            send_mdns_query(socks, n_socks, st->instances[i].orig, DNS_TYPE_SRV);
            continue;
        }
        q_mdns_host_t *he = find_host(st, se->host_key);
        char ranked[MDNS_MAX_PROBES][64];
        if (!he || q_mdns_rank_ips(he->ips, he->n_ips, ranked, MDNS_MAX_PROBES) == 0) {
            send_mdns_query(socks, n_socks, se->host, DNS_TYPE_A);
            send_mdns_query(socks, n_socks, se->host, DNS_TYPE_AAAA);
        }
    }
}

static int resolve_ready_udp(const mdns_sock_t socks[], size_t n_socks, q_mdns_state_t *st,
                             int64_t deadline_ms, const char *serial_hint,
                             const uint8_t *pinned_der, size_t pinned_len) {
    for (size_t i = 0; i < st->n_instances; ++i) {
        if (q_now_ms() >= deadline_ms || st->n_checked >= MDNS_MAX_PROBES) break;
        q_mdns_srv_t *se = find_srv(st, st->instances[i].key);
        if (!se) {
            if (!st->instances[i].queried_srv) {
                st->instances[i].queried_srv = 1;
                send_mdns_query(socks, n_socks, st->instances[i].orig, DNS_TYPE_SRV);
            }
            continue;
        }
        if (se->port != QUADERNO_HTTP_PORT) continue;
        q_mdns_host_t *he = find_host(st, se->host_key);
        char ranked[MDNS_MAX_PROBES][64];
        if (!he || q_mdns_rank_ips(he->ips, he->n_ips, ranked, MDNS_MAX_PROBES) == 0) {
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
        if (q_mdns_verify_candidates(st->instances[i].orig, se->host, se->port,
                                     he->ips, he->n_ips, st, deadline_ms,
                                     serial_hint, pinned_der, pinned_len))
            return 1;
    }
    return 0;
}

static void drain_mdns_socket(msock_t fd, uint8_t *buf, size_t buf_cap,
                              int64_t deadline_ms, const char *wanted_key, q_mdns_state_t *st) {
    for (size_t p = 0; p < MDNS_MAX_PACKETS_TICK; ++p) {
        if (q_now_ms() >= deadline_ms) break;
        int n = (int)recvfrom(fd, (char *)buf, (int)buf_cap, 0, NULL, NULL);
        if (n <= 0) break;
        ingest_mdns_packet(buf, (size_t)n, wanted_key, st);
    }
}

static int poll_and_drain_mdns(const mdns_sock_t socks[], size_t n_socks, uint8_t *buf,
                               size_t buf_cap, int step_ms, int64_t deadline_ms,
                               const char *wanted_key, q_mdns_state_t *st) {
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

void q_mdns_browse_udp(q_mdns_state_t *st, int64_t deadline_ms, const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len) {
    mdns_sock_t socks[32];
    size_t n_socks = open_mdns_sockets(socks, 32);
    if (n_socks == 0) return;

    char wanted_key[260];
    q_mdns_norm_dns(QUADERNO_MDNS_SERVICE, wanted_key, sizeof(wanted_key));

    send_mdns_query(socks, n_socks, QUADERNO_MDNS_SERVICE, DNS_TYPE_PTR);
    int64_t next_resend = q_now_ms() + MDNS_RESEND_MS;
    int64_t first_found_ms = 0;

    uint8_t *buf = malloc(9000);
    if (buf) {
        while (1) {
            int64_t now = q_now_ms();
            if (now >= deadline_ms) break;
            if (first_found_ms > 0 && now - first_found_ms >= MDNS_UDP_SETTLE_MS) break;

            if (st->n_found == 0 && now >= next_resend) {
                send_pending_queries(socks, n_socks, st);
                next_resend = now + MDNS_RESEND_MS;
            }

            int64_t step = deadline_ms - now;
            if (step > MDNS_POLL_SLICE_MS) step = MDNS_POLL_SLICE_MS;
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
