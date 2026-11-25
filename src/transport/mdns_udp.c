/*
 * mdns_udp.c — Portable zero-dependency UDP multicast mDNS browser for
 * `_dp_fujitsu._tcp.local` (224.0.0.251:5353). Works on Linux, macOS, Windows.
 */

#include "internal.h"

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
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <sys/select.h>
#  include <sys/socket.h>
#  include <unistd.h>
   typedef int msock_t;
#  define MSOCK_BAD (-1)
#  define msock_close(s) close(s)
#endif

static int skip_dns_name(const uint8_t *pkt, size_t len, size_t *pos) {
    int jumps = 0;
    while (*pos < len) {
        uint8_t c = pkt[*pos];
        if (c == 0) { (*pos)++; return 0; }
        if ((c & 0xC0u) == 0xC0u) {
            if (*pos + 2 > len) return -1;
            *pos += 2;
            return 0;
        }
        if (++jumps > 64 || *pos + 1 + c > len) return -1;
        *pos += 1 + c;
    }
    return -1;
}

static int parse_mdns_response(const uint8_t *pkt, size_t len,
                               char *addr_out, size_t addr_cap) {
    if (len < 12) return -1;
    uint16_t flags = (uint16_t)((pkt[2] << 8) | pkt[3]);
    if ((flags & 0x8000u) == 0) return -1; /* not a response */

    uint16_t qd = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t an = (uint16_t)((pkt[6] << 8) | pkt[7]);
    uint16_t ns = (uint16_t)((pkt[8] << 8) | pkt[9]);
    uint16_t ar = (uint16_t)((pkt[10] << 8) | pkt[11]);

    size_t pos = 12;
    for (uint16_t i = 0; i < qd; ++i) {
        if (skip_dns_name(pkt, len, &pos) != 0 || pos + 4 > len) return -1;
        pos += 4;
    }

    int saw_fujitsu = 0;
    char found_v4[64] = { 0 };
    uint32_t total_rr = (uint32_t)an + ns + ar;
    for (uint32_t i = 0; i < total_rr; ++i) {
        if (skip_dns_name(pkt, len, &pos) != 0 || pos + 10 > len) return -1;
        uint16_t rtype = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint16_t rdlen = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) return -1;
        if (rtype == 12 /* PTR */ || rtype == 33 /* SRV */) {
            /* Check if packet mentions _dp_fujitsu */
            for (size_t k = 0; k + 11 <= len; ++k) {
                if (memcmp(pkt + k, "_dp_fujitsu", 11) == 0) { saw_fujitsu = 1; break; }
            }
        } else if (rtype == 1 /* A */ && rdlen == 4 && !found_v4[0]) {
            snprintf(found_v4, sizeof(found_v4), "%u.%u.%u.%u",
                     pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
        }
        pos += rdlen;
    }

    if (saw_fujitsu && found_v4[0]) {
        q_strlcpy(addr_out, found_v4, addr_cap);
        return 0;
    }
    return -1;
}

static int mdns_discover(void *ctx, const char *serial_hint,
                         char *addr_out, size_t addr_cap, int timeout_ms,
                         char *err_out, size_t err_cap) {
    (void)ctx;
    (void)serial_hint;
#if defined(_WIN32)
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
#endif
    msock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == MSOCK_BAD) {
        q_strlcpy(err_out, "mDNS: failed to open UDP socket", err_cap);
        return -1;
    }

    /* Query PTR _dp_fujitsu._tcp.local (unicast-response bit set) */
    static const uint8_t query[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        11, '_', 'd', 'p', '_', 'f', 'u', 'j', 'i', 't', 's', 'u',
        4,  '_', 't', 'c', 'p',
        5,  'l', 'o', 'c', 'a', 'l',
        0x00,
        0x00, 0x0C, /* PTR */
        0x80, 0x01  /* IN + QU */
    };

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(5353);
    inet_pton(AF_INET, "224.0.0.251", &dst.sin_addr);

    sendto(fd, (const char *)query, sizeof(query), 0, (struct sockaddr *)&dst, sizeof(dst));

    int wait_ms = (timeout_ms > 0 && timeout_ms < 5000) ? timeout_ms : 2500;
    uint8_t buf[1500];
    int found = -1;
    while (wait_ms > 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv;
        int step = wait_ms > 250 ? 250 : wait_ms;
        tv.tv_sec = step / 1000;
        tv.tv_usec = (step % 1000) * 1000;
        int sel = select((int)fd + 1, &rfds, NULL, NULL, &tv);
        wait_ms -= step;
        if (sel > 0 && FD_ISSET(fd, &rfds)) {
            int n = (int)recvfrom(fd, (char *)buf, sizeof(buf), 0, NULL, NULL);
            if (n > 0 && parse_mdns_response(buf, (size_t)n, addr_out, addr_cap) == 0) {
                found = 0;
                break;
            }
        }
    }

    msock_close(fd);
    if (found != 0)
        q_strlcpy(err_out, "no QUADERNO answered mDNS (_dp_fujitsu._tcp.local)", err_cap);
    return found;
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
