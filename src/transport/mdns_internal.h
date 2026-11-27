/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * mdns_internal.h — Shared state and internal interfaces across the modularized
 * mDNS discovery subsystem (mdns_discover.c, mdns_platform.c, mdns_udp.c).
 */

#ifndef QUADERNO_MDNS_INTERNAL_H
#define QUADERNO_MDNS_INTERNAL_H

#include "internal.h"
#include "core/http_internal.h"

#define MDNS_PORT             5353u
#define MDNS_ADDR_V4          "224.0.0.251"
#define MDNS_MAX_DNS_NAME     255u
#define MDNS_MAX_RECORDS      128u
#define MDNS_MAX_PROBES       16u
#define MDNS_MAX_PACKETS_TICK 64u
#define MDNS_MAX_INFO_BYTES   65536u
#define MDNS_RESEND_MS        500

typedef struct {
    char     addr[64];
    uint16_t port;
    char     serial[64];
    char     inst_key[260];
    char     host[260];
} q_mdns_dev_t;

typedef struct {
    char key[260];
    char orig[260];
    int  queried_srv;
} q_mdns_inst_t;

typedef struct {
    char     inst_key[260];
    char     host[260];
    char     host_key[260];
    uint16_t port;
} q_mdns_srv_t;

typedef struct {
    char   host_key[260];
    char   ips[MDNS_MAX_PROBES][64];
    size_t n_ips;
    int    queried;
} q_mdns_host_t;

typedef struct {
    char     ip[64];
    uint16_t port;
} q_mdns_probed_t;

typedef struct {
    q_mdns_inst_t   instances[MDNS_MAX_PROBES];
    size_t          n_instances;
    q_mdns_srv_t    srvs[MDNS_MAX_PROBES * 2];
    size_t          n_srvs;
    q_mdns_host_t   hosts[MDNS_MAX_PROBES * 2];
    size_t          n_hosts;
    q_mdns_probed_t checked[MDNS_MAX_PROBES];
    size_t          n_checked;
    q_mdns_dev_t    found[MDNS_MAX_PROBES];
    size_t          n_found;
} q_mdns_state_t;

void   q_mdns_norm_dns(const char *src, char *dst, size_t cap);
size_t q_mdns_rank_ips(char raw_ips[][64], size_t n_raw, char out_ips[][64], size_t cap);
int    q_mdns_verify_candidates(const char *inst_name, const char *host, uint16_t port,
                                char raw_ips[][64], size_t n_raw, q_mdns_state_t *st,
                                int64_t deadline_ms, const char *serial_hint,
                                const uint8_t *pinned_der, size_t pinned_len);

/* OS cache fast-path (macOS Bonjour, Linux Avahi, no-op elsewhere) */
void q_mdns_browse_platform(q_mdns_state_t *st, int timeout_ms, const char *serial_hint,
                            const uint8_t *pinned_der, size_t pinned_len);

/* LAN-pinned raw UDP multicast browse fallback */
void q_mdns_browse_udp(q_mdns_state_t *st, int64_t deadline_ms, const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len);

#endif /* QUADERNO_MDNS_INTERNAL_H */
