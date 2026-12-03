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
#define MDNS_BONJOUR_BROWSE_MS 1500
#define MDNS_BONJOUR_STEP_MS   1000
#define MDNS_AVAHI_READ_MS     2000
#define MDNS_UDP_SETTLE_MS      500
#define MDNS_POLL_SLICE_MS      200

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

/**
 * Lowercase a DNS name and strip any trailing dot into dst.
 *
 * @param      src Source DNS name string (may be NULL).
 * @param[out] dst Destination buffer receiving the normalized name.
 * @param      cap Capacity of dst in bytes.
 */
void q_mdns_norm_dns(const char *src, char *dst, size_t cap);

/**
 * Filter and prioritize candidate Wi-Fi IPs (preferring LAN IPv4 before routable IPv6).
 *
 * @param      raw_ips Input array of candidate IP literal strings.
 * @param      n_raw   Number of entries in raw_ips.
 * @param[out] out_ips Destination array receiving deduplicated, ranked Wi-Fi IPs.
 * @param      cap     Maximum number of entries writable into out_ips.
 * @return Number of ranked valid Wi-Fi IPs written to out_ips.
 */
size_t q_mdns_rank_ips(char raw_ips[][64], size_t n_raw, char out_ips[][64], size_t cap);

/**
 * Probe candidate IPs for a QUADERNO service, checking serial and optional TLS pin.
 *
 * @param         inst_name   mDNS service instance name.
 * @param         host        Resolved mDNS target hostname.
 * @param         port        Advertised registration HTTP port (typically 8080).
 * @param         raw_ips     Candidate IP addresses resolved for host.
 * @param         n_raw       Number of entries in raw_ips.
 * @param[in,out] st          Shared mDNS browse state updated with verified devices.
 * @param         deadline_ms Monotonic deadline in milliseconds (q_now_ms() clock).
 * @param         serial_hint Optional device serial filter (may be NULL).
 * @param         pinned_der  Optional X.509 DER certificate for TLS 1.2 pin verification (may be NULL).
 * @param         pinned_len  Byte length of pinned_der.
 * @return 1 if an early-stop match (matching serial_hint or pin) was found, 0 otherwise.
 */
int q_mdns_verify_candidates(const char *inst_name, const char *host, uint16_t port,
                             char raw_ips[][64], size_t n_raw, q_mdns_state_t *st,
                             int64_t deadline_ms, const char *serial_hint,
                             const uint8_t *pinned_der, size_t pinned_len);

/**
 * Query the OS-native mDNS service cache (Bonjour on macOS, Avahi on Linux; no-op elsewhere).
 *
 * @param[in,out] st          Shared mDNS browse state receiving discovered devices.
 * @param         timeout_ms  Maximum browse budget in milliseconds.
 * @param         serial_hint Optional device serial filter (may be NULL).
 * @param         pinned_der  Optional X.509 DER certificate for TLS 1.2 pin verification (may be NULL).
 * @param         pinned_len  Byte length of pinned_der.
 */
void q_mdns_browse_platform(q_mdns_state_t *st, int timeout_ms, const char *serial_hint,
                            const uint8_t *pinned_der, size_t pinned_len);

/**
 * Fallback LAN-pinned raw UDP multicast mDNS browse for `_digitalpaper._tcp.local`.
 *
 * @param[in,out] st          Shared mDNS browse state receiving discovered devices.
 * @param         deadline_ms Monotonic deadline in milliseconds (q_now_ms() clock).
 * @param         serial_hint Optional device serial filter (may be NULL).
 * @param         pinned_der  Optional X.509 DER certificate for TLS 1.2 pin verification (may be NULL).
 * @param         pinned_len  Byte length of pinned_der.
 */
void q_mdns_browse_udp(q_mdns_state_t *st, int64_t deadline_ms, const char *serial_hint,
                       const uint8_t *pinned_der, size_t pinned_len);

#endif /* QUADERNO_MDNS_INTERNAL_H */
