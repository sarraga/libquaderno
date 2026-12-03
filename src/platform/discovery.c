/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * discovery.c — Serial-to-IPv6 derivation, Wi-Fi IP validation, extensible
 * discovery options, and unified discovery dispatch (custom backend, USB,
 * cached Wi-Fi, and mDNS).
 */

#include "core/session_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <sys/types.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#endif

void quaderno_discover_opts_init(quaderno_discover_opts_t *opts) {
    if (!opts) return;
    memset(opts, 0, sizeof(*opts));
    opts->struct_size = sizeof(*opts);
}

/* Compute the QUADERNO USB Ethernet IPv6 link-local address from its serial:
 *   v = (int("1" + serial) * 0x9E37FFFFFFFC0001) & 0xFCFFFFFFFFFFFFFF
 *   mac = (v >> 16) as 12 hex digits -> EUI-64 with "fffe" inserted -> fe80::... */
quaderno_err_t quaderno_ipv6_from_serial(const char *serial, char *out, size_t out_cap) {
    if (!serial || !serial[0] || !out || out_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    uint64_t val = 1; /* OEM prefix "1" (ro.boot.oem) */
    for (const char *p = serial; *p; ++p) {
        if (!isdigit((unsigned char)*p)) return QUADERNO_ERR_INVALID_ARG;
        val = val * 10u + (uint64_t)(*p - '0');
    }
    uint64_t prod = val * 0x9E37FFFFFFFC0001ULL;
    uint64_t v = (prod & 0xFCFFFFFFFFFFFFFFULL) >> 16;

    unsigned g0 = (unsigned)((v >> 32) & 0xFFFFu);
    unsigned g1 = (unsigned)(((v >> 24) & 0xFFu) << 8) | 0x00FFu;
    unsigned g2 = 0xFE00u | (unsigned)((v >> 16) & 0xFFu);
    unsigned g3 = (unsigned)(v & 0xFFFFu);

    char tmp[40];
    snprintf(tmp, sizeof(tmp), "fe80::%04x:%04x:%04x:%04x", g0, g1, g2, g3);
    return q_copy_cstr(tmp, out, out_cap);
}

static int ipv4_is_usable_wifi(const uint8_t b[4]) {
    if (b[0] == 0) return 0;                  /* 0.0.0.0/8 */
    if (b[0] == 127) return 0;                /* 127.0.0.0/8 */
    if (b[0] == 169 && b[1] == 254) return 0; /* 169.254.0.0/16 */
    if (b[0] >= 224) return 0;                /* 224.0.0.0/4 + reserved */
    return 1;
}

int quaderno_is_wifi_addr(const char *addr) {
    if (!addr || !addr[0]) return 0;
    char bare[128];
    size_t n = strlen(addr);
    if (n >= 2 && addr[0] == '[' && addr[n - 1] == ']') {
        addr++;
        n -= 2;
    }
    if (n == 0 || n >= sizeof(bare)) return 0;
    memcpy(bare, addr, n);
    bare[n] = '\0';
    if (strchr(bare, '%') != NULL) return 0; /* scoped link-local */

    struct in_addr v4;
    if (inet_pton(AF_INET, bare, &v4) == 1) {
        const uint8_t *b = (const uint8_t *)&v4;
        return ipv4_is_usable_wifi(b);
    }

    struct in6_addr v6;
    if (inet_pton(AF_INET6, bare, &v6) == 1) {
        const uint8_t *b = v6.s6_addr;
        int all_zero = 1;
        for (int i = 0; i < 16; ++i) {
            if (b[i] != 0) { all_zero = 0; break; }
        }
        if (all_zero) return 0;
        int is_lo = 1;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) { is_lo = 0; break; }
        }
        if (is_lo && b[15] == 1) return 0;
        if (b[0] == 0xFFu) return 0;
        if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) return 0;
        static const uint8_t v4map[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF };
        if (memcmp(b, v4map, 12) == 0)
            return ipv4_is_usable_wifi(b + 12);
        return 1;
    }
    return 0;
}

static int try_cached_wifi(const char *cached_addr, const char *serial_hint,
                           const uint8_t *pinned_der, size_t pinned_len) {
    if (!cached_addr || !quaderno_is_wifi_addr(cached_addr)) return 0;
    if (pinned_der && pinned_len > 0)
        return q_probe_tls_pin(cached_addr, pinned_der, pinned_len, Q_WIFI_PROBE_TIMEOUT_MS);
    if (!q_probe_tcp(cached_addr, QUADERNO_HTTPS_PORT, Q_WIFI_PROBE_TIMEOUT_MS)) return 0;
    char serial[64] = { 0 };
    if (q_mdns_fetch_serial(cached_addr, QUADERNO_HTTP_PORT, Q_WIFI_SERIAL_TIMEOUT_MS,
                            serial, sizeof(serial)) != 0)
        return 0;
    if (serial_hint && serial_hint[0])
        return serial[0] && strcmp(serial, serial_hint) == 0;
    return 1;
}

static quaderno_err_t discover_wifi(const quaderno_discover_opts_t *opts,
                                    char *addr_out, size_t addr_cap,
                                    char *err_out, size_t err_cap,
                                    q_discover_detail_t *detail_out) {
    if (detail_out) *detail_out = Q_DISC_DETAIL_NONE;
    if (opts->cached_wifi_addr && opts->cached_wifi_addr[0]
        && try_cached_wifi(opts->cached_wifi_addr, opts->serial_hint,
                           opts->pinned_cert_der, opts->pinned_cert_len)) {
        quaderno_err_t crc = q_copy_cstr(opts->cached_wifi_addr, addr_out, addr_cap);
        if (crc != QUADERNO_OK)
            q_strlcpy(err_out, "address buffer too small", err_cap);
        return crc;
    }
    int timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : Q_MDNS_DISCOVER_TIMEOUT_MS;
    /* Always dispatch through the pluggable mDNS vtable (pinned or unpinned) */
    quaderno_discovery_t *m = quaderno_discovery_mdns_new_pinned(opts->pinned_cert_der,
                                                                 opts->pinned_cert_len);
    if (!m) {
        q_strlcpy(err_out, "out of memory", err_cap);
        return QUADERNO_ERR_NOMEM;
    }
    quaderno_err_t rc = m->discover(m->ctx, opts->serial_hint, addr_out, addr_cap,
                                    timeout_ms, err_out, err_cap);
    if (detail_out) *detail_out = q_mdns_last_detail(m);
    m->destroy(m->ctx);
    return rc;
}

static quaderno_err_t discover_usb(const quaderno_discover_opts_t *opts,
                                   char *addr_out, size_t addr_cap,
                                   char *err_out, size_t err_cap,
                                   q_discover_detail_t *detail_out) {
    if (detail_out) *detail_out = Q_DISC_DETAIL_NONE;
    quaderno_discovery_t *u = quaderno_discovery_usb_new();
    if (!u) {
        q_strlcpy(err_out, "out of memory", err_cap);
        return QUADERNO_ERR_NOMEM;
    }
    quaderno_err_t rc = u->discover(u->ctx, opts->serial_hint, addr_out, addr_cap,
                                    opts->timeout_ms > 0 ? opts->timeout_ms : Q_USB_SWITCH_TIMEOUT_MS,
                                    err_out, err_cap);
    if (detail_out) *detail_out = q_usb_last_detail(u);
    u->destroy(u->ctx);
    return rc;
}

static quaderno_err_t format_auto_discovery_error(quaderno_err_t wifi_rc,
                                                  q_discover_detail_t usb_detail,
                                                  q_discover_detail_t wifi_detail,
                                                  const char *usb_err,
                                                  const char *wifi_err, char *err_out,
                                                  size_t err_cap) {
    if (wifi_rc == QUADERNO_ERR_UNREACHABLE || wifi_rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
        q_strlcpy(err_out, wifi_err, err_cap);
        return wifi_rc;
    }
    if (wifi_detail == Q_DISC_DETAIL_SERIAL_MISMATCH || wifi_detail == Q_DISC_DETAIL_AMBIGUOUS) {
        q_strlcpy(err_out, wifi_err, err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (usb_detail == Q_DISC_DETAIL_SERIAL_MISMATCH || usb_detail == Q_DISC_DETAIL_AMBIGUOUS) {
        q_strlcpy(err_out, usb_err, err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (err_out && err_cap > 0) {
        snprintf(err_out, err_cap, "no QUADERNO found on USB or Wi-Fi (usb: %s; wifi: %s)",
                 usb_err[0] ? usb_err : "skipped", wifi_err[0] ? wifi_err : "skipped");
    }
    return QUADERNO_ERR_DEVICE_NOT_FOUND;
}

quaderno_err_t quaderno_discover_ex(const quaderno_discover_opts_t *raw_opts,
                                    char *addr_out, size_t addr_cap,
                                    char *err_out, size_t err_cap) {
    if (!raw_opts || !addr_out || addr_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    quaderno_discover_opts_t opts;
    if (q_read_extensible_opts(raw_opts, raw_opts->struct_size, &opts, sizeof(opts)) != QUADERNO_OK) {
        q_strlcpy(err_out, "invalid quaderno_discover_opts_t struct_size", err_cap);
        return QUADERNO_ERR_INVALID_ARG;
    }

    if (opts.mode == QUADERNO_CONN_DIRECT) {
        q_strlcpy(err_out, "QUADERNO_CONN_DIRECT requires an explicit addr", err_cap);
        return QUADERNO_ERR_INVALID_ARG;
    }
    if (opts.mode != QUADERNO_CONN_AUTO && opts.mode != QUADERNO_CONN_USB
        && opts.mode != QUADERNO_CONN_MDNS) {
        q_strlcpy(err_out, "invalid discovery mode", err_cap);
        return QUADERNO_ERR_INVALID_ARG;
    }
    if (!opts.pinned_cert_der && opts.pinned_cert_len > 0) {
        q_strlcpy(err_out, "pinned_cert_der is NULL with non-zero pinned_cert_len", err_cap);
        return QUADERNO_ERR_INVALID_ARG;
    }

    /* Pluggable custom discovery backend takes precedence when supplied */
    if (opts.discovery && opts.discovery->discover) {
        return opts.discovery->discover(opts.discovery->ctx, opts.serial_hint,
                                        addr_out, addr_cap, opts.timeout_ms,
                                        err_out, err_cap);
    }

    char usb_err[200] = { 0 };
    q_discover_detail_t usb_detail = Q_DISC_DETAIL_NONE;
    if (opts.mode == QUADERNO_CONN_AUTO || opts.mode == QUADERNO_CONN_USB) {
        quaderno_err_t usb_rc = discover_usb(&opts, addr_out, addr_cap,
                                             usb_err, sizeof(usb_err), &usb_detail);
        if (usb_rc == QUADERNO_OK) return QUADERNO_OK;
        if (opts.mode == QUADERNO_CONN_USB) {
            q_strlcpy(err_out, usb_err[0] ? usb_err : "USB discovery failed", err_cap);
            return usb_rc;
        }
        if (usb_rc == QUADERNO_ERR_SERIAL_MODE || usb_rc == QUADERNO_ERR_UNREACHABLE
            || usb_rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
            q_strlcpy(err_out, usb_err, err_cap);
            return usb_rc;
        }
    }

    char wifi_err[200] = { 0 };
    q_discover_detail_t wifi_detail = Q_DISC_DETAIL_NONE;
    quaderno_err_t wifi_rc = QUADERNO_ERR_DEVICE_NOT_FOUND;
    if (opts.mode == QUADERNO_CONN_AUTO || opts.mode == QUADERNO_CONN_MDNS) {
        wifi_rc = discover_wifi(&opts, addr_out, addr_cap,
                                wifi_err, sizeof(wifi_err), &wifi_detail);
        if (wifi_rc == QUADERNO_OK) return QUADERNO_OK;
        if (opts.mode == QUADERNO_CONN_MDNS) {
            q_strlcpy(err_out, wifi_err[0] ? wifi_err : "Wi-Fi mDNS discovery failed", err_cap);
            return wifi_rc;
        }
    }

    return format_auto_discovery_error(wifi_rc, usb_detail, wifi_detail,
                                       usb_err, wifi_err, err_out, err_cap);
}
