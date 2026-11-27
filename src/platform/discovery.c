/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * discovery.c — Serial-to-IPv6 derivation, Wi-Fi IP validation, and unified
 * discovery dispatch (USB + cached Wi-Fi + Bonjour/Avahi/mDNS).
 */

#include "internal.h"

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

/* Compute the QUADERNO USB Ethernet IPv6 link-local address from its serial:
 *   v = (int("1" + serial) * 0x9E37FFFFFFFC0001) & 0xFCFFFFFFFFFFFFFF
 *   mac = (v >> 16) as 12 hex digits -> EUI-64 with "fffe" inserted -> fe80::... */
int quaderno_ipv6_from_serial(const char *serial, char *out, size_t out_cap) {
    if (!serial || !serial[0] || !out || out_cap < 40) return -1;
    uint64_t val = 1; /* OEM prefix "1" (ro.boot.oem) */
    for (const char *p = serial; *p; ++p) {
        if (!isdigit((unsigned char)*p)) return -1;
        val = val * 10u + (uint64_t)(*p - '0');
    }
    /* Only the low 64 bits of (val * 0x9E37FFFFFFFC0001ULL) affect the masked 56-bit value! */
    uint64_t prod = val * 0x9E37FFFFFFFC0001ULL;
    uint64_t v = (prod & 0xFCFFFFFFFFFFFFFFULL) >> 16;

    unsigned g0 = (unsigned)((v >> 32) & 0xFFFFu);
    unsigned g1 = (unsigned)(((v >> 24) & 0xFFu) << 8) | 0x00FFu;
    unsigned g2 = 0xFE00u | (unsigned)((v >> 16) & 0xFFu);
    unsigned g3 = (unsigned)(v & 0xFFFFu);

    snprintf(out, out_cap, "fe80::%04x:%04x:%04x:%04x", g0, g1, g2, g3);
    return 0;
}

static int ipv4_is_usable_wifi(const uint8_t b[4]) {
    /* Unspecified 0.0.0.0/8 */
    if (b[0] == 0) return 0;
    /* Loopback 127.0.0.0/8 */
    if (b[0] == 127) return 0;
    /* Link-local 169.254.0.0/16 */
    if (b[0] == 169 && b[1] == 254) return 0;
    /* Multicast 224.0.0.0/4 and Reserved 240.0.0.0/4 (incl. 255.255.255.255) */
    if (b[0] >= 224) return 0;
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
        /* Unspecified :: */
        int all_zero = 1;
        for (int i = 0; i < 16; ++i) {
            if (b[i] != 0) { all_zero = 0; break; }
        }
        if (all_zero) return 0;
        /* Loopback ::1 */
        int is_lo = 1;
        for (int i = 0; i < 15; ++i) {
            if (b[i] != 0) { is_lo = 0; break; }
        }
        if (is_lo && b[15] == 1) return 0;
        /* Multicast ff00::/8 */
        if (b[0] == 0xFFu) return 0;
        /* Link-local fe80::/10 */
        if (b[0] == 0xFEu && (b[1] & 0xC0u) == 0x80u) return 0;
        /* IPv4-mapped ::ffff:a.b.c.d */
        static const uint8_t v4map[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF };
        if (memcmp(b, v4map, 12) == 0) {
            return ipv4_is_usable_wifi(b + 12);
        }
        return 1;
    }
    return 0;
}

static int try_cached_wifi(const char *cached_addr, const char *serial_hint,
                           const uint8_t *pinned_der, size_t pinned_len) {
    if (!cached_addr || !quaderno_is_wifi_addr(cached_addr)) return 0;
    if (pinned_der && pinned_len > 0) {
        return q_probe_tls_pin(cached_addr, pinned_der, pinned_len, Q_WIFI_PROBE_TIMEOUT_MS);
    }
    if (!q_probe_tcp(cached_addr, QUADERNO_HTTPS_PORT, Q_WIFI_PROBE_TIMEOUT_MS)) return 0;
    char serial[64] = { 0 };
    if (q_mdns_fetch_serial(cached_addr, QUADERNO_HTTP_PORT, Q_WIFI_SERIAL_TIMEOUT_MS,
                            serial, sizeof(serial)) != 0)
        return 0;
    if (serial_hint && serial_hint[0]) {
        return serial[0] && strcmp(serial, serial_hint) == 0;
    }
    return 1;
}

static int discover_wifi(const quaderno_discover_opts_t *opts,
                         char *addr_out, size_t addr_cap,
                         char *err_out, size_t err_cap) {
    if (opts->cached_wifi_addr && opts->cached_wifi_addr[0]
        && try_cached_wifi(opts->cached_wifi_addr, opts->serial_hint,
                           opts->pinned_cert_der, opts->pinned_cert_len)) {
        q_strlcpy(addr_out, opts->cached_wifi_addr, addr_cap);
        return 0;
    }
    int timeout_ms = opts->timeout_ms > 0 ? opts->timeout_ms : Q_MDNS_DISCOVER_TIMEOUT_MS;
    return q_mdns_discover_ex(opts->serial_hint, opts->pinned_cert_der, opts->pinned_cert_len,
                              addr_out, addr_cap, timeout_ms, err_out, err_cap);
}

static int discover_usb(const quaderno_discover_opts_t *opts,
                        char *addr_out, size_t addr_cap,
                        char *err_out, size_t err_cap) {
    quaderno_discovery_t *u = quaderno_discovery_usb_new();
    if (!u) return QUADERNO_ERR_DEVICE_NOT_FOUND;
    int rc = u->discover(u->ctx, opts->serial_hint, addr_out, addr_cap,
                         opts->timeout_ms > 0 ? opts->timeout_ms : Q_USB_SWITCH_TIMEOUT_MS,
                         err_out, err_cap);
    u->destroy(u->ctx);
    return rc;
}

static int format_auto_discovery_error(int wifi_rc, const char *usb_err,
                                       const char *wifi_err, char *err_out, size_t err_cap) {
    if (wifi_rc == QUADERNO_ERR_UNREACHABLE) {
        q_strlcpy(err_out, wifi_err, err_cap);
        return wifi_rc;
    }
    if (strstr(wifi_err, "isn't the one") || strstr(wifi_err, "QUADERNOs on Wi-Fi")) {
        q_strlcpy(err_out, wifi_err, err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (strstr(usb_err, "isn't the one") || strstr(usb_err, "QUADERNOs on USB")) {
        q_strlcpy(err_out, usb_err, err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (err_out && err_cap > 0) {
        snprintf(err_out, err_cap, "no QUADERNO found on USB or Wi-Fi (usb: %s; wifi: %s)",
                 usb_err[0] ? usb_err : "skipped", wifi_err[0] ? wifi_err : "skipped");
    }
    return QUADERNO_ERR_DEVICE_NOT_FOUND;
}

/**
 * Unified discovery orchestrator across USB and Wi-Fi modes:
 *
 *   mode == DIRECT -----> QUADERNO_ERR_INVALID_ARG
 *
 *   mode == AUTO | USB:
 *     discover_usb() --(ok)------------------------------> return 0 (fe80::...%iface)
 *       |-- mode == USB ---------------------------------> return USB error
 *       |-- SERIAL_MODE or UNREACHABLE (device IS plugged)-> propagate immediately
 *       +-- DEVICE_NOT_FOUND ----------------------------> fall through to Wi-Fi
 *
 *   mode == AUTO | MDNS:
 *     discover_wifi():
 *       1. try_cached_wifi() (TLS pin or :8080 serial) --> return 0 (cached IP)
 *       2. q_mdns_discover_ex() (Bonjour/Avahi -> UDP) --> return 0 (LAN IP)
 *       +-- fail ----------------------------------------> format_auto_discovery_error()
 */
int quaderno_discover_ex(const quaderno_discover_opts_t *opts,
                         char *addr_out, size_t addr_cap,
                         char *err_out, size_t err_cap) {
    if (!opts || !addr_out || addr_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    if (opts->mode == QUADERNO_CONN_DIRECT) {
        q_strlcpy(err_out, "QUADERNO_CONN_DIRECT requires an explicit addr", err_cap);
        return QUADERNO_ERR_INVALID_ARG;
    }

    char usb_err[200] = { 0 };
    if (opts->mode == QUADERNO_CONN_AUTO || opts->mode == QUADERNO_CONN_USB) {
        int usb_rc = discover_usb(opts, addr_out, addr_cap, usb_err, sizeof(usb_err));
        if (usb_rc == 0) return 0;
        if (opts->mode == QUADERNO_CONN_USB) {
            q_strlcpy(err_out, usb_err[0] ? usb_err : "USB discovery failed", err_cap);
            return usb_rc < 0 ? usb_rc : QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
        if (usb_rc == QUADERNO_ERR_SERIAL_MODE || usb_rc == QUADERNO_ERR_UNREACHABLE) {
            q_strlcpy(err_out, usb_err, err_cap);
            return usb_rc;
        }
    }

    char wifi_err[200] = { 0 };
    int wifi_rc = QUADERNO_ERR_DEVICE_NOT_FOUND;
    if (opts->mode == QUADERNO_CONN_AUTO || opts->mode == QUADERNO_CONN_MDNS) {
        wifi_rc = discover_wifi(opts, addr_out, addr_cap, wifi_err, sizeof(wifi_err));
        if (wifi_rc == 0) return 0;
        if (opts->mode == QUADERNO_CONN_MDNS) {
            q_strlcpy(err_out, wifi_err[0] ? wifi_err : "Wi-Fi mDNS discovery failed", err_cap);
            return wifi_rc < 0 ? wifi_rc : QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
    }

    return format_auto_discovery_error(wifi_rc, usb_err, wifi_err, err_out, err_cap);
}

int quaderno_discover_addr(quaderno_conn_mode_t mode, const char *serial_hint,
                           char *addr_out, size_t addr_cap, int timeout_ms,
                           char *err_out, size_t err_cap) {
    quaderno_discover_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.mode = mode;
    opts.serial_hint = serial_hint;
    opts.timeout_ms = timeout_ms;
    return quaderno_discover_ex(&opts, addr_out, addr_cap, err_out, err_cap) == 0 ? 0 : -1;
}
