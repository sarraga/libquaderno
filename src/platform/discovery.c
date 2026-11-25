/*
 * discovery.c — Serial-to-IPv6 derivation and runtime discovery dispatch.
 */

#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compute the QUADERNO USB Ethernet IPv6 link-local address from its serial:
 *   v = (int("1" + serial) * 0x9E37FFFFFFFC0001) & 0xFCFFFFFFFFFFFFFF
 *   mac = (v >> 16) as 12 hex digits -> EUI-64 with "fffe" inserted -> fe80::...
 * Uses 128-bit arithmetic (portable without __uint128_t via 64-bit lo/hi). */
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

int quaderno_discover_addr(quaderno_conn_mode_t mode, const char *serial_hint,
                           char *addr_out, size_t addr_cap, int timeout_ms,
                           char *err_out, size_t err_cap) {
    if (!addr_out || addr_cap == 0) return -1;
    if (mode == QUADERNO_CONN_DIRECT) {
        q_strlcpy(err_out, "QUADERNO_CONN_DIRECT requires an explicit addr", err_cap);
        return -1;
    }

    char usb_err[160] = { 0 };
    if (mode == QUADERNO_CONN_AUTO || mode == QUADERNO_CONN_USB) {
        quaderno_discovery_t *u = quaderno_discovery_usb_new();
        if (u) {
            int rc = u->discover(u->ctx, serial_hint, addr_out, addr_cap,
                                 timeout_ms > 0 ? timeout_ms : 15000,
                                 usb_err, sizeof(usb_err));
            u->destroy(u->ctx);
            if (rc == 0) return 0;
        }
        if (mode == QUADERNO_CONN_USB) {
            q_strlcpy(err_out, usb_err[0] ? usb_err : "USB discovery failed", err_cap);
            return -1;
        }
    }

    char mdns_err[160] = { 0 };
    if (mode == QUADERNO_CONN_AUTO || mode == QUADERNO_CONN_MDNS) {
        quaderno_discovery_t *m = quaderno_discovery_mdns_new();
        if (m) {
            int rc = m->discover(m->ctx, serial_hint, addr_out, addr_cap,
                                 timeout_ms > 0 ? timeout_ms : 3000,
                                 mdns_err, sizeof(mdns_err));
            m->destroy(m->ctx);
            if (rc == 0) return 0;
        }
    }

    if (err_out && err_cap > 0) {
        snprintf(err_out, err_cap, "device not found (usb: %s; mdns: %s)",
                 usb_err[0] ? usb_err : "skipped", mdns_err[0] ? mdns_err : "skipped");
    }
    return -1;
}
