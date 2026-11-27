/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_bsd.c — Native FreeBSD (sysctl) and OpenBSD (USB_DEVICEINFO + cdce)
 * USB discovery and CDC-ACM -> CDC-ECM mode switching, with graceful fallback
 * on other POSIX/BSD systems.
 */

#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#if defined(__FreeBSD__)
#  include <sys/types.h>
#  include <sys/sysctl.h>
#elif defined(__OpenBSD__)
#  include <sys/types.h>
#  include <sys/ioctl.h>
#  include <sys/socket.h>
#  include <ifaddrs.h>
#  include <net/if.h>
#  include <dev/usb/usb.h>
#endif

static const uint8_t SWITCH_TO_ECM[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_ECM, 0x04
};

#if defined(__FreeBSD__) || defined(__OpenBSD__)

typedef struct {
    unsigned pid;
    char serial[64];
    char tty[128];
    char iface[64];
} bsd_usb_dev_t;

static int switch_tty_ecm(const char *tty_path) {
    int fd = open(tty_path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return (errno == EACCES || errno == EPERM) ? -2 : -1;
    if (!isatty(fd)) {
        close(fd);
        return -1;
    }
    struct termios t;
    if (tcgetattr(fd, &t) == 0) {
        t.c_iflag = 0; t.c_oflag = 0; t.c_lflag = 0;
        t.c_cflag = CS8 | CREAD | CLOCAL;
        cfsetispeed(&t, B9600);
        cfsetospeed(&t, B9600);
        tcsetattr(fd, TCSANOW, &t);
    }
    ssize_t w = write(fd, SWITCH_TO_ECM, sizeof(SWITCH_TO_ECM));
    tcdrain(fd);
    close(fd);
    return w == (ssize_t)sizeof(SWITCH_TO_ECM) ? 0 : -1;
}

#endif

#if defined(__FreeBSD__)

static int sysctl_str(const char *name, char *out, size_t cap) {
    if (!out || cap == 0) return -1;
    size_t len = cap - 1;
    if (sysctlbyname(name, out, &len, NULL, 0) != 0) return -1;
    if (len >= cap) len = cap - 1;
    out[len] = '\0';
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) out[--len] = '\0';
    return 0;
}

static int parse_pnp_kv(const char *pnp, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(pnp, pat);
    if (!p) return -1;
    p += strlen(pat);
    if (*p == '"') {
        p++;
        const char *end = strchr(p, '"');
        if (!end) return -1;
        size_t n = (size_t)(end - p);
        if (n >= cap) n = cap - 1;
        memcpy(out, p, n);
        out[n] = '\0';
        return 0;
    }
    size_t n = 0;
    while (p[n] && p[n] != ' ' && p[n] != '\t' && n + 1 < cap) n++;
    memcpy(out, p, n);
    out[n] = '\0';
    return n > 0 ? 0 : -1;
}

static int find_freebsd_ue_for_cdce(const char *cdce_name, char *iface_out, size_t cap) {
    for (int i = 0; i < 32; ++i) {
        char key[64], parent[64];
        snprintf(key, sizeof(key), "dev.ue.%d.%%parent", i);
        if (sysctl_str(key, parent, sizeof(parent)) == 0 && strcmp(parent, cdce_name) == 0) {
            snprintf(iface_out, cap, "ue%d", i);
            return 0;
        }
    }
    return -1;
}

static size_t list_bsd_usb(bsd_usb_dev_t out[], size_t cap) {
    size_t count = 0;
    /* 1. CDC-ACM serial devices (umodem) */
    for (int i = 0; i < 32 && count < cap; ++i) {
        char key[64], pnp[512], vid_s[32], pid_s[32];
        snprintf(key, sizeof(key), "dev.umodem.%d.%%pnpinfo", i);
        if (sysctl_str(key, pnp, sizeof(pnp)) != 0) continue;
        if (parse_pnp_kv(pnp, "vendor", vid_s, sizeof(vid_s)) != 0
            || parse_pnp_kv(pnp, "product", pid_s, sizeof(pid_s)) != 0)
            continue;
        if (strtoul(vid_s, NULL, 0) != QUADERNO_USB_VID
            || strtoul(pid_s, NULL, 0) != QUADERNO_USB_PID_SERIAL)
            continue;

        bsd_usb_dev_t *it = &out[count++];
        memset(it, 0, sizeof(*it));
        it->pid = QUADERNO_USB_PID_SERIAL;
        parse_pnp_kv(pnp, "sernum", it->serial, sizeof(it->serial));

        char ttyname[32] = { 0 };
        snprintf(key, sizeof(key), "dev.umodem.%d.ttyname", i);
        if (sysctl_str(key, ttyname, sizeof(ttyname)) == 0 && ttyname[0]) {
            snprintf(it->tty, sizeof(it->tty), "/dev/cua%s", ttyname);
        }
    }
    /* 2. CDC-ECM Ethernet devices (cdce -> ue*) */
    for (int i = 0; i < 32 && count < cap; ++i) {
        char key[64], pnp[512], vid_s[32], pid_s[32];
        snprintf(key, sizeof(key), "dev.cdce.%d.%%pnpinfo", i);
        if (sysctl_str(key, pnp, sizeof(pnp)) != 0) continue;
        if (parse_pnp_kv(pnp, "vendor", vid_s, sizeof(vid_s)) != 0
            || parse_pnp_kv(pnp, "product", pid_s, sizeof(pid_s)) != 0)
            continue;
        if (strtoul(vid_s, NULL, 0) != QUADERNO_USB_VID
            || strtoul(pid_s, NULL, 0) != QUADERNO_USB_PID_ETHERNET)
            continue;

        bsd_usb_dev_t *it = &out[count++];
        memset(it, 0, sizeof(*it));
        it->pid = QUADERNO_USB_PID_ETHERNET;
        parse_pnp_kv(pnp, "sernum", it->serial, sizeof(it->serial));

        char cdce_name[32];
        snprintf(cdce_name, sizeof(cdce_name), "cdce%d", i);
        find_freebsd_ue_for_cdce(cdce_name, it->iface, sizeof(it->iface));
    }
    return count;
}

#elif defined(__OpenBSD__)

static size_t list_bsd_usb(bsd_usb_dev_t out[], size_t cap) {
    size_t count = 0;
    for (int bus = 0; bus < 8 && count < cap; ++bus) {
        char devpath[32];
        snprintf(devpath, sizeof(devpath), "/dev/usb%d", bus);
        int fd = open(devpath, O_RDONLY);
        if (fd < 0) continue;
        for (int addr = 1; addr < USB_MAX_DEVICES && count < cap; ++addr) {
            struct usb_device_info di;
            memset(&di, 0, sizeof(di));
            di.udi_addr = (u_int8_t)addr;
            if (ioctl(fd, USB_DEVICEINFO, &di) != 0) continue;
            if (di.udi_vendorNo != QUADERNO_USB_VID) continue;
            if (di.udi_productNo != QUADERNO_USB_PID_SERIAL
                && di.udi_productNo != QUADERNO_USB_PID_ETHERNET)
                continue;

            bsd_usb_dev_t *it = &out[count++];
            memset(it, 0, sizeof(*it));
            it->pid = di.udi_productNo;
            q_strlcpy(it->serial, di.udi_serial, sizeof(it->serial));

            for (int d = 0; d < USB_MAX_DEVNAMES; ++d) {
                const char *dn = di.udi_devnames[d];
                if (!dn[0]) continue;
                if (strncmp(dn, "umodem", 6) == 0 && dn[6] >= '0' && dn[6] <= '9') {
                    snprintf(it->tty, sizeof(it->tty), "/dev/cuaU%s", dn + 6);
                } else if (strncmp(dn, "cdce", 4) == 0) {
                    q_strlcpy(it->iface, dn, sizeof(it->iface));
                }
            }
        }
        close(fd);
    }
    return count;
}

/* Fallback when /dev/usb* is inaccessible to non-wheel users: probe existing cdce* ifaces */
static int probe_openbsd_cdce_fallback(const char *serial_hint, char *addr_out, size_t addr_cap) {
    if (!serial_hint || !serial_hint[0]) return -1;
    char ip[64];
    if (quaderno_ipv6_from_serial(serial_hint, ip, sizeof(ip)) != 0) return -1;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa) return -1;
    int found = -1;
    for (struct ifaddrs *cur = ifa; cur; cur = cur->ifa_next) {
        if (!cur->ifa_name || strncmp(cur->ifa_name, "cdce", 4) != 0) continue;
        if ((cur->ifa_flags & IFF_UP) == 0) continue;
        char scoped[160];
        snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur->ifa_name);
        if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
            q_strlcpy(addr_out, scoped, addr_cap);
            found = 0;
            break;
        }
    }
    freeifaddrs(ifa);
    return found;
}

#endif

#if defined(__FreeBSD__) || defined(__OpenBSD__)

static int choose_bsd_usb(const bsd_usb_dev_t devs[], size_t count, const char *serial_hint,
                          bsd_usb_dev_t *chosen, char *err_out, size_t err_cap) {
    if (count == 0) {
        q_strlcpy(err_out, "no QUADERNO on USB: plug it in with a data cable and wake it", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (serial_hint && serial_hint[0]) {
        for (size_t i = 0; i < count; ++i) {
            if (devs[i].serial[0] && strcmp(devs[i].serial, serial_hint) == 0) {
                *chosen = devs[i];
                return 0;
            }
        }
        if (count == 1 && !devs[0].serial[0]) {
            *chosen = devs[0];
            q_strlcpy(chosen->serial, serial_hint, sizeof(chosen->serial));
            return 0;
        }
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "the QUADERNO on USB (serial %s) isn't the one these credentials were paired with (%s)",
                     devs[0].serial[0] ? devs[0].serial : "unknown", serial_hint);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (count > 1) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "%zu QUADERNOs on USB: connect only the one to use or pass serial_hint", count);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (!devs[0].serial[0]) {
        q_strlcpy(err_out, "the QUADERNO on USB reports no serial number", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    *chosen = devs[0];
    return 0;
}

static int find_bsd_by_serial(const bsd_usb_dev_t devs[], size_t n, const char *serial,
                              bsd_usb_dev_t *out) {
    for (size_t i = 0; i < n; ++i) {
        if (devs[i].serial[0] && strcmp(devs[i].serial, serial) == 0) {
            *out = devs[i];
            return 0;
        }
    }
    if (n == 1 && !devs[0].serial[0]) {
        *out = devs[0];
        q_strlcpy(out->serial, serial, sizeof(out->serial));
        return 0;
    }
    return -1;
}

static int usb_bsd_discover(void *ctx, const char *serial_hint,
                            char *addr_out, size_t addr_cap, int timeout_ms,
                            char *err_out, size_t err_cap) {
    (void)ctx;
    bsd_usb_dev_t devs[8], dev;
    size_t count = list_bsd_usb(devs, 8);
#if defined(__OpenBSD__)
    if (count == 0 && probe_openbsd_cdce_fallback(serial_hint, addr_out, addr_cap) == 0) {
        return 0;
    }
#endif
    int rc = choose_bsd_usb(devs, count, serial_hint, &dev, err_out, err_cap);
    if (rc != 0) return rc;

    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is not numeric", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }

    int switched = (dev.pid == QUADERNO_USB_PID_SERIAL);
    int budget = timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    if (switched) {
        int64_t deadline = q_now_ms() + budget;
        int64_t next_send = 0;
        while (1) {
            bsd_usb_dev_t cur;
            size_t n = list_bsd_usb(devs, 8);
            int present = (find_bsd_by_serial(devs, n, dev.serial, &cur) == 0);
            if (!present || cur.pid != QUADERNO_USB_PID_SERIAL) break;
            int64_t now = q_now_ms();
            if (now >= deadline) {
                q_strlcpy(err_out,
                          "the QUADERNO stayed in USB serial mode (in standby?): wake or replug it",
                          err_cap);
                return QUADERNO_ERR_SERIAL_MODE;
            }
            if (cur.tty[0] && now >= next_send) {
                if (switch_tty_ecm(cur.tty) == -2) {
                    if (err_out && err_cap > 0) {
                        snprintf(err_out, err_cap,
                                 "no permission to open %s: add user to dialer group or configure devd",
                                 cur.tty);
                    }
                    return QUADERNO_ERR_UNREACHABLE;
                }
                next_send = now + Q_USB_SWITCH_RESEND_MS;
            }
            q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
        }
    }

    int answer_budget = q_usb_answer_budget_ms(switched, timeout_ms);
    int64_t deadline = q_now_ms() + answer_budget;
    int seen = !switched;
    while (1) {
        bsd_usb_dev_t cur;
        size_t n = list_bsd_usb(devs, 8);
        if (find_bsd_by_serial(devs, n, dev.serial, &cur) == 0) {
            seen = 1;
            if (cur.pid == QUADERNO_USB_PID_ETHERNET && cur.iface[0]) {
                char scoped[160];
                snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur.iface);
                if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
                    q_strlcpy(addr_out, scoped, addr_cap);
                    return 0;
                }
            }
            if (q_now_ms() >= deadline) {
                if (err_out && err_cap > 0) {
                    snprintf(err_out, err_cap,
                             "QUADERNO USB interface (%s) did not answer at %s:8443",
                             cur.iface[0] ? cur.iface : "none", ip);
                }
                return QUADERNO_ERR_UNREACHABLE;
            }
        } else if (seen || q_now_ms() >= deadline) {
            q_strlcpy(err_out, "the QUADERNO was disconnected from USB", err_cap);
            return QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

#else

static int usb_bsd_discover(void *ctx, const char *serial_hint,
                            char *addr_out, size_t addr_cap, int timeout_ms,
                            char *err_out, size_t err_cap) {
    (void)ctx; (void)serial_hint; (void)addr_out; (void)addr_cap; (void)timeout_ms;
    (void)SWITCH_TO_ECM;
    q_strlcpy(err_out, "USB auto-discovery is not implemented on this OS; use --wifi or --addr", err_cap);
    return QUADERNO_ERR_DEVICE_NOT_FOUND;
}

#endif

static void usb_bsd_destroy(void *ctx) { free(ctx); }

quaderno_discovery_t *quaderno_discovery_usb_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
#if defined(__FreeBSD__)
    d->name = "usb-freebsd";
#elif defined(__OpenBSD__)
    d->name = "usb-openbsd";
#else
    d->name = "usb-stub";
#endif
    d->ctx = d;
    d->discover = usb_bsd_discover;
    d->destroy = usb_bsd_destroy;
    return d;
}
