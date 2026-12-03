/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_bsd.c — Native FreeBSD (sysctl) and OpenBSD (USB_DEVICEINFO + cdce)
 * USB enumeration driver for usb_common.c, with graceful stub on other systems.
 */

#include "usb_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__FreeBSD__)
#  include <sys/types.h>
#  include <sys/sysctl.h>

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

static size_t list_freebsd_usb(q_usb_dev_t out[], size_t cap) {
    size_t count = 0;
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

        q_usb_dev_t *it = &out[count++];
        memset(it, 0, sizeof(*it));
        it->pid = QUADERNO_USB_PID_SERIAL;
        it->link = -1;
        parse_pnp_kv(pnp, "sernum", it->serial, sizeof(it->serial));

        char ttyname[32] = { 0 };
        snprintf(key, sizeof(key), "dev.umodem.%d.ttyname", i);
        if (sysctl_str(key, ttyname, sizeof(ttyname)) == 0 && ttyname[0])
            snprintf(it->tty, sizeof(it->tty), "/dev/cua%s", ttyname);
    }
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

        q_usb_dev_t *it = &out[count++];
        memset(it, 0, sizeof(*it));
        it->pid = QUADERNO_USB_PID_ETHERNET;
        it->link = -1;
        parse_pnp_kv(pnp, "sernum", it->serial, sizeof(it->serial));

        char cdce_name[32];
        snprintf(cdce_name, sizeof(cdce_name), "cdce%d", i);
        find_freebsd_ue_for_cdce(cdce_name, it->iface, sizeof(it->iface));
    }
    return count;
}

static const q_os_usb_driver_t kBsdUsbDriver = {
    "usb-freebsd",
    "FreeBSD",
    "add user to dialer group or configure devd",
    1,
    list_freebsd_usb,
    q_usb_switch_tty_posix,
    NULL,
    NULL
};

#elif defined(__OpenBSD__)
#  include <sys/types.h>
#  include <sys/ioctl.h>
#  include <sys/socket.h>
#  include <fcntl.h>
#  include <ifaddrs.h>
#  include <net/if.h>
#  include <unistd.h>
#  include <dev/usb/usb.h>

static size_t list_openbsd_usb(q_usb_dev_t out[], size_t cap) {
    size_t count = 0;
    for (int bus = 0; bus < 8 && count < cap; ++bus) {
        char devpath[32];
        snprintf(devpath, sizeof(devpath), "/dev/usb%d", bus);
        int oflags = O_RDONLY;
#  ifdef O_CLOEXEC
        oflags |= O_CLOEXEC;
#  endif
        int fd = open(devpath, oflags);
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

            q_usb_dev_t *it = &out[count++];
            memset(it, 0, sizeof(*it));
            it->pid = di.udi_productNo;
            it->link = -1;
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

static quaderno_err_t probe_openbsd_cdce(const char *serial_hint, const char *ip,
                                         char *addr_out, size_t addr_cap) {
    (void)serial_hint;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0 || !ifa) return QUADERNO_ERR_UNREACHABLE;
    quaderno_err_t found = QUADERNO_ERR_UNREACHABLE;
    for (struct ifaddrs *cur = ifa; cur; cur = cur->ifa_next) {
        if (!cur->ifa_name || strncmp(cur->ifa_name, "cdce", 4) != 0) continue;
        if ((cur->ifa_flags & IFF_UP) == 0) continue;
        char scoped[160];
        snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur->ifa_name);
        if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
            found = q_copy_cstr(scoped, addr_out, addr_cap);
            break;
        }
    }
    freeifaddrs(ifa);
    return found;
}

static const q_os_usb_driver_t kBsdUsbDriver = {
    "usb-openbsd",
    "OpenBSD",
    "add user to dialer group",
    1,
    list_openbsd_usb,
    q_usb_switch_tty_posix,
    NULL,
    probe_openbsd_cdce
};

#else

static const q_os_usb_driver_t kBsdUsbDriver = {
    "usb-stub",
    "this OS",
    NULL,
    0,
    NULL,
    NULL,
    NULL,
    NULL
};

#endif

const q_os_usb_driver_t *q_os_usb_driver(void) {
    return &kBsdUsbDriver;
}
