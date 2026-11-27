/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_linux.c — Linux sysfs + /proc USB enumeration & interface diagnostics
 * driver for usb_common.c.
 */

#include "usb_internal.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINUX_IFF_UP 0x1u

static int read_sysfs_line(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(out, (int)cap, f)) { fclose(f); return -1; }
    fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    return 0;
}

static int find_child_dir(const char *parent, const char *subdir, char *name_out, size_t cap) {
    char p[1024];
    int n = snprintf(p, sizeof(p), "%s/%s", parent, subdir);
    if (n < 0 || (size_t)n >= sizeof(p)) return -1;
    DIR *d = opendir(p);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            q_strlcpy(name_out, de->d_name, cap);
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return -1;
}

static int find_usb_iface_resource(const char *dev_dir, const char *dev_name,
                                   const char *sub, char *out, size_t cap) {
    DIR *d = opendir(dev_dir);
    if (!d) return -1;
    size_t prefix_len = strlen(dev_name);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, dev_name, prefix_len) == 0 && de->d_name[prefix_len] == ':') {
            char ifpath[768];
            int n = snprintf(ifpath, sizeof(ifpath), "%s/%s", dev_dir, de->d_name);
            if (n < 0 || (size_t)n >= sizeof(ifpath)) continue;
            if (find_child_dir(ifpath, sub, out, cap) == 0) {
                closedir(d);
                return 0;
            }
        }
    }
    closedir(d);
    return -1;
}

static int is_valid_tty_name(const char *name) {
    if (!name || strncmp(name, "tty", 3) != 0 || !name[3]) return 0;
    for (const char *p = name; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
            return 0;
    }
    return 1;
}

static size_t list_linux_usb(q_usb_dev_t out[], size_t cap) {
    DIR *d = opendir("/sys/bus/usb/devices");
    if (!d) return 0;
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && count < cap) {
        if (de->d_name[0] == '.' || strchr(de->d_name, ':')) continue;
        char base[384], p[512], vid_s[16], pid_s[16];
        int bn = snprintf(base, sizeof(base), "/sys/bus/usb/devices/%s", de->d_name);
        if (bn < 0 || (size_t)bn >= sizeof(base)) continue;
        snprintf(p, sizeof(p), "%s/idVendor", base);
        if (read_sysfs_line(p, vid_s, sizeof(vid_s)) != 0) continue;
        if (strtoul(vid_s, NULL, 16) != QUADERNO_USB_VID) continue;
        snprintf(p, sizeof(p), "%s/idProduct", base);
        if (read_sysfs_line(p, pid_s, sizeof(pid_s)) != 0) continue;
        unsigned pid = (unsigned)strtoul(pid_s, NULL, 16);
        if (pid != QUADERNO_USB_PID_SERIAL && pid != QUADERNO_USB_PID_ETHERNET) continue;

        q_usb_dev_t *item = &out[count++];
        memset(item, 0, sizeof(*item));
        item->pid = pid;
        item->link = -1;
        snprintf(p, sizeof(p), "%s/serial", base);
        read_sysfs_line(p, item->serial, sizeof(item->serial));

        char tty_name[64] = { 0 };
        if (find_usb_iface_resource(base, de->d_name, "tty", tty_name, sizeof(tty_name)) == 0
            && is_valid_tty_name(tty_name))
            snprintf(item->tty, sizeof(item->tty), "/dev/%s", tty_name);

        if (pid == QUADERNO_USB_PID_ETHERNET) {
            if (find_usb_iface_resource(base, de->d_name, "net", item->iface, sizeof(item->iface)) == 0) {
                char carrier[16] = { 0 };
                snprintf(p, sizeof(p), "/sys/class/net/%s/carrier", item->iface);
                if (read_sysfs_line(p, carrier, sizeof(carrier)) == 0) {
                    if (strcmp(carrier, "1") == 0) item->link = 1;
                    else if (strcmp(carrier, "0") == 0) item->link = 0;
                }
            }
        }
    }
    closedir(d);
    return count;
}

static const char *diagnose_linux_iface(const char *iface) {
    char p[256], line[64];
    snprintf(p, sizeof(p), "/sys/class/net/%s/flags", iface);
    if (read_sysfs_line(p, line, sizeof(line)) == 0) {
        unsigned long flags = strtoul(line, NULL, 16);
        if ((flags & LINUX_IFF_UP) == 0) return "that interface is down";
    }
    snprintf(p, sizeof(p), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", iface);
    if (read_sysfs_line(p, line, sizeof(line)) == 0 && strcmp(line, "1") == 0) {
        return "IPv6 is turned off on that interface";
    }
    FILE *f = fopen("/proc/net/if_inet6", "r");
    if (f) {
        char buf[256];
        int has_ll = 0;
        while (fgets(buf, sizeof(buf), f)) {
            char addr[64], dev[64];
            if (sscanf(buf, "%63s %*s %*s %*s %*s %63s", addr, dev) == 2
                && strcmp(dev, iface) == 0 && strncmp(addr, "fe80", 4) == 0) {
                has_ll = 1;
                break;
            }
        }
        fclose(f);
        if (!has_ll) return "that interface has no IPv6 link-local address";
    }
    return NULL;
}

static const q_os_usb_driver_t kLinuxUsbDriver = {
    "usb-linux",
    "Linux",
    "configure udev rule or add user to dialout",
    1,
    list_linux_usb,
    q_usb_switch_tty_posix,
    diagnose_linux_iface,
    NULL
};

const q_os_usb_driver_t *q_os_usb_driver(void) {
    return &kLinuxUsbDriver;
}
