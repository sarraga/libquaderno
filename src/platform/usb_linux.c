/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_linux.c — Linux USB discovery and CDC-ACM -> CDC-ECM mode switching via
 * sysfs (/sys/bus/usb/devices) and POSIX termios (/dev/ttyACM*).
 */

#include "internal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define LINUX_IFF_UP 0x1u

static const uint8_t SWITCH_TO_ECM[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_ECM, 0x04
};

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
            char ifpath[512];
            snprintf(ifpath, sizeof(ifpath), "%s/%s", dev_dir, de->d_name);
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

/* Returns 0 on success, -2 on permission error (EACCES/EPERM), -1 on transient error */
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

typedef struct {
    unsigned pid;
    char serial[64];
    char tty[128];
    char iface[64];
    int  link; /* -1 unknown, 0 down, 1 up */
} linux_usb_dev_t;

static size_t list_linux_usb(linux_usb_dev_t out[], size_t cap) {
    DIR *d = opendir("/sys/bus/usb/devices");
    if (!d) return 0;
    size_t count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && count < cap) {
        if (de->d_name[0] == '.' || strchr(de->d_name, ':')) continue;
        char base[384], p[512], vid_s[16], pid_s[16];
        snprintf(base, sizeof(base), "/sys/bus/usb/devices/%s", de->d_name);
        snprintf(p, sizeof(p), "%s/idVendor", base);
        if (read_sysfs_line(p, vid_s, sizeof(vid_s)) != 0) continue;
        if (strtoul(vid_s, NULL, 16) != QUADERNO_USB_VID) continue;
        snprintf(p, sizeof(p), "%s/idProduct", base);
        if (read_sysfs_line(p, pid_s, sizeof(pid_s)) != 0) continue;
        unsigned pid = (unsigned)strtoul(pid_s, NULL, 16);
        if (pid != QUADERNO_USB_PID_SERIAL && pid != QUADERNO_USB_PID_ETHERNET) continue;

        linux_usb_dev_t *item = &out[count++];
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

static int choose_linux_usb(const linux_usb_dev_t devs[], size_t count, const char *serial_hint,
                            linux_usb_dev_t *chosen, char *err_out, size_t err_cap) {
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
                     "the QUADERNO on USB (serial %s) isn't the one these credentials were "
                     "paired with (%s)",
                     devs[0].serial[0] ? devs[0].serial : "unknown", serial_hint);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (count > 1) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "%zu QUADERNOs on USB: connect only the one to use or pass serial_hint",
                     count);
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

static int find_linux_by_serial(const linux_usb_dev_t devs[], size_t n, const char *serial,
                                linux_usb_dev_t *out) {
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

static int wait_linux_serial_exit(const char *serial, int budget_ms,
                                  char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int64_t next_send = 0;
    while (1) {
        linux_usb_dev_t devs[8], cur;
        size_t count = list_linux_usb(devs, 8);
        int present = (find_linux_by_serial(devs, count, serial, &cur) == 0);
        if (!present || cur.pid != QUADERNO_USB_PID_SERIAL) return 0;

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
                             "no permission to open %s: configure udev rule or add user to dialout",
                             cur.tty);
                }
                return QUADERNO_ERR_UNREACHABLE;
            }
            next_send = now + Q_USB_SWITCH_RESEND_MS;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

static int format_linux_unreachable(const linux_usb_dev_t *cur, const char *ip,
                                    char *err_out, size_t err_cap) {
    if (cur->pid == QUADERNO_USB_PID_SERIAL) {
        q_strlcpy(err_out,
                  "the QUADERNO went back to USB serial mode: unplug and replug it",
                  err_cap);
        return QUADERNO_ERR_SERIAL_MODE;
    }
    if (!cur->iface[0]) {
        q_strlcpy(err_out,
                  "QUADERNO is in USB network mode, but Linux lists no interface for it",
                  err_cap);
        return QUADERNO_ERR_UNREACHABLE;
    }
    const char *problem = diagnose_linux_iface(cur->iface);
    if (problem) {
        if (err_out && err_cap > 0)
            snprintf(err_out, err_cap, "QUADERNO is on %s, but %s", cur->iface, problem);
    } else if (cur->link == 0) {
        if (err_out && err_cap > 0)
            snprintf(err_out, err_cap,
                     "QUADERNO USB network link (%s) is down: wake or replug it", cur->iface);
    } else if (err_out && err_cap > 0) {
        snprintf(err_out, err_cap,
                 "QUADERNO on %s did not answer at %s:8443: wake or unlock it", cur->iface, ip);
    }
    return QUADERNO_ERR_UNREACHABLE;
}

static int wait_linux_network_ready(const char *serial, const char *ip, int switched,
                                    int budget_ms, char *addr_out, size_t addr_cap,
                                    char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int seen = !switched;
    while (1) {
        linux_usb_dev_t devs[8], cur;
        size_t count = list_linux_usb(devs, 8);
        if (find_linux_by_serial(devs, count, serial, &cur) == 0) {
            seen = 1;
            if (cur.pid == QUADERNO_USB_PID_ETHERNET && cur.iface[0]) {
                char scoped[160];
                snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur.iface);
                if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
                    q_strlcpy(addr_out, scoped, addr_cap);
                    return 0;
                }
            }
            if (q_now_ms() >= deadline)
                return format_linux_unreachable(&cur, ip, err_out, err_cap);
        } else if (seen || q_now_ms() >= deadline) {
            q_strlcpy(err_out, "the QUADERNO was disconnected from USB", err_cap);
            return QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

/**
 * Linux USB discovery & mode-switch state machine (sysfs + POSIX termios):
 *
 *   list_linux_usb() -> choose_linux_usb(serial_hint) -> quaderno_ipv6_from_serial()
 *         |
 *         +-- PID 0x1656 (CDC-ACM serial):
 *         |     wait_linux_serial_exit(): send SWITCH_TO_ECM every 3 s
 *         |       - EACCES/EPERM -> QUADERNO_ERR_UNREACHABLE (dialout/udev hint)
 *         |       - timeout      -> QUADERNO_ERR_SERIAL_MODE
 *         |       - PID leaves 0x1656 (~1-2 s sysfs re-enumeration gap)
 *         v
 *   wait_linux_network_ready():
 *         poll sysfs for PID 0x1657 + net iface -> TCP probe fe80::...%iface:8443
 *           - probe succeeds  -> return 0 (writes scoped IPv6 into addr_out)
 *           - disconnected    -> QUADERNO_ERR_DEVICE_NOT_FOUND
 *           - timeout         -> format_linux_unreachable() (with /sys + /proc IPv6 diagnosis)
 */
static int usb_linux_discover(void *ctx, const char *serial_hint,
                              char *addr_out, size_t addr_cap, int timeout_ms,
                              char *err_out, size_t err_cap) {
    (void)ctx;
    linux_usb_dev_t devs[8], dev;
    size_t count = list_linux_usb(devs, 8);
    int rc = choose_linux_usb(devs, count, serial_hint, &dev, err_out, err_cap);
    if (rc != 0) return rc;

    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is not numeric", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }

    int switched = (dev.pid == QUADERNO_USB_PID_SERIAL);
    int switch_budget = timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    if (switched) {
        rc = wait_linux_serial_exit(dev.serial, switch_budget, err_out, err_cap);
        if (rc != 0) return rc;
    }

    int answer_budget = q_usb_answer_budget_ms(switched, timeout_ms);
    return wait_linux_network_ready(dev.serial, ip, switched, answer_budget,
                                    addr_out, addr_cap, err_out, err_cap);
}

static void usb_linux_destroy(void *ctx) { free(ctx); }

quaderno_discovery_t *quaderno_discovery_usb_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->name = "usb-linux";
    d->ctx = d;
    d->discover = usb_linux_discover;
    d->destroy = usb_linux_destroy;
    return d;
}
