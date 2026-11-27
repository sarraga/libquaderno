/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_macos.c — macOS USB discovery & CDC-ACM -> CDC-ECM mode switching via
 * IOKit (IOUSBHostDevice) and POSIX termios (/dev/cu.usbmodem*).
 */

#include "internal.h"

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define LINK_VALID  1
#define LINK_ACTIVE 2

static const uint8_t SWITCH_TO_ECM[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_ECM, 0x04
};

static int cf_prop_str(io_registry_entry_t entry, CFStringRef key, char *out, size_t cap) {
    CFTypeRef ref = IORegistryEntrySearchCFProperty(
        entry, kIOServicePlane, key, kCFAllocatorDefault, kIORegistryIterateRecursively);
    if (!ref) return -1;
    int ok = -1;
    if (CFGetTypeID(ref) == CFStringGetTypeID()) {
        if (CFStringGetCString((CFStringRef)ref, out, (CFIndex)cap, kCFStringEncodingUTF8))
            ok = 0;
    }
    CFRelease(ref);
    return ok;
}

static int cf_prop_int_here(io_registry_entry_t entry, CFStringRef key, int *out) {
    CFTypeRef ref = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!ref) return -1;
    int ok = -1;
    if (CFGetTypeID(ref) == CFNumberGetTypeID()) {
        if (CFNumberGetValue((CFNumberRef)ref, kCFNumberIntType, out)) ok = 0;
    }
    CFRelease(ref);
    return ok;
}

static int cf_prop_int_rec(io_registry_entry_t entry, CFStringRef key, int *out) {
    CFTypeRef ref = IORegistryEntrySearchCFProperty(
        entry, kIOServicePlane, key, kCFAllocatorDefault, kIORegistryIterateRecursively);
    if (!ref) return -1;
    int ok = -1;
    if (CFGetTypeID(ref) == CFNumberGetTypeID()) {
        if (CFNumberGetValue((CFNumberRef)ref, kCFNumberIntType, out)) ok = 0;
    }
    CFRelease(ref);
    return ok;
}

typedef struct {
    int  pid;
    char serial[64];
    char tty[128];
    char iface[64];
    int  link; /* -1 unknown, 0 down, 1 up */
} mac_usb_dev_t;

static size_t list_mac_usb(mac_usb_dev_t out[], size_t cap) {
    CFMutableDictionaryRef match = IOServiceMatching("IOUSBHostDevice");
    if (!match) return 0;
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(0, match, &iter) != KERN_SUCCESS)
        return 0;

    size_t count = 0;
    io_registry_entry_t entry;
    while ((entry = IOIteratorNext(iter)) != 0 && count < cap) {
        int vid = 0, pid = 0;
        if (cf_prop_int_here(entry, CFSTR("idVendor"), &vid) == 0 && vid == (int)QUADERNO_USB_VID
            && cf_prop_int_here(entry, CFSTR("idProduct"), &pid) == 0
            && (pid == (int)QUADERNO_USB_PID_SERIAL || pid == (int)QUADERNO_USB_PID_ETHERNET)) {
            mac_usb_dev_t *d = &out[count++];
            memset(d, 0, sizeof(*d));
            d->pid = pid;
            d->link = -1;
            cf_prop_str(entry, CFSTR("USB Serial Number"), d->serial, sizeof(d->serial));
            cf_prop_str(entry, CFSTR("IOCalloutDevice"), d->tty, sizeof(d->tty));
            if (pid == (int)QUADERNO_USB_PID_ETHERNET) {
                cf_prop_str(entry, CFSTR("BSD Name"), d->iface, sizeof(d->iface));
                int status = 0;
                if (cf_prop_int_rec(entry, CFSTR("IOLinkStatus"), &status) == 0
                    && (status & LINK_VALID)) {
                    d->link = (status & LINK_ACTIVE) ? 1 : 0;
                }
            }
        }
        IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
    return count;
}

static int choose_mac_usb(const mac_usb_dev_t devs[], size_t count, const char *serial_hint,
                          mac_usb_dev_t *chosen, char *err_out, size_t err_cap) {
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

/* Returns 0 on success, -2 on permission error, -1 on transient I/O error */
static int switch_tty_ecm(const char *tty_path) {
    int fd = open(tty_path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return (errno == EACCES || errno == EPERM) ? -2 : -1;
    struct termios t;
    if (tcgetattr(fd, &t) == 0) {
        t.c_iflag = 0; t.c_oflag = 0; t.c_lflag = 0;
        t.c_cflag = CS8 | CREAD | CLOCAL;
        cfsetispeed(&t, B9600); cfsetospeed(&t, B9600);
        tcsetattr(fd, TCSANOW, &t);
    }
    ssize_t w = write(fd, SWITCH_TO_ECM, sizeof(SWITCH_TO_ECM));
    tcdrain(fd);
    close(fd);
    return w == (ssize_t)sizeof(SWITCH_TO_ECM) ? 0 : -1;
}

static int find_by_serial(const mac_usb_dev_t devs[], size_t n, const char *serial,
                          mac_usb_dev_t *out) {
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

static int wait_mac_serial_exit(const char *serial, int budget_ms,
                                char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int64_t next_send = 0;
    while (1) {
        mac_usb_dev_t devs[8], cur;
        size_t count = list_mac_usb(devs, 8);
        int present = (find_by_serial(devs, count, serial, &cur) == 0);
        if (!present || cur.pid != (int)QUADERNO_USB_PID_SERIAL) return 0;

        int64_t now = q_now_ms();
        if (now >= deadline) {
            q_strlcpy(err_out,
                      "the QUADERNO stayed in USB serial mode (in standby?): wake or replug it",
                      err_cap);
            return QUADERNO_ERR_SERIAL_MODE;
        }
        if (cur.tty[0] && now >= next_send) {
            if (switch_tty_ecm(cur.tty) == -2) {
                if (err_out && err_cap > 0)
                    snprintf(err_out, err_cap, "no permission to open %s", cur.tty);
                return QUADERNO_ERR_UNREACHABLE;
            }
            next_send = now + Q_USB_SWITCH_RESEND_MS;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

static int format_mac_unreachable(const mac_usb_dev_t *cur, const char *ip,
                                  char *err_out, size_t err_cap) {
    if (cur->pid == (int)QUADERNO_USB_PID_SERIAL) {
        q_strlcpy(err_out,
                  "the QUADERNO went back to USB serial mode: unplug and replug it",
                  err_cap);
        return QUADERNO_ERR_SERIAL_MODE;
    }
    if (!cur->iface[0]) {
        q_strlcpy(err_out,
                  "QUADERNO is in USB network mode, but macOS lists no interface for it",
                  err_cap);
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

static int wait_mac_network_ready(const char *serial, const char *ip, int switched,
                                  int budget_ms, char *addr_out, size_t addr_cap,
                                  char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int seen = !switched;
    while (1) {
        mac_usb_dev_t devs[8], cur;
        size_t count = list_mac_usb(devs, 8);
        if (find_by_serial(devs, count, serial, &cur) == 0) {
            seen = 1;
            if (cur.pid == (int)QUADERNO_USB_PID_ETHERNET && cur.iface[0]) {
                char scoped[160];
                snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur.iface);
                if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
                    q_strlcpy(addr_out, scoped, addr_cap);
                    return 0;
                }
            }
            if (q_now_ms() >= deadline)
                return format_mac_unreachable(&cur, ip, err_out, err_cap);
        } else if (seen || q_now_ms() >= deadline) {
            q_strlcpy(err_out, "the QUADERNO was disconnected from USB", err_cap);
            return QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

/**
 * macOS USB discovery & mode-switch state machine (IOKit + POSIX termios):
 *
 *   list_mac_usb() -> choose_mac_usb(serial_hint) -> quaderno_ipv6_from_serial()
 *         |
 *         +-- PID 0x1656 (CDC-ACM serial):
 *         |     wait_mac_serial_exit(): send SWITCH_TO_ECM every 3 s
 *         |       - EACCES/EPERM -> QUADERNO_ERR_UNREACHABLE
 *         |       - timeout      -> QUADERNO_ERR_SERIAL_MODE
 *         |       - PID leaves 0x1656 (re-enumeration gap)
 *         v
 *   wait_mac_network_ready():
 *         poll IOKit for PID 0x1657 + BSD iface -> TCP probe fe80::...%iface:8443
 *           - probe succeeds  -> return 0 (writes scoped IPv6 into addr_out)
 *           - disconnected    -> QUADERNO_ERR_DEVICE_NOT_FOUND
 *           - timeout         -> format_mac_unreachable() (SERIAL_MODE or UNREACHABLE)
 */
static int usb_macos_discover(void *ctx, const char *serial_hint,
                              char *addr_out, size_t addr_cap, int timeout_ms,
                              char *err_out, size_t err_cap) {
    (void)ctx;
    mac_usb_dev_t devs[8], dev;
    size_t count = list_mac_usb(devs, 8);
    int rc = choose_mac_usb(devs, count, serial_hint, &dev, err_out, err_cap);
    if (rc != 0) return rc;

    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is missing or non-numeric", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }

    int switched = (dev.pid == (int)QUADERNO_USB_PID_SERIAL);
    int switch_budget = timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    if (switched) {
        rc = wait_mac_serial_exit(dev.serial, switch_budget, err_out, err_cap);
        if (rc != 0) return rc;
    }

    int answer_budget = q_usb_answer_budget_ms(switched, timeout_ms);
    return wait_mac_network_ready(dev.serial, ip, switched, answer_budget,
                                  addr_out, addr_cap, err_out, err_cap);
}

static void usb_macos_destroy(void *ctx) { free(ctx); }

quaderno_discovery_t *quaderno_discovery_usb_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->name = "usb-macos";
    d->ctx = d;
    d->discover = usb_macos_discover;
    d->destroy = usb_macos_destroy;
    return d;
}
#endif
