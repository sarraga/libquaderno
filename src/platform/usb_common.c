/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_common.c — Platform-independent USB discovery & CDC-ACM -> CDC-ECM/RNDIS
 * mode-switching state machine, delegating ONLY OS enumeration and serial I/O
 * to the narrow q_os_usb_driver_t contract.
 */

#include "usb_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#  include <errno.h>
#  include <fcntl.h>
#  include <termios.h>
#  include <unistd.h>

static const uint8_t Q_SWITCH_TO_ECM[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_ECM, 0x04
};

int q_usb_switch_tty_posix(const char *tty_path) {
    int flags = O_RDWR | O_NOCTTY | O_NONBLOCK;
#  ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#  endif
    int fd = open(tty_path, flags);
    if (fd < 0) return (errno == EACCES || errno == EPERM) ? -2 : -1;
    if (!isatty(fd)) {
        close(fd);
        return -1;
    }
    struct termios t;
    if (tcgetattr(fd, &t) == 0) {
        t.c_iflag = 0;
        t.c_oflag = 0;
        t.c_lflag = 0;
        t.c_cflag = CS8 | CREAD | CLOCAL;
        cfsetispeed(&t, B9600);
        cfsetospeed(&t, B9600);
        tcsetattr(fd, TCSANOW, &t);
    }
    ssize_t w = write(fd, Q_SWITCH_TO_ECM, sizeof(Q_SWITCH_TO_ECM));
    tcdrain(fd);
    close(fd);
    return w == (ssize_t)sizeof(Q_SWITCH_TO_ECM) ? 0 : -1;
}
#endif

static quaderno_err_t choose_usb_dev(const q_usb_dev_t devs[], size_t count,
                                     const char *serial_hint, q_usb_dev_t *chosen,
                                     char *err_out, size_t err_cap) {
    if (count == 0) {
        q_strlcpy(err_out, "no QUADERNO on USB: plug it in with a data cable and wake it", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (serial_hint && serial_hint[0]) {
        for (size_t i = 0; i < count; ++i) {
            if (devs[i].serial[0] && strcmp(devs[i].serial, serial_hint) == 0) {
                *chosen = devs[i];
                return QUADERNO_OK;
            }
        }
        if (count == 1 && !devs[0].serial[0]) {
            *chosen = devs[0];
            q_strlcpy(chosen->serial, serial_hint, sizeof(chosen->serial));
            return QUADERNO_OK;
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
    return QUADERNO_OK;
}

static int find_by_serial(const q_usb_dev_t devs[], size_t n, const char *serial,
                          q_usb_dev_t *out) {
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

static quaderno_err_t wait_serial_exit(const q_os_usb_driver_t *drv, const char *serial,
                                       int budget_ms, char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int64_t next_send = 0;
    while (1) {
        q_usb_dev_t devs[8], cur;
        size_t count = drv->list(devs, 8);
        int present = (find_by_serial(devs, count, serial, &cur) == 0);
        if (!present || cur.pid != QUADERNO_USB_PID_SERIAL) return QUADERNO_OK;

        int64_t now = q_now_ms();
        if (now >= deadline) {
            q_strlcpy(err_out,
                      "the QUADERNO stayed in USB serial mode (in standby?): wake or replug it",
                      err_cap);
            return QUADERNO_ERR_SERIAL_MODE;
        }
        if (cur.tty[0] && drv->switch_mode && now >= next_send) {
            if (drv->switch_mode(cur.tty) == -2) {
                if (err_out && err_cap > 0) {
                    if (drv->perm_hint && drv->perm_hint[0])
                        snprintf(err_out, err_cap, "no permission to open %s: %s",
                                 cur.tty, drv->perm_hint);
                    else
                        snprintf(err_out, err_cap, "no permission to open %s", cur.tty);
                }
                return QUADERNO_ERR_UNREACHABLE;
            }
            next_send = now + Q_USB_SWITCH_RESEND_MS;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

static quaderno_err_t format_unreachable(const q_os_usb_driver_t *drv, const q_usb_dev_t *cur,
                                         const char *ip, char *err_out, size_t err_cap) {
    if (cur->pid == QUADERNO_USB_PID_SERIAL) {
        q_strlcpy(err_out,
                  "the QUADERNO went back to USB serial mode: unplug and replug it",
                  err_cap);
        return QUADERNO_ERR_SERIAL_MODE;
    }
    if (!cur->iface[0]) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "QUADERNO is in USB network mode, but %s lists no interface for it",
                     drv->os_label ? drv->os_label : "the OS");
        }
        return QUADERNO_ERR_UNREACHABLE;
    }
    const char *problem = drv->diagnose_iface ? drv->diagnose_iface(cur->iface) : NULL;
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

static quaderno_err_t wait_network_ready(const q_os_usb_driver_t *drv, const char *serial,
                                         const char *ip, int switched, int budget_ms,
                                         char *addr_out, size_t addr_cap,
                                         char *err_out, size_t err_cap) {
    int64_t deadline = q_now_ms() + budget_ms;
    int seen = !switched;
    while (1) {
        q_usb_dev_t devs[8], cur;
        size_t count = drv->list(devs, 8);
        if (find_by_serial(devs, count, serial, &cur) == 0) {
            seen = 1;
            if (cur.pid == QUADERNO_USB_PID_ETHERNET) {
                if (cur.iface[0]) {
                    char scoped[160];
                    snprintf(scoped, sizeof(scoped), "%s%%%s", ip, cur.iface);
                    if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS))
                        return q_copy_cstr(scoped, addr_out, addr_cap);
                } else if (drv->probe_fallback
                           && drv->probe_fallback(serial, ip, addr_out, addr_cap) == 0) {
                    return QUADERNO_OK;
                }
            }
            if (q_now_ms() >= deadline)
                return format_unreachable(drv, &cur, ip, err_out, err_cap);
        } else if (seen || q_now_ms() >= deadline) {
            q_strlcpy(err_out, "the QUADERNO was disconnected from USB", err_cap);
            return QUADERNO_ERR_DEVICE_NOT_FOUND;
        }
        q_sleep_ms(Q_USB_POLL_INTERVAL_MS);
    }
}

static quaderno_err_t usb_common_discover(void *ctx, const char *serial_hint,
                                          char *addr_out, size_t addr_cap, int timeout_ms,
                                          char *err_out, size_t err_cap) {
    (void)ctx;
    const q_os_usb_driver_t *drv = q_os_usb_driver();
    if (!drv || !drv->supported || !drv->list) {
        q_strlcpy(err_out, "USB auto-discovery is not implemented on this OS; use --wifi or --addr",
                  err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }

    q_usb_dev_t devs[8], dev;
    size_t count = drv->list(devs, 8);
    if (count == 0 && drv->probe_fallback && serial_hint && serial_hint[0]) {
        char ip[64];
        if (quaderno_ipv6_from_serial(serial_hint, ip, sizeof(ip)) == QUADERNO_OK
            && drv->probe_fallback(serial_hint, ip, addr_out, addr_cap) == 0) {
            return QUADERNO_OK;
        }
    }

    quaderno_err_t rc = choose_usb_dev(devs, count, serial_hint, &dev, err_out, err_cap);
    if (rc != QUADERNO_OK) return rc;

    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != QUADERNO_OK) {
        q_strlcpy(err_out, "QUADERNO serial is missing or non-numeric", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }

    int switched = (dev.pid == QUADERNO_USB_PID_SERIAL);
    int switch_budget = timeout_ms > 0 ? timeout_ms : Q_USB_SWITCH_TIMEOUT_MS;
    if (switched) {
        rc = wait_serial_exit(drv, dev.serial, switch_budget, err_out, err_cap);
        if (rc != QUADERNO_OK) return rc;
    }

    int answer_budget = q_usb_answer_budget_ms(switched, timeout_ms);
    return wait_network_ready(drv, dev.serial, ip, switched, answer_budget,
                              addr_out, addr_cap, err_out, err_cap);
}

static void usb_common_destroy(void *ctx) { free(ctx); }

quaderno_discovery_t *quaderno_discovery_usb_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    const q_os_usb_driver_t *drv = q_os_usb_driver();
    d->name = (drv && drv->name) ? drv->name : "usb";
    d->ctx = d;
    d->discover = usb_common_discover;
    d->destroy = usb_common_destroy;
    return d;
}
