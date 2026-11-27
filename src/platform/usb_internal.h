/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_internal.h — Narrow OS-driver interface hiding platform-specific USB
 * enumeration behind the shared USB discovery state machine in usb_common.c.
 */

#ifndef QUADERNO_USB_INTERNAL_H
#define QUADERNO_USB_INTERNAL_H

#include "internal.h"

typedef struct q_usb_dev {
    unsigned pid;       /* QUADERNO_USB_PID_SERIAL or QUADERNO_USB_PID_ETHERNET */
    char     serial[64];
    char     tty[128];  /* /dev/cu.usbmodem*, /dev/ttyACM*, /dev/cuaU*, or COMx */
    char     iface[64]; /* en8, usb0, ue0, cdce0, or "" */
    int      link;      /* -1 unknown, 0 down, 1 up */
} q_usb_dev_t;

typedef struct q_os_usb_driver {
    const char *name;      /* Backend name (e.g. "usb-macos", "usb-linux"). */
    const char *os_label;  /* Human-readable OS name for diagnostics. */
    const char *perm_hint; /* Optional hint on EACCES opening serial port. */
    int         supported; /* 1 if native USB discovery is supported on this OS. */

    /* Enumerate attached QUADERNO USB devices (VID 0x04C5, PID 0x1656 / 0x1657). */
    size_t (*list)(q_usb_dev_t out[], size_t cap);

    /* Send CDC-ACM -> CDC-ECM/RNDIS mode-switch frame. Returns 0 ok, -2 EACCES, -1 transient. */
    int (*switch_mode)(const char *tty_path);

    /* Optional OS-specific interface diagnostic when TCP probe fails (returns static msg or NULL). */
    const char *(*diagnose_iface)(const char *iface);

    /* Optional fallback probe (e.g. Win32 IP Helper RNDIS lookup, or OpenBSD non-wheel cdce*). */
    int (*probe_fallback)(const char *serial_hint, const char *ip,
                          char *addr_out, size_t addr_cap);
} q_os_usb_driver_t;

const q_os_usb_driver_t *q_os_usb_driver(void);

#if !defined(_WIN32)
int q_usb_switch_tty_posix(const char *tty_path);
#endif

#endif /* QUADERNO_USB_INTERNAL_H */
