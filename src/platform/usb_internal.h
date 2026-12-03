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

    /**
     * Enumerate attached QUADERNO USB devices (VID 0x04C5, PID 0x1656 / 0x1657).
     *
     * @param[out] out Destination array of discovered USB device descriptors.
     * @param      cap Maximum number of entries writable into out.
     * @return Number of attached QUADERNO USB devices written to out.
     */
    size_t (*list)(q_usb_dev_t out[], size_t cap);

    /**
     * Send the CDC-ACM -> CDC-ECM/RNDIS mode-switch frame over a serial port.
     *
     * @param tty_path Platform serial device path (e.g. "/dev/cu.usbmodem*", "COM3").
     * @return 0 on success, -2 on permission denied (EACCES), or -1 on transient I/O error.
     */
    int (*switch_mode)(const char *tty_path);

    /**
     * Return an optional OS-specific diagnostic hint when a USB TCP probe fails.
     *
     * @param iface Network interface name (e.g. "en8", "usb0").
     * @return Static diagnostic string, or NULL if no specific hint applies.
     */
    const char *(*diagnose_iface)(const char *iface);

    /**
     * Optional platform fallback probe (e.g. Win32 RNDIS lookup or OpenBSD cdce* fallback).
     *
     * @param      serial_hint Optional device serial filter (may be NULL).
     * @param      ip          Derived USB IPv6 link-local address without scope.
     * @param[out] addr_out    Destination buffer receiving the scoped/connectable address.
     * @param      addr_cap    Capacity of addr_out in bytes.
     * @return QUADERNO_OK, QUADERNO_ERR_BUFFER_TOO_SMALL, or QUADERNO_ERR_UNREACHABLE.
     */
    quaderno_err_t (*probe_fallback)(const char *serial_hint, const char *ip,
                                     char *addr_out, size_t addr_cap);
} q_os_usb_driver_t;

/**
 * Return the compile-time OS-specific USB enumeration and mode-switch driver vtable.
 *
 * @return Non-NULL pointer to the immutable platform q_os_usb_driver_t descriptor.
 */
const q_os_usb_driver_t *q_os_usb_driver(void);

#if !defined(_WIN32)
/**
 * Send the QUADERNO CDC-ACM -> ECM mode-switch command sequence over a POSIX TTY device.
 *
 * @param tty_path Path to the serial TTY device (e.g. "/dev/cu.usbmodem*").
 * @return 0 on success, -2 on EACCES, or -1 on open/termios/write failure.
 */
int q_usb_switch_tty_posix(const char *tty_path);
#endif

#endif /* QUADERNO_USB_INTERNAL_H */
