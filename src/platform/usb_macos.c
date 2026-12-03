/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_macos.c — macOS IOKit USB enumeration driver for usb_common.c.
 */

#include "usb_internal.h"

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <string.h>

#define LINK_VALID  1
#define LINK_ACTIVE 2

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

static size_t list_mac_usb(q_usb_dev_t out[], size_t cap) {
    CFMutableDictionaryRef match = IOServiceMatching("IOUSBHostDevice");
    if (!match) return 0;
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(0, match, &iter) != KERN_SUCCESS)
        return 0;

    size_t count = 0;
    io_registry_entry_t entry;
    while (count < cap && (entry = IOIteratorNext(iter)) != 0) {
        int vid = 0, pid = 0;
        if (cf_prop_int_here(entry, CFSTR("idVendor"), &vid) == 0
            && (unsigned)vid == QUADERNO_USB_VID
            && cf_prop_int_here(entry, CFSTR("idProduct"), &pid) == 0
            && ((unsigned)pid == QUADERNO_USB_PID_SERIAL
                || (unsigned)pid == QUADERNO_USB_PID_ETHERNET)) {
            q_usb_dev_t *d = &out[count++];
            memset(d, 0, sizeof(*d));
            d->pid = (unsigned)pid;
            d->link = -1;
            cf_prop_str(entry, CFSTR("USB Serial Number"), d->serial, sizeof(d->serial));
            cf_prop_str(entry, CFSTR("IOCalloutDevice"), d->tty, sizeof(d->tty));
            if (d->pid == QUADERNO_USB_PID_ETHERNET) {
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

static const q_os_usb_driver_t kMacOsUsbDriver = {
    "usb-macos",
    "macOS",
    NULL,
    1,
    list_mac_usb,
    q_usb_switch_tty_posix,
    NULL,
    NULL
};

const q_os_usb_driver_t *q_os_usb_driver(void) {
    return &kMacOsUsbDriver;
}
#endif
