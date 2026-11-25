/*
 * usb_macos.c — macOS USB discovery & CDC-ACM -> CDC-ECM mode switching via
 * IOKit (IOUSBHostDevice) and POSIX termios (/dev/cu.usbmodem*).
 */

#include "internal.h"

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <termios.h>
#include <unistd.h>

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

static int cf_prop_int(io_registry_entry_t entry, CFStringRef key, int *out) {
    CFTypeRef ref = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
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
} mac_usb_dev_t;

static int scan_mac_usb(const char *serial_hint, mac_usb_dev_t *out) {
    CFMutableDictionaryRef match = IOServiceMatching("IOUSBHostDevice");
    if (!match) return -1;
    io_iterator_t iter = 0;
    /* mach_port_t 0 is equivalent to both kIOMasterPortDefault and kIOMainPortDefault. */
    if (IOServiceGetMatchingServices(0, match, &iter) != KERN_SUCCESS)
        return -1;
    io_registry_entry_t entry;
    int found = -1;
    while ((entry = IOIteratorNext(iter)) != 0) {
        int vid = 0, pid = 0;
        if (cf_prop_int(entry, CFSTR("idVendor"), &vid) == 0 && vid == (int)QUADERNO_USB_VID
            && cf_prop_int(entry, CFSTR("idProduct"), &pid) == 0
            && (pid == (int)QUADERNO_USB_PID_SERIAL || pid == (int)QUADERNO_USB_PID_ETHERNET)) {
            char ser[64] = { 0 };
            cf_prop_str(entry, CFSTR("USB Serial Number"), ser, sizeof(ser));
            if (!serial_hint || !serial_hint[0] || !ser[0] || strcmp(ser, serial_hint) == 0) {
                memset(out, 0, sizeof(*out));
                out->pid = pid;
                q_strlcpy(out->serial, ser[0] ? ser : (serial_hint ? serial_hint : ""), sizeof(out->serial));
                if (pid == (int)QUADERNO_USB_PID_SERIAL)
                    cf_prop_str(entry, CFSTR("IOCalloutDevice"), out->tty, sizeof(out->tty));
                else
                    cf_prop_str(entry, CFSTR("BSD Name"), out->iface, sizeof(out->iface));
                found = 0;
                IOObjectRelease(entry);
                break;
            }
        }
        IOObjectRelease(entry);
    }
    IOObjectRelease(iter);
    return found;
}

static int switch_tty_ecm(const char *tty_path) {
    int fd = open(tty_path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return -1;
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

static int probe_https(const char *addr, int timeout_ms) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(addr, "8443", &hints, &res) != 0 || !res) return 0;
    int ok = 0;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) ok = 1;
        close(fd);
        if (ok) break;
    }
    freeaddrinfo(res);
    return ok;
}

static int usb_macos_discover(void *ctx, const char *serial_hint,
                              char *addr_out, size_t addr_cap, int timeout_ms,
                              char *err_out, size_t err_cap) {
    (void)ctx;
    mac_usb_dev_t dev;
    if (scan_mac_usb(serial_hint, &dev) != 0) {
        q_strlcpy(err_out, "no QUADERNO found on USB (IOKit)", err_cap);
        return -1;
    }
    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is missing or non-numeric", err_cap);
        return -1;
    }
    int elapsed = 0, budget = timeout_ms > 0 ? timeout_ms : 15000, last_switch = -3000;
    while (elapsed < budget) {
        if (scan_mac_usb(dev.serial, &dev) != 0) {
            q_sleep_ms(500); elapsed += 500; continue;
        }
        if (dev.pid == (int)QUADERNO_USB_PID_SERIAL) {
            if (dev.tty[0] && elapsed - last_switch >= 3000) {
                switch_tty_ecm(dev.tty);
                last_switch = elapsed;
            }
            q_sleep_ms(500); elapsed += 500; continue;
        }
        if (dev.iface[0]) {
            char scoped[160];
            snprintf(scoped, sizeof(scoped), "%s%%%s", ip, dev.iface);
            if (probe_https(scoped, 1500)) {
                q_strlcpy(addr_out, scoped, addr_cap);
                return 0;
            }
        }
        q_sleep_ms(500); elapsed += 500;
    }
    q_strlcpy(err_out, "QUADERNO on USB did not answer on port 8443", err_cap);
    return -1;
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
