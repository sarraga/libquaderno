/*
 * usb_linux.c — Linux USB discovery and CDC-ACM -> CDC-ECM mode switching via
 * sysfs (/sys/bus/usb/devices) and POSIX termios (/dev/ttyACM*).
 */

#include "internal.h"

#include <dirent.h>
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

static int switch_tty_ecm(const char *tty_path) {
    int fd = open(tty_path, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) return -1;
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

typedef struct {
    unsigned pid;
    char serial[64];
    char tty[128];
    char iface[64];
} linux_usb_dev_t;

static int scan_linux_usb(const char *serial_hint, linux_usb_dev_t *out) {
    DIR *d = opendir("/sys/bus/usb/devices");
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || strchr(de->d_name, ':')) continue;
        char base[384], p[512], vid_s[16], pid_s[16], ser[64] = { 0 };
        snprintf(base, sizeof(base), "/sys/bus/usb/devices/%s", de->d_name);
        snprintf(p, sizeof(p), "%s/idVendor", base);
        if (read_sysfs_line(p, vid_s, sizeof(vid_s)) != 0) continue;
        if (strtoul(vid_s, NULL, 16) != QUADERNO_USB_VID) continue;
        snprintf(p, sizeof(p), "%s/idProduct", base);
        if (read_sysfs_line(p, pid_s, sizeof(pid_s)) != 0) continue;
        unsigned pid = (unsigned)strtoul(pid_s, NULL, 16);
        if (pid != QUADERNO_USB_PID_SERIAL && pid != QUADERNO_USB_PID_ETHERNET) continue;
        snprintf(p, sizeof(p), "%s/serial", base);
        read_sysfs_line(p, ser, sizeof(ser));
        if (serial_hint && serial_hint[0] && ser[0] && strcmp(ser, serial_hint) != 0) continue;

        memset(out, 0, sizeof(*out));
        out->pid = pid;
        q_strlcpy(out->serial, ser[0] ? ser : (serial_hint ? serial_hint : ""), sizeof(out->serial));
        if (pid == QUADERNO_USB_PID_SERIAL) {
            char tty_name[64] = { 0 };
            if (find_usb_iface_resource(base, de->d_name, "tty", tty_name, sizeof(tty_name)) == 0)
                snprintf(out->tty, sizeof(out->tty), "/dev/%s", tty_name);
        } else {
            find_usb_iface_resource(base, de->d_name, "net", out->iface, sizeof(out->iface));
        }
        closedir(d);
        return 0;
    }
    closedir(d);
    return -1;
}

static int usb_linux_discover(void *ctx, const char *serial_hint,
                              char *addr_out, size_t addr_cap, int timeout_ms,
                              char *err_out, size_t err_cap) {
    (void)ctx;
    linux_usb_dev_t dev;
    if (scan_linux_usb(serial_hint, &dev) != 0) {
        q_strlcpy(err_out, "no QUADERNO found on USB (VID 0x04C5)", err_cap);
        return -1;
    }
    if (!dev.serial[0]) {
        q_strlcpy(err_out, "QUADERNO USB device reported no serial number", err_cap);
        return -1;
    }

    char ip[64];
    if (quaderno_ipv6_from_serial(dev.serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is not numeric", err_cap);
        return -1;
    }

    int elapsed = 0;
    int budget = timeout_ms > 0 ? timeout_ms : 15000;
    int last_switch = -3000;
    while (elapsed < budget) {
        if (scan_linux_usb(dev.serial, &dev) != 0) {
            q_sleep_ms(500);
            elapsed += 500;
            continue;
        }
        if (dev.pid == QUADERNO_USB_PID_SERIAL) {
            if (dev.tty[0] && elapsed - last_switch >= 3000) {
                switch_tty_ecm(dev.tty);
                last_switch = elapsed;
            }
            q_sleep_ms(500);
            elapsed += 500;
            continue;
        }
        if (dev.iface[0]) {
            char scoped[160];
            snprintf(scoped, sizeof(scoped), "%s%%%s", ip, dev.iface);
            if (probe_https(scoped, 1500)) {
                q_strlcpy(addr_out, scoped, addr_cap);
                return 0;
            }
        }
        q_sleep_ms(500);
        elapsed += 500;
    }

    q_strlcpy(err_out, "QUADERNO found on USB but did not answer on port 8443", err_cap);
    return -1;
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
