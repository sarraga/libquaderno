/*
 * usb_win32.c — Windows USB discovery and CDC-ACM -> RNDIS mode switching via
 * SetupAPI, Win32 COM port I/O, and IP Helper (GetAdaptersAddresses).
 *
 * Sends the RNDIS mode-switch frame over the CDC-ACM COM port:
 *   01 00 00 01 00 00 00 01 00 04  (byte 8 = 0x00 -> RNDIS mode)
 */

#include "internal.h"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <devguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t SWITCH_TO_RNDIS[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_RNDIS, 0x04
};

static int switch_com_rndis(const char *com_port) {
    char path[64];
    snprintf(path, sizeof(path), "\\\\.\\%s", com_port);
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DCB dcb;
    memset(&dcb, 0, sizeof(dcb));
    dcb.DCBlength = sizeof(dcb);
    if (GetCommState(h, &dcb)) {
        dcb.BaudRate = CBR_9600;
        dcb.ByteSize = 8;
        dcb.Parity = NOPARITY;
        dcb.StopBits = ONESTOPBIT;
        SetCommState(h, &dcb);
    }
    DWORD written = 0;
    WriteFile(h, SWITCH_TO_RNDIS, sizeof(SWITCH_TO_RNDIS), &written, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
    return written == sizeof(SWITCH_TO_RNDIS) ? 0 : -1;
}

static int find_serial_com_port(const char *serial_hint, char *com_out, size_t com_cap,
                                char *serial_out, size_t ser_cap) {
    HDEVINFO info = SetupDiGetClassDevsA(&GUID_DEVCLASS_PORTS, "USB", NULL, DIGCF_PRESENT);
    if (info == INVALID_HANDLE_VALUE) return -1;
    SP_DEVINFO_DATA data;
    data.cbSize = sizeof(data);
    int found = -1;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(info, i, &data); ++i) {
        char inst[256] = { 0 };
        if (!SetupDiGetDeviceInstanceIdA(info, &data, inst, sizeof(inst), NULL)) continue;
        if (!strstr(inst, "VID_04C5&PID_1656")) continue;
        const char *last_bs = strrchr(inst, '\\');
        const char *ser = last_bs ? last_bs + 1 : "";
        if (serial_hint && serial_hint[0] && ser[0] && _stricmp(ser, serial_hint) != 0) continue;

        HKEY hkey = SetupDiOpenDevRegKey(info, &data, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
        if (hkey != INVALID_HANDLE_VALUE) {
            DWORD sz = (DWORD)com_cap, type = 0;
            if (RegQueryValueExA(hkey, "PortName", NULL, &type, (LPBYTE)com_out, &sz) == ERROR_SUCCESS) {
                q_strlcpy(serial_out, ser[0] ? ser : (serial_hint ? serial_hint : ""), ser_cap);
                found = 0;
            }
            RegCloseKey(hkey);
        }
        if (found == 0) break;
    }
    SetupDiDestroyDeviceInfoList(info);
    return found;
}

static int find_rndis_serial(const char *serial_hint, char *serial_out, size_t ser_cap) {
    HDEVINFO info = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET, "USB", NULL, DIGCF_PRESENT);
    if (info == INVALID_HANDLE_VALUE) return -1;
    SP_DEVINFO_DATA data;
    data.cbSize = sizeof(data);
    int found = -1;
    for (DWORD i = 0; SetupDiEnumDeviceInfo(info, i, &data); ++i) {
        char inst[256] = { 0 };
        if (!SetupDiGetDeviceInstanceIdA(info, &data, inst, sizeof(inst), NULL)) continue;
        if (!strstr(inst, "VID_04C5&PID_1657")) continue;
        const char *last_bs = strrchr(inst, '\\');
        const char *ser = last_bs ? last_bs + 1 : "";
        if (!ser[0]) continue;
        if (serial_hint && serial_hint[0] && _stricmp(ser, serial_hint) != 0) continue;
        q_strlcpy(serial_out, ser, ser_cap);
        found = 0;
        break;
    }
    SetupDiDestroyDeviceInfoList(info);
    return found;
}

static int probe_https_win(const char *addr) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(addr, "8443", &hints, &res) != 0 || !res) return 0;
    int ok = 0;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        SOCKET fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == INVALID_SOCKET) continue;
        DWORD tv = 1500;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, (int)ai->ai_addrlen) == 0) ok = 1;
        closesocket(fd);
        if (ok) break;
    }
    freeaddrinfo(res);
    return ok;
}

static int find_rndis_addr(const char *ip, char *addr_out, size_t addr_cap) {
    ULONG sz = 32768;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(sz);
    if (!addrs) return -1;
    ULONG rc = GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                    NULL, addrs, &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        PIP_ADAPTER_ADDRESSES grown = (PIP_ADAPTER_ADDRESSES)realloc(addrs, sz);
        if (!grown) { free(addrs); return -1; }
        addrs = grown;
        rc = GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  NULL, addrs, &sz);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return -1;
    }
    int found = -1;
    for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        char scoped[128];
        snprintf(scoped, sizeof(scoped), "%s%%%lu", ip, (unsigned long)a->Ipv6IfIndex);
        if (probe_https_win(scoped)) {
            q_strlcpy(addr_out, scoped, addr_cap);
            found = 0;
            break;
        }
    }
    free(addrs);
    return found;
}

static int usb_win32_discover(void *ctx, const char *serial_hint,
                              char *addr_out, size_t addr_cap, int timeout_ms,
                              char *err_out, size_t err_cap) {
    (void)ctx;
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    char com[32] = { 0 }, serial[64] = { 0 };
    if (serial_hint) q_strlcpy(serial, serial_hint, sizeof(serial));
    if (find_serial_com_port(serial_hint, com, sizeof(com), serial, sizeof(serial)) == 0) {
        switch_com_rndis(com);
    } else if (!serial[0]) {
        find_rndis_serial(serial_hint, serial, sizeof(serial));
    }
    if (!serial[0]) {
        q_strlcpy(err_out, "no QUADERNO found on USB (VID 04C5, PID 1656/1657)", err_cap);
        return -1;
    }
    char ip[64];
    if (quaderno_ipv6_from_serial(serial, ip, sizeof(ip)) != 0) {
        q_strlcpy(err_out, "QUADERNO serial is not numeric", err_cap);
        return -1;
    }

    int elapsed = 0, budget = timeout_ms > 0 ? timeout_ms : 15000;
    while (elapsed < budget) {
        if (find_rndis_addr(ip, addr_out, addr_cap) == 0) return 0;
        if (elapsed % 3000 == 0 && find_serial_com_port(serial, com, sizeof(com), serial, sizeof(serial)) == 0)
            switch_com_rndis(com);
        q_sleep_ms(500);
        elapsed += 500;
    }
    q_strlcpy(err_out, "QUADERNO did not answer over RNDIS on port 8443", err_cap);
    return -1;
}

static void usb_win32_destroy(void *ctx) { free(ctx); }

quaderno_discovery_t *quaderno_discovery_usb_new(void) {
    quaderno_discovery_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->name = "usb-win32";
    d->ctx = d;
    d->discover = usb_win32_discover;
    d->destroy = usb_win32_destroy;
    return d;
}
#endif
