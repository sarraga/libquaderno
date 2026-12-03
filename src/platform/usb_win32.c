/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * usb_win32.c — Windows SetupAPI + COM RNDIS + IP Helper USB driver for usb_common.c.
 */

#include "usb_internal.h"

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

static const uint8_t Q_SWITCH_TO_RNDIS[10] = {
    0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, QUADERNO_USB_MODE_RNDIS, 0x04
};

static int switch_com_rndis(const char *com_port) {
    char path[64];
    snprintf(path, sizeof(path), "\\\\.\\%s", com_port);
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_ACCESS_DENIED ? -2 : -1;
    }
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
    WriteFile(h, Q_SWITCH_TO_RNDIS, sizeof(Q_SWITCH_TO_RNDIS), &written, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
    return written == sizeof(Q_SWITCH_TO_RNDIS) ? 0 : -1;
}

static size_t list_win32_usb(q_usb_dev_t out[], size_t cap) {
    q_ensure_winsock();
    size_t count = 0;

    /* 1. CDC-ACM serial COM ports (PID 1656) */
    HDEVINFO info = SetupDiGetClassDevsA(&GUID_DEVCLASS_PORTS, "USB", NULL, DIGCF_PRESENT);
    if (info != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA data;
        data.cbSize = sizeof(data);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(info, i, &data) && count < cap; ++i) {
            char inst[256] = { 0 };
            if (!SetupDiGetDeviceInstanceIdA(info, &data, inst, sizeof(inst), NULL)) continue;
            if (!strstr(inst, "VID_04C5&PID_1656")) continue;
            const char *last_bs = strrchr(inst, '\\');
            const char *ser = last_bs ? last_bs + 1 : "";

            q_usb_dev_t *it = &out[count++];
            memset(it, 0, sizeof(*it));
            it->pid = QUADERNO_USB_PID_SERIAL;
            it->link = -1;
            q_strlcpy(it->serial, ser, sizeof(it->serial));

            HKEY hkey = SetupDiOpenDevRegKey(info, &data, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
            if (hkey != INVALID_HANDLE_VALUE) {
                DWORD sz = (DWORD)(sizeof(it->tty) - 1), type = 0;
                if (RegQueryValueExA(hkey, "PortName", NULL, &type, (LPBYTE)it->tty, &sz) == ERROR_SUCCESS
                    && type == REG_SZ && sz > 0 && sz < sizeof(it->tty)) {
                    it->tty[sz] = '\0';
                    int valid = (strncmp(it->tty, "COM", 3) == 0
                                 && it->tty[3] >= '0' && it->tty[3] <= '9');
                    for (const char *p = it->tty + 3; valid && *p; ++p) {
                        if (*p < '0' || *p > '9') valid = 0;
                    }
                    if (!valid) it->tty[0] = '\0';
                } else {
                    it->tty[0] = '\0';
                }
                RegCloseKey(hkey);
            }
        }
        SetupDiDestroyDeviceInfoList(info);
    }

    /* 2. RNDIS network adapters (PID 1657) */
    info = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET, "USB", NULL, DIGCF_PRESENT);
    if (info != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA data;
        data.cbSize = sizeof(data);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(info, i, &data) && count < cap; ++i) {
            char inst[256] = { 0 };
            if (!SetupDiGetDeviceInstanceIdA(info, &data, inst, sizeof(inst), NULL)) continue;
            if (!strstr(inst, "VID_04C5&PID_1657")) continue;
            const char *last_bs = strrchr(inst, '\\');
            const char *ser = last_bs ? last_bs + 1 : "";

            q_usb_dev_t *it = &out[count++];
            memset(it, 0, sizeof(*it));
            it->pid = QUADERNO_USB_PID_ETHERNET;
            it->link = -1;
            q_strlcpy(it->serial, ser, sizeof(it->serial));
        }
        SetupDiDestroyDeviceInfoList(info);
    }
    return count;
}

static quaderno_err_t probe_win32_rndis(const char *serial_hint, const char *ip,
                                        char *addr_out, size_t addr_cap) {
    (void)serial_hint;
    q_ensure_winsock();
    ULONG sz = 32768;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(sz);
    if (!addrs) return QUADERNO_ERR_NOMEM;
    ULONG rc = GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                    NULL, addrs, &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        PIP_ADAPTER_ADDRESSES grown = (PIP_ADAPTER_ADDRESSES)realloc(addrs, sz);
        if (!grown) { free(addrs); return QUADERNO_ERR_NOMEM; }
        addrs = grown;
        rc = GetAdaptersAddresses(AF_INET6, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  NULL, addrs, &sz);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return QUADERNO_ERR_UNREACHABLE;
    }
    quaderno_err_t found = QUADERNO_ERR_UNREACHABLE;
    for (PIP_ADAPTER_ADDRESSES a = addrs; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        char scoped[128];
        snprintf(scoped, sizeof(scoped), "%s%%%lu", ip, (unsigned long)a->Ipv6IfIndex);
        if (q_probe_tcp(scoped, QUADERNO_HTTPS_PORT, Q_USB_PROBE_TIMEOUT_MS)) {
            found = q_copy_cstr(scoped, addr_out, addr_cap);
            break;
        }
    }
    free(addrs);
    return found;
}

static const q_os_usb_driver_t kWin32UsbDriver = {
    "usb-win32",
    "Windows",
    NULL,
    1,
    list_win32_usb,
    switch_com_rndis,
    NULL,
    probe_win32_rndis
};

const q_os_usb_driver_t *q_os_usb_driver(void) {
    return &kWin32UsbDriver;
}
#endif
