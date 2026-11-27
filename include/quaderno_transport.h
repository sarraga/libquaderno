/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * quaderno_transport.h — Pluggable low-level connectivity & discovery vtables.
 *
 * Layering overview:
 *
 *   +-------------------------------------------------------------+
 *   |  Application / C++17 wrapper (quaderno.hpp) / Swift actor   |
 *   +-----------------------------+-------------------------------+
 *                                 |
 *   +-----------------------------v-------------------------------+
 *   |  Core Protocol (client.c, api.c, pairing.c, http.c)         |
 *   +--------------+-------------------------------+--------------+
 *                  | byte stream                   | locate host
 *                  v                               v
 *   +--------------+-------------+   +-------------+--------------+
 *   |  quaderno_transport_t      |   |  quaderno_discovery_t      |
 *   |  (default: OpenSSL TCP/TLS)|   |  (default: OS USB + mDNS)  |
 *   +----------------------------+   +----------------------------+
 *
 * Callers may inject custom transports (offline mocks, proxies, tunnels, or
 * alternative TLS stacks) via quaderno_options_t::transport.
 */

#ifndef QUADERNO_TRANSPORT_H
#define QUADERNO_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
typedef intptr_t quaderno_ssize_t;
#else
#include <sys/types.h>
typedef ssize_t quaderno_ssize_t;
#endif

/** Symbol export / visibility macro for shared library builds. */
#ifndef QUADERNO_API
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(QUADERNO_BUILDING_DLL)
#      define QUADERNO_API __declspec(dllexport)
#    elif defined(QUADERNO_SHARED)
#      define QUADERNO_API __declspec(dllimport)
#    else
#      define QUADERNO_API
#    endif
#  elif (defined(__GNUC__) && __GNUC__ >= 4) || defined(__clang__)
#    define QUADERNO_API __attribute__((visibility("default")))
#  else
#    define QUADERNO_API
#  endif
#endif

/* Built-in USB identifiers & QUADERNO network endpoints */
#define QUADERNO_USB_VID             0x04C5u
#define QUADERNO_USB_PID_SERIAL      0x1656u
#define QUADERNO_USB_PID_ETHERNET    0x1657u
#define QUADERNO_HTTP_PORT           8080u
#define QUADERNO_HTTPS_PORT          8443u
#define QUADERNO_MDNS_SERVICE        "_dp_fujitsu._tcp.local"

/* 10-byte serial frames: SOH(01) 00 CMD(00 01) LEN(00 00 00 01) MODE EOT(04) */
#define QUADERNO_USB_MODE_RNDIS      0x00u /* Windows */
#define QUADERNO_USB_MODE_ECM        0x01u /* macOS & Linux */

/** Connection / discovery strategy passed in quaderno_options_t or quaderno_discover_opts_t. */
typedef enum quaderno_conn_mode {
    QUADERNO_CONN_AUTO   = 0, /**< Try USB first, then cached Wi-Fi / mDNS. */
    QUADERNO_CONN_USB    = 1, /**< OS-native USB discovery & CDC-ACM -> ECM/RNDIS switch. */
    QUADERNO_CONN_MDNS   = 2, /**< Wi-Fi discovery (cached IP + Bonjour/Avahi/UDP mDNS). */
    QUADERNO_CONN_DIRECT = 3  /**< Explicit host/IP only (no discovery performed). */
} quaderno_conn_mode_t;

/**
 * Pluggable stream transport vtable (TCP or TLS over TCP).
 *
 * Ownership: when passed via quaderno_options_t::transport to quaderno_new() or
 * quaderno_connect(), ownership transfers immediately to the library — the
 * library always calls close() + destroy() on cleanup, even if initialization fails.
 * When passed to quaderno_register() or quaderno_pair(), the caller retains ownership.
 */
typedef struct quaderno_transport {
    void *ctx; /**< Opaque implementation context passed as first arg to every method. */

    /**
     * Open a TCP (and optionally TLS 1.2+) connection to host:port.
     *
     * @param ctx        Transport context.
     * @param host       IPv4, IPv6 (with optional "[...]" brackets or "%iface" scope), or hostname.
     * @param port       TCP port (8080 for registration/info, 8443 for authenticated HTTPS).
     * @param use_tls    Non-zero to perform a TLS 1.2+ handshake; 0 for plaintext TCP.
     * @param pinned_der Optional expected peer leaf X.509 certificate in DER format (may be NULL).
     *                   When use_tls != 0 and pinned_der != NULL with pinned_len > 0, the peer's
     *                   leaf certificate MUST match byte-for-byte (constant-time).
     * @param pinned_len Byte length of pinned_der (ignored if pinned_der is NULL).
     * @param timeout_ms Connect and socket I/O timeout in milliseconds (<= 0 uses OS default).
     * @return  0 on success,
     *         -2 if TLS certificate pinning fails (mapped to QUADERNO_ERR_CERT),
     *         -1 on network, DNS, timeout, or TLS handshake failure.
     */
    int (*connect)(void *ctx, const char *host, uint16_t port, int use_tls,
                   const uint8_t *pinned_der, size_t pinned_len, int timeout_ms);

    /**
     * Write up to len bytes to the active connection.
     *
     * @param ctx Transport context.
     * @param buf Non-NULL buffer of bytes to send.
     * @param len Byte count to send.
     * @return Number of bytes written (> 0), or -1 on I/O error.
     */
    quaderno_ssize_t (*send)(void *ctx, const void *buf, size_t len);

    /**
     * Read up to len bytes from the active connection.
     *
     * @param ctx Transport context.
     * @param buf Non-NULL destination buffer.
     * @param len Maximum bytes to read.
     * @return Bytes read (> 0), 0 on clean peer EOF, or -1 on I/O error.
     */
    quaderno_ssize_t (*recv)(void *ctx, void *buf, size_t len);

    /**
     * Close the active connection; the transport remains reusable for future connect() calls.
     * Must be safe to call when already closed.
     */
    void (*close)(void *ctx);

    /**
     * Close (if open) and free the transport context and vtable allocation.
     * Must tolerate ctx == NULL.
     */
    void (*destroy)(void *ctx);
} quaderno_transport_t;

/** Pluggable device-discovery backend vtable (USB or Wi-Fi mDNS). */
typedef struct quaderno_discovery {
    const char *name; /**< Short human-readable backend name (e.g. "usb-macos", "mdns"). */
    void *ctx;        /**< Opaque backend context passed to discover() and destroy(). */

    /**
     * Locate a reachable QUADERNO device and write its connectable address into addr_out.
     *
     * @param ctx         Backend context.
     * @param serial_hint Optional device serial to disambiguate multiple devices (may be NULL).
     * @param addr_out    [out] Destination buffer for host/IP (e.g. "fe80::...%en8" or "192.168.1.42").
     * @param addr_cap    Capacity of addr_out in bytes.
     * @param timeout_ms  Discovery timeout in milliseconds (<= 0 uses backend default).
     * @param err_out     [out] Optional human-readable error description buffer (may be NULL).
     * @param err_cap     Capacity of err_out in bytes.
     * @return 0 on success, or a negative quaderno_err_t code (e.g. QUADERNO_ERR_DEVICE_NOT_FOUND,
     *         QUADERNO_ERR_SERIAL_MODE, QUADERNO_ERR_UNREACHABLE) on failure.
     */
    int (*discover)(void *ctx, const char *serial_hint,
                    char *addr_out, size_t addr_cap,
                    int timeout_ms, char *err_out, size_t err_cap);

    /** Free the discovery backend context and vtable allocation. */
    void (*destroy)(void *ctx);
} quaderno_discovery_t;

/**
 * Allocate the built-in OpenSSL TLS 1.2+ / TCP transport (POSIX sockets + Winsock2).
 *
 * @return Newly allocated transport (caller frees via t->destroy(t->ctx), or transfers
 *         ownership to quaderno_new()/quaderno_connect()), or NULL on OOM.
 */
QUADERNO_API quaderno_transport_t *quaderno_transport_openssl_new(void);

/**
 * Allocate the built-in OS-native USB discovery backend
 * (IOKit on macOS, sysfs on Linux, SetupAPI on Win32).
 *
 * @return Newly allocated backend (caller frees via d->destroy(d->ctx)), or NULL on OOM.
 */
QUADERNO_API quaderno_discovery_t *quaderno_discovery_usb_new(void);

/**
 * Allocate the built-in Wi-Fi mDNS discovery backend for `_dp_fujitsu._tcp.local`
 * (macOS Bonjour / Linux Avahi cache fast-path + LAN-pinned UDP multicast fallback).
 *
 * @return Newly allocated backend (caller frees via d->destroy(d->ctx)), or NULL on OOM.
 */
QUADERNO_API quaderno_discovery_t *quaderno_discovery_mdns_new(void);

/**
 * Derive the QUADERNO USB Ethernet IPv6 link-local address from its numeric serial number.
 *
 * @param serial  Non-empty ASCII decimal serial string (e.g. "850000302014492").
 * @param out     [out] Buffer receiving "fe80::xxxx:xxxx:xxxx:xxxx" (NUL-terminated).
 * @param out_cap Capacity of out in bytes (must be >= 40).
 * @return 0 on success, -1 if serial is NULL/empty/non-numeric or out_cap < 40.
 */
QUADERNO_API int quaderno_ipv6_from_serial(const char *serial, char *out, size_t out_cap);

/**
 * Validate whether an IP address is a usable LAN/routable Wi-Fi address (SSRF guard).
 *
 * Accepts IPv4 and IPv6 (with optional "[...]" brackets) while rejecting loopback,
 * unspecified, multicast, link-local (169.254/16, fe80::/10), scoped ('%'),
 * reserved (>= 240.0.0.0), and IPv4-mapped non-LAN addresses.
 *
 * @param addr IP literal string to validate (may be NULL).
 * @return 1 if usable for Wi-Fi, 0 otherwise.
 */
QUADERNO_API int quaderno_is_wifi_addr(const char *addr);

/** Options for quaderno_discover_ex(). Zero-initialize before setting fields. */
typedef struct quaderno_discover_opts {
    quaderno_conn_mode_t  mode;             /**< AUTO, USB, or MDNS (DIRECT is rejected). */
    const char           *serial_hint;      /**< Optional serial to match when >1 device exists. */
    const char           *cached_wifi_addr; /**< Optional cached Wi-Fi IP (wifi_addr.dat) to probe first. */
    const uint8_t        *pinned_cert_der;  /**< Optional X.509 DER cert for TLS 1.2 pin probe on :8443. */
    size_t                pinned_cert_len;  /**< Byte length of pinned_cert_der. */
    int                   timeout_ms;       /**< <= 0 uses defaults (USB: 15000 ms, Wi-Fi: 5000 ms). */
} quaderno_discover_opts_t;

/**
 * Locate a reachable QUADERNO device using USB and/or Wi-Fi discovery.
 *
 * @param opts     Non-NULL discovery options (mode must not be QUADERNO_CONN_DIRECT).
 * @param addr_out [out] Buffer receiving the resolved host/IP on success.
 * @param addr_cap Capacity of addr_out in bytes.
 * @param err_out  [out] Optional buffer receiving a diagnostic message on failure (may be NULL).
 * @param err_cap  Capacity of err_out in bytes.
 * @return 0 on success, or a negative quaderno_err_t code:
 *         - QUADERNO_ERR_INVALID_ARG      (NULL args or mode == DIRECT)
 *         - QUADERNO_ERR_DEVICE_NOT_FOUND (no matching device, or ambiguous multiple devices)
 *         - QUADERNO_ERR_SERIAL_MODE      (USB device stuck in CDC-ACM serial mode)
 *         - QUADERNO_ERR_UNREACHABLE      (device found, but port 8443/TLS pin/link failed)
 *         - QUADERNO_ERR_NOMEM            (allocation failure)
 */
QUADERNO_API int quaderno_discover_ex(const quaderno_discover_opts_t *opts,
                                      char *addr_out, size_t addr_cap,
                                      char *err_out, size_t err_cap);

/**
 * Simplified discovery wrapper around quaderno_discover_ex() without Wi-Fi caching or pinning.
 *
 * @param mode        Discovery mode (AUTO, USB, or MDNS).
 * @param serial_hint Optional device serial to match (may be NULL).
 * @param addr_out    [out] Buffer receiving the resolved host/IP on success.
 * @param addr_cap    Capacity of addr_out in bytes.
 * @param timeout_ms  Timeout in milliseconds (<= 0 uses defaults).
 * @param err_out     [out] Optional diagnostic message buffer (may be NULL).
 * @param err_cap     Capacity of err_out in bytes.
 * @return 0 on success, -1 on failure.
 */
QUADERNO_API int quaderno_discover_addr(quaderno_conn_mode_t mode, const char *serial_hint,
                                        char *addr_out, size_t addr_cap, int timeout_ms,
                                        char *err_out, size_t err_cap);

/**
 * Return the OS-default credentials directory path:
 *   $QUADERNO_CONFIG > $XDG_CONFIG_HOME/quaderno > $HOME/.config/quaderno (POSIX)
 *   $QUADERNO_CONFIG > %APPDATA%\quaderno (Windows).
 *
 * @return Heap-allocated NUL-terminated path (caller must free via quaderno_free_mem()),
 *         or NULL if environment variables are unset or allocation fails.
 */
QUADERNO_API char *quaderno_default_config_dir(void);

#ifdef __cplusplus
}
#endif

#endif /* QUADERNO_TRANSPORT_H */
