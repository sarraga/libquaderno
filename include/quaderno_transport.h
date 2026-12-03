/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * quaderno_transport.h — Core error types and pluggable transport/discovery vtables.
 *
 * Layering overview:
 *
 *   +-------------------------------------------------------------+
 *   |  Application / C++17 wrapper (quaderno.hpp) / Swift actor   |
 *   +-----------------------------+-------------------------------+
 *                                 |
 *   +-----------------------------v-------------------------------+
 *   |  Domain API (api_docs, api_viewer, api_system, api_transfer)|
 *   +-----------------------------+-------------------------------+
 *                                 |
 *   +-----------------------------v-------------------------------+
 *   |  Session & Auth (client.c, pairing.c)                       |
 *   +--------------+-------------------------------+--------------+
 *                  | HTTP/1.1 (http.c)             | locate host
 *                  v                               v
 *   +--------------+-------------+   +-------------+--------------+
 *   |  quaderno_transport_t      |   |  quaderno_discovery_t      |
 *   |  (default: OpenSSL TCP/TLS)|   |  (default: OS USB + mDNS)  |
 *   +----------------------------+   +----------------------------+
 *
 * Callers may inject custom transports (offline mocks, proxies, tunnels, or
 * alternative TLS stacks) via quaderno_options_t::transport and custom
 * discovery backends via quaderno_options_t::discovery or
 * quaderno_discover_opts_t::discovery.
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
#define QUADERNO_USB_MODE_ECM        0x01u /* macOS, Linux, BSD */

/* --- Unified error codes ------------------------------------------------------ */

typedef enum quaderno_err {
    QUADERNO_OK                   =  0,  /**< Operation succeeded. */
    QUADERNO_ERR_INVALID_ARG      = -1,  /**< NULL required pointer, invalid size, or CRLF in header. */
    QUADERNO_ERR_NOMEM            = -2,  /**< Heap allocation failed. */
    QUADERNO_ERR_IO               = -3,  /**< Local file/stream I/O error or write-callback abort. */
    QUADERNO_ERR_UNREACHABLE      = -4,  /**< Device unreachable, link down, or mid-transfer drop. */
    QUADERNO_ERR_CERT             = -5,  /**< TLS certificate pin mismatch or corrupt devicecert.bin. */
    QUADERNO_ERR_AUTH             = -6,  /**< Unauthenticated session, login rejected, or HTTP 401/403. */
    QUADERNO_ERR_PAIRING          = -7,  /**< Pairing handshake error, cancellation, or already paired. */
    QUADERNO_ERR_WRONG_PIN        = -8,  /**< HTTP 403 / device error_code 40301 during pairing. */
    QUADERNO_ERR_HTTP             = -9,  /**< Other HTTP 4xx/5xx error or stalled upload. */
    QUADERNO_ERR_NOT_FOUND        = -10, /**< HTTP 404 (entry, document, folder, or template absent). */
    QUADERNO_ERR_LOCKED           = -11, /**< HTTP 423 (42300: document open in viewer). */
    QUADERNO_ERR_STORAGE_FULL     = -12, /**< HTTP 507 (50700/50701: insufficient device storage). */
    QUADERNO_ERR_PROTOCOL         = -13, /**< Malformed/oversized HTTP framing, JSON, or upload offset. */
    QUADERNO_ERR_CRYPTO           = -14, /**< OpenSSL keygen, signing, DH, PBKDF2, or wrap error. */
    QUADERNO_ERR_NOT_PAIRED       = -15, /**< Missing client_id or private_key_pem credentials. */
    QUADERNO_ERR_SERIAL_MODE      = -16, /**< USB device stayed in or reverted to CDC-ACM serial mode. */
    QUADERNO_ERR_DEVICE_NOT_FOUND = -17, /**< No matching QUADERNO found on USB or Wi-Fi. */
    QUADERNO_ERR_EXISTS           = -18, /**< HTTP 400 / 40007: document or folder already exists. */
    QUADERNO_ERR_WIFI_OFF         = -19, /**< HTTP 403 / 40304: rejected because device Wi-Fi is off. */
    QUADERNO_ERR_BUFFER_TOO_SMALL = -20  /**< Caller-provided output buffer too small (no silent truncation). */
} quaderno_err_t;

typedef struct quaderno_error {
    quaderno_err_t code;            /**< Machine-readable error category. */
    int            http_status;     /**< HTTP status code, or 0 if not an HTTP error. */
    char           device_code[16]; /**< 5-digit firmware error_code (e.g. "40007"), or "". */
    char           message[256];    /**< Human-readable diagnostic message (NUL-terminated). */
} quaderno_error_t;

/** Connection / discovery strategy passed in quaderno_options_t or quaderno_discover_opts_t. */
typedef enum quaderno_conn_mode {
    QUADERNO_CONN_AUTO   = 0, /**< Try USB first, then cached Wi-Fi / mDNS. */
    QUADERNO_CONN_USB    = 1, /**< OS-native USB discovery & CDC-ACM -> ECM/RNDIS switch. */
    QUADERNO_CONN_MDNS   = 2, /**< Wi-Fi discovery (cached IP + Bonjour/Avahi/UDP mDNS). */
    QUADERNO_CONN_DIRECT = 3  /**< Explicit host/IP only (no discovery performed). */
} quaderno_conn_mode_t;

/** Return status of quaderno_transport_t::connect(). */
typedef enum quaderno_transport_rc {
    QUADERNO_TRANSPORT_OK           =  0, /**< Connected (and pinned cert verified if requested). */
    QUADERNO_TRANSPORT_ERR          = -1, /**< Network, DNS, timeout, or TLS handshake failure. */
    QUADERNO_TRANSPORT_ERR_CERT_PIN = -2  /**< Peer leaf certificate did not match pinned_der. */
} quaderno_transport_rc_t;

/**
 * Pluggable stream transport vtable (TCP or TLS over TCP).
 *
 * Ownership:
 *   - When passed via quaderno_options_t::transport to quaderno_new(),
 *     quaderno_connect(), OR quaderno_pair(), ownership ALWAYS transfers
 *     immediately to the library — close() + destroy() are called on cleanup,
 *     even if initialization or pairing fails.
 *   - When passed directly to the low-level quaderno_register() function, the
 *     caller retains ownership.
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
     * @return QUADERNO_TRANSPORT_OK on success,
     *         QUADERNO_TRANSPORT_ERR_CERT_PIN if TLS certificate pinning fails (mapped to QUADERNO_ERR_CERT),
     *         QUADERNO_TRANSPORT_ERR on network, DNS, timeout, or TLS handshake failure.
     */
    quaderno_transport_rc_t (*connect)(void *ctx, const char *host, uint16_t port, int use_tls,
                                       const uint8_t *pinned_der, size_t pinned_len,
                                       int timeout_ms);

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
     * @param      ctx Transport context.
     * @param[out] buf Non-NULL destination buffer.
     * @param      len Maximum bytes to read.
     * @return Bytes read (> 0), 0 on clean peer EOF, or -1 on I/O error.
     */
    quaderno_ssize_t (*recv)(void *ctx, void *buf, size_t len);

    /**
     * Close the active connection; the transport remains reusable for future connect() calls.
     * Must be safe to call when already closed.
     *
     * @param ctx Transport context.
     */
    void (*close)(void *ctx);

    /**
     * Close (if open) and free the transport context and vtable allocation.
     * Must tolerate ctx == NULL.
     *
     * @param ctx Transport context (may be NULL).
     */
    void (*destroy)(void *ctx);
} quaderno_transport_t;

/** Pluggable device-discovery backend vtable (USB, Wi-Fi mDNS, or caller mock). */
typedef struct quaderno_discovery {
    const char *name; /**< Short human-readable backend name (e.g. "usb-macos", "mdns"). */
    void *ctx;        /**< Opaque backend context passed to discover() and destroy(). */

    /**
     * Locate a reachable QUADERNO device and write its connectable address into addr_out.
     *
     * @param      ctx         Backend context.
     * @param      serial_hint Optional device serial to disambiguate multiple devices (may be NULL).
     * @param[out] addr_out    Destination buffer for host/IP (e.g. "fe80::...%en8" or "192.168.1.42").
     * @param      addr_cap    Capacity of addr_out in bytes.
     * @param      timeout_ms  Discovery timeout in milliseconds (<= 0 uses backend default).
     * @param[out] err_out     Optional human-readable error description buffer (may be NULL).
     * @param      err_cap     Capacity of err_out in bytes.
     * @return QUADERNO_OK on success, or a negative quaderno_err_t code (e.g.
     *         QUADERNO_ERR_DEVICE_NOT_FOUND, QUADERNO_ERR_SERIAL_MODE,
     *         QUADERNO_ERR_UNREACHABLE, QUADERNO_ERR_BUFFER_TOO_SMALL) on failure.
     */
    quaderno_err_t (*discover)(void *ctx, const char *serial_hint,
                               char *addr_out, size_t addr_cap,
                               int timeout_ms, char *err_out, size_t err_cap);

    /**
     * Free the discovery backend context and vtable allocation.
     * Must tolerate ctx == NULL.
     *
     * @param ctx Backend context (may be NULL).
     */
    void (*destroy)(void *ctx);
} quaderno_discovery_t;

/**
 * Allocate the built-in OpenSSL TLS 1.2+ / TCP transport (POSIX sockets + Winsock2).
 *
 * @return Newly allocated transport (caller frees via t->destroy(t->ctx), or transfers
 *         ownership via quaderno_options_t::transport), or NULL on OOM.
 */
QUADERNO_API quaderno_transport_t *quaderno_transport_openssl_new(void);

/**
 * Allocate the built-in OS-native USB discovery backend
 * (IOKit on macOS, sysfs on Linux, sysctl/USB_DEVICEINFO on FreeBSD/OpenBSD, SetupAPI on Win32).
 *
 * @return Newly allocated backend (caller frees via d->destroy(d->ctx), or transfers
 *         ownership via quaderno_options_t::discovery), or NULL on OOM.
 */
QUADERNO_API quaderno_discovery_t *quaderno_discovery_usb_new(void);

/**
 * Allocate the built-in Wi-Fi mDNS discovery backend for `_dp_fujitsu._tcp.local`
 * (macOS Bonjour / Linux Avahi cache fast-path + LAN-pinned UDP multicast fallback).
 *
 * Equivalent to quaderno_discovery_mdns_new_pinned(NULL, 0).
 *
 * @return Newly allocated backend (caller frees via d->destroy(d->ctx), or transfers
 *         ownership via quaderno_options_t::discovery), or NULL on OOM.
 */
QUADERNO_API quaderno_discovery_t *quaderno_discovery_mdns_new(void);

/**
 * Allocate the built-in Wi-Fi mDNS discovery backend with optional TLS 1.2+ leaf
 * certificate pin verification on discovered candidates.
 *
 * When pinned_der is non-NULL and pinned_len > 0, the bytes are copied internally
 * and every mDNS candidate on port 8080 must also present the matching X.509 DER
 * leaf certificate on HTTPS port 8443 before being accepted.
 *
 * @param pinned_der Optional expected peer leaf X.509 certificate in DER format
 *                   (may be NULL only when pinned_len == 0).
 * @param pinned_len Byte length of pinned_der (must be 0 when pinned_der is NULL).
 * @return Newly allocated backend (caller frees via d->destroy(d->ctx), or transfers
 *         ownership via quaderno_options_t::discovery), or NULL on invalid args
 *         (pinned_der == NULL with pinned_len > 0) or out of memory.
 */
QUADERNO_API quaderno_discovery_t *quaderno_discovery_mdns_new_pinned(const uint8_t *pinned_der,
                                                                      size_t pinned_len);

/**
 * Derive the QUADERNO USB Ethernet IPv6 link-local address from its numeric serial number.
 *
 * @param      serial  Non-empty ASCII decimal serial string (e.g. "850000302014492").
 * @param[out] out     Buffer receiving "fe80::xxxx:xxxx:xxxx:xxxx" (NUL-terminated).
 * @param      out_cap Capacity of out in bytes (must be >= 26).
 * @return QUADERNO_OK on success,
 *         QUADERNO_ERR_INVALID_ARG if serial is NULL/empty/non-numeric or out is NULL/out_cap == 0,
 *         QUADERNO_ERR_BUFFER_TOO_SMALL if out_cap cannot hold the formatted address.
 */
QUADERNO_API quaderno_err_t quaderno_ipv6_from_serial(const char *serial, char *out, size_t out_cap);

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

/** Options for quaderno_discover_ex(). Initialize with quaderno_discover_opts_init() or zero-init. */
typedef struct quaderno_discover_opts {
    size_t                struct_size;      /**< sizeof(quaderno_discover_opts_t), or 0 for default. */
    quaderno_conn_mode_t  mode;             /**< AUTO, USB, or MDNS (DIRECT is rejected). */
    const char           *serial_hint;      /**< Optional serial to match when >1 device exists. */
    const char           *cached_wifi_addr; /**< Optional cached Wi-Fi IP (wifi_addr.dat) to probe first. */
    const uint8_t        *pinned_cert_der;  /**< Optional X.509 DER cert for TLS 1.2 pin probe on :8443. */
    size_t                pinned_cert_len;  /**< Byte length of pinned_cert_der. */
    int                   timeout_ms;       /**< <= 0 uses defaults (USB: 15000 ms, Wi-Fi: 5000 ms). */
    quaderno_discovery_t *discovery;        /**< Optional custom discovery backend (caller retains ownership). */
} quaderno_discover_opts_t;

/**
 * Zero-initialize a quaderno_discover_opts_t and set struct_size = sizeof(*opts).
 * Safe when opts == NULL.
 *
 * @param[out] opts Options struct to initialize (may be NULL).
 */
QUADERNO_API void quaderno_discover_opts_init(quaderno_discover_opts_t *opts);

/**
 * Locate a reachable QUADERNO device using USB, Wi-Fi, or a caller-supplied discovery backend.
 *
 * In QUADERNO_CONN_AUTO mode, probes OS-native USB first (automatically sending the
 * CDC-ACM -> ECM/RNDIS mode-switch command when needed) and falls back to Wi-Fi
 * (probing opts->cached_wifi_addr first, then Bonjour/Avahi/UDP mDNS). When
 * opts->pinned_cert_der is provided, Wi-Fi candidates are verified against the pinned
 * leaf X.509 certificate over TLS 1.2+ before being returned.
 *
 * @param      opts     Non-NULL discovery options (mode must not be QUADERNO_CONN_DIRECT).
 *                      If opts->discovery is non-NULL, it is invoked directly and caller retains ownership.
 * @param[out] addr_out Buffer receiving the resolved host/IP on success.
 * @param      addr_cap Capacity of addr_out in bytes.
 * @param[out] err_out  Optional buffer receiving a diagnostic message on failure (may be NULL).
 * @param      err_cap  Capacity of err_out in bytes.
 * @return QUADERNO_OK on success, or a negative quaderno_err_t code:
 *         - QUADERNO_ERR_INVALID_ARG      (NULL args, invalid struct_size, or mode == DIRECT)
 *         - QUADERNO_ERR_DEVICE_NOT_FOUND (no matching device, or ambiguous multiple devices)
 *         - QUADERNO_ERR_SERIAL_MODE      (USB device stuck in CDC-ACM serial mode)
 *         - QUADERNO_ERR_UNREACHABLE      (device found, but port 8443/TLS pin/link failed)
 *         - QUADERNO_ERR_BUFFER_TOO_SMALL (addr_cap too small for discovered address)
 *         - QUADERNO_ERR_NOMEM            (allocation failure)
 */
QUADERNO_API quaderno_err_t quaderno_discover_ex(const quaderno_discover_opts_t *opts,
                                                 char *addr_out, size_t addr_cap,
                                                 char *err_out, size_t err_cap);

/**
 * Return the OS-default credentials directory path:
 *   $QUADERNO_CONFIG > $XDG_CONFIG_HOME/quaderno > $HOME/.config/quaderno (POSIX)
 *   $QUADERNO_CONFIG > %APPDATA%\\quaderno (Windows).
 *
 * @return Heap-allocated NUL-terminated path (caller must free via quaderno_free_mem()),
 *         or NULL if environment variables are unset or allocation fails.
 */
QUADERNO_API char *quaderno_default_config_dir(void);

#ifdef __cplusplus
}
#endif

#endif /* QUADERNO_TRANSPORT_H */
