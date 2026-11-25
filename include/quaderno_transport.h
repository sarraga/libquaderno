/*
 * quaderno_transport.h — Pluggable low-level connectivity & discovery vtables.
 *
 * The core QUADERNO protocol (HTTP/1.1, pairing, auth, REST endpoints) only
 * depends on these two abstractions:
 *   1. quaderno_transport_t  — stream byte I/O (default: OpenSSL over TCP)
 *   2. quaderno_discovery_t  — locating a device and bringing up its link
 *                              (default: OS USB backend + UDP mDNS backend)
 *
 * Callers may supply custom transports (for offline mocks, proxies, tunnels,
 * or alternative TLS stacks) or register additional discovery backends at runtime.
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

/* Built-in USB identifiers & serial mode-switch frames */
#define QUADERNO_USB_VID             0x04C5u
#define QUADERNO_USB_PID_SERIAL      0x1656u
#define QUADERNO_USB_PID_ETHERNET    0x1657u
#define QUADERNO_HTTP_PORT           8080u
#define QUADERNO_HTTPS_PORT          8443u
#define QUADERNO_MDNS_SERVICE        "_dp_fujitsu._tcp.local"

/* 10-byte serial frames: SOH(01) 00 CMD(00 01) LEN(00 00 00 01) MODE EOT(04) */
#define QUADERNO_USB_MODE_RNDIS      0x00u /* Windows */
#define QUADERNO_USB_MODE_ECM        0x01u /* macOS & Linux */

typedef enum quaderno_conn_mode {
    QUADERNO_CONN_AUTO   = 0, /* Try USB first, then Wi-Fi mDNS */
    QUADERNO_CONN_USB    = 1, /* OS-native USB discovery & mode switch */
    QUADERNO_CONN_MDNS   = 2, /* Wi-Fi mDNS (_dp_fujitsu._tcp.local) */
    QUADERNO_CONN_DIRECT = 3  /* Explicit host/IP (no discovery) */
} quaderno_conn_mode_t;

typedef struct quaderno_transport {
    void *ctx;

    /* Open TCP (and optionally TLS) to host:port.
     * If use_tls != 0 and pinned_der != NULL, the peer's leaf X.509 DER cert
     * must match pinned_der[0..pinned_len) byte-for-byte; return -2 on mismatch.
     * Return 0 on success, -1 on network/TLS error. */
    int (*connect)(void *ctx, const char *host, uint16_t port, int use_tls,
                   const uint8_t *pinned_der, size_t pinned_len, int timeout_ms);

    /* Send up to len bytes; return bytes written (>0), or -1 on error. */
    quaderno_ssize_t (*send)(void *ctx, const void *buf, size_t len);

    /* Receive up to len bytes; return bytes read (>0), 0 on clean EOF, -1 on error. */
    quaderno_ssize_t (*recv)(void *ctx, void *buf, size_t len);

    /* Close the active connection (handle remains reusable for next connect). */
    void (*close)(void *ctx);

    /* Free transport context and struct. */
    void (*destroy)(void *ctx);
} quaderno_transport_t;

typedef struct quaderno_discovery {
    const char *name;
    void *ctx;

    /* Find a device (optionally matching serial_hint) and write a connectable
     * host/IP (e.g. "fe80::...%en8" or "192.168.1.42") into addr_out.
     * Returns 0 on success, non-zero on failure (writes reason into err_out). */
    int (*discover)(void *ctx, const char *serial_hint,
                    char *addr_out, size_t addr_cap,
                    int timeout_ms, char *err_out, size_t err_cap);

    void (*destroy)(void *ctx);
} quaderno_discovery_t;

/* Built-in OpenSSL TLS/TCP transport (POSIX sockets + Winsock2). */
quaderno_transport_t *quaderno_transport_openssl_new(void);

/* Built-in OS USB discovery backend (IOKit on macOS, sysfs on Linux, SetupAPI on Win32). */
quaderno_discovery_t *quaderno_discovery_usb_new(void);

/* Built-in portable UDP multicast mDNS browser for _dp_fujitsu._tcp.local. */
quaderno_discovery_t *quaderno_discovery_mdns_new(void);

/* Compute the QUADERNO USB Ethernet IPv6 link-local address from a numeric serial.
 * Writes "fe80::xxxx:xxxx:xxxx:xxxx" into out (needs >= 40 bytes). Returns 0 on success. */
int quaderno_ipv6_from_serial(const char *serial, char *out, size_t out_cap);

/* Run discovery using the requested mode (or explicit custom backend if provided). */
int quaderno_discover_addr(quaderno_conn_mode_t mode, const char *serial_hint,
                           char *addr_out, size_t addr_cap, int timeout_ms,
                           char *err_out, size_t err_cap);

/* Return the default credentials directory for the current OS (caller must free). */
char *quaderno_default_config_dir(void);

#ifdef __cplusplus
}
#endif

#endif /* QUADERNO_TRANSPORT_H */
