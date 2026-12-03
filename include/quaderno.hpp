/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * quaderno.hpp — Header-only C++17 RAII wrapper over libquaderno v2.1 (quaderno.h).
 *
 * Provides a consistent, LSP-compliant exception hierarchy, RAII session handle,
 * scope-guarded C resource cleanup, fail-closed security helpers, and dynamic
 * buffer sizing (no silent truncation).
 */

#ifndef QUADERNO_HPP
#define QUADERNO_HPP

#include "quaderno.h"

#include <cstdint>
#include <cstring>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace quaderno {

namespace detail {

template <class Fn>
class ScopeGuard {
public:
    /**
     * Construct a scope guard that runs fn on destruction.
     *
     * @param fn Callable invoked unconditionally when the guard leaves scope.
     */
    explicit ScopeGuard(Fn fn) noexcept : fn_(std::move(fn)) {}

    /** Invoke the stored cleanup callback. */
    ~ScopeGuard() noexcept { fn_(); }

    ScopeGuard(const ScopeGuard &) = delete;
    ScopeGuard &operator=(const ScopeGuard &) = delete;
    ScopeGuard(ScopeGuard &&) = delete;
    ScopeGuard &operator=(ScopeGuard &&) = delete;

private:
    Fn fn_;
};

/**
 * Create a RAII ScopeGuard executing fn when the returned object is destroyed.
 *
 * @param fn Cleanup callable invoked on scope exit.
 * @return ScopeGuard instance owning fn.
 */
template <class Fn>
ScopeGuard<Fn> make_scope_guard(Fn fn) noexcept {
    return ScopeGuard<Fn>(std::move(fn));
}

struct CMemDeleter {
    /**
     * Release a heap buffer allocated by libquaderno using quaderno_free_mem().
     *
     * @param p Pointer to release (safe when nullptr).
     */
    void operator()(void *p) const noexcept { quaderno_free_mem(p); }
};

struct DeviceDeleter {
    /**
     * Destroy a quaderno_t session handle using quaderno_free().
     *
     * @param p Session handle to release (safe when nullptr).
     */
    void operator()(quaderno_t *p) const noexcept { quaderno_free(p); }
};

using UniqueCString = std::unique_ptr<char, CMemDeleter>;
using UniqueDevice = std::unique_ptr<quaderno_t, DeviceDeleter>;

struct VecWriteState {
    std::vector<uint8_t> buf;
    std::exception_ptr eptr;
};

struct PinCallbackState {
    std::function<std::optional<std::string>()> fn;
    std::exception_ptr eptr;
};

} // namespace detail

/* --- Exception hierarchy -------------------------------------------------------
 *
 * Every quaderno_err_t maps to a well-defined Error subclass:
 *
 *   Error (code, http_status, device_code, what())
 *    |-- InvalidArgError      (INVALID_ARG)
 *    |-- IoError              (IO)
 *    |-- CryptoError          (CRYPTO)
 *    |-- BufferTooSmallError  (BUFFER_TOO_SMALL)
 *    |-- ProtocolError        (PROTOCOL)
 *    |-- ConnectError         -> DeviceNotFoundError | SerialModeError | DeviceUnreachableError
 *    |-- AuthError            -> NotPairedError | LoginError | CertificateError
 *    |-- PairingError         -> WrongPinError
 *    +-- RequestError         -> NotFoundError | ExistsError | WifiOffError | LockedError | StorageFullError
 */

class Error : public std::runtime_error {
public:
    quaderno_err_t code;
    int http_status;
    std::string device_code;

    /**
     * Construct an Error from a structured C quaderno_error_t payload.
     *
     * @param e C error struct supplying code, HTTP status, device code, and message.
     */
    explicit Error(const quaderno_error_t &e)
        : std::runtime_error(e.message[0] ? e.message : "quaderno error"),
          code(e.code),
          http_status(e.http_status),
          device_code(e.device_code) {}

    /**
     * Construct an Error from explicit error components.
     *
     * @param c      Negative quaderno_err_t error code.
     * @param msg    Human-readable diagnostic message returned by what().
     * @param status HTTP status code (0 if not an HTTP error).
     * @param dcode  Optional device-reported firmware error code string.
     */
    Error(quaderno_err_t c, const std::string &msg, int status = 0, std::string dcode = "")
        : std::runtime_error(msg),
          code(c),
          http_status(status),
          device_code(std::move(dcode)) {}
};

class InvalidArgError : public Error { public: using Error::Error; };
class IoError : public Error { public: using Error::Error; };
class CryptoError : public Error { public: using Error::Error; };
class BufferTooSmallError : public Error { public: using Error::Error; };
class ProtocolError : public Error { public: using Error::Error; };

class ConnectError : public Error { public: using Error::Error; };
class DeviceNotFoundError : public ConnectError { public: using ConnectError::ConnectError; };
class SerialModeError : public ConnectError { public: using ConnectError::ConnectError; };
class DeviceUnreachableError : public ConnectError { public: using ConnectError::ConnectError; };

class AuthError : public Error { public: using Error::Error; };
class NotPairedError : public AuthError { public: using AuthError::AuthError; };
class LoginError : public AuthError { public: using AuthError::AuthError; };
class CertificateError : public AuthError { public: using AuthError::AuthError; };

class PairingError : public Error { public: using Error::Error; };
class WrongPinError : public PairingError { public: using PairingError::PairingError; };

class RequestError : public Error { public: using Error::Error; };
class NotFoundError : public RequestError { public: using RequestError::RequestError; };
class ExistsError : public RequestError { public: using RequestError::RequestError; };
class WifiOffError : public RequestError { public: using RequestError::RequestError; };
class LockedError : public RequestError { public: using RequestError::RequestError; };
class StorageFullError : public RequestError { public: using RequestError::RequestError; };

/**
 * Translate a C quaderno_error_t into the matching quaderno::Error subclass and throw it.
 *
 * @param e Populated C error struct (code, http_status, device_code, message).
 * @throws Error (specifically the concrete subclass matching e.code).
 */
[[noreturn]] inline void throw_error(const quaderno_error_t &e) {
    switch (e.code) {
        case QUADERNO_ERR_INVALID_ARG:      throw InvalidArgError(e);
        case QUADERNO_ERR_IO:               throw IoError(e);
        case QUADERNO_ERR_CRYPTO:           throw CryptoError(e);
        case QUADERNO_ERR_BUFFER_TOO_SMALL: throw BufferTooSmallError(e);
        case QUADERNO_ERR_PROTOCOL:         throw ProtocolError(e);
        case QUADERNO_ERR_DEVICE_NOT_FOUND: throw DeviceNotFoundError(e);
        case QUADERNO_ERR_SERIAL_MODE:      throw SerialModeError(e);
        case QUADERNO_ERR_UNREACHABLE:      throw DeviceUnreachableError(e);
        case QUADERNO_ERR_NOT_PAIRED:       throw NotPairedError(e);
        case QUADERNO_ERR_AUTH:             throw LoginError(e);
        case QUADERNO_ERR_CERT:             throw CertificateError(e);
        case QUADERNO_ERR_PAIRING:          throw PairingError(e);
        case QUADERNO_ERR_WRONG_PIN:        throw WrongPinError(e);
        case QUADERNO_ERR_NOT_FOUND:        throw NotFoundError(e);
        case QUADERNO_ERR_EXISTS:           throw ExistsError(e);
        case QUADERNO_ERR_WIFI_OFF:         throw WifiOffError(e);
        case QUADERNO_ERR_LOCKED:           throw LockedError(e);
        case QUADERNO_ERR_STORAGE_FULL:     throw StorageFullError(e);
        case QUADERNO_ERR_HTTP:             throw RequestError(e);
        default:                            throw Error(e);
    }
}

namespace detail {

/**
 * Synthesize a quaderno_error_t from a code and message and throw the matching Error subclass.
 *
 * @param rc  Negative quaderno_err_t code.
 * @param msg Diagnostic message string (may be nullptr).
 * @throws Error subclass corresponding to rc (never returns).
 */
[[noreturn]] inline void throw_code(quaderno_err_t rc, const char *msg) {
    quaderno_error_t e{};
    e.code = rc;
    if (msg) {
        size_t n = std::strlen(msg);
        if (n >= sizeof(e.message)) n = sizeof(e.message) - 1;
        std::memcpy(e.message, msg, n);
        e.message[n] = '\0';
    }
    throw_error(e);
}

} // namespace detail

/* --- Data models --------------------------------------------------------------- */

enum class EntryType { Unknown, Document, Folder };

struct Entry {
    std::string id;
    std::string name;
    std::string path;
    std::string type;
    EntryType kind = EntryType::Unknown;
    std::string parent_id;
    std::string ext_id;
    std::string title;
    std::string author;
    std::string document_type;
    std::string revision;
    std::string file_hash;
    std::string created_date;
    std::string modified_date;
    std::string reading_date;
    int64_t file_size = -1;
    int total_pages = -1;
    int current_page = -1;

    /**
     * Check whether this entry represents a folder.
     *
     * @return True when kind == EntryType::Folder.
     */
    bool is_folder() const noexcept { return kind == EntryType::Folder; }

    /**
     * Check whether this entry represents a document.
     *
     * @return True when kind == EntryType::Document.
     */
    bool is_document() const noexcept { return kind == EntryType::Document; }

    /**
     * Return this entry's path relative to the "Document/" root.
     *
     * @return Relative path without leading "Document/", or "" for the root folder.
     */
    std::string relpath() const {
        if (path == "Document") return "";
        if (path.rfind("Document/", 0) == 0) return path.substr(9);
        return "";
    }

    /**
     * Copy fields from a C quaderno_entry_t into an owning C++ Entry.
     *
     * @param c Source C entry struct.
     * @return Newly constructed owning Entry.
     * @throws std::bad_alloc if string allocation fails.
     */
    static Entry from_c(const quaderno_entry_t &c) {
        Entry e;
        if (c.id) e.id = c.id;
        if (c.name) e.name = c.name;
        if (c.path) e.path = c.path;
        if (c.type) e.type = c.type;
        if (e.type == "folder") e.kind = EntryType::Folder;
        else if (e.type == "document") e.kind = EntryType::Document;
        if (c.parent_id) e.parent_id = c.parent_id;
        if (c.ext_id) e.ext_id = c.ext_id;
        if (c.title) e.title = c.title;
        if (c.author) e.author = c.author;
        if (c.document_type) e.document_type = c.document_type;
        if (c.revision) e.revision = c.revision;
        if (c.file_hash) e.file_hash = c.file_hash;
        if (c.created_date) e.created_date = c.created_date;
        if (c.modified_date) e.modified_date = c.modified_date;
        if (c.reading_date) e.reading_date = c.reading_date;
        e.file_size = c.file_size;
        e.total_pages = c.total_pages;
        e.current_page = c.current_page;
        return e;
    }
};

struct UploadResult {
    bool completed = false;
    int64_t current_bytes = 0;
    int64_t received_bytes = 0;
    std::string file_revision;

    /**
     * Copy fields from a C quaderno_upload_result_t into an UploadResult.
     *
     * @param c Source C upload result struct.
     * @return Owning C++ UploadResult.
     * @throws std::bad_alloc if string allocation fails.
     */
    static UploadResult from_c(const quaderno_upload_result_t &c) {
        return {c.completed != 0, c.current_bytes, c.received_bytes, c.file_revision};
    }
};

struct DeviceInfo {
    std::string model_name;
    std::string serial_number;
    std::string sku_code;
    std::string device_color;

    /**
     * Copy fields from a C quaderno_device_info_t into a DeviceInfo.
     *
     * @param c Source C device info struct.
     * @return Owning C++ DeviceInfo.
     * @throws std::bad_alloc if string allocation fails.
     */
    static DeviceInfo from_c(const quaderno_device_info_t &c) {
        return {c.model_name, c.serial_number, c.sku_code, c.device_color};
    }
};

struct FirmwareVersion {
    std::string version;
    std::string model_name;
};

struct ViewPane {
    std::string entry_id;
    std::string entry_path;
    std::string ext_id;
    std::string title;
    std::string display_mode;
    std::string position;
    int current_page = 0;
    int total_pages = 0;

    /**
     * Copy fields from a C quaderno_view_pane_t into an owning ViewPane.
     *
     * @param c Source C view pane struct.
     * @return Owning C++ ViewPane.
     * @throws std::bad_alloc if string allocation fails.
     */
    static ViewPane from_c(const quaderno_view_pane_t &c) {
        ViewPane p;
        if (c.entry_id) p.entry_id = c.entry_id;
        if (c.entry_path) p.entry_path = c.entry_path;
        if (c.ext_id) p.ext_id = c.ext_id;
        if (c.title) p.title = c.title;
        if (c.display_mode) p.display_mode = c.display_mode;
        if (c.position) p.position = c.position;
        p.current_page = c.current_page;
        p.total_pages = c.total_pages;
        return p;
    }
};

struct Viewing {
    std::string orientation;
    std::string view_mode;
    std::vector<ViewPane> views;

    /**
     * Copy fields and panes from a C quaderno_viewing_t into an owning Viewing.
     *
     * @param c Source C viewing state struct.
     * @return Owning C++ Viewing snapshot.
     * @throws std::bad_alloc if allocation fails.
     */
    static Viewing from_c(const quaderno_viewing_t &c) {
        Viewing v;
        v.orientation = c.orientation;
        v.view_mode = c.view_mode;
        v.views.reserve(c.count);
        for (size_t i = 0; i < c.count; ++i) v.views.push_back(ViewPane::from_c(c.views[i]));
        return v;
    }
};

struct Template {
    std::string id;
    std::string name;
    std::string created_date;
    bool is_modifiable = false;

    /**
     * Copy fields from a C quaderno_template_t into an owning Template.
     *
     * @param c Source C template struct.
     * @return Owning C++ Template.
     * @throws std::bad_alloc if string allocation fails.
     */
    static Template from_c(const quaderno_template_t &c) {
        Template t;
        if (c.id) t.id = c.id;
        if (c.name) t.name = c.name;
        if (c.created_date) t.created_date = c.created_date;
        t.is_modifiable = (c.is_modifiable != 0);
        return t;
    }
};

struct WifiAp {
    std::string ssid;
    std::string security;
    std::string frequency_band;
    std::string rssi_level;
    std::string state;

    /**
     * Copy fields from a C quaderno_wifi_ap_t into an owning WifiAp.
     *
     * @param c Source C Wi-Fi access point struct.
     * @return Owning C++ WifiAp.
     * @throws std::bad_alloc if string allocation fails.
     */
    static WifiAp from_c(const quaderno_wifi_ap_t &c) {
        return {c.ssid, c.security, c.frequency_band, c.rssi_level, c.state};
    }
};

struct FirmwarePrecheck {
    bool battery_ok = false;
    bool image_file_ok = false;

    /**
     * Convert a C quaderno_firmware_precheck_t into a FirmwarePrecheck.
     *
     * @param c Source C precheck flags struct.
     * @return FirmwarePrecheck with boolean readiness fields.
     */
    static FirmwarePrecheck from_c(const quaderno_firmware_precheck_t &c) {
        return {c.battery_ok != 0, c.image_file_ok != 0};
    }
};

struct Dialog {
    std::string title;
    std::string message;
    std::string button_caption;

    /**
     * Build a non-owning C quaderno_dialog_t view referencing this Dialog's strings.
     *
     * @return C dialog struct valid while this Dialog remains unmodified and alive.
     */
    quaderno_dialog_t to_c() const {
        return {title.c_str(), message.c_str(), button_caption.c_str()};
    }
};

struct ConfirmDialog {
    std::string title;
    std::string message;
    std::string positive_button_caption;
    std::string negative_button_caption;

    /**
     * Build a non-owning C quaderno_confirm_dialog_t view referencing this ConfirmDialog's strings.
     *
     * @return C confirmation dialog struct valid while this object remains unmodified and alive.
     */
    quaderno_confirm_dialog_t to_c() const {
        return {title.c_str(), message.c_str(),
                positive_button_caption.c_str(), negative_button_caption.c_str()};
    }
};

struct CredsInfo {
    bool has_credentials = false;
    bool has_pinned_cert = false;
    std::string serial;
    std::string cached_wifi_addr;
    std::vector<uint8_t> pinned_cert_der;
};

/* --- Free utilities, discovery & pairing --------------------------------------- */

/**
 * Normalize a remote QUADERNO path to canonical "Document" or "Document/..." form.
 *
 * Strips leading and trailing slashes, maps "" or "." to "Document", and prepends
 * "Document/" when absent so caller paths match device API expectations.
 *
 * @param raw Raw user- or device-supplied remote path.
 * @return Canonical normalized path string.
 * @throws InvalidArgError if normalization rejects the input.
 * @throws BufferTooSmallError if the normalized path exceeds dynamic buffer growth limits.
 */
inline std::string norm_remote_path(const std::string &raw) {
    size_t cap = raw.size() + 32;
    for (int tries = 0; tries < 4; ++tries) {
        std::string out(cap, '\0');
        quaderno_err_t rc = quaderno_norm_remote_path(raw.c_str(), out.data(), out.size());
        if (rc == QUADERNO_OK) {
            out.resize(std::strlen(out.c_str()));
            return out;
        }
        if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
            cap *= 2;
            continue;
        }
        detail::throw_code(rc, "failed to normalize remote path");
    }
    throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "remote path exceeds limit");
}

/**
 * Derive the QUADERNO USB Ethernet IPv6 link-local address from its numeric serial number.
 *
 * @param serial Non-empty ASCII decimal device serial string (e.g. "850000302014492").
 * @return Formatted IPv6 link-local literal ("fe80::xxxx:xxxx:xxxx:xxxx").
 * @throws InvalidArgError if serial is empty or contains non-digit characters.
 */
inline std::string ipv6_from_serial(const std::string &serial) {
    char buf[64]{};
    quaderno_err_t rc = quaderno_ipv6_from_serial(serial.c_str(), buf, sizeof(buf));
    if (rc != QUADERNO_OK) {
        throw InvalidArgError(rc, "invalid numeric QUADERNO serial: " + serial);
    }
    return buf;
}

/**
 * Check whether an IP literal is a usable LAN/routable Wi-Fi address (SSRF guard).
 *
 * Rejects loopback, unspecified, multicast, link-local, scoped ('%'), and reserved IPs.
 *
 * @param addr IPv4 or IPv6 literal string (optional "[...]" brackets permitted).
 * @return True if safe and usable for Wi-Fi connections, false otherwise.
 */
inline bool is_wifi_addr(const std::string &addr) {
    return quaderno_is_wifi_addr(addr.c_str()) != 0;
}

/**
 * Decode a canonical Base64 UTF-8 Wi-Fi SSID returned by the device API.
 *
 * Returns raw unchanged when it is plain text, non-canonical Base64, invalid UTF-8,
 * or decodes to control characters.
 *
 * @param raw Raw SSID string from the device API.
 * @return Decoded UTF-8 SSID, or raw verbatim when not canonical Base64.
 */
inline std::string decode_ssid(const std::string &raw) {
    size_t cap = raw.size() + 64;
    for (int tries = 0; tries < 4; ++tries) {
        std::string out(cap, '\0');
        quaderno_err_t rc = quaderno_decode_ssid(raw.c_str(), out.data(), out.size());
        if (rc == QUADERNO_OK) {
            out.resize(std::strlen(out.c_str()));
            return out;
        }
        if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
            cap *= 2;
            continue;
        }
        break;
    }
    return raw;
}

/**
 * Validate that name is a safe single local filename component (path-traversal guard).
 *
 * Rejects empty strings, ".", "..", path separators, NUL/C0/DEL control bytes, and
 * (on Windows) illegal filename characters, trailing space/dot, and reserved DOS names.
 *
 * @param name Candidate local filename or folder name.
 * @return True if safe to join onto a local directory path, false otherwise.
 */
inline bool safe_local_name(const std::string &name) {
    return quaderno_safe_local_name(name.c_str()) != 0;
}

/**
 * Fail-closed terminal escape sanitizer for untrusted device strings.
 *
 * Escapes embedded NULs, C0/C1 control bytes (including ANSI ESC and stray 8-bit C1),
 * and Unicode BiDi / line-separator controls while preserving newlines, tabs, and
 * valid printable UTF-8. Never silently returns unsanitized text on failure.
 *
 * @param text Untrusted string to prepare for terminal display.
 * @return Sanitized string safe to print to a TTY.
 * @throws BufferTooSmallError if sanitized output exceeds growth limits.
 * @throws Error on underlying C sanitizer failure (e.g. out of memory).
 */
inline std::string sanitize_terminal(const std::string &text) {
    /* Strip embedded NULs into \x00 before passing C-string to C sanitizer */
    std::string cleaned;
    cleaned.reserve(text.size());
    for (unsigned char c : text) {
        if (c == '\0') cleaned += "\\x00";
        else cleaned.push_back(static_cast<char>(c));
    }
    size_t cap = cleaned.size() * 4 + 16;
    for (int tries = 0; tries < 4; ++tries) {
        std::string out(cap, '\0');
        quaderno_err_t rc = quaderno_sanitize_terminal(cleaned.c_str(), out.data(), out.size());
        if (rc == QUADERNO_OK) {
            out.resize(std::strlen(out.c_str()));
            return out;
        }
        if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
            cap *= 2;
            continue;
        }
        detail::throw_code(rc, "terminal sanitization failed");
    }
    throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "sanitized terminal output too large");
}

/**
 * Resolve the OS-default credentials directory path ($QUADERNO_CONFIG, XDG, or APPDATA).
 *
 * @return Default credentials directory path, or "" if required environment variables are unset.
 */
inline std::string default_config_dir() {
    detail::UniqueCString p(quaderno_default_config_dir());
    return p ? std::string(p.get()) : "";
}

/**
 * Inspect stored credentials metadata without exposing private keys or raw filenames.
 *
 * Reports whether credentials and a valid TLS certificate pin exist on disk, along with
 * any cached serial number, validated Wi-Fi address, and canonical X.509 DER certificate.
 * Fails closed with CertificateError if an on-disk certificate pin file is corrupt.
 *
 * @param config_dir Credentials directory (empty string uses default_config_dir()).
 * @return Populated CredsInfo (booleans false and strings/vectors empty when unpaired).
 * @throws CertificateError if the stored certificate pin file is corrupt.
 * @throws Error on allocation or unexpected I/O error.
 */
inline CredsInfo inspect_credentials(const std::string &config_dir = "") {
    quaderno_creds_info_t raw{};
    auto guard = detail::make_scope_guard([&]() noexcept { quaderno_creds_info_free(&raw); });
    quaderno_error_t err{};
    quaderno_err_t rc = quaderno_creds_inspect(
        config_dir.empty() ? nullptr : config_dir.c_str(), &raw, &err);
    if (rc != QUADERNO_OK) throw_error(err);
    CredsInfo info;
    info.has_credentials = (raw.has_credentials != 0);
    info.has_pinned_cert = (raw.has_pinned_cert != 0);
    info.serial = raw.serial;
    info.cached_wifi_addr = raw.wifi_addr;
    if (raw.pinned_cert_der && raw.pinned_cert_len > 0) {
        info.pinned_cert_der.assign(raw.pinned_cert_der,
                                    raw.pinned_cert_der + raw.pinned_cert_len);
    }
    return info;
}

/**
 * Discover a reachable QUADERNO device over USB, Wi-Fi, or a custom discovery backend.
 *
 * In QUADERNO_CONN_AUTO mode, probes OS-native USB first (automatically sending the
 * CDC-ACM -> ECM/RNDIS mode-switch command when needed) and falls back to Wi-Fi
 * (probing cached_wifi_addr first, then Bonjour/Avahi/UDP mDNS). When pinned_cert is
 * non-empty, Wi-Fi candidates are verified against the pinned X.509 certificate over
 * TLS 1.2+ before returning.
 *
 * @param mode             Discovery mode (AUTO, USB, or MDNS; DIRECT throws InvalidArgError).
 * @param serial_hint      Optional device serial to disambiguate multiple devices.
 * @param timeout_ms       Timeout in ms (0 uses backend defaults: USB 15 s, Wi-Fi 5 s).
 * @param cached_wifi_addr Optional cached Wi-Fi IP to probe before browsing mDNS.
 * @param pinned_cert      Optional X.509 DER certificate for TLS 1.2 pin verification.
 * @param custom_discovery Optional custom discovery backend (caller retains ownership).
 * @return Connectable device address (e.g. "fe80::...%en8" or "192.168.1.42").
 * @throws DeviceNotFoundError, SerialModeError, DeviceUnreachableError, InvalidArgError, or Error.
 */
inline std::string discover(quaderno_conn_mode_t mode = QUADERNO_CONN_AUTO,
                            const std::string &serial_hint = "",
                            int timeout_ms = 0,
                            const std::string &cached_wifi_addr = "",
                            const std::vector<uint8_t> &pinned_cert = {},
                            quaderno_discovery_t *custom_discovery = nullptr) {
    quaderno_discover_opts_t opts{};
    quaderno_discover_opts_init(&opts);
    opts.mode = mode;
    opts.serial_hint = serial_hint.empty() ? nullptr : serial_hint.c_str();
    opts.cached_wifi_addr = cached_wifi_addr.empty() ? nullptr : cached_wifi_addr.c_str();
    opts.pinned_cert_der = pinned_cert.empty() ? nullptr : pinned_cert.data();
    opts.pinned_cert_len = pinned_cert.size();
    opts.timeout_ms = timeout_ms;
    opts.discovery = custom_discovery;

    char addr[256]{};
    char err_msg[256]{};
    quaderno_err_t rc = quaderno_discover_ex(&opts, addr, sizeof(addr), err_msg, sizeof(err_msg));
    if (rc != QUADERNO_OK) {
        quaderno_error_t e{};
        e.code = rc;
        const char *msg = err_msg[0] ? err_msg : "device discovery failed";
        size_t mlen = std::strlen(msg);
        if (mlen >= sizeof(e.message)) mlen = sizeof(e.message) - 1;
        std::memcpy(e.message, msg, mlen);
        e.message[mlen] = '\0';
        throw_error(e);
    }
    return addr;
}

/**
 * Pair with a QUADERNO device and persist credentials to opts.config_dir.
 *
 * Runs the full 4-step challenge/response pairing flow, captures the device's X.509
 * leaf certificate (failing closed if absent or invalid), verifies authenticated TLS
 * login against the pinned certificate, and atomically persists client_id, private key
 * (0600), certificate pin, and serial metadata to opts.config_dir.
 *
 * Exceptions thrown by pin_provider are safely captured across the C callback
 * boundary (no UB unwinding through C frames) and rethrown after C cleanup.
 *
 * @param opts         Pairing options (config_dir, addr, conn_mode, serial_hint, transport, discovery).
 *                     Ownership of opts.transport and opts.discovery (if set) transfers immediately
 *                     to quaderno_pair() (destroyed even on error), matching Device construction.
 * @param pin_provider Invoked at step 3 to obtain the 8-digit on-screen PIN (return std::nullopt to cancel).
 * @param force        Pass true to overwrite existing credentials in config_dir.
 * @throws WrongPinError, PairingError, AuthError, CertificateError, ConnectError, or any exception from pin_provider.
 */
inline void pair(const quaderno_options_t &opts,
                 std::function<std::optional<std::string>()> pin_provider,
                 bool force = false) {
    detail::PinCallbackState state{std::move(pin_provider), nullptr};
    auto cb = [](char *pin_out, size_t pin_cap, void *ud) noexcept -> int {
        auto *st = static_cast<detail::PinCallbackState *>(ud);
        try {
            auto pin = st->fn();
            auto wipe = detail::make_scope_guard([&]() noexcept {
                if (pin && !pin->empty()) {
                    volatile unsigned char *p =
                        reinterpret_cast<volatile unsigned char *>(&(*pin)[0]);
                    for (size_t i = 0; i < pin->size(); ++i) p[i] = 0;
                }
            });
            if (!pin || pin->size() >= pin_cap) return -1;
            std::memcpy(pin_out, pin->data(), pin->size() + 1);
            return 0;
        } catch (...) {
            st->eptr = std::current_exception();
            return -1;
        }
    };
    quaderno_options_t local = opts;
    if (local.struct_size == 0) local.struct_size = sizeof(local);
    quaderno_error_t err{};
    quaderno_err_t rc = quaderno_pair(&local, cb, &state, force ? 1 : 0, &err);
    if (state.eptr) std::rethrow_exception(state.eptr);
    if (rc != QUADERNO_OK) throw_error(err);
}

/* --- Device session RAII wrapper -----------------------------------------------
 *
 * Move-only RAII wrapper owning a `quaderno_t *` via std::unique_ptr with
 * `quaderno_free` as deleter:
 *   - All C out-structs/buffers are guarded by ScopeGuard / UniqueCString so
 *     C++ allocations remain leak-free even if std::bad_alloc is thrown.
 *   - Streaming write callbacks catch C++ exceptions into std::exception_ptr
 *     and rethrow cleanly after the C function returns.
 *   - Calling methods on a moved-from Device throws quaderno::InvalidArgError
 *     instead of dereferencing NULL (check `static_cast<bool>(dev)` if unsure).
 */

class Device {
public:
    /**
     * Create (and optionally authenticate) a QUADERNO session.
     *
     * Loads credentials and the pinned TLS certificate from opts.config_dir (or uses
     * explicit in-memory credentials if provided), resolves the device address via
     * opts.addr or automatic USB/Wi-Fi discovery, and enforces TLS 1.2+ certificate
     * pinning on all HTTPS requests. When auto_auth is true, immediately performs the
     * RSA-SHA256 challenge/response login before returning.
     *
     * @param opts      C session options. Ownership of opts.transport and opts.discovery
     *                  (if set) transfers immediately to the underlying C handle even if
     *                  construction throws.
     * @param auto_auth True to call quaderno_connect() (authenticates immediately);
     *                  false to call quaderno_new() (defers authentication).
     * @throws ConnectError, AuthError, CertificateError, InvalidArgError, or Error on failure.
     */
    explicit Device(const quaderno_options_t &opts, bool auto_auth = true) {
        quaderno_options_t local = opts;
        if (local.struct_size == 0) local.struct_size = sizeof(local);
        quaderno_error_t err{};
        dev_.reset(auto_auth ? quaderno_connect(&local, &err) : quaderno_new(&local, &err));
        if (!dev_) throw_error(err);
    }

    /** Close the underlying transport and release all session resources. */
    ~Device() = default;

    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;

    /**
     * Move-construct a Device, transferring ownership of the underlying C session handle.
     *
     * @param other Source Device (left empty; `static_cast<bool>(other)` becomes false).
     */
    Device(Device &&other) noexcept = default;

    /**
     * Move-assign a Device, releasing any current session and taking ownership from other.
     *
     * @param other Source Device (left empty).
     * @return Reference to `*this`.
     */
    Device &operator=(Device &&other) noexcept = default;

    /**
     * Test whether this Device owns an active underlying session handle (false if moved-from).
     *
     * @return True if the underlying quaderno_t handle is non-null.
     */
    explicit operator bool() const noexcept { return static_cast<bool>(dev_); }

    /**
     * Access the raw underlying C session handle (non-owning).
     *
     * @return Underlying `quaderno_t *`, or nullptr if moved-from.
     */
    quaderno_t *raw() const noexcept { return dev_.get(); }

    /**
     * Return the resolved device address (e.g. "fe80::...%en8" or "192.168.1.42").
     *
     * @return Resolved host/IP string, or "" if moved-from.
     */
    std::string addr() const { return dev_ ? quaderno_addr(dev_.get()) : ""; }

    /* --- Auth, keep-alive & pre-auth info --- */

    /**
     * Perform RSA-SHA256 challenge-response authentication over HTTPS :8443.
     *
     * Required when the Device was constructed with `auto_auth = false` before invoking
     * any authenticated endpoint. Stores the session cookie internally.
     *
     * @throws NotPairedError if client_id or private key is missing.
     * @throws LoginError if authentication is rejected by the device.
     * @throws CertificateError if TLS certificate pinning fails.
     * @throws ConnectError, CryptoError, ProtocolError, or InvalidArgError on failure.
     */
    void authenticate() { check(quaderno_authenticate(dev_.get())); }

    /**
     * Verify authenticated connectivity and keep-alive reachability via GET /ping.
     *
     * @throws LoginError if the session is unauthenticated or re-authentication fails.
     * @throws ConnectError, CertificateError, RequestError, or InvalidArgError on failure.
     */
    void ping() { check(quaderno_ping(dev_.get())); }

    /**
     * Query the tablet's Web API version string (e.g. "2.1"), growing the buffer automatically.
     *
     * @return Web API version string.
     * @throws LoginError, ConnectError, CertificateError, ProtocolError, BufferTooSmallError, or InvalidArgError.
     */
    std::string api_version() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_api_version(dev_.get(), buf, cap);
        }, 64);
    }

    /**
     * Query pre-auth hardware metadata via GET :8080/register/information.
     *
     * Safe to call on an unauthenticated handle created with `auto_auth = false`.
     * Routes through the session's transport and closes any open HTTPS keep-alive socket first.
     *
     * @return Hardware metadata (model_name, serial_number, sku_code, device_color).
     * @throws ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    DeviceInfo device_info() {
        quaderno_device_info_t info{};
        check(quaderno_device_info(dev_.get(), &info));
        return DeviceInfo::from_c(info);
    }

    /**
     * Query the pre-auth hardware serial number via GET :8080/register/serial_number.
     *
     * @return Device serial number string.
     * @throws ConnectError, ProtocolError, RequestError, BufferTooSmallError, or InvalidArgError.
     */
    std::string serial_number() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_serial_number(dev_.get(), buf, cap);
        }, 64);
    }

    /* --- Lookup, listing, walk & search --- */

    /**
     * Resolve a remote device path (e.g. "Notes/a.pdf" or "Document/Notes/a.pdf") to its Entry.
     *
     * Normalizes path automatically so the leading "Document/" prefix is optional.
     *
     * @param path Remote document or folder path.
     * @param v2   True to use the v2 endpoint (`/resolve/entry/path/...`, includes ext_id).
     * @return Resolved Entry metadata.
     * @throws NotFoundError if no entry exists at path.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    Entry resolve(const std::string &path, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_resolve(dev_.get(), path.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

    /**
     * Resolve a remote path, returning `std::nullopt` instead of throwing on HTTP 404.
     *
     * @param path Remote document or folder path.
     * @param v2   True to use the v2 resolve endpoint.
     * @return Resolved Entry, or `std::nullopt` if the path does not exist.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on non-404 errors.
     */
    std::optional<Entry> try_resolve(const std::string &path, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        quaderno_err_t rc = quaderno_resolve(dev_.get(), path.c_str(), v2 ? 1 : 0, &raw);
        if (rc == QUADERNO_ERR_NOT_FOUND) return std::nullopt;
        check(rc);
        return Entry::from_c(raw);
    }

    /**
     * Resolve an entry by its external integration ID via GET /resolve/entry/ext_id/{ext_id}.
     *
     * @param ext_id External integration identifier.
     * @return Resolved Entry metadata.
     * @throws NotFoundError if no entry matches ext_id.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    Entry resolve_ext_id(const std::string &ext_id) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_resolve_ext_id(dev_.get(), ext_id.c_str(), &raw));
        return Entry::from_c(raw);
    }

    /**
     * Fetch full metadata for a document by its document ID.
     *
     * @param doc_id Document ID.
     * @param v2     True to query `/documents2/{doc_id}`, false for `/documents/{doc_id}`.
     * @return Document Entry metadata.
     * @throws NotFoundError if doc_id does not exist.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    Entry get_document(const std::string &doc_id, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_get_document(dev_.get(), doc_id.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

    /**
     * Fetch metadata for a folder by its folder ID.
     *
     * @param folder_id Folder ID (or "root").
     * @param v2        True to query `/folders2/{folder_id}`, false for `/folders/{folder_id}`.
     * @return Folder Entry metadata.
     * @throws NotFoundError if folder_id does not exist.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    Entry get_folder(const std::string &folder_id, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_get_folder(dev_.get(), folder_id.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

    /**
     * List all entries directly inside a folder, automatically paginating and deduplicating.
     *
     * @param folder_id  Folder ID ("root" for the Document root).
     * @param v2         True to use `/entries2`, false for `/entries`.
     * @param order_type Optional sort order (e.g. "entry_name_asc"), or empty for device default.
     * @param fields     Optional comma-separated field projection, or empty for all fields.
     * @return Vector of direct child entries in folder_id.
     * @throws NotFoundError if folder_id does not exist.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError on failure.
     */
    std::vector<Entry> list_folder(const std::string &folder_id, bool v2 = false,
                                   const std::string &order_type = "",
                                   const std::string &fields = "") {
        quaderno_entry_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_list_free(&raw); });
        check(quaderno_list_folder(dev_.get(), folder_id.c_str(), v2 ? 1 : 0,
                                   order_type.empty() ? nullptr : order_type.c_str(),
                                   fields.empty() ? nullptr : fields.c_str(), &raw));
        std::vector<Entry> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Entry::from_c(raw.items[i]));
        return out;
    }

    /**
     * Perform an iterative, cycle-safe depth-first traversal of a remote folder subtree.
     *
     * Enforces bounded folder depth (128 levels) and entry count (100,000 entries) to
     * protect callers against corrupt or malicious folder cycles on the server.
     *
     * @param folder_id Starting folder ID (defaults to "root").
     * @param v2        True to list using v2 endpoints (`/entries2`).
     * @return Pre-order flat list of all descendant folders and documents.
     * @throws ProtocolError if folder depth or total entry safety limits are exceeded.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError on failure.
     */
    std::vector<Entry> walk(const std::string &folder_id = "root", bool v2 = false) {
        static constexpr size_t kMaxWalkDepth = 128;
        static constexpr size_t kMaxWalkEntries = 100000;
        struct WalkFrame {
            std::vector<Entry> entries;
            size_t idx = 0;
        };
        std::vector<Entry> out;
        std::unordered_set<std::string> seen;
        std::vector<WalkFrame> stack;
        if (seen.insert(folder_id).second) {
            stack.push_back(WalkFrame{list_folder(folder_id, v2), 0});
        }
        while (!stack.empty()) {
            auto &top = stack.back();
            if (top.idx >= top.entries.size()) {
                stack.pop_back();
                continue;
            }
            Entry e = std::move(top.entries[top.idx++]);
            bool descend = e.is_folder() && !e.id.empty() && seen.insert(e.id).second;
            std::string child_id = descend ? e.id : std::string{};
            out.push_back(std::move(e));
            if (out.size() > kMaxWalkEntries) {
                throw ProtocolError(QUADERNO_ERR_PROTOCOL, "walk entry limit exceeded");
            }
            if (descend) {
                if (stack.size() >= kMaxWalkDepth) {
                    throw ProtocolError(QUADERNO_ERR_PROTOCOL, "walk folder depth limit exceeded");
                }
                stack.push_back(WalkFrame{list_folder(child_id, v2), 0});
            }
        }
        return out;
    }

    /**
     * Search documents by metadata, full text, or annotation marks with automatic pagination.
     *
     * @param keyword Search query string.
     * @param opts    Optional C search filter options (initialize via quaderno_search_opts_init();
     *                nullptr uses document_meta / all / unlimited / v1).
     * @return Vector of matching Entry records.
     * @throws InvalidArgError, LoginError, ConnectError, ProtocolError, or RequestError on failure.
     */
    std::vector<Entry> search(const std::string &keyword,
                              const quaderno_search_opts_t *opts = nullptr) {
        quaderno_entry_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_list_free(&raw); });
        check(quaderno_search(dev_.get(), keyword.c_str(), opts, &raw));
        std::vector<Entry> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Entry::from_c(raw.items[i]));
        return out;
    }

    /* --- Documents & folders CRUD, transfer, annotations & attributes --- */

    /**
     * Download a document's PDF bytes (or a specific byte range) into memory.
     *
     * For large PDFs where O(1) memory streaming to disk is preferred, call C
     * `quaderno_download()` directly with `raw()`.
     *
     * @param doc_id      Document ID to download.
     * @param range_start Inclusive start byte offset for HTTP Range, or -1 for full download.
     * @param range_end   Inclusive end byte offset for HTTP Range, or -1 for open-ended/full.
     * @return Downloaded raw document bytes.
     * @throws NotFoundError if doc_id does not exist.
     * @throws InvalidArgError if the byte range is invalid.
     * @throws IoError, ConnectError, LoginError, ProtocolError, RequestError, or std::bad_alloc.
     */
    std::vector<uint8_t> download(const std::string &doc_id,
                                  int64_t range_start = -1, int64_t range_end = -1) {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download(dev_.get(), doc_id.c_str(), range_start, range_end,
                                              vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    /**
     * Create a new document and upload its PDF bytes from a C read callback in 8 MiB chunks.
     *
     * Automatically deletes the placeholder document on the device if the upload fails.
     *
     * @param parent_folder_id Destination parent folder ID (e.g. "root").
     * @param file_name        Remote filename (must end with ".pdf").
     * @param total_bytes      Exact total stream length in bytes (>= 0).
     * @param cb               Non-null C read callback supplying bytes.
     * @param userdata         Opaque context pointer passed to cb.
     * @param ext_id           Optional external integration ID (empty omits ext_id).
     * @return Newly created document ID.
     * @throws ExistsError if file_name already exists in parent_folder_id.
     * @throws StorageFullError if device storage is insufficient.
     * @throws IoError, ProtocolError, InvalidArgError, LoginError, ConnectError, or RequestError.
     */
    std::string upload_stream(const std::string &parent_folder_id, const std::string &file_name,
                              int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                              const std::string &ext_id = "") {
        char doc_id[128]{};
        check(quaderno_upload_stream(dev_.get(), parent_folder_id.c_str(), file_name.c_str(),
                                     ext_id.empty() ? nullptr : ext_id.c_str(),
                                     total_bytes, cb, userdata, doc_id, sizeof(doc_id)));
        return doc_id;
    }

    /**
     * Create a new document and upload a local PDF file in 8 MiB chunks.
     *
     * Supports automatic file-offset rewind if the device acknowledges a partial chunk,
     * and deletes the placeholder document if the upload fails.
     *
     * @param parent_folder_id Destination parent folder ID (e.g. "root").
     * @param file_name        Remote filename (must end with ".pdf").
     * @param local_path       Path to a readable local regular PDF file.
     * @param ext_id           Optional external integration ID (empty omits ext_id).
     * @return Newly created document ID.
     * @throws IoError if local_path cannot be opened or is not a regular file.
     * @throws ExistsError if file_name already exists in parent_folder_id.
     * @throws StorageFullError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    std::string upload_file(const std::string &parent_folder_id, const std::string &file_name,
                            const std::string &local_path, const std::string &ext_id = "") {
        char doc_id[128]{};
        check(quaderno_upload_file(dev_.get(), parent_folder_id.c_str(), file_name.c_str(),
                                   ext_id.empty() ? nullptr : ext_id.c_str(),
                                   local_path.c_str(), doc_id, sizeof(doc_id)));
        return doc_id;
    }

    /**
     * Overwrite an existing document's PDF contents in place from a local regular file.
     *
     * @param doc_id          Target document ID.
     * @param local_path      Path to a readable local regular PDF file.
     * @param target_revision Optional optimistic-concurrency revision guard (empty skips check).
     * @param file_hash       Optional expected file hash guard (empty skips check).
     * @return Server upload acknowledgment including the new file_revision.
     * @throws LockedError if the document is currently open in the tablet viewer.
     * @throws StorageFullError if device storage is insufficient.
     * @throws IoError, NotFoundError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    UploadResult replace_file(const std::string &doc_id, const std::string &local_path,
                              const std::string &target_revision = "",
                              const std::string &file_hash = "") {
        quaderno_upload_result_t res{};
        check(quaderno_replace_file(dev_.get(), doc_id.c_str(), local_path.c_str(),
                                    target_revision.empty() ? nullptr : target_revision.c_str(),
                                    file_hash.empty() ? nullptr : file_hash.c_str(), &res));
        return UploadResult::from_c(res);
    }

    /**
     * Rename, move, and/or update the external ID of an existing document.
     *
     * @param doc_id           Document ID to update.
     * @param file_name        Optional new filename (`std::nullopt` leaves unchanged).
     * @param parent_folder_id Optional destination parent folder ID (`std::nullopt` leaves unchanged).
     * @param ext_id           Optional new external ID (`std::nullopt` leaves unchanged).
     * @throws ExistsError if the target name collides with an existing entry.
     * @throws LockedError if the document is open in the viewer.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError on failure.
     */
    void update_document(const std::string &doc_id,
                         const std::optional<std::string> &file_name = std::nullopt,
                         const std::optional<std::string> &parent_folder_id = std::nullopt,
                         const std::optional<std::string> &ext_id = std::nullopt) {
        check(quaderno_update_document(dev_.get(), doc_id.c_str(),
                                       file_name ? file_name->c_str() : nullptr,
                                       parent_folder_id ? parent_folder_id->c_str() : nullptr,
                                       ext_id ? ext_id->c_str() : nullptr));
    }

    /**
     * Copy an existing document into a destination folder under a new filename.
     *
     * @param doc_id           Source document ID.
     * @param parent_folder_id Destination folder ID.
     * @param file_name        Destination filename.
     * @return Document ID of the newly created copy.
     * @throws ExistsError, StorageFullError, NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string copy_document(const std::string &doc_id, const std::string &parent_folder_id,
                              const std::string &file_name) {
        char new_id[128]{};
        check(quaderno_copy_document(dev_.get(), doc_id.c_str(), parent_folder_id.c_str(),
                                     file_name.c_str(), new_id, sizeof(new_id)));
        return new_id;
    }

    /**
     * Delete a document from the device.
     *
     * @param doc_id          Document ID to delete.
     * @param target_revision Optional optimistic-concurrency revision guard (empty skips check).
     * @throws NotFoundError if doc_id does not exist.
     * @throws LockedError if the document is currently open in the viewer.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError on failure.
     */
    void delete_document(const std::string &doc_id, const std::string &target_revision = "") {
        check(quaderno_delete_document(dev_.get(), doc_id.c_str(),
                                       target_revision.empty() ? nullptr : target_revision.c_str()));
    }

    /**
     * Create a new folder inside parent_folder_id.
     *
     * @param parent_folder_id Parent folder ID (e.g. "root").
     * @param folder_name      New folder display name.
     * @param ext_id           Optional external integration ID (empty omits ext_id).
     * @return Newly created folder ID.
     * @throws ExistsError if folder_name already exists in parent_folder_id.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError on failure.
     */
    std::string create_folder(const std::string &parent_folder_id, const std::string &folder_name,
                              const std::string &ext_id = "") {
        char fid[128]{};
        check(quaderno_create_folder(dev_.get(), parent_folder_id.c_str(), folder_name.c_str(),
                                     ext_id.empty() ? nullptr : ext_id.c_str(),
                                     fid, sizeof(fid)));
        return fid;
    }

    /**
     * Rename, move, and/or update the external ID of an existing folder.
     *
     * @param folder_id        Folder ID to update.
     * @param folder_name      Optional new folder name (`std::nullopt` leaves unchanged).
     * @param parent_folder_id Optional destination parent folder ID (`std::nullopt` leaves unchanged).
     * @param ext_id           Optional new external ID (`std::nullopt` leaves unchanged).
     * @throws ExistsError, NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void update_folder(const std::string &folder_id,
                       const std::optional<std::string> &folder_name = std::nullopt,
                       const std::optional<std::string> &parent_folder_id = std::nullopt,
                       const std::optional<std::string> &ext_id = std::nullopt) {
        check(quaderno_update_folder(dev_.get(), folder_id.c_str(),
                                     folder_name ? folder_name->c_str() : nullptr,
                                     parent_folder_id ? parent_folder_id->c_str() : nullptr,
                                     ext_id ? ext_id->c_str() : nullptr));
    }

    /**
     * Delete a folder from the device.
     *
     * @param folder_id Folder ID to delete.
     * @param force     True to recursively delete non-empty folders (`force_delete_flag="true"`).
     * @throws NotFoundError if folder_id does not exist.
     * @throws LockedError if a contained document is open in the viewer.
     * @throws RequestError (e.g. code "40018" when non-empty and force == false), LoginError, ConnectError, or InvalidArgError.
     */
    void delete_folder(const std::string &folder_id, bool force = false) {
        check(quaderno_delete_folder(dev_.get(), folder_id.c_str(), force ? 1 : 0));
    }

    /**
     * Download the raw annotation overlay bytes for a specific 1-based page of a document.
     *
     * @param doc_id Document ID.
     * @param page   1-based page number (must be >= 1).
     * @return Raw annotation bytes returned by the device.
     * @throws InvalidArgError if page < 1.
     * @throws NotFoundError, IoError, LoginError, ConnectError, RequestError, or std::bad_alloc.
     */
    std::vector<uint8_t> download_annotation(const std::string &doc_id, int page) {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download_annotation(dev_.get(), doc_id.c_str(), page,
                                                         vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    /**
     * Fetch custom JSON attributes attached to a document.
     *
     * @param doc_id Document ID.
     * @return Raw JSON attribute payload string.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string get_attribute_json(const std::string &doc_id) {
        char *raw = nullptr;
        check(quaderno_get_attribute_json(dev_.get(), doc_id.c_str(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Replace custom JSON attributes attached to a document.
     *
     * @param doc_id Document ID.
     * @param json   JSON object string.
     * @throws NotFoundError, LockedError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void set_attribute_json(const std::string &doc_id, const std::string &json) {
        check(quaderno_set_attribute_json(dev_.get(), doc_id.c_str(), json.c_str()));
    }

    /**
     * Delete custom attributes attached to a document.
     *
     * @param doc_id Document ID.
     * @throws NotFoundError, LockedError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void delete_attribute(const std::string &doc_id) {
        check(quaderno_delete_attribute(dev_.get(), doc_id.c_str()));
    }

    /* --- Viewer & note templates --- */

    /**
     * Open a document on the QUADERNO screen.
     *
     * @param doc_id Document ID to display.
     * @param page   1-based page number to jump to, or <= 0 to reopen the last viewed page.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void open(const std::string &doc_id, int page = 0) {
        check(quaderno_open(dev_.get(), doc_id.c_str(), page));
    }

    /**
     * Display a confirmation dialog on the tablet before opening a document.
     *
     * @param doc_id Document ID to open if the user confirms.
     * @param page   1-based target page, or <= 0 for last viewed page.
     * @param dialog Confirmation dialog title, message, and button captions.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void open_confirm(const std::string &doc_id, int page, const ConfirmDialog &dialog) {
        auto c = dialog.to_c();
        check(quaderno_open_confirm(dev_.get(), doc_id.c_str(), page, &c));
    }

    /**
     * Switch the tablet viewer to the top-level documents browser.
     *
     * @param view_type  Display layout ("list" or "grid").
     * @param order_type Sort key (e.g. "reading_date_desc").
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void show_documents_view(const std::string &view_type = "list",
                             const std::string &order_type = "reading_date_desc") {
        check(quaderno_show_documents_view(dev_.get(), view_type.c_str(), order_type.c_str()));
    }

    /**
     * Switch the tablet viewer to display a specific folder.
     *
     * @param folder_id  Target folder ID.
     * @param view_type  Display layout ("list" or "grid").
     * @param order_type Sort key (e.g. "entry_name_asc").
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void show_folder_view(const std::string &folder_id,
                          const std::string &view_type = "list",
                          const std::string &order_type = "entry_name_asc") {
        check(quaderno_show_folder_view(dev_.get(), folder_id.c_str(),
                                        view_type.c_str(), order_type.c_str()));
    }

    /**
     * Query the currently displayed viewer orientation, mode, and open panes.
     *
     * Automatically normalizes the firmware "portlait" typo to "portrait".
     *
     * @return Current Viewing snapshot (empty `views` if no document is open).
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    Viewing current_viewing() {
        quaderno_viewing_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_viewing_free(&raw); });
        check(quaderno_current_viewing(dev_.get(), &raw));
        return Viewing::from_c(raw);
    }

    /**
     * Retrieve the list of preset annotation mark patterns (e.g. "star", "asterisk").
     *
     * @return Vector of preset mark pattern names.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    std::vector<std::string> preset_marks() {
        char **marks = nullptr;
        size_t count = 0;
        auto guard = detail::make_scope_guard([&]() noexcept {
            quaderno_string_list_free(marks, count);
        });
        check(quaderno_preset_marks(dev_.get(), &marks, &count));
        std::vector<std::string> out;
        out.reserve(count);
        for (size_t i = 0; i < count; ++i) out.emplace_back(marks[i]);
        return out;
    }

    /**
     * List all built-in and user-installed note templates on the device.
     *
     * @return Vector of Template descriptors.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    std::vector<Template> list_templates() {
        quaderno_template_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_template_list_free(&raw); });
        check(quaderno_list_templates(dev_.get(), &raw));
        std::vector<Template> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Template::from_c(raw.items[i]));
        return out;
    }

    /**
     * Fetch metadata for a single note template by ID.
     *
     * @param template_id Note template identifier.
     * @return Template metadata.
     * @throws NotFoundError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    Template get_template(const std::string &template_id) {
        quaderno_template_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_template_free(&raw); });
        check(quaderno_get_template(dev_.get(), template_id.c_str(), &raw));
        return Template::from_c(raw);
    }

    /**
     * Register and upload a local PDF file as a new user note template.
     *
     * @param template_name  Display name for the new template.
     * @param local_pdf_path Path to a readable local regular PDF file.
     * @return Newly created note template ID.
     * @throws IoError, StorageFullError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string upload_template(const std::string &template_name, const std::string &local_pdf_path) {
        char tid[128]{};
        check(quaderno_upload_template(dev_.get(), template_name.c_str(), local_pdf_path.c_str(),
                                       tid, sizeof(tid)));
        return tid;
    }

    /**
     * Rename a user-modifiable note template.
     *
     * @param template_id Target template ID.
     * @param new_name    Replacement display name.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void rename_template(const std::string &template_id, const std::string &new_name) {
        check(quaderno_rename_template(dev_.get(), template_id.c_str(), new_name.c_str()));
    }

    /**
     * Delete a user-modifiable note template.
     *
     * @param template_id Target template ID.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void delete_template(const std::string &template_id) {
        check(quaderno_delete_template(dev_.get(), template_id.c_str()));
    }

    /* --- System status, settings, Wi-Fi, pen buttons & certs --- */

    /**
     * Query battery charge percentage, charging state, and stylus battery telemetry.
     *
     * @return Populated `quaderno_battery_t` value struct (`level == -1` if absent).
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    quaderno_battery_t battery() {
        quaderno_battery_t b{};
        check(quaderno_battery(dev_.get(), &b));
        return b;
    }

    /**
     * Query total and available device storage capacity in bytes.
     *
     * @return Populated `quaderno_storage_t` value struct.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    quaderno_storage_t storage() {
        quaderno_storage_t s{};
        check(quaderno_storage(dev_.get(), &s));
        return s;
    }

    /**
     * Query firmware version and hardware model name, growing buffers dynamically if needed.
     *
     * @return FirmwareVersion containing version and model_name strings.
     * @throws BufferTooSmallError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    FirmwareVersion firmware_version() {
        size_t cap = 128;
        for (int tries = 0; tries < 5; ++tries) {
            std::string ver(cap, '\0'), model(cap, '\0');
            quaderno_err_t rc = quaderno_firmware_version(
                dev_.get(), ver.data(), ver.size(), model.data(), model.size());
            if (rc == QUADERNO_OK) {
                ver.resize(std::strlen(ver.c_str()));
                model.resize(std::strlen(model.c_str()));
                return {std::move(ver), std::move(model)};
            }
            if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
                cap *= 2;
                continue;
            }
            check(rc);
        }
        throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "firmware version exceeds buffer cap");
    }

    /**
     * Query the tablet's Wi-Fi MAC address string.
     *
     * @return MAC address string (e.g. "aa:bb:cc:dd:ee:ff").
     * @throws BufferTooSmallError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    std::string mac_address() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_mac_address(dev_.get(), buf, cap);
        }, 64);
    }

    /**
     * Fetch the current background document-processing status as raw JSON.
     *
     * @return Raw JSON status payload.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string document_process_json() {
        char *raw = nullptr;
        check(quaderno_document_process_json(dev_.get(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Abort an in-progress document job on the device.
     *
     * @param content_id Optional job content ID (empty aborts any active job).
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void abort_document_process(const std::string &content_id = "") {
        check(quaderno_abort_document_process(dev_.get(),
                                              content_id.empty() ? nullptr : content_id.c_str()));
    }

    /**
     * Fetch all device configuration settings as raw JSON.
     *
     * @param version Endpoint version: 1 = `/system/configs`, 2 = `/system/configs2`,
     *                anything else = `/system/configs3` (default).
     * @return Raw JSON configuration object.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string get_configs_json(int version = 3) {
        char *raw = nullptr;
        check(quaderno_get_configs_json(dev_.get(), version, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Read a single device configuration setting by key.
     *
     * Automatically handles wire key mappings (e.g. "use_mode" and "annotations_permission")
     * and dynamically grows the buffer if the value is large.
     *
     * @param key Configuration key (e.g. "owner", "timezone", "wifi").
     * @return Setting value string.
     * @throws NotFoundError, BufferTooSmallError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string get_config(const std::string &key) {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_get_config(dev_.get(), key.c_str(), buf, cap);
        }, 256);
    }

    /**
     * Update a single device configuration setting.
     *
     * @param key   Configuration key.
     * @param value New configuration value string.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void set_config(const std::string &key, const std::string &value) {
        check(quaderno_set_config(dev_.get(), key.c_str(), value.c_str()));
    }

    /**
     * Synchronize the device UTC clock using an ISO-8601 timestamp string.
     *
     * @param iso8601_utc Timestamp in UTC ISO-8601 format (e.g. "2026-12-03T12:00:00Z").
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void set_time(const std::string &iso8601_utc) {
        check(quaderno_set_time(dev_.get(), iso8601_utc.c_str()));
    }

    /**
     * Query the current Wi-Fi association state (SSID is Base64-decoded automatically).
     *
     * @return Connected/associated WifiAp status.
     * @throws WifiOffError if the device Wi-Fi radio is currently turned off.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    WifiAp wifi_state() {
        quaderno_wifi_ap_t ap{};
        check(quaderno_wifi_state(dev_.get(), &ap));
        return WifiAp::from_c(ap);
    }

    /**
     * Trigger a Wi-Fi access-point scan on the device and return visible networks.
     *
     * @return Vector of discovered WifiAp entries.
     * @throws WifiOffError if the device Wi-Fi radio is turned off.
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    std::vector<WifiAp> wifi_scan() {
        quaderno_wifi_ap_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_wifi_ap_list_free(&raw); });
        check(quaderno_wifi_scan(dev_.get(), &raw));
        std::vector<WifiAp> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(WifiAp::from_c(raw.items[i]));
        return out;
    }

    /**
     * Fetch saved Wi-Fi network profiles as raw JSON.
     *
     * @return Raw JSON access-point list.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string wifi_list_json() {
        char *raw = nullptr;
        check(quaderno_wifi_list_json(dev_.get(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Register a Wi-Fi network profile on the device.
     *
     * The serialized request JSON containing any passphrase is zeroized immediately after send.
     *
     * @param cfg C Wi-Fi configuration (initialize via quaderno_wifi_config_init();
     *            ssid and security are required).
     * @throws WifiOffError, InvalidArgError, LoginError, ConnectError, or RequestError.
     */
    void wifi_add(const quaderno_wifi_config_t &cfg) {
        quaderno_wifi_config_t local = cfg;
        if (local.struct_size == 0) local.struct_size = sizeof(local);
        check(quaderno_wifi_add(dev_.get(), &local));
    }

    /**
     * Delete a saved Wi-Fi network profile identified by SSID and security mode.
     *
     * @param ssid     Network SSID.
     * @param security Security mode ("nonsec", "psk", or "eap").
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void wifi_delete(const std::string &ssid, const std::string &security) {
        check(quaderno_wifi_delete(dev_.get(), ssid.c_str(), security.c_str()));
    }

    /**
     * Query stylus button assignments and/or available function choices as raw JSON.
     *
     * @param assigning_only True to request only current assignments (`assigning_only=true`).
     * @param choices_only   True to request only available choices (`choices_only=true`).
     * @return Raw JSON payload.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string pen_buttons_json(bool assigning_only = false, bool choices_only = false) {
        char *raw = nullptr;
        check(quaderno_pen_buttons_json(dev_.get(), assigning_only ? 1 : 0, choices_only ? 1 : 0, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Update stylus button function assignments.
     *
     * @param json JSON array/object payload for `/system/configs/pen_buttons_function`.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void set_pen_buttons_json(const std::string &json) {
        check(quaderno_set_pen_buttons_json(dev_.get(), json.c_str()));
    }

    /**
     * List installed CA or client certificates as raw JSON.
     *
     * @param client_certs False to list CA certificates, true to list client certificates.
     * @return Raw JSON certificate list.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string certs_json(bool client_certs = false) {
        char *raw = nullptr;
        check(quaderno_certs_json(dev_.get(), client_certs ? 1 : 0, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    /**
     * Install a CA certificate from raw DER/PEM bytes (Base64-encoded automatically).
     *
     * @param name     Display name for the certificate.
     * @param filename Certificate filename (e.g. "ca.pem").
     * @param data     Non-empty raw DER/PEM bytes.
     * @throws InvalidArgError, LoginError, ConnectError, or RequestError.
     */
    void install_ca_cert(const std::string &name, const std::string &filename,
                         const std::vector<uint8_t> &data) {
        check(quaderno_install_ca_cert(dev_.get(), name.c_str(), filename.c_str(),
                                       data.data(), data.size()));
    }

    /**
     * Install a PKCS#12 client certificate (request payload is zeroized after send).
     *
     * @param name     Display name for the certificate.
     * @param filename Certificate filename (e.g. "client.p12").
     * @param data     Non-empty raw PKCS#12 bytes.
     * @param password Optional PKCS#12 passphrase (empty string if none).
     * @throws InvalidArgError, LoginError, ConnectError, or RequestError.
     */
    void install_client_cert(const std::string &name, const std::string &filename,
                             const std::vector<uint8_t> &data, const std::string &password = "") {
        check(quaderno_install_client_cert(dev_.get(), name.c_str(), filename.c_str(),
                                           data.data(), data.size(), password.c_str()));
    }

    /**
     * Remove all installed CA and client certificates from the device.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void clear_certs() { check(quaderno_clear_certs(dev_.get())); }

    /* --- Controls, screenshots, diagnostics, firmware & misc --- */

    /**
     * Capture the current tablet e-paper display into memory as PNG or JPEG bytes.
     *
     * @param fmt Output format: "png" (default) or "jpeg"/"jpg".
     * @return Raw encoded image bytes.
     * @throws IoError, LoginError, ConnectError, RequestError, InvalidArgError, or std::bad_alloc.
     */
    std::vector<uint8_t> screenshot(const std::string &fmt = "png") {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_screenshot(dev_.get(), fmt.empty() ? nullptr : fmt.c_str(),
                                                vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    /**
     * Download the device diagnostic pastlog archive into memory.
     *
     * @return Raw pastlog archive bytes.
     * @throws IoError, LoginError, ConnectError, RequestError, InvalidArgError, or std::bad_alloc.
     */
    std::vector<uint8_t> download_pastlog() {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download_pastlog(dev_.get(), vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    /**
     * Put the device into standby sleep mode.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void sleep() { check(quaderno_sleep(dev_.get())); }

    /**
     * Wake the device from standby sleep mode.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void wake() { check(quaderno_wake(dev_.get())); }

    /**
     * Reboot the device.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void reboot() { check(quaderno_reboot(dev_.get())); }

    /**
     * Power off the device.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void shutdown() { check(quaderno_shutdown(dev_.get())); }

    /**
     * Reset all device settings to factory defaults.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void reset_configs() { check(quaderno_reset_configs(dev_.get())); }

    /**
     * Permanently erase all user documents stored on the device.
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void clear_documents() { check(quaderno_clear_documents(dev_.get())); }

    /**
     * Show a status indication dialog on the tablet screen.
     *
     * @param dialog         Dialog title, message, and button caption.
     * @param show_animation True to display a progress animation.
     * @return Indication ID for use with update_indication() / dismiss_indication().
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    std::string indicate(const Dialog &dialog, bool show_animation = false) {
        auto c = dialog.to_c();
        char id[128]{};
        check(quaderno_indicate(dev_.get(), &c, show_animation ? 1 : 0, id, sizeof(id)));
        return id;
    }

    /**
     * Update an active on-screen status indication dialog.
     *
     * @param indication_id  Identifier returned by indicate().
     * @param dialog         Replacement dialog title, message, and button caption.
     * @param show_animation True to display a progress animation.
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void update_indication(const std::string &indication_id, const Dialog &dialog,
                           bool show_animation = false) {
        auto c = dialog.to_c();
        check(quaderno_update_indication(dev_.get(), indication_id.c_str(), &c, show_animation ? 1 : 0));
    }

    /**
     * Dismiss an active on-screen status indication dialog.
     *
     * @param indication_id Identifier returned by indicate().
     * @throws NotFoundError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void dismiss_indication(const std::string &indication_id) {
        check(quaderno_dismiss_indication(dev_.get(), indication_id.c_str()));
    }

    /**
     * Query battery and uploaded package readiness before applying a firmware update.
     *
     * @return FirmwarePrecheck flags (`battery_ok` and `image_file_ok`).
     * @throws LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    FirmwarePrecheck firmware_precheck() {
        quaderno_firmware_precheck_t p{};
        check(quaderno_firmware_precheck(dev_.get(), &p));
        return FirmwarePrecheck::from_c(p);
    }

    /**
     * Upload a firmware update package (.pkg) from a local file in 8 MiB chunks.
     *
     * @param pkg_path Path to a readable local firmware package file.
     * @return Final UploadResult acknowledgment from the device.
     * @throws IoError, StorageFullError, LoginError, ConnectError, ProtocolError, RequestError, or InvalidArgError.
     */
    UploadResult upload_firmware(const std::string &pkg_path) {
        quaderno_upload_result_t res{};
        check(quaderno_upload_firmware(dev_.get(), pkg_path.c_str(), &res));
        return UploadResult::from_c(res);
    }

    /**
     * Trigger installation of the previously uploaded firmware package (reboots the device).
     *
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void start_firmware_update() { check(quaderno_start_firmware_update(dev_.get())); }

    /**
     * Notify the device of an external login result.
     *
     * @param success True to report "success", false to report "failure".
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void notify_login_result(bool success) {
        check(quaderno_notify_login_result(dev_.get(), success ? 1 : 0));
    }

    /**
     * Notify the device of an external logout result.
     *
     * @param success True to report "success", false to report "failure".
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void notify_logout_result(bool success) {
        check(quaderno_notify_logout_result(dev_.get(), success ? 1 : 0));
    }

    /**
     * Send a `/notify/force_assigned` notification payload.
     *
     * @param value Notification value string.
     * @throws LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void notify_force_assigned(const std::string &value) {
        check(quaderno_notify_force_assigned(dev_.get(), value.c_str()));
    }

    /**
     * Install a signed custom application package (<= 64 MiB regular file) onto the device.
     *
     * @param pkg_path             Path to the local application package file.
     * @param application_id       Application identifier.
     * @param signature            Package signature string.
     * @param encrypted_key_crypto Encrypted key payload string.
     * @param iv                   Initialization vector string.
     * @throws IoError, CryptoError, LoginError, ConnectError, RequestError, or InvalidArgError.
     */
    void install_custom_app(const std::string &pkg_path, const std::string &application_id,
                            const std::string &signature, const std::string &encrypted_key_crypto,
                            const std::string &iv) {
        check(quaderno_install_custom_app(dev_.get(), pkg_path.c_str(), application_id.c_str(),
                                          signature.c_str(), encrypted_key_crypto.c_str(),
                                          iv.c_str()));
    }

    /**
     * Low-level escape hatch: send an arbitrary authenticated JSON HTTP request over HTTPS :8443.
     *
     * Validates method and path against whitespace/control-character injection and requires
     * `path` to start with '/'. Automatically handles single 401 re-auth and safe keep-alive retry.
     *
     * @param method HTTP verb (e.g. "GET", "POST", "PUT", "DELETE").
     * @param path   Request path beginning with '/'.
     * @param body   Optional JSON request body string (empty sends no body).
     * @return Raw response body string (empty on 204 No Content).
     * @throws InvalidArgError if method or path fails wire validation.
     * @throws LoginError, ConnectError, CertificateError, ProtocolError, or RequestError on failure.
     */
    std::string request_json(const std::string &method, const std::string &path,
                             const std::string &body = "") {
        char *raw = nullptr;
        check(quaderno_request_json(dev_.get(), method.c_str(), path.c_str(),
                                    body.empty() ? nullptr : body.c_str(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

private:
    detail::UniqueDevice dev_;

    /**
     * Invoke a buffer-filling C API callback, doubling buffer capacity on QUADERNO_ERR_BUFFER_TOO_SMALL.
     *
     * @param fn          Callable with signature `quaderno_err_t(char *buf, size_t cap)`.
     * @param initial_cap Starting buffer capacity in bytes.
     * @return Retrieved string trimmed to its NUL-terminated length.
     * @throws BufferTooSmallError if the value exceeds the retry cap, or Error on C API failure.
     */
    template <class Fn>
    std::string fetch_growing_string(Fn fn, size_t initial_cap) const {
        size_t cap = initial_cap;
        for (int tries = 0; tries < 5; ++tries) {
            std::string buf(cap, '\0');
            quaderno_err_t rc = fn(buf.data(), buf.size());
            if (rc == QUADERNO_OK) {
                buf.resize(std::strlen(buf.c_str()));
                return buf;
            }
            if (rc == QUADERNO_ERR_BUFFER_TOO_SMALL) {
                cap *= 2;
                continue;
            }
            check(rc);
        }
        throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "device value exceeds buffer cap");
    }

    /**
     * C write-callback bridge appending downloaded chunks into a detail::VecWriteState vector.
     *
     * @param data Non-NULL incoming byte chunk.
     * @param len  Number of bytes in data.
     * @param ud   Pointer to detail::VecWriteState.
     * @return len on success, or 0 if an exception was captured into st->eptr.
     */
    static size_t vec_write_cb(const void *data, size_t len, void *ud) noexcept {
        auto *st = static_cast<detail::VecWriteState *>(ud);
        try {
            const auto *b = static_cast<const uint8_t *>(data);
            st->buf.insert(st->buf.end(), b, b + len);
            return len;
        } catch (...) {
            st->eptr = std::current_exception();
            return 0;
        }
    }

    /**
     * Check a C return code and throw the corresponding Error subclass on failure.
     *
     * @param rc Return code from a libquaderno C API call.
     * @throws Error subclass matching rc and the session's last recorded quaderno_error_t.
     */
    void check(quaderno_err_t rc) const {
        if (rc != QUADERNO_OK) {
            const quaderno_error_t *e = dev_ ? quaderno_last_error(dev_.get()) : nullptr;
            if (e && e->code == rc) throw_error(*e);
            detail::throw_code(rc, dev_ ? "quaderno error" : "invalid or moved-from Device handle");
        }
    }
};

} // namespace quaderno

#endif /* QUADERNO_HPP */
