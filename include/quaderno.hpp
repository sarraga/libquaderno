/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * quaderno.hpp — Header-only C++17 RAII wrapper over libquaderno v2.0 (quaderno.h).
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
    explicit ScopeGuard(Fn fn) noexcept : fn_(std::move(fn)) {}
    ~ScopeGuard() noexcept { fn_(); }

    ScopeGuard(const ScopeGuard &) = delete;
    ScopeGuard &operator=(const ScopeGuard &) = delete;
    ScopeGuard(ScopeGuard &&) = delete;
    ScopeGuard &operator=(ScopeGuard &&) = delete;

private:
    Fn fn_;
};

template <class Fn>
ScopeGuard<Fn> make_scope_guard(Fn fn) noexcept {
    return ScopeGuard<Fn>(std::move(fn));
}

struct CMemDeleter {
    void operator()(void *p) const noexcept { quaderno_free_mem(p); }
};

struct DeviceDeleter {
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

    explicit Error(const quaderno_error_t &e)
        : std::runtime_error(e.message[0] ? e.message : "quaderno error"),
          code(e.code),
          http_status(e.http_status),
          device_code(e.device_code) {}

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

    bool is_folder() const noexcept { return kind == EntryType::Folder; }
    bool is_document() const noexcept { return kind == EntryType::Document; }

    std::string relpath() const {
        if (path == "Document") return "";
        if (path.rfind("Document/", 0) == 0) return path.substr(9);
        return "";
    }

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

    static UploadResult from_c(const quaderno_upload_result_t &c) {
        return {c.completed != 0, c.current_bytes, c.received_bytes, c.file_revision};
    }
};

struct DeviceInfo {
    std::string model_name;
    std::string serial_number;
    std::string sku_code;
    std::string device_color;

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

    static WifiAp from_c(const quaderno_wifi_ap_t &c) {
        return {c.ssid, c.security, c.frequency_band, c.rssi_level, c.state};
    }
};

struct FirmwarePrecheck {
    bool battery_ok = false;
    bool image_file_ok = false;

    static FirmwarePrecheck from_c(const quaderno_firmware_precheck_t &c) {
        return {c.battery_ok != 0, c.image_file_ok != 0};
    }
};

struct Dialog {
    std::string title;
    std::string message;
    std::string button_caption;

    quaderno_dialog_t to_c() const {
        return {title.c_str(), message.c_str(), button_caption.c_str()};
    }
};

struct ConfirmDialog {
    std::string title;
    std::string message;
    std::string positive_button_caption;
    std::string negative_button_caption;

    quaderno_confirm_dialog_t to_c() const {
        return {title.c_str(), message.c_str(),
                positive_button_caption.c_str(), negative_button_caption.c_str()};
    }
};

/* --- Free utilities, discovery & pairing --------------------------------------- */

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
        throw Error(rc, "failed to normalize remote path");
    }
    throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "remote path exceeds limit");
}

inline std::string ipv6_from_serial(const std::string &serial) {
    char buf[64]{};
    quaderno_err_t rc = quaderno_ipv6_from_serial(serial.c_str(), buf, sizeof(buf));
    if (rc != QUADERNO_OK) {
        throw InvalidArgError(rc, "invalid numeric QUADERNO serial: " + serial);
    }
    return buf;
}

inline bool is_wifi_addr(const std::string &addr) {
    return quaderno_is_wifi_addr(addr.c_str()) != 0;
}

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

inline bool safe_local_name(const std::string &name) {
    return quaderno_safe_local_name(name.c_str()) != 0;
}

/** Fail-closed terminal escape sanitizer (never returns raw unsanitized text). */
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
        throw Error(rc, "terminal sanitization failed");
    }
    throw BufferTooSmallError(QUADERNO_ERR_BUFFER_TOO_SMALL, "sanitized terminal output too large");
}

inline std::string default_config_dir() {
    detail::UniqueCString p(quaderno_default_config_dir());
    return p ? std::string(p.get()) : "";
}

/**
 * Discover a reachable QUADERNO device over USB, Wi-Fi, or a custom discovery backend.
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
 * Exceptions thrown by pin_provider are safely captured across the C callback
 * boundary (no UB unwinding through C frames) and rethrown after C cleanup.
 *
 * @param opts         Pairing options (config_dir, addr, conn_mode, serial_hint, transport, discovery).
 *                     Ownership of opts.transport and opts.discovery (if set) transfers immediately
 *                     to quaderno_pair() (destroyed even on error), matching Device construction.
 * @param pin_provider Invoked at step 3 to obtain the 8-digit on-screen PIN (return std::nullopt to cancel).
 * @param force        Pass true to overwrite existing credentials in config_dir.
 * @throws WrongPinError, PairingError, AuthError, ConnectError, or any exception from pin_provider.
 */
inline void pair(const quaderno_options_t &opts,
                 std::function<std::optional<std::string>()> pin_provider,
                 bool force = false) {
    detail::PinCallbackState state{std::move(pin_provider), nullptr};
    auto cb = [](char *pin_out, size_t pin_cap, void *ud) noexcept -> int {
        auto *st = static_cast<detail::PinCallbackState *>(ud);
        try {
            auto pin = st->fn();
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

    ~Device() = default;

    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;

    Device(Device &&other) noexcept = default;
    Device &operator=(Device &&other) noexcept = default;

    explicit operator bool() const noexcept { return static_cast<bool>(dev_); }
    quaderno_t *raw() const noexcept { return dev_.get(); }
    std::string addr() const { return dev_ ? quaderno_addr(dev_.get()) : ""; }

    /* --- Auth, keep-alive & pre-auth info --- */

    void authenticate() { check(quaderno_authenticate(dev_.get())); }
    void ping() { check(quaderno_ping(dev_.get())); }

    std::string api_version() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_api_version(dev_.get(), buf, cap);
        }, 64);
    }

    DeviceInfo device_info() {
        quaderno_device_info_t info{};
        check(quaderno_device_info(dev_.get(), &info));
        return DeviceInfo::from_c(info);
    }

    std::string serial_number() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_serial_number(dev_.get(), buf, cap);
        }, 64);
    }

    /* --- Lookup, listing, walk & search --- */

    Entry resolve(const std::string &path, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_resolve(dev_.get(), path.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

    std::optional<Entry> try_resolve(const std::string &path, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        quaderno_err_t rc = quaderno_resolve(dev_.get(), path.c_str(), v2 ? 1 : 0, &raw);
        if (rc == QUADERNO_ERR_NOT_FOUND) return std::nullopt;
        check(rc);
        return Entry::from_c(raw);
    }

    Entry resolve_ext_id(const std::string &ext_id) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_resolve_ext_id(dev_.get(), ext_id.c_str(), &raw));
        return Entry::from_c(raw);
    }

    Entry get_document(const std::string &doc_id, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_get_document(dev_.get(), doc_id.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

    Entry get_folder(const std::string &folder_id, bool v2 = false) {
        quaderno_entry_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_entry_free(&raw); });
        check(quaderno_get_folder(dev_.get(), folder_id.c_str(), v2 ? 1 : 0, &raw));
        return Entry::from_c(raw);
    }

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

    std::vector<Entry> walk(const std::string &folder_id = "root", bool v2 = false) {
        std::vector<Entry> out;
        std::unordered_set<std::string> seen;
        walk_rec(folder_id, v2, seen, out);
        return out;
    }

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

    std::vector<uint8_t> download(const std::string &doc_id,
                                  int64_t range_start = -1, int64_t range_end = -1) {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download(dev_.get(), doc_id.c_str(), range_start, range_end,
                                              vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    std::string upload_stream(const std::string &parent_folder_id, const std::string &file_name,
                              int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                              const std::string &ext_id = "") {
        char doc_id[128]{};
        check(quaderno_upload_stream(dev_.get(), parent_folder_id.c_str(), file_name.c_str(),
                                     ext_id.empty() ? nullptr : ext_id.c_str(),
                                     total_bytes, cb, userdata, doc_id, sizeof(doc_id)));
        return doc_id;
    }

    std::string upload_file(const std::string &parent_folder_id, const std::string &file_name,
                            const std::string &local_path, const std::string &ext_id = "") {
        char doc_id[128]{};
        check(quaderno_upload_file(dev_.get(), parent_folder_id.c_str(), file_name.c_str(),
                                   ext_id.empty() ? nullptr : ext_id.c_str(),
                                   local_path.c_str(), doc_id, sizeof(doc_id)));
        return doc_id;
    }

    UploadResult replace_file(const std::string &doc_id, const std::string &local_path,
                              const std::string &target_revision = "",
                              const std::string &file_hash = "") {
        quaderno_upload_result_t res{};
        check(quaderno_replace_file(dev_.get(), doc_id.c_str(), local_path.c_str(),
                                    target_revision.empty() ? nullptr : target_revision.c_str(),
                                    file_hash.empty() ? nullptr : file_hash.c_str(), &res));
        return UploadResult::from_c(res);
    }

    void update_document(const std::string &doc_id,
                         const std::optional<std::string> &file_name = std::nullopt,
                         const std::optional<std::string> &parent_folder_id = std::nullopt,
                         const std::optional<std::string> &ext_id = std::nullopt) {
        check(quaderno_update_document(dev_.get(), doc_id.c_str(),
                                       file_name ? file_name->c_str() : nullptr,
                                       parent_folder_id ? parent_folder_id->c_str() : nullptr,
                                       ext_id ? ext_id->c_str() : nullptr));
    }

    std::string copy_document(const std::string &doc_id, const std::string &parent_folder_id,
                              const std::string &file_name) {
        char new_id[128]{};
        check(quaderno_copy_document(dev_.get(), doc_id.c_str(), parent_folder_id.c_str(),
                                     file_name.c_str(), new_id, sizeof(new_id)));
        return new_id;
    }

    void delete_document(const std::string &doc_id, const std::string &target_revision = "") {
        check(quaderno_delete_document(dev_.get(), doc_id.c_str(),
                                       target_revision.empty() ? nullptr : target_revision.c_str()));
    }

    std::string create_folder(const std::string &parent_folder_id, const std::string &folder_name,
                              const std::string &ext_id = "") {
        char fid[128]{};
        check(quaderno_create_folder(dev_.get(), parent_folder_id.c_str(), folder_name.c_str(),
                                     ext_id.empty() ? nullptr : ext_id.c_str(),
                                     fid, sizeof(fid)));
        return fid;
    }

    void update_folder(const std::string &folder_id,
                       const std::optional<std::string> &folder_name = std::nullopt,
                       const std::optional<std::string> &parent_folder_id = std::nullopt,
                       const std::optional<std::string> &ext_id = std::nullopt) {
        check(quaderno_update_folder(dev_.get(), folder_id.c_str(),
                                     folder_name ? folder_name->c_str() : nullptr,
                                     parent_folder_id ? parent_folder_id->c_str() : nullptr,
                                     ext_id ? ext_id->c_str() : nullptr));
    }

    void delete_folder(const std::string &folder_id, bool force = false) {
        check(quaderno_delete_folder(dev_.get(), folder_id.c_str(), force ? 1 : 0));
    }

    std::vector<uint8_t> download_annotation(const std::string &doc_id, int page) {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download_annotation(dev_.get(), doc_id.c_str(), page,
                                                         vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    std::string get_attribute_json(const std::string &doc_id) {
        char *raw = nullptr;
        check(quaderno_get_attribute_json(dev_.get(), doc_id.c_str(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    void set_attribute_json(const std::string &doc_id, const std::string &json) {
        check(quaderno_set_attribute_json(dev_.get(), doc_id.c_str(), json.c_str()));
    }

    void delete_attribute(const std::string &doc_id) {
        check(quaderno_delete_attribute(dev_.get(), doc_id.c_str()));
    }

    /* --- Viewer & note templates --- */

    void open(const std::string &doc_id, int page = 0) {
        check(quaderno_open(dev_.get(), doc_id.c_str(), page));
    }

    void open_confirm(const std::string &doc_id, int page, const ConfirmDialog &dialog) {
        auto c = dialog.to_c();
        check(quaderno_open_confirm(dev_.get(), doc_id.c_str(), page, &c));
    }

    void show_documents_view(const std::string &view_type = "list",
                             const std::string &order_type = "reading_date_desc") {
        check(quaderno_show_documents_view(dev_.get(), view_type.c_str(), order_type.c_str()));
    }

    void show_folder_view(const std::string &folder_id,
                          const std::string &view_type = "list",
                          const std::string &order_type = "entry_name_asc") {
        check(quaderno_show_folder_view(dev_.get(), folder_id.c_str(),
                                        view_type.c_str(), order_type.c_str()));
    }

    Viewing current_viewing() {
        quaderno_viewing_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_viewing_free(&raw); });
        check(quaderno_current_viewing(dev_.get(), &raw));
        return Viewing::from_c(raw);
    }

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

    std::vector<Template> list_templates() {
        quaderno_template_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_template_list_free(&raw); });
        check(quaderno_list_templates(dev_.get(), &raw));
        std::vector<Template> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Template::from_c(raw.items[i]));
        return out;
    }

    Template get_template(const std::string &template_id) {
        quaderno_template_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_template_free(&raw); });
        check(quaderno_get_template(dev_.get(), template_id.c_str(), &raw));
        return Template::from_c(raw);
    }

    std::string upload_template(const std::string &template_name, const std::string &local_pdf_path) {
        char tid[128]{};
        check(quaderno_upload_template(dev_.get(), template_name.c_str(), local_pdf_path.c_str(),
                                       tid, sizeof(tid)));
        return tid;
    }

    void rename_template(const std::string &template_id, const std::string &new_name) {
        check(quaderno_rename_template(dev_.get(), template_id.c_str(), new_name.c_str()));
    }

    void delete_template(const std::string &template_id) {
        check(quaderno_delete_template(dev_.get(), template_id.c_str()));
    }

    /* --- System status, settings, Wi-Fi, pen buttons & certs --- */

    quaderno_battery_t battery() {
        quaderno_battery_t b{};
        check(quaderno_battery(dev_.get(), &b));
        return b;
    }

    quaderno_storage_t storage() {
        quaderno_storage_t s{};
        check(quaderno_storage(dev_.get(), &s));
        return s;
    }

    FirmwareVersion firmware_version() {
        char ver[128]{}, model[128]{};
        check(quaderno_firmware_version(dev_.get(), ver, sizeof(ver), model, sizeof(model)));
        return {ver, model};
    }

    std::string mac_address() {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_mac_address(dev_.get(), buf, cap);
        }, 64);
    }

    std::string document_process_json() {
        char *raw = nullptr;
        check(quaderno_document_process_json(dev_.get(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    void abort_document_process(const std::string &content_id = "") {
        check(quaderno_abort_document_process(dev_.get(),
                                              content_id.empty() ? nullptr : content_id.c_str()));
    }

    std::string get_configs_json(int version = 3) {
        char *raw = nullptr;
        check(quaderno_get_configs_json(dev_.get(), version, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    std::string get_config(const std::string &key) {
        return fetch_growing_string([&](char *buf, size_t cap) {
            return quaderno_get_config(dev_.get(), key.c_str(), buf, cap);
        }, 256);
    }

    void set_config(const std::string &key, const std::string &value) {
        check(quaderno_set_config(dev_.get(), key.c_str(), value.c_str()));
    }

    void set_time(const std::string &iso8601_utc) {
        check(quaderno_set_time(dev_.get(), iso8601_utc.c_str()));
    }

    WifiAp wifi_state() {
        quaderno_wifi_ap_t ap{};
        check(quaderno_wifi_state(dev_.get(), &ap));
        return WifiAp::from_c(ap);
    }

    std::vector<WifiAp> wifi_scan() {
        quaderno_wifi_ap_list_t raw{};
        auto guard = detail::make_scope_guard([&]() noexcept { quaderno_wifi_ap_list_free(&raw); });
        check(quaderno_wifi_scan(dev_.get(), &raw));
        std::vector<WifiAp> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(WifiAp::from_c(raw.items[i]));
        return out;
    }

    std::string wifi_list_json() {
        char *raw = nullptr;
        check(quaderno_wifi_list_json(dev_.get(), &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    void wifi_add(const quaderno_wifi_config_t &cfg) {
        quaderno_wifi_config_t local = cfg;
        if (local.struct_size == 0) local.struct_size = sizeof(local);
        check(quaderno_wifi_add(dev_.get(), &local));
    }

    void wifi_delete(const std::string &ssid, const std::string &security) {
        check(quaderno_wifi_delete(dev_.get(), ssid.c_str(), security.c_str()));
    }

    std::string pen_buttons_json(bool assigning_only = false, bool choices_only = false) {
        char *raw = nullptr;
        check(quaderno_pen_buttons_json(dev_.get(), assigning_only ? 1 : 0, choices_only ? 1 : 0, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    void set_pen_buttons_json(const std::string &json) {
        check(quaderno_set_pen_buttons_json(dev_.get(), json.c_str()));
    }

    std::string certs_json(bool client_certs = false) {
        char *raw = nullptr;
        check(quaderno_certs_json(dev_.get(), client_certs ? 1 : 0, &raw));
        detail::UniqueCString guard(raw);
        return raw ? std::string(raw) : "";
    }

    void install_ca_cert(const std::string &name, const std::string &filename,
                         const std::vector<uint8_t> &data) {
        check(quaderno_install_ca_cert(dev_.get(), name.c_str(), filename.c_str(),
                                       data.data(), data.size()));
    }

    void install_client_cert(const std::string &name, const std::string &filename,
                             const std::vector<uint8_t> &data, const std::string &password = "") {
        check(quaderno_install_client_cert(dev_.get(), name.c_str(), filename.c_str(),
                                           data.data(), data.size(), password.c_str()));
    }

    void clear_certs() { check(quaderno_clear_certs(dev_.get())); }

    /* --- Controls, screenshots, diagnostics, firmware & misc --- */

    std::vector<uint8_t> screenshot(const std::string &fmt = "png") {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_screenshot(dev_.get(), fmt.empty() ? nullptr : fmt.c_str(),
                                                vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    std::vector<uint8_t> download_pastlog() {
        detail::VecWriteState st;
        quaderno_err_t rc = quaderno_download_pastlog(dev_.get(), vec_write_cb, &st, nullptr);
        if (st.eptr) std::rethrow_exception(st.eptr);
        check(rc);
        return std::move(st.buf);
    }

    void sleep()           { check(quaderno_sleep(dev_.get())); }
    void wake()            { check(quaderno_wake(dev_.get())); }
    void reboot()          { check(quaderno_reboot(dev_.get())); }
    void shutdown()        { check(quaderno_shutdown(dev_.get())); }
    void reset_configs()   { check(quaderno_reset_configs(dev_.get())); }
    void clear_documents() { check(quaderno_clear_documents(dev_.get())); }

    std::string indicate(const Dialog &dialog, bool show_animation = false) {
        auto c = dialog.to_c();
        char id[128]{};
        check(quaderno_indicate(dev_.get(), &c, show_animation ? 1 : 0, id, sizeof(id)));
        return id;
    }

    void update_indication(const std::string &indication_id, const Dialog &dialog,
                           bool show_animation = false) {
        auto c = dialog.to_c();
        check(quaderno_update_indication(dev_.get(), indication_id.c_str(), &c, show_animation ? 1 : 0));
    }

    void dismiss_indication(const std::string &indication_id) {
        check(quaderno_dismiss_indication(dev_.get(), indication_id.c_str()));
    }

    FirmwarePrecheck firmware_precheck() {
        quaderno_firmware_precheck_t p{};
        check(quaderno_firmware_precheck(dev_.get(), &p));
        return FirmwarePrecheck::from_c(p);
    }

    UploadResult upload_firmware(const std::string &pkg_path) {
        quaderno_upload_result_t res{};
        check(quaderno_upload_firmware(dev_.get(), pkg_path.c_str(), &res));
        return UploadResult::from_c(res);
    }

    void start_firmware_update() { check(quaderno_start_firmware_update(dev_.get())); }

    void notify_login_result(bool success) {
        check(quaderno_notify_login_result(dev_.get(), success ? 1 : 0));
    }

    void notify_logout_result(bool success) {
        check(quaderno_notify_logout_result(dev_.get(), success ? 1 : 0));
    }

    void notify_force_assigned(const std::string &value) {
        check(quaderno_notify_force_assigned(dev_.get(), value.c_str()));
    }

    void install_custom_app(const std::string &pkg_path, const std::string &application_id,
                            const std::string &signature, const std::string &encrypted_key_crypto,
                            const std::string &iv) {
        check(quaderno_install_custom_app(dev_.get(), pkg_path.c_str(), application_id.c_str(),
                                          signature.c_str(), encrypted_key_crypto.c_str(),
                                          iv.c_str()));
    }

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

    void walk_rec(const std::string &folder_id, bool v2,
                  std::unordered_set<std::string> &seen, std::vector<Entry> &out) {
        if (!seen.insert(folder_id).second) return;
        for (const auto &e : list_folder(folder_id, v2)) {
            out.push_back(e);
            if (e.is_folder() && !e.id.empty()) {
                walk_rec(e.id, v2, seen, out);
            }
        }
    }

    void check(quaderno_err_t rc) const {
        if (rc != QUADERNO_OK) {
            const quaderno_error_t *e = dev_ ? quaderno_last_error(dev_.get()) : nullptr;
            if (e) throw_error(*e);
            throw InvalidArgError(rc, dev_ ? "quaderno error" : "invalid or moved-from Device handle");
        }
    }
};

} // namespace quaderno

#endif /* QUADERNO_HPP */
