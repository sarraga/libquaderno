/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * main.cpp — Entry point, common helper implementations, and command dispatcher
 * for the `qd` example client (mirrors Python `quaderno` 1.0.0 CLI).
 */

#include "cli_common.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <regex>
#include <sstream>
#include <unordered_map>

#if defined(_WIN32)
#  include <io.h>
#  include <windows.h>
#else
#  include <sys/types.h>
#  include <fcntl.h>
#  include <fnmatch.h>
#  include <sys/stat.h>
#  include <termios.h>
#  include <unistd.h>
#endif

namespace qcli {

static bool g_verbose_enabled = false;
static const auto g_start_time = std::chrono::steady_clock::now();
#if !defined(_WIN32)
static mode_t g_file_mode = 0644;
#endif

void set_verbose(bool enabled) { g_verbose_enabled = enabled; }
bool is_verbose() { return g_verbose_enabled; }

void wipe_string(std::string &s) noexcept {
    if (!s.empty()) {
        volatile unsigned char *p = reinterpret_cast<volatile unsigned char *>(&s[0]);
        for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    }
    s.clear();
}

void vlog(const std::string &msg) {
    if (!g_verbose_enabled) return;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - g_start_time)
                  .count();
    std::cerr << "[qd +" << ms << "ms] " << tty_safe(msg, true) << std::endl;
}

const char *conn_mode_name(quaderno_conn_mode_t mode) {
    switch (mode) {
    case QUADERNO_CONN_AUTO:   return "auto (USB -> Wi-Fi)";
    case QUADERNO_CONN_USB:    return "usb";
    case QUADERNO_CONN_MDNS:   return "wifi (cached IP -> mDNS)";
    case QUADERNO_CONN_DIRECT: return "direct";
    }
    return "unknown";
}

namespace {

struct VerboseTransportCtx {
    quaderno_transport_t vtable{};
    quaderno_transport_t *inner = nullptr;
};

static std::string extract_ascii_line(const void *buf, size_t len) {
    const auto *s = static_cast<const unsigned char *>(buf);
    size_t n = std::min<size_t>(len, 240);
    for (size_t i = 0; i < n; ++i) {
        if (s[i] == '\r' || s[i] == '\n') {
            return std::string(reinterpret_cast<const char *>(s), i);
        }
        if (s[i] < 0x20 || s[i] >= 0x7F) return {};
    }
    return {};
}

static bool is_http_request_line(const std::string &line) {
    static const char *const kMethods[] = {"GET /", "POST /", "PUT /", "DELETE /", "HEAD /"};
    bool ok_method = false;
    for (const char *m : kMethods) {
        if (line.rfind(m, 0) == 0) { ok_method = true; break; }
    }
    if (!ok_method) return false;
    return line.size() >= 14 && line.compare(line.size() - 9, 7, " HTTP/1") == 0;
}

static bool is_http_status_line(const std::string &line) {
    return line.size() >= 12 && line.rfind("HTTP/1.", 0) == 0
        && line[8] == ' '
        && std::isdigit(static_cast<unsigned char>(line[9]))
        && std::isdigit(static_cast<unsigned char>(line[10]))
        && std::isdigit(static_cast<unsigned char>(line[11]));
}

static int vt_connect(void *vctx, const char *host, uint16_t port, int use_tls,
                      const uint8_t *pinned_der, size_t pinned_len, int timeout_ms) {
    auto *c = static_cast<VerboseTransportCtx *>(vctx);
    auto t0 = std::chrono::steady_clock::now();
    try {
        std::string h = host ? host : "";
        std::string pin = (use_tls && pinned_der && pinned_len > 0) ? "pinned"
                        : (use_tls ? "unpinned" : "plaintext");
        vlog("connecting " + h + ":" + std::to_string(port) + " (" + (use_tls ? "TLS 1.2+ " : "TCP ") + pin + ")");
    } catch (...) {}

    int rc = c->inner->connect(c->inner->ctx, host, port, use_tls, pinned_der, pinned_len, timeout_ms);

    try {
        std::string h = host ? host : "";
        auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - t0).count();
        if (rc == 0) {
            vlog("connected to " + h + ":" + std::to_string(port) + " (" + std::to_string(dt) + " ms)");
        } else if (rc == -2) {
            vlog("TLS certificate pin mismatch on " + h + ":" + std::to_string(port) + " (" + std::to_string(dt) + " ms)");
        } else {
            vlog("connect failed to " + h + ":" + std::to_string(port) + " (" + std::to_string(dt) + " ms)");
        }
    } catch (...) {}
    return rc;
}

static quaderno_ssize_t vt_send(void *vctx, const void *buf, size_t len) {
    auto *c = static_cast<VerboseTransportCtx *>(vctx);
    if (len >= 14) {
        try {
            std::string line = extract_ascii_line(buf, len);
            if (!line.empty() && is_http_request_line(line)) vlog(">> " + line);
        } catch (...) {}
    }
    return c->inner->send(c->inner->ctx, buf, len);
}

static quaderno_ssize_t vt_recv(void *vctx, void *buf, size_t len) {
    auto *c = static_cast<VerboseTransportCtx *>(vctx);
    quaderno_ssize_t n = c->inner->recv(c->inner->ctx, buf, len);
    if (n >= 12) {
        try {
            std::string line = extract_ascii_line(buf, static_cast<size_t>(n));
            if (!line.empty() && is_http_status_line(line)) vlog("<< " + line);
        } catch (...) {}
    }
    return n;
}

static void vt_close(void *vctx) {
    auto *c = static_cast<VerboseTransportCtx *>(vctx);
    if (c && c->inner) c->inner->close(c->inner->ctx);
}

static void vt_destroy(void *vctx) {
    auto *c = static_cast<VerboseTransportCtx *>(vctx);
    if (!c) return;
    if (c->inner) c->inner->destroy(c->inner->ctx);
    delete c;
}

} // namespace

quaderno_transport_t *make_verbose_transport(quaderno_transport_t *inner) {
    if (!inner) return nullptr;
    auto *c = new VerboseTransportCtx();
    c->inner = inner;
    c->vtable.ctx = c;
    c->vtable.connect = vt_connect;
    c->vtable.send = vt_send;
    c->vtable.recv = vt_recv;
    c->vtable.close = vt_close;
    c->vtable.destroy = vt_destroy;
    return &c->vtable;
}

bool is_stdout_tty() {
#if defined(_WIN32)
    return _isatty(_fileno(stdout)) != 0;
#else
    return isatty(STDOUT_FILENO) != 0;
#endif
}

bool is_stderr_tty() {
#if defined(_WIN32)
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(STDERR_FILENO) != 0;
#endif
}

bool is_stdin_tty() {
#if defined(_WIN32)
    return _isatty(_fileno(stdin)) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

std::string tty_safe(const std::string &text, bool to_stderr) {
    bool tty = to_stderr ? is_stderr_tty() : is_stdout_tty();
    return tty ? quaderno::sanitize_terminal(text) : text;
}

std::string json_escape(const std::string &s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", c);
            out += buf;
        } else {
            out += static_cast<char>(c);
        }
    }
    out += "\"";
    return out;
}

std::string human_bytes(int64_t bytes) {
    if (bytes < 0) return "-";
    static const char *kUnits[] = {"B", "K", "M", "G", "T"};
    double v = static_cast<double>(bytes);
    size_t u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        u++;
    }
    std::ostringstream oss;
    if (u == 0) oss << bytes << "B";
    else oss << std::fixed << std::setprecision(1) << v << kUnits[u];
    return oss.str();
}

std::string format_entry_row(const quaderno::Entry &e, bool long_fmt, bool full_path) {
    std::string label = (full_path && !e.path.empty() ? e.path : e.name) + (e.is_folder() ? "/" : "");
    if (!long_fmt) return label;

    std::string sz = e.file_size >= 0 ? human_bytes(e.file_size) : "-";
    std::string date = !e.modified_date.empty() ? e.modified_date : e.created_date;
    if (date.size() > 16) date.resize(16);
    std::replace(date.begin(), date.end(), 'T', ' ');
    std::string pages = e.total_pages >= 0 ? std::to_string(e.total_pages) : "";

    std::ostringstream oss;
    oss << std::right << std::setw(8) << sz << "  "
        << std::left << std::setw(16) << date << "  "
        << std::right << std::setw(4) << pages << "  "
        << label;
    return oss.str();
}

std::string read_secret(const std::optional<std::string> &explicit_pw,
                        bool from_stdin, const std::string &prompt, bool required) {
    if (explicit_pw.has_value()) return *explicit_pw;
    if (from_stdin) {
        std::string line;
        std::getline(std::cin, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        return line;
    }
    if (!required || !is_stdin_tty()) return "";

    std::cerr << prompt << std::flush;
    std::string pw;
#if !defined(_WIN32)
    struct termios oldt{}, newt{};
    bool changed = (tcgetattr(STDIN_FILENO, &oldt) == 0);
    if (changed) {
        newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    std::getline(std::cin, pw);
    if (changed) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cerr << "\n";
#else
    std::getline(std::cin, pw);
#endif
    while (!pw.empty() && (pw.back() == '\r' || pw.back() == '\n')) pw.pop_back();
    return pw;
}

int exit_code_for(const quaderno::Error &err) {
    if (dynamic_cast<const quaderno::ConnectError *>(&err)) return EXIT_CONNECT;
    if (dynamic_cast<const quaderno::AuthError *>(&err))    return EXIT_AUTH;
    if (dynamic_cast<const quaderno::PairingError *>(&err)) return EXIT_AUTH;
    return EXIT_ERROR;
}

quaderno_options_t make_session_opts(const GlobalOpts &g,
                                     std::string &addr_storage,
                                     std::string &cfg_storage) {
    addr_storage = g.addr;
    if (addr_storage.empty()) {
        if (const char *env_addr = std::getenv("QUADERNO_ADDR")) addr_storage = env_addr;
    }
    cfg_storage = g.config_dir;

    quaderno_conn_mode_t mode = g.mode;
    if (!g.mode_explicit) {
        if (const char *env_tr = std::getenv("QUADERNO_TRANSPORT")) {
            std::string t(env_tr);
            std::transform(t.begin(), t.end(), t.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (t == "wifi" || t == "mdns") mode = QUADERNO_CONN_MDNS;
            else if (t == "usb") mode = QUADERNO_CONN_USB;
            else if (t == "auto") mode = QUADERNO_CONN_AUTO;
        }
    }

    quaderno_options_t opts{};
    opts.addr = addr_storage.empty() ? nullptr : addr_storage.c_str();
    opts.conn_mode = addr_storage.empty() ? mode : QUADERNO_CONN_DIRECT;
    opts.config_dir = cfg_storage.empty() ? nullptr : cfg_storage.c_str();
    return opts;
}

static std::string read_first_line_trimmed(const fs::path &p) {
    std::ifstream ifs(p);
    if (!ifs) return "";
    std::string s;
    std::getline(ifs, s);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

quaderno::Device open_device(const GlobalOpts &g) {
    std::string addr_s, cfg_s;
    quaderno_options_t opts = make_session_opts(g, addr_s, cfg_s);
    std::string cdir = cfg_s.empty() ? quaderno::default_config_dir() : cfg_s;
    std::error_code ec;
    bool has_id = !cdir.empty() && fs::is_regular_file(fs::path(cdir) / "deviceid.dat", ec);
    ec.clear();
    bool has_cert = !cdir.empty() && fs::is_regular_file(fs::path(cdir) / "devicecert.bin", ec);
    if (has_id && !has_cert) {
        std::cerr << "warning: " << (fs::path(cdir) / "devicecert.bin").string()
                  << " is missing; TLS certificate pinning is inactive (re-run 'qd pair --force')\n";
    }
    if (is_verbose()) {
        std::string ser = cdir.empty() ? "" : read_first_line_trimmed(fs::path(cdir) / "serial.dat");
        std::string cached = cdir.empty() ? "" : read_first_line_trimmed(fs::path(cdir) / "wifi_addr.dat");
        std::string info = "config: " + (cdir.empty() ? "(none)" : cdir)
                         + " (cert pin: " + (has_cert ? "yes" : "no");
        if (!ser.empty()) info += ", serial: " + ser;
        if (!cached.empty()) info += ", cached wifi: " + cached;
        info += ")";
        vlog(info);
        if (opts.addr) {
            vlog(std::string("connecting directly to ") + opts.addr + "...");
        } else {
            vlog(std::string("discovering device (mode: ") + conn_mode_name(opts.conn_mode) + ")...");
        }
        opts.transport = make_verbose_transport(quaderno_transport_openssl_new());
    }
    quaderno::Device dev(opts, true);
    vlog("authenticated session ready on " + dev.addr());
    return dev;
}

std::string norm_remote_path(const std::string &raw) {
    size_t s = 0;
    while (s < raw.size() && raw[s] == '/') s++;
    size_t e = raw.size();
    while (e > s && raw[e - 1] == '/') e--;
    std::string p = raw.substr(s, e - s);
    if (p.empty() || p == ".") return "Document";
    if (p == "Document" || p.rfind("Document/", 0) == 0) return p;
    return "Document/" + p;
}

std::pair<std::string, std::string> split_remote_path(const std::string &norm_path) {
    size_t slash = norm_path.rfind('/');
    if (slash == std::string::npos) return {"Document", norm_path};
    return {norm_path.substr(0, slash), norm_path.substr(slash + 1)};
}

bool has_glob(const std::string &s) {
    return s.find_first_of("*?[") != std::string::npos;
}

bool match_component(const std::string &name, const std::string &pattern, bool use_regex) {
    if (use_regex) {
        try {
            std::regex re(pattern, std::regex::ECMAScript | std::regex::icase);
            return std::regex_search(name, re);
        } catch (const std::regex_error &e) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  std::string("invalid regex '") + pattern + "': " + e.what());
        }
    }
#if defined(_WIN32)
    /* Minimal glob fallback on Windows */
    return name == pattern;
#else
    return fnmatch(pattern.c_str(), name.c_str(), FNM_CASEFOLD) == 0;
#endif
}

static std::vector<std::string> split_components(const std::string &norm_path) {
    std::vector<std::string> parts;
    std::stringstream ss(norm_path);
    std::string item;
    while (std::getline(ss, item, '/')) {
        if (!item.empty()) parts.push_back(item);
    }
    return parts;
}

std::vector<quaderno::Entry> resolve_remote_targets(quaderno::Device &dev,
                                                    const std::string &spec,
                                                    bool use_regex,
                                                    bool &used_pattern) {
    std::string norm = norm_remote_path(spec);
    auto parts = split_components(norm);
    used_pattern = false;
    for (size_t i = 1; i < parts.size(); ++i) {
        if (use_regex || has_glob(parts[i])) {
            used_pattern = true;
            break;
        }
    }
    if (!used_pattern) {
        return {dev.resolve(norm, true)};
    }

    std::vector<quaderno::Entry> frontier = {dev.resolve("Document", true)};
    for (size_t i = 1; i < parts.size(); ++i) {
        const std::string &pat = parts[i];
        bool is_pat = use_regex || has_glob(pat);
        std::vector<quaderno::Entry> next;
        for (const auto &cur : frontier) {
            if (!cur.is_folder()) continue;
            for (const auto &child : dev.list_folder(cur.id, true)) {
                bool ok = is_pat ? match_component(child.name, pat, use_regex)
                                 : (child.name == pat);
                if (ok) next.push_back(child);
            }
        }
        frontier = std::move(next);
        if (frontier.empty()) break;
    }
    if (frontier.empty()) {
        throw quaderno::NotFoundError(QUADERNO_ERR_NOT_FOUND, "no matches for '" + spec + "'");
    }
    return frontier;
}

quaderno::Entry ensure_remote_folder(quaderno::Device &dev, const std::string &raw_path,
                                     bool parents) {
    std::string norm = norm_remote_path(raw_path);
    if (auto existing = dev.try_resolve(norm, true)) {
        if (!existing->is_folder()) {
            throw quaderno::Error(QUADERNO_ERR_HTTP, norm + " exists and is not a folder");
        }
        if (!parents) {
            throw quaderno::Error(QUADERNO_ERR_HTTP, norm + " already exists (use -p)");
        }
        return *existing;
    }
    auto parts = split_components(norm);
    quaderno::Entry cur = dev.resolve("Document", true);
    std::string built = "Document";
    for (size_t i = 1; i < parts.size(); ++i) {
        built += "/" + parts[i];
        if (auto found = dev.try_resolve(built, true)) {
            if (!found->is_folder()) {
                throw quaderno::Error(QUADERNO_ERR_HTTP, built + " is not a folder");
            }
            cur = *found;
        } else {
            if (!parents && i + 1 < parts.size()) {
                throw quaderno::NotFoundError(QUADERNO_ERR_NOT_FOUND,
                                              "parent folder missing: " + built + " (use -p)");
            }
            std::string fid = dev.create_folder(cur.id, parts[i]);
            cur = dev.get_folder(fid, true);
        }
    }
    return cur;
}

fs::path safe_local_join(const fs::path &root, const std::string &rel_slash_path) {
    if (rel_slash_path.empty()) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, "empty relative path");
    }
    fs::path out = root;
    std::stringstream ss(rel_slash_path);
    std::string seg;
    while (std::getline(ss, seg, '/')) {
        if (!quaderno::safe_local_name(seg)) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  "refusing unsafe local path component: '" + seg + "'");
        }
        out /= seg;
    }
    return out;
}

struct AtomicTmpFile {
    fs::path tmp_path;
    fs::path final_path;
#if defined(_WIN32)
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif
    int64_t bytes_written = 0;
    bool write_failed = false;

    explicit AtomicTmpFile(const fs::path &dest) : final_path(dest) {
        fs::path parent = dest.parent_path();
        if (!parent.empty()) fs::create_directories(parent);
#if defined(_WIN32)
        std::string dir = parent.empty() ? "." : parent.string();
        char tmp_buf[MAX_PATH]{};
        if (GetTempFileNameA(dir.c_str(), "qdr", 0, tmp_buf) == 0) {
            throw std::runtime_error(dest.string() + ": cannot create temp file");
        }
        tmp_path = tmp_buf;
        handle = CreateFileA(tmp_buf, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            DeleteFileA(tmp_buf);
            throw std::runtime_error(dest.string() + ": cannot open temp file");
        }
#else
        std::string base = dest.filename().string();
        if (base.empty()) base = "file";
        std::string tmpl = (parent.empty() ? fs::path("." + base + ".XXXXXX")
                                           : (parent / ("." + base + ".XXXXXX"))).string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        fd = mkstemp(buf.data());
        if (fd < 0) {
            throw std::runtime_error(dest.string() + ": cannot create temp file: " + std::strerror(errno));
        }
        tmp_path = buf.data();
        (void)fchmod(fd, g_file_mode);
#endif
    }

    ~AtomicTmpFile() { cleanup(); }

    AtomicTmpFile(const AtomicTmpFile &) = delete;
    AtomicTmpFile &operator=(const AtomicTmpFile &) = delete;

    bool write_all(const void *data, size_t len) {
        const auto *p = static_cast<const uint8_t *>(data);
        size_t done = 0;
        while (done < len) {
#if defined(_WIN32)
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 0x7fffffffu));
            DWORD wrote = 0;
            if (!WriteFile(handle, p + done, chunk, &wrote, nullptr) || wrote == 0) {
                write_failed = true;
                return false;
            }
            done += wrote;
#else
            ssize_t n = write(fd, p + done, len - done);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                write_failed = true;
                return false;
            }
            done += static_cast<size_t>(n);
#endif
        }
        bytes_written += static_cast<int64_t>(len);
        return true;
    }

    void commit() {
#if defined(_WIN32)
        if (handle != INVALID_HANDLE_VALUE) {
            BOOL ok = CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
            if (!ok) {
                cleanup();
                throw std::runtime_error(final_path.string() + ": close failed");
            }
        }
        if (!MoveFileExA(tmp_path.string().c_str(), final_path.string().c_str(),
                         MOVEFILE_REPLACE_EXISTING)) {
            cleanup();
            throw std::runtime_error(final_path.string() + ": rename failed");
        }
        tmp_path.clear();
#else
        if (fd >= 0) {
            int rc = close(fd);
            fd = -1;
            if (rc != 0) {
                cleanup();
                throw std::runtime_error(final_path.string() + ": close failed");
            }
        }
        if (rename(tmp_path.c_str(), final_path.c_str()) != 0) {
            int err = errno;
            cleanup();
            throw std::runtime_error(final_path.string() + ": rename failed: " + std::strerror(err));
        }
        tmp_path.clear();
#endif
    }

    void cleanup() noexcept {
#if defined(_WIN32)
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
        if (!tmp_path.empty()) {
            DeleteFileA(tmp_path.string().c_str());
            tmp_path.clear();
        }
#else
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        if (!tmp_path.empty()) {
            unlink(tmp_path.c_str());
            tmp_path.clear();
        }
#endif
    }
};

void write_file_atomic(const fs::path &dest, const void *data, size_t len) {
    AtomicTmpFile tmp(dest);
    if (len > 0 && !tmp.write_all(data, len)) {
        throw std::runtime_error(dest.string() + ": write failed");
    }
    tmp.commit();
}

static size_t atomic_stream_write_cb(const void *data, size_t len, void *userdata) {
    auto *tmp = static_cast<AtomicTmpFile *>(userdata);
    return tmp->write_all(data, len) ? len : 0;
}

int64_t stream_to_file_atomic(
    quaderno::Device &dev, const fs::path &dest,
    const std::function<quaderno_err_t(quaderno_write_cb, void *)> &stream_fn) {
    AtomicTmpFile tmp(dest);
    vlog("streaming download to " + dest.string() + " (temp: " + tmp.tmp_path.string() + ")");
    auto t0 = std::chrono::steady_clock::now();
    quaderno_err_t rc = stream_fn(atomic_stream_write_cb, &tmp);
    if (tmp.write_failed) {
        throw std::runtime_error(dest.string() + ": write failed");
    }
    if (rc != QUADERNO_OK) {
        const quaderno_error_t *e = quaderno_last_error(dev.raw());
        if (e) quaderno::throw_error(*e);
        throw quaderno::Error(rc, "download failed");
    }
    tmp.commit();
    auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0).count();
    vlog("wrote " + dest.string() + " (" + human_bytes(tmp.bytes_written)
         + " in " + std::to_string(dt) + " ms)");
    return tmp.bytes_written;
}

std::vector<uint8_t> read_file_bytes(const fs::path &path) {
    static constexpr uint64_t kMaxFileBytes = 64ULL * 1024ULL * 1024ULL;
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        throw std::runtime_error(path.string() + ": not a regular file");
    }
    uint64_t fsz = fs::file_size(path, ec);
    if (ec || fsz > kMaxFileBytes) {
        throw std::runtime_error(path.string() + ": file size invalid or exceeds 64 MiB limit");
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) throw std::runtime_error(path.string() + ": cannot open file");
    std::vector<uint8_t> buf(static_cast<size_t>(fsz));
    if (fsz > 0 && !ifs.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(fsz))) {
        throw std::runtime_error(path.string() + ": read failed");
    }
    return buf;
}

} // namespace qcli

/* --- Top-level usage & dispatch ---------------------------------------------- */

#ifndef QUADERNO_CLI_NO_MAIN
static void print_usage(std::ostream &os) {
    os << "Usage: qd [GLOBAL OPTIONS] COMMAND [ARGS...]\n"
          "\n"
          "Fujitsu QUADERNO CLI client (libquaderno " LIBQUADERNO_VERSION ")\n"
          "\n"
          "Global options:\n"
          "  --addr ADDR        Explicit device address (e.g. 'fe80::...%en8' or '192.168.1.42')\n"
          "  --usb              Discover over USB only\n"
          "  --wifi             Discover over Wi-Fi mDNS only\n"
          "  --config DIR       Credentials directory (default: $QUADERNO_CONFIG or ~/.config/quaderno)\n"
          "  -v, --verbose      Print connection diagnostics to stderr\n"
          "  -h, --help         Show this help\n"
          "  --version          Print version\n"
          "\n"
          "File & sync commands:\n"
          "  ls [PATH] [-l] [-R] [-E]                   List a folder or pattern matches\n"
          "  get REMOTE... [-o OUT] [-r] [-E]           Download documents (or folders with -r)\n"
          "  put LOCAL... [-d DEST] [-r]                Upload PDFs (or directories with -r; trailing remote folder also accepted)\n"
          "  rm REMOTE... [-r] [-y] [-E]                Delete documents or folders\n"
          "  mkdir REMOTE... [-p]                       Create remote folders\n"
          "  mv SRC... DST [-E]                         Move or rename documents/folders\n"
          "  cp SRC... DST [-E]                         Copy documents on the device\n"
          "  replace LOCAL REMOTE [--revision REV]      Replace a document's PDF in place\n"
          "  annotations REMOTE PAGE [-o OUT]           Download page annotation bytes\n"
          "  search KEYWORD [-t meta|body|mark] [...]   Search metadata, text, or marks\n"
          "  sync LOCAL [REMOTE] [--delete] [-n] [--force]  Incremental device -> local mirror\n"
          "\n"
          "Device & system commands:\n"
          "  pair [--force] [--pin-file PATH]           Pair with device using on-screen PIN\n"
          "  addr                                       Discover and print device address\n"
          "  ping                                       Verify authenticated connectivity\n"
          "  info [--json]                              Show firmware, storage, battery, Wi-Fi\n"
          "  open REMOTE [-p PAGE] [-E]                 Open a document on the QUADERNO screen\n"
          "  viewing                                    Show currently open documents\n"
          "  marks                                      List preset annotation marks\n"
          "  screenshot [OUT] [--format png|jpeg]       Capture current screen\n"
          "  pastlog [OUT]                              Download diagnostic pastlog archive\n"
          "  config [--all] [KEY [VALUE]]               List, read, or update device settings\n"
          "  time                                       Sync device UTC clock to host time\n"
          "  templates ls|add|rename|rm ...             Manage note templates\n"
          "  wifi status|on|off|scan|ls|add|rm ...      Inspect or configure Wi-Fi\n"
          "  power sleep|wake|reboot|shutdown           Power controls\n"
          "  firmware precheck|upload|update ...        Firmware update workflow\n"
          "  pen-buttons ls|set BUTTON FUNC             Inspect or assign stylus buttons\n"
          "  certs ls|add-ca|add-client|clear ...       Manage CA and client certificates\n";
}

int main(int argc, char **argv) {
#if !defined(_WIN32)
    std::signal(SIGPIPE, SIG_IGN);
    {
        mode_t m = umask(0);
        umask(m);
        qcli::g_file_mode = static_cast<mode_t>(0666 & ~m);
    }
#endif
    using namespace qcli;

    if (argc >= 2 && std::string(argv[1]) == "__complete") {
        CmdArgs cargs;
        for (int i = 2; i < argc; ++i) cargs.emplace_back(argv[i]);
        return cmd_complete(cargs);
    }

    GlobalOpts g;
    int idx = 1;
    while (idx < argc) {
        std::string a = argv[idx];
        if (a == "-h" || a == "--help") {
            print_usage(std::cout);
            return EXIT_OK;
        } else if (a == "--version") {
            std::cout << "qd " LIBQUADERNO_VERSION "\n";
            return EXIT_OK;
        } else if (a == "--addr") {
            if (idx + 1 >= argc) {
                std::cerr << "qd: --addr requires an argument\n";
                return EXIT_USAGE;
            }
            g.addr = argv[++idx];
        } else if (a == "--config") {
            if (idx + 1 >= argc) {
                std::cerr << "qd: --config requires an argument\n";
                return EXIT_USAGE;
            }
            g.config_dir = argv[++idx];
        } else if (a == "--usb") {
            g.mode = QUADERNO_CONN_USB;
            g.mode_explicit = true;
        } else if (a == "--wifi") {
            g.mode = QUADERNO_CONN_MDNS;
            g.mode_explicit = true;
        } else if (a == "-v" || a == "--verbose") {
            g.verbose = true;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "qd: unknown global option '" << a << "'\n";
            return EXIT_USAGE;
        } else {
            break;
        }
        idx++;
    }

    if (idx >= argc) {
        print_usage(std::cerr);
        return EXIT_USAGE;
    }

    auto takes_value = [](const std::string &opt) {
        return opt == "-o" || opt == "--output" || opt == "-d" || opt == "--dest"
            || opt == "-p" || opt == "--page" || opt == "-t" || opt == "--target"
            || opt == "-f" || opt == "--folder" || opt == "--sort" || opt == "--mark"
            || opt == "--revision" || opt == "--format" || opt == "--pin-file"
            || opt == "--name" || opt == "--password" || opt == "--security";
    };

    std::string cmd = argv[idx++];
    CmdArgs rest;
    bool after_dashdash = false;
    bool expect_val = false;
    for (int i = idx; i < argc; ++i) {
        std::string a = argv[i];
        if (expect_val) {
            expect_val = false;
            rest.emplace_back(std::move(a));
        } else if (!after_dashdash && a == "--") {
            after_dashdash = true;
        } else if (!after_dashdash && (a == "-v" || a == "--verbose")) {
            g.verbose = true;
        } else {
            if (!after_dashdash && takes_value(a)) expect_val = true;
            rest.emplace_back(std::move(a));
        }
    }
    set_verbose(g.verbose);
    vlog("command: " + cmd);

    using DevHandler = std::function<int(quaderno::Device &, const CmdArgs &)>;
    static const std::unordered_map<std::string, DevHandler> kDeviceCommands = {
        {"ls",          cmd_ls},
        {"get",         cmd_get},
        {"put",         cmd_put},
        {"rm",          cmd_rm},
        {"mkdir",       cmd_mkdir},
        {"mv",          cmd_mv},
        {"cp",          cmd_cp},
        {"replace",     cmd_replace},
        {"annotations", cmd_annotations},
        {"search",      cmd_search},
        {"sync",        cmd_sync},
        {"info",        cmd_info},
        {"ping",        cmd_ping},
        {"open",        cmd_open},
        {"viewing",     cmd_viewing},
        {"marks",       cmd_marks},
        {"screenshot",  cmd_screenshot},
        {"pastlog",     cmd_pastlog},
        {"config",      cmd_config},
        {"time",        cmd_time},
        {"templates",   cmd_templates},
        {"wifi",        cmd_wifi},
        {"power",       cmd_power},
        {"firmware",    cmd_firmware},
        {"pen-buttons", cmd_pen_buttons},
        {"certs",       cmd_certs},
    };

    try {
        if (cmd == "addr") return cmd_addr(g, rest);
        if (cmd == "pair") return cmd_pair(g, rest);

        auto it = kDeviceCommands.find(cmd);
        if (it == kDeviceCommands.end()) {
            std::cerr << "qd: unknown command '" << cmd << "' (try --help)\n";
            return EXIT_USAGE;
        }
        quaderno::Device dev = open_device(g);
        return it->second(dev, rest);
    } catch (const UsageError &e) {
        std::cerr << "qd: " << e.what() << "\n";
        return EXIT_USAGE;
    } catch (const quaderno::Error &e) {
        if (is_verbose()) {
            std::string detail = "error code=" + std::to_string(static_cast<int>(e.code));
            if (e.http_status > 0) detail += " http=" + std::to_string(e.http_status);
            if (!e.device_code.empty()) detail += " device_code=" + e.device_code;
            vlog(detail);
        }
        std::cerr << "qd: " << e.what() << "\n";
        return exit_code_for(e);
    } catch (const std::exception &e) {
        std::cerr << "qd: " << e.what() << "\n";
        return EXIT_ERROR;
    }
}
#endif /* QUADERNO_CLI_NO_MAIN */
