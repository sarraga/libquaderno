/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * cli_device.cpp — Device info, viewer, settings, templates, Wi-Fi, pen buttons,
 * certificates, firmware, power, discovery (`addr`), and pairing (`pair`) commands.
 */

#include "cli_common.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>

namespace qcli {

/* --- Standalone discovery & pairing ------------------------------------------ */

static std::string read_pin_file_trimmed(const fs::path &p) {
    std::ifstream ifs(p);
    if (!ifs) return "";
    std::string s;
    std::getline(ifs, s);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

int cmd_addr(const GlobalOpts &g, const CmdArgs &args) {
    if (!args.empty()) throw UsageError("addr: takes no positional arguments");
    std::string addr_s, cfg_s;
    quaderno_options_t opts = make_session_opts(g, addr_s, cfg_s);
    if (opts.addr) {
        std::cout << tty_safe(opts.addr) << "\n";
        return EXIT_OK;
    }

    quaderno::CredsInfo ci;
    try {
        ci = quaderno::inspect_credentials(cfg_s);
    } catch (const quaderno::Error &) {}

    vlog(std::string("discovering address (mode: ") + conn_mode_name(opts.conn_mode)
         + (ci.serial.empty() ? "" : ", serial: " + ci.serial)
         + (ci.cached_wifi_addr.empty() ? "" : ", cached wifi: " + ci.cached_wifi_addr)
         + ", cert pin: " + (ci.has_pinned_cert ? "yes" : "no") + ")...");
    std::string found = quaderno::discover(opts.conn_mode, ci.serial, 0,
                                           ci.cached_wifi_addr, ci.pinned_cert_der);
    vlog("discovered device at " + found);
    std::cout << tty_safe(found) << "\n";
    return EXIT_OK;
}

static std::optional<std::string> wait_pin_file(const fs::path &pin_file) {
    std::cout << "PIN is on the QUADERNO screen; waiting for it in " << pin_file.string() << std::endl;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(150);
    while (std::chrono::steady_clock::now() < deadline) {
        if (fs::exists(pin_file)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            std::string pin = read_pin_file_trimmed(pin_file);
            std::error_code ec;
            fs::remove(pin_file, ec);
            if (!pin.empty()) return pin;
            wipe_string(pin);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
    }
    throw quaderno::PairingError(QUADERNO_ERR_PAIRING, "timed out waiting for PIN file");
}

int cmd_pair(const GlobalOpts &g, const CmdArgs &args) {
    bool force = false;
    std::string pin_file;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--force") force = true;
        else if (args[i] == "--pin-file") {
            if (i + 1 >= args.size()) throw UsageError("pair: --pin-file requires a path");
            pin_file = args[++i];
        } else {
            throw UsageError("pair: unknown option " + args[i]);
        }
    }

    std::string addr_s, cfg_s;
    quaderno_options_t opts = make_session_opts(g, addr_s, cfg_s);
    if (is_verbose()) {
        std::string dir = cfg_s.empty() ? quaderno::default_config_dir() : cfg_s;
        vlog("pairing (mode: " + std::string(conn_mode_name(opts.conn_mode))
             + ", config: " + (dir.empty() ? "(none)" : dir)
             + (force ? ", force: yes" : "") + ")");
        /* quaderno::pair() takes ownership of opts.transport (including on error). */
        opts.transport = make_verbose_transport(quaderno_transport_openssl_new());
    }

    auto provider = [&pin_file]() -> std::optional<std::string> {
        if (!pin_file.empty()) return wait_pin_file(fs::path(pin_file));
        std::cout << "Enter the 8-digit PIN shown on the QUADERNO: " << std::flush;
        std::string line;
        if (!std::getline(std::cin, line) || line.empty()) {
            wipe_string(line);
            return std::nullopt;
        }
        return line;
    };

    quaderno::pair(opts, provider, force);
    vlog("pairing and HTTPS auth check succeeded");
    std::string dir = cfg_s.empty() ? quaderno::default_config_dir() : cfg_s;
    std::cout << "paired successfully (credentials saved to " << dir << ")\n";
    return EXIT_OK;
}

static std::string expand_tilde(const std::string &path) {
    if (path.empty() || path[0] != '~') return path;
    if (path.size() == 1 || path[1] == '/') {
        if (const char *home = std::getenv("HOME")) return std::string(home) + path.substr(1);
    }
    return path;
}

static bool safe_completion_name(const std::string &name) {
    for (unsigned char c : name) {
        if (c < 0x20 || c == 0x7F) return false;
    }
    return !name.empty();
}

int cmd_complete(const CmdArgs &args) {
    bool dirs_only = false;
    std::string config_dir, addr, transport_flag, prefix;
    if (const char *env_addr = std::getenv("QUADERNO_ADDR")) addr = env_addr;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "--dirs") dirs_only = true;
        else if (a == "--usb") transport_flag = "usb";
        else if (a == "--wifi") transport_flag = "wifi";
        else if (a == "--config" && i + 1 < args.size()) config_dir = expand_tilde(args[++i]);
        else if (a == "--addr" && i + 1 < args.size()) addr = args[++i];
        else if (a == "--") {
            if (i + 1 < args.size()) prefix = args[i + 1];
            break;
        } else {
            prefix = a;
        }
    }

    if (transport_flag.empty()) {
        if (const char *env_tr = std::getenv("QUADERNO_TRANSPORT")) transport_flag = env_tr;
    }

    try {
        quaderno::CredsInfo ci = quaderno::inspect_credentials(config_dir);
        std::string target = addr;
        if (target.empty() && transport_flag != "wifi") {
            /* Fast USB probe only; never block on cold mDNS browse during Tab completion */
            try {
                target = quaderno::discover(QUADERNO_CONN_USB, ci.serial, 1500);
            } catch (const quaderno::Error &) {}
        }
        if (target.empty() && transport_flag != "usb"
            && !ci.cached_wifi_addr.empty() && quaderno::is_wifi_addr(ci.cached_wifi_addr)) {
            target = ci.cached_wifi_addr;
        }
        if (target.empty()) return EXIT_OK;

        quaderno_options_t opts{};
        quaderno_options_init(&opts);
        opts.addr = target.c_str();
        opts.conn_mode = QUADERNO_CONN_DIRECT;
        opts.config_dir = config_dir.empty() ? nullptr : config_dir.c_str();
        opts.timeout_ms = 2000;
        quaderno::Device dev(opts, true);

        std::string typed_dir, sep;
        size_t slash = prefix.rfind('/');
        if (slash != std::string::npos) {
            typed_dir = prefix.substr(0, slash);
            sep = "/";
        }
        auto folder = dev.resolve(norm_remote_path(typed_dir), true);
        if (!folder.is_folder()) return EXIT_OK;

        auto items = dev.list_folder(folder.id, true);
        std::sort(items.begin(), items.end(), [](const quaderno::Entry &a, const quaderno::Entry &b) {
            auto lower = [](std::string s) {
                std::transform(s.begin(), s.end(), s.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                return s;
            };
            return lower(a.name) < lower(b.name);
        });

        for (const auto &e : items) {
            if (dirs_only && !e.is_folder()) continue;
            if (!safe_completion_name(e.name)) continue;
            std::cout << typed_dir << sep << e.name << (e.is_folder() ? "/" : "") << "\n";
        }
    } catch (const std::exception &) {
        /* Never print errors or fail during interactive Tab completion */
    }
    return EXIT_OK;
}

/* --- info & ping ------------------------------------------------------------- */

int cmd_ping(quaderno::Device &dev, const CmdArgs &args) {
    if (!args.empty()) throw UsageError("ping: takes no arguments");
    dev.ping();
    std::cout << "ok\n";
    return EXIT_OK;
}

int cmd_info(quaderno::Device &dev, const CmdArgs &args) {
    bool as_json = false;
    for (const auto &a : args) {
        if (a == "--json") as_json = true;
        else throw UsageError("info: unknown option " + a);
    }

    std::string api_ver = dev.api_version();
    auto fw = dev.firmware_version();
    std::string mac = dev.mac_address();
    auto st = dev.storage();
    auto bat = dev.battery();
    quaderno::WifiAp wifi{};
    try {
        wifi = dev.wifi_state();
    } catch (const quaderno::WifiOffError &) {
        wifi.state = "off";
    } catch (const quaderno::Error &) {
        wifi.state = "unavailable";
    }
    std::string owner = "?";
    try { owner = dev.get_config("owner"); } catch (const quaderno::Error &) {}

    if (as_json) {
        std::cout << "{\n"
                  << "  \"address\": " << json_escape(dev.addr()) << ",\n"
                  << "  \"api_version\": " << json_escape(api_ver) << ",\n"
                  << "  \"firmware\": " << json_escape(fw.version) << ",\n"
                  << "  \"model\": " << json_escape(fw.model_name) << ",\n"
                  << "  \"owner\": " << json_escape(owner) << ",\n"
                  << "  \"mac_address\": " << json_escape(mac) << ",\n"
                  << "  \"storage\": {\"capacity\": " << st.capacity
                  << ", \"available\": " << st.available << "},\n"
                  << "  \"battery\": {\"level\": " << bat.level
                  << ", \"status\": " << json_escape(bat.status)
                  << ", \"plugged\": " << json_escape(bat.plugged) << "},\n"
                  << "  \"wifi\": {\"state\": " << json_escape(wifi.state)
                  << ", \"ssid\": " << json_escape(wifi.ssid) << "}\n"
                  << "}\n";
        return EXIT_OK;
    }

    int64_t used = st.capacity >= st.available ? (st.capacity - st.available) : 0;
    std::cout << "address        " << tty_safe(dev.addr()) << "\n"
              << "api version    " << tty_safe(api_ver) << "\n"
              << "firmware       " << tty_safe(fw.version)
              << (fw.model_name.empty() ? "" : " (" + tty_safe(fw.model_name) + ")") << "\n"
              << "owner          " << tty_safe(owner) << "\n"
              << "mac address    " << tty_safe(mac) << "\n"
              << "storage        " << human_bytes(used) << " used / "
              << human_bytes(st.capacity) << " (" << human_bytes(st.available) << " free)\n"
              << "battery        " << bat.level << "% (" << tty_safe(bat.status) << ", "
              << tty_safe(bat.plugged) << ")\n";
    if (!wifi.state.empty()) {
        std::cout << tty_safe("wifi           " + wifi.state
                              + (wifi.ssid.empty() ? "" : " (" + wifi.ssid + ")")) << "\n";
    }
    return EXIT_OK;
}

/* --- viewer, marks, screenshot, pastlog -------------------------------------- */

int cmd_open(quaderno::Device &dev, const CmdArgs &args) {
    bool use_regex = false;
    bool end_opts = false;
    int page = 0;
    std::string target;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (!end_opts && a == "--") { end_opts = true; continue; }
        if (!end_opts && (a == "-E" || a == "--regex")) use_regex = true;
        else if (!end_opts && (a == "-p" || a == "--page")) {
            if (i + 1 >= args.size()) throw UsageError("open: " + a + " requires a page number");
            page = parse_positive_int(args[++i], "open: " + a);
        } else if (!end_opts && !a.empty() && a[0] == '-') throw UsageError("open: unknown option " + a);
        else if (target.empty()) target = a;
        else throw UsageError("open: unexpected extra argument " + a);
    }
    if (target.empty()) throw UsageError("open: usage: open REMOTE [-p PAGE] [-E]");

    bool pat = false;
    auto matches = resolve_remote_targets(dev, target, use_regex, pat);
    if (matches.size() > 1) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                              "pattern matched " + std::to_string(matches.size()) + " entries; be more specific");
    }
    if (matches[0].is_folder()) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, matches[0].path + " is a folder");
    }
    dev.open(matches[0].id, page);
    std::cout << tty_safe("opened " + matches[0].path
                          + (page > 0 ? " at page " + std::to_string(page) : "")
                          + " on the device") << "\n";
    return EXIT_OK;
}

int cmd_viewing(quaderno::Device &dev, const CmdArgs &args) {
    if (!args.empty()) throw UsageError("viewing: takes no arguments");
    auto vw = dev.current_viewing();
    if (vw.views.empty()) {
        std::cout << "nothing is open on the device\n";
        return EXIT_OK;
    }
    for (const auto &v : vw.views) {
        std::string line = v.entry_path.empty() ? "?" : v.entry_path;
        if (v.current_page > 0) {
            line += "  page " + std::to_string(v.current_page);
            if (v.total_pages > 0) line += " of " + std::to_string(v.total_pages);
        }
        if (!v.title.empty()) line += "  (" + v.title + ")";
        std::cout << tty_safe(line) << "\n";
    }
    return EXIT_OK;
}

int cmd_marks(quaderno::Device &dev, const CmdArgs &args) {
    if (!args.empty()) throw UsageError("marks: takes no arguments");
    for (const auto &m : dev.preset_marks()) std::cout << tty_safe(m) << "\n";
    return EXIT_OK;
}

int cmd_screenshot(quaderno::Device &dev, const CmdArgs &args) {
    std::string fmt, output;
    bool end_opts = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (!end_opts && a == "--") { end_opts = true; continue; }
        if (!end_opts && a == "--format") {
            if (i + 1 >= args.size()) throw UsageError("screenshot: --format requires png or jpeg");
            fmt = args[++i];
        } else if (!end_opts && !a.empty() && a[0] == '-') {
            throw UsageError("screenshot: unknown option " + a);
        } else if (output.empty()) {
            output = a;
        } else {
            throw UsageError("screenshot: unexpected extra argument " + a);
        }
    }
    if (fmt.empty() && !output.empty()) {
        std::string ext = fs::path(output).extension().string();
        if (ext == ".jpg" || ext == ".jpeg" || ext == ".JPG" || ext == ".JPEG") fmt = "jpeg";
    }
    if (fmt.empty()) fmt = "png";
    if (fmt != "png" && fmt != "jpeg") throw UsageError("screenshot: --format must be png or jpeg");
    if (output.empty()) output = (fmt == "jpeg") ? "quaderno-screen.jpg" : "quaderno-screen.png";

    (void)stream_to_file_atomic(dev, fs::path(output), [&](quaderno_write_cb cb, void *ud) {
        return quaderno_screenshot(dev.raw(), fmt.c_str(), cb, ud, nullptr);
    });
    std::cout << "saved " << tty_safe(output) << "\n";
    return EXIT_OK;
}

int cmd_pastlog(quaderno::Device &dev, const CmdArgs &args) {
    std::vector<std::string> pos;
    bool end_opts = false;
    for (const auto &a : args) {
        if (!end_opts && a == "--") { end_opts = true; continue; }
        if (!end_opts && !a.empty() && a[0] == '-') throw UsageError("pastlog: unknown option " + a);
        pos.push_back(a);
    }
    if (pos.size() > 1) throw UsageError("pastlog: usage: pastlog [OUTPUT]");
    std::string output = pos.empty() ? "quaderno-pastlog.bin" : pos[0];
    int64_t n = stream_to_file_atomic(dev, fs::path(output), [&](quaderno_write_cb cb, void *ud) {
        return quaderno_download_pastlog(dev.raw(), cb, ud, nullptr);
    });
    std::cout << "saved " << tty_safe(output) << " (" << human_bytes(n) << ")\n";
    return EXIT_OK;
}

/* --- config & time ----------------------------------------------------------- */

int cmd_config(quaderno::Device &dev, const CmdArgs &args) {
    bool all = false, end_opts = false;
    std::vector<std::string> pos;
    for (const auto &a : args) {
        if (!end_opts && a == "--") { end_opts = true; continue; }
        if (!end_opts && a == "--all") all = true;
        else if (!end_opts && !a.empty() && a[0] == '-') throw UsageError("config: unknown option " + a);
        else pos.push_back(a);
    }
    if (all || pos.empty()) {
        std::cout << tty_safe(dev.get_configs_json(3)) << "\n";
        return EXIT_OK;
    }
    if (pos.size() == 1) {
        if (pos[0] == "pen_buttons_function") std::cout << tty_safe(dev.pen_buttons_json()) << "\n";
        else if (pos[0] == "wifi_accesspoints") std::cout << tty_safe(dev.wifi_list_json()) << "\n";
        else std::cout << tty_safe(dev.get_config(pos[0])) << "\n";
        return EXIT_OK;
    }
    if (pos.size() == 2) {
        dev.set_config(pos[0], pos[1]);
        std::cout << tty_safe(pos[0] + " = " + dev.get_config(pos[0])) << "\n";
        return EXIT_OK;
    }
    throw UsageError("config: usage: config [--all] [KEY [VALUE]]");
}

int cmd_time(quaderno::Device &dev, const CmdArgs &args) {
    if (!args.empty()) throw UsageError("time: takes no arguments");
    std::time_t now = std::time(nullptr);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char iso[32];
    std::strftime(iso, sizeof(iso), "%Y-%m-%dT%H:%M:%SZ", &utc);
    dev.set_time(iso);
    std::cout << "device clock set to " << iso << "\n";
    try {
        std::cout << "device timezone: " << tty_safe(dev.get_config("timezone")) << "\n";
    } catch (const quaderno::Error &) {}
    return EXIT_OK;
}

/* --- templates, wifi, power, firmware, pen-buttons, certs -------------------- */

int cmd_templates(quaderno::Device &dev, const CmdArgs &args) {
    if (args.empty()) throw UsageError("templates: expected ls|add|rename|rm");
    const std::string &act = args[0];
    if (act == "ls") {
        for (const auto &t : dev.list_templates()) {
            std::cout << tty_safe(t.id + "  " + t.name
                                  + (t.is_modifiable ? "  (modifiable)" : "")) << "\n";
        }
    } else if (act == "add") {
        std::string file, name;
        bool end_opts = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (!end_opts && args[i] == "--") { end_opts = true; continue; }
            if (!end_opts && args[i] == "--name") {
                if (i + 1 >= args.size()) throw UsageError("templates add: --name requires a value");
                name = args[++i];
            } else if (!end_opts && !args[i].empty() && args[i][0] == '-') {
                throw UsageError("templates add: unknown option " + args[i]);
            } else if (file.empty()) {
                file = args[i];
            } else {
                throw UsageError("templates add: unexpected argument " + args[i]);
            }
        }
        if (file.empty()) throw UsageError("templates add: LOCAL PDF required");
        if (name.empty()) name = fs::path(file).stem().string();
        std::cout << tty_safe(dev.upload_template(name, file)) << "\n";
    } else if (act == "rename") {
        if (args.size() != 3) throw UsageError("templates rename: ID NEW_NAME");
        dev.rename_template(args[1], args[2]);
        std::cout << tty_safe("renamed " + args[1] + " -> " + args[2]) << "\n";
    } else if (act == "rm") {
        if (args.size() != 2) throw UsageError("templates rm: ID required");
        dev.delete_template(args[1]);
        std::cout << tty_safe("deleted " + args[1]) << "\n";
    } else {
        throw UsageError("templates: unknown subcommand " + act);
    }
    return EXIT_OK;
}

int cmd_wifi(quaderno::Device &dev, const CmdArgs &args) {
    if (args.empty()) throw UsageError("wifi: expected status|on|off|scan|ls|add|rm");
    const std::string &act = args[0];
    if (act == "status") {
        try {
            auto ap = dev.wifi_state();
            std::cout << tty_safe("state=" + ap.state + " ssid=" + ap.ssid
                                  + " band=" + ap.frequency_band + " rssi=" + ap.rssi_level) << "\n";
        } catch (const quaderno::WifiOffError &) {
            std::cout << "state=off\n";
        }
    } else if (act == "on" || act == "off") {
        dev.set_config("wifi", act);
        std::cout << "wifi = " << act << "\n";
    } else if (act == "scan") {
        for (const auto &ap : dev.wifi_scan()) {
            std::cout << tty_safe(ap.ssid + "\t" + ap.security + "\t" + ap.frequency_band
                                  + "\t" + ap.rssi_level + "\t" + ap.state) << "\n";
        }
    } else if (act == "ls") {
        std::cout << tty_safe(dev.wifi_list_json()) << "\n";
    } else if (act == "add") {
        std::string ssid, sec = "psk";
        std::optional<std::string> pw;
        auto pw_guard = quaderno::detail::make_scope_guard([&]() noexcept {
            if (pw) wipe_string(*pw);
        });
        bool pw_stdin = false, end_opts = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (!end_opts && args[i] == "--") { end_opts = true; continue; }
            if (!end_opts && args[i] == "--security") {
                if (i + 1 >= args.size()) throw UsageError("wifi add: --security requires a value");
                sec = args[++i];
            } else if (!end_opts && args[i] == "--password") {
                if (i + 1 >= args.size()) throw UsageError("wifi add: --password requires a value");
                pw = args[++i];
            } else if (!end_opts && args[i] == "--password-stdin") {
                pw_stdin = true;
            } else if (!end_opts && !args[i].empty() && args[i][0] == '-') {
                throw UsageError("wifi add: unknown option " + args[i]);
            } else if (ssid.empty()) {
                ssid = args[i];
            } else {
                throw UsageError("wifi add: unexpected argument " + args[i]);
            }
        }
        if (ssid.empty()) throw UsageError("wifi add: SSID required");
        std::string secret = read_secret(pw, pw_stdin, "Wi-Fi password for " + ssid + ": ",
                                         sec == "psk" || sec == "eap");
        auto secret_guard = quaderno::detail::make_scope_guard([&]() noexcept {
            wipe_string(secret);
        });
        quaderno_wifi_config_t cfg{};
        quaderno_wifi_config_init(&cfg);
        cfg.ssid = ssid.c_str();
        cfg.security = sec.c_str();
        cfg.passwd = secret.empty() ? nullptr : secret.c_str();
        dev.wifi_add(cfg);
        std::cout << tty_safe("added " + ssid + " (" + sec + ")") << "\n";
    } else if (act == "rm") {
        if (args.size() != 3) throw UsageError("wifi rm: SSID SECURITY");
        dev.wifi_delete(args[1], args[2]);
        std::cout << tty_safe("deleted " + args[1] + " (" + args[2] + ")") << "\n";
    } else {
        throw UsageError("wifi: unknown subcommand " + act);
    }
    return EXIT_OK;
}

int cmd_power(quaderno::Device &dev, const CmdArgs &args) {
    if (args.size() != 1) throw UsageError("power: expected sleep|wake|reboot|shutdown");
    const std::string &act = args[0];
    if (act == "sleep") dev.sleep();
    else if (act == "wake") dev.wake();
    else if (act == "reboot") dev.reboot();
    else if (act == "shutdown") dev.shutdown();
    else throw UsageError("power: unknown action " + act);
    std::cout << "sent " << act << "\n";
    return EXIT_OK;
}

int cmd_firmware(quaderno::Device &dev, const CmdArgs &args) {
    if (args.empty()) throw UsageError("firmware: expected precheck|upload|update");
    const std::string &act = args[0];
    if (act == "precheck") {
        auto pre = dev.firmware_precheck();
        std::cout << "battery: " << (pre.battery_ok ? "ok" : "ng")
                  << "\nimage_file: " << (pre.image_file_ok ? "ok" : "ng") << "\n";
    } else if (act == "upload") {
        if (args.size() != 2) throw UsageError("firmware upload: PKG path required");
        auto res = dev.upload_firmware(args[1]);
        std::cout << "uploaded " << res.current_bytes << " bytes (completed="
                  << (res.completed ? "yes" : "no") << ")\n";
    } else if (act == "update") {
        bool yes = (args.size() == 2 && (args[1] == "-y" || args[1] == "--yes"));
        if (!yes) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  "starting a firmware update reboots the device; pass --yes to proceed");
        }
        dev.start_firmware_update();
        std::cout << "firmware update started\n";
    } else {
        throw UsageError("firmware: unknown subcommand " + act);
    }
    return EXIT_OK;
}

int cmd_pen_buttons(quaderno::Device &dev, const CmdArgs &args) {
    if (args.empty()) throw UsageError("pen-buttons: expected ls|set");
    if (args[0] == "ls") {
        std::cout << tty_safe(dev.pen_buttons_json()) << "\n";
    } else if (args[0] == "set") {
        if (args.size() != 3) throw UsageError("pen-buttons set: BUTTON FUNCTION");
        std::string payload = "[{\"button_id\":" + json_escape(args[1])
                            + ",\"function\":" + json_escape(args[2]) + "}]";
        dev.set_pen_buttons_json(payload);
        std::cout << tty_safe(args[1] + " = " + args[2]) << "\n";
    } else {
        throw UsageError("pen-buttons: unknown subcommand " + args[0]);
    }
    return EXIT_OK;
}

int cmd_certs(quaderno::Device &dev, const CmdArgs &args) {
    if (args.empty()) throw UsageError("certs: expected ls|add-ca|add-client|clear");
    const std::string &act = args[0];
    if (act == "ls") {
        std::cout << tty_safe("{\"ca\": " + dev.certs_json(false)
                              + ", \"client\": " + dev.certs_json(true) + "}") << "\n";
    } else if (act == "add-ca") {
        if (args.size() != 3) throw UsageError("certs add-ca: NAME FILE");
        auto data = read_file_bytes(fs::path(args[2]));
        dev.install_ca_cert(args[1], fs::path(args[2]).filename().string(), data);
        std::cout << tty_safe("installed CA cert " + args[1]) << "\n";
    } else if (act == "add-client") {
        std::string name, file;
        std::optional<std::string> pw;
        auto pw_guard = quaderno::detail::make_scope_guard([&]() noexcept {
            if (pw) wipe_string(*pw);
        });
        bool pw_stdin = false, end_opts = false;
        for (size_t i = 1; i < args.size(); ++i) {
            if (!end_opts && args[i] == "--") { end_opts = true; continue; }
            if (!end_opts && args[i] == "--password") {
                if (i + 1 >= args.size()) throw UsageError("certs add-client: --password requires a value");
                pw = args[++i];
            } else if (!end_opts && args[i] == "--password-stdin") {
                pw_stdin = true;
            } else if (!end_opts && !args[i].empty() && args[i][0] == '-') {
                throw UsageError("certs add-client: unknown option " + args[i]);
            } else if (name.empty()) {
                name = args[i];
            } else if (file.empty()) {
                file = args[i];
            } else {
                throw UsageError("certs add-client: unexpected argument " + args[i]);
            }
        }
        if (name.empty() || file.empty()) throw UsageError("certs add-client: NAME FILE");
        std::string secret = read_secret(pw, pw_stdin, "PKCS#12 password for " + name + ": ", true);
        auto secret_guard = quaderno::detail::make_scope_guard([&]() noexcept {
            wipe_string(secret);
        });
        auto data = read_file_bytes(fs::path(file));
        dev.install_client_cert(name, fs::path(file).filename().string(), data, secret);
        std::cout << tty_safe("installed client cert " + name) << "\n";
    } else if (act == "clear") {
        bool yes = (args.size() == 2 && (args[1] == "-y" || args[1] == "--yes"));
        if (!yes) throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, "clearing all certificates requires --yes");
        dev.clear_certs();
        std::cout << "cleared certificates\n";
    } else {
        throw UsageError("certs: unknown subcommand " + act);
    }
    return EXIT_OK;
}

} // namespace qcli
