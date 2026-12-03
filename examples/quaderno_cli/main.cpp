/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * main.cpp — Entry point and top-level command dispatcher for the `qd` CLI.
 */

#include "cli_common.hpp"

#include <csignal>
#include <iostream>
#include <unordered_map>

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
          "  put LOCAL... [-d DEST] [-r]                Upload PDFs (or directories with -r)\n"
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
#endif
    qcli::init_file_mode();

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

    std::string cmd = argv[idx++];
    CmdArgs raw_rest;
    for (int i = idx; i < argc; ++i) raw_rest.emplace_back(argv[i]);
    CmdArgs rest = extract_subcommand_verbose(cmd, raw_rest, g.verbose);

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
        std::cerr << "qd: " << tty_safe(e.what(), true) << "\n";
        return EXIT_USAGE;
    } catch (const quaderno::Error &e) {
        if (is_verbose()) {
            std::string detail = "error code=" + std::to_string(static_cast<int>(e.code));
            if (e.http_status > 0) detail += " http=" + std::to_string(e.http_status);
            if (!e.device_code.empty()) detail += " device_code=" + e.device_code;
            vlog(detail);
        }
        std::cerr << "qd: " << tty_safe(e.what(), true) << "\n";
        return exit_code_for(e);
    } catch (const std::exception &e) {
        std::cerr << "qd: " << tty_safe(e.what(), true) << "\n";
        return EXIT_ERROR;
    }
}
