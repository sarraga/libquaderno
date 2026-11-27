/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * cli_common.hpp — Shared utilities, path/pattern resolution, TTY helpers, and
 * command signatures for the example `qd` CLI tool.
 */

#ifndef QUADERNO_CLI_COMMON_HPP
#define QUADERNO_CLI_COMMON_HPP

#include "quaderno.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace qcli {

namespace fs = std::filesystem;

constexpr int EXIT_OK      = 0;
constexpr int EXIT_ERROR   = 1;
constexpr int EXIT_USAGE   = 2;
constexpr int EXIT_CONNECT = 3;
constexpr int EXIT_AUTH    = 4;

struct GlobalOpts {
    std::string addr;
    std::string config_dir;
    quaderno_conn_mode_t mode = QUADERNO_CONN_AUTO;
    bool mode_explicit = false;
    bool verbose = false;
};

struct UsageError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

/* --- Terminal & formatting helpers ------------------------------------------- */

bool is_stdout_tty();
bool is_stderr_tty();
bool is_stdin_tty();

/** Initialize process umask-derived file creation mode (call once at startup). */
void init_file_mode();

/** Enable/query global verbose diagnostics mode (`-v` / `--verbose`). */
void set_verbose(bool enabled);
bool is_verbose();

/**
 * Extract subcommand-level `-v` / `--verbose` flags using `cmd`'s own
 * value-taking option table (so e.g. `mkdir -p -v Foo` treats `-p` as boolean
 * while `open -p -v` preserves `-v` as `-p`'s argument).
 */
std::vector<std::string> extract_subcommand_verbose(const std::string &cmd,
                                                    const std::vector<std::string> &raw_args,
                                                    bool &verbose_out);

/** Write a timestamped/prefixed diagnostic line to stderr when `-v` is active. */
void vlog(const std::string &msg);

/** Create a logging quaderno_transport_t wrapping an inner transport (takes ownership of inner). */
quaderno_transport_t *make_verbose_transport(quaderno_transport_t *inner);

/** Return human-readable name for a quaderno_conn_mode_t. */
const char *conn_mode_name(quaderno_conn_mode_t mode);

/** Escape ANSI/control bytes when printing untrusted text to a TTY. */
std::string tty_safe(const std::string &text, bool to_stderr = false);

/** Overwrite a string's memory buffer in place (for passphrases/secrets). */
void wipe_string(std::string &s) noexcept;

/** Escape a string as a JSON quoted literal (e.g. "foo\"bar"). */
std::string json_escape(const std::string &s);

/** Format a byte count into a human-readable string (e.g. "1.4M"). */
std::string human_bytes(int64_t bytes);

/** Format one entry line for `ls` / `search` output. */
std::string format_entry_row(const quaderno::Entry &e, bool long_fmt, bool full_path);

/** Read a password from explicit flag, stdin, or TTY no-echo prompt. */
std::string read_secret(const std::optional<std::string> &explicit_pw,
                        bool from_stdin, const std::string &prompt, bool required);

/* --- Connection & exit code helpers ------------------------------------------ */

/** Map a quaderno::Error subclass to Python-compatible CLI exit codes (1, 3, 4). */
int exit_code_for(const quaderno::Error &err);

/** Build quaderno_options_t from GlobalOpts + environment variables. */
quaderno_options_t make_session_opts(const GlobalOpts &g,
                                     std::string &addr_storage,
                                     std::string &cfg_storage);

/** Connect and authenticate a Device using GlobalOpts. */
quaderno::Device open_device(const GlobalOpts &g);

/* --- Remote path normalization, glob/regex matching & local safety ----------- */

/** Normalize a remote path (ensuring "Document" / "Document/..." without trailing '/'). */
std::string norm_remote_path(const std::string &raw);

/** Split a remote path into (parent, basename). */
std::pair<std::string, std::string> split_remote_path(const std::string &norm_path);

/** Return true if s contains glob wildcards (*, ?, [). */
bool has_glob(const std::string &s);

/** Match a single path component against a glob or case-insensitive regex. */
bool match_component(const std::string &name, const std::string &pattern, bool use_regex);

/**
 * Resolve one remote path or pattern (glob or regex) into matching entries.
 * Sets `used_pattern` to true if any component was matched as a pattern.
 */
std::vector<quaderno::Entry> resolve_remote_targets(quaderno::Device &dev,
                                                    const std::string &spec,
                                                    bool use_regex,
                                                    bool &used_pattern);

/** Ensure a remote folder exists (creating missing parents when `parents` is true). */
quaderno::Entry ensure_remote_folder(quaderno::Device &dev, const std::string &raw_path,
                                     bool parents);

/** Validate a relative '/'-separated path from remote device and return safe local path under root. */
fs::path safe_local_join(const fs::path &root, const std::string &rel_slash_path);

/** Atomically write bytes to `dest` via a unique mkstemp temp file in the same directory. */
void write_file_atomic(const fs::path &dest, const void *data, size_t len);

/**
 * Stream a device download directly into a unique temp file and atomically rename
 * to `dest` on success (O(1) RAM, unlink on error). Returns total bytes written.
 */
int64_t stream_to_file_atomic(
    quaderno::Device &dev, const fs::path &dest,
    const std::function<quaderno_err_t(quaderno_write_cb, void *)> &stream_fn);

/** Read an entire local binary file into memory. */
std::vector<uint8_t> read_file_bytes(const fs::path &path);

/* --- Subcommand handlers (implemented in cli_files.cpp and cli_device.cpp) --- */

using CmdArgs = std::vector<std::string>;

int cmd_ls(quaderno::Device &dev, const CmdArgs &args);
int cmd_get(quaderno::Device &dev, const CmdArgs &args);
int cmd_put(quaderno::Device &dev, const CmdArgs &args);
int cmd_rm(quaderno::Device &dev, const CmdArgs &args);
int cmd_mkdir(quaderno::Device &dev, const CmdArgs &args);
int cmd_mv(quaderno::Device &dev, const CmdArgs &args);
int cmd_cp(quaderno::Device &dev, const CmdArgs &args);
int cmd_replace(quaderno::Device &dev, const CmdArgs &args);
int cmd_annotations(quaderno::Device &dev, const CmdArgs &args);
int cmd_search(quaderno::Device &dev, const CmdArgs &args);
int cmd_sync(quaderno::Device &dev, const CmdArgs &args);

int cmd_info(quaderno::Device &dev, const CmdArgs &args);
int cmd_ping(quaderno::Device &dev, const CmdArgs &args);
int cmd_open(quaderno::Device &dev, const CmdArgs &args);
int cmd_viewing(quaderno::Device &dev, const CmdArgs &args);
int cmd_marks(quaderno::Device &dev, const CmdArgs &args);
int cmd_screenshot(quaderno::Device &dev, const CmdArgs &args);
int cmd_pastlog(quaderno::Device &dev, const CmdArgs &args);
int cmd_config(quaderno::Device &dev, const CmdArgs &args);
int cmd_time(quaderno::Device &dev, const CmdArgs &args);
int cmd_templates(quaderno::Device &dev, const CmdArgs &args);
int cmd_wifi(quaderno::Device &dev, const CmdArgs &args);
int cmd_power(quaderno::Device &dev, const CmdArgs &args);
int cmd_firmware(quaderno::Device &dev, const CmdArgs &args);
int cmd_pen_buttons(quaderno::Device &dev, const CmdArgs &args);
int cmd_certs(quaderno::Device &dev, const CmdArgs &args);

/* Pre-auth / standalone commands */
int cmd_addr(const GlobalOpts &g, const CmdArgs &args);
int cmd_pair(const GlobalOpts &g, const CmdArgs &args);
int cmd_complete(const CmdArgs &args);

} // namespace qcli

#endif /* QUADERNO_CLI_COMMON_HPP */
