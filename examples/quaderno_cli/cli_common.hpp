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

/**
 * Test whether stdout is connected to an interactive terminal (TTY).
 *
 * @return True if stdout is a TTY.
 */
bool is_stdout_tty();

/**
 * Test whether stderr is connected to an interactive terminal (TTY).
 *
 * @return True if stderr is a TTY.
 */
bool is_stderr_tty();

/**
 * Test whether stdin is connected to an interactive terminal (TTY).
 *
 * @return True if stdin is a TTY.
 */
bool is_stdin_tty();

/** Initialize the process umask-derived file creation mode (call once at startup). */
void init_file_mode();

/**
 * Enable or disable global verbose diagnostics mode (`-v` / `--verbose`).
 *
 * @param enabled True to enable diagnostic logging on stderr.
 */
void set_verbose(bool enabled);

/**
 * Query whether global verbose diagnostics mode is currently active.
 *
 * @return True if verbose logging is enabled.
 */
bool is_verbose();

/**
 * Extract subcommand-level `-v` / `--verbose` flags using cmd's option table.
 *
 * Respects value-taking flags for cmd (e.g. `mkdir -p -v Foo` treats `-p` as boolean
 * while `open -p -v` preserves `-v` as `-p`'s argument).
 *
 * @param      cmd         Subcommand name used to select the option table.
 * @param      raw_args    Raw subcommand argument list.
 * @param[out] verbose_out Set to true if `-v` or `--verbose` was found (left unchanged otherwise).
 * @return Filtered argument list with subcommand verbose flags removed.
 */
std::vector<std::string> extract_subcommand_verbose(const std::string &cmd,
                                                    const std::vector<std::string> &raw_args,
                                                    bool &verbose_out);

/**
 * Write a timestamped/prefixed diagnostic line to stderr when `-v` is active.
 *
 * @param msg Diagnostic message text.
 */
void vlog(const std::string &msg);

/**
 * Create a logging quaderno_transport_t wrapping an inner transport.
 *
 * @param inner Inner transport to wrap (ownership transfers immediately to the wrapper).
 * @return Heap-allocated logging transport, or nullptr on allocation failure.
 */
quaderno_transport_t *make_verbose_transport(quaderno_transport_t *inner);

/**
 * Return a human-readable string name for a quaderno_conn_mode_t value.
 *
 * @param mode Connection mode enum value.
 * @return Static string name (e.g. "auto", "usb", "mdns", "direct").
 */
const char *conn_mode_name(quaderno_conn_mode_t mode);

/**
 * Escape ANSI/control/BiDi sequences when printing untrusted text to a TTY.
 *
 * @param text      Input text (returned unchanged when the target stream is not a TTY).
 * @param to_stderr True to inspect stderr's TTY state instead of stdout's.
 * @return Sanitized string safe for terminal output.
 */
std::string tty_safe(const std::string &text, bool to_stderr = false);

/**
 * Overwrite a string's memory buffer in place to clear passphrases/secrets.
 *
 * @param[in,out] s String whose storage is zeroed and cleared.
 */
void wipe_string(std::string &s) noexcept;

/**
 * Escape a string as a double-quoted JSON literal (e.g. `"foo\"bar"`).
 *
 * @param s Raw UTF-8 string.
 * @return JSON-encoded quoted string literal.
 */
std::string json_escape(const std::string &s);

/**
 * Format a byte count into a human-readable string (e.g. "1.4M").
 *
 * @param bytes Byte count (negative values format as "-").
 * @return Formatted size string.
 */
std::string human_bytes(int64_t bytes);

/**
 * Format one remote entry line for `ls` / `search` CLI output.
 *
 * @param e         Remote entry to format.
 * @param long_fmt  True for detailed long listing (size, date, pages, path).
 * @param full_path True to display full path instead of entry basename.
 * @return Formatted terminal-safe output line.
 */
std::string format_entry_row(const quaderno::Entry &e, bool long_fmt, bool full_path);

/**
 * Read a secret password from an explicit flag, stdin, or an interactive no-echo TTY prompt.
 *
 * @param explicit_pw Optional password passed directly on the CLI.
 * @param from_stdin  True to read one line from stdin.
 * @param prompt      Interactive TTY prompt label.
 * @param required    True to throw UsageError if the resulting password is empty.
 * @return Retrieved secret string (caller should wipe via wipe_string()).
 * @throws UsageError if required is true and no password is provided, or if stdin/TTY read fails.
 */
std::string read_secret(const std::optional<std::string> &explicit_pw,
                        bool from_stdin, const std::string &prompt, bool required);

/**
 * Parse a strictly positive decimal integer from s.
 *
 * @param s   ASCII decimal string.
 * @param ctx Flag/argument label included in error messages.
 * @return Parsed positive integer (> 0).
 * @throws UsageError on non-numeric input, <= 0, or integer overflow.
 */
int parse_positive_int(const std::string &s, const std::string &ctx);

/* --- Connection & exit code helpers ------------------------------------------ */

/**
 * Map a quaderno::Error subclass to CLI exit codes (EXIT_ERROR, EXIT_CONNECT, EXIT_AUTH).
 *
 * @param err Exception thrown by libquaderno.
 * @return Process exit code (1, 3, or 4).
 */
int exit_code_for(const quaderno::Error &err);

/**
 * Populate a quaderno_options_t from GlobalOpts and environment variables.
 *
 * @param      g            Parsed global CLI flags.
 * @param[out] addr_storage Backing storage holding the resolved address string pointed to by options.
 * @param[out] cfg_storage  Backing storage holding the resolved config_dir string pointed to by options.
 * @return Populated quaderno_options_t whose string pointers borrow from addr_storage and cfg_storage.
 */
quaderno_options_t make_session_opts(const GlobalOpts &g,
                                     std::string &addr_storage,
                                     std::string &cfg_storage);

/**
 * Connect and authenticate a quaderno::Device using GlobalOpts.
 *
 * @param g Parsed global CLI options.
 * @return Authenticated Device handle.
 * @throws quaderno::Error on discovery, TLS pin, or authentication failure.
 */
quaderno::Device open_device(const GlobalOpts &g);

/* --- Remote path normalization, glob/regex matching & local safety ----------- */

/**
 * Normalize a remote path to `"Document"` or `"Document/..."` without trailing slashes.
 *
 * @param raw User-supplied remote path.
 * @return Normalized remote path.
 * @throws quaderno::InvalidArgError if the path contains invalid traversal segments.
 */
std::string norm_remote_path(const std::string &raw);

/**
 * Split a normalized remote path into its parent folder path and basename.
 *
 * @param norm_path Normalized remote path (e.g. `"Document/Notes/a.pdf"`).
 * @return Pair of `{parent_path, basename}`.
 */
std::pair<std::string, std::string> split_remote_path(const std::string &norm_path);

/**
 * Test whether s contains shell glob wildcard characters (`*`, `?`, `[`).
 *
 * @param s String to inspect.
 * @return True if any wildcard character is present.
 */
bool has_glob(const std::string &s);

/**
 * Match a single remote path component against a glob or case-insensitive regex.
 *
 * @param name      Entry basename to test.
 * @param pattern   Glob pattern or ECMAScript regex.
 * @param use_regex True to match as case-insensitive regex; false for glob matching.
 * @return True if name matches pattern.
 * @throws UsageError if use_regex is true and pattern is an invalid regular expression.
 */
bool match_component(const std::string &name, const std::string &pattern, bool use_regex);

/**
 * Resolve one remote path or wildcard/regex pattern into matching remote entries.
 *
 * @param      dev          Authenticated device session.
 * @param      spec         Remote path, glob, or regex specification.
 * @param      use_regex    True to interpret pattern components as case-insensitive regexes.
 * @param[out] used_pattern Set to true if any component was evaluated as a pattern.
 * @return Matching entries (may be empty if a pattern matched nothing).
 * @throws quaderno::NotFoundError if a literal (non-pattern) target does not exist.
 * @throws UsageError on invalid regex syntax, or quaderno::Error on device API failure.
 */
std::vector<quaderno::Entry> resolve_remote_targets(quaderno::Device &dev,
                                                    const std::string &spec,
                                                    bool use_regex,
                                                    bool &used_pattern);

/**
 * Ensure a remote folder exists, optionally creating missing intermediate folders.
 *
 * @param dev      Authenticated device session.
 * @param raw_path Target remote folder path.
 * @param parents  True to create missing parent folders (`mkdir -p` semantics).
 * @return Existing or newly created folder Entry.
 * @throws quaderno::Error on device API failure or if a non-folder exists at raw_path.
 */
quaderno::Entry ensure_remote_folder(quaderno::Device &dev, const std::string &raw_path,
                                     bool parents);

/**
 * Validate a relative `/`-separated remote path and join it safely under root (path-traversal guard).
 *
 * @param root           Trusted local base directory.
 * @param rel_slash_path Relative remote path using `/` separators.
 * @return Validated local path strictly contained beneath root.
 * @throws std::runtime_error if any component fails quaderno::safe_local_name().
 */
fs::path safe_local_join(const fs::path &root, const std::string &rel_slash_path);

/**
 * Atomically write bytes to dest via a unique mkstemp temporary file in the same directory.
 *
 * @param dest Destination local file path.
 * @param data Pointer to bytes to write.
 * @param len  Byte length of data.
 * @throws std::runtime_error on directory/temp-file creation, write, or rename failure.
 */
void write_file_atomic(const fs::path &dest, const void *data, size_t len);

/**
 * Stream a device download directly into a unique temp file and atomically rename to dest on success.
 *
 * Keeps memory usage O(1) and unlinks the temporary file on any error.
 *
 * @param dev       Authenticated device session (used for error translation).
 * @param dest      Destination local file path.
 * @param stream_fn Invoked with a C write callback and context to drive the streaming download.
 * @return Total number of bytes written.
 * @throws quaderno::Error on device download error, or std::runtime_error on local file I/O error.
 */
int64_t stream_to_file_atomic(
    quaderno::Device &dev, const fs::path &dest,
    const std::function<quaderno_err_t(quaderno_write_cb, void *)> &stream_fn);

/**
 * Read an entire local binary file into memory.
 *
 * @param path Local file path to read.
 * @return File contents as a byte vector.
 * @throws std::runtime_error if the file cannot be opened or read.
 */
std::vector<uint8_t> read_file_bytes(const fs::path &path);

/* --- Subcommand handlers (implemented in cli_files.cpp and cli_device.cpp) --- */

using CmdArgs = std::vector<std::string>;

/**
 * Execute the `ls` subcommand to list remote folders/documents.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_ls(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `get` subcommand to download remote documents or folders.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_get(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `put` subcommand to upload local PDFs or directories to the device.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_put(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `rm` subcommand to delete remote documents or folders.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_rm(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `mkdir` subcommand to create remote folders.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_mkdir(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `mv` subcommand to move or rename remote entries.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_mv(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `cp` subcommand to copy remote documents on the device.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_cp(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `replace` subcommand to replace an existing remote document's PDF content.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_replace(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `annotations` subcommand to export a document's PDF annotations.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_annotations(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `search` subcommand to search remote documents and folders.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_search(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `sync` subcommand to synchronize a local directory with a remote folder.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_sync(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `info` subcommand to display device hardware, battery, storage, and firmware status.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_info(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `ping` subcommand to check device reachability and API version.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_ping(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `open` subcommand to display a document on the QUADERNO screen.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_open(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `viewing` subcommand to inspect currently displayed documents/pages.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_viewing(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `marks` subcommand to list preset mark labels.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_marks(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `screenshot` subcommand to capture the device screen to a local PNG.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_screenshot(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `pastlog` subcommand to download the device diagnostic log archive.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_pastlog(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `config` subcommand to read or update device configuration keys.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_config(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `time` subcommand to synchronize the device clock with the host.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_time(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `templates` subcommand to list, upload, rename, or delete note templates.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_templates(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `wifi` subcommand to inspect, scan, add, or delete device Wi-Fi networks.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_wifi(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `power` subcommand (sleep, wake, reboot, shutdown, reset).
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_power(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `firmware` subcommand to precheck, upload, or trigger firmware updates.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_firmware(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `pen-buttons` subcommand to read or update stylus button assignments.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on API failure.
 */
int cmd_pen_buttons(quaderno::Device &dev, const CmdArgs &args);

/**
 * Execute the `certs` subcommand to list, install, or clear device TLS/EAP certificates.
 * @param dev  Authenticated device session.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, quaderno::Error on API failure, or std::runtime_error on local I/O error.
 */
int cmd_certs(quaderno::Device &dev, const CmdArgs &args);

/* Pre-auth / standalone commands */

/**
 * Execute the `addr` subcommand to discover and print the device's reachable host/IP address.
 * @param g    Global CLI options.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on discovery failure.
 */
int cmd_addr(const GlobalOpts &g, const CmdArgs &args);

/**
 * Execute the `pair` subcommand to pair with a QUADERNO device and save credentials.
 * @param g    Global CLI options.
 * @param args Subcommand CLI arguments.
 * @return Process exit code (EXIT_OK on success).
 * @throws UsageError on bad flags, or quaderno::Error on pairing/auth failure.
 */
int cmd_pair(const GlobalOpts &g, const CmdArgs &args);

/**
 * Execute the hidden `_complete` subcommand to output shell-completion candidates.
 * @param args Completion arguments passed by shell completion scripts.
 * @return Process exit code (EXIT_OK on success).
 */
int cmd_complete(const CmdArgs &args);

} // namespace qcli

#endif /* QUADERNO_CLI_COMMON_HPP */
