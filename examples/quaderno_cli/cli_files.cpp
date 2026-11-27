/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * cli_files.cpp — File, folder, search, transfer, and incremental sync commands
 * for `qd`.
 */

#include "cli_common.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>

namespace qcli {

/* --- Shared helpers for file commands ---------------------------------------- */

static void download_one_doc(quaderno::Device &dev, const quaderno::Entry &doc,
                             const fs::path &dest) {
    int64_t n = stream_to_file_atomic(dev, dest, [&](quaderno_write_cb cb, void *ud) {
        return quaderno_download(dev.raw(), doc.id.c_str(), -1, -1, cb, ud, nullptr);
    });
    std::cout << tty_safe("saved " + dest.string() + " (" + human_bytes(n) + ")") << "\n";
}

static void download_folder_tree(quaderno::Device &dev, const quaderno::Entry &folder,
                                 const fs::path &dest_root) {
    fs::create_directories(dest_root);
    std::string prefix = folder.path + "/";
    vlog("walking remote folder " + folder.path + "...");
    for (const auto &e : dev.walk(folder.id, true)) {
        if (e.path.rfind(prefix, 0) != 0) continue;
        std::string rel = e.path.substr(prefix.size());
        fs::path target = safe_local_join(dest_root, rel);
        if (e.is_folder()) {
            fs::create_directories(target);
        } else {
            download_one_doc(dev, e, target);
        }
    }
}

static bool has_pdf_ext(const fs::path &p) {
    std::string ext = p.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext == ".pdf";
}

/* --- ls ---------------------------------------------------------------------- */

int cmd_ls(quaderno::Device &dev, const CmdArgs &args) {
    bool long_fmt = false, recursive = false, use_regex = false;
    std::string path = "Document";
    bool seen_path = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-l" || a == "--long") long_fmt = true;
        else if (a == "-R" || a == "--recursive") recursive = true;
        else if (a == "-E" || a == "--regex") use_regex = true;
        else if (!a.empty() && a[0] == '-') throw UsageError("ls: unknown option " + a);
        else if (!seen_path) { path = a; seen_path = true; }
        else throw UsageError("ls: unexpected extra argument " + a);
    }

    bool by_pattern = false;
    auto targets = resolve_remote_targets(dev, path, use_regex, by_pattern);
    std::vector<quaderno::Entry> rows;
    if (by_pattern) {
        rows = std::move(targets);
    } else if (targets[0].is_folder()) {
        rows = recursive ? dev.walk(targets[0].id, true)
                         : dev.list_folder(targets[0].id, true);
    } else {
        rows = std::move(targets);
    }

    bool full_path = recursive || by_pattern;
    for (const auto &e : rows) {
        std::cout << tty_safe(format_entry_row(e, long_fmt, full_path)) << "\n";
    }
    return EXIT_OK;
}

/* --- get --------------------------------------------------------------------- */

int cmd_get(quaderno::Device &dev, const CmdArgs &args) {
    bool recursive = false, use_regex = false;
    std::string output;
    std::vector<std::string> remotes;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-r" || a == "--recursive") recursive = true;
        else if (a == "-E" || a == "--regex") use_regex = true;
        else if ((a == "-o" || a == "--output") && i + 1 < args.size()) output = args[++i];
        else if (!a.empty() && a[0] == '-') throw UsageError("get: unknown option " + a);
        else remotes.push_back(a);
    }
    if (remotes.empty()) throw UsageError("get: at least one remote path is required");

    std::vector<quaderno::Entry> resolved;
    for (const auto &spec : remotes) {
        bool pat = false;
        auto matches = resolve_remote_targets(dev, spec, use_regex, pat);
        resolved.insert(resolved.end(), matches.begin(), matches.end());
    }

    fs::path out_path = output.empty() ? fs::path(".") : fs::path(output);
    bool out_is_dir = output.empty() || fs::is_directory(out_path) || resolved.size() > 1;
    if (out_is_dir && !fs::exists(out_path)) fs::create_directories(out_path);

    for (const auto &e : resolved) {
        if (!quaderno::safe_local_name(e.name)) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, "unsafe remote filename: " + e.name);
        }
        fs::path dest = out_is_dir ? (out_path / e.name) : out_path;
        if (e.is_folder()) {
            if (!recursive) {
                std::cerr << tty_safe("skipping folder " + e.path + " (use -r)") << "\n";
                continue;
            }
            download_folder_tree(dev, e, dest);
        } else {
            download_one_doc(dev, e, dest);
        }
    }
    return EXIT_OK;
}

/* --- put --------------------------------------------------------------------- */

static std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static std::string local_basename(const fs::path &p) {
    fs::path norm = p.lexically_normal();
    std::string name = norm.filename().string();
    if (name.empty() || name == ".") name = norm.parent_path().filename().string();
    if (name.empty() || name == "." || name == "..") {
        std::error_code ec;
        fs::path canon = fs::weakly_canonical(p, ec);
        if (!ec) name = canon.filename().string();
    }
    return name;
}

static std::set<std::string> list_existing_names(quaderno::Device &dev, const std::string &folder_id) {
    std::set<std::string> names;
    for (const auto &e : dev.list_folder(folder_id, true)) {
        names.insert(e.name);
    }
    return names;
}

static std::string format_missing_folder_error(quaderno::Device &dev,
                                               const std::string &norm_target,
                                               bool allow_pdf_hint) {
    auto [parent, leaf] = split_remote_path(norm_target);
    (void)parent;
    std::string leaf_lc = to_lower_ascii(leaf);

    std::vector<std::string> hits;
    try {
        for (const auto &e : dev.walk("root", true)) {
            if (!e.is_folder()) continue;
            if (to_lower_ascii(e.name) == leaf_lc) {
                std::string rel = e.relpath();
                if (!rel.empty()) hits.push_back(rel);
                if (hits.size() >= 5) break;
            }
        }
    } catch (...) {
        /* Best-effort suggestion only */
    }

    std::string rel_target = norm_target;
    if (rel_target.rfind("Document/", 0) == 0) rel_target = rel_target.substr(9);

    std::string msg = "no folder '" + norm_target + "' on the device; create it with 'qd mkdir -p "
                    + rel_target + "'";
    if (allow_pdf_hint) msg += ", or give a new filename ending in .pdf";
    if (!hits.empty()) {
        msg += "\ndid you mean: ";
        for (size_t i = 0; i < hits.size(); ++i) {
            if (i > 0) msg += ", ";
            msg += "'" + hits[i] + "'";
        }
    }
    return msg;
}

static bool upload_one_pdf(quaderno::Device &dev, const quaderno::Entry &folder,
                           const std::string &remote_name, const fs::path &local_path,
                           std::set<std::string> &existing_names, bool skip_on_exists) {
    std::string remote_path = folder.path + "/" + remote_name;
    if (existing_names.count(remote_name) > 0) {
        if (skip_on_exists) {
            std::cerr << tty_safe("skip " + remote_path + ": already exists", true) << "\n";
            return true;
        }
        std::cerr << tty_safe("put: " + remote_path
                              + " already exists on the device (use 'qd replace' to overwrite)", true)
                  << "\n";
        return false;
    }

    vlog("uploading " + local_path.string() + " -> " + remote_path);
    try {
        dev.upload_file(folder.id, remote_name, local_path.string());
    } catch (const quaderno::Error &e) {
        if (e.http_status == 400 && e.device_code == "40007") {
            existing_names.insert(remote_name);
            if (skip_on_exists) {
                std::cerr << tty_safe("skip " + remote_path + ": already exists", true) << "\n";
                return true;
            }
            std::cerr << tty_safe("put: " + remote_path
                                  + " already exists on the device (use 'qd replace' to overwrite)", true)
                      << "\n";
            return false;
        }
        throw;
    }
    existing_names.insert(remote_name);
    std::cout << tty_safe("uploaded " + remote_path) << "\n";
    return true;
}

static void upload_local_dir(quaderno::Device &dev, const fs::path &local_dir,
                             const std::string &remote_dir, int &failures) {
    quaderno::Entry target = ensure_remote_folder(dev, remote_dir, true);
    std::set<std::string> existing_names = list_existing_names(dev, target.id);

    std::vector<fs::directory_entry> entries;
    for (const auto &item : fs::directory_iterator(local_dir)) {
        std::string name = item.path().filename().string();
        if (name.empty() || name[0] == '.') continue;
        entries.push_back(item);
    }
    std::sort(entries.begin(), entries.end(),
              [](const fs::directory_entry &a, const fs::directory_entry &b) {
                  return a.path().filename().string() < b.path().filename().string();
              });

    for (const auto &item : entries) {
        std::string name = item.path().filename().string();
        if (item.is_directory()) {
            upload_local_dir(dev, item.path(), target.path + "/" + name, failures);
        } else if (item.is_regular_file() && has_pdf_ext(item.path())) {
            if (!upload_one_pdf(dev, target, name, item.path(), existing_names, true)) {
                failures++;
            }
        }
    }
}

int cmd_put(quaderno::Device &dev, const CmdArgs &args) {
    bool recursive = false;
    bool dest_explicit = false;
    std::string dest = "Document";
    std::vector<std::string> locals;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-r" || a == "--recursive") {
            recursive = true;
        } else if (a == "-d" || a == "--dest") {
            if (i + 1 >= args.size()) {
                throw UsageError("put: " + a + " requires a destination path");
            }
            dest = args[++i];
            dest_explicit = true;
        } else if (!a.empty() && a[0] == '-') {
            throw UsageError("put: unknown option " + a);
        } else {
            locals.push_back(a);
        }
    }
    if (locals.empty()) throw UsageError("put: at least one local file/directory is required");

    /* If -d was omitted and the final positional argument does not exist locally
     * and does not look like a PDF filename, check whether it names a remote folder
     * (supporting `qd put file.pdf Books/Sailing` and catching typos before uploading). */
    std::optional<quaderno::Entry> resolved_dest;
    bool dest_resolved = false;
    if (!dest_explicit && locals.size() >= 2) {
        const std::string &last = locals.back();
        fs::path last_path(last);
        std::error_code ec;
        if (!fs::exists(last_path, ec) && !has_pdf_ext(last_path)) {
            std::string norm_cand = norm_remote_path(last);
            auto remote_cand = dev.try_resolve(norm_cand, true);
            if (remote_cand && remote_cand->is_folder()) {
                vlog("using trailing remote folder '" + norm_cand + "' as destination");
                dest = last;
                resolved_dest = std::move(remote_cand);
                dest_resolved = true;
                locals.pop_back();
            } else if (remote_cand && !remote_cand->is_folder()) {
                std::cerr << tty_safe("put: " + norm_cand
                                      + " exists on the device and is not a folder", true) << "\n";
                return EXIT_ERROR;
            } else {
                std::string msg = "put: '" + last
                                + "' is neither a local file nor an existing device folder\n  "
                                + format_missing_folder_error(dev, norm_cand, false)
                                + "\n  (tip: pass '-d FOLDER' to specify a remote destination folder)";
                std::cerr << tty_safe(msg, true) << "\n";
                return EXIT_ERROR;
            }
        }
    }

    /* Validate all local paths upfront so a missing/invalid argument never causes
     * earlier files to be silently uploaded into the wrong folder. */
    for (size_t i = 0; i < locals.size(); ++i) {
        const std::string &loc = locals[i];
        fs::path p(loc);
        std::error_code ec;
        bool is_last_trailing = (!dest_explicit && locals.size() >= 2 && i + 1 == locals.size());
        if (!fs::exists(p, ec)) {
            std::string msg = "put: local file not found: " + loc;
            if (is_last_trailing && has_pdf_ext(p)) {
                msg += " (to upload under a new remote name, pass -d " + loc + ")";
            }
            std::cerr << tty_safe(msg, true) << "\n";
            return EXIT_ERROR;
        }
        if (fs::is_directory(p, ec)) {
            if (!recursive) {
                std::string msg = "put: '" + loc + "' is a local directory (pass -r to upload directories";
                if (is_last_trailing) {
                    msg += ", or -d " + loc + " to upload into remote folder " + loc;
                }
                msg += ")";
                std::cerr << tty_safe(msg, true) << "\n";
                return EXIT_ERROR;
            }
        } else if (!fs::is_regular_file(p, ec)) {
            std::cerr << tty_safe("put: not a regular file: " + loc, true) << "\n";
            return EXIT_ERROR;
        } else if (!has_pdf_ext(p)) {
            std::cerr << tty_safe("put: rejecting non-PDF file: " + loc, true) << "\n";
            return EXIT_ERROR;
        }
    }

    std::string norm_dest = norm_remote_path(dest);
    if (!dest_resolved) {
        resolved_dest = dev.try_resolve(norm_dest, true);
    }

    if (resolved_dest && !resolved_dest->is_folder()) {
        std::cerr << tty_safe("put: " + norm_dest
                              + " already exists on the device (use 'qd replace' to overwrite)", true)
                  << "\n";
        return EXIT_ERROR;
    }

    int failures = 0;

    if (!resolved_dest) {
        if (locals.size() == 1) {
            fs::path p(locals[0]);
            std::error_code ec;
            if (fs::is_directory(p, ec)) {
                upload_local_dir(dev, p, norm_dest, failures);
                return failures > 0 ? EXIT_ERROR : EXIT_OK;
            }
            if (has_pdf_ext(fs::path(norm_dest))) {
                auto [parent_path, new_name] = split_remote_path(norm_dest);
                auto parent_entry = dev.try_resolve(parent_path, true);
                if (!parent_entry || !parent_entry->is_folder()) {
                    std::cerr << tty_safe("put: " + format_missing_folder_error(dev, parent_path, false),
                                          true) << "\n";
                    return EXIT_ERROR;
                }
                std::set<std::string> existing_names = list_existing_names(dev, parent_entry->id);
                if (!upload_one_pdf(dev, *parent_entry, new_name, p, existing_names, false)) {
                    failures++;
                }
                return failures > 0 ? EXIT_ERROR : EXIT_OK;
            }
        }
        std::cerr << tty_safe("put: " + format_missing_folder_error(dev, norm_dest, locals.size() == 1),
                              true) << "\n";
        return EXIT_ERROR;
    }

    /* Destination is an existing remote folder. */
    std::set<std::string> existing_names = list_existing_names(dev, resolved_dest->id);
    for (const auto &loc : locals) {
        fs::path p(loc);
        std::error_code ec;
        if (fs::is_directory(p, ec)) {
            std::string base = local_basename(p);
            std::string sub = base.empty() ? resolved_dest->path : (resolved_dest->path + "/" + base);
            upload_local_dir(dev, p, sub, failures);
        } else {
            if (!upload_one_pdf(dev, *resolved_dest, p.filename().string(), p, existing_names, false)) {
                failures++;
            }
        }
    }
    return failures > 0 ? EXIT_ERROR : EXIT_OK;
}

/* --- rm ---------------------------------------------------------------------- */

int cmd_rm(quaderno::Device &dev, const CmdArgs &args) {
    bool recursive = false, yes = false, use_regex = false;
    std::vector<std::string> remotes;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "-r" || a == "--recursive") recursive = true;
        else if (a == "-y" || a == "--yes") yes = true;
        else if (a == "-E" || a == "--regex") use_regex = true;
        else if (!a.empty() && a[0] == '-') throw UsageError("rm: unknown option " + a);
        else remotes.push_back(a);
    }
    if (remotes.empty()) throw UsageError("rm: at least one remote path is required");

    bool any_pattern = false;
    std::vector<quaderno::Entry> plan;
    for (const auto &spec : remotes) {
        bool pat = false;
        auto m = resolve_remote_targets(dev, spec, use_regex, pat);
        if (pat) any_pattern = true;
        plan.insert(plan.end(), m.begin(), m.end());
    }

    if (any_pattern && !yes) {
        std::cout << "pattern matches " << plan.size() << ":\n";
        for (const auto &e : plan) {
            std::cout << "  " << tty_safe(e.path + (e.is_folder() ? "/" : "")) << "\n";
        }
        if (!is_stdin_tty()) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  "not deleting pattern matches without confirmation; add --yes");
        }
        std::cout << "delete these " << plan.size() << "? [y/N] " << std::flush;
        std::string ans;
        std::getline(std::cin, ans);
        std::transform(ans.begin(), ans.end(), ans.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (ans != "y" && ans != "yes") {
            std::cout << "nothing deleted\n";
            return EXIT_OK;
        }
    }

    for (const auto &e : plan) {
        if (e.is_folder()) dev.delete_folder(e.id, recursive);
        else dev.delete_document(e.id);
        std::cout << tty_safe("deleted " + e.path) << "\n";
    }
    return EXIT_OK;
}

/* --- mkdir ------------------------------------------------------------------- */

int cmd_mkdir(quaderno::Device &dev, const CmdArgs &args) {
    bool parents = false;
    std::vector<std::string> remotes;
    for (const auto &a : args) {
        if (a == "-p" || a == "--parents") parents = true;
        else if (!a.empty() && a[0] == '-') throw UsageError("mkdir: unknown option " + a);
        else remotes.push_back(a);
    }
    if (remotes.empty()) throw UsageError("mkdir: at least one folder path is required");
    for (const auto &r : remotes) {
        auto created = ensure_remote_folder(dev, r, parents);
        std::cout << tty_safe("created " + created.path) << "\n";
    }
    return EXIT_OK;
}

/* --- mv & cp ----------------------------------------------------------------- */

static void parse_src_dst(const std::string &cmd_name, const CmdArgs &args,
                          bool &use_regex, std::vector<std::string> &srcs, std::string &dst) {
    std::vector<std::string> pos;
    for (const auto &a : args) {
        if (a == "-E" || a == "--regex") use_regex = true;
        else if (!a.empty() && a[0] == '-') throw UsageError(cmd_name + ": unknown option " + a);
        else pos.push_back(a);
    }
    if (pos.size() < 2) throw UsageError(cmd_name + ": requires SRC... DST");
    dst = pos.back();
    pos.pop_back();
    srcs = std::move(pos);
}

int cmd_mv(quaderno::Device &dev, const CmdArgs &args) {
    bool use_regex = false;
    std::vector<std::string> srcs;
    std::string dst;
    parse_src_dst("mv", args, use_regex, srcs, dst);

    std::vector<quaderno::Entry> items;
    for (const auto &s : srcs) {
        bool pat = false;
        auto m = resolve_remote_targets(dev, s, use_regex, pat);
        items.insert(items.end(), m.begin(), m.end());
    }

    std::string norm_dst = norm_remote_path(dst);
    auto existing_dst = dev.try_resolve(norm_dst, true);
    bool into_folder = existing_dst && existing_dst->is_folder();
    if (items.size() > 1 && !into_folder) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                              "moving multiple entries requires an existing destination folder: " + norm_dst);
    }

    for (const auto &e : items) {
        std::string new_parent_id;
        std::string new_name;
        if (into_folder) {
            new_parent_id = existing_dst->id;
            new_name = e.name;
        } else {
            auto [p_path, base] = split_remote_path(norm_dst);
            new_parent_id = dev.resolve(p_path, true).id;
            new_name = base;
        }
        if (e.is_folder()) dev.update_folder(e.id, new_name, new_parent_id);
        else dev.update_document(e.id, new_name, new_parent_id);
        std::cout << tty_safe("moved " + e.path + " -> " + (into_folder ? norm_dst + "/" + new_name : norm_dst)) << "\n";
    }
    return EXIT_OK;
}

int cmd_cp(quaderno::Device &dev, const CmdArgs &args) {
    bool use_regex = false;
    std::vector<std::string> srcs;
    std::string dst;
    parse_src_dst("cp", args, use_regex, srcs, dst);

    std::vector<quaderno::Entry> items;
    for (const auto &s : srcs) {
        bool pat = false;
        auto m = resolve_remote_targets(dev, s, use_regex, pat);
        items.insert(items.end(), m.begin(), m.end());
    }

    std::string norm_dst = norm_remote_path(dst);
    auto existing_dst = dev.try_resolve(norm_dst, true);
    bool into_folder = existing_dst && existing_dst->is_folder();
    if (items.size() > 1 && !into_folder) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                              "copying multiple documents requires an existing destination folder: " + norm_dst);
    }

    for (const auto &e : items) {
        if (e.is_folder()) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, "cp only supports documents: " + e.path);
        }
        std::string parent_id = into_folder ? existing_dst->id
                                            : dev.resolve(split_remote_path(norm_dst).first, true).id;
        std::string new_name = into_folder ? e.name : split_remote_path(norm_dst).second;
        dev.copy_document(e.id, parent_id, new_name);
        std::cout << tty_safe("copied " + e.path + " -> " + (into_folder ? norm_dst + "/" + new_name : norm_dst)) << "\n";
    }
    return EXIT_OK;
}

/* --- replace & annotations --------------------------------------------------- */

int cmd_replace(quaderno::Device &dev, const CmdArgs &args) {
    std::string local_path, remote_doc, revision;
    std::vector<std::string> pos;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if (a == "--revision" && i + 1 < args.size()) revision = args[++i];
        else if (!a.empty() && a[0] == '-') throw UsageError("replace: unknown option " + a);
        else pos.push_back(a);
    }
    if (pos.size() != 2) throw UsageError("replace: usage: replace LOCAL REMOTE [--revision REV]");
    local_path = pos[0];
    remote_doc = pos[1];

    auto entry = dev.resolve(norm_remote_path(remote_doc), true);
    auto res = dev.replace_file(entry.id, local_path, revision);
    std::cout << tty_safe("replaced " + entry.path) << "\n";
    if (!res.file_revision.empty()) std::cout << "revision: " << res.file_revision << "\n";
    return EXIT_OK;
}

int cmd_annotations(quaderno::Device &dev, const CmdArgs &args) {
    std::string output;
    std::vector<std::string> pos;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if ((a == "-o" || a == "--output") && i + 1 < args.size()) output = args[++i];
        else if (!a.empty() && a[0] == '-') throw UsageError("annotations: unknown option " + a);
        else pos.push_back(a);
    }
    if (pos.size() != 2) throw UsageError("annotations: usage: annotations REMOTE PAGE [-o OUT]");
    int page = std::stoi(pos[1]);
    auto entry = dev.resolve(norm_remote_path(pos[0]), true);
    fs::path dest = output.empty() ? fs::path("annotations-p" + std::to_string(page) + ".bin")
                                   : fs::path(output);
    int64_t n = stream_to_file_atomic(dev, dest, [&](quaderno_write_cb cb, void *ud) {
        return quaderno_download_annotation(dev.raw(), entry.id.c_str(), page, cb, ud, nullptr);
    });
    std::cout << "saved " << dest.string() << " (" << human_bytes(n) << ")\n";
    return EXIT_OK;
}

/* --- search ------------------------------------------------------------------ */

int cmd_search(quaderno::Device &dev, const CmdArgs &args) {
    std::string keyword, target = "meta", origin_folder, sort_key, mark = "all";
    bool notes = false, docs = false, desc = false, long_fmt = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto &a = args[i];
        if ((a == "-t" || a == "--target") && i + 1 < args.size()) target = args[++i];
        else if ((a == "-f" || a == "--folder") && i + 1 < args.size()) origin_folder = args[++i];
        else if (a == "--notes") notes = true;
        else if (a == "--docs") docs = true;
        else if (a == "--sort" && i + 1 < args.size()) sort_key = args[++i];
        else if (a == "--desc") desc = true;
        else if (a == "--mark" && i + 1 < args.size()) mark = args[++i];
        else if (a == "-l" || a == "--long") long_fmt = true;
        else if (!a.empty() && a[0] == '-') throw UsageError("search: unknown option " + a);
        else if (keyword.empty()) keyword = a;
        else throw UsageError("search: unexpected argument " + a);
    }
    if (keyword.empty()) throw UsageError("search: keyword is required");
    if (notes && docs) throw UsageError("search: --notes and --docs are mutually exclusive");

    std::string wire_target = "document_meta";
    if (target == "body") wire_target = "document_body";
    else if (target == "mark") wire_target = "annotation_pattern";
    else if (target != "meta") throw UsageError("search: --target must be meta, body, or mark");

    std::string wire_etype = notes ? "notes" : (docs ? "documents" : "all");
    std::string wire_annot;
    if (target == "mark") {
        if (mark == "hand") wire_annot = "handwritings";
        else if (mark == "highlight") wire_annot = "highlights";
        else if (mark == "all") wire_annot = "all";
        else throw UsageError("search: --mark must be all, hand, or highlight");
    }

    std::string order_type;
    if (!sort_key.empty()) {
        static const std::map<std::string, std::string> kSort = {
            {"name", "entry_name"}, {"title", "title"}, {"author", "author"},
            {"date", "modified_date"}, {"read", "reading_date"},
            {"size", "file_size"}, {"created", "created_date"},
        };
        auto it = kSort.find(sort_key);
        if (it == kSort.end()) throw UsageError("search: unknown --sort field " + sort_key);
        order_type = it->second + (desc ? "_desc" : "_asc");
    }

    std::string origin_id;
    if (!origin_folder.empty()) origin_id = dev.resolve(norm_remote_path(origin_folder), true).id;

    quaderno_search_opts_t opts{};
    opts.target = wire_target.c_str();
    opts.entry_type = wire_etype.c_str();
    opts.annotation_type = wire_annot.empty() ? nullptr : wire_annot.c_str();
    opts.origin_folder_id = origin_id.empty() ? nullptr : origin_id.c_str();
    opts.order_type = order_type.empty() ? nullptr : order_type.c_str();
    opts.use_v2 = 1;

    auto rows = dev.search(keyword, &opts);
    for (const auto &e : rows) {
        std::cout << tty_safe(format_entry_row(e, long_fmt, true)) << "\n";
    }
    if (rows.empty()) std::cerr << "no matches for '" << keyword << "'\n";
    return EXIT_OK;
}

/* --- sync (incremental device -> local mirror via .quaderno-sync.json) ------- */

struct SyncRecord {
    std::string path;
    std::string rev;
    int64_t size = 0;
    int64_t mtime = 0;
};

struct SyncState {
    std::string remote;
    std::map<std::string, SyncRecord> entries;
};

static constexpr const char *kSyncStateFile = ".quaderno-sync.json";

static void save_sync_state(const fs::path &state_path, const SyncState &st) {
    std::ostringstream oss;
    oss << "{\n \"remote\": " << json_escape(st.remote) << ",\n \"entries\": {\n";
    size_t i = 0;
    for (const auto &[id, rec] : st.entries) {
        oss << "  " << json_escape(id) << ": {"
            << "\"path\": " << json_escape(rec.path) << ", "
            << "\"rev\": " << (rec.rev.empty() ? "null" : json_escape(rec.rev)) << ", "
            << "\"size\": " << rec.size << ", "
            << "\"mtime\": " << rec.mtime << "}";
        if (++i < st.entries.size()) oss << ",";
        oss << "\n";
    }
    oss << " }\n}\n";
    std::string payload = oss.str();
    write_file_atomic(state_path, payload.data(), payload.size());
}

/* Minimal strict JSON parser for .quaderno-sync.json */
struct MiniJson {
    const std::string &s;
    size_t p = 0;
    void ws() { while (p < s.size() && std::isspace(static_cast<unsigned char>(s[p]))) p++; }
    bool consume(char c) { ws(); if (p < s.size() && s[p] == c) { p++; return true; } return false; }
    void expect(char c) { if (!consume(c)) throw std::runtime_error("malformed sync state JSON"); }
    std::string parse_str() {
        expect('"');
        std::string out;
        while (p < s.size() && s[p] != '"') {
            if (s[p] == '\\' && p + 1 < s.size()) {
                p++;
                if (s[p] == 'n') out += '\n';
                else if (s[p] == 'r') out += '\r';
                else if (s[p] == 't') out += '\t';
                else out += s[p];
            } else {
                out += s[p];
            }
            p++;
        }
        expect('"');
        return out;
    }
    int64_t parse_int() {
        ws();
        size_t start = p;
        if (p < s.size() && s[p] == '-') p++;
        while (p < s.size() && std::isdigit(static_cast<unsigned char>(s[p]))) p++;
        if (p == start) throw std::runtime_error("expected integer in sync state");
        return std::stoll(s.substr(start, p - start));
    }
    void skip_null() {
        ws();
        if (s.compare(p, 4, "null") != 0) throw std::runtime_error("expected null");
        p += 4;
    }
};

static SyncState load_sync_state(const fs::path &state_path) {
    auto bytes = read_file_bytes(state_path);
    std::string text(bytes.begin(), bytes.end());
    MiniJson j{text};
    SyncState st;
    j.expect('{');
    bool first = true;
    while (!j.consume('}')) {
        if (!first) j.expect(',');
        first = false;
        std::string k = j.parse_str();
        j.expect(':');
        if (k == "remote") {
            st.remote = j.parse_str();
        } else if (k == "entries") {
            j.expect('{');
            bool ef = true;
            while (!j.consume('}')) {
                if (!ef) j.expect(',');
                ef = false;
                std::string eid = j.parse_str();
                j.expect(':');
                j.expect('{');
                SyncRecord rec;
                bool rf = true;
                while (!j.consume('}')) {
                    if (!rf) j.expect(',');
                    rf = false;
                    std::string rk = j.parse_str();
                    j.expect(':');
                    if (rk == "path") rec.path = j.parse_str();
                    else if (rk == "rev") {
                        j.ws();
                        if (j.p < text.size() && text[j.p] == 'n') j.skip_null();
                        else rec.rev = j.parse_str();
                    } else if (rk == "size") rec.size = j.parse_int();
                    else if (rk == "mtime") rec.mtime = j.parse_int();
                    else throw std::runtime_error("unknown field in sync state");
                }
                st.entries[eid] = std::move(rec);
            }
        } else {
            throw std::runtime_error("unknown top-level key in sync state");
        }
    }
    return st;
}

static bool stat_regular_file(const fs::path &p, int64_t &size_out, int64_t &mtime_out) {
#if defined(_WIN32)
    struct _stat64 st{};
    if (_stat64(p.string().c_str(), &st) != 0 || (st.st_mode & _S_IFMT) != _S_IFREG) return false;
    size_out = static_cast<int64_t>(st.st_size);
    mtime_out = static_cast<int64_t>(st.st_mtime);
    return true;
#else
    struct stat st{};
    if (lstat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    size_out = static_cast<int64_t>(st.st_size);
    mtime_out = static_cast<int64_t>(st.st_mtime);
    return true;
#endif
}

static bool is_pristine_file(const fs::path &root, const SyncRecord &rec) {
    fs::path p = safe_local_join(root, rec.path);
    int64_t fsz = 0, mtime = 0;
    if (!stat_regular_file(p, fsz, mtime)) return false;
    return fsz == rec.size && mtime == rec.mtime;
}

int cmd_sync(quaderno::Device &dev, const CmdArgs &args) {
    bool del = false, dry_run = false, force = false;
    std::vector<std::string> pos;
    for (const auto &a : args) {
        if (a == "--delete") del = true;
        else if (a == "-n" || a == "--dry-run") dry_run = true;
        else if (a == "--force") force = true;
        else if (!a.empty() && a[0] == '-') throw UsageError("sync: unknown option " + a);
        else pos.push_back(a);
    }
    if (pos.empty() || pos.size() > 2) {
        throw UsageError("sync: usage: sync LOCAL [REMOTE] [--delete] [-n] [--force]");
    }

    fs::path root = fs::absolute(fs::path(pos[0]));
    std::string remote_spec = (pos.size() == 2) ? pos[1] : "Document";
    auto folder = dev.resolve(norm_remote_path(remote_spec), true);
    if (!folder.is_folder()) {
        throw quaderno::Error(QUADERNO_ERR_INVALID_ARG, folder.path + " is not a folder");
    }

    fs::path state_path = root / kSyncStateFile;
    SyncState state;
    if (fs::exists(state_path)) {
        state = load_sync_state(state_path);
        if (state.remote != folder.path) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  root.string() + " mirrors " + state.remote + ", not " + folder.path);
        }
    } else {
        if (fs::is_directory(root) && !fs::is_empty(root) && !force) {
            throw quaderno::Error(QUADERNO_ERR_INVALID_ARG,
                                  root.string() + " is not empty and has no sync state; pass --force");
        }
        state.remote = folder.path;
    }

    if (!dry_run) fs::create_directories(root);
    const std::string pfx = dry_run ? "(dry run) " : "";
    std::string remote_prefix = folder.path + "/";
    std::set<std::string> seen;
    int n_new = 0, n_upd = 0, n_moved = 0, n_unch = 0, n_kept = 0, n_del = 0, n_gone = 0;

    vlog("walking remote folder " + folder.path + "...");
    for (const auto &e : dev.walk(folder.id, true)) {
        if (e.path.rfind(remote_prefix, 0) != 0) continue;
        std::string rel = e.path.substr(remote_prefix.size());
        if (rel == kSyncStateFile) continue;
        fs::path target = safe_local_join(root, rel);
        if (e.is_folder()) {
            if (!dry_run) fs::create_directories(target);
            continue;
        }
        seen.insert(e.id);
        auto it = state.entries.find(e.id);
        bool has_old = (it != state.entries.end());
        if (has_old && it->second.rev == e.revision && is_pristine_file(root, it->second)) {
            if (it->second.path == rel) { n_unch++; continue; }
            if (!fs::exists(target)) {
                std::cout << tty_safe(pfx + "move    " + it->second.path + " -> " + rel) << "\n";
                if (!dry_run) {
                    fs::create_directories(target.parent_path());
                    fs::rename(safe_local_join(root, it->second.path), target);
                    it->second.path = rel;
                    save_sync_state(state_path, state);
                }
                n_moved++;
                continue;
            }
        }
        if (fs::exists(target) && !(has_old && it->second.path == rel && is_pristine_file(root, it->second))) {
            std::cerr << tty_safe(pfx + "KEEP    " + rel + " (local file modified or untracked)") << "\n";
            n_kept++;
            continue;
        }
        std::cout << tty_safe(pfx + (has_old ? "update  " : "get     ") + rel) << "\n";
        (has_old ? n_upd : n_new)++;
        if (!dry_run) {
            int64_t n = stream_to_file_atomic(dev, target, [&](quaderno_write_cb cb, void *ud) {
                return quaderno_download(dev.raw(), e.id.c_str(), -1, -1, cb, ud, nullptr);
            });
            if (has_old && it->second.path != rel && is_pristine_file(root, it->second)) {
                std::error_code ec;
                fs::remove(safe_local_join(root, it->second.path), ec);
            }
            int64_t fsz = 0, mtime = 0;
            (void)stat_regular_file(target, fsz, mtime);
            state.entries[e.id] = {rel, e.revision, n, mtime};
            save_sync_state(state_path, state);
        }
    }

    for (auto it = state.entries.begin(); it != state.entries.end(); ) {
        if (seen.count(it->first)) { ++it; continue; }
        if (!del) {
            std::cout << tty_safe(pfx + "gone    " + it->second.path + " (kept; use --delete)") << "\n";
            n_gone++;
            ++it;
            continue;
        }
        if (is_pristine_file(root, it->second)) {
            std::cout << tty_safe(pfx + "delete  " + it->second.path) << "\n";
            if (!dry_run) {
                std::error_code ec;
                fs::remove(safe_local_join(root, it->second.path), ec);
            }
            n_del++;
        } else {
            std::cerr << tty_safe(pfx + "KEEP    " + it->second.path + " (changed locally)") << "\n";
            n_kept++;
        }
        if (!dry_run) it = state.entries.erase(it);
        else ++it;
    }

    if (!dry_run) save_sync_state(state_path, state);
    std::cout << tty_safe(pfx + "sync " + folder.path + " -> " + root.string() + ": "
                          + std::to_string(n_new) + " new, "
                          + std::to_string(n_upd) + " updated, "
                          + std::to_string(n_moved) + " moved, "
                          + std::to_string(n_unch) + " unchanged, "
                          + std::to_string(n_del) + " deleted, "
                          + std::to_string(n_kept) + " kept, "
                          + std::to_string(n_gone) + " gone") << "\n";
    return EXIT_OK;
}

} // namespace qcli
