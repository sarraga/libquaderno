/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_cli_put.cpp — Offline tests for `qd put` validation, trailing remote
 * folder detection, missing-folder suggestions, duplicate handling, and
 * recursive directory uploads using a stateful mock QUADERNO transport.
 */

#include "cli_common.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

struct MockEntry {
    std::string id;
    std::string name;
    std::string path;
    std::string parent_id;
    bool is_folder = false;
};

static std::string url_decode(const std::string &s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = { s[i + 1], s[i + 2], 0 };
            char *end = nullptr;
            unsigned long v = std::strtoul(hex, &end, 16);
            if (end == hex + 2) {
                out.push_back(static_cast<char>(v));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

static std::string json_str_field(const std::string &json, const std::string &key) {
    std::string needle = "\"" + key + "\":\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return "";
    pos += needle.size();
    std::string out;
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) pos++;
        out.push_back(json[pos++]);
    }
    return out;
}

static std::string json_esc(const std::string &s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

struct MockDeviceState {
    std::string rx;
    std::string tx;
    size_t tx_off = 0;
    int next_id = 100;
    int post_docs_count = 0;
    int post_folders_count = 0;
    std::string force_40007_filename;

    std::vector<MockEntry> entries;

    MockDeviceState() {
        entries.push_back({"root", "Document", "Document", "", true});
        entries.push_back({"f-books", "Books", "Document/Books", "root", true});
        entries.push_back({"f-sailing", "Sailing", "Document/Books/Sailing", "f-books", true});
        entries.push_back({"doc-dup", "dup.pdf", "Document/Books/Sailing/dup.pdf", "f-sailing", false});
    }

    const MockEntry *find_by_path(const std::string &p) const {
        for (const auto &e : entries) {
            if (e.path == p) return &e;
        }
        return nullptr;
    }

    const MockEntry *find_by_id(const std::string &id) const {
        for (const auto &e : entries) {
            if (e.id == id) return &e;
        }
        return nullptr;
    }

    static std::string entry_json(const MockEntry &e) {
        return std::string("{\"entry_id\":\"") + json_esc(e.id)
            + "\",\"entry_name\":\"" + json_esc(e.name)
            + "\",\"entry_path\":\"" + json_esc(e.path)
            + "\",\"entry_type\":\"" + (e.is_folder ? "folder" : "document") + "\"}";
    }

    void process_if_complete() {
        size_t hdr_end = rx.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;
        std::string hdrs = rx.substr(0, hdr_end);
        size_t cl = 0;
        size_t cl_pos = hdrs.find("Content-Length:");
        if (cl_pos != std::string::npos) {
            cl = static_cast<size_t>(std::stoul(hdrs.substr(cl_pos + 15)));
        }
        if (rx.size() < hdr_end + 4 + cl) return;

        std::string req_line = hdrs.substr(0, hdrs.find("\r\n"));
        std::string body = rx.substr(hdr_end + 4, cl);
        rx.erase(0, hdr_end + 4 + cl);

        std::istringstream iss(req_line);
        std::string method, path;
        iss >> method >> path;

        int status = 200;
        std::string status_text = "OK";
        std::string extra_hdrs;
        std::string resp_body = "{}";

        if (method == "GET" && path.rfind("/auth/nonce/", 0) == 0) {
            resp_body = R"({"nonce":"cli-nonce"})";
        } else if (method == "PUT" && path == "/auth") {
            status = 204; status_text = "No Content"; resp_body.clear();
            extra_hdrs = "Set-Cookie: Credentials=cli-tok; Path=/\r\n";
        } else if (method == "GET" && path.rfind("/resolve/entry/path/", 0) == 0) {
            std::string target = url_decode(path.substr(20));
            const MockEntry *e = find_by_path(target);
            if (e) {
                resp_body = entry_json(*e);
            } else {
                status = 404; status_text = "Not Found";
                resp_body = R"({"error_code":"40400","message":"not found"})";
            }
        } else if (method == "GET" && path.rfind("/folders/", 0) == 0 && path.find("/entries2") != std::string::npos) {
            std::string rest = path.substr(9);
            std::string fid = url_decode(rest.substr(0, rest.find('/')));
            std::vector<const MockEntry *> kids;
            for (const auto &e : entries) {
                if (e.parent_id == fid) kids.push_back(&e);
            }
            std::ostringstream oss;
            oss << "{\"count\":\"" << kids.size() << "\",\"entry_list\":[";
            for (size_t i = 0; i < kids.size(); ++i) {
                if (i > 0) oss << ",";
                oss << entry_json(*kids[i]);
            }
            oss << "]}";
            resp_body = oss.str();
        } else if (method == "GET" && path.rfind("/folders2/", 0) == 0) {
            std::string fid = url_decode(path.substr(10));
            const MockEntry *e = find_by_id(fid);
            if (e) {
                resp_body = entry_json(*e);
            } else {
                status = 404; status_text = "Not Found";
                resp_body = R"({"error_code":"40400","message":"not found"})";
            }
        } else if (method == "POST" && path == "/folders") {
            post_folders_count++;
            std::string pid = json_str_field(body, "parent_folder_id");
            std::string fname = json_str_field(body, "folder_name");
            const MockEntry *parent = find_by_id(pid);
            assert(parent != nullptr);
            std::string nid = "f-" + std::to_string(next_id++);
            entries.push_back({nid, fname, parent->path + "/" + fname, pid, true});
            resp_body = "{\"folder_id\":\"" + nid + "\"}";
        } else if (method == "POST" && path == "/documents") {
            post_docs_count++;
            std::string pid = json_str_field(body, "parent_folder_id");
            std::string fname = json_str_field(body, "file_name");
            const MockEntry *parent = find_by_id(pid);
            assert(parent != nullptr);
            bool dup = (!force_40007_filename.empty() && fname == force_40007_filename);
            for (const auto &e : entries) {
                if (e.parent_id == pid && e.name == fname) dup = true;
            }
            if (dup) {
                status = 400; status_text = "Bad Request";
                resp_body = R"({"error_code":"40007","message":"The value of a parameter is conflicted. Please change the value. Bad parameter : fileName"})";
            } else {
                std::string nid = "doc-" + std::to_string(next_id++);
                entries.push_back({nid, fname, parent->path + "/" + fname, pid, false});
                resp_body = "{\"document_id\":\"" + nid + "\"}";
            }
        } else if (method == "PUT" && path.rfind("/documents/", 0) == 0 && path.find("/file") != std::string::npos) {
            size_t tb_pos = path.find("total_bytes=");
            long long total = (tb_pos != std::string::npos) ? std::stoll(path.substr(tb_pos + 12)) : 0;
            resp_body = "{\"current_bytes\":\"" + std::to_string(total)
                      + "\",\"received_bytes\":\"" + std::to_string(total)
                      + "\",\"completed\":\"yes\",\"file_revision\":\"rev1\"}";
        } else {
            status = 500; status_text = "Unexpected";
            resp_body = "{\"error_code\":\"50000\",\"message\":\"unexpected " + method + " " + path + "\"}";
        }

        std::ostringstream oss;
        oss << "HTTP/1.1 " << status << " " << status_text << "\r\n"
            << extra_hdrs
            << "Content-Length: " << resp_body.size() << "\r\n\r\n"
            << resp_body;
        tx = oss.str();
        tx_off = 0;
    }
};

struct MockTransport {
    quaderno_transport_t vtable{};
    MockDeviceState *state = nullptr;
};

quaderno_transport_rc_t mock_connect(void *, const char *, uint16_t, int,
                                     const uint8_t *, size_t, int) {
    return QUADERNO_TRANSPORT_OK;
}

quaderno_ssize_t mock_send(void *ctx, const void *buf, size_t len) {
    auto *mt = static_cast<MockTransport *>(ctx);
    mt->state->rx.append(static_cast<const char *>(buf), len);
    mt->state->process_if_complete();
    return static_cast<quaderno_ssize_t>(len);
}

quaderno_ssize_t mock_recv(void *ctx, void *buf, size_t len) {
    auto *mt = static_cast<MockTransport *>(ctx);
    if (mt->state->tx_off >= mt->state->tx.size()) return 0;
    size_t n = std::min(len, mt->state->tx.size() - mt->state->tx_off);
    std::memcpy(buf, mt->state->tx.data() + mt->state->tx_off, n);
    mt->state->tx_off += n;
    return static_cast<quaderno_ssize_t>(n);
}

void mock_close(void *) {}
void mock_destroy(void *ctx) { delete static_cast<MockTransport *>(ctx); }

quaderno_transport_t *make_mock_transport(MockDeviceState *state) {
    auto *mt = new MockTransport();
    mt->state = state;
    mt->vtable.ctx = mt;
    mt->vtable.connect = mock_connect;
    mt->vtable.send = mock_send;
    mt->vtable.recv = mock_recv;
    mt->vtable.close = mock_close;
    mt->vtable.destroy = mock_destroy;
    return &mt->vtable;
}

std::string generate_test_rsa_pem() {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    assert(pctx && EVP_PKEY_keygen_init(pctx) == 1);
    assert(EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) == 1);
    EVP_PKEY *pkey = nullptr;
    assert(EVP_PKEY_keygen(pctx, &pkey) == 1);
    EVP_PKEY_CTX_free(pctx);

    BIO *bio = BIO_new(BIO_s_mem());
    assert(PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    BUF_MEM *mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    std::string pem(mem->data, mem->length);
    BIO_free(bio);
    EVP_PKEY_free(pkey);
    return pem;
}

struct CapturedRun {
    int rc = 0;
    std::string out;
    std::string err;
};

CapturedRun run_put(quaderno::Device &dev, const qcli::CmdArgs &args) {
    std::ostringstream out_buf, err_buf;
    auto *old_out = std::cout.rdbuf(out_buf.rdbuf());
    auto *old_err = std::cerr.rdbuf(err_buf.rdbuf());
    int rc = 0;
    try {
        rc = qcli::cmd_put(dev, args);
    } catch (...) {
        std::cout.rdbuf(old_out);
        std::cerr.rdbuf(old_err);
        throw;
    }
    std::cout.rdbuf(old_out);
    std::cerr.rdbuf(old_err);
    return {rc, out_buf.str(), err_buf.str()};
}

void write_pdf(const fs::path &p) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary);
    ofs << "%PDF-1.4\n%%EOF\n";
}

} // namespace

int main() {
    fs::path tmp = fs::temp_directory_path() / "libquaderno_test_cli_put";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp);

    fs::path pdf_a = tmp / "alpha.pdf";
    fs::path pdf_b = tmp / "beta.pdf";
    fs::path pdf_dup = tmp / "dup.pdf";
    fs::path pdf_race = tmp / "race.pdf";
    fs::path local_dir = tmp / "MyDir";
    fs::path local_txt = tmp / "notes.txt";
    write_pdf(pdf_a);
    write_pdf(pdf_b);
    write_pdf(pdf_dup);
    write_pdf(pdf_race);
    write_pdf(local_dir / "one.pdf");
    write_pdf(local_dir / "dup.pdf");
    {
        std::ofstream ofs(local_txt);
        ofs << "not a pdf\n";
    }

    MockDeviceState state;
    std::string priv_pem = generate_test_rsa_pem();
    quaderno_options_t opts{};
    quaderno_options_init(&opts);
    opts.addr = "127.0.0.1";
    opts.conn_mode = QUADERNO_CONN_DIRECT;
    opts.client_id = "cli-test";
    opts.private_key_pem = priv_pem.c_str();
    opts.transport = make_mock_transport(&state);

    quaderno::Device dev(opts, true);

    // 1. Missing value after -d throws UsageError
    {
        bool caught = false;
        try {
            (void)run_put(dev, {pdf_a.string(), "-d"});
        } catch (const qcli::UsageError &) {
            caught = true;
        }
        assert(caught);
        assert(state.post_docs_count == 0);
    }

    // 2. Trailing nonexistent folder (e.g. `qd put alpha.pdf Documents/Books`):
    //    must upload NOTHING, create NO folder, and suggest `-d` + existing 'Books'
    {
        auto r = run_put(dev, {pdf_a.string(), "Documents/Books"});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(state.post_folders_count == 0);
        assert(r.err.find("local file not found: Documents/Books") != std::string::npos);
        assert(r.err.find("did you mean: 'Books'") != std::string::npos);
        assert(r.err.find("-d FOLDER") != std::string::npos);
    }

    // 3. Explicit `-d Documents/Books` must NOT silently create typo folder
    {
        auto r = run_put(dev, {"-d", "Documents/Books", pdf_a.string()});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(state.post_folders_count == 0);
        assert(r.err.find("no folder 'Document/Documents/Books'") != std::string::npos);
        assert(r.err.find("did you mean: 'Books'") != std::string::npos);
    }

    // 4. Trailing missing .pdf must fail upfront without uploading alpha.pdf
    {
        auto r = run_put(dev, {pdf_a.string(), (tmp / "missing.pdf").string()});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(r.err.find("local file not found") != std::string::npos);
        assert(r.err.find("pass '-d ") != std::string::npos);
    }

    // 5. Trailing local directory without -r must fail upfront without uploading alpha.pdf
    {
        auto r = run_put(dev, {pdf_a.string(), local_dir.string()});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(r.err.find("is a local directory") != std::string::npos);
        assert(r.err.find("-d ") != std::string::npos);
    }

    // 6. Non-PDF file rejected upfront before any upload
    {
        auto r = run_put(dev, {pdf_a.string(), local_txt.string(), "-d", "Books"});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(r.err.find("rejecting non-PDF") != std::string::npos);
    }

    // 7a. Trailing remote folder WITHOUT -d fails upfront (unambiguous grammar) with exact `-d` hint
    {
        auto r = run_put(dev, {pdf_a.string(), "Books/Sailing"});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == 0);
        assert(r.err.find("local file not found: Books/Sailing") != std::string::npos);
        assert(r.err.find("pass '-d Books/Sailing'") != std::string::npos);
    }

    // 7b. Explicit `-d Books/Sailing` uploads cleanly
    {
        auto r = run_put(dev, {"-d", "Books/Sailing", pdf_a.string()});
        assert(r.rc == qcli::EXIT_OK);
        assert(state.post_docs_count == 1);
        assert(r.out.find("uploaded Document/Books/Sailing/alpha.pdf") != std::string::npos);
        assert(state.find_by_path("Document/Books/Sailing/alpha.pdf") != nullptr);
    }

    // 8. Duplicate filename pre-check gives friendly replace hint (no POST /documents)
    {
        int before = state.post_docs_count;
        auto r = run_put(dev, {"-d", "Books/Sailing", pdf_dup.string()});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(state.post_docs_count == before);
        assert(r.err.find("already exists on the device") != std::string::npos);
        assert(r.err.find("qd replace") != std::string::npos);
    }

    // 9. Server-side 40007 fallback (e.g. Unicode NFC/NFD mismatch) also translates cleanly
    {
        state.force_40007_filename = "race.pdf";
        auto r = run_put(dev, {"-d", "Books/Sailing", pdf_race.string()});
        state.force_40007_filename.clear();
        assert(r.rc == qcli::EXIT_ERROR);
        assert(r.err.find("already exists on the device") != std::string::npos);
        assert(r.err.find("40007") == std::string::npos);
    }

    // 10. Single-file upload with explicit new filename `-d Books/Sailing/custom.pdf`
    {
        auto r = run_put(dev, {"-d", "Books/Sailing/custom.pdf", pdf_b.string()});
        assert(r.rc == qcli::EXIT_OK);
        assert(r.out.find("uploaded Document/Books/Sailing/custom.pdf") != std::string::npos);
        assert(state.find_by_path("Document/Books/Sailing/custom.pdf") != nullptr);
    }

    // 11. Uploading onto an existing remote document path gives friendly message
    {
        auto r = run_put(dev, {"-d", "Books/Sailing/dup.pdf", pdf_b.string()});
        assert(r.rc == qcli::EXIT_ERROR);
        assert(r.err.find("already exists on the device") != std::string::npos);
        assert(r.err.find("qd replace") != std::string::npos);
    }

    // 12. Default root upload (`qd put alpha.pdf`) still uploads to Document/alpha.pdf
    {
        auto r = run_put(dev, {pdf_a.string()});
        assert(r.rc == qcli::EXIT_OK);
        assert(r.out.find("uploaded Document/alpha.pdf") != std::string::npos);
        assert(state.find_by_path("Document/alpha.pdf") != nullptr);
    }

    // 13. Recursive directory upload with trailing slash + re-run skips duplicates cleanly
    {
        std::string dir_with_slash = local_dir.string() + "/";
        auto r1 = run_put(dev, {"-r", "-d", "Books", dir_with_slash});
        assert(r1.rc == qcli::EXIT_OK);
        assert(state.find_by_path("Document/Books/MyDir/one.pdf") != nullptr);
        assert(state.find_by_path("Document/Books/MyDir/dup.pdf") != nullptr);

        int before = state.post_docs_count;
        auto r2 = run_put(dev, {"-r", "-d", "Books", dir_with_slash});
        assert(r2.rc == qcli::EXIT_OK);
        assert(state.post_docs_count == before);
        assert(r2.err.find("skip Document/Books/MyDir/one.pdf: already exists") != std::string::npos);
        assert(r2.err.find("skip Document/Books/MyDir/dup.pdf: already exists") != std::string::npos);
    }

    // 14. Command-aware -v extraction: `mkdir -p -v Foo` extracts -v while `open -p -v` preserves value
    {
        bool v = false;
        auto out = qcli::extract_subcommand_verbose("mkdir", {"-p", "-v", "Books/New"}, v);
        assert(v == true);
        assert((out == std::vector<std::string>{"-p", "Books/New"}));

        v = false;
        out = qcli::extract_subcommand_verbose("open", {"-p", "-v", "Books/a.pdf"}, v);
        assert(v == false);
        assert((out == std::vector<std::string>{"-p", "-v", "Books/a.pdf"}));

        v = false;
        out = qcli::extract_subcommand_verbose("put", {"-d", "Books", "-v", "a.pdf"}, v);
        assert(v == true);
        assert((out == std::vector<std::string>{"-d", "Books", "a.pdf"}));

        v = false;
        out = qcli::extract_subcommand_verbose("ls", {"--", "-v"}, v);
        assert(v == false);
        assert((out == std::vector<std::string>{"--", "-v"}));
    }

    // 15. End-of-options `--` lets `qd put` upload dash-prefixed filenames cleanly
    {
        fs::path dash_pdf = tmp / "-leading-dash.pdf";
        write_pdf(dash_pdf);
        auto r = run_put(dev, {"-d", "Books/Sailing", "--", dash_pdf.string()});
        assert(r.rc == qcli::EXIT_OK);
        assert(state.find_by_path("Document/Books/Sailing/-leading-dash.pdf") != nullptr);
    }

#if !defined(_WIN32)
    // 16. Recursive `put -r` skips symlinks (no symlink-loop hang or escape)
    {
        fs::path sym_dir = tmp / "SymTree";
        fs::create_directories(sym_dir);
        write_pdf(sym_dir / "real.pdf");
        fs::create_directory_symlink(sym_dir, sym_dir / "loop");
        fs::create_symlink(pdf_a, sym_dir / "linked.pdf");

        auto r = run_put(dev, {"-r", "-d", "Books", sym_dir.string()});
        assert(r.rc == qcli::EXIT_OK);
        assert(state.find_by_path("Document/Books/SymTree/real.pdf") != nullptr);
        assert(state.find_by_path("Document/Books/SymTree/linked.pdf") == nullptr);
        assert(state.find_by_path("Document/Books/SymTree/loop") == nullptr);
    }
#endif

    // 17. Strict positive integer parser rejects junk/zero/negative/overflow
    {
        assert(qcli::parse_positive_int("42", "test") == 42);
        const char *bad_ints[] = {"", "0", "-1", "12abc", "999999999999999"};
        for (const char *s : bad_ints) {
            bool caught = false;
            try {
                (void)qcli::parse_positive_int(s, "test");
            } catch (const qcli::UsageError &) {
                caught = true;
            }
            assert(caught);
        }
    }

    // 18. Sync state MiniJson parses RFC 8259 \uXXXX and UTF-16 surrogate pairs cleanly
    {
        fs::path sync_dir = tmp / "sync_u_test";
        fs::create_directories(sync_dir);
        {
            std::ofstream ofs(sync_dir / ".quaderno-sync.json", std::ios::binary);
            ofs << "{\n \"remote\": \"Document/Books\",\n \"entries\": {\n"
                << "  \"id1\": {\"path\": \"\\u65e5\\u672c\\u8a9e/\\uD83D\\uDCC4.pdf\", \"rev\": \"r1\", \"size\": 5, \"mtime\": 1}\n"
                << " }\n}\n";
        }
        std::ostringstream cap_out, cap_err;
        auto *old_out = std::cout.rdbuf(cap_out.rdbuf());
        auto *old_err = std::cerr.rdbuf(cap_err.rdbuf());
        int src = qcli::cmd_sync(dev, {"-n", sync_dir.string(), "Books"});
        std::cout.rdbuf(old_out);
        std::cerr.rdbuf(old_err);
        assert(src == qcli::EXIT_OK);
        assert(cap_out.str().find("日本語/📄.pdf") != std::string::npos);
    }

    fs::remove_all(tmp, ec);
    std::cout << "test_cli_put: ALL PASSED\n";
    return 0;
}
