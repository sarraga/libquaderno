/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * test_cpp_wrapper.cpp — Offline C++17 RAII wrapper tests using a mock transport.
 */

#include "quaderno.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct MockState {
    std::string rx;
    std::string tx;
    size_t tx_off = 0;
    std::vector<std::string> seen;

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
        seen.push_back(method + " " + path);

        int status = 200;
        std::string status_text = "OK";
        std::string extra_hdrs;
        std::string resp_body = "{}";

        if (method == "GET" && path.rfind("/auth/nonce/", 0) == 0) {
            resp_body = R"({"nonce":"cpp-nonce-123"})";
        } else if (method == "PUT" && path == "/auth") {
            status = 204; status_text = "No Content"; resp_body.clear();
            extra_hdrs = "Set-Cookie: Credentials=cpp-tok; Path=/\r\n";
        } else if (method == "GET" && path == "/ping") {
            status = 204; status_text = "No Content"; resp_body.clear();
        } else if (method == "GET" && path == "/api_version") {
            resp_body = R"({"value":"2.1"})";
        } else if (method == "GET" && path == "/resolve/entry/path/Document%2FNotes%2Ftest.pdf") {
            resp_body = R"({"entry_id":"doc-1","entry_name":"test.pdf","entry_path":"Document/Notes/test.pdf","entry_type":"document","file_size":"42","total_page":"5","current_page":"2"})";
        } else if (method == "GET" && path == "/folders/root/entries2?offset=0&limit=500") {
            resp_body = R"({"count":"1","entry_list":[{"entry_id":"f-1","entry_name":"Notes","entry_path":"Document/Notes/","entry_type":"folder"}]})";
        } else if (method == "GET" && path == "/folders/root/entries?offset=0&limit=500") {
            resp_body = R"({"count":"1","entry_list":[{"entry_id":"f-loop","entry_name":"Loop","entry_path":"Document/Loop","entry_type":"folder"}]})";
        } else if (method == "GET" && path == "/folders/f-loop/entries?offset=0&limit=500") {
            resp_body = R"({"count":"1","entry_list":[{"entry_id":"root","entry_name":"Document","entry_path":"Document","entry_type":"folder"}]})";
        } else if (method == "GET" && path == "/documents/doc-1/file") {
            resp_body = "%PDF-1.7-CPP";
        } else if (method == "GET" && path == "/system/configs/owner") {
            resp_body = R"({"value":"Ada"})";
        } else if (method == "PUT" && path == "/system/configs/owner") {
            assert(body == R"({"value":"Grace"})");
            status = 204; status_text = "No Content"; resp_body.clear();
        } else if (method == "PUT" && path == "/viewer/controls/open2") {
            assert(body == R"({"document_id":"doc-1","page":"4"})");
            status = 204; status_text = "No Content"; resp_body.clear();
        } else if (method == "GET" && path == "/system/status/battery") {
            resp_body = R"({"level":"88","status":"discharging","health":"good","plugged":"none","pen":"none","icon_type":"normal"})";
        } else if (method == "GET" && path == "/system/status/storage") {
            resp_body = R"({"capacity":"32000000000","available":"24000000000"})";
        } else if (method == "GET" && path == "/system/status/firmware_version") {
            resp_body = R"({"value":"2.2.09.11030FP","model_name":"QUADERNO A4"})";
        } else if (method == "GET" && path == "/system/status/mac_address") {
            resp_body = R"({"value":"aa:bb:cc:dd:ee:ff"})";
        } else if (method == "GET" && path == "/system/status/wifi_state") {
            resp_body = R"({"ssid":"SG9tZVdpRmk=","security":"psk","frequency_band":"5ghz","rssi_level":"3","state":"connected"})";
        } else if (method == "GET" && path == "/viewer/status/current_viewing") {
            resp_body = R"({"orientation":"portlait","view_mode":"single","views":[{"entry_id":"doc-1","title":"Test","current_page":"2","total_page":"5"}]})";
        } else if (method == "GET" && path == "/viewer/status/preset_marks") {
            resp_body = R"({"pattern_list":[{"pattern":"star"},{"pattern":"asterisk"}]})";
        } else if (method == "POST" && path == "/folders" && body.find("DupFolder") != std::string::npos) {
            status = 400; status_text = "Bad Request";
            resp_body = R"({"error_code":"40007","message":"conflict"})";
        } else if (method == "POST" && path == "/folders") {
            resp_body = R"({"folder_id":"f-new"})";
        } else if (method == "DELETE" && path == "/folders/f-new") {
            status = 204; status_text = "No Content"; resp_body.clear();
        } else if (method == "GET" && path == "/system/controls/screen_shot") {
            resp_body = "PNG-CPP";
        } else if (method == "GET" && path == "/resolve/entry/Document%2Fmissing.pdf") {
            status = 404; status_text = "Not Found";
            resp_body = R"({"error_code":"40400","message":"not found"})";
        } else if (method == "DELETE" && path == "/documents/locked-1") {
            status = 423; status_text = "Locked";
            resp_body = R"({"error_code":"42300","message":"open in viewer"})";
        } else if (method == "GET" && path == "/err/wifi-off") {
            status = 403; status_text = "Forbidden";
            resp_body = R"({"error_code":"40304","message":"Wi-Fi is off"})";
        } else {
            status = 500; status_text = "Unexpected";
            resp_body = R"({"error_code":"50000","message":"unexpected route"})";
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
    MockState state;
};

quaderno_transport_rc_t mock_connect(void *, const char *, uint16_t, int,
                                     const uint8_t *, size_t, int) {
    return QUADERNO_TRANSPORT_OK;
}

quaderno_ssize_t mock_send(void *ctx, const void *buf, size_t len) {
    auto *mt = static_cast<MockTransport *>(ctx);
    mt->state.rx.append(static_cast<const char *>(buf), len);
    mt->state.process_if_complete();
    return static_cast<quaderno_ssize_t>(len);
}

quaderno_ssize_t mock_recv(void *ctx, void *buf, size_t len) {
    auto *mt = static_cast<MockTransport *>(ctx);
    if (mt->state.tx_off >= mt->state.tx.size()) return 0;
    size_t n = std::min(len, mt->state.tx.size() - mt->state.tx_off);
    std::memcpy(buf, mt->state.tx.data() + mt->state.tx_off, n);
    mt->state.tx_off += n;
    return static_cast<quaderno_ssize_t>(n);
}

void mock_close(void *) {}
void mock_destroy(void *ctx) { delete static_cast<MockTransport *>(ctx); }

quaderno_transport_t *make_mock_transport() {
    auto *mt = new MockTransport();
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

} // namespace

int main() {
    std::string priv_pem = generate_test_rsa_pem();
    auto *t = make_mock_transport();

    quaderno_options_t opts{};
    quaderno_options_init(&opts);
    opts.addr = "127.0.0.1";
    opts.conn_mode = QUADERNO_CONN_DIRECT;
    opts.client_id = "cpp-client-id";
    opts.private_key_pem = priv_pem.c_str();
    opts.transport = t;

    quaderno::Device dev(opts, true);
    assert(dev.addr() == "127.0.0.1");

    dev.ping();
    assert(dev.api_version() == "2.1");

    auto entry = dev.resolve("Notes/test.pdf", true);
    assert(entry.id == "doc-1");
    assert(entry.relpath() == "Notes/test.pdf");
    assert(entry.is_document());
    assert(entry.kind == quaderno::EntryType::Document);
    assert(entry.file_size == 42);
    assert(entry.total_pages == 5);
    assert(entry.current_page == 2);

    assert(!dev.try_resolve("missing.pdf", false).has_value());

    auto items = dev.list_folder("root", true);
    assert(items.size() == 1);
    assert(items[0].is_folder());
    assert(items[0].path == "Document/Notes");

    // Cycle-safe walk (root -> f-loop -> root)
    auto walked = dev.walk("root", false);
    assert(walked.size() == 2 && walked[0].id == "f-loop" && walked[1].id == "root");

    auto bytes = dev.download("doc-1");
    assert(std::string(bytes.begin(), bytes.end()) == "%PDF-1.7-CPP");

    assert(dev.get_config("owner") == "Ada");
    dev.set_config("owner", "Grace");
    dev.open("doc-1", 4);

    auto bat = dev.battery();
    assert(bat.level == 88);
    assert(std::string(bat.status) == "discharging");

    auto st = dev.storage();
    assert(st.capacity == 32000000000LL);
    assert(st.available == 24000000000LL);

    auto fw = dev.firmware_version();
    assert(fw.version == "2.2.09.11030FP" && fw.model_name == "QUADERNO A4");
    assert(dev.mac_address() == "aa:bb:cc:dd:ee:ff");

    auto wifi = dev.wifi_state();
    assert(wifi.ssid == "HomeWiFi" && wifi.state == "connected");

    auto vw = dev.current_viewing();
    assert(vw.orientation == "portrait" && vw.views.size() == 1 && vw.views[0].current_page == 2);

    auto marks = dev.preset_marks();
    assert(marks.size() == 2 && marks[0] == "star" && marks[1] == "asterisk");

    assert(dev.create_folder("root", "Sub") == "f-new");
    dev.delete_folder("f-new", true);
    auto shot = dev.screenshot("png");
    assert(std::string(shot.begin(), shot.end()) == "PNG-CPP");

    // Typed LSP exception hierarchy checks (all HTTP domain errors inherit RequestError)
    bool caught_404 = false;
    try {
        (void)dev.resolve("missing.pdf", false);
    } catch (const quaderno::NotFoundError &e) {
        caught_404 = (e.code == QUADERNO_ERR_NOT_FOUND && e.http_status == 404 && e.device_code == "40400");
        const quaderno::RequestError &as_req = e;
        assert(as_req.http_status == 404);
    }
    assert(caught_404);

    bool caught_locked = false;
    try {
        dev.delete_document("locked-1");
    } catch (const quaderno::LockedError &e) {
        caught_locked = (e.code == QUADERNO_ERR_LOCKED && e.http_status == 423);
        const quaderno::RequestError &as_req = e;
        assert(as_req.http_status == 423);
    }
    assert(caught_locked);

    bool caught_exists_as_req = false;
    try {
        (void)dev.create_folder("root", "DupFolder");
    } catch (const quaderno::RequestError &e) {
        caught_exists_as_req = (dynamic_cast<const quaderno::ExistsError *>(&e) != nullptr
                                && e.code == QUADERNO_ERR_EXISTS);
    }
    assert(caught_exists_as_req);

    bool caught_wifi_off = false;
    try {
        (void)dev.request_json("GET", "/err/wifi-off");
    } catch (const quaderno::WifiOffError &e) {
        const quaderno::RequestError &as_req = e;
        caught_wifi_off = (as_req.code == QUADERNO_ERR_WIFI_OFF && as_req.device_code == "40304");
    }
    assert(caught_wifi_off);

    // Stale last_error defense: after a 404, invalid-arg call must throw InvalidArgError (not NotFoundError)
    bool caught_invalid_after_404 = false;
    try {
        (void)dev.resolve("missing.pdf", false);
    } catch (const quaderno::NotFoundError &) {}
    try {
        (void)dev.request_json("GET", "no-leading-slash");
    } catch (const quaderno::InvalidArgError &e) {
        caught_invalid_after_404 = (e.code == QUADERNO_ERR_INVALID_ARG);
    }
    assert(caught_invalid_after_404);

    // Free utility helpers
    assert(quaderno::norm_remote_path("") == "Document");
    assert(quaderno::norm_remote_path("/Books/Sailing/") == "Document/Books/Sailing");
    assert(quaderno::ipv6_from_serial("850000302014492") == "fe80::00e3:87ff:fe38:c266");
    assert(quaderno::is_wifi_addr("192.168.1.42"));
    assert(!quaderno::is_wifi_addr("127.0.0.1"));
    assert(quaderno::decode_ssid("SG9tZVdpRmk=") == "HomeWiFi");
    assert(quaderno::safe_local_name("Notes.pdf"));
    assert(!quaderno::safe_local_name("../evil.pdf"));
    std::string with_nul("A\0B\x1b[31mC\xe2\x80\xae" "日本語", 21);
    std::string sanitized = quaderno::sanitize_terminal(with_nul);
    assert(sanitized.find('\0') == std::string::npos);
    assert(sanitized.find('\x1b') == std::string::npos);
    assert(sanitized.find("\\x00") != std::string::npos);
    assert(sanitized.find("\\u202e") != std::string::npos);
    assert(sanitized.find("日本語") != std::string::npos);

    // inspect_credentials on non-existent directory reports unpaired cleanly
    auto ci = quaderno::inspect_credentials("/tmp/libquaderno_nonexistent_dir_v21_test");
    assert(!ci.has_credentials && !ci.has_pinned_cert && ci.serial.empty() && ci.pinned_cert_der.empty());

    // Move semantics & moved-from safety check
    quaderno::Device moved = std::move(dev);
    assert(static_cast<bool>(moved));
    assert(!static_cast<bool>(dev));
    assert(dev.raw() == nullptr);
    assert(dev.addr().empty());
    moved.ping();

    bool caught_moved_from = false;
    try {
        dev.ping();
    } catch (const quaderno::InvalidArgError &e) {
        caught_moved_from = (e.code == QUADERNO_ERR_INVALID_ARG);
    }
    assert(caught_moved_from);

    std::cout << "test_cpp_wrapper: ALL PASSED\n";
    return 0;
}
