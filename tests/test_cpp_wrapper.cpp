/*
 * test_cpp_wrapper.cpp — Offline C++17 RAII wrapper tests using a mock transport.
 */

#include "quaderno.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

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
        } else if (method == "GET" && path == "/viewer/status/preset_marks") {
            resp_body = R"({"pattern_list":[{"pattern":"star"},{"pattern":"asterisk"}]})";
        } else if (method == "GET" && path == "/resolve/entry/Document%2Fmissing.pdf") {
            status = 404; status_text = "Not Found";
            resp_body = R"({"error_code":"40400","message":"not found"})";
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

int mock_connect(void *, const char *, uint16_t, int, const uint8_t *, size_t, int) { return 0; }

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
    assert(entry.is_document());
    assert(entry.file_size == 42);
    assert(entry.total_pages == 5);
    assert(entry.current_page == 2);

    auto items = dev.list_folder("root", true);
    assert(items.size() == 1);
    assert(items[0].is_folder());
    assert(items[0].path == "Document/Notes");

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

    auto marks = dev.preset_marks();
    assert(marks.size() == 2 && marks[0] == "star" && marks[1] == "asterisk");

    bool caught_404 = false;
    try {
        (void)dev.resolve("missing.pdf", false);
    } catch (const quaderno::Error &e) {
        caught_404 = (e.code == QUADERNO_ERR_NOT_FOUND && e.http_status == 404 && e.device_code == "40400");
    }
    assert(caught_404);

    // Move semantics check
    quaderno::Device moved = std::move(dev);
    moved.ping();

    std::cout << "test_cpp_wrapper: ALL PASSED\n";
    return 0;
}
