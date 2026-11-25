/*
 * quaderno.hpp — Optional header-only C++17 RAII wrapper over libquaderno (quaderno.h).
 */

#ifndef QUADERNO_HPP
#define QUADERNO_HPP

#include "quaderno.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace quaderno {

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
};

struct Entry {
    std::string id;
    std::string name;
    std::string path;
    std::string type;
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

    bool is_folder() const { return type == "folder"; }
    bool is_document() const { return type == "document"; }

    static Entry from_c(const quaderno_entry_t &c) {
        Entry e;
        if (c.id) e.id = c.id;
        if (c.name) e.name = c.name;
        if (c.path) e.path = c.path;
        if (c.type) e.type = c.type;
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

class Device {
public:
    explicit Device(const quaderno_options_t &opts, bool auto_auth = true) {
        quaderno_error_t err{};
        dev_ = auto_auth ? quaderno_connect(&opts, &err) : quaderno_new(&opts, &err);
        if (!dev_) throw Error(err);
    }

    ~Device() {
        if (dev_) quaderno_free(dev_);
    }

    Device(const Device &) = delete;
    Device &operator=(const Device &) = delete;

    Device(Device &&other) noexcept : dev_(other.dev_) { other.dev_ = nullptr; }
    Device &operator=(Device &&other) noexcept {
        if (this != &other) {
            if (dev_) quaderno_free(dev_);
            dev_ = other.dev_;
            other.dev_ = nullptr;
        }
        return *this;
    }

    quaderno_t *raw() const { return dev_; }
    std::string addr() const { return quaderno_addr(dev_); }

    void authenticate() { check(quaderno_authenticate(dev_)); }
    void ping() { check(quaderno_ping(dev_)); }

    std::string api_version() {
        char buf[64]{};
        check(quaderno_api_version(dev_, buf, sizeof(buf)));
        return buf;
    }

    Entry resolve(const std::string &path, bool v2 = false) {
        quaderno_entry_t raw{};
        check(quaderno_resolve(dev_, path.c_str(), v2 ? 1 : 0, &raw));
        Entry out = Entry::from_c(raw);
        quaderno_entry_free(&raw);
        return out;
    }

    Entry resolve_ext_id(const std::string &ext_id) {
        quaderno_entry_t raw{};
        check(quaderno_resolve_ext_id(dev_, ext_id.c_str(), &raw));
        Entry out = Entry::from_c(raw);
        quaderno_entry_free(&raw);
        return out;
    }

    std::vector<Entry> list_folder(const std::string &folder_id, bool v2 = false) {
        quaderno_entry_list_t raw{};
        check(quaderno_list_folder(dev_, folder_id.c_str(), v2 ? 1 : 0, nullptr, nullptr, &raw));
        std::vector<Entry> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Entry::from_c(raw.items[i]));
        quaderno_entry_list_free(&raw);
        return out;
    }

    std::vector<Entry> search(const std::string &keyword,
                              const quaderno_search_opts_t *opts = nullptr) {
        quaderno_entry_list_t raw{};
        check(quaderno_search(dev_, keyword.c_str(), opts, &raw));
        std::vector<Entry> out;
        out.reserve(raw.count);
        for (size_t i = 0; i < raw.count; ++i) out.push_back(Entry::from_c(raw.items[i]));
        quaderno_entry_list_free(&raw);
        return out;
    }

    std::vector<uint8_t> download(const std::string &doc_id,
                                  int64_t range_start = -1, int64_t range_end = -1) {
        std::vector<uint8_t> buf;
        auto cb = [](const void *data, size_t len, void *ud) -> size_t {
            auto *v = static_cast<std::vector<uint8_t> *>(ud);
            const auto *b = static_cast<const uint8_t *>(data);
            v->insert(v->end(), b, b + len);
            return len;
        };
        check(quaderno_download(dev_, doc_id.c_str(), range_start, range_end, cb, &buf, nullptr));
        return buf;
    }

    std::string get_config(const std::string &key) {
        char buf[256]{};
        check(quaderno_get_config(dev_, key.c_str(), buf, sizeof(buf)));
        return buf;
    }

    void set_config(const std::string &key, const std::string &value) {
        check(quaderno_set_config(dev_, key.c_str(), value.c_str()));
    }

    void open(const std::string &doc_id, int page = 0) {
        check(quaderno_open(dev_, doc_id.c_str(), page));
    }

    quaderno_battery_t battery() {
        quaderno_battery_t b{};
        check(quaderno_battery(dev_, &b));
        return b;
    }

    quaderno_storage_t storage() {
        quaderno_storage_t s{};
        check(quaderno_storage(dev_, &s));
        return s;
    }

    std::vector<std::string> preset_marks() {
        char **marks = nullptr;
        size_t count = 0;
        check(quaderno_preset_marks(dev_, &marks, &count));
        std::vector<std::string> out;
        out.reserve(count);
        for (size_t i = 0; i < count; ++i) out.emplace_back(marks[i]);
        quaderno_string_list_free(marks, count);
        return out;
    }

    std::string request_json(const std::string &method, const std::string &path,
                             const std::string &body = "") {
        char *raw = nullptr;
        check(quaderno_request_json(dev_, method.c_str(), path.c_str(),
                                    body.empty() ? nullptr : body.c_str(), &raw));
        std::string out = raw ? raw : "";
        quaderno_free_mem(raw);
        return out;
    }

private:
    quaderno_t *dev_ = nullptr;

    void check(quaderno_err_t rc) {
        if (rc != QUADERNO_OK) throw Error(*quaderno_last_error(dev_));
    }
};

} // namespace quaderno

#endif /* QUADERNO_HPP */
