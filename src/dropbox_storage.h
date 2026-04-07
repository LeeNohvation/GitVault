#pragma once

#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif

#include "httplib.h"
#include <atomic>
#include <string>
#include <string_view>

#include "API.h"
#include "util.h"

class DropboxStorage : public API {
private:
    struct Metrics {
        std::atomic<uint64_t> put_calls{0};
        std::atomic<uint64_t> get_calls{0};
        std::atomic<uint64_t> exists_calls{0};
        std::atomic<uint64_t> remove_calls{0};
        std::atomic<uint64_t> uploaded_bytes{0};
        std::atomic<uint64_t> downloaded_bytes{0};
        std::atomic<uint64_t> retry_429_count{0};
        std::atomic<uint64_t> retry_sleep_ms{0};
    };

    static void check(const httplib::Result& res, int expected, std::string_view ctx);
    static void require_relative_path(std::string_view path);
    static void require_root_path(std::string_view path);

    std::string build_dropbox_path(std::string_view path) const;
    void require_initialized(std::string_view op) const;
    void write_metrics_if_requested() const;

    std::string access_token_;
    std::string root_path_;
    bool fetched = false;
    mutable Metrics metrics_;

public:
    ~DropboxStorage() override;
    void init(std::string access_token, std::string root_path) override;
    void fetch(std::string access_token, std::string root_path) override;
    bool destroy(std::string access_token, std::string root_path) override;
    void put(std::string_view path, const ByteVec& data, bool overwrite = true) const override;
    ByteVec get(std::string_view path) const override;
    bool exists(std::string_view path) const override;
    bool remove(std::string_view path) const override;
};
