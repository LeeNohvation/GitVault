#include "dropbox_storage.h"

#include "json.hpp"

#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <utility>

namespace {
  using nlohmann::json;
}

DropboxStorage::~DropboxStorage() {
  write_metrics_if_requested();
}

  void DropboxStorage::check(const httplib::Result& res, int expected, std::string_view ctx) {
    if (!res) {
      throw std::runtime_error(std::string(ctx) + " request failed (network/TLS)");
    }
    if (res->status == expected) {
      return;
    }

    std::string body = res->body;
    if (body.size() > 4096) {
      body.resize(4096);
      body += "...";
    }
    throw std::runtime_error(std::string(ctx) + " failed. HTTP " + std::to_string(res->status) + ": " + body);
  }

  void DropboxStorage::require_relative_path(std::string_view path) {
    if (path.empty() || path.front() == '/') {
      throw std::runtime_error("invalid path: must be relative (e.g. \"a/b.txt\")");
    }
    if (path.find('\\') != std::string_view::npos) {
      throw std::runtime_error("invalid path: '\\\\' not allowed");
    }
    if (path.find("//") != std::string_view::npos) {
      throw std::runtime_error("invalid path: '//' not allowed");
    }
    if (path == "." || path == ".." || path.find("/./") != std::string_view::npos ||
        path.find("/../") != std::string_view::npos ||
        (path.size() >= 2 && path.substr(path.size() - 2) == "/.") ||
        (path.size() >= 3 && path.substr(path.size() - 3) == "/..")) {
      throw std::runtime_error("invalid path: '.' and '..' not allowed");
    }
  }

  void DropboxStorage::require_root_path(std::string_view path) {
    if (path.size() < 2 || path.front() != '/' || path.back() == '/') {
      throw std::runtime_error("invalid root path: use format like \"/my_root\"");
    }
    require_relative_path(path.substr(1));
  }

  std::string DropboxStorage::build_dropbox_path(std::string_view path) const {
    require_relative_path(path);
    return root_path_ + "/" + std::string(path);
  }

  void DropboxStorage::require_initialized(std::string_view op) const {
    if (!fetched) {
      throw std::runtime_error(std::string(op) + " requires init() first");
    }
  }

  void DropboxStorage::write_metrics_if_requested() const {
    const char* metrics_path = std::getenv("GITVAULT_METRICS_FILE");
    if (metrics_path == nullptr || metrics_path[0] == '\0') {
      return;
    }

    std::ofstream out(metrics_path, std::ios::trunc);
    if (!out) {
      return;
    }

    out << "put_calls=" << metrics_.put_calls.load(std::memory_order_relaxed) << "\n";
    out << "get_calls=" << metrics_.get_calls.load(std::memory_order_relaxed) << "\n";
    out << "exists_calls=" << metrics_.exists_calls.load(std::memory_order_relaxed) << "\n";
    out << "remove_calls=" << metrics_.remove_calls.load(std::memory_order_relaxed) << "\n";
    out << "uploaded_bytes=" << metrics_.uploaded_bytes.load(std::memory_order_relaxed) << "\n";
    out << "downloaded_bytes=" << metrics_.downloaded_bytes.load(std::memory_order_relaxed) << "\n";
    out << "retry_429_count=" << metrics_.retry_429_count.load(std::memory_order_relaxed) << "\n";
    out << "retry_sleep_ms=" << metrics_.retry_sleep_ms.load(std::memory_order_relaxed) << "\n";
  }

// 현재 클라우드에 해당 root 폴더가 생성되어 있는 지 확인 
void DropboxStorage::fetch(std::string access_token, std::string root_path) {
  if (fetched) {
    return;
  }
  
  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);

  access_token_ = access_token;
  root_path_ = root_path;

  if (access_token_.empty()) {
    throw std::runtime_error("dropbox access token is empty");
  }
  require_root_path(root_path_);

  {
    auto res = client.Post("/2/users/get_current_account",
                                {{"Authorization", "Bearer " + access_token_}},
                                "null",
                                "application/json");
    check(res, 200, "Token validation");
  }

  auto check_folder_exists = [&](const std::string& path, const std::string& name) {
    auto res = client.Post("/2/files/get_metadata",
                                {{"Authorization", "Bearer " + access_token_}},
                                json{{"path", path}}.dump(),
                                "application/json");

    if (!res) {
      throw std::runtime_error(name + " metadata request failed (network/TLS)");
    }

    if (res->status == 409) {
      throw std::runtime_error(name + " does not exist in cloud.");
    }

    if (res->status != 200) {
      throw std::runtime_error(name + " metadata failed. HTTP " +
                               std::to_string(res->status) + ": " + res->body);
    }

    // 타입 검증 (folder인지 확인)
    auto body = json::parse(res->body);
    if (body[".tag"] != "folder") {
      throw std::runtime_error(name + " exists but is not a folder.");
    }
  };

  // root 폴더 존재 확인
  check_folder_exists(root_path_, "Root folder");

  // objects 폴더 존재 확인
  check_folder_exists(root_path_ + "/objects", "Objects folder");

  fetched = true;
}

// 현재 클라우드에 전달받은 root 폴더를 생성. 이미 있는 경우 예외 던짐.
void DropboxStorage::init(std::string access_token, std::string root_path) {
  if (fetched) {
    return;
  }

  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);

  access_token_ = access_token;
  root_path_ = root_path;

  if (access_token_.empty()) {
    throw std::runtime_error("dropbox access token is empty");
  }
  require_root_path(root_path_);

  {
    auto res = client.Post("/2/users/get_current_account",
                                {{"Authorization", "Bearer " + access_token}},
                                "null",
                                "application/json");
    check(res, 200, "Token validation");
  }

  {
    auto res = client.Post("/2/files/create_folder_v2",
                                {{"Authorization", "Bearer " + access_token}},
                                json{{"path", root_path}, {"autorename", false}}.dump(),
                                "application/json");
    if (!res) {
      throw std::runtime_error("Create root folder request failed (network/TLS)");
    }
    if (res->status == 409) {
      throw std::runtime_error(
          "Vault root folder already exists: " + root_path + "\n" +
          "Use `gitvault tree " + root_path + "` to inspect it."
      );
    }
    if (res->status != 200) {
      throw std::runtime_error("Create root folder failed. HTTP " + std::to_string(res->status) + ": " +
                               res->body);
    }
  }

  {
    auto res = client.Post("/2/files/create_folder_v2",
                                {{"Authorization", "Bearer " + access_token}},
                                json{{"path", root_path + "/objects"}, {"autorename", false}}.dump(),
                                "application/json");
    if (!res) {
      throw std::runtime_error("Create objects folder request failed (network/TLS)");
    }
    if (res->status != 200) {
      throw std::runtime_error("Create objects folder failed. HTTP " + std::to_string(res->status) + ": " +
                               res->body);
    }
  }

  fetched = true;
}

bool DropboxStorage::destroy(std::string access_token, std::string root_path) {
  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);

  access_token_ = std::move(access_token);
  root_path_ = std::move(root_path);
  fetched = false;

  if (access_token_.empty()) {
    throw std::runtime_error("dropbox access token is empty");
  }
  require_root_path(root_path_);

  {
    auto res = client.Post("/2/users/get_current_account",
                                {{"Authorization", "Bearer " + access_token_}},
                                "null",
                                "application/json");
    check(res, 200, "Token validation");
  }

  auto res = client.Post("/2/files/delete_v2",
                              {{"Authorization", "Bearer " + access_token_}},
                              json{{"path", root_path_}}.dump(),
                              "application/json");
  if (!res) {
    throw std::runtime_error("Delete vault request failed (network/TLS)");
  }
  if (res->status == 200) {
    return true;
  }
  if (res->status == 409) {
    return false;
  }

  std::string body = res->body;
  if (body.size() > 4096) {
    body.resize(4096);
    body += "...";
  }
  throw std::runtime_error("Delete vault failed. HTTP " + std::to_string(res->status) + ": " + body);
}

// path에 data를 overwrite 유무에 맞추어 업로드 (150MB 제한)
void DropboxStorage::put(std::string_view path, const ByteVec& data, bool overwrite) const {
  require_initialized("put()");
  metrics_.put_calls.fetch_add(1, std::memory_order_relaxed);

  const int max_attempts = 5;
  int attempt = 0;

  while (true) {
    ++attempt;
    thread_local httplib::SSLClient client("content.dropboxapi.com", 443);
    client.set_keep_alive(true);

    httplib::Headers headers = {
        {"Authorization", "Bearer " + access_token_},
        {"Dropbox-API-Arg",
            json{
                {"path", build_dropbox_path(path)},
                {"mode", overwrite ? "overwrite" : "add"},
                {"autorename", !overwrite},
            }.dump()},
    };

    const char* body = data.empty() ? "" : reinterpret_cast<const char*>(data.data());
    auto res = client.Post("/2/files/upload",
                            headers,
                            body,
                            data.size(),
                            "application/octet-stream");
    if (!res) {
        throw std::runtime_error(
            "Upload failed (network/TLS)");
    }
    else if (res->status == 200) {
        metrics_.uploaded_bytes.fetch_add(static_cast<uint64_t>(data.size()),
                                          std::memory_order_relaxed);
        return;
    }
    else if (res->status == 429) {
      metrics_.retry_429_count.fetch_add(1, std::memory_order_relaxed);
      int retry;

      auto j = json::parse(res->body);
      // error 객체 존재 확인
      if (!j.contains("error") || !j["error"].is_object()) retry = 1;
      auto& err = j["error"];
      // retry_after 존재 확인
      if (err.contains("retry_after") && err["retry_after"].is_number_integer()) {
        retry = err["retry_after"].get<int>();
      }

      if (retry <= 0) // 만약을 위한 처리
          retry = 1;
      //간단한 exponential backoff
      retry = std::max(retry, attempt);
      metrics_.retry_sleep_ms.fetch_add(static_cast<uint64_t>(retry) * 1000ull,
                                        std::memory_order_relaxed);
      std::cerr << "\nRetry attempt " << attempt
                << ", sleeping " << retry << "s, Too many files"
                << std::endl;
      if (attempt >= max_attempts) {
          throw std::runtime_error("Upload failed after too many retries (429)");
      }
      std::this_thread::sleep_for(std::chrono::seconds(retry)); //
      continue;
    }
    else {
      throw std::runtime_error("Upload /2/files/upload failed. HTTP " + std::to_string(res->status) + ": " + res->body);
    }
  }
}

// path에 있는 파일을 다운 받아옴
ByteVec DropboxStorage::get(std::string_view path) const {
  require_initialized("get()");
  metrics_.get_calls.fetch_add(1, std::memory_order_relaxed);

  thread_local httplib::SSLClient client("content.dropboxapi.com", 443);
  client.set_keep_alive(true);

  httplib::Headers headers = {
      {"Authorization", "Bearer " + access_token_},
      {"Dropbox-API-Arg", json{{"path", build_dropbox_path(path)}}.dump()},
  };

  auto res = client.Post("/2/files/download", headers);
  check(res, 200, "Download /2/files/download");
  metrics_.downloaded_bytes.fetch_add(static_cast<uint64_t>(res->body.size()),
                                      std::memory_order_relaxed);

  const auto* bytes = reinterpret_cast<const uint8_t*>(res->body.data());
  return ByteVec(bytes, bytes + res->body.size());
}

// path 경로의 파일이 존재하는지 확인. 있으면 true, 없으면 false
bool DropboxStorage::exists(std::string_view path) const {
  require_initialized("exists()");
  metrics_.exists_calls.fetch_add(1, std::memory_order_relaxed);

  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);

  auto res = client.Post("/2/files/get_metadata",
                              {{"Authorization", "Bearer " + access_token_}},
                              json{{"path", build_dropbox_path(path)}}.dump(),
                              "application/json");
  if (!res) {
    throw std::runtime_error("Metadata request failed (network/TLS)");
  }
  if (res->status == 200) {
    return true;
  }
  if (res->status == 409) {
    return false;
  }

  std::string body = res->body;
  if (body.size() > 4096) {
    body.resize(4096);
    body += "...";
  }
  throw std::runtime_error("Metadata request failed. HTTP " + std::to_string(res->status) + ": " + body);
}

// 루트 기준 상대 경로의 파일/폴더를 삭제한다.
// 삭제 성공 시 true, 대상이 없으면 false(HTTP 409)를 반환한다.
// 네트워크/TLS 오류나 기타 HTTP 오류는 std::runtime_error를 던진다.
bool DropboxStorage::remove(std::string_view path) const {
  require_initialized("remove()");
  metrics_.remove_calls.fetch_add(1, std::memory_order_relaxed);

  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);
  
  auto res = client.Post("/2/files/delete_v2",
                              {{"Authorization", "Bearer " + access_token_}},
                              json{{"path", build_dropbox_path(path)}}.dump(),
                              "application/json");
  if (!res) {
    throw std::runtime_error("Delete request failed (network/TLS)");
  }
  if (res->status == 200) {
    return true;
  }
  if (res->status == 409) {
    return false;
  }

  std::string body = res->body;
  if (body.size() > 4096) {
    body.resize(4096);
    body += "...";
  }
  throw std::runtime_error("Delete request failed. HTTP " + std::to_string(res->status) + ": " + body);
}
