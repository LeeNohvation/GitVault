#include "dropbox_storage.h"

#include "json.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace {
  using nlohmann::json;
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
        return;
    }
    else if (res->status == 429) {
      int retry = 1;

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

void DropboxStorage::put_file(std::string_view path, const std::filesystem::path& file_path, bool overwrite) const {
  require_initialized("put_file()");

  std::error_code ec;
  const auto file_size = std::filesystem::file_size(file_path, ec);
  if (ec) {
    throw std::runtime_error("failed to read upload file size: " + file_path.string());
  }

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

    auto input = std::make_shared<std::ifstream>(file_path, std::ios::binary);
    if (!*input) {
      throw std::runtime_error("failed to open upload file: " + file_path.string());
    }

    httplib::ContentProvider provider =
        [input](size_t offset, size_t length, httplib::DataSink& sink) {
          input->clear();
          input->seekg(static_cast<std::streamoff>(offset), std::ios::beg);
          if (!*input) {
            return false;
          }

          std::array<char, 64 * 1024> buffer{};
          size_t remaining = length;
          while (remaining > 0) {
            const size_t wanted = std::min(remaining, buffer.size());
            input->read(buffer.data(), static_cast<std::streamsize>(wanted));
            const auto got = input->gcount();
            if (got <= 0) {
              return false;
            }
            if (!sink.write(buffer.data(), static_cast<size_t>(got))) {
              return false;
            }
            remaining -= static_cast<size_t>(got);
          }
          return true;
        };

    auto res = client.Post("/2/files/upload",
                           headers,
                           static_cast<size_t>(file_size),
                           std::move(provider),
                           "application/octet-stream");
    if (!res) {
      throw std::runtime_error("Upload failed (network/TLS)");
    }
    if (res->status == 200) {
      return;
    }
    if (res->status == 429) {
      int retry = 1;
      auto j = json::parse(res->body);
      if (j.contains("error") && j["error"].is_object()) {
        auto& err = j["error"];
        if (err.contains("retry_after") && err["retry_after"].is_number_integer()) {
          retry = err["retry_after"].get<int>();
        }
      }
      if (retry <= 0) {
        retry = 1;
      }
      retry = std::max(retry, attempt);
      std::cerr << "\nRetry attempt " << attempt
                << ", sleeping " << retry << "s, Too many files"
                << std::endl;
      if (attempt >= max_attempts) {
        throw std::runtime_error("Upload failed after too many retries (429)");
      }
      std::this_thread::sleep_for(std::chrono::seconds(retry));
      continue;
    }
    throw std::runtime_error("Upload /2/files/upload failed. HTTP " + std::to_string(res->status) + ": " + res->body);
  }
}

// path에 있는 파일을 다운 받아옴
ByteVec DropboxStorage::get(std::string_view path) const {
  require_initialized("get()");

  thread_local httplib::SSLClient client("content.dropboxapi.com", 443);
  client.set_keep_alive(true);

  httplib::Headers headers = {
      {"Authorization", "Bearer " + access_token_},
      {"Dropbox-API-Arg", json{{"path", build_dropbox_path(path)}}.dump()},
  };

  auto res = client.Post("/2/files/download", headers);
  check(res, 200, "Download /2/files/download");

  const auto* bytes = reinterpret_cast<const uint8_t*>(res->body.data());
  return ByteVec(bytes, bytes + res->body.size());
}

std::vector<std::string> DropboxStorage::list_files(std::string_view path, bool recursive) const {
  require_initialized("list_files()");
  require_relative_path(path);

  thread_local httplib::SSLClient client("api.dropboxapi.com", 443);
  client.set_keep_alive(true);

  std::vector<std::string> files;
  std::string cursor;
  bool has_more = false;

  auto append_entries = [&files](const json& body) {
    if (!body.contains("entries") || !body["entries"].is_array()) {
      return;
    }
    for (const auto& entry : body["entries"]) {
      if (!entry.is_object() || entry.value<std::string>(".tag", "") != "file") {
        continue;
      }
      std::string name = entry.value<std::string>("name", "");
      if (!name.empty()) {
        files.push_back(std::move(name));
      }
    }
  };

  {
    auto res = client.Post("/2/files/list_folder",
                           {{"Authorization", "Bearer " + access_token_}},
                           json{
                               {"path", build_dropbox_path(path)},
                               {"recursive", recursive},
                               {"include_deleted", false},
                               {"include_has_explicit_shared_members", false},
                               {"include_mounted_folders", true},
                           }.dump(),
                           "application/json");
    check(res, 200, "List folder /2/files/list_folder");
    auto body = json::parse(res->body);
    append_entries(body);
    cursor = body.value<std::string>("cursor", "");
    has_more = body.value("has_more", false);
  }

  while (has_more) {
    auto res = client.Post("/2/files/list_folder/continue",
                           {{"Authorization", "Bearer " + access_token_}},
                           json{{"cursor", cursor}}.dump(),
                           "application/json");
    check(res, 200, "List folder /2/files/list_folder/continue");
    auto body = json::parse(res->body);
    append_entries(body);
    cursor = body.value<std::string>("cursor", "");
    has_more = body.value("has_more", false);
  }

  return files;
}

// path 경로의 파일이 존재하는지 확인. 있으면 true, 없으면 false
bool DropboxStorage::exists(std::string_view path) const {
  require_initialized("exists()");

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
