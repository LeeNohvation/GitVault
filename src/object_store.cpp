#include "object_store.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace {
  constexpr const char* kConfigKey = "config";
  constexpr const char* kHeadKey = "HEAD";

std::string normalize_root_path(std::string root_path) {
    if (root_path.empty()) {
      throw std::runtime_error("invalid root path: empty");
    }
    if (root_path.front() != '/') {
      root_path.insert(root_path.begin(), '/');
    }
    while (root_path.size() > 1 && root_path.back() == '/') {
      root_path.pop_back();
    }
    if (root_path.size() < 2 || root_path.find("//") != std::string::npos) {
      throw std::runtime_error("invalid root path: use format like \"/my_root\"");
    }
    return root_path;
  }

  bool is_object_hash_name(const std::string& name) {
    return name.size() == 64 &&
           std::all_of(name.begin(), name.end(), [](unsigned char ch) {
             return std::isxdigit(ch) != 0;
           });
  }
}

std::filesystem::path ObjectStore::metadata_dir() const {
  std::filesystem::path vault_name = std::filesystem::path(root_).filename();
  if (vault_name.empty()) {
    throw std::runtime_error("invalid store root: " + root_);
  }
  // 로컬 메타데이터 위치: ~/.gitvault/<vault_name>/
  return std::filesystem::path(getHomeDirectory()) / ".gitvault" / vault_name;
}

std::filesystem::path ObjectStore::config_path() const {
  return metadata_dir() / kConfigKey;
}

std::filesystem::path ObjectStore::head_path() const {
  return metadata_dir() / kHeadKey;
}

std::filesystem::path ObjectStore::tree_cache_dir() const {
  return metadata_dir() / "tree_cache";
}

std::filesystem::path ObjectStore::tree_cache_path(const std::array<uint8_t, 32>& hash) const {
  return tree_cache_dir() / to_hex(hash);
}

// 생성자
ObjectStore::ObjectStore() {
  CloudAPI = new DropboxStorage();
}

// 소멸자
ObjectStore::~ObjectStore() {
  delete CloudAPI;
}

void ObjectStore::use_local(std::string root_path) {
  root_ = normalize_root_path(std::move(root_path));
  cloud_ready_ = false;
}

void ObjectStore::fetch(std::string access_token, std::string root_path) {
  root_ = normalize_root_path(std::move(root_path));
  CloudAPI->fetch(access_token, root_);
  cloud_ready_ = true;
}

void ObjectStore::init(std::string access_token, std::string root_path) {
  root_ = normalize_root_path(std::move(root_path));
  CloudAPI->init(access_token, root_);
  cloud_ready_ = true;
}

bool ObjectStore::destroy(std::string access_token, std::string root_path) {
  root_ = normalize_root_path(std::move(root_path));
  bool result = CloudAPI->destroy(access_token, root_);
  cloud_ready_ = true;
  return result;
}

const std::string& ObjectStore::root() const {
  return root_;
}

bool ObjectStore::remove_local_metadata() const {
  const std::filesystem::path path = metadata_dir();
  if (!std::filesystem::exists(path)) {
    return false;
  }

  std::error_code ec;
  const auto removed = std::filesystem::remove_all(path, ec);
  if (ec) {
    throw std::runtime_error("failed to remove local metadata: " + path.string());
  }
  return removed > 0;
}

bool ObjectStore::config_exists() const {
  return std::filesystem::exists(config_path());
}

Config ObjectStore::load_config() const {
  if (!std::filesystem::exists(config_path())) {
      try {
          ByteVec data = CloudAPI->get("config");
          write_file_bytes(config_path(), data);  // <- 여기
          std::cout << "Local config not found. Using cloud config file." << std::endl;
      } catch (...) {
          throw std::runtime_error("config not found locally or in cloud");
      }
  }
  std::ifstream file(config_path());
  if (!file) {
    throw std::runtime_error("config not found: " + config_path().string());
  }

  Config cfg;
  std::string line;
  while (std::getline(file, line)) {
    if (line.empty()) {
      continue;
    }
    auto pos = line.find('=');
    if (pos == std::string::npos) {
      continue;
    }
    std::string key = line.substr(0, pos);
    std::string value = line.substr(pos + 1);
    if (key == "version") {
      cfg.version = static_cast<uint8_t>(std::stoul(value));
    } else if (key == "kdf_salt") {
      cfg.salt = from_hex(value);
    } else if (key == "kdf_iter") {
      cfg.iterations = static_cast<uint32_t>(std::stoul(value));
    }
  }

  if (cfg.version != 1) {
    throw std::runtime_error("unsupported config version");
  }
  if (cfg.salt.empty()) {
    throw std::runtime_error("config missing kdf_salt");
  }
  if (cfg.iterations == 0) {
    throw std::runtime_error("config missing kdf_iter");
  }
  return cfg;
}

void ObjectStore::save_config(const Config& config) const {
  const std::filesystem::path path = config_path();
  std::filesystem::create_directories(path.parent_path());

  std::ofstream file(path, std::ios::trunc);
  if (!file) {
    throw std::runtime_error("failed to write config: " + path.string());
  }

  file << "version=1\n";
  file << "kdf=pbkdf2-hmac-sha256\n";
  file << "kdf_iter=" << config.iterations << "\n";
  file << "kdf_salt=" << to_hex(config.salt) << "\n";
  file << "enc=aes-256-ctr\n";

  file.close();  // 중요: flush

  // 파일 읽어서 클라우드 업로드
  ByteVec data = read_file_bytes(path);
  CloudAPI->put("config", data, true);
}

void ObjectStore::write_head(const ByteVec& data) const {
  const std::filesystem::path local_head = head_path();
  std::filesystem::create_directories(local_head.parent_path());
  write_file_bytes(local_head, data);

  CloudAPI->put(kHeadKey, data, true);
}

ByteVec ObjectStore::read_head() const {
    const auto local_head = head_path();

    //먼저 로컬 확인
    if (std::filesystem::exists(local_head)) {
        return read_file_bytes(local_head);
    }

    /*로컬 없으면 클라우드 확인
    if (CloudAPI->exists(kHeadKey)) {
        std::cerr << "Local HEAD not found at " << local_head.string()
                  << ", falling back to cloud HEAD\n";

        ByteVec cloud_head = CloudAPI->get(kHeadKey);
        std::cerr << "Downloaded HEAD size: " << cloud_head.size() << "\n";

        //로컬 캐싱 시도
        try {
            write_file_bytes(local_head, cloud_head);
        } catch (const std::exception& ex) {
            std::cerr << "Warning: failed to cache HEAD locally at "
                      << local_head.string() << ": " << ex.what() << "\n";
        }

        return cloud_head;
    }
    */
    throw std::runtime_error("If this vault was initialized on another device, try \"sync\" command");
}

std::string ObjectStore::object_key(const std::array<uint8_t, 32>& hash) const {
  std::string hex = to_hex(hash);
  if (hex.size() != 64) {
    throw std::runtime_error("invalid hash length");
  }
  return "objects/" + hex;
}

bool ObjectStore::object_exists(const std::array<uint8_t, 32>& hash) const {
  return CloudAPI->exists(object_key(hash));
}

std::unordered_set<std::string> ObjectStore::remote_object_hashes() const {
  if (!cloud_ready_) {
    throw std::runtime_error("remote object index requires an initialized cloud session");
  }

  std::unordered_set<std::string> hashes;
  for (auto name : CloudAPI->list_files("objects", true)) {
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (is_object_hash_name(name)) {
      hashes.insert(std::move(name));
    }
  }
  return hashes;
}

bool ObjectStore::remove_object(const std::array<uint8_t, 32>& hash) const {
  return CloudAPI->remove(object_key(hash));
}

void ObjectStore::write_object(const std::array<uint8_t, 32>& hash, const ByteVec& data) const {
  std::string key = object_key(hash);
//  if (CloudAPI->exists(key)) {
//    return;
//  }
  CloudAPI->put(key, data, true);
}

void ObjectStore::write_object_from_file(const std::array<uint8_t, 32>& hash,
                                         const std::filesystem::path& path) const {
  std::string key = object_key(hash);
//  if (CloudAPI->exists(key)) {
//    return;
//  }

  CloudAPI->put_file(key, path, true);
}

ByteVec ObjectStore::read_object(const std::array<uint8_t, 32>& hash) const {
  const auto cached = tree_cache_path(hash);
  if (std::filesystem::exists(cached)) {
    return read_file_bytes(cached);
  }
  if (!cloud_ready_) {
    throw std::runtime_error("local metadata cache missing; unlock the vault again to rebuild it");
  }

  std::string key = object_key(hash);
  if (!CloudAPI->exists(key)) {
    throw std::runtime_error(    "object not found: " + root_ + "/" + key);
  }
  return CloudAPI->get(key);
}

ByteVec ObjectStore::read_remote_object(const std::array<uint8_t, 32>& hash) const {
  if (!cloud_ready_) {
    throw std::runtime_error("remote object access requires an initialized cloud session");
  }

  std::string key = object_key(hash);
  if (!CloudAPI->exists(key)) {
    throw std::runtime_error("object not found: " + root_ + "/" + key);
  }
  return CloudAPI->get(key);
}

bool ObjectStore::cached_tree_exists(const std::array<uint8_t, 32>& hash) const {
  return std::filesystem::exists(tree_cache_path(hash));
}

void ObjectStore::cache_tree_object(const std::array<uint8_t, 32>& hash, const ByteVec& data) const {
  write_file_bytes(tree_cache_path(hash), data);
}

size_t ObjectStore::clear_tree_cache() const {
  const auto dir = tree_cache_dir();
  if (!std::filesystem::exists(dir)) {
    return 0;
  }

  size_t files = 0;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(dir)) {
    if (entry.is_regular_file()) {
      ++files;
    }
  }

  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  if (ec) {
    throw std::runtime_error("failed to clear tree cache: " + dir.string());
  }
  return files;
}

void ObjectStore::fetch_head_from_cloud() const {
  ByteVec data = CloudAPI->get(kHeadKey);

  const std::filesystem::path local_head = head_path();
  std::filesystem::create_directories(local_head.parent_path());

  write_file_bytes(local_head, data);
}

void ObjectStore::fetch_config_from_cloud() const {
  ByteVec data = CloudAPI->get("config");

  const std::filesystem::path path = config_path();
  std::filesystem::create_directories(path.parent_path());

  write_file_bytes(path, data);
}

bool ObjectStore::remote_vault_exists() const {
  bool result = (CloudAPI->exists("config") && CloudAPI->exists(kHeadKey));
  return result;
}
