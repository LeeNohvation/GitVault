#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_set>

#include "API.h"
#include "dropbox_storage.h"
#include "util.h"

struct Config {
  uint8_t version = 1;
  ByteVec salt;
  uint32_t iterations = 100000;
};

class ObjectStore {
private:
  std::filesystem::path metadata_dir() const;
  std::filesystem::path config_path() const;
  std::filesystem::path head_path() const;
  std::filesystem::path tree_cache_dir() const;
  std::filesystem::path tree_cache_path(const std::array<uint8_t, 32>& hash) const;

  std::string root_;
  API* CloudAPI;
  bool cloud_ready_ = false;

public:
  ObjectStore();
  ~ObjectStore();
  void use_local(std::string root_path);
  void init(std::string access_token, std::string root_path);
  void fetch(std::string access_token, std::string root_path);
  bool destroy(std::string access_token, std::string root_path);

  const std::string& root() const;
  bool remove_local_metadata() const;

  bool config_exists() const;
  Config load_config() const;
  void save_config(const Config& config) const;

  void write_head(const ByteVec& data) const;
  ByteVec read_head() const;

  std::string object_key(const std::array<uint8_t, 32>& hash) const;
  bool object_exists(const std::array<uint8_t, 32>& hash) const;
  std::unordered_set<std::string> remote_object_hashes() const;
  bool remove_object(const std::array<uint8_t, 32>& hash) const;
  void write_object(const std::array<uint8_t, 32>& hash, const ByteVec& data) const;
  void write_object_from_file(const std::array<uint8_t, 32>& hash, const std::filesystem::path& path) const;
  ByteVec read_object(const std::array<uint8_t, 32>& hash) const;
  ByteVec read_remote_object(const std::array<uint8_t, 32>& hash) const;
  bool cached_tree_exists(const std::array<uint8_t, 32>& hash) const;
  void cache_tree_object(const std::array<uint8_t, 32>& hash, const ByteVec& data) const;
  size_t clear_tree_cache() const;

  bool remote_vault_exists() const;
  void fetch_head_from_cloud() const;
  void fetch_config_from_cloud() const;
};
