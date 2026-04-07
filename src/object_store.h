#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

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

  std::string root_;
  std::unique_ptr<API> CloudAPI;

public:
  ObjectStore();
  explicit ObjectStore(std::unique_ptr<API> cloud_api);
  ~ObjectStore();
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
  bool remove_object(const std::array<uint8_t, 32>& hash) const;
  void write_object(const std::array<uint8_t, 32>& hash, const ByteVec& data) const;
  void write_object_from_file(const std::array<uint8_t, 32>& hash, const std::filesystem::path& path) const;
  ByteVec read_object(const std::array<uint8_t, 32>& hash) const;

  bool remote_vault_exists() const;
  void fetch_head_from_cloud() const;
  void fetch_config_from_cloud() const;
};
