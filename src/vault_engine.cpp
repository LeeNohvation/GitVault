#include "vault_engine.h"
#include "crypto/ctr.h"
#include "crypto/hmac.h"
#include "crypto/pbkdf2.h"
#include "crypto/sha256.h"
#include "crypto/CryptoImpl.h"
#include "crypto/ICrypto.h"
#include "object_store.h"
#include "util.h"

#include <fstream>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <unordered_set>

namespace {
    constexpr size_t kIvSize = 16;
    constexpr size_t kHeadCipherSize = 32;
    constexpr size_t kHeadTagSize = 32;
    constexpr size_t kChunkSize = 1 << 20;
    constexpr uint64_t kProgressThresholdBytes = 16ull * 1024 * 1024;
    constexpr uint64_t kProgressIntervalBytes = 64ull * 1024 * 1024;
    constexpr const char* kScanPendingIcon = u8"⏳";
    constexpr const char* kScanSuccessIcon = u8"✅";
    constexpr const char* kScanWarningIcon = u8"⚠️";

    std::string make_tree_scan_line(const std::string& prefix,
                                    bool last,
                                    const std::string& name,
                                    bool is_directory) {
      std::string line = prefix + (last ? "`-- " : "|-- ") + name;
      if (is_directory) {
        line += "/";
      }
      return line;
    }

    void print_scan_pending(std::ostream& out, const std::string& line) {
      out << line << " " << kScanPendingIcon << std::flush;
    }

    void print_scan_result(std::ostream& out,
                           const std::string& line,
                           const char* icon,
                           const char* detail = nullptr) {
      out << "\r\033[2K" << line << " " << icon;
      if (detail != nullptr) {
        out << " " << detail;
      }
      out << "\n";
    }

    void report_scan_progress(const ScanProgressCallback& progress,
                              size_t processed,
                              size_t total) {
      if (!progress) {
        return;
      }
      progress(std::min(processed, total), std::max<size_t>(total, 1));
    }

    void add_scan_issue(std::vector<ScanIssue>* issues,
                        const std::string& path,
                        const std::string& type,
                        const std::string& detail) {
      if (issues == nullptr) {
        return;
      }
      issues->push_back(ScanIssue{path, type, detail});
    }

    struct PlainInputStats {
      size_t files = 0;
      uint64_t bytes = 0;
    };

    PlainInputStats count_plain_input(const std::filesystem::path& root) {
      PlainInputStats stats;
      if (!std::filesystem::exists(root)) {
        return stats;
      }
      for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file()) {
          continue;
        }
        ++stats.files;
        std::error_code ec;
        const auto size = entry.file_size(ec);
        if (!ec) {
          stats.bytes += static_cast<uint64_t>(size);
        }
      }
      return stats;
    }

    std::filesystem::path relative_progress_path(const std::filesystem::path& path,
                                                 const std::filesystem::path& root) {
      std::error_code ec;
      auto relative = std::filesystem::relative(path, root, ec);
      if (!ec && !relative.empty()) {
        return relative;
      }
      return path.filename();
    }

    double percent_of(uint64_t processed, uint64_t total, double start, double span) {
      if (total == 0) {
        return start + span;
      }
      const double ratio = static_cast<double>(std::min(processed, total)) / static_cast<double>(total);
      return start + (ratio * span);
    }

    void report_operation_progress(const OperationProgressCallback& progress,
                                   std::string phase,
                                   const std::filesystem::path& path,
                                   double percent) {
      if (!progress) {
        return;
      }
      progress(OperationProgress{std::move(phase), path, std::max(0.0, std::min(100.0, percent))});
    }

    bool object_exists_for_scan(ObjectStore& store,
                                const std::array<uint8_t, 32>& hash,
                                const std::unordered_set<std::string>* remote_objects) {
      if (remote_objects != nullptr) {
        return remote_objects->find(to_hex(hash)) != remote_objects->end();
      }
      return store.object_exists(hash);
    }
}

VaultEngine::VaultEngine(ObjectStore& s, std::string password) : store(s), pool(3), total_uploads(0), finished_uploads(0) {
    crypto = new CryptoImpl();
    if (!password.empty()) {
      cfg = ensure_store_config(store);
      keys = crypto->derive_keys(cfg.salt, cfg.iterations, password);
    }
}

VaultEngine::~VaultEngine() {
    delete crypto;
}

std::array<uint8_t, 32> VaultEngine::init_vault() {
    Tree empty_tree;
    std::cout << "kdf_salt=" << to_hex(cfg.salt) << "\n";
    std::array<uint8_t, 32> root_hash = store_tree_object(empty_tree);
    return store_commit(root_hash, unix_time_seconds());
}

std::array<uint8_t, 32> VaultEngine::lock_vault(const std::filesystem::path& plain_dir) {
  return lock_vault(plain_dir, nullptr);
}

std::array<uint8_t, 32> VaultEngine::lock_vault(const std::filesystem::path& plain_dir,
                                                const OperationProgressCallback& progress) {
  if (!std::filesystem::exists(plain_dir) || !std::filesystem::is_directory(plain_dir)) {
    throw std::runtime_error("plain_dir must be a directory");
  }

  const auto stats = count_plain_input(plain_dir);
  auto uploaded_bytes = std::make_shared<std::atomic<uint64_t>>(0);
  uint64_t encrypted_bytes = 0;
  report_operation_progress(progress, "encrypt", "", 0.0);
  std::array<uint8_t, 32> root_hash =
      store_tree(plain_dir, progress, plain_dir, stats.bytes, encrypted_bytes, uploaded_bytes);
  wait_for_uploads();
  report_operation_progress(progress, "metadata", "", 92.0);
  return store_commit(root_hash, unix_time_seconds());
}

Tree VaultEngine::list_directory(const std::string& path) {
  PathResult result = resolve_path(path);
  if (!result.is_directory) {
    throw std::runtime_error("path is not a directory: " + path);
  }
  return result.tree;
}

Entry VaultEngine::resolve_entry(const std::string& path, bool require_directory) {
  if (path.empty()) {
    throw std::runtime_error("path required");
  }
  PathResult result = resolve_path(path);
  if (require_directory && !result.is_directory) {
    throw std::runtime_error("path is not a directory: " + path);
  }
  if (result.is_directory) {
    Entry entry;
    entry.type = 1;
    entry.name = path;
    return entry;
  }
  return result.entry;
}

ByteVec VaultEngine::read_file_from_vault(const std::string& path) {
  Entry entry = resolve_entry(path, false);
  if (entry.type != 0) {
    throw std::runtime_error("path is not a file: " + path);
  }
  ByteVec data = store.read_object(entry.hash);
  ByteVec plaintext = crypto->decrypt_object_checked(keys.enc_key, data, entry.hash);
  return plaintext;
}

size_t VaultEngine::cache_tree_objects() {
  auto commit_hash = read_head();
  Commit commit = load_commit_checked(commit_hash);
  std::vector<std::array<uint8_t, 32>> visited;
  return cache_tree_recursive(commit.root_hash, visited);
}

ScanStats VaultEngine::quick_scan() {
  return quick_scan(std::cout);
}

ScanStats VaultEngine::quick_scan(std::ostream& out) {
  return quick_scan(out, nullptr);
}

ScanStats VaultEngine::quick_scan(std::ostream& out, std::vector<ScanIssue>* issues) {
  return quick_scan(out, issues, nullptr);
}

ScanStats VaultEngine::quick_scan(std::ostream& out,
                                  std::vector<ScanIssue>* issues,
                                  const ScanProgressCallback& progress) {
  ScanStats stats;
  size_t total_items = 1;
  size_t processed_items = 0;
  report_scan_progress(progress, processed_items, total_items);
  std::optional<std::unordered_set<std::string>> remote_objects;
  try {
    remote_objects = store.remote_object_hashes();
  } catch (const std::exception& ex) {
    out << "[warning] failed to build remote object index; falling back to per-object checks: "
        << ex.what() << "\n";
  }
  const auto* remote_index = remote_objects ? &(*remote_objects) : nullptr;
  std::optional<Commit> commit = scan_commit(false, stats, out, issues, remote_index);
  processed_items = 1;
  if (!commit.has_value()) {
    report_scan_progress(progress, processed_items, total_items);
    return stats;
  }
  total_items = std::max<size_t>(count_scan_items(commit->root_hash) + 1, 1);
  report_scan_progress(progress, processed_items, total_items);
  scan_tree(commit->root_hash, "./", "", "", false, stats, out, issues, progress, total_items, processed_items, remote_index);
  report_scan_progress(progress, total_items, total_items);
  return stats;
}

ScanStats VaultEngine::deep_scan() {
  return deep_scan(std::cout);
}

ScanStats VaultEngine::deep_scan(std::ostream& out) {
  return deep_scan(out, nullptr);
}

ScanStats VaultEngine::deep_scan(std::ostream& out, std::vector<ScanIssue>* issues) {
  return deep_scan(out, issues, nullptr);
}

ScanStats VaultEngine::deep_scan(std::ostream& out,
                                 std::vector<ScanIssue>* issues,
                                 const ScanProgressCallback& progress) {
  ScanStats stats;
  size_t total_items = 1;
  size_t processed_items = 0;
  report_scan_progress(progress, processed_items, total_items);
  std::optional<Commit> commit = scan_commit(true, stats, out, issues);
  processed_items = 1;
  if (!commit.has_value()) {
    report_scan_progress(progress, processed_items, total_items);
    return stats;
  }
  total_items = std::max<size_t>(count_scan_items(commit->root_hash) + 1, 1);
  report_scan_progress(progress, processed_items, total_items);
  scan_tree(commit->root_hash, "./", "", "", true, stats, out, issues, progress, total_items, processed_items);
  report_scan_progress(progress, total_items, total_items);
  return stats;
}

void VaultEngine::print_tree(const std::string& path, std::ostream& out) {
  PathResult result = resolve_path(path);
  std::string label = path.empty() ? "." : path;
  out << label;
  if (result.is_directory && (label.empty() || label.back() != '/')) {
    out << "/";
  }
  out << "\n";
  if (result.is_directory) {
    print_tree_recursive(result.tree, "", out);
  }
}

std::array<uint8_t, 32> VaultEngine::add(const std::filesystem::path& local_path, const std::string& cloud_path) {
  return add(local_path, cloud_path, nullptr);
}

std::array<uint8_t, 32> VaultEngine::add(const std::filesystem::path& local_path,
                                         const std::string& cloud_path,
                                         const OperationProgressCallback& progress) {
  if (local_path.empty()) {
    throw std::runtime_error("local_path required");
  }
  if (cloud_path.empty()) {
    throw std::runtime_error("cloud_path required");
  }
  if (!std::filesystem::exists(local_path) || !std::filesystem::is_regular_file(local_path)) {
    throw std::runtime_error("local_path must be a regular file: " + local_path.string());
  }

  std::vector<std::string> parts = split_path(cloud_path);
  if (parts.empty()) {
    throw std::runtime_error("invalid cloud_path: " + cloud_path);
  }

  const std::string file_name = parts.back();
  parts.pop_back();

  auto old_commit_hash = read_head();
  Commit old_commit = load_commit_checked(old_commit_hash);

  std::error_code ec;
  uint64_t file_size = std::filesystem::file_size(local_path, ec);
  if (ec) {
    throw std::runtime_error("failed to get local file size: " + local_path.string());
  }

  uint64_t now_sec = unix_time_seconds();
  auto uploaded_bytes = std::make_shared<std::atomic<uint64_t>>(0);
  uint64_t encrypted_bytes = 0;
  report_operation_progress(progress, "encrypt", local_path.filename(), 0.0);
  std::array<uint8_t, 32> uploaded_object_id =
      store_blob(local_path, progress, local_path.parent_path(), file_size, encrypted_bytes, uploaded_bytes);
  wait_for_uploads();
  report_operation_progress(progress, "metadata", "", 92.0);

  Entry file_entry;
  file_entry.type = 0;
  file_entry.flags = 0x03;
  file_entry.name = file_name;
  file_entry.hash = uploaded_object_id;
  file_entry.size = file_size;
  file_entry.mtime = file_mtime_seconds(local_path);

  std::vector<std::array<uint8_t, 32>> old_tree_hashes;
  std::array<uint8_t, 32> new_root_hash =
      upsert_blob_to_tree(old_commit.root_hash, parts, 0, file_entry, now_sec, old_tree_hashes);
  std::array<uint8_t, 32> new_commit_hash = store_commit(new_root_hash, now_sec);

  if (!store.remove_object(old_commit_hash)) {
    throw std::runtime_error("failed to delete old commit object: " + to_hex(old_commit_hash));
  }

  for (const auto& old_hash : old_tree_hashes) {
    try {
      store.remove_object(old_hash);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to delete old tree object " << to_hex(old_hash)
                << ": " << ex.what() << "\n";
    }
  }

  return new_commit_hash;
}

std::array<uint8_t, 32> VaultEngine::mkdir(const std::string& cloud_dir_path) {
  if (cloud_dir_path.empty()) {
    throw std::runtime_error("cloud_dir_path required");
  }

  std::vector<std::string> parts = split_path(cloud_dir_path);
  if (parts.empty()) {
    throw std::runtime_error("invalid cloud_dir_path: " + cloud_dir_path);
  }

  const std::string dir_name = parts.back();
  parts.pop_back();

  auto old_commit_hash = read_head();
  Commit old_commit = load_commit_checked(old_commit_hash);

  uint64_t now_sec = unix_time_seconds();
  Tree empty_tree;

  Entry dir_entry;
  dir_entry.type = 1;
  dir_entry.flags = 0x02;
  dir_entry.name = dir_name;
  dir_entry.mtime = now_sec;
  dir_entry.hash = store_tree_object(empty_tree);

  std::vector<std::array<uint8_t, 32>> old_tree_hashes;
  std::array<uint8_t, 32> new_root_hash =
      upsert_dir_to_tree(old_commit.root_hash, parts, 0, dir_entry, now_sec, old_tree_hashes);
  std::array<uint8_t, 32> new_commit_hash = store_commit(new_root_hash, now_sec);

  if (!store.remove_object(old_commit_hash)) {
    throw std::runtime_error("failed to delete old commit object: " + to_hex(old_commit_hash));
  }

  for (const auto& old_hash : old_tree_hashes) {
    try {
      store.remove_object(old_hash);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to delete old tree object " << to_hex(old_hash)
                << ": " << ex.what() << "\n";
    }
  }

  return new_commit_hash;
}

std::array<uint8_t, 32> VaultEngine::remove(const std::string& cloud_path) {
  if (cloud_path.empty()) {
    throw std::runtime_error("cloud_path required");
  }

  Entry removed_entry = resolve_entry(cloud_path, false);
  if (removed_entry.type != 0) {
    throw std::runtime_error("path is not a file: " + cloud_path);
  }
  std::array<uint8_t, 32> removed_blob_hash = removed_entry.hash;

  std::vector<std::string> parts = split_path(cloud_path);
  if (parts.empty()) {
    throw std::runtime_error("invalid cloud_path: " + cloud_path);
  }
  const std::string file_name = parts.back();
  parts.pop_back();

  auto old_commit_hash = read_head();
  Commit old_commit = load_commit_checked(old_commit_hash);

  uint64_t now_sec = unix_time_seconds();
  std::vector<std::array<uint8_t, 32>> old_tree_hashes;
  std::array<uint8_t, 32> new_root_hash =
      remove_blob_from_tree(old_commit.root_hash, parts, 0, file_name, now_sec, old_tree_hashes);
  std::array<uint8_t, 32> new_commit_hash = store_commit(new_root_hash, now_sec);

  if (!store.remove_object(old_commit_hash)) {
    throw std::runtime_error("failed to delete old commit object: " + to_hex(old_commit_hash));
  }

  for (const auto& old_hash : old_tree_hashes) {
    try {
      store.remove_object(old_hash);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to delete old tree object " << to_hex(old_hash)
                << ": " << ex.what() << "\n";
    }
  }

  if (!store.remove_object(removed_blob_hash)) {
    throw std::runtime_error("failed to delete old blob object: " + to_hex(removed_blob_hash));
  }

  return new_commit_hash;
}

std::array<uint8_t, 32> VaultEngine::rmdir(const std::string& cloud_dir_path, bool recursive) {
  if (cloud_dir_path.empty()) {
    throw std::runtime_error("cloud_dir_path required");
  }

  std::vector<std::string> parts = split_path(cloud_dir_path);
  if (parts.empty()) {
    throw std::runtime_error("cannot remove root directory");
  }
  const std::string dir_name = parts.back();
  parts.pop_back();

  auto old_commit_hash = read_head();
  Commit old_commit = load_commit_checked(old_commit_hash);

  uint64_t now_sec = unix_time_seconds();
  std::vector<std::array<uint8_t, 32>> old_tree_hashes;
  std::vector<std::array<uint8_t, 32>> removed_tree_hashes;
  std::vector<std::array<uint8_t, 32>> removed_blob_hashes;
  std::array<uint8_t, 32> new_root_hash =
      remove_dir_from_tree(old_commit.root_hash, parts, 0, dir_name, now_sec, recursive,
                           old_tree_hashes, removed_tree_hashes, removed_blob_hashes);
  std::array<uint8_t, 32> new_commit_hash = store_commit(new_root_hash, now_sec);

  if (!store.remove_object(old_commit_hash)) {
    throw std::runtime_error("failed to delete old commit object: " + to_hex(old_commit_hash));
  }


  for (const auto& old_hash : old_tree_hashes) {
    try {
      store.remove_object(old_hash);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to delete old tree object " << to_hex(old_hash)
                << ": " << ex.what() << "\n";
    }
  }

  std::sort(removed_tree_hashes.begin(), removed_tree_hashes.end());
  removed_tree_hashes.erase(std::unique(removed_tree_hashes.begin(), removed_tree_hashes.end()),
                            removed_tree_hashes.end());
  for (const auto& hash : removed_tree_hashes) {
    try {
      if (!store.remove_object(hash)) {
        std::cerr << "warning: failed to delete removed tree object " << to_hex(hash) << "\n";
      }
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to delete removed tree object " << to_hex(hash)
                << ": " << ex.what() << "\n";
    }
  }

  std::sort(removed_blob_hashes.begin(), removed_blob_hashes.end());
  removed_blob_hashes.erase(std::unique(removed_blob_hashes.begin(), removed_blob_hashes.end()),
                            removed_blob_hashes.end());
  for (const auto& hash : removed_blob_hashes) {
    if (!store.remove_object(hash)) {
      throw std::runtime_error("failed to delete removed blob object: " + to_hex(hash));
    }
  }

  return new_commit_hash;
}

// 내부함수
Config VaultEngine::ensure_store_config(ObjectStore& store) {
  Config cfg;
  try {
    return store.load_config();
  } catch (...) {
    cfg.salt = random_bytes(16);
    cfg.iterations = 100000;
    store.save_config(cfg);
  }
  return cfg;
}

  uint64_t VaultEngine::unix_time_seconds() {
      return static_cast<uint64_t>(
          std::chrono::duration_cast<std::chrono::seconds>(
              std::chrono::system_clock::now().time_since_epoch()
          ).count()
      );
  }

  void VaultEngine::log_progress_line(const std::filesystem::path& path,
                      uint64_t processed,
                      uint64_t total,
                      const std::chrono::steady_clock::time_point& start) {
      double pct = total > 0 ? (static_cast<double>(processed) * 100.0 / static_cast<double>(total)) : 100.0;
      double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
      double mbps = (elapsed > 0.0) ? (static_cast<double>(processed) / (1024.0 * 1024.0)) / elapsed : 0.0;
      std::ostringstream oss;
      oss << "Encrypting " << path.string() << ": " << processed << "/" << total << " bytes (";
      oss << std::fixed << std::setprecision(1) << pct << "%, " << mbps << " MB/s)";
      std::cerr << oss.str() << "\n";
  }

  void VaultEngine::write_head(const std::array<uint8_t, 32>& commit_hash) {
      ByteVec iv = random_bytes(kIvSize);
      ByteVec plain(commit_hash.begin(), commit_hash.end());
      ByteVec cipher = aes256_ctr_crypt(keys.enc_key, iv, plain);
      ByteVec mac_input;
      mac_input.reserve(iv.size() + cipher.size());
      append_bytes(mac_input, iv.data(), iv.size());
      append_bytes(mac_input, cipher.data(), cipher.size());
      auto tag = hmac_sha256(keys.mac_key, mac_input);

      ByteVec out;
      out.reserve(iv.size() + cipher.size() + tag.size());
      append_bytes(out, iv.data(), iv.size());
      append_bytes(out, cipher.data(), cipher.size());
      append_bytes(out, tag.data(), tag.size());

      store.write_head(out);
  }

  std::array<uint8_t, 32> VaultEngine::read_head() {
        ByteVec data = store.read_head();
        if (data.size() != kIvSize + kHeadCipherSize + kHeadTagSize) {
            throw std::runtime_error("invalid HEAD size");
        }
        ByteVec iv(data.begin(), data.begin() + kIvSize);
        ByteVec cipher(data.begin() + kIvSize, data.begin() + kIvSize + kHeadCipherSize);
        ByteVec tag(data.begin() + kIvSize + kHeadCipherSize, data.end());

        ByteVec mac_input;
        mac_input.reserve(iv.size() + cipher.size());
        append_bytes(mac_input, iv.data(), iv.size());
        append_bytes(mac_input, cipher.data(), cipher.size());
        auto expected = hmac_sha256(keys.mac_key, mac_input);

        ByteVec expected_vec(expected.begin(), expected.end());
        if (!constant_time_equal(expected_vec, tag)) {
            throw std::runtime_error("HEAD HMAC verification failed");
        }

        ByteVec plain = aes256_ctr_crypt(keys.enc_key, iv, cipher);
        if (plain.size() != 32) {
            throw std::runtime_error("invalid HEAD plaintext size");
        }
        std::array<uint8_t, 32> out{};
        std::copy(plain.begin(), plain.end(), out.begin());
        return out;
  }

  std::array<uint8_t, 32> VaultEngine::store_commit(const std::array<uint8_t, 32>& root_hash,
                                      uint64_t commit_time) {
    Commit commit;
    commit.commit_time = commit_time;
    commit.root_hash = root_hash;

    ByteVec serialized = serialize_commit(commit);
    EncryptedObject obj = crypto->encrypt_object(keys.enc_key, serialized);
    store.write_object(obj.hash, obj.data);
    try {
      store.cache_tree_object(obj.hash, obj.data);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to cache commit object " << to_hex(obj.hash)
                << ": " << ex.what() << "\n";
    }
    write_head(obj.hash);
    return obj.hash;
  }

  std::array<uint8_t, 32> VaultEngine::store_tree_object(const Tree& tree) {
    ByteVec serialized = serialize_tree(tree);
    EncryptedObject obj = crypto->encrypt_object(keys.enc_key, serialized);

    // 트리 업로드 로그
    std::cerr << "\n" << "Uploading Tree objects... "
              << "hash=" << to_hex(obj.hash)
              << " | size: " << serialized.size() << " bytes"
              << std::endl;

    // 싱글 스레드 업로드
    store.write_object(obj.hash, obj.data);
    try {
      store.cache_tree_object(obj.hash, obj.data);
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to cache tree object " << to_hex(obj.hash)
                << ": " << ex.what() << "\n";
    }

    return obj.hash;
  }

  Commit VaultEngine::load_commit_checked(const std::array<uint8_t, 32>& commit_hash) {
    ByteVec data = store.read_object(commit_hash);
    ByteVec plaintext = crypto->decrypt_object_checked(keys.enc_key, data, commit_hash);
    Commit commit = deserialize_commit(plaintext);
    try {
      if (!store.cached_tree_exists(commit_hash)) {
        store.cache_tree_object(commit_hash, data);
      }
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to cache commit object " << to_hex(commit_hash)
                << ": " << ex.what() << "\n";
    }
    return commit;
  }

  Tree VaultEngine::load_tree_checked(const std::array<uint8_t, 32>& tree_hash) {
    ByteVec data = store.read_object(tree_hash);
    ByteVec plaintext = crypto->decrypt_object_checked(keys.enc_key, data, tree_hash);
    Tree tree = deserialize_tree(plaintext);
    try {
      if (!store.cached_tree_exists(tree_hash)) {
        store.cache_tree_object(tree_hash, data);
      }
    } catch (const std::exception& ex) {
      std::cerr << "warning: failed to cache tree object " << to_hex(tree_hash)
                << ": " << ex.what() << "\n";
    }
    return tree;
  }

  std::array<uint8_t, 32> VaultEngine::store_blob(const std::filesystem::path& path) {
    auto uploaded_bytes = std::make_shared<std::atomic<uint64_t>>(0);
    uint64_t encrypted_bytes = 0;
    return store_blob(path, nullptr, path.parent_path(), 0, encrypted_bytes, uploaded_bytes);
  }

  std::array<uint8_t, 32> VaultEngine::store_blob(const std::filesystem::path& path,
                                                  const OperationProgressCallback& progress,
                                                  const std::filesystem::path& progress_root,
                                                  uint64_t total_bytes,
                                                  uint64_t& encrypted_bytes,
                                                  const std::shared_ptr<std::atomic<uint64_t>>& uploaded_bytes) {
    total_uploads.fetch_add(1, std::memory_order_relaxed);

    std::ifstream input(path, std::ios::binary);
    if (!input) {
      throw std::runtime_error("failed to open file for reading: " + path.string());
    }

    std::error_code ec;
    uint64_t total_size = std::filesystem::file_size(path, ec);
    if (ec) {
      total_size = 0;
    }

    bool log_progress = total_size >= kProgressThresholdBytes;
    auto start_time = std::chrono::steady_clock::now();
    auto last_log = start_time;
    uint64_t last_logged_bytes = 0;
    const auto log_interval = std::chrono::seconds(5);

    ByteVec iv = random_bytes(kIvSize);
    Sha256 hasher;
    hasher.update(iv.data(), iv.size());

    std::filesystem::path tmp_dir = std::filesystem::temp_directory_path() / "gitvault";
    std::filesystem::create_directories(tmp_dir);
    std::filesystem::path tmp_path = tmp_dir / ("obj_" + to_hex(random_bytes(8)) + ".tmp");
    TempFileGuard guard;
    guard.path = tmp_path;

    std::ofstream output(tmp_path, std::ios::binary | std::ios::trunc);
    if (!output) {
      throw std::runtime_error("failed to open temp object for writing: " + tmp_path.string());
    }
    output.write(reinterpret_cast<const char*>(iv.data()), static_cast<std::streamsize>(iv.size()));
    if (!output) {
      throw std::runtime_error("failed to write temp object header: " + tmp_path.string());
    }

    Aes256CtrStream stream(keys.enc_key, iv);
    ByteVec in_buf(kChunkSize);
    ByteVec out_buf(kChunkSize);
    uint64_t processed = 0;

    const auto display_path = relative_progress_path(path, progress_root);
    if (log_progress) {
      log_progress_line(path, 0, total_size, start_time);
    }
    report_operation_progress(progress,
                              "encrypt",
                              display_path,
                              percent_of(encrypted_bytes, total_bytes, 0.0, 45.0));

    while (input) {
      input.read(reinterpret_cast<char*>(in_buf.data()), static_cast<std::streamsize>(in_buf.size()));
      std::streamsize read = input.gcount();
      if (read <= 0) {
        break;
      }

      stream.crypt(in_buf.data(), static_cast<size_t>(read), out_buf.data());
      output.write(reinterpret_cast<const char*>(out_buf.data()), read);
      if (!output) {
        throw std::runtime_error("failed to write temp object: " + tmp_path.string());
      }

      hasher.update(out_buf.data(), static_cast<size_t>(read));
      processed += static_cast<uint64_t>(read);
      encrypted_bytes += static_cast<uint64_t>(read);
      report_operation_progress(progress,
                                "encrypt",
                                display_path,
                                percent_of(encrypted_bytes, total_bytes, 0.0, 45.0));

      if (log_progress) {
        auto now = std::chrono::steady_clock::now();
        bool time_due = (now - last_log) >= log_interval;
        bool bytes_due = (processed - last_logged_bytes) >= kProgressIntervalBytes;
        if (time_due || bytes_due) {
          log_progress_line(path, processed, total_size, start_time);
          last_log = now;
          last_logged_bytes = processed;
        }
      }
    }

    if (!input.eof()) {
      throw std::runtime_error("failed to read file: " + path.string());
    }
    output.flush();
    output.close();
    if (!output) {
      throw std::runtime_error("failed to finalize temp object: " + tmp_path.string());
    }

    std::array<uint8_t, 32> hash = hasher.finalize();

    guard.active = false;

    {
      std::lock_guard<std::mutex> lock(upload_mutex);

      pending_uploads.push_back(
          pool.enqueue([this, hash, tmp_path, progress, display_path, total_size, total_bytes, uploaded_bytes]() {
            report_operation_progress(progress,
                                      "upload",
                                      display_path,
                                      percent_of(uploaded_bytes->load(std::memory_order_relaxed), total_bytes, 45.0, 45.0));
            store.write_object_from_file(hash, tmp_path);
            const auto uploaded = uploaded_bytes->fetch_add(total_size, std::memory_order_relaxed) + total_size;
            report_operation_progress(progress,
                                      "upload",
                                      display_path,
                                      percent_of(uploaded, total_bytes, 45.0, 45.0));

            auto done = finished_uploads.fetch_add(1) + 1;
            auto total = total_uploads.load(std::memory_order_relaxed);

            double pct = (double)done / (double)total * 100.0;
            {
                std::lock_guard<std::mutex> lock(upload_progress_mutex);
                std::cout << "\rUploading Blob objects: "
                          << done << "/" << total
                          << " ("
                          << std::fixed << std::setprecision(1)
                          << pct << "%)"
                          << std::flush;
                      
            }
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
          })
      );
    }

    return hash;
  }

  std::array<uint8_t, 32> VaultEngine::store_tree(const std::filesystem::path& dir) {
    auto uploaded_bytes = std::make_shared<std::atomic<uint64_t>>(0);
    uint64_t encrypted_bytes = 0;
    return store_tree(dir, nullptr, dir, 0, encrypted_bytes, uploaded_bytes);
  }

  std::array<uint8_t, 32> VaultEngine::store_tree(const std::filesystem::path& dir,
                                                  const OperationProgressCallback& progress,
                                                  const std::filesystem::path& progress_root,
                                                  uint64_t total_bytes,
                                                  uint64_t& encrypted_bytes,
                                                  const std::shared_ptr<std::atomic<uint64_t>>& uploaded_bytes) {
    Tree tree;
    std::vector<Entry> entries;

    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
      const auto& path = entry.path();

      if (entry.is_symlink()) {
        continue;
      }

      Entry out;
      out.name = path.filename().string();

      if (entry.is_directory()) {
        out.type = 1;
        out.flags = 0x02;
        out.mtime = file_mtime_seconds(path);
        out.hash = store_tree(path, progress, progress_root, total_bytes, encrypted_bytes, uploaded_bytes);
        entries.push_back(out);
        continue;
      }

      if (!entry.is_regular_file()) {
        continue;
      }

      out.type = 0;
      out.flags = 0x03;
      out.size = static_cast<uint64_t>(entry.file_size());
      out.mtime = file_mtime_seconds(path);
      out.hash = store_blob(path, progress, progress_root, total_bytes, encrypted_bytes, uploaded_bytes);
      entries.push_back(out);
    }

    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    tree.entries = std::move(entries);
    return store_tree_object(tree);
  }

  PathResult VaultEngine::resolve_path(const std::string& path) {
    auto commit_hash = read_head();
    Commit commit = load_commit_checked(commit_hash);
    std::array<uint8_t, 32> current_hash = commit.root_hash;

    if (path.empty()) {
      PathResult result;
      result.is_directory = true;
      result.tree = load_tree_checked(current_hash);
      return result;
    }

    std::vector<std::string> parts = split_path(path);
    for (size_t i = 0; i < parts.size(); ++i) {
      Tree tree = load_tree_checked(current_hash);
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == parts[i]; });
      if (it == tree.entries.end()) {
        throw std::runtime_error("path not found: " + path);
      }

      bool is_last = (i + 1 == parts.size());
      if (is_last) {
        PathResult result;
        result.is_directory = (it->type == 1);
        if (result.is_directory) {
          result.tree = load_tree_checked(it->hash);
        } else {
          result.entry = *it;
        }
        return result;
      }

      if (it->type != 1) {
        throw std::runtime_error("path is not a directory: " + parts[i]);
      }
      current_hash = it->hash;
    }

    throw std::runtime_error("path resolution failed");
  }

  std::optional<Commit> VaultEngine::scan_commit(bool deep,
                                                 ScanStats& stats,
                                                 std::ostream& out,
                                                 std::vector<ScanIssue>* issues,
                                                 const std::unordered_set<std::string>* remote_objects) {
    const std::string line = "HEAD commit";
    print_scan_pending(out, line);

    bool warned = false;
    auto warn = [&](const char* detail = nullptr) {
      if (!warned) {
        print_scan_result(out, line, kScanWarningIcon, detail);
        warned = true;
      }
    };

    std::array<uint8_t, 32> commit_hash{};
    try {
      commit_hash = read_head();
    } catch (const std::exception& ex) {
      stats.errors++;
      warn();
      out << "[error] " << ex.what() << "\n";
      add_scan_issue(issues, "HEAD", "head_error", ex.what());
      return std::nullopt;
    }

    stats.commits_checked++;
    bool missing = false;
    try {
      if (!object_exists_for_scan(store, commit_hash, remote_objects)) {
        stats.commits_missing++;
        missing = true;
        warn("[missing]");
        add_scan_issue(issues,
                       "HEAD",
                       "missing_commit",
                       "commit object referenced by HEAD is missing from remote storage");
      }
    } catch (const std::exception& ex) {
      stats.errors++;
      warn();
      out << "[error] " << ex.what() << "\n";
      add_scan_issue(issues, "HEAD", "commit_error", ex.what());
    }

    if (deep && !missing) {
      try {
        ByteVec data = store.read_remote_object(commit_hash);
        auto actual_hash = Sha256::hash(data);
        if (!constant_time_equal(actual_hash, commit_hash)) {
          stats.errors++;
          warn("[hash mismatch]");
          add_scan_issue(issues,
                         "HEAD",
                         "hash_mismatch",
                         "remote commit content does not match the recorded hash");
        } else {
          stats.commits_hashed++;
        }
      } catch (const std::exception& ex) {
        stats.errors++;
        warn();
        out << "[error] " << ex.what() << "\n";
        add_scan_issue(issues, "HEAD", "commit_error", ex.what());
      }
    }

    try {
      Commit commit = load_commit_checked(commit_hash);
      if (!warned) {
        print_scan_result(out, line, kScanSuccessIcon);
      }
      return commit;
    } catch (const std::exception& ex) {
      stats.errors++;
      warn();
      out << "[error] " << ex.what() << "\n";
      add_scan_issue(issues, "HEAD", "commit_error", ex.what());
      return std::nullopt;
    }
  }

  void VaultEngine::scan_tree(const std::array<uint8_t, 32>& tree_hash,
                              const std::string& line,
                              const std::string& child_prefix,
                              const std::string& vault_path,
                              bool deep,
                              ScanStats& stats,
                              std::ostream& out,
                              std::vector<ScanIssue>* issues,
                              const ScanProgressCallback& progress,
                              size_t total_items,
                              size_t& processed_items,
                              const std::unordered_set<std::string>* remote_objects) {
    auto advance_progress = [&]() {
      ++processed_items;
      report_scan_progress(progress, processed_items, total_items);
    };

    print_scan_pending(out, line);

    bool warned = false;
    auto warn = [&](const char* detail = nullptr) {
      if (!warned) {
        print_scan_result(out, line, kScanWarningIcon, detail);
        warned = true;
      }
    };

    stats.trees_checked++;
    bool missing = false;
    try {
      if (!object_exists_for_scan(store, tree_hash, remote_objects)) {
        stats.trees_missing++;
        missing = true;
        warn("[missing]");
        add_scan_issue(issues,
                       vault_path.empty() ? "/" : vault_path,
                       "missing_tree",
                       "tree object is missing from remote storage");
      }
    } catch (const std::exception& ex) {
      stats.errors++;
      warn();
      out << child_prefix << "[error] " << ex.what() << "\n";
      add_scan_issue(issues, vault_path.empty() ? "/" : vault_path, "tree_error", ex.what());
    }

    if (deep && !missing) {
      try {
        ByteVec data = store.read_remote_object(tree_hash);
        auto actual_hash = Sha256::hash(data);
        if (!constant_time_equal(actual_hash, tree_hash)) {
          stats.errors++;
          warn("[hash mismatch]");
          add_scan_issue(issues,
                         vault_path.empty() ? "/" : vault_path,
                         "hash_mismatch",
                         "remote tree content does not match the recorded hash");
        } else {
          stats.trees_hashed++;
        }
      } catch (const std::exception& ex) {
        stats.errors++;
        warn();
        out << child_prefix << "[error] " << ex.what() << "\n";
        add_scan_issue(issues, vault_path.empty() ? "/" : vault_path, "tree_error", ex.what());
      }
    }

    Tree tree;
    try {
      tree = load_tree_checked(tree_hash);
      if (!warned) {
        print_scan_result(out, line, kScanSuccessIcon);
      }
    } catch (const std::exception& ex) {
      stats.errors++;
      warn();
      out << child_prefix << "[error] " << ex.what() << "\n";
      add_scan_issue(issues, vault_path.empty() ? "/" : vault_path, "tree_error", ex.what());
      advance_progress();
      return;
    }
    advance_progress();

    std::vector<Entry> entries = tree.entries;
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    for (size_t i = 0; i < entries.size(); ++i) {
      const Entry& entry = entries[i];
      bool last = (i + 1 == entries.size());
      std::string entry_line = make_tree_scan_line(child_prefix, last, entry.name, entry.type == 1);
      std::string entry_path = vault_path.empty() ? entry.name : vault_path + "/" + entry.name;

      if (entry.type == 1) {
        std::string next_prefix = child_prefix + (last ? "    " : "|   ");
        scan_tree(entry.hash, entry_line, next_prefix, entry_path, deep, stats, out, issues,
                  progress, total_items, processed_items, remote_objects);
        continue;
      }

      print_scan_pending(out, entry_line);

      bool warning_printed = false;
      try {
        stats.blobs_checked++;
        if (!object_exists_for_scan(store, entry.hash, remote_objects)) {
          stats.blobs_missing++;
          print_scan_result(out, entry_line, kScanWarningIcon, "[missing]");
          add_scan_issue(issues,
                         entry_path,
                         "missing_blob",
                         "encrypted blob object is missing from remote storage");
          advance_progress();
          continue;
        }

        if (deep) {
          ByteVec data = store.read_remote_object(entry.hash);
          auto actual_hash = Sha256::hash(data);
          if (!constant_time_equal(actual_hash, entry.hash)) {
            stats.errors++;
            print_scan_result(out, entry_line, kScanWarningIcon, "[hash mismatch]");
            add_scan_issue(issues,
                           entry_path,
                           "hash_mismatch",
                           "remote blob content does not match the recorded hash");
            advance_progress();
            continue;
          }
          stats.blobs_hashed++;
        }

        print_scan_result(out, entry_line, kScanSuccessIcon);
      } catch (const std::exception& ex) {
        stats.errors++;
        if (!warning_printed) {
          print_scan_result(out, entry_line, kScanWarningIcon);
        }
        std::string detail_prefix = child_prefix + (last ? "    " : "|   ");
        out << detail_prefix << "[error] " << ex.what() << "\n";
        add_scan_issue(issues, entry_path, "blob_error", ex.what());
      }
      advance_progress();
    }
  }

  size_t VaultEngine::count_scan_items(const std::array<uint8_t, 32>& tree_hash) {
    size_t count = 1;
    Tree tree;
    try {
      tree = load_tree_checked(tree_hash);
    } catch (...) {
      return count;
    }
    for (const auto& entry : tree.entries) {
      if (entry.type == 1) {
        count += count_scan_items(entry.hash);
      } else {
        count += 1;
      }
    }
    return count;
  }

  void VaultEngine::collect_subtree_hashes(const std::array<uint8_t, 32>& tree_hash,
                                           std::vector<std::array<uint8_t, 32>>& tree_hashes,
                                           std::vector<std::array<uint8_t, 32>>& blob_hashes) {
    tree_hashes.push_back(tree_hash);
    Tree tree = load_tree_checked(tree_hash);
    for (const auto& entry : tree.entries) {
      if (entry.type == 1) {
        collect_subtree_hashes(entry.hash, tree_hashes, blob_hashes);
      } else {
        blob_hashes.push_back(entry.hash);
      }
    }
  }

  size_t VaultEngine::cache_tree_recursive(const std::array<uint8_t, 32>& tree_hash,
                                           std::vector<std::array<uint8_t, 32>>& visited) {
    if (std::find(visited.begin(), visited.end(), tree_hash) != visited.end()) {
      return 0;
    }
    visited.push_back(tree_hash);

    Tree tree = load_tree_checked(tree_hash);
    size_t cached = 1;
    for (const auto& entry : tree.entries) {
      if (entry.type == 1) {
        cached += cache_tree_recursive(entry.hash, visited);
      }
    }
    return cached;
  }

  void VaultEngine::print_tree_recursive(const Tree& tree,
                            const std::string& prefix,
                            std::ostream& out) {
    std::vector<Entry> entries = tree.entries;
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    for (size_t i = 0; i < entries.size(); ++i) {
      const Entry& entry = entries[i];
      bool last = (i + 1 == entries.size());
      out << prefix << (last ? "`-- " : "|-- ") << entry.name;
      if (entry.type == 1) {
        out << "/";
      }
      out << "\n";

      if (entry.type == 1) {
        Tree child = load_tree_checked(entry.hash);
        std::string next_prefix = prefix + (last ? "    " : "|   ");
        print_tree_recursive(child, next_prefix, out);
      }
    }
  }

  std::array<uint8_t, 32> VaultEngine::upsert_dir_to_tree(const std::array<uint8_t, 32>& tree_hash,
                                              const std::vector<std::string>& dirs,
                                              size_t depth,
                                              const Entry& dir_entry,
                                              uint64_t touch_time,
                                              std::vector<std::array<uint8_t, 32>>& old_tree_hashes) {
    old_tree_hashes.push_back(tree_hash);
    Tree tree = load_tree_checked(tree_hash);

    if (depth == dirs.size()) {
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == dir_entry.name; });
      if (it == tree.entries.end()) {
        tree.entries.push_back(dir_entry);
      } else {
        if (it->type == 1) {
          throw std::runtime_error("directory already exists: " + dir_entry.name);
        }
        throw std::runtime_error("cloud_path points to existing file: " + dir_entry.name);
      }
    } else {
      const std::string& dir_name = dirs[depth];
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == dir_name; });
      if (it == tree.entries.end()) {
        Tree empty_tree;
        std::array<uint8_t, 32> empty_tree_hash = store_tree_object(empty_tree);

        Entry new_dir;
        new_dir.type = 1;
        new_dir.flags = 0x02;
        new_dir.name = dir_name;
        new_dir.mtime = touch_time;
        new_dir.hash = upsert_dir_to_tree(empty_tree_hash, dirs, depth + 1, dir_entry, touch_time,
                                          old_tree_hashes);
        tree.entries.push_back(new_dir);
      } else {
        if (it->type != 1) {
          throw std::runtime_error("not a directory: " + dir_name);
        }

        it->hash = upsert_dir_to_tree(it->hash, dirs, depth + 1, dir_entry, touch_time, old_tree_hashes);
        it->flags |= 0x02;
        it->mtime = touch_time;
      }
    }

    std::sort(tree.entries.begin(), tree.entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    return store_tree_object(tree);
  }

  std::array<uint8_t, 32> VaultEngine::upsert_blob_to_tree(const std::array<uint8_t, 32>& tree_hash,
                                              const std::vector<std::string>& dirs,
                                              size_t depth,
                                              const Entry& blob_entry,
                                              uint64_t touch_time,
                                              std::vector<std::array<uint8_t, 32>>& old_tree_hashes) {
    old_tree_hashes.push_back(tree_hash);
    Tree tree = load_tree_checked(tree_hash);

    if (depth == dirs.size()) {
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == blob_entry.name; });
      if (it == tree.entries.end()) {
        tree.entries.push_back(blob_entry);
      } else {
        if (it->type == 1) {
          throw std::runtime_error("cloud_path points to existing directory: " + blob_entry.name);
        }
        *it = blob_entry;
      }
    } else {
      const std::string& dir_name = dirs[depth];
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == dir_name; });
      if (it == tree.entries.end()) {
        Tree empty_tree;
        std::array<uint8_t, 32> empty_tree_hash = store_tree_object(empty_tree);

        Entry new_dir;
        new_dir.type = 1;
        new_dir.flags = 0x02;
        new_dir.name = dir_name;
        new_dir.mtime = touch_time;
        new_dir.hash = upsert_blob_to_tree(empty_tree_hash, dirs, depth + 1, blob_entry, touch_time, old_tree_hashes);
        tree.entries.push_back(new_dir);
      } else {
        if (it->type != 1) {
          throw std::runtime_error("not a directory: " + dir_name);
        }

        it->hash = upsert_blob_to_tree(it->hash, dirs, depth + 1, blob_entry, touch_time, old_tree_hashes);
        it->flags |= 0x02;
        it->mtime = touch_time;
      }
    }

    std::sort(tree.entries.begin(), tree.entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    return store_tree_object(tree);
  }

  std::array<uint8_t, 32> VaultEngine::remove_dir_from_tree(const std::array<uint8_t, 32>& tree_hash,
                                                const std::vector<std::string>& dirs,
                                                size_t depth,
                                                const std::string& dir_name,
                                                uint64_t touch_time,
                                                bool recursive,
                                                std::vector<std::array<uint8_t, 32>>& old_tree_hashes,
                                                std::vector<std::array<uint8_t, 32>>& removed_tree_hashes,
                                                std::vector<std::array<uint8_t, 32>>& removed_blob_hashes) {
    old_tree_hashes.push_back(tree_hash);
    Tree tree = load_tree_checked(tree_hash);

    if (depth == dirs.size()) {
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == dir_name; });
      if (it == tree.entries.end()) {
        throw std::runtime_error("path not found: " + dir_name);
      }
      if (it->type != 1) {
        throw std::runtime_error("path is not a directory: " + dir_name);
      }

      Tree target_tree = load_tree_checked(it->hash);
      if (!recursive && !target_tree.entries.empty()) {
        throw std::runtime_error("directory not empty: " + dir_name);
      }

      collect_subtree_hashes(it->hash, removed_tree_hashes, removed_blob_hashes);
      tree.entries.erase(it);
    } else {
      const std::string& parent_name = dirs[depth];
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == parent_name; });
      if (it == tree.entries.end()) {
        throw std::runtime_error("path not found: " + parent_name);
      }
      if (it->type != 1) {
        throw std::runtime_error("not a directory: " + parent_name);
      }

      it->hash = remove_dir_from_tree(it->hash, dirs, depth + 1, dir_name, touch_time, recursive,
                                      old_tree_hashes, removed_tree_hashes, removed_blob_hashes);
      it->flags |= 0x02;
      it->mtime = touch_time;
    }

    std::sort(tree.entries.begin(), tree.entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    return store_tree_object(tree);
  }

  std::array<uint8_t, 32> VaultEngine::remove_blob_from_tree(const std::array<uint8_t, 32>& tree_hash,
                                                const std::vector<std::string>& dirs,
                                                size_t depth,
                                                const std::string& blob_name,
                                                uint64_t touch_time,
                                                std::vector<std::array<uint8_t, 32>>& old_tree_hashes) {
    old_tree_hashes.push_back(tree_hash);
    Tree tree = load_tree_checked(tree_hash);

    if (depth == dirs.size()) {
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == blob_name; });
      if (it == tree.entries.end()) {
        throw std::runtime_error("path not found: " + blob_name);
      }
      if (it->type == 1) {
        throw std::runtime_error("cloud_path points to existing directory: " + blob_name);
      }
      tree.entries.erase(it);
    } else {
      const std::string& dir_name = dirs[depth];
      auto it = std::find_if(tree.entries.begin(), tree.entries.end(),
                            [&](const Entry& e) { return e.name == dir_name; });
      if (it == tree.entries.end()) {
        throw std::runtime_error("path not found: " + dir_name);
      }
      if (it->type != 1) {
        throw std::runtime_error("not a directory: " + dir_name);
      }

      it->hash = remove_blob_from_tree(it->hash, dirs, depth + 1, blob_name, touch_time, old_tree_hashes);
      it->flags |= 0x02;
      it->mtime = touch_time;
    }

    std::sort(tree.entries.begin(), tree.entries.end(), [](const Entry& a, const Entry& b) {
      return a.name < b.name;
    });

    return store_tree_object(tree);
  }

  void VaultEngine::wait_for_uploads() {
    std::vector<std::future<void>> uploads;

    {
        std::lock_guard<std::mutex> lock(upload_mutex);
        uploads.swap(pending_uploads);
    }

    for (auto& f : uploads) {
        f.get();   // 예외 전파 + 완료 대기
    }
}

void VaultEngine::sync() {
  if (!store.remote_vault_exists()) {
    throw std::runtime_error("remote vault not found");
  }
  
  store.fetch_config_from_cloud();
  store.fetch_head_from_cloud();
}
