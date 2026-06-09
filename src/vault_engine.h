#pragma once
#include <filesystem>
#include "format.h"
#include "object_store.h"
#include "crypto/CryptoImpl.h"
#include "crypto/ICrypto.h"
#include "thread_pool.h"
#include <atomic>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <unordered_set>

struct ScanStats {
  size_t commits_checked = 0;
  size_t commits_missing = 0;
  size_t commits_hashed = 0;
  size_t trees_checked = 0;
  size_t trees_missing = 0;
  size_t trees_hashed = 0;
  size_t blobs_checked = 0;
  size_t blobs_missing = 0;
  size_t blobs_hashed = 0;
  size_t errors = 0;
};

struct ScanIssue {
  std::string path;
  std::string type;
  std::string detail;
};

using ScanProgressCallback = std::function<void(size_t processed, size_t total)>;

struct OperationProgress {
  std::string phase;
  std::filesystem::path path;
  double percent = 0.0;
};

using OperationProgressCallback = std::function<void(const OperationProgress& progress)>;

struct PathResult {
  bool is_directory = false;
  Tree tree;
  Entry entry;
};

struct TempFileGuard {
  std::filesystem::path path;
  bool active = true;

  ~TempFileGuard() {
    if (!active || path.empty()) {
      return;
    }
    std::error_code ec;
    std::filesystem::remove(path, ec);
  }
};

class VaultEngine {
public:
    VaultEngine(ObjectStore& s, std::string);
    ~VaultEngine();
    void sync();
    std::array<uint8_t, 32> init_vault();
    std::array<uint8_t, 32> lock_vault(const std::filesystem::path& plain_dir);
    std::array<uint8_t, 32> lock_vault(const std::filesystem::path& plain_dir,
                                       const OperationProgressCallback& progress);
    std::array<uint8_t, 32> add(const std::filesystem::path& local_path, const std::string& cloud_path);
    std::array<uint8_t, 32> add(const std::filesystem::path& local_path,
                                const std::string& cloud_path,
                                const OperationProgressCallback& progress);
    std::array<uint8_t, 32> mkdir(const std::string& cloud_dir_path);
    std::array<uint8_t, 32> remove(const std::string& cloud_path);
    std::array<uint8_t, 32> rmdir(const std::string& cloud_dir_path, bool recursive);
    Tree list_directory(const std::string& path);
    Entry resolve_entry(const std::string& path, bool require_directory);
    ByteVec read_file_from_vault(const std::string& path);
    size_t cache_tree_objects();
    ScanStats quick_scan();
    ScanStats quick_scan(std::ostream& out);
    ScanStats quick_scan(std::ostream& out, std::vector<ScanIssue>* issues);
    ScanStats quick_scan(std::ostream& out,
                         std::vector<ScanIssue>* issues,
                         const ScanProgressCallback& progress);
    ScanStats deep_scan();
    ScanStats deep_scan(std::ostream& out);
    ScanStats deep_scan(std::ostream& out, std::vector<ScanIssue>* issues);
    ScanStats deep_scan(std::ostream& out,
                        std::vector<ScanIssue>* issues,
                        const ScanProgressCallback& progress);
    void print_tree(const std::string& path, std::ostream& out);

private:
    ObjectStore& store;
    ICrypto* crypto;
    Keys keys;
    Config cfg;
    ThreadPool pool;
    std::mutex upload_mutex;
    std::vector<std::future<void>> pending_uploads;
    std::atomic<uint64_t> total_uploads;
    std::atomic<uint64_t> finished_uploads;
    std::mutex upload_progress_mutex;

    Config ensure_store_config(ObjectStore& store);
    uint64_t unix_time_seconds();
    void log_progress_line(const std::filesystem::path& path, uint64_t processed, uint64_t total, const std::chrono::steady_clock::time_point& start);
    void write_head(const std::array<uint8_t, 32>& commit_hash);
    std::array<uint8_t, 32> read_head();
    std::array<uint8_t, 32> store_commit(const std::array<uint8_t, 32>& root_hash, uint64_t commit_time);
    std::array<uint8_t, 32> store_tree_object(const Tree& tree);
    Commit load_commit_checked(const std::array<uint8_t, 32>& commit_hash);
    Tree load_tree_checked(const std::array<uint8_t, 32>& tree_hash);
    std::array<uint8_t, 32> store_blob(const std::filesystem::path& path);
    std::array<uint8_t, 32> store_blob(const std::filesystem::path& path,
                                       const OperationProgressCallback& progress,
                                       const std::filesystem::path& progress_root,
                                       uint64_t total_bytes,
                                       uint64_t& encrypted_bytes,
                                       const std::shared_ptr<std::atomic<uint64_t>>& uploaded_bytes);
    std::array<uint8_t, 32> store_tree(const std::filesystem::path& dir);
    std::array<uint8_t, 32> store_tree(const std::filesystem::path& dir,
                                       const OperationProgressCallback& progress,
                                       const std::filesystem::path& progress_root,
                                       uint64_t total_bytes,
                                       uint64_t& encrypted_bytes,
                                       const std::shared_ptr<std::atomic<uint64_t>>& uploaded_bytes);
    PathResult resolve_path(const std::string& path);
    std::optional<Commit> scan_commit(bool deep,
                                      ScanStats& stats,
                                      std::ostream& out,
                                      std::vector<ScanIssue>* issues,
                                      const std::unordered_set<std::string>* remote_objects = nullptr);
    void scan_tree(const std::array<uint8_t, 32>& tree_hash,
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
                   const std::unordered_set<std::string>* remote_objects = nullptr);
    size_t count_scan_items(const std::array<uint8_t, 32>& tree_hash);
    void collect_subtree_hashes(const std::array<uint8_t, 32>& tree_hash,
                                std::vector<std::array<uint8_t, 32>>& tree_hashes,
                                std::vector<std::array<uint8_t, 32>>& blob_hashes);
    size_t cache_tree_recursive(const std::array<uint8_t, 32>& tree_hash,
                                std::vector<std::array<uint8_t, 32>>& visited);
    void print_tree_recursive(const Tree& tree, const std::string& prefix, std::ostream& out);
    std::array<uint8_t, 32> upsert_dir_to_tree(const std::array<uint8_t, 32>& tree_hash,
                                              const std::vector<std::string>& dirs,
                                              size_t depth,
                                              const Entry& dir_entry,
                                              uint64_t touch_time,
                                              std::vector<std::array<uint8_t, 32>>& old_tree_hashes);
    std::array<uint8_t, 32> upsert_blob_to_tree(const std::array<uint8_t, 32>& tree_hash,
                                              const std::vector<std::string>& dirs,
                                              size_t depth,
                                              const Entry& blob_entry,
                                              uint64_t touch_time,
                                              std::vector<std::array<uint8_t, 32>>& old_tree_hashes);
    std::array<uint8_t, 32> remove_dir_from_tree(const std::array<uint8_t, 32>& tree_hash,
                                                const std::vector<std::string>& dirs,
                                                size_t depth,
                                                const std::string& dir_name,
                                                uint64_t touch_time,
                                                bool recursive,
                                                std::vector<std::array<uint8_t, 32>>& old_tree_hashes,
                                                std::vector<std::array<uint8_t, 32>>& removed_tree_hashes,
                                                std::vector<std::array<uint8_t, 32>>& removed_blob_hashes);
    std::array<uint8_t, 32> remove_blob_from_tree(const std::array<uint8_t, 32>& tree_hash,
                                                const std::vector<std::string>& dirs,
                                                size_t depth,
                                                const std::string& blob_name,
                                                uint64_t touch_time,
                                                std::vector<std::array<uint8_t, 32>>& old_tree_hashes);
    void wait_for_uploads();
};
