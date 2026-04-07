#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(_WIN32) || defined(_WIN64)
#include <process.h>
#include <sys/types.h>
#include <sys/stat.h>
#else
#include <sys/resource.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include "API.h"
#include "object_store.h"
#include "util.h"
#include "vault_engine.h"

namespace {

struct BenchConfig {
  int depth = 2;
  int dirs_per_dir = 3;
  int files_per_dir = 8;
  uint64_t file_size_bytes = 256ull * 1024ull;
  uint64_t file_jitter_bytes = 32ull * 1024ull;
  uint64_t api_delay_ms = 0;
  std::string password = "benchmark-password";
  bool keep_workdir = false;
};

struct DatasetStats {
  size_t directories = 0;
  size_t files = 0;
  uint64_t bytes = 0;
  int max_depth = 0;
  std::filesystem::path sample_dir;
  std::filesystem::path sample_file;
  uint64_t sample_file_size = 0;
};

struct UsageSnapshot {
  double user_seconds = 0.0;
  double system_seconds = 0.0;
  uint64_t peak_rss_bytes = 0;
};

class NullBuffer : public std::streambuf {
 public:
  int overflow(int ch) override {
    return traits_type::not_eof(ch);
  }
};

class ScopedSilence {
 public:
  ScopedSilence() : cout_old_(std::cout.rdbuf(&null_)), cerr_old_(std::cerr.rdbuf(&null_)) {}

  ~ScopedSilence() {
    std::cout.rdbuf(cout_old_);
    std::cerr.rdbuf(cerr_old_);
  }

 private:
  NullBuffer null_;
  std::streambuf* cout_old_;
  std::streambuf* cerr_old_;
};

class ScopedEnvVar {
 public:
  ScopedEnvVar(const std::string& name, const std::string& value) : name_(name) {
    const char* old = std::getenv(name.c_str());
    if (old != nullptr) {
      had_old_ = true;
      old_value_ = old;
    }
    set(value);
  }

  ~ScopedEnvVar() {
    if (had_old_) {
      set(old_value_);
    } else {
      unset();
    }
  }

 private:
  void set(const std::string& value) {
#if defined(_WIN32) || defined(_WIN64)
    _putenv_s(name_.c_str(), value.c_str());
#else
    setenv(name_.c_str(), value.c_str(), 1);
#endif
  }

  void unset() {
#if defined(_WIN32) || defined(_WIN64)
    _putenv_s(name_.c_str(), "");
#else
    unsetenv(name_.c_str());
#endif
  }

  std::string name_;
  bool had_old_ = false;
  std::string old_value_;
};

UsageSnapshot capture_usage() {
  UsageSnapshot snapshot;
#if defined(_WIN32) || defined(_WIN64)
  return snapshot;
#else
  rusage usage{};
  if (getrusage(RUSAGE_SELF, &usage) != 0) {
    return snapshot;
  }

  snapshot.user_seconds =
      static_cast<double>(usage.ru_utime.tv_sec) +
      static_cast<double>(usage.ru_utime.tv_usec) / 1'000'000.0;
  snapshot.system_seconds =
      static_cast<double>(usage.ru_stime.tv_sec) +
      static_cast<double>(usage.ru_stime.tv_usec) / 1'000'000.0;
#if defined(__APPLE__)
  snapshot.peak_rss_bytes = static_cast<uint64_t>(usage.ru_maxrss);
#else
  snapshot.peak_rss_bytes = static_cast<uint64_t>(usage.ru_maxrss) * 1024ull;
#endif
  return snapshot;
#endif
}

uint64_t directory_bytes(const std::filesystem::path& dir) {
  std::error_code ec;
  if (!std::filesystem::exists(dir, ec)) {
    return 0;
  }

  uint64_t total = 0;
  for (std::filesystem::recursive_directory_iterator it(
           dir, std::filesystem::directory_options::skip_permission_denied, ec),
       end;
       it != end;
       it.increment(ec)) {
    if (ec) {
      ec.clear();
      continue;
    }
    if (it->is_regular_file(ec)) {
      total += static_cast<uint64_t>(it->file_size(ec));
      ec.clear();
    }
  }
  return total;
}

class TempDirSampler {
 public:
  explicit TempDirSampler(std::filesystem::path dir) : dir_(std::move(dir)) {}

  void start() {
    stop_.store(false, std::memory_order_relaxed);
    worker_ = std::thread([this]() {
      while (!stop_.load(std::memory_order_relaxed)) {
        sample_once();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
      sample_once();
    });
  }

  uint64_t stop_and_read() {
    stop_.store(true, std::memory_order_relaxed);
    if (worker_.joinable()) {
      worker_.join();
    }
    return max_bytes_.load(std::memory_order_relaxed);
  }

 private:
  void sample_once() {
    const uint64_t current = directory_bytes(dir_);
    uint64_t previous = max_bytes_.load(std::memory_order_relaxed);
    while (current > previous &&
           !max_bytes_.compare_exchange_weak(previous, current, std::memory_order_relaxed)) {
    }
  }

  std::filesystem::path dir_;
  std::atomic<bool> stop_{false};
  std::atomic<uint64_t> max_bytes_{0};
  std::thread worker_;
};

class BenchStorage : public API {
 public:
  struct Snapshot {
    uint64_t put_calls = 0;
    uint64_t get_calls = 0;
    uint64_t exists_calls = 0;
    uint64_t remove_calls = 0;
    uint64_t uploaded_bytes = 0;
    uint64_t downloaded_bytes = 0;
    uint64_t removed_bytes = 0;
  };

  explicit BenchStorage(uint64_t api_delay_ms) : api_delay_ms_(api_delay_ms) {}

  void init(std::string access_token, std::string root_path) override {
    (void)access_token;
    std::lock_guard<std::mutex> lock(mutex_);
    root_path_ = std::move(root_path);
    fetched_ = true;
  }

  void fetch(std::string access_token, std::string root_path) override {
    (void)access_token;
    std::lock_guard<std::mutex> lock(mutex_);
    root_path_ = std::move(root_path);
    fetched_ = true;
  }

  bool destroy(std::string access_token, std::string root_path) override {
    (void)access_token;
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string prefix = std::move(root_path) + "/";
    bool removed = false;
    for (auto it = objects_.begin(); it != objects_.end();) {
      if (it->first.rfind(prefix, 0) == 0) {
        removed_bytes_.fetch_add(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
        stored_bytes_.fetch_sub(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
        it = objects_.erase(it);
        removed = true;
      } else {
        ++it;
      }
    }
    fetched_ = false;
    return removed;
  }

  void put(std::string_view path, const ByteVec& data, bool overwrite = true) const override {
    (void)overwrite;
    require_initialized();
    maybe_delay();

    const std::string key = make_key(path);
    std::lock_guard<std::mutex> lock(mutex_);

    const auto it = objects_.find(key);
    if (it != objects_.end()) {
      stored_bytes_.fetch_sub(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
    }
    objects_[key] = data;
    stored_bytes_.fetch_add(static_cast<uint64_t>(data.size()), std::memory_order_relaxed);

    put_calls_.fetch_add(1, std::memory_order_relaxed);
    uploaded_bytes_.fetch_add(static_cast<uint64_t>(data.size()), std::memory_order_relaxed);
  }

  ByteVec get(std::string_view path) const override {
    require_initialized();
    maybe_delay();

    const std::string key = make_key(path);
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = objects_.find(key);
    if (it == objects_.end()) {
      throw std::runtime_error("bench storage missing key: " + key);
    }

    get_calls_.fetch_add(1, std::memory_order_relaxed);
    downloaded_bytes_.fetch_add(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
    return it->second;
  }

  bool exists(std::string_view path) const override {
    require_initialized();
    maybe_delay();

    const std::string key = make_key(path);
    std::lock_guard<std::mutex> lock(mutex_);
    exists_calls_.fetch_add(1, std::memory_order_relaxed);
    return objects_.find(key) != objects_.end();
  }

  bool remove(std::string_view path) const override {
    require_initialized();
    maybe_delay();

    const std::string key = make_key(path);
    std::lock_guard<std::mutex> lock(mutex_);
    remove_calls_.fetch_add(1, std::memory_order_relaxed);
    const auto it = objects_.find(key);
    if (it == objects_.end()) {
      return false;
    }
    removed_bytes_.fetch_add(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
    stored_bytes_.fetch_sub(static_cast<uint64_t>(it->second.size()), std::memory_order_relaxed);
    objects_.erase(it);
    return true;
  }

  Snapshot snapshot() const {
    Snapshot snapshot;
    snapshot.put_calls = put_calls_.load(std::memory_order_relaxed);
    snapshot.get_calls = get_calls_.load(std::memory_order_relaxed);
    snapshot.exists_calls = exists_calls_.load(std::memory_order_relaxed);
    snapshot.remove_calls = remove_calls_.load(std::memory_order_relaxed);
    snapshot.uploaded_bytes = uploaded_bytes_.load(std::memory_order_relaxed);
    snapshot.downloaded_bytes = downloaded_bytes_.load(std::memory_order_relaxed);
    snapshot.removed_bytes = removed_bytes_.load(std::memory_order_relaxed);
    return snapshot;
  }

  size_t object_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return objects_.size();
  }

  uint64_t stored_bytes() const {
    return stored_bytes_;
  }

 private:
  void require_initialized() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!fetched_) {
      throw std::runtime_error("bench storage not initialized");
    }
  }

  void maybe_delay() const {
    if (api_delay_ms_ == 0) {
      return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(api_delay_ms_));
  }

  std::string make_key(std::string_view path) const {
    if (path.empty()) {
      throw std::runtime_error("bench storage path must not be empty");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    return root_path_ + "/" + std::string(path);
  }

  uint64_t api_delay_ms_ = 0;

  mutable std::mutex mutex_;
  mutable bool fetched_ = false;
  mutable std::string root_path_;
  mutable std::unordered_map<std::string, ByteVec> objects_;
  mutable std::atomic<uint64_t> put_calls_{0};
  mutable std::atomic<uint64_t> get_calls_{0};
  mutable std::atomic<uint64_t> exists_calls_{0};
  mutable std::atomic<uint64_t> remove_calls_{0};
  mutable std::atomic<uint64_t> uploaded_bytes_{0};
  mutable std::atomic<uint64_t> downloaded_bytes_{0};
  mutable std::atomic<uint64_t> removed_bytes_{0};
  mutable std::atomic<uint64_t> stored_bytes_{0};
};

BenchStorage::Snapshot diff_snapshot(const BenchStorage::Snapshot& before,
                                     const BenchStorage::Snapshot& after) {
  BenchStorage::Snapshot diff;
  diff.put_calls = after.put_calls - before.put_calls;
  diff.get_calls = after.get_calls - before.get_calls;
  diff.exists_calls = after.exists_calls - before.exists_calls;
  diff.remove_calls = after.remove_calls - before.remove_calls;
  diff.uploaded_bytes = after.uploaded_bytes - before.uploaded_bytes;
  diff.downloaded_bytes = after.downloaded_bytes - before.downloaded_bytes;
  diff.removed_bytes = after.removed_bytes - before.removed_bytes;
  return diff;
}

std::string format_bytes(uint64_t bytes) {
  static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
  double value = static_cast<double>(bytes);
  size_t unit = 0;
  while (value >= 1024.0 && unit + 1 < (sizeof(units) / sizeof(units[0]))) {
    value /= 1024.0;
    ++unit;
  }

  std::ostringstream out;
  out << std::fixed << std::setprecision(unit == 0 ? 0 : 2) << value << " " << units[unit];
  return out.str();
}

std::string format_mib(uint64_t bytes) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(2) << (static_cast<double>(bytes) / (1024.0 * 1024.0));
  return out.str();
}

std::string format_rate(double mib_per_sec) {
  if (mib_per_sec <= 0.0) {
    return "-";
  }
  std::ostringstream out;
  out << std::fixed << std::setprecision(2) << mib_per_sec;
  return out.str();
}

std::string join_path(const std::filesystem::path& path) {
  return path.empty() ? std::string(".") : path.generic_string();
}

uint64_t jittered_size(const BenchConfig& cfg, uint64_t ordinal) {
  if (cfg.file_jitter_bytes == 0) {
    return cfg.file_size_bytes;
  }
  const uint64_t jitter = (ordinal * 7919ull) % (cfg.file_jitter_bytes + 1ull);
  return cfg.file_size_bytes + jitter;
}

void write_pattern_file(const std::filesystem::path& path, uint64_t size, uint64_t seed) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) {
    throw std::runtime_error("failed to create benchmark file: " + path.string());
  }

  constexpr size_t kChunkSize = 64 * 1024;
  std::vector<char> buffer(kChunkSize);
  uint64_t written = 0;

  while (written < size) {
    const size_t chunk = static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(buffer.size()), size - written));
    for (size_t i = 0; i < chunk; ++i) {
      buffer[i] = static_cast<char>((seed + written + i) % 251ull);
    }
    out.write(buffer.data(), static_cast<std::streamsize>(chunk));
    if (!out) {
      throw std::runtime_error("failed to write benchmark file: " + path.string());
    }
    written += static_cast<uint64_t>(chunk);
  }
}

void create_dataset_recursive(const BenchConfig& cfg,
                              const std::filesystem::path& dir,
                              const std::filesystem::path& relative_dir,
                              int current_depth,
                              uint64_t& ordinal,
                              DatasetStats& stats) {
  std::filesystem::create_directories(dir);
  stats.directories++;
  stats.max_depth = std::max(stats.max_depth, current_depth);

  for (int i = 0; i < cfg.files_per_dir; ++i) {
    const std::string file_name =
        "file_" + std::to_string(current_depth) + "_" + std::to_string(i) + ".bin";
    const uint64_t file_size = jittered_size(cfg, ordinal);
    const std::filesystem::path file_path = dir / file_name;
    write_pattern_file(file_path, file_size, ordinal + 17ull);

    stats.files++;
    stats.bytes += file_size;

    if (current_depth >= stats.max_depth) {
      stats.sample_dir = relative_dir;
      stats.sample_file = relative_dir / file_name;
      stats.sample_file_size = file_size;
    }

    ++ordinal;
  }

  if (current_depth >= cfg.depth) {
    return;
  }

  for (int i = 0; i < cfg.dirs_per_dir; ++i) {
    const std::string child_name =
        "dir_" + std::to_string(current_depth) + "_" + std::to_string(i);
    const std::filesystem::path child_dir = dir / child_name;
    const std::filesystem::path child_relative = relative_dir / child_name;
    create_dataset_recursive(cfg, child_dir, child_relative, current_depth + 1, ordinal, stats);
  }
}

DatasetStats create_dataset(const BenchConfig& cfg, const std::filesystem::path& root) {
  DatasetStats stats;
  uint64_t ordinal = 1;
  create_dataset_recursive(cfg, root, std::filesystem::path(), 0, ordinal, stats);
  return stats;
}

struct PhaseResult {
  std::string name;
  double wall_ms = 0.0;
  double cpu_ms = 0.0;
  double logical_mib_per_sec = 0.0;
  BenchStorage::Snapshot api;
  uint64_t logical_bytes = 0;
  uint64_t peak_temp_bytes = 0;
  std::string note;
};

template <typename Fn>
PhaseResult run_phase(const std::string& name,
                      BenchStorage& storage,
                      const std::filesystem::path& temp_object_dir,
                      uint64_t logical_bytes,
                      Fn&& fn) {
  const auto before_api = storage.snapshot();
  const auto before_usage = capture_usage();

  TempDirSampler sampler(temp_object_dir);
  sampler.start();

  const auto wall_start = std::chrono::steady_clock::now();
  try {
    ScopedSilence silence;
    fn();
  } catch (...) {
    sampler.stop_and_read();
    throw;
  }
  const auto wall_end = std::chrono::steady_clock::now();

  const auto after_usage = capture_usage();
  const auto after_api = storage.snapshot();

  PhaseResult result;
  result.name = name;
  result.wall_ms =
      std::chrono::duration<double, std::milli>(wall_end - wall_start).count();
  result.cpu_ms =
      ((after_usage.user_seconds - before_usage.user_seconds) +
       (after_usage.system_seconds - before_usage.system_seconds)) *
      1000.0;
  result.api = diff_snapshot(before_api, after_api);
  result.logical_bytes = logical_bytes;
  result.peak_temp_bytes = sampler.stop_and_read();

  if (logical_bytes > 0 && result.wall_ms > 0.0) {
    result.logical_mib_per_sec =
        (static_cast<double>(logical_bytes) / (1024.0 * 1024.0)) / (result.wall_ms / 1000.0);
  }

  return result;
}

std::string scan_note(const ScanStats& stats) {
  std::ostringstream out;
  out << "trees=" << stats.trees_checked
      << " blobs=" << stats.blobs_checked
      << " missing=" << stats.blobs_missing
      << " hashed=" << stats.blobs_hashed
      << " errors=" << stats.errors;
  return out.str();
}

int parse_int(const std::string& value, const std::string& flag) {
  try {
    return std::stoi(value);
  } catch (...) {
    throw std::runtime_error("invalid integer for " + flag + ": " + value);
  }
}

uint64_t parse_u64(const std::string& value, const std::string& flag) {
  try {
    return static_cast<uint64_t>(std::stoull(value));
  } catch (...) {
    throw std::runtime_error("invalid integer for " + flag + ": " + value);
  }
}

void print_help() {
  std::cout
      << "gitvault-bench [options]\n\n"
      << "Runs a local performance benchmark for the GitVault core using an in-memory\n"
      << "mock object store. No Dropbox login is required.\n\n"
      << "Options:\n"
      << "  --depth <n>             Directory depth (default: 2)\n"
      << "  --dirs-per-dir <n>      Subdirectories per directory (default: 3)\n"
      << "  --files-per-dir <n>     Files per directory (default: 8)\n"
      << "  --file-size-kib <n>     Base file size in KiB (default: 256)\n"
      << "  --file-jitter-kib <n>   Size jitter in KiB (default: 32)\n"
      << "  --api-delay-ms <n>      Fixed delay added to each API call (default: 0)\n"
      << "  --keep-workdir          Keep generated dataset and metadata for inspection\n"
      << "  --help                  Show this help\n";
}

BenchConfig parse_args(int argc, char** argv) {
  BenchConfig cfg;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto require_value = [&](const std::string& flag) -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error(flag + " requires a value");
      }
      return argv[++i];
    };

    if (arg == "--depth") {
      cfg.depth = parse_int(require_value(arg), arg);
    } else if (arg == "--dirs-per-dir") {
      cfg.dirs_per_dir = parse_int(require_value(arg), arg);
    } else if (arg == "--files-per-dir") {
      cfg.files_per_dir = parse_int(require_value(arg), arg);
    } else if (arg == "--file-size-kib") {
      cfg.file_size_bytes = parse_u64(require_value(arg), arg) * 1024ull;
    } else if (arg == "--file-jitter-kib") {
      cfg.file_jitter_bytes = parse_u64(require_value(arg), arg) * 1024ull;
    } else if (arg == "--api-delay-ms") {
      cfg.api_delay_ms = parse_u64(require_value(arg), arg);
    } else if (arg == "--keep-workdir") {
      cfg.keep_workdir = true;
    } else if (arg == "--help") {
      print_help();
      std::exit(0);
    } else {
      throw std::runtime_error("unknown argument: " + arg);
    }
  }

  if (cfg.depth < 0) {
    throw std::runtime_error("--depth must be >= 0");
  }
  if (cfg.dirs_per_dir < 0) {
    throw std::runtime_error("--dirs-per-dir must be >= 0");
  }
  if (cfg.files_per_dir <= 0) {
    throw std::runtime_error("--files-per-dir must be > 0");
  }
  return cfg;
}

void print_dataset_summary(const BenchConfig& cfg,
                           const DatasetStats& stats,
                           const std::filesystem::path& sample_root) {
  std::cout << "Backend: in-memory API mock";
  if (cfg.api_delay_ms > 0) {
    std::cout << " with " << cfg.api_delay_ms << " ms per API call";
  }
  std::cout << "\n";
  std::cout << "Dataset: dirs=" << stats.directories
            << " files=" << stats.files
            << " bytes=" << format_bytes(stats.bytes)
            << " max_depth=" << stats.max_depth << "\n";
  std::cout << "Sample directory: " << join_path(stats.sample_dir) << "\n";
  std::cout << "Sample file: " << join_path(stats.sample_file)
            << " (" << format_bytes(stats.sample_file_size) << ")\n";
  std::cout << "Workspace: " << sample_root.string() << "\n\n";
}

void print_results(const std::vector<PhaseResult>& results,
                   const BenchStorage& storage,
                   uint64_t peak_rss_bytes) {
  std::cout << std::left
            << std::setw(16) << "Phase"
            << std::right
            << std::setw(11) << "Wall(ms)"
            << std::setw(10) << "CPU(ms)"
            << std::setw(11) << "MiB/s"
            << std::setw(7) << "PUT"
            << std::setw(7) << "GET"
            << std::setw(9) << "EXISTS"
            << std::setw(8) << "DEL"
            << std::setw(11) << "Up(MiB)"
            << std::setw(12) << "Down(MiB)"
            << std::setw(13) << "PeakTmp(MiB)"
            << "  Note\n";
  std::cout << std::string(130, '-') << "\n";

  for (const auto& result : results) {
    std::cout << std::left << std::setw(16) << result.name
              << std::right << std::setw(11) << std::fixed << std::setprecision(2) << result.wall_ms
              << std::setw(10) << std::fixed << std::setprecision(2) << result.cpu_ms
              << std::setw(11) << format_rate(result.logical_mib_per_sec)
              << std::setw(7) << result.api.put_calls
              << std::setw(7) << result.api.get_calls
              << std::setw(9) << result.api.exists_calls
              << std::setw(8) << result.api.remove_calls
              << std::setw(11) << format_mib(result.api.uploaded_bytes)
              << std::setw(12) << format_mib(result.api.downloaded_bytes)
              << std::setw(13) << format_mib(result.peak_temp_bytes)
              << "  " << result.note << "\n";
  }

  std::cout << "\nStore summary: objects=" << storage.object_count()
            << " stored_bytes=" << format_bytes(storage.stored_bytes())
            << " peak_rss=" << format_bytes(peak_rss_bytes) << "\n";
}

std::string unique_suffix() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
#if defined(_WIN32) || defined(_WIN64)
  const auto pid = static_cast<unsigned long>(_getpid());
#else
  const auto pid = static_cast<unsigned long>(getpid());
#endif
  return std::to_string(pid) + "-" + std::to_string(now);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const BenchConfig cfg = parse_args(argc, argv);

    const std::filesystem::path host_tmp = std::filesystem::temp_directory_path();
    const std::filesystem::path workdir = host_tmp / ("gitvault-bench-" + unique_suffix());
    const std::filesystem::path home_dir = workdir / "home";
    const std::filesystem::path tmp_dir = workdir / "tmp";
    const std::filesystem::path plain_dir = workdir / "plain";
    const std::filesystem::path temp_object_dir = tmp_dir / "gitvault";

    std::filesystem::create_directories(home_dir);
    std::filesystem::create_directories(tmp_dir);
    std::filesystem::create_directories(plain_dir);

    ScopedEnvVar home_override("HOME", home_dir.string());
#if defined(_WIN32) || defined(_WIN64)
    ScopedEnvVar userprofile_override("USERPROFILE", home_dir.string());
#endif
    ScopedEnvVar tmp_override("TMPDIR", tmp_dir.string());

    const DatasetStats dataset = create_dataset(cfg, plain_dir);
    print_dataset_summary(cfg, dataset, workdir);

    auto storage = std::make_unique<BenchStorage>(cfg.api_delay_ms);
    BenchStorage* storage_ptr = storage.get();
    ObjectStore store(std::move(storage));
    store.init("bench-token", "bench-vault");

    std::vector<PhaseResult> results;

    std::unique_ptr<VaultEngine> engine;
    PhaseResult setup =
        run_phase("engine_setup", *storage_ptr, temp_object_dir, 0, [&]() {
          engine = std::make_unique<VaultEngine>(store, cfg.password);
        });
    setup.note = "PBKDF2 key setup";
    results.push_back(std::move(setup));

    PhaseResult init_phase =
        run_phase("init_vault", *storage_ptr, temp_object_dir, 0, [&]() {
          engine->init_vault();
        });
    init_phase.note = "empty root commit";
    results.push_back(std::move(init_phase));

    PhaseResult lock_phase =
        run_phase("lock_vault", *storage_ptr, temp_object_dir, dataset.bytes, [&]() {
          engine->lock_vault(plain_dir);
        });
    lock_phase.note = "full bottom-up object build";
    results.push_back(std::move(lock_phase));

    Tree root_tree;
    PhaseResult list_root =
        run_phase("list_root", *storage_ptr, temp_object_dir, 0, [&]() {
          root_tree = engine->list_directory("");
        });
    list_root.note = "entries=" + std::to_string(root_tree.entries.size());
    results.push_back(std::move(list_root));

    if (!dataset.sample_dir.empty()) {
      Tree deep_tree;
      PhaseResult list_deep =
          run_phase("list_deep_dir", *storage_ptr, temp_object_dir, 0, [&]() {
            deep_tree = engine->list_directory(dataset.sample_dir.generic_string());
          });
      list_deep.note =
          "path=" + join_path(dataset.sample_dir) +
          " entries=" + std::to_string(deep_tree.entries.size());
      results.push_back(std::move(list_deep));
    }

    ByteVec sample_file;
    PhaseResult cat_phase =
        run_phase("cat_sample", *storage_ptr, temp_object_dir, dataset.sample_file_size, [&]() {
          sample_file = engine->read_file_from_vault(dataset.sample_file.generic_string());
        });
    if (sample_file.size() != dataset.sample_file_size) {
      throw std::runtime_error("sample file size mismatch during benchmark");
    }
    cat_phase.note = "path=" + join_path(dataset.sample_file);
    results.push_back(std::move(cat_phase));

    ScanStats quick_stats;
    PhaseResult quick_phase =
        run_phase("quick_scan", *storage_ptr, temp_object_dir, 0, [&]() {
          quick_stats = engine->quick_scan();
        });
    quick_phase.note = scan_note(quick_stats);
    results.push_back(std::move(quick_phase));

    ScanStats deep_stats;
    PhaseResult deep_phase =
        run_phase("deep_scan", *storage_ptr, temp_object_dir, 0, [&]() {
          deep_stats = engine->deep_scan();
        });
    deep_phase.note = scan_note(deep_stats);
    results.push_back(std::move(deep_phase));

    const UsageSnapshot usage = capture_usage();
    print_results(results, *storage_ptr, usage.peak_rss_bytes);

    if (cfg.keep_workdir) {
      std::cout << "Workdir retained at " << workdir.string() << "\n";
    } else {
      std::error_code ec;
      std::filesystem::remove_all(workdir, ec);
    }

    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << "\n";
    return 1;
  }
}
