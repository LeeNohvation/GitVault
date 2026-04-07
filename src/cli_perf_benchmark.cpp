#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

struct CliBenchConfig {
  std::string gitvault_bin = "./build/gitvault";
  std::string password = "benchmark-password";
  std::string vault_name;
  int depth = 2;
  int dirs_per_dir = 3;
  int files_per_dir = 8;
  uint64_t file_size_bytes = 256ull * 1024ull;
  uint64_t file_jitter_bytes = 32ull * 1024ull;
  bool keep_workdir = false;
  bool keep_vault = false;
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

struct MetricsSnapshot {
  uint64_t put_calls = 0;
  uint64_t get_calls = 0;
  uint64_t exists_calls = 0;
  uint64_t remove_calls = 0;
  uint64_t uploaded_bytes = 0;
  uint64_t downloaded_bytes = 0;
  uint64_t retry_429_count = 0;
  uint64_t retry_sleep_ms = 0;
};

struct CommandResult {
  std::string name;
  int exit_code = 0;
  double wall_ms = 0.0;
  double cpu_ms = 0.0;
  double logical_mib_per_sec = 0.0;
  uint64_t logical_bytes = 0;
  MetricsSnapshot metrics;
  std::string note;
  std::string stdout_text;
  std::string stderr_text;
  std::filesystem::path stdout_path;
  std::filesystem::path stderr_path;
  std::filesystem::path metrics_path;
};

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

std::string unique_suffix() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto pid = static_cast<unsigned long>(getpid());
  return std::to_string(pid) + "-" + std::to_string(now);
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
      << "gitvault-cli-bench [options]\n\n"
      << "Runs the real ./build/gitvault CLI commands against Dropbox and measures\n"
      << "latency plus per-command Dropbox API metrics.\n\n"
      << "Prerequisite: run ./build/gitvault login once beforehand.\n\n"
      << "Options:\n"
      << "  --gitvault-bin <path>   Path to gitvault binary (default: ./build/gitvault)\n"
      << "  --vault-name <name>     Use a fixed Dropbox vault name (default: auto-generated)\n"
      << "  --password <pw>         Vault password passed to gitvault\n"
      << "  --depth <n>             Directory depth (default: 2)\n"
      << "  --dirs-per-dir <n>      Subdirectories per directory (default: 3)\n"
      << "  --files-per-dir <n>     Files per directory (default: 8)\n"
      << "  --file-size-kib <n>     Base file size in KiB (default: 256)\n"
      << "  --file-jitter-kib <n>   Size jitter in KiB (default: 32)\n"
      << "  --keep-workdir          Keep generated local dataset and per-phase logs\n"
      << "  --keep-vault            Do not destroy the remote Dropbox vault at the end\n"
      << "  --help                  Show this help\n";
}

CliBenchConfig parse_args(int argc, char** argv) {
  CliBenchConfig cfg;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto require_value = [&](const std::string& flag) -> std::string {
      if (i + 1 >= argc) {
        throw std::runtime_error(flag + " requires a value");
      }
      return argv[++i];
    };

    if (arg == "--gitvault-bin") {
      cfg.gitvault_bin = require_value(arg);
    } else if (arg == "--vault-name") {
      cfg.vault_name = require_value(arg);
    } else if (arg == "--password") {
      cfg.password = require_value(arg);
    } else if (arg == "--depth") {
      cfg.depth = parse_int(require_value(arg), arg);
    } else if (arg == "--dirs-per-dir") {
      cfg.dirs_per_dir = parse_int(require_value(arg), arg);
    } else if (arg == "--files-per-dir") {
      cfg.files_per_dir = parse_int(require_value(arg), arg);
    } else if (arg == "--file-size-kib") {
      cfg.file_size_bytes = parse_u64(require_value(arg), arg) * 1024ull;
    } else if (arg == "--file-jitter-kib") {
      cfg.file_jitter_bytes = parse_u64(require_value(arg), arg) * 1024ull;
    } else if (arg == "--keep-workdir") {
      cfg.keep_workdir = true;
    } else if (arg == "--keep-vault") {
      cfg.keep_vault = true;
    } else if (arg == "--help") {
      print_help();
      std::exit(0);
    } else {
      throw std::runtime_error("unknown argument: " + arg);
    }
  }

  if (cfg.vault_name.empty()) {
    cfg.vault_name = "gitvault-cli-bench-" + unique_suffix();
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

uint64_t jittered_size(const CliBenchConfig& cfg, uint64_t ordinal) {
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

void create_dataset_recursive(const CliBenchConfig& cfg,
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
    create_dataset_recursive(cfg, dir / child_name, relative_dir / child_name, current_depth + 1,
                             ordinal, stats);
  }
}

DatasetStats create_dataset(const CliBenchConfig& cfg, const std::filesystem::path& root) {
  DatasetStats stats;
  uint64_t ordinal = 1;
  create_dataset_recursive(cfg, root, std::filesystem::path(), 0, ordinal, stats);
  return stats;
}

std::string read_file_if_exists(const std::filesystem::path& path) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec)) {
    return "";
  }
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return "";
  }
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

MetricsSnapshot read_metrics(const std::filesystem::path& path) {
  MetricsSnapshot metrics;
  std::ifstream in(path);
  if (!in) {
    return metrics;
  }

  std::string line;
  while (std::getline(in, line)) {
    const auto pos = line.find('=');
    if (pos == std::string::npos) {
      continue;
    }
    const std::string key = line.substr(0, pos);
    const uint64_t value = parse_u64(line.substr(pos + 1), key);
    if (key == "put_calls") {
      metrics.put_calls = value;
    } else if (key == "get_calls") {
      metrics.get_calls = value;
    } else if (key == "exists_calls") {
      metrics.exists_calls = value;
    } else if (key == "remove_calls") {
      metrics.remove_calls = value;
    } else if (key == "uploaded_bytes") {
      metrics.uploaded_bytes = value;
    } else if (key == "downloaded_bytes") {
      metrics.downloaded_bytes = value;
    } else if (key == "retry_429_count") {
      metrics.retry_429_count = value;
    } else if (key == "retry_sleep_ms") {
      metrics.retry_sleep_ms = value;
    }
  }
  return metrics;
}

std::vector<std::string> non_empty_lines(const std::string& text) {
  std::vector<std::string> lines;
  std::istringstream in(text);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty()) {
      lines.push_back(line);
    }
  }
  return lines;
}

int wait_status_to_exit_code(int status) {
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  return status;
}

CommandResult run_command(const std::string& phase_name,
                          const std::filesystem::path& gitvault_bin,
                          const std::vector<std::string>& args,
                          const std::string& stdin_text,
                          const std::filesystem::path& workdir,
                          uint64_t logical_bytes) {
  const std::filesystem::path stdout_path = workdir / (phase_name + ".stdout");
  const std::filesystem::path stderr_path = workdir / (phase_name + ".stderr");
  const std::filesystem::path metrics_path = workdir / (phase_name + ".metrics");

  const int stdout_fd = ::open(stdout_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
  const int stderr_fd = ::open(stderr_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
  if (stdout_fd < 0 || stderr_fd < 0) {
    throw std::runtime_error("failed to open capture files for phase " + phase_name);
  }

  int stdin_pipe[2] = {-1, -1};
  if (!stdin_text.empty() && ::pipe(stdin_pipe) != 0) {
    ::close(stdout_fd);
    ::close(stderr_fd);
    throw std::runtime_error("failed to create stdin pipe for phase " + phase_name);
  }

  const auto wall_start = std::chrono::steady_clock::now();
  const pid_t pid = ::fork();
  if (pid < 0) {
    if (stdin_pipe[0] >= 0) {
      ::close(stdin_pipe[0]);
      ::close(stdin_pipe[1]);
    }
    ::close(stdout_fd);
    ::close(stderr_fd);
    throw std::runtime_error("fork failed for phase " + phase_name);
  }

  if (pid == 0) {
    if (!stdin_text.empty()) {
      ::close(stdin_pipe[1]);
      ::dup2(stdin_pipe[0], STDIN_FILENO);
      ::close(stdin_pipe[0]);
    }

    ::dup2(stdout_fd, STDOUT_FILENO);
    ::dup2(stderr_fd, STDERR_FILENO);
    ::close(stdout_fd);
    ::close(stderr_fd);

    ::setenv("GITVAULT_METRICS_FILE", metrics_path.c_str(), 1);

    std::vector<std::string> argv_storage;
    argv_storage.reserve(args.size() + 1);
    argv_storage.push_back(gitvault_bin.string());
    argv_storage.insert(argv_storage.end(), args.begin(), args.end());

    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size() + 1);
    for (auto& arg : argv_storage) {
      argv_ptrs.push_back(arg.data());
    }
    argv_ptrs.push_back(nullptr);

    ::execv(gitvault_bin.c_str(), argv_ptrs.data());
    _exit(127);
  }

  ::close(stdout_fd);
  ::close(stderr_fd);

  if (!stdin_text.empty()) {
    ::close(stdin_pipe[0]);
    const ssize_t written =
        ::write(stdin_pipe[1], stdin_text.data(), static_cast<size_t>(stdin_text.size()));
    (void)written;
    ::close(stdin_pipe[1]);
  }

  int status = 0;
  rusage usage{};
  if (::wait4(pid, &status, 0, &usage) < 0) {
    throw std::runtime_error("wait4 failed for phase " + phase_name);
  }
  const auto wall_end = std::chrono::steady_clock::now();

  CommandResult result;
  result.name = phase_name;
  result.exit_code = wait_status_to_exit_code(status);
  result.wall_ms =
      std::chrono::duration<double, std::milli>(wall_end - wall_start).count();
  result.cpu_ms =
      (static_cast<double>(usage.ru_utime.tv_sec) * 1000.0) +
      (static_cast<double>(usage.ru_utime.tv_usec) / 1000.0) +
      (static_cast<double>(usage.ru_stime.tv_sec) * 1000.0) +
      (static_cast<double>(usage.ru_stime.tv_usec) / 1000.0);
  result.logical_bytes = logical_bytes;
  if (logical_bytes > 0 && result.wall_ms > 0.0) {
    result.logical_mib_per_sec =
        (static_cast<double>(logical_bytes) / (1024.0 * 1024.0)) / (result.wall_ms / 1000.0);
  }
  result.stdout_text = read_file_if_exists(stdout_path);
  result.stderr_text = read_file_if_exists(stderr_path);
  result.metrics = read_metrics(metrics_path);
  result.stdout_path = stdout_path;
  result.stderr_path = stderr_path;
  result.metrics_path = metrics_path;

  return result;
}

size_t count_list_entries(const std::string& stdout_text) {
  const auto lines = non_empty_lines(stdout_text);
  if (lines.size() <= 2) {
    return 0;
  }
  return lines.size() - 2;
}

std::string last_non_empty_line(const std::string& text) {
  const auto lines = non_empty_lines(text);
  if (lines.empty()) {
    return "";
  }
  return lines.back();
}

void print_dataset_summary(const CliBenchConfig& cfg,
                           const DatasetStats& stats,
                           const std::filesystem::path& workdir) {
  std::cout << "Mode: real Dropbox CLI benchmark\n";
  std::cout << "Binary: " << cfg.gitvault_bin << "\n";
  std::cout << "Vault: " << cfg.vault_name << "\n";
  std::cout << "Dataset: dirs=" << stats.directories
            << " files=" << stats.files
            << " bytes=" << format_bytes(stats.bytes)
            << " max_depth=" << stats.max_depth << "\n";
  std::cout << "Sample directory: " << join_path(stats.sample_dir) << "\n";
  std::cout << "Sample file: " << join_path(stats.sample_file)
            << " (" << format_bytes(stats.sample_file_size) << ")\n";
  std::cout << "Workdir: " << workdir.string() << "\n\n";
}

void announce_phase(const std::string& name, const std::filesystem::path& workdir) {
  std::cout << "[running] " << name
            << " (logs: " << (workdir / (name + ".stdout")).string()
            << ", " << (workdir / (name + ".stderr")).string() << ")\n"
            << std::flush;
}

void print_results(const std::vector<CommandResult>& results) {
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
            << std::setw(7) << "429"
            << std::setw(12) << "Retry(s)"
            << "  Note\n";
  std::cout << std::string(132, '-') << "\n";

  for (const auto& result : results) {
    std::ostringstream retry_sec;
    retry_sec << std::fixed << std::setprecision(2)
              << (static_cast<double>(result.metrics.retry_sleep_ms) / 1000.0);

    std::cout << std::left << std::setw(16) << result.name
              << std::right << std::setw(11) << std::fixed << std::setprecision(2) << result.wall_ms
              << std::setw(10) << std::fixed << std::setprecision(2) << result.cpu_ms
              << std::setw(11) << format_rate(result.logical_mib_per_sec)
              << std::setw(7) << result.metrics.put_calls
              << std::setw(7) << result.metrics.get_calls
              << std::setw(9) << result.metrics.exists_calls
              << std::setw(8) << result.metrics.remove_calls
              << std::setw(11) << format_mib(result.metrics.uploaded_bytes)
              << std::setw(12) << format_mib(result.metrics.downloaded_bytes)
              << std::setw(7) << result.metrics.retry_429_count
              << std::setw(12) << retry_sec.str()
              << "  " << result.note << "\n";
  }
}

void ensure_refresh_token_exists() {
  const char* home = std::getenv("HOME");
  if (home == nullptr || home[0] == '\0') {
    return;
  }
  const std::filesystem::path token_path =
      std::filesystem::path(home) / ".gitvault" / ".gitvault_refresh_token";
  if (!std::filesystem::exists(token_path)) {
    throw std::runtime_error(
        "Dropbox refresh token not found. Run './build/gitvault login' first.");
  }
}

}  // namespace

int main(int argc, char** argv) {
  std::filesystem::path workdir_for_error;
  try {
    const CliBenchConfig cfg = parse_args(argc, argv);
    ensure_refresh_token_exists();

    if (!std::filesystem::exists(cfg.gitvault_bin)) {
      throw std::runtime_error("gitvault binary not found: " + cfg.gitvault_bin);
    }

    const std::filesystem::path workdir =
        std::filesystem::temp_directory_path() / ("gitvault-cli-bench-" + unique_suffix());
    workdir_for_error = workdir;
    const std::filesystem::path plain_dir = workdir / "plain";
    std::filesystem::create_directories(plain_dir);

    const DatasetStats dataset = create_dataset(cfg, plain_dir);
    print_dataset_summary(cfg, dataset, workdir);

    const std::filesystem::path gitvault_bin = std::filesystem::absolute(cfg.gitvault_bin);

    std::vector<CommandResult> results;

    auto run_checked = [&](const std::string& name,
                           const std::vector<std::string>& args,
                           const std::string& stdin_text,
                           uint64_t logical_bytes,
                           std::string note) {
      announce_phase(name, workdir);
      CommandResult result = run_command(name, gitvault_bin, args, stdin_text, workdir, logical_bytes);
      result.note = std::move(note);
      if (result.exit_code != 0) {
        std::ostringstream err;
        err << "phase '" << name << "' failed with exit code " << result.exit_code;
        if (!result.stderr_text.empty()) {
          err << "\nstderr:\n" << result.stderr_text;
        }
        if (!result.stdout_text.empty()) {
          err << "\nstdout:\n" << result.stdout_text;
        }
        throw std::runtime_error(err.str());
      }
      results.push_back(std::move(result));
    };

    run_checked("init_lock",
                {"init", cfg.vault_name, plain_dir.string(), "--password", cfg.password},
                "",
                dataset.bytes,
                "README init <vault> <folder_path>");

    announce_phase("list_root", workdir);
    CommandResult list_root = run_command(
        "list_root",
        gitvault_bin,
        {"list", cfg.vault_name, "--password", cfg.password},
        "",
        workdir,
        0);
    if (list_root.exit_code != 0) {
      std::ostringstream err;
      err << "phase 'list_root' failed with exit code " << list_root.exit_code
          << "\nstderr:\n" << list_root.stderr_text
          << "\nstdout:\n" << list_root.stdout_text;
      throw std::runtime_error(err.str());
    }
    list_root.note = "entries=" + std::to_string(count_list_entries(list_root.stdout_text));
    results.push_back(std::move(list_root));

    announce_phase("list_deep", workdir);
    CommandResult list_deep = run_command(
        "list_deep",
        gitvault_bin,
        {"list", cfg.vault_name, dataset.sample_dir.generic_string(), "--password", cfg.password},
        "",
        workdir,
        0);
    if (list_deep.exit_code != 0) {
      std::ostringstream err;
      err << "phase 'list_deep' failed with exit code " << list_deep.exit_code
          << "\nstderr:\n" << list_deep.stderr_text
          << "\nstdout:\n" << list_deep.stdout_text;
      throw std::runtime_error(err.str());
    }
    list_deep.note = "path=" + join_path(dataset.sample_dir) +
                     " entries=" + std::to_string(count_list_entries(list_deep.stdout_text));
    results.push_back(std::move(list_deep));

    announce_phase("cat_sample", workdir);
    CommandResult cat_sample = run_command(
        "cat_sample",
        gitvault_bin,
        {"cat", cfg.vault_name, dataset.sample_file.generic_string(), "--password", cfg.password},
        "",
        workdir,
        dataset.sample_file_size);
    if (cat_sample.exit_code != 0) {
      std::ostringstream err;
      err << "phase 'cat_sample' failed with exit code " << cat_sample.exit_code
          << "\nstderr:\n" << cat_sample.stderr_text
          << "\nstdout size=" << cat_sample.stdout_text.size();
      throw std::runtime_error(err.str());
    }
    cat_sample.note = "path=" + join_path(dataset.sample_file);
    results.push_back(std::move(cat_sample));

    announce_phase("quick_scan", workdir);
    CommandResult quick_scan = run_command(
        "quick_scan",
        gitvault_bin,
        {"quick-scan", cfg.vault_name, "--password", cfg.password},
        "",
        workdir,
        0);
    if (quick_scan.exit_code != 0) {
      std::ostringstream err;
      err << "phase 'quick_scan' failed with exit code " << quick_scan.exit_code
          << "\nstderr:\n" << quick_scan.stderr_text
          << "\nstdout:\n" << quick_scan.stdout_text;
      throw std::runtime_error(err.str());
    }
    quick_scan.note = last_non_empty_line(quick_scan.stdout_text);
    results.push_back(std::move(quick_scan));

    announce_phase("deep_scan", workdir);
    CommandResult deep_scan = run_command(
        "deep_scan",
        gitvault_bin,
        {"deep-scan", cfg.vault_name, "--password", cfg.password},
        "",
        workdir,
        dataset.bytes);
    if (deep_scan.exit_code != 0) {
      std::ostringstream err;
      err << "phase 'deep_scan' failed with exit code " << deep_scan.exit_code
          << "\nstderr:\n" << deep_scan.stderr_text
          << "\nstdout:\n" << deep_scan.stdout_text;
      throw std::runtime_error(err.str());
    }
    deep_scan.note = last_non_empty_line(deep_scan.stdout_text);
    results.push_back(std::move(deep_scan));

    if (!cfg.keep_vault) {
      announce_phase("destroy", workdir);
      CommandResult destroy_phase = run_command(
          "destroy",
          gitvault_bin,
          {"destroy", cfg.vault_name},
          "y\n",
          workdir,
          0);
      if (destroy_phase.exit_code != 0) {
        std::ostringstream err;
        err << "phase 'destroy' failed with exit code " << destroy_phase.exit_code
            << "\nstderr:\n" << destroy_phase.stderr_text
            << "\nstdout:\n" << destroy_phase.stdout_text;
        throw std::runtime_error(err.str());
      }
      destroy_phase.note = "cleanup";
      results.push_back(std::move(destroy_phase));
    }

    print_results(results);

    if (cfg.keep_workdir) {
      std::cout << "\nWorkdir retained at " << workdir.string() << "\n";
    } else {
      std::error_code ec;
      std::filesystem::remove_all(workdir, ec);
    }

    if (cfg.keep_vault) {
      std::cout << "\nRemote vault kept at /" << cfg.vault_name << "\n";
    }

    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << "\n";
    if (!workdir_for_error.empty()) {
      std::cerr << "workdir: " << workdir_for_error.string() << "\n";
    }
    return 1;
  }
}
