#include "web_server.h"

#include "LoginHandler/DropboxLoginHandler.h"
#include "format.h"
#include "httplib.h"
#include "json.hpp"
#include "object_store.h"
#include "util.h"
#include "vault_engine.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <functional>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {
  using json = nlohmann::json;
  namespace fs = std::filesystem;

  constexpr const char* kAppKey = "iopaczar4klxa1i";
  constexpr int kDefaultPort = 5174;
  constexpr int kPortAttempts = 20;

  std::mutex g_unlocked_mutex;
  std::unordered_map<std::string, std::string> g_unlocked_passwords;

  struct ScanJob {
    std::string id;
    std::string vault;
    std::string mode;
    std::string status = "queued";
    bool done = false;
    size_t processed = 0;
    size_t total = 1;
    ScanStats stats;
    std::vector<ScanIssue> issues;
    std::string output;
    std::string error;
  };

  std::mutex g_scan_jobs_mutex;
  std::unordered_map<std::string, ScanJob> g_scan_jobs;
  std::atomic<uint64_t> g_scan_job_counter{0};

  struct UploadProgressJob {
    std::string id;
    int stage = 1;
    int total_stages = 3;
    double stage_percent = 0.0;
    std::string label;
    std::string current_file;
    std::string detail;
    bool done = false;
    std::string error;
  };

  std::mutex g_upload_progress_mutex;
  std::unordered_map<std::string, UploadProgressJob> g_upload_progress_jobs;

  class WebError : public std::runtime_error {
  public:
    WebError(int status, const std::string& message)
        : std::runtime_error(message), status_(status) {}

    int status() const {
      return status_;
    }

  private:
    int status_;
  };

  fs::path token_path() {
    return fs::path(getHomeDirectory()) / ".gitvault" / ".gitvault_refresh_token";
  }

  fs::path metadata_root() {
    return fs::path(getHomeDirectory()) / ".gitvault";
  }

  std::string load_refresh_token() {
    std::ifstream input(token_path());
    if (!input) {
      return "";
    }
    std::string token;
    std::getline(input, token);
    return token;
  }

  void save_refresh_token(const std::string& token) {
    fs::create_directories(token_path().parent_path());
    std::ofstream output(token_path(), std::ios::trunc);
    if (!output) {
      throw WebError(500, "failed to save refresh token");
    }
    output << token;
  }

  void remove_refresh_token() {
    std::error_code ec;
    fs::remove(token_path(), ec);
    if (ec) {
      throw WebError(500, "failed to remove refresh token");
    }
  }

  std::string normalize_vault_name(std::string vault_name) {
    if (vault_name.empty()) {
      throw WebError(400, "vault name is required");
    }
    while (vault_name.size() > 1 && vault_name.back() == '/') {
      vault_name.pop_back();
    }
    if (!vault_name.empty() && vault_name.front() == '/') {
      vault_name.erase(vault_name.begin());
    }
    if (vault_name.empty() || vault_name == "." || vault_name == ".." ||
        vault_name.find('/') != std::string::npos ||
        vault_name.find('\\') != std::string::npos) {
      throw WebError(400, "vault name must not contain path separators");
    }
    return vault_name;
  }

  json ok_json(json data = json::object()) {
    data["ok"] = true;
    return data;
  }

  void send_json(httplib::Response& res, const json& body, int status = 200) {
    res.status = status;
    res.set_header("Cache-Control", "no-store");
    res.set_content(body.dump(2), "application/json; charset=utf-8");
  }

  void send_error(httplib::Response& res, int status, const std::string& message) {
    send_json(res, json{{"ok", false}, {"error", message}}, status);
  }

  std::string upload_progress_id(const httplib::Request& req) {
    if (!req.has_header("X-GitVault-Progress-Id")) {
      return "";
    }
    return req.get_header_value("X-GitVault-Progress-Id");
  }

  json upload_progress_to_json(const UploadProgressJob& job) {
    return ok_json({
        {"jobId", job.id},
        {"stage", job.stage},
        {"totalStages", job.total_stages},
        {"stagePercent", std::max(0.0, std::min(100.0, job.stage_percent))},
        {"label", job.label},
        {"currentFile", job.current_file},
        {"detail", job.detail},
        {"done", job.done},
        {"error", job.error},
    });
  }

  void begin_upload_progress(const std::string& id,
                             int stage,
                             int total_stages,
                             const std::string& label) {
    if (id.empty()) {
      return;
    }
    UploadProgressJob job;
    job.id = id;
    job.stage = stage;
    job.total_stages = total_stages;
    job.label = label;
    std::lock_guard<std::mutex> lock(g_upload_progress_mutex);
    g_upload_progress_jobs[id] = std::move(job);
  }

  void update_upload_progress(const std::string& id,
                              int stage,
                              int total_stages,
                              double stage_percent,
                              const std::string& label,
                              const std::string& current_file = "",
                              const std::string& detail = "") {
    if (id.empty()) {
      return;
    }
    std::lock_guard<std::mutex> lock(g_upload_progress_mutex);
    auto& job = g_upload_progress_jobs[id];
    job.id = id;
    job.stage = stage;
    job.total_stages = total_stages;
    job.stage_percent = std::max(0.0, std::min(100.0, stage_percent));
    job.label = label;
    job.current_file = current_file;
    job.detail = detail;
  }

  void finish_upload_progress(const std::string& id, const std::string& error = "") {
    if (id.empty()) {
      return;
    }
    std::lock_guard<std::mutex> lock(g_upload_progress_mutex);
    auto& job = g_upload_progress_jobs[id];
    job.id = id;
    job.stage = job.total_stages;
    job.stage_percent = 100.0;
    job.done = true;
    job.error = error;
    if (!error.empty()) {
      job.label = "작업 실패";
    }
  }

  UploadProgressJob upload_progress_snapshot(const std::string& id) {
    std::lock_guard<std::mutex> lock(g_upload_progress_mutex);
    auto it = g_upload_progress_jobs.find(id);
    if (it == g_upload_progress_jobs.end()) {
      throw WebError(404, "progress job not found");
    }
    return it->second;
  }

  std::string progress_job_path_param(const httplib::Request& req) {
    auto it = req.path_params.find("id");
    if (it == req.path_params.end() || it->second.empty()) {
      throw WebError(400, "progress job id is required");
    }
    return it->second;
  }

  std::string operation_label(const OperationProgress& progress) {
    if (progress.phase == "encrypt") {
      return "암호화 중...";
    }
    if (progress.phase == "upload") {
      return "Dropbox 업로드 중...";
    }
    return "메타데이터 준비 중...";
  }

  std::string lower_extension(const std::string& path) {
    std::string ext = fs::path(path).extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return ext;
  }

  std::string preview_content_type(const std::string& path) {
    const std::string ext = lower_extension(path);
    if (ext == ".txt") {
      return "text/plain; charset=utf-8";
    }
    if (ext == ".pdf") {
      return "application/pdf";
    }
    if (ext == ".png") {
      return "image/png";
    }
    if (ext == ".jpg" || ext == ".jpeg") {
      return "image/jpeg";
    }
    return "application/octet-stream";
  }

  json parse_json_body(const httplib::Request& req) {
    if (req.body.empty()) {
      return json::object();
    }
    try {
      return json::parse(req.body);
    } catch (const std::exception&) {
      throw WebError(400, "invalid JSON request body");
    }
  }

  template <typename Handler>
  auto guarded(Handler handler) {
    return [handler](const httplib::Request& req, httplib::Response& res) {
      try {
        handler(req, res);
      } catch (const WebError& ex) {
        send_error(res, ex.status(), ex.what());
      } catch (const std::exception& ex) {
        send_error(res, 500, ex.what());
      }
    };
  }

  std::optional<uint64_t> path_mtime_seconds(const fs::path& path) {
    std::error_code ec;
    auto ftime = fs::last_write_time(path, ec);
    if (ec) {
      return std::nullopt;
    }
    auto sys_time = std::chrono::time_point_cast<std::chrono::seconds>(
        ftime - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
    return static_cast<uint64_t>(sys_time.time_since_epoch().count());
  }

  bool is_logged_in() {
    return !load_refresh_token().empty();
  }

  std::string access_token() {
    std::string refresh_token = load_refresh_token();
    if (refresh_token.empty()) {
      throw WebError(401, "Dropbox login is required");
    }

    DropboxLoginHandler login(kAppKey);
    return login.login(refresh_token);
  }

  size_t count_tree_cache_files(const std::string& vault_name);
  size_t clear_tree_cache(const std::string& vault_name);

  json list_local_vaults() {
    json vaults = json::array();
    fs::path root = metadata_root();
    if (!fs::exists(root)) {
      return vaults;
    }

    std::vector<fs::directory_entry> dirs;
    for (const auto& entry : fs::directory_iterator(root)) {
      if (entry.is_directory()) {
        dirs.push_back(entry);
      }
    }

    std::sort(dirs.begin(), dirs.end(), [](const fs::directory_entry& a,
                                           const fs::directory_entry& b) {
      return a.path().filename().string() < b.path().filename().string();
    });

    std::lock_guard<std::mutex> lock(g_unlocked_mutex);
    for (const auto& dir : dirs) {
      const std::string name = dir.path().filename().string();
      const bool has_config = fs::exists(dir.path() / "config");
      const bool has_head = fs::exists(dir.path() / "HEAD");
      if (!has_config && !has_head) {
        continue;
      }
      const bool unlocked = g_unlocked_passwords.find(name) != g_unlocked_passwords.end();
      if (!unlocked) {
        clear_tree_cache(name);
      }
      const size_t cached_trees = unlocked ? count_tree_cache_files(name) : 0;

      json item{
          {"name", name},
          {"localPath", dir.path().string()},
          {"hasConfig", has_config},
          {"hasHead", has_head},
          {"unlocked", unlocked},
          {"cachedTrees", cached_trees},
      };

      auto updated = path_mtime_seconds(dir.path());
      if (updated.has_value()) {
        item["updatedAt"] = updated.value();
      }
      vaults.push_back(std::move(item));
    }
    return vaults;
  }

  std::string unlocked_password(const std::string& vault_name) {
    std::lock_guard<std::mutex> lock(g_unlocked_mutex);
    auto it = g_unlocked_passwords.find(vault_name);
    if (it == g_unlocked_passwords.end()) {
      throw WebError(423, "vault is locked");
    }
    return it->second;
  }

  void set_unlocked_password(const std::string& vault_name, const std::string& password) {
    std::lock_guard<std::mutex> lock(g_unlocked_mutex);
    g_unlocked_passwords[vault_name] = password;
  }

  void clear_unlocked_passwords() {
    std::lock_guard<std::mutex> lock(g_unlocked_mutex);
    g_unlocked_passwords.clear();
  }

  void clear_unlocked_password(const std::string& vault_name) {
    std::lock_guard<std::mutex> lock(g_unlocked_mutex);
    g_unlocked_passwords.erase(vault_name);
  }

  fs::path local_tree_cache_dir(const std::string& vault_name) {
    return metadata_root() / vault_name / "tree_cache";
  }

  size_t count_tree_cache_files(const std::string& vault_name) {
    fs::path dir = local_tree_cache_dir(vault_name);
    if (!fs::exists(dir)) {
      return 0;
    }

    size_t count = 0;
    for (const auto& entry : fs::recursive_directory_iterator(dir)) {
      if (entry.is_regular_file()) {
        ++count;
      }
    }
    return count;
  }

  size_t clear_tree_cache(const std::string& vault_name) {
    const size_t count = count_tree_cache_files(vault_name);
    fs::path dir = local_tree_cache_dir(vault_name);
    if (!fs::exists(dir)) {
      return 0;
    }

    std::error_code ec;
    fs::remove_all(dir, ec);
    if (ec) {
      throw WebError(500, "failed to clear local tree cache");
    }
    return count;
  }

  size_t clear_all_tree_caches() {
    fs::path root = metadata_root();
    if (!fs::exists(root)) {
      return 0;
    }

    size_t count = 0;
    for (const auto& entry : fs::directory_iterator(root)) {
      if (entry.is_directory()) {
        count += clear_tree_cache(entry.path().filename().string());
      }
    }
    return count;
  }

  json entry_to_json(const Entry& entry) {
    json item{
        {"name", entry.name},
        {"type", entry.type == 1 ? "directory" : "file"},
        {"hash", to_hex(entry.hash)},
    };
    if (entry.size.has_value()) {
      item["size"] = entry.size.value();
    }
    if (entry.mtime.has_value()) {
      item["mtime"] = entry.mtime.value();
    }
    return item;
  }

  json tree_to_entries_json(const Tree& tree) {
    json entries = json::array();
    std::vector<Entry> sorted = tree.entries;
    std::sort(sorted.begin(), sorted.end(), [](const Entry& a, const Entry& b) {
      if (a.type != b.type) {
        return a.type > b.type;
      }
      return a.name < b.name;
    });

    for (const auto& entry : sorted) {
      entries.push_back(entry_to_json(entry));
    }
    return entries;
  }

  bool is_same_named_wrapper(const Tree& tree, const std::string& vault_name) {
    return tree.entries.size() == 1 &&
           tree.entries.front().type == 1 &&
           tree.entries.front().name == vault_name;
  }

  std::string join_vault_path(const std::string& prefix, const std::string& path) {
    if (prefix.empty()) {
      return path;
    }
    if (path.empty()) {
      return prefix;
    }
    return prefix + "/" + path;
  }

  std::string normalize_vault_relative_path(std::string path, bool allow_empty) {
    if (path == "/") {
      path.clear();
    }
    while (!path.empty() && path.front() == '/') {
      path.erase(path.begin());
    }
    while (!path.empty() && path.back() == '/') {
      path.pop_back();
    }
    if (path.find('\\') != std::string::npos) {
      throw WebError(400, "invalid vault path");
    }

    std::vector<std::string> parts = split_path(path);
    if (parts.empty()) {
      if (allow_empty) {
        return "";
      }
      throw WebError(400, "vault path is required");
    }
    for (const auto& part : parts) {
      if (part == "." || part == "..") {
        throw WebError(400, "invalid vault path");
      }
    }

    std::string normalized;
    for (const auto& part : parts) {
      normalized = join_vault_path(normalized, part);
    }
    return normalized;
  }

  std::string parent_vault_path(const std::string& path) {
    std::vector<std::string> parts = split_path(path);
    if (parts.size() <= 1) {
      return "";
    }
    parts.pop_back();
    std::string parent;
    for (const auto& part : parts) {
      parent = join_vault_path(parent, part);
    }
    return parent;
  }

  std::string display_path_to_storage_path(VaultEngine& engine,
                                           const std::string& vault_name,
                                           const std::string& display_path) {
    Tree root = engine.list_directory("");
    if (!is_same_named_wrapper(root, vault_name)) {
      return display_path;
    }
    return join_vault_path(vault_name, display_path);
  }

  Tree load_directory(const std::string& vault_name, const std::string& path) {
    ObjectStore store;
    store.use_local(vault_name);
    VaultEngine engine(store, unlocked_password(vault_name));
    std::string storage_path = display_path_to_storage_path(engine, vault_name, path);
    return engine.list_directory(storage_path);
  }

  std::string vault_path_param(const httplib::Request& req) {
    auto it = req.path_params.find("name");
    if (it == req.path_params.end()) {
      throw WebError(400, "vault name is required");
    }
    return normalize_vault_name(it->second);
  }

  std::string query_path(const httplib::Request& req) {
    if (!req.has_param("path")) {
      return "";
    }
    return normalize_vault_relative_path(req.get_param_value("path"), true);
  }

  struct TempDirGuard {
    fs::path path;

    ~TempDirGuard() {
      if (path.empty()) {
        return;
      }
      std::error_code ec;
      fs::remove_all(path, ec);
    }
  };

  fs::path unique_upload_dir() {
    fs::path base = fs::temp_directory_path() / "gitvault-web";
    fs::create_directories(base);
    for (int i = 0; i < 100; ++i) {
      fs::path candidate = base / ("upload-" + to_hex(random_bytes(8)));
      std::error_code ec;
      if (fs::create_directory(candidate, ec)) {
        return candidate;
      }
    }
    throw WebError(500, "failed to create upload workspace");
  }

  fs::path safe_upload_target(const fs::path& root, const std::string& filename) {
    if (filename.empty() || filename.front() == '/' ||
        filename.find('\\') != std::string::npos) {
      throw WebError(400, "invalid uploaded file path");
    }

    fs::path target = root;
    for (const auto& part : split_path(filename)) {
      if (part == "." || part == "..") {
        throw WebError(400, "invalid uploaded file path");
      }
      target /= part;
    }

    std::error_code ec;
    fs::path canon_root = fs::weakly_canonical(root, ec);
    if (ec) {
      canon_root = fs::absolute(root);
    }
    ec.clear();
    fs::path canon_parent = fs::weakly_canonical(target.parent_path(), ec);
    if (ec) {
      canon_parent = fs::absolute(target.parent_path());
    }
    if (!is_descendant_path(canon_root, canon_parent)) {
      throw WebError(400, "uploaded file escaped the upload workspace");
    }
    return target;
  }

  std::pair<size_t, size_t> save_uploaded_folder(const httplib::Request& req,
                                                 const fs::path& root) {
    size_t count = 0;
    size_t bytes = 0;
    auto files = req.form.get_files("folder_files");
    for (const auto& file : files) {
      fs::path target = safe_upload_target(root, file.filename);
      fs::create_directories(target.parent_path());

      std::ofstream output(target, std::ios::binary | std::ios::trunc);
      if (!output) {
        throw WebError(500, "failed to write uploaded file");
      }
      output.write(file.content.data(), static_cast<std::streamsize>(file.content.size()));
      if (!output) {
        throw WebError(500, "failed to save uploaded file");
      }

      ++count;
      bytes += file.content.size();
    }
    return {count, bytes};
  }

  std::pair<fs::path, size_t> save_uploaded_file(const httplib::Request& req,
                                                 const fs::path& root) {
    if (!req.is_multipart_form_data()) {
      throw WebError(400, "multipart form data is required");
    }

    auto files = req.form.get_files("file");
    if (files.empty()) {
      throw WebError(400, "file is required");
    }
    if (files.size() != 1) {
      throw WebError(400, "only one file can be added at a time");
    }

    fs::path target = root / "upload";
    std::ofstream output(target, std::ios::binary | std::ios::trunc);
    if (!output) {
      throw WebError(500, "failed to write uploaded file");
    }
    const auto& file = files.front();
    output.write(file.content.data(), static_cast<std::streamsize>(file.content.size()));
    if (!output) {
      throw WebError(500, "failed to save uploaded file");
    }
    return {target, file.content.size()};
  }

  fs::path initial_plain_dir_for_vault(const fs::path& upload_root, const std::string& vault_name) {
    if (!fs::exists(upload_root)) {
      return upload_root;
    }

    std::vector<fs::directory_entry> entries;
    for (const auto& entry : fs::directory_iterator(upload_root)) {
      entries.push_back(entry);
    }

    if (entries.size() == 1 && entries.front().is_directory() &&
        entries.front().path().filename().string() == vault_name) {
      return entries.front().path();
    }
    return upload_root;
  }

  Tree display_root_tree(VaultEngine& engine, const std::string& vault_name) {
    Tree root = engine.list_directory("");
    if (is_same_named_wrapper(root, vault_name)) {
      return engine.list_directory(vault_name);
    }
    return root;
  }

  std::string form_field(const httplib::Request& req, const std::string& key) {
    if (!req.is_multipart_form_data() || !req.form.has_field(key)) {
      return "";
    }
    return req.form.get_field(key);
  }

  json scan_stats_to_json(const ScanStats& stats) {
    return json{
        {"commitsChecked", stats.commits_checked},
        {"commitsMissing", stats.commits_missing},
        {"commitsHashed", stats.commits_hashed},
        {"treesChecked", stats.trees_checked},
        {"treesMissing", stats.trees_missing},
        {"treesHashed", stats.trees_hashed},
        {"blobsChecked", stats.blobs_checked},
        {"blobsMissing", stats.blobs_missing},
        {"blobsHashed", stats.blobs_hashed},
        {"errors", stats.errors},
    };
  }

  json scan_issues_to_json(const std::vector<ScanIssue>& issues) {
    json out = json::array();
    for (const auto& issue : issues) {
      out.push_back({
          {"path", issue.path},
          {"type", issue.type},
          {"detail", issue.detail},
      });
    }
    return out;
  }

  void strip_wrapper_from_scan_issues(std::vector<ScanIssue>& issues, const std::string& vault_name) {
    const std::string prefix = vault_name + "/";
    for (auto& issue : issues) {
      if (issue.path == vault_name) {
        issue.path = "/";
      } else if (issue.path.rfind(prefix, 0) == 0) {
        issue.path = issue.path.substr(prefix.size());
      }
    }
  }

  std::string clean_terminal_output(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
      unsigned char ch = static_cast<unsigned char>(text[i]);
      if (ch == '\r') {
        continue;
      }
      if (ch == 0x1B && i + 1 < text.size() && text[i + 1] == '[') {
        i += 2;
        while (i < text.size() && (text[i] < '@' || text[i] > '~')) {
          ++i;
        }
        continue;
      }
      out.push_back(text[i]);
    }
    return out;
  }

  bool scan_has_problems(const ScanStats& stats, const std::vector<ScanIssue>& issues) {
    return !issues.empty() ||
           stats.errors > 0 ||
           stats.commits_missing > 0 ||
           stats.trees_missing > 0 ||
           stats.blobs_missing > 0;
  }

  void add_summary_scan_issues_if_needed(const ScanStats& stats, std::vector<ScanIssue>& issues) {
    auto has_type = [&](const std::string& type) {
      return std::any_of(issues.begin(), issues.end(), [&](const ScanIssue& issue) {
        return issue.type == type;
      });
    };

    if (stats.commits_missing > 0 && !has_type("missing_commit")) {
      issues.push_back(ScanIssue{
          "HEAD",
          "missing_commit",
          std::to_string(stats.commits_missing) + " commit object(s) are missing from remote storage",
      });
    }
    if (stats.trees_missing > 0 && !has_type("missing_tree")) {
      issues.push_back(ScanIssue{
          "/",
          "missing_tree",
          std::to_string(stats.trees_missing) + " tree object(s) are missing from remote storage",
      });
    }
    if (stats.blobs_missing > 0 && !has_type("missing_blob")) {
      issues.push_back(ScanIssue{
          "/",
          "missing_blob",
          std::to_string(stats.blobs_missing) + " blob object(s) are missing from remote storage",
      });
    }
    auto is_error_issue = [](const ScanIssue& issue) {
      return issue.type == "scan_error" ||
             issue.type == "head_error" ||
             issue.type == "commit_error" ||
             issue.type == "tree_error" ||
             issue.type == "blob_error" ||
             issue.type == "hash_mismatch";
    };
    size_t detailed_errors = static_cast<size_t>(
        std::count_if(issues.begin(), issues.end(), is_error_issue));
    if (stats.errors > detailed_errors && !has_type("scan_error")) {
      issues.push_back(ScanIssue{
          "/",
          "scan_error",
          std::to_string(stats.errors) + " scan error(s) were reported without item-level details",
      });
    }
  }

  void prepare_scan_issues_for_display(VaultEngine& engine,
                                       const std::string& vault_name,
                                       const ScanStats& stats,
                                       std::vector<ScanIssue>& issues) {
    try {
      if (is_same_named_wrapper(engine.list_directory(""), vault_name)) {
        strip_wrapper_from_scan_issues(issues, vault_name);
      }
    } catch (...) {
      // Keep the original scan result if the root cannot be re-read for display cleanup.
    }
    add_summary_scan_issues_if_needed(stats, issues);
  }

  std::string next_scan_job_id() {
    uint64_t count = g_scan_job_counter.fetch_add(1) + 1;
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return std::to_string(now) + "-" + std::to_string(count);
  }

  json scan_progress_to_json(size_t processed, size_t total) {
    total = std::max<size_t>(total, 1);
    double percent = (static_cast<double>(std::min(processed, total)) / static_cast<double>(total)) * 100.0;
    return json{
        {"processed", processed},
        {"total", total},
        {"percent", percent},
    };
  }

  json scan_job_to_json(const ScanJob& job) {
    json out = ok_json({
        {"jobId", job.id},
        {"vault", job.vault},
        {"mode", job.mode},
        {"status", job.status},
        {"done", job.done},
        {"progress", scan_progress_to_json(job.processed, job.total)},
        {"stats", scan_stats_to_json(job.stats)},
        {"issues", scan_issues_to_json(job.issues)},
        {"hasProblems", scan_has_problems(job.stats, job.issues) || !job.error.empty()},
    });
    if (job.done) {
      out["output"] = clean_terminal_output(job.output);
    }
    if (!job.error.empty()) {
      out["error"] = job.error;
    }
    return out;
  }

  void update_scan_job(const std::string& id, const std::function<void(ScanJob&)>& update) {
    std::lock_guard<std::mutex> lock(g_scan_jobs_mutex);
    auto it = g_scan_jobs.find(id);
    if (it != g_scan_jobs.end()) {
      update(it->second);
    }
  }

  ScanJob scan_job_snapshot(const std::string& id) {
    std::lock_guard<std::mutex> lock(g_scan_jobs_mutex);
    auto it = g_scan_jobs.find(id);
    if (it == g_scan_jobs.end()) {
      throw WebError(404, "scan job not found");
    }
    return it->second;
  }

  std::string scan_job_path_param(const httplib::Request& req) {
    auto it = req.path_params.find("id");
    if (it == req.path_params.end() || it->second.empty()) {
      throw WebError(400, "scan job id is required");
    }
    return it->second;
  }

  void handle_status(const httplib::Request&, httplib::Response& res) {
    send_json(res, ok_json({
                       {"loggedIn", is_logged_in()},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_login(const httplib::Request&, httplib::Response& res) {
    if (is_logged_in()) {
      send_json(res, ok_json({
                         {"message", "Already logged in"},
                         {"loggedIn", true},
                         {"vaults", list_local_vaults()},
                     }));
      return;
    }

    DropboxLoginHandler login(kAppKey);
    std::string refresh_token = login.getRefreshToken();
    save_refresh_token(refresh_token);
    send_json(res, ok_json({
                       {"message", "Login finished"},
                       {"loggedIn", true},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_logout(const httplib::Request&, httplib::Response& res) {
    remove_refresh_token();
    clear_unlocked_passwords();
    size_t cleared_trees = clear_all_tree_caches();
    send_json(res, ok_json({
                       {"message", "Logged out"},
                       {"loggedIn", false},
                       {"clearedTrees", cleared_trees},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_create_vault(const httplib::Request& req, httplib::Response& res) {
    const std::string progress_id = upload_progress_id(req);
    begin_upload_progress(progress_id, 2, 3, "서버 업로드 파일 정리 중...");

    try {
      if (!req.is_multipart_form_data()) {
        throw WebError(400, "multipart form data is required");
      }
      std::string vault_name = normalize_vault_name(form_field(req, "vault_name"));
      std::string password = form_field(req, "password");
      if (password.empty()) {
        throw WebError(400, "password is required");
      }

      fs::path upload_root = unique_upload_dir();
      TempDirGuard upload_guard{upload_root};
      update_upload_progress(progress_id, 2, 3, 3.0, "서버 업로드 파일 정리 중...");
      auto [uploaded_files, uploaded_bytes] = save_uploaded_folder(req, upload_root);

      fs::path local_vault_dir = metadata_root() / vault_name;
      if (fs::exists(local_vault_dir)) {
        std::error_code ec;
        fs::remove_all(local_vault_dir, ec);
        if (ec) {
          throw WebError(500, "failed to replace existing local vault metadata");
        }
      }

      update_upload_progress(progress_id, 2, 3, 8.0, "Dropbox Vault 준비 중...");
      ObjectStore store;
      store.init(access_token(), vault_name);
      update_upload_progress(progress_id, 2, 3, 12.0, "암호화 키 준비 중...");
      VaultEngine engine(store, password);
      fs::path plain_dir = initial_plain_dir_for_vault(upload_root, vault_name);
      auto progress = [progress_id](const OperationProgress& op) {
        update_upload_progress(progress_id,
                               2,
                               3,
                               std::max(12.0, op.percent),
                               operation_label(op),
                               op.path.string());
      };
      auto commit = uploaded_files == 0 ? engine.init_vault() : engine.lock_vault(plain_dir, progress);
      update_upload_progress(progress_id, 3, 3, 15.0, "메타데이터 캐시 준비 중...");
      size_t cached_trees = engine.cache_tree_objects();
      update_upload_progress(progress_id, 3, 3, 85.0, "Vault 목록 갱신 중...");
      set_unlocked_password(vault_name, password);
      finish_upload_progress(progress_id);

      send_json(res, ok_json({
                         {"message", "Vault created"},
                         {"vault", vault_name},
                         {"commit", to_hex(commit)},
                         {"cachedTrees", cached_trees},
                         {"uploadedFiles", uploaded_files},
                         {"uploadedBytes", uploaded_bytes},
                         {"vaults", list_local_vaults()},
                     }));
    } catch (const std::exception& ex) {
      finish_upload_progress(progress_id, ex.what());
      throw;
    }
  }

  void handle_unlock_vault(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    json body = parse_json_body(req);
    std::string password = body.value("password", "");
    if (password.empty()) {
      throw WebError(400, "password is required");
    }

    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);
    size_t cached_trees = engine.cache_tree_objects();
    Tree root = display_root_tree(engine, vault_name);
    set_unlocked_password(vault_name, password);

    send_json(res, ok_json({
                       {"message", "Vault unlocked"},
                       {"vault", vault_name},
                       {"path", ""},
                       {"cachedTrees", cached_trees},
                       {"entries", tree_to_entries_json(root)},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_lock_vault(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    clear_unlocked_password(vault_name);
    size_t cleared_trees = clear_tree_cache(vault_name);
    send_json(res, ok_json({
                       {"message", "Vault locked"},
                       {"vault", vault_name},
                       {"clearedTrees", cleared_trees},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_destroy_vault(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    json body = parse_json_body(req);
    std::string confirmation = normalize_vault_name(body.value("confirm", ""));
    if (confirmation != vault_name) {
      throw WebError(400, "vault name confirmation does not match");
    }

    ObjectStore store;
    bool remote_deleted = store.destroy(access_token(), vault_name);
    bool local_deleted = store.remove_local_metadata();
    clear_unlocked_password(vault_name);

    send_json(res, ok_json({
                       {"message", "Vault destroyed"},
                       {"vault", vault_name},
                       {"remoteDeleted", remote_deleted},
                       {"localDeleted", local_deleted},
                       {"vaults", list_local_vaults()},
                   }));
  }

  void handle_scan_vault(const httplib::Request& req, httplib::Response& res, bool deep) {
    std::string vault_name = vault_path_param(req);
    std::string password = unlocked_password(vault_name);

    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);

    std::ostringstream output;
    std::vector<ScanIssue> issues;
    ScanStats stats = deep ? engine.deep_scan(output, &issues) : engine.quick_scan(output, &issues);
    prepare_scan_issues_for_display(engine, vault_name, stats, issues);
    send_json(res, ok_json({
                       {"message", deep ? "Deep scan finished" : "Quick scan finished"},
                       {"vault", vault_name},
                       {"mode", deep ? "deep" : "quick"},
                       {"stats", scan_stats_to_json(stats)},
                       {"issues", scan_issues_to_json(issues)},
                       {"hasProblems", scan_has_problems(stats, issues)},
                       {"output", clean_terminal_output(output.str())},
                   }));
  }

  void run_scan_job(std::string job_id,
                    std::string vault_name,
                    std::string password,
                    bool deep) {
    update_scan_job(job_id, [](ScanJob& job) {
      job.status = "running";
      job.processed = 0;
      job.total = 1;
    });

    try {
      ObjectStore store;
      store.fetch(access_token(), vault_name);
      VaultEngine engine(store, password);

      std::ostringstream output;
      std::vector<ScanIssue> issues;
      auto progress = [job_id](size_t processed, size_t total) {
        update_scan_job(job_id, [processed, total](ScanJob& job) {
          job.processed = processed;
          job.total = std::max<size_t>(total, 1);
        });
      };

      ScanStats stats = deep ? engine.deep_scan(output, &issues, progress)
                             : engine.quick_scan(output, &issues, progress);
      prepare_scan_issues_for_display(engine, vault_name, stats, issues);
      const bool has_problems = scan_has_problems(stats, issues);

      update_scan_job(job_id, [&](ScanJob& job) {
        job.status = has_problems ? "warning" : "finished";
        job.done = true;
        job.stats = stats;
        job.issues = std::move(issues);
        job.output = output.str();
        job.processed = std::max<size_t>(job.total, 1);
        job.total = std::max<size_t>(job.total, 1);
      });
    } catch (const std::exception& ex) {
      update_scan_job(job_id, [&](ScanJob& job) {
        job.status = "failed";
        job.done = true;
        job.error = ex.what();
        job.stats.errors = std::max<size_t>(job.stats.errors, 1);
        job.issues.push_back(ScanIssue{"/", "scan_error", ex.what()});
        job.processed = std::max<size_t>(job.total, 1);
        job.total = std::max<size_t>(job.total, 1);
      });
    }
  }

  void handle_start_scan_vault(const httplib::Request& req, httplib::Response& res, bool deep) {
    std::string vault_name = vault_path_param(req);
    std::string password = unlocked_password(vault_name);
    if (!is_logged_in()) {
      throw WebError(401, "Dropbox login is required");
    }

    std::string job_id = next_scan_job_id();
    ScanJob job;
    job.id = job_id;
    job.vault = vault_name;
    job.mode = deep ? "deep" : "quick";

    {
      std::lock_guard<std::mutex> lock(g_scan_jobs_mutex);
      g_scan_jobs.emplace(job_id, job);
    }

    std::thread(run_scan_job, job_id, vault_name, password, deep).detach();
    send_json(res, scan_job_to_json(scan_job_snapshot(job_id)), 202);
  }

  void handle_get_scan_job(const httplib::Request& req, httplib::Response& res) {
    send_json(res, scan_job_to_json(scan_job_snapshot(scan_job_path_param(req))));
  }

  void handle_get_upload_progress(const httplib::Request& req, httplib::Response& res) {
    send_json(res, upload_progress_to_json(upload_progress_snapshot(progress_job_path_param(req))));
  }

  json mutation_response(const std::string& vault_name,
                         const std::string& current_path,
                         const std::array<uint8_t, 32>& commit,
                         size_t cached_trees) {
    Tree tree = load_directory(vault_name, current_path);
    return ok_json({
        {"vault", vault_name},
        {"path", current_path},
        {"commit", to_hex(commit)},
        {"cachedTrees", cached_trees},
        {"entries", tree_to_entries_json(tree)},
        {"vaults", list_local_vaults()},
    });
  }

  std::string json_path_field(const json& body, const std::string& key, bool allow_empty = false) {
    if (!body.contains(key) || !body.at(key).is_string()) {
      throw WebError(400, key + " is required");
    }
    return normalize_vault_relative_path(body.at(key).get<std::string>(), allow_empty);
  }

  void handle_add_file(const httplib::Request& req, httplib::Response& res) {
    const std::string progress_id = upload_progress_id(req);
    begin_upload_progress(progress_id, 2, 3, "서버 업로드 파일 정리 중...");
    try {
      std::string vault_name = vault_path_param(req);
      std::string password = unlocked_password(vault_name);
      if (!req.is_multipart_form_data()) {
        throw WebError(400, "multipart form data is required");
      }

      std::string display_path = normalize_vault_relative_path(form_field(req, "path"), false);
      std::string current_path = normalize_vault_relative_path(form_field(req, "current_path"), true);

      fs::path upload_root = unique_upload_dir();
      TempDirGuard upload_guard{upload_root};
      update_upload_progress(progress_id, 2, 3, 3.0, "서버 업로드 파일 정리 중...");
      auto [local_file, uploaded_bytes] = save_uploaded_file(req, upload_root);

      update_upload_progress(progress_id, 2, 3, 8.0, "Dropbox Vault 확인 중...");
      ObjectStore store;
      store.fetch(access_token(), vault_name);
      update_upload_progress(progress_id, 2, 3, 12.0, "암호화 키 준비 중...");
      VaultEngine engine(store, password);
      std::string storage_path = display_path_to_storage_path(engine, vault_name, display_path);
      auto progress = [progress_id](const OperationProgress& op) {
        update_upload_progress(progress_id,
                               2,
                               3,
                               std::max(12.0, op.percent),
                               operation_label(op),
                               op.path.string());
      };
      auto commit = engine.add(local_file, storage_path, progress);
      update_upload_progress(progress_id, 3, 3, 15.0, "메타데이터 캐시 준비 중...");
      size_t cached_trees = engine.cache_tree_objects();

      json body = mutation_response(vault_name, current_path, commit, cached_trees);
      body["message"] = "File added";
      body["targetPath"] = display_path;
      body["uploadedBytes"] = uploaded_bytes;
      finish_upload_progress(progress_id);
      send_json(res, body);
    } catch (const std::exception& ex) {
      finish_upload_progress(progress_id, ex.what());
      throw;
    }
  }

  void handle_mkdir(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    std::string password = unlocked_password(vault_name);
    json request = parse_json_body(req);
    std::string display_path = json_path_field(request, "path");
    std::string current_path = normalize_vault_relative_path(request.value<std::string>("currentPath", ""), true);

    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);
    std::string storage_path = display_path_to_storage_path(engine, vault_name, display_path);
    auto commit = engine.mkdir(storage_path);
    size_t cached_trees = engine.cache_tree_objects();

    json body = mutation_response(vault_name, current_path, commit, cached_trees);
    body["message"] = "Directory created";
    body["targetPath"] = display_path;
    send_json(res, body);
  }

  void handle_remove_file(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    std::string password = unlocked_password(vault_name);
    json request = parse_json_body(req);
    std::string display_path = json_path_field(request, "path");
    std::string current_path =
        normalize_vault_relative_path(request.value<std::string>("currentPath", parent_vault_path(display_path)), true);

    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);
    std::string storage_path = display_path_to_storage_path(engine, vault_name, display_path);
    auto commit = engine.remove(storage_path);
    size_t cached_trees = engine.cache_tree_objects();

    json body = mutation_response(vault_name, current_path, commit, cached_trees);
    body["message"] = "File removed";
    body["targetPath"] = display_path;
    send_json(res, body);
  }

  void handle_rmdir(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    std::string password = unlocked_password(vault_name);
    json request = parse_json_body(req);
    std::string display_path = json_path_field(request, "path");
    std::string current_path =
        normalize_vault_relative_path(request.value<std::string>("currentPath", parent_vault_path(display_path)), true);
    bool recursive = request.value("recursive", false);

    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);
    std::string storage_path = display_path_to_storage_path(engine, vault_name, display_path);
    auto commit = engine.rmdir(storage_path, recursive);
    size_t cached_trees = engine.cache_tree_objects();

    json body = mutation_response(vault_name, current_path, commit, cached_trees);
    body["message"] = "Directory removed";
    body["targetPath"] = display_path;
    body["recursive"] = recursive;
    send_json(res, body);
  }

  void handle_list_entries(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    std::string path = query_path(req);
    Tree tree = load_directory(vault_name, path);
    send_json(res, ok_json({
                       {"vault", vault_name},
                       {"path", path},
                       {"entries", tree_to_entries_json(tree)},
                   }));
  }

  void handle_read_file(const httplib::Request& req, httplib::Response& res) {
    std::string vault_name = vault_path_param(req);
    std::string path = query_path(req);
    if (path.empty()) {
      throw WebError(400, "file path is required");
    }

    std::string password = unlocked_password(vault_name);
    ObjectStore store;
    store.fetch(access_token(), vault_name);
    VaultEngine engine(store, password);
    std::string storage_path = display_path_to_storage_path(engine, vault_name, path);
    ByteVec data = engine.read_file_from_vault(storage_path);

    std::string body(data.begin(), data.end());
    res.status = 200;
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-GitVault-File-Path", path);
    res.set_header("X-GitVault-File-Size", std::to_string(data.size()));
    res.set_content(body.data(), body.size(), preview_content_type(path));
  }

  void configure_routes(httplib::Server& server) {
    server.Get("/api/status", guarded(handle_status));
    server.Post("/api/login", guarded(handle_login));
    server.Post("/api/logout", guarded(handle_logout));
    server.Post("/api/vaults", guarded(handle_create_vault));
    server.Post("/api/vaults/:name/unlock", guarded(handle_unlock_vault));
    server.Post("/api/vaults/:name/lock", guarded(handle_lock_vault));
    server.Post("/api/vaults/:name/destroy", guarded(handle_destroy_vault));
    server.Post("/api/vaults/:name/add", guarded(handle_add_file));
    server.Post("/api/vaults/:name/mkdir", guarded(handle_mkdir));
    server.Post("/api/vaults/:name/remove", guarded(handle_remove_file));
    server.Post("/api/vaults/:name/rmdir", guarded(handle_rmdir));
    server.Post("/api/vaults/:name/quick-scan/start", guarded([](const httplib::Request& req,
                                                                 httplib::Response& res) {
      handle_start_scan_vault(req, res, false);
    }));
    server.Post("/api/vaults/:name/deep-scan/start", guarded([](const httplib::Request& req,
                                                                httplib::Response& res) {
      handle_start_scan_vault(req, res, true);
    }));
    server.Post("/api/vaults/:name/quick-scan", guarded([](const httplib::Request& req,
                                                           httplib::Response& res) {
      handle_scan_vault(req, res, false);
    }));
    server.Post("/api/vaults/:name/deep-scan", guarded([](const httplib::Request& req,
                                                          httplib::Response& res) {
      handle_scan_vault(req, res, true);
    }));
    server.Get("/api/progress/:id", guarded(handle_get_upload_progress));
    server.Get("/api/scan-jobs/:id", guarded(handle_get_scan_job));
    server.Get("/api/vaults/:name/entries", guarded(handle_list_entries));
    server.Get("/api/vaults/:name/file", guarded(handle_read_file));
  }
}

int run_web_server(int port) {
  int first_port = port > 0 ? port : kDefaultPort;
  fs::path web_root = fs::current_path() / "web";
  if (!fs::exists(web_root / "index.html")) {
    std::cerr << "web assets not found at " << web_root.string() << "\n";
    return 1;
  }

  for (int offset = 0; offset < kPortAttempts; ++offset) {
    int candidate = first_port + offset;
    httplib::Server server;
    server.set_payload_max_length(512ull * 1024ull * 1024ull);
    configure_routes(server);

    if (!server.set_mount_point("/", web_root.string())) {
      std::cerr << "failed to mount web assets at " << web_root.string() << "\n";
      return 1;
    }

    if (!server.bind_to_port("127.0.0.1", candidate)) {
      std::cout << "Port " << candidate << " is unavailable, trying next port.\n";
      continue;
    }

    std::cout << "GitVault web UI: http://127.0.0.1:" << candidate << "\n";
    std::cout << "Press Ctrl+C to stop.\n";
    if (server.listen_after_bind()) {
      return 0;
    }
    return 1;
  }

  std::cerr << "failed to start GitVault web UI\n";
  return 1;
}
