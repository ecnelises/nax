module;

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <expected>
#include <filesystem>
#include <format>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

export module nax.archive;

import nax.core;
import nax.platform;
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.ui;

namespace nax {

namespace fs = std::filesystem;

class BoundedThreadPool {
 public:
  explicit BoundedThreadPool(std::size_t num_threads, std::size_t max_queued = 0)
      : max_queued_(max_queued == 0 ? std::max<std::size_t>(2, num_threads * 2) : max_queued) {
    const std::size_t n = std::max<std::size_t>(1, num_threads);
    workers_.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      workers_.emplace_back([this](std::stop_token) { worker_loop(); });
    }
  }

  ~BoundedThreadPool() { shutdown(); }

  BoundedThreadPool(const BoundedThreadPool&) = delete;
  BoundedThreadPool& operator=(const BoundedThreadPool&) = delete;

  template <typename Fn>
  void submit(Fn&& fn) {
    std::unique_lock lk(mu_);
    cv_space_.wait(lk, [this] {
      return stopping_ || active_ + queue_.size() < max_queued_;
    });
    if (stopping_) return;
    queue_.emplace_back(std::forward<Fn>(fn));
    cv_work_.notify_one();
  }

  // Only the producer waits on these futures, never another pool worker.
  template <typename T, typename Fn>
  std::future<Result<T>> schedule(Fn&& fn) {
    auto task = std::make_shared<std::packaged_task<Result<T>()>>(std::forward<Fn>(fn));
    auto result = task->get_future();
    submit([task]() -> Result<void> {
      (*task)();
      return {};
    });
    return result;
  }

  template <typename T>
  Result<T> receive(std::future<Result<T>>& result) {
    // On cancellation workers drop the task, making the future ready with a
    // broken promise. Return the original pool error instead.
    result.wait();
    if (has_error()) return std::unexpected(*take_error());
    return result.get();
  }

  void wait_all() {
    std::unique_lock lk(mu_);
    cv_done_.wait(lk, [this] { return queue_.empty() && active_ == 0; });
  }

  void shutdown() {
    {
      std::lock_guard lk(mu_);
      if (stopping_) return;
      stopping_ = true;
    }
    cv_work_.notify_all();
    cv_space_.notify_all();
    workers_.clear();
  }

  void record_error(Error err) {
    std::lock_guard lk(err_mu_);
    if (!first_error_) {
      first_error_ = std::move(err);
    }
  }

  [[nodiscard]] bool has_error() const {
    std::lock_guard lk(err_mu_);
    return first_error_.has_value();
  }

  [[nodiscard]] std::optional<Error> take_error() {
    std::lock_guard lk(err_mu_);
    return std::move(first_error_);
  }

 private:
  void worker_loop() {
    while (true) {
      std::function<Result<void>()> task;
      {
        std::unique_lock lk(mu_);
        cv_work_.wait(lk, [this] { return stopping_ || !queue_.empty(); });
        if (stopping_ && queue_.empty()) return;
        task = std::move(queue_.front());
        queue_.pop_front();
        ++active_;
      }

      if (!has_error()) {
        auto res = task();
        if (!res) {
          record_error(res.error());
        }
      }

      {
        std::lock_guard lk(mu_);
        --active_;
        if (queue_.empty() && active_ == 0) {
          cv_done_.notify_all();
        }
      }
      cv_space_.notify_one();
    }
  }

  std::size_t max_queued_;
  std::mutex mu_;
  std::condition_variable cv_work_;
  std::condition_variable cv_space_;
  std::condition_variable cv_done_;
  std::deque<std::function<Result<void>()>> queue_;
  std::size_t active_ = 0;
  bool stopping_ = false;
  mutable std::mutex err_mu_;
  std::optional<Error> first_error_;
  std::vector<std::jthread> workers_;
};

export struct OperationPlan {
  struct Item {
    std::string path;
    std::string action;
    std::string target;
  };
  std::vector<Item> items;
  std::uint64_t bytes = 0;
  bool output_exists = false;
};

export struct CreateOptions {
  OperationPlan* preview = nullptr;
  PathOptions path_opts;
  bool overwrite = false;
  bool smart_group = true;
  bool deduplicate = true;
  bool capture_xattrs = true;
  std::int16_t level_override = -1;       // -1 = per-group defaults, 0 = store all, 1..22 = zstd level
  std::uint32_t page_size_override = 0;   // 0 = per-group defaults
  bool encrypt = false;
  bool encrypt_index = true;
  std::optional<std::string> password;
  KdfParams kdf_params{};
  std::size_t threads = 0;                // 0 = hardware_concurrency
  bool quiet = false;
  bool allow_prompt = true;
};

export struct ExtractOptions {
  OperationPlan* preview = nullptr;
  bool no_clobber = false;
  fs::path dest_dir = ".";
  bool smart_dir = true;
  bool allow_absolute = false;
  bool preserve_privileged_perms = false;
  bool restore_xattrs = true;
  bool cow_dedup_clone = true;
  std::optional<std::string> password;
  std::vector<std::string> filters;
  std::size_t threads = 0;
  bool quiet = false;
  bool allow_prompt = true;
};

export inline Result<void> check_destination(const ExtractOptions& opts, const ArchiveEntry& entry,
                                             const fs::path& target) {
  if (!opts.preview && !opts.no_clobber) return {};
  std::error_code ec;
  auto status = fs::symlink_status(target, ec);
  if (ec && ec != std::errc::no_such_file_or_directory)
    return fail(ErrorCode::IoError, std::format("{}: {}", target.string(), ec.message()));
  const bool exists = fs::exists(status);
  const bool merge = exists && entry.kind == EntryKind::Directory && fs::is_directory(status);
  if (exists && !merge && (entry.kind == EntryKind::Directory || fs::is_directory(status)))
    return fail(ErrorCode::InvalidArgument, std::format("Conflicting directory: {}", target.string()));
  if (exists && !merge && opts.no_clobber)
    return fail(ErrorCode::IoError, std::format("Destination already exists: {}", target.string()));
  if (opts.preview) {
    opts.preview->items.push_back({entry.path, merge ? "merge" : exists ? "replace" : "create", target.string()});
    if (entry.kind == EntryKind::Regular) opts.preview->bytes += entry.raw_size;
  }
  return {};
}

export struct ListOptions {
  enum class View { Compact, Long, Tree, Json, JsonLines };
  View view = View::Compact;
  std::optional<std::string> password;
  std::vector<std::string> filters;
  bool allow_prompt = true;
};

export struct ArchiveInfoSummary {
  std::uint16_t version_major = 1;
  std::uint16_t version_minor = 0;
  std::array<std::byte, 16> archive_uuid{};
  bool encrypted_data = false;
  bool encrypted_index = false;
  KdfAlg kdf_alg = KdfAlg::None;
  std::uint32_t kdf_mem_kib = 0;
  std::uint32_t kdf_iterations = 0;
  std::uint32_t kdf_lanes = 0;
  std::uint64_t file_size = 0;
  std::uint64_t dead_bytes = 0;
  std::size_t regular_count = 0;
  std::size_t dir_count = 0;
  std::size_t symlink_count = 0;
  std::size_t hardlink_count = 0;
  std::uint64_t logical_raw_bytes = 0;
  std::uint64_t dedup_saved_bytes = 0;
  std::uint64_t total_page_raw_bytes = 0;
  std::uint64_t total_page_stored_bytes = 0;
  struct GroupStat {
    GroupRecord group;
    std::size_t page_count = 0;
    std::uint64_t raw_bytes = 0;
    std::uint64_t stored_bytes = 0;
  };
  std::vector<GroupStat> group_stats;
};

export struct VerifyReport {
  std::size_t pages_verified = 0;
  std::size_t entries_verified = 0;
  std::uint64_t bytes_verified = 0;
};

export struct OpenArchiveHandle {
  RandomAccessFile file;
  FileMapping mapping;
  std::uint64_t file_size = 0;
  FileHeader header;
  FileFooter footer;
  ArchiveIndex index;
  std::optional<Key256> master_key;
};

export [[nodiscard]] inline bool is_nax_archive_file(const fs::path& path) {
  auto f = RandomAccessFile::open(path, FileOpenMode::ReadOnly);
  if (!f) return false;
  auto sz = f->size();
  if (!sz || *sz < FILE_HEADER_SIZE + FILE_FOOTER_SIZE) return false;
  std::array<std::byte, 4> magic{};
  if (!f->read_at(0, magic)) return false;
  return std::equal(HEADER_MAGIC.begin(), HEADER_MAGIC.end(), magic.begin());
}

inline Result<Key256> resolve_unlock_key(
    const FileHeader& header,
    const std::optional<std::string>& password,
    std::string_view prompt,
    bool allow_prompt = true) {
  std::string pw;
  if (password.has_value()) {
    pw = *password;
  } else if (!allow_prompt) {
    if (const char* env_pw = std::getenv("NAX_PASSWORD"); env_pw != nullptr && env_pw[0] != '\0') {
      pw = env_pw;
    } else {
      return fail(ErrorCode::PasswordRequired,
                  "Password required (prompting disabled; pass --password or NAX_PASSWORD)");
    }
  } else {
    auto p = prompt_password(prompt, false);
    if (!p) return std::unexpected(p.error());
    pw = std::move(*p);
  }
  return unwrap_master_key(pw, header.kdf, header.wrap_nonce, header.wrapped_master_key, header.wrap_tag);
}

inline Result<FileFooter> encode_and_write_index_and_footer(
    const RandomAccessFile& out_file,
    std::uint64_t index_offset,
    const FileHeader& header,
    const ArchiveIndex& index,
    const std::optional<Key256>& master_key) {
  auto raw_idx = index.serialize();
  const auto index_size = raw_idx.size();
  auto comp = compress_page_payload(CodecId::Zstd, 3, std::move(raw_idx));
  if (!comp) return std::unexpected(comp.error());

  std::vector<std::byte> framed;
  framed.reserve(1 + comp->second.size());
  framed.push_back(static_cast<std::byte>(comp->first));
  framed.insert(framed.end(), comp->second.begin(), comp->second.end());

  FileFooter footer;
  footer.index_offset = index_offset;
  footer.index_raw_size = index_size;

  std::vector<std::byte> stored = std::move(framed);
  if (header.has_encrypted_index()) {
    if (!master_key) return fail(ErrorCode::CryptoError, "Missing master key for index encryption");
    if (auto r = random_bytes(footer.index_nonce); !r) return std::unexpected(r.error());
    const auto aad = build_index_aad(header.archive_uuid, footer.index_raw_size);
    auto enc = aead_encrypt(*master_key, footer.index_nonce, aad, stored);
    if (!enc) return std::unexpected(enc.error());
    stored = std::move(*enc);
  }

  footer.index_stored_size = stored.size();
  const auto sum = sha256(stored);
  std::memcpy(footer.index_checksum16.data(), sum.data(), 16);

  if (auto w = out_file.write_at(index_offset, stored); !w) return std::unexpected(w.error());
  const auto ftr_bytes = footer.serialize();
  if (auto w = out_file.write_at(index_offset + stored.size(), ftr_bytes); !w) {
    return std::unexpected(w.error());
  }
  return footer;
}

inline Result<ArchiveIndex> decode_framed_index(
    const FileHeader& hdr,
    const FileFooter& ftr,
    std::span<const std::byte> stored_idx,
    const std::optional<Key256>& mk) {
  std::vector<std::byte> framed(stored_idx.begin(), stored_idx.end());
  if (hdr.has_encrypted_index()) {
    if (!mk) return fail(ErrorCode::PasswordRequired, "Password required to decrypt archive index");
    const auto aad = build_index_aad(hdr.archive_uuid, ftr.index_raw_size);
    auto dec = aead_decrypt(*mk, ftr.index_nonce, aad, framed);
    if (!dec) return std::unexpected(dec.error());
    framed = std::move(*dec);
  }
  if (framed.empty()) {
    return fail(ErrorCode::FormatError, "Empty index payload");
  }
  const CodecId cid = static_cast<CodecId>(static_cast<std::uint8_t>(framed[0]));
  auto raw_idx = decompress_page_payload(
      cid, std::span<const std::byte>(framed.data() + 1, framed.size() - 1), ftr.index_raw_size);
  if (!raw_idx) return std::unexpected(raw_idx.error());
  return ArchiveIndex::deserialize(*raw_idx);
}

inline Result<void> validate_layout(const ArchiveIndex& index, const FileHeader& header,
                                    std::uint64_t index_offset) {
  std::unordered_map<std::uint32_t, const PageRecord*> pages;
  for (std::size_t i = 0; i < index.groups.size(); ++i) {
    const auto& group = index.groups[i];
    if (group.category > GroupCategory::Uniform || group.default_codec > CodecId::Zstd)
      return fail(ErrorCode::Unsupported, "Unsupported NAX group");
    if (group.target_page_size == 0) return fail(ErrorCode::FormatError, "Zero group page size");
    if (group.group_id != i) return fail(ErrorCode::FormatError, "Invalid group ID");
  }
  for (const auto& p : index.pages) {
    if (p.flags > 1 || p.codec > CodecId::Zstd)
      return fail(ErrorCode::Unsupported, "Unsupported NAX page flags or codec");
    if (!pages.emplace(p.page_id, &p).second || p.group_id >= index.groups.size() ||
        p.file_offset < FILE_HEADER_SIZE || p.file_offset > index_offset ||
        p.stored_size > index_offset - p.file_offset ||
        ((p.flags & 1U) != 0) != header.has_encrypted_data()) {
      return fail(ErrorCode::FormatError, std::format("Invalid page record {}", p.page_id));
    }
  }
  std::unordered_set<std::string_view> paths, regular, non_dirs;
  for (const auto& e : index.entries) {
    if (e.kind > EntryKind::Hardlink) return fail(ErrorCode::FormatError, "Unknown entry kind");
    if (!paths.insert(e.path).second) return fail(ErrorCode::FormatError, "Duplicate entry path");
    if (e.kind != EntryKind::Directory) non_dirs.insert(e.path);
    if (e.kind != EntryKind::Regular) continue;
    regular.insert(e.path);
    auto remaining = e.raw_size;
    for (const auto& ex : e.extents) {
      auto it = pages.find(ex.page_id);
      if (it == pages.end() || ex.offset_in_page > it->second->raw_size ||
          ex.length > it->second->raw_size - ex.offset_in_page || ex.length > remaining) {
        return fail(ErrorCode::FormatError, std::format("Invalid extent in '{}'", e.path));
      }
      remaining -= ex.length;
    }
    if (remaining) return fail(ErrorCode::FormatError, std::format("Incomplete entry '{}'", e.path));
  }
  for (const auto& e : index.entries) {
    for (auto pos = e.path.find('/'); pos != std::string::npos; pos = e.path.find('/', pos + 1)) {
      if (non_dirs.contains(std::string_view(e.path).substr(0, pos)))
        return fail(ErrorCode::FormatError, std::format("Non-directory parent of '{}'", e.path));
    }
    if (e.kind == EntryKind::Hardlink && !regular.contains(e.link_target))
      return fail(ErrorCode::FormatError, std::format("Missing hardlink target for '{}'", e.path));
  }
  return {};
}

inline Result<OpenArchiveHandle> open_archive_impl(
    const fs::path& path,
    const std::optional<std::string>& password,
    bool need_data_key, bool allow_prompt, std::optional<Key256> mk) {
  auto rf = RandomAccessFile::open(path, FileOpenMode::ReadOnly);
  if (!rf) return std::unexpected(rf.error());
  auto fsz = rf->size();
  if (!fsz) return std::unexpected(fsz.error());
  if (*fsz < FILE_HEADER_SIZE + FILE_FOOTER_SIZE) {
    return fail(ErrorCode::FormatError, "File is smaller than minimum NAX archive size");
  }

  std::array<std::byte, FILE_HEADER_SIZE> hdr_buf{};
  if (auto r = rf->read_at(0, hdr_buf); !r) return std::unexpected(r.error());
  auto hdr = FileHeader::deserialize(hdr_buf);
  if (!hdr) return std::unexpected(hdr.error());

  std::array<std::byte, FILE_FOOTER_SIZE> ftr_buf{};
  if (auto r = rf->read_at(*fsz - FILE_FOOTER_SIZE, ftr_buf); !r) return std::unexpected(r.error());
  auto ftr = FileFooter::deserialize(ftr_buf);
  if (!ftr) return std::unexpected(ftr.error());

  if (ftr->index_offset < FILE_HEADER_SIZE ||
      ftr->index_offset > *fsz - FILE_FOOTER_SIZE ||
      ftr->index_stored_size != *fsz - FILE_FOOTER_SIZE - ftr->index_offset) {
    return fail(ErrorCode::FormatError, "Archive footer index bounds are invalid");
  }

  std::vector<std::byte> stored_idx(static_cast<std::size_t>(ftr->index_stored_size));
  if (!stored_idx.empty()) {
    if (auto r = rf->read_at(ftr->index_offset, stored_idx); !r) return std::unexpected(r.error());
  }
  const auto idx_sum = sha256(stored_idx);
  if (!std::equal(idx_sum.begin(), idx_sum.begin() + 16, ftr->index_checksum16.begin())) {
    return fail(ErrorCode::FormatError, "Archive index checksum mismatch");
  }

  if (!mk && (hdr->has_encrypted_index() || (need_data_key && hdr->has_encrypted_data()))) {
    auto key_res = resolve_unlock_key(*hdr, password, "Enter archive password: ", allow_prompt);
    if (!key_res) return std::unexpected(key_res.error());
    mk = *key_res;
  }

  auto idx = decode_framed_index(*hdr, *ftr, stored_idx, mk);
  if (!idx) return std::unexpected(idx.error());

  if (auto r = validate_layout(*idx, *hdr, ftr->index_offset); !r) return std::unexpected(r.error());
  return OpenArchiveHandle{
      .file = std::move(*rf),
      .mapping = {},
      .file_size = *fsz,
      .header = *hdr,
      .footer = *ftr,
      .index = std::move(*idx),
      .master_key = mk,
  };
}

export [[nodiscard]] inline Result<OpenArchiveHandle> open_nax_archive_v1(
    const fs::path& path, const std::optional<std::string>& password,
    bool need_data_key, bool allow_prompt = true) {
  return open_archive_impl(path, password, need_data_key, allow_prompt, std::nullopt);
}

// Reserve a unique directory on the destination filesystem for unpublished files.
struct StagingDirectory {
  fs::path path;
  Result<void> create(const fs::path& parent) {
    std::array<std::byte, 16> id{};
    if (auto r = random_bytes(id); !r) return r;
    auto candidate = parent / (".nax-" + to_hex(id));
    std::error_code ec;
    if (!fs::create_directory(candidate, ec))
      return fail(ErrorCode::IoError, std::format("Cannot create staging directory: {}", ec.message()));
    path = std::move(candidate);
#if !defined(_WIN32)
    fs::permissions(path, fs::perms::owner_all, ec);
    if (ec) return fail(ErrorCode::IoError, "Cannot restrict staging directory permissions");
#endif
    return {};
  }
  ~StagingDirectory() {
    std::error_code ec;
    if (!path.empty()) fs::remove_all(path, ec);
  }
};

inline Result<ArchiveInfoSummary> check_pending_archive(const fs::path& path, const std::optional<Key256>& key,
                                          std::size_t threads);

struct CollectedItem {
  fs::path disk_path;
  std::string archive_path;
  NativeMetadata meta;
};

inline Result<std::vector<CollectedItem>> collect_inputs(
    std::span<const fs::path> inputs,
    const PathOptions& path_opts,
    const std::optional<fs::path>& skip_canonical_file,
    bool capture_xattrs, OperationPlan* preview = nullptr) {
  auto targets = resolve_input_targets(inputs, path_opts);
  if (!targets) return std::unexpected(targets.error());

  std::vector<CollectedItem> items;
  std::unordered_map<std::string, fs::path> seen_paths;
  auto record = [&](const fs::path& disk, const std::string& path, NativeMetadata meta) -> Result<void> {
    const fs::path root = "restore";
    auto output = validate_extract_path(path, root, path_opts.preserve_absolute);
    if (!output) return std::unexpected(output.error());
    if (meta.kind == EntryKind::Symlink) {
      auto r = validate_symlink_target(*output, meta.symlink_target, root, path_opts.preserve_absolute);
      if (!r) return r;
    }
    auto [it, fresh] = seen_paths.emplace(path, disk);
    if (!fresh && it->second != disk)
      return fail(ErrorCode::InvalidArgument, std::format("Multiple inputs map to '{}'", path));
    if (fresh) items.push_back(CollectedItem{disk, path, std::move(meta)});
    return {};
  };
  struct DevIno {
    std::uint64_t dev;
    std::uint64_t ino;
    bool operator==(const DevIno&) const = default;
  };
  struct DevInoHash {
    std::size_t operator()(const DevIno& k) const noexcept {
      return std::hash<std::uint64_t>{}(k.dev) ^ (std::hash<std::uint64_t>{}(k.ino) * 11400714819323198485ULL);
    }
  };
  std::unordered_map<DevIno, std::string, DevInoHash> hardlinks;

  auto should_skip_output = [&](const fs::path& p) -> bool {
    if (!skip_canonical_file) return false;
    std::error_code ec;
    fs::path cp = fs::weakly_canonical(p, ec);
    return !ec && cp == *skip_canonical_file;
  };

  auto visit_dir = [&](auto& self,
                       const fs::path& dir_disk,
                       const fs::path& anchor_dir,
                       IgnoreMatcher ignore_matcher,
                       bool emit_dir_itself, NativeMetadata directory) -> Result<void> {
    if (emit_dir_itself) {
      if (auto ap = format_archive_entry_path(
              dir_disk, anchor_dir, path_opts.strip_components, path_opts.preserve_absolute)) {
        if (path_opts.respect_gitignore && ignore_matcher.is_ignored(*ap, true)) {
          return {};
        }
        if (auto r = record(dir_disk, *ap, std::move(directory)); !r) return std::unexpected(r.error());
      }
    }

    if (path_opts.respect_gitignore) {
      std::string rel_dir;
      if (auto ap = format_archive_entry_path(
              dir_disk, anchor_dir, path_opts.strip_components, path_opts.preserve_absolute)) {
        rel_dir = *ap;
      }
      std::error_code ec;
      if (fs::exists(dir_disk / ".gitignore", ec)) {
        ignore_matcher.add_ignore_file(dir_disk / ".gitignore", rel_dir);
      }
      if (fs::exists(dir_disk / ".naxignore", ec)) {
        ignore_matcher.add_ignore_file(dir_disk / ".naxignore", rel_dir);
      }
    }

    auto children = list_directory(dir_disk);
    if (!children) return std::unexpected(children.error());
    std::sort(children->begin(), children->end(), [](const auto& a, const auto& b) {
      return a.path < b.path;
    });

    for (const auto& item : *children) {
      const auto& child = item.path;
      if (should_skip_output(child)) {
        if (preview) preview->items.push_back({child.string(), "skip-output", {}});
        continue;
      }
      auto meta = read_native_metadata(child, capture_xattrs, &item);
      if (!meta) return std::unexpected(meta.error());

      auto ap = format_archive_entry_path(
          child, anchor_dir, path_opts.strip_components, path_opts.preserve_absolute);
      if (meta->kind == EntryKind::Directory) {
        if (path_opts.respect_gitignore && ap && ignore_matcher.is_ignored(*ap, true)) {
          if (preview) preview->items.push_back({*ap, "ignore", {}});
          continue;
        }
        if (auto r = self(self, child, anchor_dir, ignore_matcher, true, std::move(*meta)); !r) {
          return std::unexpected(r.error());
        }
      } else {
        if (!ap) continue;
        if (path_opts.respect_gitignore && ignore_matcher.is_ignored(*ap, false)) {
          if (preview) preview->items.push_back({*ap, "ignore", {}});
          continue;
        }
        if (meta->kind == EntryKind::Regular && meta->nlink > 1 && meta->ino != 0) {
          DevIno key{meta->dev, meta->ino};
          if (auto it = hardlinks.find(key); it != hardlinks.end()) {
            meta->kind = EntryKind::Hardlink;
            meta->size = 0;
            meta->symlink_target = it->second;
          } else {
            hardlinks.emplace(key, *ap);
          }
        }
        if (auto r = record(child, *ap, std::move(*meta)); !r) return std::unexpected(r.error());
      }
    }
    return {};
  };

  for (const auto& tgt : *targets) {
    std::error_code ec;
    if (should_skip_output(tgt.disk_root) ||
        (skip_canonical_file && fs::equivalent(tgt.disk_root, *skip_canonical_file, ec)))
      return fail(ErrorCode::InvalidArgument, "Archive cannot be its own input");
    auto meta = read_native_metadata(tgt.disk_root, capture_xattrs);
    if (!meta) return std::unexpected(meta.error());
    IgnoreMatcher matcher;
    if (meta->kind == EntryKind::Directory) {
      if (auto r = visit_dir(visit_dir, tgt.disk_root, tgt.anchor_dir, std::move(matcher),
                             tgt.include_root_itself, std::move(*meta));
          !r) {
        return std::unexpected(r.error());
      }
    } else {
      auto ap = format_archive_entry_path(
          tgt.disk_root, tgt.anchor_dir, path_opts.strip_components, path_opts.preserve_absolute);
      if (!ap) continue;
      if (meta->kind == EntryKind::Regular && meta->nlink > 1 && meta->ino != 0) {
        DevIno key{meta->dev, meta->ino};
        if (auto it = hardlinks.find(key); it != hardlinks.end()) {
          meta->kind = EntryKind::Hardlink;
          meta->size = 0;
          meta->symlink_target = it->second;
        } else {
          hardlinks.emplace(key, *ap);
        }
      }
      if (auto r = record(tgt.disk_root, *ap, std::move(*meta)); !r) return std::unexpected(r.error());
    }
  }
  return items;
}

// Only earlier files can supply reusable extents. A size hit is a candidate,
// never proof of equality. Include solid-page files and existing archive entries.
struct DedupIndex {
  std::unordered_set<std::uint64_t> sizes;
  std::unordered_map<Sha256Digest, std::vector<ExtentRecord>, Sha256Hash> by_digest;

  void remember(std::uint64_t size, const Sha256Digest& digest,
                const std::vector<ExtentRecord>& extents) {
    sizes.insert(size);
    by_digest.try_emplace(digest, extents);
  }
};

class PagePipelineWriter {
 public:
  PagePipelineWriter(
      const RandomAccessFile& out_file,
      std::uint64_t initial_write_offset,
      std::array<std::byte, 16> archive_uuid,
      std::optional<Key256> master_key,
      bool encrypt_data,
      std::size_t threads,
      std::uint32_t next_page_id,
      std::vector<GroupRecord> initial_groups,
      std::vector<PageRecord> initial_pages,
      ProgressTracker* progress)
      : out_file_(out_file),
        write_cursor_(initial_write_offset),
        archive_uuid_(archive_uuid),
        master_key_(master_key),
        encrypt_data_(encrypt_data),
        next_page_id_(next_page_id),
        groups_(std::move(initial_groups)),
        pages_(std::move(initial_pages)),
        progress_(progress),
        pool_(threads == 0 ? std::max<std::size_t>(1, std::thread::hardware_concurrency()) : threads) {}

  std::uint32_t ensure_group(
      GroupCategory cat, std::int16_t level_override, std::uint32_t page_size_override) {
    if (auto it = group_by_cat_.find(cat); it != group_by_cat_.end()) {
      return it->second;
    }
    const auto gid = static_cast<std::uint32_t>(groups_.size());
    auto desired = make_default_group(gid, cat, level_override, page_size_override);
    for (const auto& g : groups_) {
      if (g.category == cat && g.default_codec == desired.default_codec &&
          g.codec_level == desired.codec_level && g.target_page_size == desired.target_page_size) {
        group_by_cat_.emplace(cat, g.group_id);
        return g.group_id;
      }
    }
    groups_.push_back(std::move(desired));
    group_by_cat_.emplace(cat, gid);
    return gid;
  }

  // Read and hash ahead on the existing worker pool. Only the producer
  // assigns page IDs and dedup winners, in input order.
  struct Prepared {
    std::vector<std::byte> bytes;
    Sha256Digest digest;
    GroupCategory category;
  };

  void prepare(std::span<const CollectedItem> remaining, const CreateOptions& opts) {
    if (opts.threads == 1) return;
    const auto limit = std::min<std::size_t>(512 * 1024,
        opts.page_size_override ? opts.page_size_override : 512 * 1024);
    for (auto& item : remaining.first(std::min<std::size_t>(remaining.size(), 16))) {
      if (item.meta.kind != EntryKind::Regular || !item.meta.size || item.meta.size > limit ||
          pending_.contains(&item)) continue;
      auto read = pool_.schedule<Prepared>(
          [path = item.disk_path, n = item.meta.size, smart = opts.smart_group && opts.level_override != 0]()
              -> Result<Prepared> {
        auto file = RandomAccessFile::open(path, FileOpenMode::ReadOnly);
        if (!file) return std::unexpected(file.error());
        auto size = file->size();
        if (!size) return std::unexpected(size.error());
        if (*size != n) return fail(ErrorCode::IoError, std::format("Input size changed: {}", path.string()));
        Prepared data;
        data.bytes.resize(n);
        if (auto r = file->read_at(0, data.bytes); !r) return std::unexpected(r.error());
        data.category = smart ? classify_file(path, std::span(data.bytes).first(std::min<std::size_t>(4096, n)))
                              : GroupCategory::Uniform;
        data.digest = sha256(data.bytes);
        return data;
      });
      pending_.emplace(&item, std::move(read));
    }
  }

  Result<std::vector<ExtentRecord>> add_single_page_file(
      std::uint32_t group_id, std::string_view archive_path, DedupIndex* dedup,
      const Sha256Digest& out_content_sha256, std::vector<std::byte> file_data) {
    const auto file_size = file_data.size();
    const auto target_psz = std::max<std::size_t>(4096, groups_.at(group_id).target_page_size);
    if (dedup) {
      if (auto it = dedup->by_digest.find(out_content_sha256); it != dedup->by_digest.end()) {
        if (progress_) progress_->advance(file_size, 1, archive_path);
        return it->second;
      }
    }
    auto& active = active_pages_[group_id];
    if (active.has_page && active.buf.size() + file_size > target_psz) {
      if (auto f = flush_active_page(group_id); !f) return std::unexpected(f.error());
    }
    if (!active.has_page) {
      active.page_id = next_page_id_++;
      active.has_page = true;
    }
    const auto offset = active.buf.size();
    if (!offset && file_size >= target_psz / 2) {
      active.buf = std::move(file_data);
    } else {
      active.buf.reserve(target_psz);
      active.buf.insert(active.buf.end(), file_data.begin(), file_data.end());
    }
    std::vector<ExtentRecord> exts{ExtentRecord{active.page_id, offset, file_size}};
    if (dedup) dedup->remember(file_size, out_content_sha256, exts);
    if (progress_) progress_->advance(file_size, 1, archive_path);
    return exts;
  }

  Result<std::vector<ExtentRecord>> add_regular_file(
      const CollectedItem& item, std::string_view archive_path,
      const NativeMetadata& source,
      const CreateOptions& opts,
      DedupIndex* dedup,
      Sha256Digest& out_content_sha256) {
    const auto& disk_path = item.disk_path;
    if (auto pending = pending_.extract(&item); pending) {
      auto data = pool_.receive(pending.mapped());
      if (!data) return std::unexpected(data.error());
      auto gid = ensure_group(data->category, opts.level_override, opts.page_size_override);
      out_content_sha256 = data->digest;
      return add_single_page_file(gid, archive_path, dedup, data->digest, std::move(data->bytes));
    }
    const auto file_size = source.size;
    const bool large = file_size >= 8 * 1024 * 1024;
    auto rf = RandomAccessFile::open(disk_path, FileOpenMode::ReadOnly,
                                     large ? ReadPattern::Sequential : ReadPattern::Normal);
    if (!rf) return std::unexpected(rf.error());
    auto size = rf->size();
    if (!size) return std::unexpected(size.error());
    if (*size != file_size)
      return fail(ErrorCode::IoError, std::format("Input size changed: {}", archive_path));
    if (large) rf->prefetch(0, 2 * 1024 * 1024);
    // Classify on the packing handle. Keep small files in one read.
    GroupCategory cat = GroupCategory::Uniform;
    std::vector<std::byte> file_data;
    if (opts.smart_group && opts.level_override != 0) {
      file_data.resize(file_size <= 64 * 1024 ? file_size : 4096);
      if (!file_data.empty()) {
        if (auto r = rf->read_at(0, file_data); !r) return std::unexpected(r.error());
      }
      cat = classify_file(disk_path, std::span(file_data).first(std::min<std::size_t>(4096, file_data.size())));
    }
    const auto group_id = ensure_group(cat, opts.level_override, opts.page_size_override);
    if (file_size == 0) {
      out_content_sha256 = sha256({});
      if (progress_) progress_->advance(0, 1, archive_path);
      return std::vector<ExtentRecord>{};
    }

    const GroupRecord& grp = groups_.at(group_id);
    const std::size_t target_psz = std::max<std::size_t>(4096, grp.target_page_size);

    // Files that fit in one page can be hashed and packed from the same buffer.
    if (file_size <= target_psz) {
      const auto prefix = file_data.size();
      if (prefix < file_size) {
        file_data.resize(static_cast<std::size_t>(file_size));
        if (auto r = rf->read_at(prefix, std::span(file_data).subspan(prefix)); !r)
          return std::unexpected(r.error());
      }
      out_content_sha256 = sha256(file_data);

      return add_single_page_file(group_id, archive_path, dedup, out_content_sha256, std::move(file_data));
    }

    auto check_source = [&]() -> Result<void> {
      auto after = read_native_metadata(disk_path, false);
      if (!after) return std::unexpected(after.error());
      if (after->kind != source.kind || after->size != file_size || after->mtime_ns != source.mtime_ns ||
          after->dev != source.dev || after->ino != source.ino)
        return fail(ErrorCode::IoError, std::format("Input changed while packing: {}", archive_path));
      return {};
    };

    // For the first file of each size, hash while submitting pages.
    const bool prehash = dedup && dedup->sizes.contains(file_size);
    if (prehash) {
      Sha256Hasher hasher;
      thread_local std::vector<std::byte> hbuf(1024 * 1024);
      std::uint64_t off = 0;
      while (off < file_size) {
        const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(hbuf.size(), file_size - off));
        if (auto r = rf->read_at(off, std::span<std::byte>(hbuf.data(), chunk)); !r) {
          return std::unexpected(r.error());
        }
        hasher.update(std::span<const std::byte>(hbuf.data(), chunk));
        off += chunk;
      }
      out_content_sha256 = hasher.finalize();
      if (auto it = dedup->by_digest.find(out_content_sha256); it != dedup->by_digest.end()) {
        if (auto r = check_source(); !r) return std::unexpected(r.error());
        if (progress_) progress_->advance(file_size, 1, archive_path);
        return it->second;
      }
    }

    // Flush any active partial page for this group so large file gets clean parallel full pages
    if (auto f = flush_active_page(group_id); !f) return std::unexpected(f.error());

    Sha256Hasher packed;
    std::vector<ExtentRecord> exts;
    std::uint64_t off = 0;
    while (off < file_size) {
      if (pool_.has_error()) {
        return std::unexpected(*pool_.take_error());
      }
      const std::size_t slice_sz = static_cast<std::size_t>(
          std::min<std::uint64_t>(target_psz, file_size - off));
      std::vector<std::byte> slice(slice_sz);
      if (auto r = rf->read_at(off, slice); !r) return std::unexpected(r.error());

      const std::uint32_t pid = next_page_id_++;
      exts.push_back(ExtentRecord{pid, 0, slice_sz});
      packed.update(slice);
      submit_page(pid, group_id, std::move(slice));
      off += slice_sz;
      if (progress_) progress_->advance(slice_sz, (off == file_size) ? 1 : 0, archive_path);
    }

    const auto digest = packed.finalize();
    if (auto r = check_source(); !r) return std::unexpected(r.error());
    if (prehash && digest != out_content_sha256)
      return fail(ErrorCode::IoError, std::format("Input changed while packing: {}", archive_path));
    out_content_sha256 = digest;
    if (dedup) dedup->remember(file_size, out_content_sha256, exts);
    return exts;
  }

  void wait_for_writes() { pool_.wait_all(); }

  Result<void> finish_all_pages() {
    for (auto& [gid, _] : active_pages_) {
      if (auto r = flush_active_page(gid); !r) return std::unexpected(r.error());
    }
    pool_.wait_all();
    if (auto err = pool_.take_error()) {
      return std::unexpected(*err);
    }
    return {};
  }

  [[nodiscard]] std::uint64_t write_cursor() const noexcept { return write_cursor_; }
  [[nodiscard]] std::vector<GroupRecord> take_groups() noexcept { return std::move(groups_); }
  [[nodiscard]] std::vector<PageRecord> take_pages() noexcept { return std::move(pages_); }

 private:
  struct ActivePage {
    bool has_page = false;
    std::uint32_t page_id = 0;
    std::vector<std::byte> buf;
  };

  Result<void> flush_active_page(std::uint32_t group_id) {
    auto it = active_pages_.find(group_id);
    if (it == active_pages_.end() || !it->second.has_page) return {};
    if (it->second.buf.empty()) {
      it->second.has_page = false;
      return {};
    }
    const std::uint32_t pid = it->second.page_id;
    std::vector<std::byte> buf = std::move(it->second.buf);
    it->second.buf.clear();
    it->second.has_page = false;
    submit_page(pid, group_id, std::move(buf));
    return {};
  }

  void submit_page(std::uint32_t page_id, std::uint32_t group_id, std::vector<std::byte> raw) {
    const GroupRecord grp = groups_.at(group_id);
    std::size_t slot_idx;
    {
      // Reallocation must not race with workers publishing completed records.
      std::lock_guard lk(pages_mu_);
      slot_idx = pages_.size();
      pages_.emplace_back();
    }

    pool_.submit([this, page_id, group_id, grp, slot_idx, raw = std::move(raw)]() mutable -> Result<void> {
      const Sha256Digest raw_sum = sha256(raw);
      const auto raw_size = raw.size();
      auto comp = compress_page_payload(grp.default_codec, grp.codec_level, std::move(raw));
      if (!comp) return std::unexpected(comp.error());

      const CodecId actual_codec = comp->first;
      std::vector<std::byte> payload = std::move(comp->second);
      Nonce96 nonce{};
      std::uint8_t pflags = 0;

      if (encrypt_data_) {
        if (!master_key_) return fail(ErrorCode::CryptoError, "Missing master key for data encryption");
        if (auto r = random_bytes(nonce); !r) return std::unexpected(r.error());
        const auto aad = build_page_aad(
            archive_uuid_, group_id, page_id, static_cast<std::uint8_t>(actual_codec), raw_size);
        auto enc = aead_encrypt(*master_key_, nonce, aad, payload);
        if (!enc) return std::unexpected(enc.error());
        payload = std::move(*enc);
        pflags |= 1U;
      }

      const std::uint64_t alignment =
          (actual_codec == CodecId::Store && !encrypt_data_)
              ? STORE_PAGE_ALIGNMENT
              : COMPRESSED_PAGE_ALIGNMENT;

      std::uint64_t offset = 0;
      {
        std::lock_guard lk(write_mu_);
        offset = align_up(write_cursor_, alignment);
        write_cursor_ = offset + payload.size();
      }

      if (!payload.empty()) {
        if (auto w = out_file_.write_at(offset, payload); !w) {
          return std::unexpected(w.error());
        }
      }

      PageRecord rec;
      rec.page_id = page_id;
      rec.group_id = group_id;
      rec.file_offset = offset;
      rec.stored_size = payload.size();
      rec.raw_size = raw_size;
      rec.codec = actual_codec;
      rec.flags = pflags;
      rec.nonce = nonce;
      rec.raw_sha256 = raw_sum;

      std::lock_guard lk(pages_mu_);
      pages_[slot_idx] = rec;
      return {};
    });
  }

  const RandomAccessFile& out_file_;
  std::mutex write_mu_;
  std::uint64_t write_cursor_;
  std::array<std::byte, 16> archive_uuid_;
  std::optional<Key256> master_key_;
  bool encrypt_data_;
  std::uint32_t next_page_id_;
  std::vector<GroupRecord> groups_;
  std::vector<PageRecord> pages_;
  std::mutex pages_mu_;
  std::unordered_map<GroupCategory, std::uint32_t> group_by_cat_;
  std::unordered_map<std::uint32_t, ActivePage> active_pages_;
  ProgressTracker* progress_ = nullptr;
  std::unordered_map<const CollectedItem*, std::future<Result<Prepared>>> pending_;
  // Join workers before destroying any state used by their tasks.
  BoundedThreadPool pool_;
};

export [[nodiscard]] inline Result<ArchiveInfoSummary> create_archive(
    const fs::path& archive_path,
    std::span<const fs::path> inputs,
    const CreateOptions& opts) {
  std::error_code ec;
  auto conflict = [&] {
    return fail(ErrorCode::IoError, std::format(
        "'{}' already exists. Use -f to overwrite or -o to choose another name.", archive_path.string()));
  };
  auto status = fs::symlink_status(archive_path, ec);
  if (ec && ec != std::errc::no_such_file_or_directory)
    return fail(ErrorCode::IoError, std::format("{}: {}", archive_path.string(), ec.message()));
  if (fs::exists(status)) {
    if (!opts.overwrite && !opts.preview) return conflict();
    if (!fs::is_regular_file(status))
      return fail(ErrorCode::InvalidArgument, "Only regular files can be overwritten");
  }
  auto abs_archive = fs::absolute(archive_path, ec);
  if (ec) return fail(ErrorCode::IoError, ec.message());
  auto skip_opt = fs::weakly_canonical(abs_archive, ec);
  if (ec) return fail(ErrorCode::IoError, ec.message());

  // A new output cannot be found in the tree before staging starts.
  auto collected = collect_inputs(inputs, opts.path_opts, fs::exists(status) ? std::optional(skip_opt) : std::nullopt,
                                  opts.capture_xattrs, opts.preview);
  if (!collected) return std::unexpected(collected.error());

  std::uint64_t total_bytes = 0;
  for (const auto& it : *collected) {
    if (it.meta.kind == EntryKind::Regular) total_bytes += it.meta.size;
  }

  if (opts.preview) {
    opts.preview->output_exists = fs::exists(status);
    opts.preview->bytes = total_bytes;
    for (const auto& item : *collected)
      opts.preview->items.push_back({item.archive_path, "add", item.disk_path.string()});
    return ArchiveInfoSummary{};
  }

  FileHeader hdr;
  if (auto r = random_bytes(hdr.archive_uuid); !r) return std::unexpected(r.error());
  hdr.created_unix_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();

  std::optional<Key256> master_key;
  if (opts.encrypt) {
    hdr.flags |= ArchiveFlagEncryptedData;
    if (opts.encrypt_index) hdr.flags |= ArchiveFlagEncryptedIndex;
    std::string pw;
    if (opts.password.has_value()) {
      pw = *opts.password;
    } else if (!opts.allow_prompt) {
      if (const char* env_pw = std::getenv("NAX_PASSWORD"); env_pw != nullptr && env_pw[0] != '\0') {
        pw = env_pw;
      } else {
        return fail(ErrorCode::PasswordRequired,
                    "Password required for encryption (prompting disabled; pass --password or NAX_PASSWORD)");
      }
    } else {
      auto p = prompt_password("Enter encryption password: ", true);
      if (!p) return std::unexpected(p.error());
      pw = std::move(*p);
    }
    Key256 mk{};
    if (auto r = random_bytes(mk); !r) return std::unexpected(r.error());
    hdr.kdf = opts.kdf_params;
    if (auto w = wrap_master_key(mk, pw, hdr.kdf, hdr.wrap_nonce, hdr.wrapped_master_key, hdr.wrap_tag);
        !w) {
      return std::unexpected(w.error());
    }
    master_key = mk;
  }

  if (archive_path.has_parent_path()) {
    fs::create_directories(archive_path.parent_path(), ec);
    if (ec) return fail(ErrorCode::IoError, ec.message());
  }
  StagingDirectory staging;
  if (auto r = staging.create(archive_path.parent_path()); !r) return std::unexpected(r.error());
  const auto tmp_path = staging.path / "archive";
  auto out_file = RandomAccessFile::open(tmp_path, FileOpenMode::CreateTruncateReadWrite);
  if (!out_file) return std::unexpected(out_file.error());

  auto cleanup_tmp = [&]() {
    out_file->close();
    std::error_code rem_ec;
    fs::remove(tmp_path, rem_ec);
  };

  // Reserve header bytes
  std::array<std::byte, FILE_HEADER_SIZE> zero_hdr{};
  if (auto w = out_file->write_at(0, zero_hdr); !w) {
    cleanup_tmp();
    return std::unexpected(w.error());
  }

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Packing", total_bytes, collected->size(), opts.quiet);

  PagePipelineWriter writer(
      *out_file, FILE_HEADER_SIZE, hdr.archive_uuid, master_key,
      opts.encrypt, opts.threads, 0, {}, {}, &progress);

  DedupIndex dedup;
  std::vector<ArchiveEntry> entries;
  entries.reserve(collected->size());

  for (std::size_t i = 0; i < collected->size(); ++i) {
    writer.prepare(std::span(*collected).subspan(i), opts);
    auto& item = (*collected)[i];
    ArchiveEntry e;
    e.path = std::move(item.archive_path);
    e.kind = item.meta.kind;
    e.link_target = item.meta.symlink_target;
    e.raw_size = item.meta.size;
    e.mtime_ns = item.meta.mtime_ns;
    e.btime_ns = item.meta.btime_ns;
    e.platform_meta = std::move(item.meta);

    if (e.kind == EntryKind::Regular) {
      auto exts = writer.add_regular_file(
          item, e.path, e.platform_meta, opts, opts.deduplicate ? &dedup : nullptr, e.content_sha256);
      if (!exts) {
        progress.finish();
        writer.wait_for_writes();
        cleanup_tmp();
        return std::unexpected(exts.error());
      }
      e.extents = std::move(*exts);
    } else {
      progress.advance(0, 1, e.path);
    }

    entries.push_back(std::move(e));
  }

  if (auto fin = writer.finish_all_pages(); !fin) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(fin.error());
  }

  ArchiveIndex index;
  index.dead_bytes = 0;
  index.groups = writer.take_groups();
  index.pages = writer.take_pages();
  index.entries = std::move(entries);

  const std::uint64_t idx_offset = align_up(writer.write_cursor(), COMPRESSED_PAGE_ALIGNMENT);
  auto ftr = encode_and_write_index_and_footer(*out_file, idx_offset, hdr, index, master_key);
  if (!ftr) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(ftr.error());
  }

  const auto hdr_bytes = hdr.serialize();
  if (auto w = out_file->write_at(0, hdr_bytes); !w) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(w.error());
  }
  if (auto s = out_file->sync(); !s) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(s.error());
  }
  out_file->close();
  progress.finish();

  auto summary = check_pending_archive(tmp_path, master_key, opts.threads);
  if (!summary) return std::unexpected(summary.error());
  if (opts.overwrite) fs::rename(tmp_path, archive_path, ec);
  else ec = publish_exclusive(tmp_path, archive_path);
  if (ec == std::errc::file_exists) return conflict();
  if (ec) return fail(ErrorCode::IoError, std::format("Cannot publish '{}': {}",
                                                     archive_path.string(), ec.message()));

  return summary;
}

inline bool entry_matches_filters(std::string_view path, std::span<const std::string> filters) {
  if (filters.empty()) return true;
  for (const auto& f : filters) {
    std::string clean = f;
    while (!clean.empty() && clean.back() == '/') clean.pop_back();
    if (clean.empty()) return true;
    if (path == clean) return true;
    if (path.starts_with(clean) && path.size() > clean.size() && path[clean.size()] == '/') {
      return true;
    }
    if (glob_match(clean, path)) return true;
  }
  return false;
}

// Mapping external files is opt-in: POSIX readers cannot prevent truncation.
inline bool mapping_enabled(bool default_value) {
  const char* setting = std::getenv("NAX_MMAP");
  return setting ? std::string_view(setting) == "1" : default_value;
}

inline void prepare_page_reads(OpenArchiveHandle& h, bool pending, ReadPattern pattern) {
  if (mapping_enabled(pending && h.file_size >= 1024 * 1024))
    h.mapping = h.file.map_readonly(pattern);
}

struct DecodedPage {
  std::vector<std::byte> owned;
  std::span<const std::byte> mapped;
  std::span<const std::byte> bytes() const noexcept {
    return mapped.empty() ? std::span<const std::byte>(owned) : mapped;
  }
};

inline Result<DecodedPage> decode_single_page(const OpenArchiveHandle& h, const PageRecord& p) {
  DecodedPage page;
  const auto view = h.mapping.bytes();
  std::span<const std::byte> stored;
  if (p.file_offset <= view.size() && p.stored_size <= view.size() - p.file_offset) {
    stored = view.subspan(p.file_offset, p.stored_size);
    page.mapped = stored;
  } else {
    page.owned.resize(p.stored_size);
    if (auto r = h.file.read_at(p.file_offset, page.owned); !r) return std::unexpected(r.error());
    stored = page.owned;
  }
  if ((p.flags & 1U) != 0) {
    if (!h.master_key) return fail(ErrorCode::PasswordRequired, "Password required for encrypted page");
    const auto aad = build_page_aad(
        h.header.archive_uuid, p.group_id, p.page_id, static_cast<std::uint8_t>(p.codec), p.raw_size);
    auto dec = aead_decrypt(*h.master_key, p.nonce, aad, stored);
    if (!dec) return std::unexpected(dec.error());
    page.mapped = {};
    page.owned = std::move(*dec);
    stored = page.owned;
  }
  if (p.codec != CodecId::Store) {
    auto raw = decompress_page_payload(p.codec, stored, p.raw_size);
    if (!raw) return std::unexpected(raw.error());
    page.mapped = {};
    page.owned = std::move(*raw);
  }
  if (page.bytes().size() != p.raw_size || sha256(page.bytes()) != p.raw_sha256)
    return fail(ErrorCode::FormatError, std::format("Page {} size or SHA-256 mismatch", p.page_id));
  return page;
}

inline const ArchiveEntry* find_member(const ArchiveIndex& index, std::string_view name) {
  for (const auto& entry : index.entries)
    if (entry.path == name) return &entry;
  return nullptr;
}

export [[nodiscard]] inline Result<void> stream_member(const fs::path& archive, std::string_view name,
                                                       const ListOptions& opts, std::ostream& out) {
  auto h = open_nax_archive_v1(archive, opts.password, true, opts.allow_prompt);
  if (!h) return std::unexpected(h.error());
  prepare_page_reads(*h, false, ReadPattern::Random);
  auto* entry = find_member(h->index, name);
  if (!entry) return fail(ErrorCode::NotFound, std::format("No such member: {}", name));
  if (entry->kind == EntryKind::Hardlink) entry = find_member(h->index, entry->link_target);
  if (!entry || entry->kind != EntryKind::Regular)
    return fail(ErrorCode::InvalidArgument, "cat requires a regular file or hard link");
  std::unordered_map<std::uint32_t, const PageRecord*> pages;
  for (const auto& page : h->index.pages) pages.emplace(page.page_id, &page);
  Sha256Hasher digest;
  for (const auto& ex : entry->extents) {
    auto raw = decode_single_page(*h, *pages.at(ex.page_id));
    if (!raw) return std::unexpected(raw.error());
    auto bytes = raw->bytes().subspan(ex.offset_in_page, ex.length);
    digest.update(bytes);
    if (!out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()))
      return fail(ErrorCode::IoError, "Failed to write member to stdout");
  }
  if (!out.flush()) return fail(ErrorCode::IoError, "Failed to flush stdout");
  if (digest.finalize() != entry->content_sha256)
    return fail(ErrorCode::FormatError, std::format("File digest mismatch: {}", name));
  return {};
}

// Compare names relative to a restore root. Never resolve an archive path on disk.
export [[nodiscard]] inline Result<OperationPlan> diff_archive(const fs::path& archive,
    const fs::path& root, const ListOptions& opts) {
  auto h = open_nax_archive_v1(archive, opts.password, false, opts.allow_prompt);
  if (!h) return std::unexpected(h.error());
  std::error_code ec;
  if (!fs::is_directory(root, ec)) return fail(ErrorCode::InvalidArgument, "diff requires a directory");
  PathOptions paths;
  paths.chdir = root;
  const fs::path dot = ".";
  auto disk = collect_inputs(std::span(&dot, 1), paths, std::nullopt, false);
  if (!disk) return std::unexpected(disk.error());
  std::map<std::string, const ArchiveEntry*> indexed;
  for (const auto& e : h->index.entries) indexed.emplace(e.path, &e);
  OperationPlan result;
  std::vector<std::byte> buffer(1024 * 1024);
  for (const auto& item : *disk) {
    auto it = indexed.find(item.archive_path);
    if (it == indexed.end()) {
      result.items.push_back({item.archive_path, "added", {}});
      continue;
    }
    const auto& e = *it->second;
    indexed.erase(it);
    bool changed = item.meta.kind != e.kind;
    if (!changed && e.kind == EntryKind::Regular) {
      changed = item.meta.size != e.raw_size;
      if (!changed) {
        auto file = RandomAccessFile::open(item.disk_path, FileOpenMode::ReadOnly);
        if (!file) return std::unexpected(file.error());
        Sha256Hasher digest;
        for (std::uint64_t pos = 0; pos < e.raw_size;) {
          auto chunk = std::span(buffer).first(std::min<std::uint64_t>(buffer.size(), e.raw_size - pos));
          if (auto r = file->read_at(pos, chunk); !r) return std::unexpected(r.error());
          digest.update(chunk);
          pos += chunk.size();
        }
        changed = digest.finalize() != e.content_sha256;
      }
    } else if (!changed && (e.kind == EntryKind::Symlink || e.kind == EntryKind::Hardlink)) {
      changed = item.meta.symlink_target != e.link_target;
    }
    if (changed) result.items.push_back({item.archive_path, "modified", {}});
  }
  for (const auto& [name, entry] : indexed) result.items.push_back({name, "removed", {}});
  return result;
}

inline ArchiveInfoSummary summarize_archive(const OpenArchiveHandle& handle) {
  ArchiveInfoSummary summary;
  summary.version_major = handle.header.version_major;
  summary.version_minor = handle.header.version_minor;
  summary.archive_uuid = handle.header.archive_uuid;
  summary.encrypted_data = handle.header.has_encrypted_data();
  summary.encrypted_index = handle.header.has_encrypted_index();
  summary.kdf_alg = handle.header.kdf.alg;
  summary.kdf_mem_kib = handle.header.kdf.mem_kib;
  summary.kdf_iterations = handle.header.kdf.iterations;
  summary.kdf_lanes = handle.header.kdf.lanes;
  summary.file_size = handle.file_size;
  summary.dead_bytes = handle.index.dead_bytes;

  std::unordered_map<std::uint32_t, std::size_t> gslot;
  for (const auto& g : handle.index.groups) {
    gslot.emplace(g.group_id, summary.group_stats.size());
    summary.group_stats.push_back(ArchiveInfoSummary::GroupStat{g, 0, 0, 0});
  }
  for (const auto& p : handle.index.pages) {
    summary.total_page_raw_bytes += p.raw_size;
    summary.total_page_stored_bytes += p.stored_size;
    if (auto it = gslot.find(p.group_id); it != gslot.end()) {
      auto& st = summary.group_stats[it->second];
      ++st.page_count;
      st.raw_bytes += p.raw_size;
      st.stored_bytes += p.stored_size;
    }
  }
  for (const auto& e : handle.index.entries) {
    switch (e.kind) {
      case EntryKind::Regular:
        ++summary.regular_count;
        summary.logical_raw_bytes += e.raw_size;
        break;
      case EntryKind::Directory: ++summary.dir_count; break;
      case EntryKind::Symlink: ++summary.symlink_count; break;
      case EntryKind::Hardlink: ++summary.hardlink_count; break;
    }
  }
  if (summary.logical_raw_bytes > summary.total_page_raw_bytes) {
    summary.dedup_saved_bytes = summary.logical_raw_bytes - summary.total_page_raw_bytes;
  }
  return summary;
}

export [[nodiscard]] inline Result<ArchiveInfoSummary> inspect_archive(
    const fs::path& archive_path, const std::optional<std::string>& password, bool allow_prompt = true) {
  auto h = open_nax_archive_v1(archive_path, password, false, allow_prompt);
  if (!h) return std::unexpected(h.error());

  return summarize_archive(*h);
}

export [[nodiscard]] inline Result<std::vector<ArchiveEntry>> read_archive_entries_for_list(
    const fs::path& archive_path, const ListOptions& opts,
    std::unordered_map<std::uint32_t, PageRecord>* out_pages = nullptr,
    std::unordered_map<std::uint32_t, GroupRecord>* out_groups = nullptr) {
  auto h = open_nax_archive_v1(archive_path, opts.password, false, opts.allow_prompt);
  if (!h) return std::unexpected(h.error());
  if (out_pages) {
    for (const auto& p : h->index.pages) out_pages->emplace(p.page_id, p);
  }
  if (out_groups) {
    for (const auto& g : h->index.groups) out_groups->emplace(g.group_id, g);
  }
  std::vector<ArchiveEntry> out;
  for (auto& e : h->index.entries) {
    if (entry_matches_filters(e.path, opts.filters)) {
      out.push_back(std::move(e));
    }
  }
  return out;
}

// If the primary name disappears, keep the original bytes under a surviving
// name and retarget its siblings before dropping or replacing the primary.
template <typename Changed>
void retain_hardlinks(ArchiveIndex& index, Changed changed) {
  std::unordered_map<std::string, const ArchiveEntry*> targets;
  for (const auto& e : index.entries)
    if (e.kind == EntryKind::Regular && changed(e.path)) targets.emplace(e.path, &e);
  for (auto& e : index.entries) {
    if (e.kind != EntryKind::Hardlink || changed(e.path)) continue;
    auto it = targets.find(e.link_target);
    if (it == targets.end()) continue;
    if (it->second->path == e.link_target) {
      auto name = e.path;
      e = *it->second;
      e.path = std::move(name);
      it->second = &e;
    } else {
      e.link_target = it->second->path;
    }
  }
}

export [[nodiscard]] inline Result<std::size_t> extract_archive(
    const fs::path& archive_path, const ExtractOptions& opts) {
  auto h = open_nax_archive_v1(archive_path, opts.password, true, opts.allow_prompt);
  if (!h) return std::unexpected(h.error());

  // Promote one selected sibling when the original name is filtered out.
  if (!opts.filters.empty()) {
    retain_hardlinks(h->index, [&](const auto& name) {
      return !entry_matches_filters(name, opts.filters);
    });
  }
  std::vector<const ArchiveEntry*> selected;
  for (const auto& e : h->index.entries) {
    if (entry_matches_filters(e.path, opts.filters)) selected.push_back(&e);
  }
  if (selected.empty()) {
    return 0;
  }

  fs::path dest_root = opts.dest_dir;
  if (opts.smart_dir && opts.filters.empty()) {
    std::unordered_set<std::string> top_comps;
    for (const auto* e : selected) {
      std::string_view p = e->path;
      while (!p.empty() && p.front() == '/') p.remove_prefix(1);
      const std::size_t slash = p.find('/');
      top_comps.emplace(slash == std::string_view::npos ? p : p.substr(0, slash));
    }
    if (top_comps.size() > 1) {
      std::string stem = archive_path.stem().string();
      if (!stem.empty()) {
        dest_root /= stem;
      }
    }
  }

  // Pre-validate every entry path & symlink target before touching disk
  struct PlannedEntry {
    const ArchiveEntry* entry;
    fs::path target_path;
    bool created_dir = false;
  };
  std::vector<PlannedEntry> planned;
  planned.reserve(selected.size());
  std::unordered_set<fs::path> destinations;
  for (const auto* e : selected) {
    auto tp = validate_extract_path(e->path, dest_root, opts.allow_absolute);
    if (!tp) return std::unexpected(tp.error());
    std::error_code status_ec;
    if (!destinations.insert(tp->lexically_normal()).second || fs::equivalent(*tp, archive_path, status_ec))
      return fail(ErrorCode::InvalidArgument, std::format("Conflicting output '{}'", e->path));
    for (auto dir = e->kind == EntryKind::Directory ? *tp : tp->parent_path();
         !dir.empty() && dir != dir.root_path(); dir = dir.parent_path()) {
      if (fs::is_symlink(fs::symlink_status(dir, status_ec)))
        return fail(ErrorCode::SecurityViolation, std::format("Symlink in output path '{}'", e->path));
      if (dir == opts.dest_dir) break;
    }
    if (e->kind != EntryKind::Directory && fs::is_directory(fs::symlink_status(*tp, status_ec)))
      return fail(ErrorCode::InvalidArgument, std::format("Cannot replace directory '{}'", e->path));
    if (e->kind == EntryKind::Symlink) {
      if (auto sv = validate_symlink_target(*tp, e->link_target, dest_root, opts.allow_absolute); !sv) {
        return std::unexpected(sv.error());
      }
    }
    if (auto r = check_destination(opts, *e, *tp); !r) return std::unexpected(r.error());
    planned.push_back(PlannedEntry{e, std::move(*tp)});
  }
  if (opts.preview) return planned.size();

  std::error_code ec;
  fs::create_directories(dest_root, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("create_directories '{}': {}", dest_root.string(), ec.message()));
  }

  StagingDirectory staging;
  if (auto r = staging.create(dest_root); !r) return std::unexpected(r.error());
  StagingAccess access(staging.path);
  std::vector<fs::path> staged(planned.size());
  for (std::size_t i = 0; i < planned.size(); ++i)
    staged[i] = staging.path / std::to_string(i);

  prepare_page_reads(*h, false, opts.filters.empty() ? ReadPattern::Normal : ReadPattern::Random);

  // Build page lookup
  std::unordered_map<std::uint32_t, const PageRecord*> page_map;
  for (const auto& p : h->index.pages) {
    page_map.emplace(p.page_id, &p);
  }

  // Create directories first, pre-create empty files & separate dedup-clonable entries
  std::unordered_map<std::string_view, std::size_t> staged_regular;
  std::unordered_map<Sha256Digest, std::size_t, Sha256Hash> first_regular_idx;
  std::vector<bool> is_cow_clone(planned.size(), false);
  std::vector<std::size_t> cow_source_idx(planned.size(), 0);
  std::uint64_t total_bytes = 0;

  struct SliceTask {
    std::size_t planned_idx;
    std::uint64_t page_offset;
    std::uint64_t file_offset;
    std::uint64_t length;
  };
  std::unordered_map<std::uint32_t, std::vector<SliceTask>> page_tasks;
  std::unordered_map<std::size_t, std::array<std::byte, 64>> head_hints;
  std::mutex hint_mu;

  fs::path last_parent;
  for (std::size_t i = 0; i < planned.size(); ++i) {
    const auto* e = planned[i].entry;
    if (e->kind == EntryKind::Directory) {
      planned[i].created_dir = fs::create_directories(planned[i].target_path, ec);
      if (ec) {
        return fail(ErrorCode::IoError,
                    std::format("create_directories '{}': {}", planned[i].target_path.string(), ec.message()));
      }
      continue;
    }
    const auto parent = planned[i].target_path.parent_path();
    if (!parent.empty() && parent != last_parent) {
      last_parent = parent;
      fs::create_directories(parent, ec);
      if (ec) return fail(ErrorCode::IoError, std::format("create_directories '{}': {}",
                                                         parent.string(), ec.message()));
    }
    if (e->kind == EntryKind::Regular) {
      staged_regular.emplace(e->path, i);
      total_bytes += e->raw_size;
      if (opts.cow_dedup_clone && e->raw_size >= 4096) {
        if (auto it = first_regular_idx.find(e->content_sha256); it != first_regular_idx.end()) {
          is_cow_clone[i] = true;
          cow_source_idx[i] = it->second;
          continue;
        }
        first_regular_idx.emplace(e->content_sha256, i);
      }

      // A single slice can create its own output without a separate open.
      if (e->extents.size() != 1) {
        auto rf = RandomAccessFile::open(staged[i], FileOpenMode::CreateTruncateReadWrite, ReadPattern::Normal, &access);
        if (!rf) return std::unexpected(rf.error());
        if (e->extents.size() > 1 && e->raw_size > 0) {
          if (auto tr = rf->truncate(e->raw_size); !tr) return std::unexpected(tr.error());
        }
        rf->close();
      }

      std::uint64_t foff = 0;
      for (const auto& ex : e->extents) {
        if (page_map.find(ex.page_id) == page_map.end()) {
          return fail(ErrorCode::FormatError, std::format("Missing page_id {} in index", ex.page_id));
        }
        page_tasks[ex.page_id].push_back(SliceTask{i, ex.offset_in_page, foff, ex.length});
        foff += ex.length;
      }
      if (foff != e->raw_size) {
        return fail(ErrorCode::FormatError,
                    std::format("Entry '{}' extent sum {} != raw_size {}", e->path, foff, e->raw_size));
      }
    }
  }

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Extracting", total_bytes, planned.size(), opts.quiet);

  const std::size_t nthreads = opts.threads == 0
      ? std::max<std::size_t>(1, std::thread::hardware_concurrency())
      : opts.threads;
  BoundedThreadPool pool(nthreads);

  for (auto& [pid, tasks] : page_tasks) {
    const PageRecord* prec = page_map.at(pid);
    pool.submit([&h, &planned, &staged, &access, &head_hints, &hint_mu, &progress, prec, tasks = std::move(tasks)]() -> Result<void> {
      auto raw_res = decode_single_page(*h, *prec);
      if (!raw_res) return std::unexpected(raw_res.error());
      const auto raw = raw_res->bytes();

      for (const auto& t : tasks) {
        if (t.page_offset + t.length > raw.size()) {
          return fail(ErrorCode::FormatError,
                      std::format("Extent out of bounds in page {}", prec->page_id));
        }
        const auto slice = std::span<const std::byte>(raw.data() + t.page_offset, static_cast<std::size_t>(t.length));
        const auto& out_path = staged[t.planned_idx];
        const auto mode = planned[t.planned_idx].entry->extents.size() == 1
            ? FileOpenMode::CreateTruncateReadWrite : FileOpenMode::WriteExtent;
        auto wf = RandomAccessFile::open(out_path, mode, ReadPattern::Normal, &access);
        if (!wf) return std::unexpected(wf.error());
        if (!slice.empty()) {
          if (auto w = wf->write_at(t.file_offset, slice); !w) return std::unexpected(w.error());
        }
        wf->close();

        const auto& metadata = planned[t.planned_idx].entry->platform_meta;
        if (t.file_offset == 0 && !slice.empty() && !metadata.has_posix && metadata.has_win_attrs) {
          std::array<std::byte, 64> hint{};
          std::memcpy(hint.data(), slice.data(), std::min<std::size_t>(64, slice.size()));
          std::lock_guard lk(hint_mu);
          head_hints[t.planned_idx] = hint;
        }
        progress.advance(t.length, 0, planned[t.planned_idx].entry->path);
      }
      return {};
    });
  }

  pool.wait_all();
  if (auto err = pool.take_error()) {
    progress.finish();
    return std::unexpected(*err);
  }

  // CoW clone deduplicated regular files. Sources are complete and never clones.
  for (std::size_t i = 0; i < planned.size(); ++i) {
    if (!is_cow_clone[i]) continue;
    const std::size_t src_i = cow_source_idx[i];
    pool.submit([&, i, src_i]() -> Result<void> {
      if (auto cr = clone_or_copy_file(staged[src_i], staged[i]); !cr)
        return std::unexpected(cr.error());
      progress.advance(planned[i].entry->raw_size, 1, planned[i].entry->path);
      return {};
    });
    if (auto it = head_hints.find(src_i); it != head_hints.end()) head_hints[i] = it->second;
  }
  pool.wait_all();
  if (auto err = pool.take_error()) {
    progress.finish();
    return std::unexpected(*err);
  }

  // Read back every staged file before replacing any existing destination.
  for (std::size_t i = 0; i < planned.size(); ++i) {
    const auto* e = planned[i].entry;
    if (e->kind != EntryKind::Regular) continue;
    pool.submit([&staged, &access, i, e]() -> Result<void> {
      auto rf = RandomAccessFile::open(staged[i], FileOpenMode::ReadOnly, ReadPattern::Normal, &access);
      if (!rf) return std::unexpected(rf.error());
      auto size = rf->size();
      if (!size) return std::unexpected(size.error());
      if (*size != e->raw_size) return fail(ErrorCode::FormatError, "Extracted file size mismatch");
      Sha256Hasher hasher;
      FileMapping mapping;
      if (*size >= 8 * 1024 * 1024 && mapping_enabled(true))
        mapping = rf->map_readonly(ReadPattern::Sequential);
      if (*size && mapping.bytes().size() == *size) {
        hasher.update(mapping.bytes());
      } else {
        thread_local std::vector<std::byte> buf;
        if (buf.size() < *size && buf.size() < 256 * 1024)
          buf.resize(std::min<std::uint64_t>(*size, 256 * 1024));
        std::uint64_t off = 0;
        while (off < *size) {
          auto chunk = std::span(buf).first(std::min<std::uint64_t>(buf.size(), *size - off));
          if (auto r = rf->read_at(off, chunk); !r) return std::unexpected(r.error());
          hasher.update(chunk);
          off += chunk.size();
        }
      }
      if (hasher.finalize() != e->content_sha256)
        return fail(ErrorCode::FormatError,
                    std::format("Reconstructed file '{}' SHA-256 mismatch", e->path));
      return {};
    });
  }
  pool.wait_all();
  if (auto err = pool.take_error()) {
    progress.finish();
    return std::unexpected(*err);
  }

  // Build links privately so a failure cannot unlink an existing destination.
  for (std::size_t i = 0; i < planned.size(); ++i) {
    const auto& e = *planned[i].entry;
    if (e.kind == EntryKind::Symlink) {
      if (auto r = create_symlink_native(fs::path(e.link_target), staged[i]); !r)
        return std::unexpected(r.error());
    } else if (e.kind == EntryKind::Hardlink) {
      const auto& source = staged[staged_regular.at(e.link_target)];
      if (auto r = create_hardlink_native(source, staged[i]); !r)
        return std::unexpected(r.error());
    } else {
      continue;
    }
    progress.advance(0, 1, e.path);
  }

  for (std::size_t i = 0; i < planned.size(); ++i) {
    if (planned[i].entry->kind == EntryKind::Directory) continue;
    if (opts.no_clobber) ec = publish_exclusive(staged[i], planned[i].target_path);
    else fs::rename(staged[i], planned[i].target_path, ec);
    if (ec) return fail(ErrorCode::IoError, std::format("Cannot install '{}': {}",
                                                       planned[i].entry->path, ec.message()));
  }

  // Apply metadata: non-directories first, then directories deepest-first
  std::vector<std::size_t> dir_indices;
  for (std::size_t i = 0; i < planned.size(); ++i) {
    if (planned[i].entry->kind == EntryKind::Directory) {
      if (!opts.no_clobber || planned[i].created_dir) dir_indices.push_back(i);
      continue;
    }
    if (planned[i].entry->kind == EntryKind::Hardlink) continue;
    pool.submit([&, i]() -> Result<void> {
      std::span<const std::byte> hint;
      const auto& hints = head_hints;
      if (auto it = hints.find(i); it != hints.end()) hint = it->second;
      return apply_native_metadata(planned[i].target_path, planned[i].entry->platform_meta,
                                   hint, opts.preserve_privileged_perms, opts.restore_xattrs);
    });
  }
  pool.wait_all();
  if (auto err = pool.take_error()) {
    progress.finish();
    return std::unexpected(*err);
  }

  std::sort(dir_indices.begin(), dir_indices.end(), [&](std::size_t a, std::size_t b) {
    return planned[a].entry->path.size() > planned[b].entry->path.size();
  });
  for (std::size_t idx : dir_indices) {
    if (auto r = apply_native_metadata(planned[idx].target_path, planned[idx].entry->platform_meta,
                                       {}, opts.preserve_privileged_perms, opts.restore_xattrs);
        !r) {
      progress.finish();
      return std::unexpected(r.error());
    }
  }

  progress.finish();
  return planned.size();
}

inline Result<VerifyReport> verify_contents(const OpenArchiveHandle& archive,
                                            std::size_t threads, bool quiet) {
  std::uint64_t total_raw = 0;
  for (const auto& p : archive.index.pages) total_raw += p.raw_size;

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Verifying", total_raw, archive.index.pages.size(), quiet);

  const std::size_t nthreads = threads == 0
      ? std::max<std::size_t>(1, std::thread::hardware_concurrency())
      : threads;
  std::unordered_map<std::uint32_t, const PageRecord*> page_map;
  for (const auto& p : archive.index.pages) page_map.emplace(p.page_id, &p);

  // Hash solid-page slices together. Stream split files in logical order,
  // including after sparse-ID compaction.
  std::size_t split_count = 0;
  std::unordered_map<std::uint32_t, std::vector<const ArchiveEntry*>> slices;
  std::unordered_set<std::uint32_t> streamed;
  for (const auto& e : archive.index.entries) {
    if (e.kind != EntryKind::Regular) continue;
    if (e.extents.empty()) {
      if (e.content_sha256 != sha256({})) return fail(ErrorCode::FormatError, "Empty file digest mismatch");
    } else if (e.extents.size() == 1) {
      slices[e.extents.front().page_id].push_back(&e);
    } else {
      ++split_count;
      for (const auto& ex : e.extents) streamed.insert(ex.page_id);
    }
  }

  BoundedThreadPool pool(nthreads);
  for (const auto& p : archive.index.pages) {
    if (streamed.contains(p.page_id) && !slices.contains(p.page_id)) continue;
    pool.submit([&archive, &p, &progress, &slices]() -> Result<void> {
      auto raw = decode_single_page(archive, p);
      if (!raw) return std::unexpected(raw.error());
      if (auto it = slices.find(p.page_id); it != slices.end()) {
        // Reuse only verified bytes. Each entry still needs its own digest comparison.
        const ExtentRecord* previous = nullptr;
        Sha256Digest digest{};
        for (const auto* e : it->second) {
          const auto& ex = e->extents.front();
          if (!previous || previous->offset_in_page != ex.offset_in_page || previous->length != ex.length) {
            digest = ex.offset_in_page == 0 && ex.length == raw->bytes().size()
                ? p.raw_sha256 : sha256(raw->bytes().subspan(ex.offset_in_page, ex.length));
            previous = &ex;
          }
          if (digest != e->content_sha256)
            return fail(ErrorCode::FormatError, std::format("File digest mismatch: {}", e->path));
        }
      }
      progress.advance(p.raw_size, 1, std::format("page {}", p.page_id));
      return {};
    });
  }
  for (const auto& e : archive.index.entries) {
    if (e.kind != EntryKind::Regular || e.extents.size() < 2) continue;
    // A lone large file otherwise serializes both page and file SHA-256.
    // Decode ahead in a bounded window while consuming digests in order.
    auto verify_file = [&archive, &e, &progress, &page_map](BoundedThreadPool* workers,
                                                           std::size_t window) -> Result<void> {
      Sha256Hasher digest;
      std::deque<std::future<Result<DecodedPage>>> ready;
      std::size_t next = 0;
      for (const auto& ex : e.extents) {
        while (workers && ready.size() < window && next < e.extents.size()) {
          const auto* page = page_map.at(e.extents[next++].page_id);
          ready.push_back(workers->schedule<DecodedPage>([&archive, page] {
            return decode_single_page(archive, *page);
          }));
        }
        auto raw = workers ? workers->receive(ready.front())
                           : decode_single_page(archive, *page_map.at(ex.page_id));
        if (workers) ready.pop_front();
        if (!raw) return std::unexpected(raw.error());
        digest.update(raw->bytes().subspan(ex.offset_in_page, ex.length));
        progress.advance(ex.length, 1, e.path);
      }
      if (digest.finalize() != e.content_sha256)
        return fail(ErrorCode::FormatError, std::format("File digest mismatch: {}", e.path));
      return {};
    };
    if (split_count == 1 && nthreads > 1 && e.raw_size >= 8 * 1024 * 1024 &&
        std::all_of(e.extents.begin(), e.extents.end(), [&](const auto& ex) {
          const auto* page = page_map.at(ex.page_id);
          return page->raw_size <= 16 * 1024 * 1024 && page->stored_size <= 16 * 1024 * 1024 + 16;
        })) {
      if (auto r = verify_file(&pool, std::min<std::size_t>(4, nthreads)); !r) {
        pool.wait_all();
        progress.finish();
        return std::unexpected(r.error());
      }
    } else {
      pool.submit([verify_file] { return verify_file(nullptr, 0); });
    }
  }
  pool.wait_all();
  progress.finish();
  if (auto err = pool.take_error()) return std::unexpected(*err);

  return VerifyReport{
      .pages_verified = archive.index.pages.size(),
      .entries_verified = archive.index.entries.size(),
      .bytes_verified = total_raw,
  };
}

export [[nodiscard]] inline Result<VerifyReport> verify_archive(
    const fs::path& archive_path, const std::optional<std::string>& password,
    std::size_t threads = 0, bool quiet = false, bool allow_prompt = true) {
  auto h = open_nax_archive_v1(archive_path, password, true, allow_prompt);
  if (!h) return std::unexpected(h.error());

  prepare_page_reads(*h, false, ReadPattern::Normal);
  return verify_contents(*h, threads, quiet);
}

inline Result<ArchiveInfoSummary> check_pending_archive(const fs::path& path, const std::optional<Key256>& key,
                                          std::size_t threads) {
  auto h = open_archive_impl(path, std::nullopt, true, false, key);
  if (!h) return std::unexpected(h.error());
  prepare_page_reads(*h, true, ReadPattern::Normal);
  auto report = verify_contents(*h, threads, true);
  if (!report) return std::unexpected(report.error());
  return summarize_archive(*h);
}

inline std::uint64_t recompute_dead_bytes(const ArchiveIndex& index) {
  std::unordered_set<std::uint32_t> referenced_pages;
  for (const auto& e : index.entries) {
    for (const auto& ex : e.extents) {
      referenced_pages.insert(ex.page_id);
    }
  }
  std::uint64_t dead = 0;
  for (const auto& p : index.pages) {
    if (!referenced_pages.contains(p.page_id)) {
      dead += p.stored_size;
    }
  }
  return dead;
}

inline Result<OpenArchiveHandle> open_for_index_update(const fs::path& path,
    const std::optional<std::string>& password, bool allow_prompt) {
  auto h = open_nax_archive_v1(path, password, true, allow_prompt);
  if (h && h->index.has_unknown_metadata)
    return fail(ErrorCode::Unsupported, "Cannot rewrite an index containing unknown metadata");
  return h;
}

export [[nodiscard]] inline Result<ArchiveInfoSummary> append_archive(
    const fs::path& archive_path,
    std::span<const fs::path> inputs,
    const CreateOptions& opts) {
  auto h = open_for_index_update(archive_path, opts.password, opts.allow_prompt);
  if (!h) return std::unexpected(h.error());

  std::error_code ec;
  const fs::path abs_archive = fs::absolute(archive_path, ec).lexically_normal();
  const fs::path skip_canon = fs::weakly_canonical(abs_archive, ec);
  const std::optional<fs::path> skip_opt = ec ? std::optional<fs::path>{abs_archive} : std::optional<fs::path>{skip_canon};

  auto collected = collect_inputs(inputs, opts.path_opts, skip_opt, opts.capture_xattrs, opts.preview);
  if (!collected) return std::unexpected(collected.error());

  if (opts.preview) {
    std::unordered_set<std::string_view> existing;
    for (const auto& e : h->index.entries) existing.insert(e.path);
    for (const auto& item : *collected) {
      opts.preview->items.push_back({item.archive_path, existing.contains(item.archive_path) ? "replace" : "add",
                                      item.disk_path.string()});
      if (item.meta.kind == EntryKind::Regular) opts.preview->bytes += item.meta.size;
    }
    return ArchiveInfoSummary{};
  }
  {
    std::unordered_set<std::string_view> replacements;
    for (const auto& item : *collected) replacements.insert(item.archive_path);
    retain_hardlinks(h->index, [&](const auto& name) { return replacements.contains(name); });
  }

  // Close read handle before cloning/modifying
  const FileHeader hdr = h->header;
  const std::uint64_t old_idx_offset = h->footer.index_offset;
  ArchiveIndex index = std::move(h->index);
  std::optional<Key256> master_key = h->master_key;
  h->file.close();

  StagingDirectory staging;
  if (auto r = staging.create(archive_path.parent_path()); !r) return std::unexpected(r.error());
  const auto tmp_path = staging.path / "archive";
  auto cloned = clone_or_copy_file(archive_path, tmp_path, old_idx_offset);
  if (!cloned) return std::unexpected(cloned.error());

  auto rw = RandomAccessFile::open(tmp_path, FileOpenMode::ReadWriteExisting);
  if (!rw) {
    fs::remove(tmp_path, ec);
    return std::unexpected(rw.error());
  }
  auto cleanup_tmp = [&]() {
    rw->close();
    std::error_code rem_ec;
    fs::remove(tmp_path, rem_ec);
  };

  std::uint32_t max_pid = 0;
  for (const auto& p : index.pages) {
    max_pid = std::max(max_pid, p.page_id + 1);
  }

  DedupIndex dedup;
  std::unordered_map<std::string, std::size_t> existing_by_path;
  for (std::size_t i = 0; i < index.entries.size(); ++i) {
    existing_by_path[index.entries[i].path] = i;
    const auto& e = index.entries[i];
    if (opts.deduplicate && e.kind == EntryKind::Regular && e.raw_size > 0) {
      dedup.remember(e.raw_size, e.content_sha256, e.extents);
    }
  }

  std::uint64_t total_bytes = 0;
  for (const auto& it : *collected) {
    if (it.meta.kind == EntryKind::Regular) total_bytes += it.meta.size;
  }

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Appending", total_bytes, collected->size(), opts.quiet);

  PagePipelineWriter writer(
      *rw, old_idx_offset, hdr.archive_uuid, master_key,
      hdr.has_encrypted_data(), opts.threads, max_pid,
      std::move(index.groups), std::move(index.pages), &progress);

  for (std::size_t i = 0; i < collected->size(); ++i) {
    writer.prepare(std::span(*collected).subspan(i), opts);
    auto& item = (*collected)[i];
    ArchiveEntry e;
    e.path = std::move(item.archive_path);
    e.kind = item.meta.kind;
    e.link_target = item.meta.symlink_target;
    e.raw_size = item.meta.size;
    e.mtime_ns = item.meta.mtime_ns;
    e.btime_ns = item.meta.btime_ns;
    e.platform_meta = std::move(item.meta);

    if (e.kind == EntryKind::Regular) {
      auto exts = writer.add_regular_file(
          item, e.path, e.platform_meta, opts, opts.deduplicate ? &dedup : nullptr, e.content_sha256);
      if (!exts) {
        progress.finish();
        writer.wait_for_writes();
        cleanup_tmp();
        return std::unexpected(exts.error());
      }
      e.extents = std::move(*exts);
    } else {
      progress.advance(0, 1, e.path);
    }

    if (auto it = existing_by_path.find(e.path); it != existing_by_path.end()) {
      index.entries[it->second] = std::move(e);
    } else {
      existing_by_path.emplace(e.path, index.entries.size());
      index.entries.push_back(std::move(e));
    }
  }

  if (auto fin = writer.finish_all_pages(); !fin) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(fin.error());
  }

  index.groups = writer.take_groups();
  index.pages = writer.take_pages();
  index.dead_bytes = recompute_dead_bytes(index);

  const std::uint64_t new_idx_offset = align_up(writer.write_cursor(), COMPRESSED_PAGE_ALIGNMENT);
  auto ftr = encode_and_write_index_and_footer(*rw, new_idx_offset, hdr, index, master_key);
  if (!ftr) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(ftr.error());
  }
  if (auto s = rw->sync(); !s) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(s.error());
  }
  rw->close();
  progress.finish();

  auto summary = check_pending_archive(tmp_path, master_key, opts.threads);
  if (!summary) return std::unexpected(summary.error());
  fs::rename(tmp_path, archive_path, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("rename failed: {}", ec.message()));
  }
  return summary;
}

export [[nodiscard]] inline Result<std::size_t> remove_entries(
    const fs::path& archive_path,
    std::span<const std::string> patterns,
    const std::optional<std::string>& password,
    bool allow_prompt = true, OperationPlan* preview = nullptr) {
  if (patterns.empty()) {
    return fail(ErrorCode::InvalidArgument, "No entry paths or patterns specified to remove");
  }
  auto h = open_for_index_update(archive_path, password, allow_prompt);
  if (!h) return std::unexpected(h.error());

  const FileHeader hdr = h->header;
  const std::uint64_t old_idx_offset = h->footer.index_offset;
  ArchiveIndex index = std::move(h->index);
  std::optional<Key256> master_key = h->master_key;
  h->file.close();

  retain_hardlinks(index, [&](const auto& name) { return entry_matches_filters(name, patterns); });
  std::vector<ArchiveEntry> kept;
  kept.reserve(index.entries.size());
  std::size_t removed_count = 0;
  for (auto& e : index.entries) {
    if (entry_matches_filters(e.path, patterns)) {
      if (preview) preview->items.push_back({e.path, "remove", {}});
      ++removed_count;
    } else {
      kept.push_back(std::move(e));
    }
  }
  if (preview) return removed_count;
  if (removed_count == 0) {
    return 0;
  }
  index.entries = std::move(kept);
  index.dead_bytes = recompute_dead_bytes(index);

  std::error_code ec;
  StagingDirectory staging;
  if (auto r = staging.create(archive_path.parent_path()); !r) return std::unexpected(r.error());
  const auto tmp_path = staging.path / "archive";
  auto cloned = clone_or_copy_file(archive_path, tmp_path, old_idx_offset);
  if (!cloned) return std::unexpected(cloned.error());

  auto rw = RandomAccessFile::open(tmp_path, FileOpenMode::ReadWriteExisting);
  if (!rw) {
    fs::remove(tmp_path, ec);
    return std::unexpected(rw.error());
  }
  auto ftr = encode_and_write_index_and_footer(*rw, old_idx_offset, hdr, index, master_key);
  if (!ftr) {
    rw->close();
    fs::remove(tmp_path, ec);
    return std::unexpected(ftr.error());
  }
  if (auto s = rw->sync(); !s) {
    rw->close();
    fs::remove(tmp_path, ec);
    return std::unexpected(s.error());
  }
  rw->close();

  auto summary = check_pending_archive(tmp_path, master_key, 0);
  if (!summary) return std::unexpected(summary.error());
  fs::rename(tmp_path, archive_path, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("rename failed: {}", ec.message()));
  }
  return removed_count;
}

export [[nodiscard]] inline Result<ArchiveInfoSummary> compact_archive(
    const fs::path& archive_path, const std::optional<std::string>& password,
    bool quiet = false, bool allow_prompt = true) {
  auto h = open_for_index_update(archive_path, password, allow_prompt);
  if (!h) return std::unexpected(h.error());

  std::unordered_set<std::uint32_t> referenced;
  for (const auto& e : h->index.entries) {
    for (const auto& ex : e.extents) {
      referenced.insert(ex.page_id);
    }
  }

  StagingDirectory staging;
  if (auto r = staging.create(archive_path.parent_path()); !r) return std::unexpected(r.error());
  const auto tmp_path = staging.path / "archive";
  auto out = RandomAccessFile::open(tmp_path, FileOpenMode::CreateTruncateReadWrite);
  if (!out) return std::unexpected(out.error());
  std::error_code ec;
  auto cleanup_tmp = [&]() {
    out->close();
    std::error_code rem_ec;
    fs::remove(tmp_path, rem_ec);
  };

  const auto hdr_bytes = h->header.serialize();
  if (auto w = out->write_at(0, hdr_bytes); !w) {
    cleanup_tmp();
    return std::unexpected(w.error());
  }

  ArchiveIndex new_idx;
  new_idx.dead_bytes = 0;
  new_idx.groups = h->index.groups;
  new_idx.entries = std::move(h->index.entries);

  std::uint64_t write_cursor = FILE_HEADER_SIZE;
  std::uint64_t total_live_stored = 0;
  for (const auto& p : h->index.pages) {
    if (referenced.contains(p.page_id)) total_live_stored += p.stored_size;
  }

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Compacting", total_live_stored, referenced.size(), quiet);

  std::vector<std::byte> buf;
  for (const auto& p : h->index.pages) {
    if (!referenced.erase(p.page_id)) continue;
    buf.resize(static_cast<std::size_t>(p.stored_size));
    if (!buf.empty()) {
      if (auto r = h->file.read_at(p.file_offset, buf); !r) {
        progress.finish();
        cleanup_tmp();
        return std::unexpected(r.error());
      }
    }
    const std::uint64_t alignment =
        (p.codec == CodecId::Store && (p.flags & 1U) == 0)
            ? STORE_PAGE_ALIGNMENT
            : COMPRESSED_PAGE_ALIGNMENT;
    const std::uint64_t new_off = align_up(write_cursor, alignment);
    if (!buf.empty()) {
      if (auto w = out->write_at(new_off, buf); !w) {
        progress.finish();
        cleanup_tmp();
        return std::unexpected(w.error());
      }
    }
    write_cursor = new_off + buf.size();

    PageRecord np = p;
    // The page ID is authenticated by AES-GCM. Only the physical offset changes.
    np.file_offset = new_off;
    new_idx.pages.push_back(np);
    progress.advance(p.stored_size, 1, std::format("page {}", p.page_id));
  }

  if (!referenced.empty()) {
    progress.finish();
    cleanup_tmp();
    return fail(ErrorCode::FormatError, "Entry references a missing page during compaction");
  }

  const std::uint64_t idx_offset = align_up(write_cursor, COMPRESSED_PAGE_ALIGNMENT);
  auto ftr = encode_and_write_index_and_footer(*out, idx_offset, h->header, new_idx, h->master_key);
  if (!ftr) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(ftr.error());
  }
  if (auto s = out->sync(); !s) {
    progress.finish();
    cleanup_tmp();
    return std::unexpected(s.error());
  }
  out->close();
  h->file.close();
  progress.finish();

  auto summary = check_pending_archive(tmp_path, h->master_key, 0);
  if (!summary) return std::unexpected(summary.error());
  fs::rename(tmp_path, archive_path, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("rename failed: {}", ec.message()));
  }
  return summary;
}

export [[nodiscard]] inline Result<void> rekey_archive(
    const fs::path& archive_path,
    const std::optional<std::string>& old_password,
    const std::optional<std::string>& new_password,
    bool allow_prompt = true) {
  auto rf = RandomAccessFile::open(archive_path, FileOpenMode::ReadOnly);
  if (!rf) return std::unexpected(rf.error());
  auto fsz = rf->size();
  if (!fsz) return std::unexpected(fsz.error());
  if (*fsz < FILE_HEADER_SIZE + FILE_FOOTER_SIZE) {
    return fail(ErrorCode::FormatError, "File is smaller than minimum NAX archive size");
  }
  std::array<std::byte, FILE_HEADER_SIZE> hdr_buf{};
  if (auto r = rf->read_at(0, hdr_buf); !r) return std::unexpected(r.error());
  auto hdr = FileHeader::deserialize(hdr_buf);
  if (!hdr) return std::unexpected(hdr.error());
  rf->close();

  if (!hdr->is_encrypted()) {
    return fail(ErrorCode::InvalidArgument, "Archive is not encrypted; cannot change password");
  }

  auto mk = resolve_unlock_key(*hdr, old_password, "Current archive password: ", allow_prompt);
  if (!mk) return std::unexpected(mk.error());

  std::string new_pw;
  if (new_password.has_value()) {
    new_pw = *new_password;
  } else if (!allow_prompt) {
    return fail(ErrorCode::PasswordRequired,
                "New password required (prompting disabled; pass --new-password)");
  } else {
    auto p = prompt_password("New password: ", true);
    if (!p) return std::unexpected(p.error());
    new_pw = std::move(*p);
  }

  FileHeader new_hdr = *hdr;
  if (auto w = wrap_master_key(*mk, new_pw, new_hdr.kdf, new_hdr.wrap_nonce,
                               new_hdr.wrapped_master_key, new_hdr.wrap_tag);
      !w) {
    return std::unexpected(w.error());
  }

  StagingDirectory staging;
  if (auto r = staging.create(archive_path.parent_path()); !r) return std::unexpected(r.error());
  const auto tmp_path = staging.path / "archive";
  auto cloned = clone_or_copy_file(archive_path, tmp_path);
  if (!cloned) return std::unexpected(cloned.error());

  std::error_code ec;
  auto rw = RandomAccessFile::open(tmp_path, FileOpenMode::ReadWriteExisting);
  if (!rw) {
    fs::remove(tmp_path, ec);
    return std::unexpected(rw.error());
  }
  const auto new_hdr_bytes = new_hdr.serialize();
  if (auto w = rw->write_at(0, new_hdr_bytes); !w) {
    rw->close();
    fs::remove(tmp_path, ec);
    return std::unexpected(w.error());
  }
  if (auto s = rw->sync(); !s) {
    rw->close();
    fs::remove(tmp_path, ec);
    return std::unexpected(s.error());
  }
  rw->close();

  auto reopened = open_nax_archive_v1(tmp_path, new_pw, true, false);
  if (!reopened) return std::unexpected(reopened.error());
  if (reopened->master_key != *mk) return fail(ErrorCode::CryptoError, "Rekey verification failed");
  reopened->file.close();
  fs::rename(tmp_path, archive_path, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("rename failed: {}", ec.message()));
  }
  return {};
}

}  // namespace nax
