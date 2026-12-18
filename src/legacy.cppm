module;

#include <archive.h>
#include <archive_entry.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

export module nax.legacy;

import nax.core;
import nax.platform;
import nax.format;
import nax.classifier;
import nax.ui;
import nax.archive;

namespace nax {

namespace fs = std::filesystem;

struct ArchiveReadDeleter {
  void operator()(struct archive* a) const noexcept {
    if (a) archive_read_free(a);
  }
};

inline Result<std::unique_ptr<struct archive, ArchiveReadDeleter>> open_libarchive_reader(
    const fs::path& path) {
  std::unique_ptr<struct archive, ArchiveReadDeleter> a(archive_read_new());
  if (!a) {
    return fail(ErrorCode::LegacyArchiveError, "archive_read_new() failed");
  }
  archive_read_support_filter_all(a.get());
  archive_read_support_format_all(a.get());
#if defined(_WIN32)
  const int rc = archive_read_open_filename_w(a.get(), path.c_str(), 65536);
#else
  const int rc = archive_read_open_filename(a.get(), path.c_str(), 65536);
#endif
  if (rc != ARCHIVE_OK) {
    const char* err = archive_error_string(a.get());
    return fail(ErrorCode::LegacyArchiveError,
                std::format("Failed to open archive '{}': {}",
                            path.string(), err ? err : "unknown error"));
  }
  return a;
}

inline std::string normalize_legacy_path(std::string_view raw) {
  while (raw.starts_with("./")) raw.remove_prefix(2);
  while (!raw.empty() && raw.back() == '/') raw.remove_suffix(1);
  return std::string(raw);
}

inline bool legacy_matches_filters(std::string_view path, std::span<const std::string> filters) {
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

inline ArchiveEntry entry_from_libarchive(struct archive_entry* ae) {
  ArchiveEntry e;
  const char* p = archive_entry_pathname_utf8(ae);
  if (!p) p = archive_entry_pathname(ae);
  e.path = normalize_legacy_path(p ? p : "");

  const mode_t ftype = archive_entry_filetype(ae);
  if (const char* hl = archive_entry_hardlink_utf8(ae)) {
    e.kind = EntryKind::Hardlink;
    e.link_target = normalize_legacy_path(hl);
  } else if (const char* hl_a = archive_entry_hardlink(ae)) {
    e.kind = EntryKind::Hardlink;
    e.link_target = normalize_legacy_path(hl_a);
  } else if (ftype == AE_IFDIR) {
    e.kind = EntryKind::Directory;
  } else if (ftype == AE_IFLNK) {
    e.kind = EntryKind::Symlink;
    const char* sl = archive_entry_symlink_utf8(ae);
    if (!sl) sl = archive_entry_symlink(ae);
    e.link_target = sl ? sl : "";
  } else {
    e.kind = EntryKind::Regular;
    const la_int64_t sz = archive_entry_size(ae);
    e.raw_size = sz > 0 ? static_cast<std::uint64_t>(sz) : 0;
  }

  if (archive_entry_mtime_is_set(ae)) {
    e.mtime_ns = static_cast<std::int64_t>(archive_entry_mtime(ae)) * 1'000'000'000LL +
                 static_cast<std::int64_t>(archive_entry_mtime_nsec(ae));
  }
  e.platform_meta.kind = e.kind;
  e.platform_meta.size = e.raw_size;
  e.platform_meta.mtime_ns = e.mtime_ns;
  e.platform_meta.has_posix = true;
  e.platform_meta.posix_mode = static_cast<std::uint32_t>(archive_entry_perm(ae));
  e.platform_meta.uid = static_cast<std::uint32_t>(archive_entry_uid(ae));
  e.platform_meta.gid = static_cast<std::uint32_t>(archive_entry_gid(ae));
  if (const char* u = archive_entry_uname(ae)) e.platform_meta.uname = u;
  if (const char* g = archive_entry_gname(ae)) e.platform_meta.gname = g;
  e.platform_meta.symlink_target = e.link_target;
  return e;
}

export [[nodiscard]] inline Result<std::vector<ArchiveEntry>> list_legacy_archive(
    const fs::path& archive_path, std::span<const std::string> filters = {}) {
  auto ar = open_libarchive_reader(archive_path);
  if (!ar) return std::unexpected(ar.error());

  std::vector<ArchiveEntry> out;
  struct archive_entry* ae = nullptr;
  while (true) {
    const int rc = archive_read_next_header(ar->get(), &ae);
    if (rc == ARCHIVE_EOF) break;
    if (rc < ARCHIVE_WARN) {
      const char* err = archive_error_string(ar->get());
      return fail(ErrorCode::LegacyArchiveError,
                  std::format("libarchive read error: {}", err ? err : "unknown"));
    }
    ArchiveEntry e = entry_from_libarchive(ae);
    archive_read_data_skip(ar->get());
    if (e.path.empty() || e.path == ".") continue;
    if (legacy_matches_filters(e.path, filters)) {
      out.push_back(std::move(e));
    }
  }
  return out;
}

inline std::string strip_legacy_archive_stem(const fs::path& p) {
  std::string name = p.filename().string();
  const std::string low = to_ascii_lower(name);
  for (std::string_view suffix : {".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4",
                                  ".tgz", ".tbz2", ".txz", ".tzst", ".tar", ".zip", ".7z"}) {
    if (low.ends_with(suffix)) {
      name.resize(name.size() - suffix.size());
      return name;
    }
  }
  return p.stem().string();
}

export [[nodiscard]] inline Result<std::size_t> extract_legacy_archive(
    const fs::path& archive_path, const ExtractOptions& opts) {
  // Pass 1: Scan headers, compute total bytes & smart-dir, and validate ALL paths before writing
  auto scanned = list_legacy_archive(archive_path, opts.filters);
  if (!scanned) return std::unexpected(scanned.error());
  if (scanned->empty()) return 0;

  fs::path dest_root = opts.dest_dir;
  if (opts.smart_dir && opts.filters.empty()) {
    std::unordered_set<std::string> top_comps;
    for (const auto& e : *scanned) {
      std::string_view p = e.path;
      while (!p.empty() && p.front() == '/') p.remove_prefix(1);
      const std::size_t slash = p.find('/');
      top_comps.emplace(slash == std::string_view::npos ? p : p.substr(0, slash));
    }
    if (top_comps.size() > 1) {
      std::string stem = strip_legacy_archive_stem(archive_path);
      if (!stem.empty()) dest_root /= stem;
    }
  }

  std::uint64_t total_bytes = 0;
  for (const auto& e : *scanned) {
    auto tp = validate_extract_path(e.path, dest_root, opts.allow_absolute);
    if (!tp) return std::unexpected(tp.error());
    if (e.kind == EntryKind::Symlink) {
      if (auto sv = validate_symlink_target(*tp, e.link_target, dest_root, opts.allow_absolute); !sv) {
        return std::unexpected(sv.error());
      }
    } else if (e.kind == EntryKind::Hardlink) {
      auto hp = validate_extract_path(e.link_target, dest_root, opts.allow_absolute);
      if (!hp) return std::unexpected(hp.error());
    } else if (e.kind == EntryKind::Regular) {
      total_bytes += e.raw_size;
    }
    if (auto r = check_destination(opts, e, *tp); !r) return std::unexpected(r.error());
  }
  if (opts.preview) return scanned->size();

  std::error_code ec;
  fs::create_directories(dest_root, ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("create_directories '{}': {}", dest_root.string(), ec.message()));
  }

  // Pass 2: Extract entries
  auto ar = open_libarchive_reader(archive_path);
  if (!ar) return std::unexpected(ar.error());

  const TerminalInfo term = detect_terminal(true);
  ProgressTracker progress(term, "Extracting", total_bytes, scanned->size(), opts.quiet);

  struct DeferredMeta {
    fs::path path;
    NativeMetadata meta;
    std::string archive_path;
  };
  std::vector<DeferredMeta> deferred_dirs;
  std::vector<ArchiveEntry> deferred_hardlinks;
  std::size_t extracted = 0;

  struct archive_entry* ae = nullptr;
  while (true) {
    const int rc = archive_read_next_header(ar->get(), &ae);
    if (rc == ARCHIVE_EOF) break;
    if (rc < ARCHIVE_WARN) {
      progress.finish();
      const char* err = archive_error_string(ar->get());
      return fail(ErrorCode::LegacyArchiveError,
                  std::format("libarchive read error: {}", err ? err : "unknown"));
    }

    ArchiveEntry e = entry_from_libarchive(ae);
    if (e.path.empty() || e.path == "." || !legacy_matches_filters(e.path, opts.filters)) {
      archive_read_data_skip(ar->get());
      continue;
    }

    auto tp = validate_extract_path(e.path, dest_root, opts.allow_absolute);
    if (!tp) {
      progress.finish();
      return std::unexpected(tp.error());
    }

    if (e.kind == EntryKind::Directory) {
      bool created = fs::create_directories(*tp, ec);
      if (ec) {
        progress.finish();
        return fail(ErrorCode::IoError, std::format("create_directories '{}': {}", tp->string(), ec.message()));
      }
      if (!opts.no_clobber || created) deferred_dirs.push_back(DeferredMeta{*tp, e.platform_meta, e.path});
      archive_read_data_skip(ar->get());
      progress.advance(0, 1, e.path);
    } else if (e.kind == EntryKind::Symlink) {
      if (tp->has_parent_path()) fs::create_directories(tp->parent_path(), ec);
      if (auto r = create_symlink_native(fs::path(e.link_target), *tp, false, !opts.no_clobber); !r) {
        progress.finish();
        return std::unexpected(r.error());
      }
      (void)apply_native_metadata(*tp, e.platform_meta, {}, opts.preserve_privileged_perms, false);
      archive_read_data_skip(ar->get());
      progress.advance(0, 1, e.path);
    } else if (e.kind == EntryKind::Hardlink) {
      deferred_hardlinks.push_back(std::move(e));
      archive_read_data_skip(ar->get());
    } else if (e.kind == EntryKind::Regular) {
      if (tp->has_parent_path()) fs::create_directories(tp->parent_path(), ec);
      auto wf = RandomAccessFile::open(*tp, opts.no_clobber ? FileOpenMode::CreateExclusive : FileOpenMode::CreateTruncateReadWrite);
      if (!wf) {
        progress.finish();
        return std::unexpected(wf.error());
      }
      std::array<std::byte, 64> hint{};
      std::size_t hint_len = 0;

      const void* buff = nullptr;
      std::size_t size = 0;
      la_int64_t offset = 0;
      while (true) {
        const int dr = archive_read_data_block(ar->get(), &buff, &size, &offset);
        if (dr == ARCHIVE_EOF) break;
        if (dr < ARCHIVE_WARN) {
          wf->close();
          progress.finish();
          const char* err = archive_error_string(ar->get());
          return fail(ErrorCode::LegacyArchiveError,
                      std::format("libarchive read data error: {}", err ? err : "unknown"));
        }
        if (size > 0 && buff != nullptr) {
          const auto span = std::span<const std::byte>(static_cast<const std::byte*>(buff), size);
          if (offset == 0 && hint_len == 0) {
            hint_len = std::min<std::size_t>(64, size);
            std::memcpy(hint.data(), buff, hint_len);
          }
          if (auto w = wf->write_at(static_cast<std::uint64_t>(offset), span); !w) {
            wf->close();
            progress.finish();
            return std::unexpected(w.error());
          }
          progress.advance(size, 0, e.path);
        }
      }
      if (e.raw_size > 0) {
        (void)wf->truncate(e.raw_size);
      }
      wf->close();
      if (auto r = apply_native_metadata(
              *tp, e.platform_meta, std::span<const std::byte>(hint.data(), hint_len),
              opts.preserve_privileged_perms, false);
          !r) {
        progress.finish();
        return std::unexpected(r.error());
      }
      progress.advance(0, 1, e.path);
    }
    ++extracted;
  }

  for (const auto& hl : deferred_hardlinks) {
    auto tp = validate_extract_path(hl.path, dest_root, opts.allow_absolute);
    auto hp = validate_extract_path(hl.link_target, dest_root, opts.allow_absolute);
    if (!tp || !hp) {
      progress.finish();
      return fail(ErrorCode::SecurityViolation, "Hardlink path validation failed");
    }
    if (tp->has_parent_path()) fs::create_directories(tp->parent_path(), ec);
    if (auto r = create_hardlink_native(*hp, *tp, !opts.no_clobber); !r) {
      progress.finish();
      return std::unexpected(r.error());
    }
    progress.advance(0, 1, hl.path);
  }

  std::sort(deferred_dirs.begin(), deferred_dirs.end(), [](const DeferredMeta& a, const DeferredMeta& b) {
    return a.archive_path.size() > b.archive_path.size();
  });
  for (const auto& d : deferred_dirs) {
    if (auto r = apply_native_metadata(d.path, d.meta, {}, opts.preserve_privileged_perms, false); !r) {
      progress.finish();
      return std::unexpected(r.error());
    }
  }

  progress.finish();
  return extracted;
}

}  // namespace nax
