module;

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

export module nax.cli;

import nax.core;
import nax.platform;
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.ui;
import nax.archive;
import nax.legacy;

namespace nax {

namespace fs = std::filesystem;

inline std::string json_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += std::format("\\u{:04x}", c);
        } else {
          out.push_back(static_cast<char>(c));
        }
    }
  }
  return out;
}

inline std::string entry_kind_str(EntryKind k) {
  switch (k) {
    case EntryKind::Regular: return "file";
    case EntryKind::Directory: return "dir";
    case EntryKind::Symlink: return "symlink";
    case EntryKind::Hardlink: return "hardlink";
  }
  return "unknown";
}

inline std::string format_posix_mode(const ArchiveEntry& e) {
  std::string s(10, '-');
  if (e.kind == EntryKind::Directory) s[0] = 'd';
  else if (e.kind == EntryKind::Symlink) s[0] = 'l';
  else if (e.kind == EntryKind::Hardlink) s[0] = 'h';

  if (!e.platform_meta.has_posix) {
    if (e.platform_meta.has_win_attrs) {
      s[1] = 'r';
      s[2] = (e.platform_meta.win_attrs & 0x01U) ? '-' : 'w';
      s[3] = (e.kind == EntryKind::Directory) ? 'x' : '-';
    }
    return s;
  }
  const std::uint32_t m = e.platform_meta.posix_mode;
  s[1] = (m & 0400U) ? 'r' : '-';
  s[2] = (m & 0200U) ? 'w' : '-';
  s[3] = (m & 0100U) ? ((m & 04000U) ? 's' : 'x') : ((m & 04000U) ? 'S' : '-');
  s[4] = (m & 0040U) ? 'r' : '-';
  s[5] = (m & 0020U) ? 'w' : '-';
  s[6] = (m & 0010U) ? ((m & 02000U) ? 's' : 'x') : ((m & 02000U) ? 'S' : '-');
  s[7] = (m & 0004U) ? 'r' : '-';
  s[8] = (m & 0002U) ? 'w' : '-';
  s[9] = (m & 0001U) ? ((m & 01000U) ? 't' : 'x') : ((m & 01000U) ? 'T' : '-');
  return s;
}

inline std::string format_mtime(std::int64_t ns) {
  if (ns <= 0) return "-";
  const std::time_t sec = static_cast<std::time_t>(ns / 1'000'000'000LL);
  std::tm tm_buf{};
#if defined(_WIN32)
  localtime_s(&tm_buf, &sec);
#else
  localtime_r(&sec, &tm_buf);
#endif
  char buf[32]{};
  std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M", &tm_buf);
  return std::string(buf);
}

inline bool looks_like_legacy_filename(const fs::path& p) {
  const std::string low = to_ascii_lower(p.filename().string());
  for (std::string_view suffix : {".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4",
                                  ".tgz", ".tbz2", ".txz", ".tzst", ".tar", ".zip", ".7z"}) {
    if (low.ends_with(suffix)) return true;
  }
  return false;
}

inline void print_tree_view(std::span<const ArchiveEntry> entries, const Style& st) {
  struct TreeNode {
    std::string name;
    const ArchiveEntry* entry = nullptr;
    std::map<std::string, std::unique_ptr<TreeNode>> children;
  };
  TreeNode root;
  for (const auto& e : entries) {
    TreeNode* cur = &root;
    std::string_view p = e.path;
    while (!p.empty() && p.front() == '/') p.remove_prefix(1);
    while (!p.empty()) {
      const std::size_t slash = p.find('/');
      std::string seg(slash == std::string_view::npos ? p : p.substr(0, slash));
      if (!seg.empty()) {
        auto& child = cur->children[seg];
        if (!child) {
          child = std::make_unique<TreeNode>();
          child->name = seg;
        }
        cur = child.get();
      }
      if (slash == std::string_view::npos) break;
      p.remove_prefix(slash + 1);
    }
    cur->entry = &e;
  }

  auto dfs = [&](auto& self, const TreeNode& node, const std::string& prefix) -> void {
    std::size_t idx = 0;
    const std::size_t total = node.children.size();
    for (const auto& [name, child] : node.children) {
      const bool last = (++idx == total);
      const std::string connector = last ? "└── " : "├── ";
      std::string label = name;
      std::string suffix;
      if (child->entry) {
        if (child->entry->kind == EntryKind::Directory) {
          label = st.cyan(name + "/");
        } else if (child->entry->kind == EntryKind::Symlink) {
          label = st.yellow(name);
          suffix = st.dim(" -> " + child->entry->link_target);
        } else if (child->entry->kind == EntryKind::Hardlink) {
          label = st.green(name);
          suffix = st.dim(" => " + child->entry->link_target);
        } else {
          suffix = st.dim(std::format(" ({})", format_bytes(child->entry->raw_size)));
        }
      } else {
        label = st.cyan(name + "/");
      }
      std::cout << prefix << connector << label << suffix << '\n';
      if (!child->children.empty()) {
        self(self, *child, prefix + (last ? "    " : "│   "));
      }
    }
  };
  dfs(dfs, root, "");
}

inline void print_entries(
    std::span<const ArchiveEntry> entries,
    const ListOptions& opts,
    const std::unordered_map<std::uint32_t, PageRecord>* pages,
    const std::unordered_map<std::uint32_t, GroupRecord>* groups,
    const Style& st) {
  if (opts.view == ListOptions::View::Json) {
    std::cout << "[\n";
    for (std::size_t i = 0; i < entries.size(); ++i) {
      const auto& e = entries[i];
      std::string grp_name;
      if (pages && groups && !e.extents.empty()) {
        if (auto pit = pages->find(e.extents[0].page_id); pit != pages->end()) {
          if (auto git = groups->find(pit->second.group_id); git != groups->end()) {
            grp_name = git->second.name;
          }
        }
      }
      std::cout << "  {"
                << "\"path\":\"" << json_escape(e.path) << "\","
                << "\"kind\":\"" << entry_kind_str(e.kind) << "\","
                << "\"size\":" << e.raw_size << ","
                << "\"mtime_ns\":" << e.mtime_ns << ","
                << "\"link_target\":\"" << json_escape(e.link_target) << "\","
                << "\"group\":\"" << json_escape(grp_name) << "\","
                << "\"sha256\":\"" << (e.kind == EntryKind::Regular ? to_hex(e.content_sha256) : "") << "\""
                << "}";
      if (i + 1 < entries.size()) std::cout << ",";
      std::cout << "\n";
    }
    std::cout << "]\n";
    return;
  }

  if (opts.view == ListOptions::View::Tree) {
    print_tree_view(entries, st);
    return;
  }

  if (opts.view == ListOptions::View::Compact) {
    for (const auto& e : entries) {
      if (e.kind == EntryKind::Directory) {
        std::cout << st.cyan(e.path + "/") << '\n';
      } else if (e.kind == EntryKind::Symlink) {
        std::cout << st.yellow(e.path) << st.dim(" -> " + e.link_target) << '\n';
      } else if (e.kind == EntryKind::Hardlink) {
        std::cout << st.green(e.path) << st.dim(" => " + e.link_target) << '\n';
      } else {
        std::cout << e.path << '\n';
      }
    }
    return;
  }

  // Long view
  for (const auto& e : entries) {
    std::string grp = "-";
    if (pages && groups && !e.extents.empty()) {
      if (auto pit = pages->find(e.extents[0].page_id); pit != pages->end()) {
        if (auto git = groups->find(pit->second.group_id); git != groups->end()) {
          grp = git->second.name;
        }
      }
    }
    const std::string mode = format_posix_mode(e);
    const std::string sz = (e.kind == EntryKind::Directory) ? "-" : format_bytes(e.raw_size);
    const std::string mt = format_mtime(e.mtime_ns);
    const std::string sha_prefix = (e.kind == EntryKind::Regular && e.raw_size > 0)
                                       ? to_hex(std::span<const std::byte>(e.content_sha256.data(), 4))
                                       : "-";
    std::string extra;
    if (e.kind == EntryKind::Symlink) extra = " -> " + e.link_target;
    else if (e.kind == EntryKind::Hardlink) extra = " => " + e.link_target;
    std::cout << std::format("{}  {:>10}  {:7}  {:16}  {:8}  {}{}\n",
                             mode, sz, grp, mt, sha_prefix, e.path, extra);
  }
}

inline void print_info_summary(const ArchiveInfoSummary& s, const fs::path& path, const Style& st) {
  std::cout << st.bold("NAX Archive: ") << path.string() << '\n';
  std::cout << std::format("  Format:      v{}.{}\n", s.version_major, s.version_minor);
  std::cout << std::format("  UUID:        {}\n", to_hex(s.archive_uuid));
  if (s.encrypted_data || s.encrypted_index) {
    const char* kdf_name = (s.kdf_alg == KdfAlg::Argon2id) ? "Argon2id" : "Scrypt";
    std::cout << std::format("  Encryption:  AES-256-GCM (data={}, index={}, KDF={} {} MiB t={} p={})\n",
                             s.encrypted_data ? "yes" : "no",
                             s.encrypted_index ? "yes" : "no",
                             kdf_name, s.kdf_mem_kib / 1024, s.kdf_iterations, s.kdf_lanes);
  } else {
    std::cout << "  Encryption:  none\n";
  }
  std::cout << std::format("  Entries:     {} files, {} dirs, {} symlinks, {} hardlinks\n",
                           s.regular_count, s.dir_count, s.symlink_count, s.hardlink_count);
  std::cout << std::format("  Logical raw: {} | Unique page raw: {} (dedup saved {})\n",
                           format_bytes(s.logical_raw_bytes),
                           format_bytes(s.total_page_raw_bytes),
                           format_bytes(s.dedup_saved_bytes));
  std::cout << std::format("  Archive sz:  {} (overall ratio {}, dead space {})\n",
                           format_bytes(s.file_size),
                           format_ratio(s.file_size, std::max<std::uint64_t>(1, s.logical_raw_bytes)),
                           format_bytes(s.dead_bytes));
  if (!s.group_stats.empty()) {
    std::cout << "\n  Groups:\n";
    std::cout << "  ID  Name      Codec   Lvl  Pages  Raw           Stored        Ratio\n";
    for (const auto& gs : s.group_stats) {
      std::cout << std::format("  {:<2}  {:<8}  {:<6}  {:>3}  {:>5}  {:<12}  {:<12}  {}\n",
                               gs.group.group_id,
                               gs.group.name,
                               codec_name(gs.group.default_codec),
                               gs.group.codec_level,
                               gs.page_count,
                               format_bytes(gs.raw_bytes),
                               format_bytes(gs.stored_bytes),
                               format_ratio(gs.stored_bytes, gs.raw_bytes));
    }
  }
}

inline void print_help() {
  std::cout << "nax " << NAX_VERSION << " - Modern archive tool (C++23 Modules / Zstd / AES-256-GCM / CoW)\n\n"
            << "Usage:\n"
            << "  nax c|compress <archive.nax> <inputs...> [options]\n"
            << "  nax d|decompress <archive> [filters...] [options]   (supports .nax and .tar.*/.zip/.7z)\n"
            << "  nax l|list <archive> [filters...] [--long|-v] [--tree] [--json]\n"
            << "  nax a|append <archive.nax> <inputs...> [options]\n"
            << "  nax rm|remove <archive.nax> <paths-or-globs...>\n"
            << "  nax info <archive.nax>\n"
            << "  nax t|verify <archive.nax>\n"
            << "  nax compact <archive.nax>\n"
            << "  nax passwd <archive.nax> [--password <old>] [--new-password <new>]\n\n"
            << "Common Options:\n"
            << "  -C, --chdir <dir>          Base directory for inputs (create/append) or extract target (d)\n"
            << "  -o, --out <dir>            Destination directory for extraction (default: .)\n"
            << "  -e, --encrypt              Encrypt archive pages and index with AES-256-GCM + Argon2id\n"
            << "  --plaintext-index          With -e, leave file index unencrypted so `list` needs no password\n"
            << "  --password <pw>            Password (or set NAX_PASSWORD env var)\n"
            << "  --no-input                 Do not prompt interactively for passwords\n"
            << "  -l, --level <0..22>        Override Zstd compression level (0 = store)\n"
            << "  -j, --threads <N>          Worker thread count (default: all cores)\n"
            << "  --git-ignore               Respect .gitignore/.naxignore and skip .git/.DS_Store\n"
            << "  --keep-parents             Keep parent directory components instead of stripping to common root\n"
            << "  --strip-components <N>     Strip N leading path components on create\n"
            << "  -P, --absolute-paths       Preserve/allow leading '/' absolute paths and external symlinks\n"
            << "  --no-smart-group           Disable entropy/magic smart grouping (use single .uniform group)\n"
            << "  --no-dedup                 Disable SHA-256 content deduplication\n"
            << "  --no-smart-dir             Extract multi-root archives directly without anti-tar-bomb subdir\n"
            << "  -p, --preserve-permissions Restore setuid/setgid bits and ownership (when root)\n"
            << "  --no-xattrs                Do not capture or restore extended attributes (xattr)\n"
            << "  -q, --quiet                Suppress progress bar and summary output\n"
            << "  -h, --help                 Show this help\n"
            << "  -V, --version              Show version\n";
}

inline Result<std::uint32_t> parse_byte_size(std::string_view s) {
  if (s.empty()) return fail(ErrorCode::InvalidArgument, "Empty size argument");
  std::uint64_t mult = 1;
  char last = static_cast<char>(std::toupper(static_cast<unsigned char>(s.back())));
  if (last == 'K') { mult = 1024; s.remove_suffix(1); }
  else if (last == 'M') { mult = 1024ULL * 1024ULL; s.remove_suffix(1); }
  else if (last == 'G') { mult = 1024ULL * 1024ULL * 1024ULL; s.remove_suffix(1); }
  std::uint64_t val = 0;
  for (char c : s) {
    if (c < '0' || c > '9') return fail(ErrorCode::InvalidArgument, std::format("Invalid size '{}'", s));
    val = val * 10 + static_cast<std::uint64_t>(c - '0');
  }
  return static_cast<std::uint32_t>(val * mult);
}

export [[nodiscard]] inline int run_cli(int argc, char** argv) {
  const TerminalInfo out_term = detect_terminal(false);
  const Style out_style(out_term.color_enabled);
  const TerminalInfo err_term = detect_terminal(true);
  const Style err_style(err_term.color_enabled);

  auto report_err = [&](const Error& e) -> int {
    std::cerr << err_style.red("error") << " [" << error_code_name(e.code) << "]: "
              << e.message << '\n';
    return 1;
  };

  if (argc < 2) {
    print_help();
    return 1;
  }

  std::string_view cmd = argv[1];
  if (cmd == "-h" || cmd == "--help" || cmd == "help") {
    print_help();
    return 0;
  }
  if (cmd == "-V" || cmd == "--version" || cmd == "version") {
    std::cout << "nax " << NAX_VERSION << '\n';
    return 0;
  }

  CreateOptions copts;
  ExtractOptions eopts;
  ListOptions lopts;
  std::optional<std::string> new_password;
  bool force_format = false;
  bool quiet = false;
  std::vector<std::string> positionals;

  for (int i = 2; i < argc; ++i) {
    std::string_view arg = argv[i];
    auto need_val = [&](std::string_view flag) -> Result<std::string> {
      if (i + 1 >= argc) return fail(ErrorCode::InvalidArgument, std::format("Missing value for {}", flag));
      return std::string(argv[++i]);
    };

    if (arg == "-h" || arg == "--help") {
      print_help();
      return 0;
    } else if (arg == "-C" || arg == "--chdir") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      copts.path_opts.chdir = fs::path(*v);
      eopts.dest_dir = fs::path(*v);
    } else if (arg == "-o" || arg == "--out" || arg == "--output") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      eopts.dest_dir = fs::path(*v);
    } else if (arg == "--keep-parents") {
      copts.path_opts.keep_parents = true;
    } else if (arg == "--strip-components") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      copts.path_opts.strip_components = static_cast<std::size_t>(std::stoull(*v));
    } else if (arg == "-P" || arg == "--absolute-paths") {
      copts.path_opts.preserve_absolute = true;
      eopts.allow_absolute = true;
    } else if (arg == "--git-ignore") {
      copts.path_opts.respect_gitignore = true;
    } else if (arg == "--no-smart-group") {
      copts.smart_group = false;
    } else if (arg == "--no-dedup") {
      copts.deduplicate = false;
    } else if (arg == "--no-xattrs") {
      copts.capture_xattrs = false;
      eopts.restore_xattrs = false;
    } else if (arg == "--no-smart-dir") {
      eopts.smart_dir = false;
    } else if (arg == "-p" || arg == "--preserve-permissions") {
      eopts.preserve_privileged_perms = true;
    } else if (arg == "-l" || arg == "--level") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      copts.level_override = static_cast<std::int16_t>(std::stoi(*v));
    } else if (arg == "--page-size") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      auto psz = parse_byte_size(*v);
      if (!psz) return report_err(psz.error());
      copts.page_size_override = *psz;
    } else if (arg == "-e" || arg == "--encrypt") {
      copts.encrypt = true;
    } else if (arg == "--plaintext-index") {
      copts.encrypt_index = false;
    } else if (arg == "--password") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      copts.password = *v;
      eopts.password = *v;
      lopts.password = *v;
    } else if (arg == "--new-password") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      new_password = *v;
    } else if (arg == "-j" || arg == "--threads") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      const std::size_t n = static_cast<std::size_t>(std::stoull(*v));
      copts.threads = n;
      eopts.threads = n;
    } else if (arg == "-q" || arg == "--quiet") {
      quiet = true;
      copts.quiet = true;
      eopts.quiet = true;
    } else if (arg == "--long" || arg == "-v") {
      lopts.view = ListOptions::View::Long;
    } else if (arg == "--tree") {
      lopts.view = ListOptions::View::Tree;
    } else if (arg == "--json") {
      lopts.view = ListOptions::View::Json;
    } else if (arg == "--force-format") {
      force_format = true;
    } else if (arg == "--no-input") {
      copts.allow_prompt = false;
      eopts.allow_prompt = false;
      lopts.allow_prompt = false;
    } else if (arg.starts_with("-") && arg != "-") {
      return report_err(make_error(ErrorCode::InvalidArgument, std::format("Unknown option '{}'", arg)));
    } else {
      positionals.emplace_back(arg);
    }
  }

  if (cmd == "c" || cmd == "compress" || cmd == "create") {
    if (positionals.size() < 2) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax c <archive.nax> <inputs...>"));
    }
    const fs::path archive_path(positionals[0]);
    if (!force_format && looks_like_legacy_filename(archive_path)) {
      return report_err(make_error(
          ErrorCode::Unsupported,
          std::format("Refusing to create legacy format '{}': nax only creates .nax archives "
                      "(use .nax extension, or --force-format to write .nax format anyway).",
                      archive_path.string())));
    }
    std::vector<fs::path> inputs;
    for (std::size_t i = 1; i < positionals.size(); ++i) inputs.emplace_back(positionals[i]);

    auto res = create_archive(archive_path, inputs, copts);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Created ") << archive_path.string()
                << std::format(" ({} entries, {} -> {}, ratio {})\n",
                               res->regular_count + res->dir_count + res->symlink_count + res->hardlink_count,
                               format_bytes(res->logical_raw_bytes),
                               format_bytes(res->file_size),
                               format_ratio(res->file_size, std::max<std::uint64_t>(1, res->logical_raw_bytes)));
    }
    return 0;
  }

  if (cmd == "d" || cmd == "x" || cmd == "decompress" || cmd == "extract") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax d <archive> [filters...]"));
    }
    const fs::path archive_path(positionals[0]);
    for (std::size_t i = 1; i < positionals.size(); ++i) eopts.filters.push_back(positionals[i]);

    Result<std::size_t> res = is_nax_archive_file(archive_path)
        ? extract_archive(archive_path, eopts)
        : extract_legacy_archive(archive_path, eopts);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Extracted ") << *res << " entries from "
                << archive_path.string() << '\n';
    }
    return 0;
  }

  if (cmd == "l" || cmd == "ls" || cmd == "list") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax list <archive> [filters...]"));
    }
    const fs::path archive_path(positionals[0]);
    for (std::size_t i = 1; i < positionals.size(); ++i) lopts.filters.push_back(positionals[i]);

    if (is_nax_archive_file(archive_path)) {
      std::unordered_map<std::uint32_t, PageRecord> pages;
      std::unordered_map<std::uint32_t, GroupRecord> groups;
      auto entries = read_archive_entries_for_list(archive_path, lopts, &pages, &groups);
      if (!entries) return report_err(entries.error());
      print_entries(*entries, lopts, &pages, &groups, out_style);
    } else {
      auto entries = list_legacy_archive(archive_path, lopts.filters);
      if (!entries) return report_err(entries.error());
      print_entries(*entries, lopts, nullptr, nullptr, out_style);
    }
    return 0;
  }

  if (cmd == "a" || cmd == "append") {
    if (positionals.size() < 2) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax append <archive.nax> <inputs...>"));
    }
    const fs::path archive_path(positionals[0]);
    std::vector<fs::path> inputs;
    for (std::size_t i = 1; i < positionals.size(); ++i) inputs.emplace_back(positionals[i]);
    auto res = append_archive(archive_path, inputs, copts);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Appended ") << "to " << archive_path.string()
                << std::format(" (now {} files, archive size {})\n",
                               res->regular_count, format_bytes(res->file_size));
    }
    return 0;
  }

  if (cmd == "rm" || cmd == "remove") {
    if (positionals.size() < 2) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax rm <archive.nax> <patterns...>"));
    }
    const fs::path archive_path(positionals[0]);
    std::vector<std::string> patterns(positionals.begin() + 1, positionals.end());
    auto res = remove_entries(archive_path, patterns, copts.password, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Removed ") << *res << " entries from "
                << archive_path.string() << '\n';
    }
    return 0;
  }

  if (cmd == "info") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax info <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = inspect_archive(archive_path, lopts.password, lopts.allow_prompt);
    if (!res) return report_err(res.error());
    print_info_summary(*res, archive_path, out_style);
    return 0;
  }

  if (cmd == "t" || cmd == "test" || cmd == "verify") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax verify <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = verify_archive(archive_path, copts.password, copts.threads, quiet, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Verified OK: ")
                << std::format("{} pages, {} entries ({})\n",
                               res->pages_verified, res->entries_verified,
                               format_bytes(res->bytes_verified));
    }
    return 0;
  }

  if (cmd == "compact" || cmd == "gc") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax compact <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = compact_archive(archive_path, copts.password, quiet, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Compacted ") << archive_path.string()
                << std::format(" (size {}, dead space 0 B)\n", format_bytes(res->file_size));
    }
    return 0;
  }

  if (cmd == "passwd" || cmd == "rekey") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax passwd <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = rekey_archive(archive_path, copts.password, new_password, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (!quiet) {
      std::cout << out_style.green("Updated password for ") << archive_path.string() << '\n';
    }
    return 0;
  }

  return report_err(make_error(ErrorCode::InvalidArgument,
                               std::format("Unknown command '{}' (run `nax --help`)", cmd)));
}

}  // namespace nax
