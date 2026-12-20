module;

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <format>
#include <iostream>
#include <limits>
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
import nax.completion;
import nax.platform;
import nax.source;
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.ui;
import nax.archive;
import nax.query;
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
  if (opts.view == ListOptions::View::Json || opts.view == ListOptions::View::JsonLines) {
    const bool lines = opts.view == ListOptions::View::JsonLines;
    if (!lines) std::cout << "[\n";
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
      const auto digest = pages && e.kind == EntryKind::Regular ? to_hex(e.content_sha256) : "";
      std::cout << "  {"
                << "\"path\":\"" << json_escape(e.path) << "\","
                << "\"kind\":\"" << entry_kind_str(e.kind) << "\","
                << "\"size\":" << e.raw_size << ","
                << "\"mtime_ns\":" << e.mtime_ns << ","
                << "\"link_target\":\"" << json_escape(e.link_target) << "\","
                << "\"group\":\"" << json_escape(grp_name) << "\","
                << "\"sha256\":\"" << (e.page_digest ? std::string_view{} : digest) << "\","
                << "\"page_sha256\":\"" << (e.page_digest ? digest : std::string_view{}) << "\""
                << "}";
      if (!lines && i + 1 < entries.size()) std::cout << ",";
      std::cout << "\n";
    }
    if (!lines) std::cout << "]\n";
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
    const std::string sha_prefix = (pages && e.kind == EntryKind::Regular && e.raw_size > 0)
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
  std::cout << st.bold("NAX Archive: ") << source_label(path.string()) << '\n';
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

inline std::string_view canonical_command(std::string_view cmd) {
  if (cmd == "create" || cmd == "compress") return "c";
  if (cmd == "extract" || cmd == "decompress" || cmd == "x") return "d";
  if (cmd == "list" || cmd == "ls") return "l";
  if (cmd == "verify" || cmd == "test") return "t";
  if (cmd == "append") return "a";
  if (cmd == "remove") return "rm";
  if (cmd == "gc") return "compact";
  if (cmd == "rekey") return "passwd";
  return cmd;
}

inline bool supports_url(std::string_view cmd) {
  return cmd == "probe" || cmd == "info" || cmd == "l" || cmd == "d" ||
         cmd == "cat" || cmd == "peek" || cmd == "grep";
}

constexpr std::size_t default_budget = 16 * 1024;
constexpr std::size_t min_budget = 256;
constexpr std::size_t max_budget = 16 * 1024 * 1024;
constexpr std::size_t preview_limit = 4096;
constexpr std::size_t match_limit = 50;
constexpr std::size_t project_limit = 8;

inline void print_help(std::string_view cmd = {}, bool all = false, std::ostream& out = std::cout) {
  if (cmd.empty()) {
    out << R"(nax — Fast, modern file archiver

Usage
  nax c <input>                  Create <name>.nax
  nax c <inputs...> -o <file>    Create from multiple inputs
  nax d <archive> [paths...]     Extract all or selected files
  nax l <archive> [paths...]     List contents
  nax t <archive>                Verify integrity

More commands
  a        Append files          rm            Remove entries
  info     Inspect archive       compact       Reclaim space
  cat      Read one file         diff          Compare a restore directory
  probe    Identify a file       peek          Preview project or files
  grep     Find literal text     capabilities  Show command options as JSON
  passwd   Change password       completion    Generate shell completions

Examples
  nax c photos/
  nax c README.md src/ docs/ -o project
  nax peek project.nax --budget 4K
  nax grep project.nax 'TODO' src/
  nax d project.nax src/main.cpp
  nax d backup.tar.gz -C restored/

Use 'nax help <command>' for details or add --json for machine-readable help.
Run 'nax --version' for the version.
)";
    return;
  }
  if (cmd == "completion") {
    out << "Usage: nax completion bash|zsh|fish [--json]\n";
    return;
  }
  const bool pack = cmd == "c" || cmd == "a";
  if (cmd == "c") {
    out << R"(Usage: nax c <input>
       nax c <inputs...> -o <output>

A single input creates <name>.nax in the current directory.
  -o, --output <file>    Append .nax if needed
  -f, --force            Replace an existing regular file
  -e, --encrypt          Encrypt data and index
)";
  } else if (cmd == "a") out << "Usage: nax a <archive.nax> <inputs...>\n";
  else if (cmd == "d" || cmd == "l") {
    out << "Usage: nax " << cmd << " <archive> [paths or quoted globs...]\n"
        << "Local formats include .nax, .tar.*, .zip and .7z.\n";
    if (cmd == "d") out << R"(Omit paths for a full local restore. Remote extraction requires paths.

Examples
  nax d project.nax src/main.cpp
  nax d project.nax src/ 'docs/*.md' -C restored/

  -C, --chdir <dir>      Extract here (default: current directory)
)";
    else out << "  -v, --long             Show details\n  --tree                 Show tree\n  --jsonl                One JSON object per entry\n  --limit N --offset N   Page through matching entries\n";
  } else if (cmd == "rm") out << "Usage: nax rm <archive.nax> <paths or quoted globs...>\n";
  else if (cmd == "probe") {
    out << "Usage: nax probe <file> [--json]\n"
           "       nax probe --jsonl <files...>\n"
           "Identify files without a password. For NAX, check only the header and footer.\n";
  } else if (cmd == "peek") {
    out << "Usage: nax peek <archive> [exact-paths...] [--limit N] [--budget N]\n"
           "Preview UTF-8 or hex. Omit paths for up to " << project_limit << " project entry points.\n"
           "  --limit N              Bytes per file (default " << preview_limit << ", max " << MAX_PREVIEW_BYTES << ")\n"
           "  --offset N | --tail    Start at byte N or read the end of one file\n";
  } else if (cmd == "grep") {
    out << "Usage: nax grep <archive> <text> [paths or quoted globs...] [options]\n"
           "Find a case-sensitive literal once per line. No matches is a success.\n"
           "  --limit N              Maximum matching lines (default " << match_limit << ")\n";
  } else if (cmd == "cat") out << "Usage: nax cat <archive> <exact-path>\n"
                                    "Write one NAX file to stdout. Discard partial output on error.\n";
  else if (cmd == "info") out << "Usage: nax info <archive>\nShow NAX size, deduplication and compression statistics.\n";
  else if (cmd == "diff") out << "Usage: nax diff <archive.nax> <restore-root>\n";
  else if (cmd == "capabilities") {
    out << "Usage: nax capabilities [--json]\n";
    return;
  }
  else out << "Usage: nax " << cmd << " <archive.nax>\n";
  if (pack) out << R"(  -C, --chdir <dir>      Base directory for inputs
  -l, --level <0..22>    Zstd level (0 stores data)
  --git-ignore           Respect .gitignore and .naxignore
)";
  if (pack || cmd == "d" || cmd == "t")
    out << "  -j, --threads <N>      Worker count (default: automatic)\n";
  if (cmd == "grep" || cmd == "peek") {
    out << "  --budget N             Output bytes including JSON (default " << default_budget / 1024
        << (cmd == "peek" ? "K for batches)\n" : "K)\n");
    if (cmd == "grep") out << "  --json                 Include line numbers and byte offsets for peek\n";
    else out << "  --json                 Include next_offset and eof for each preview\n";
  } else if (cmd != "cat" && cmd != "probe") out << "  --json                 Machine output, no prompts or progress\n";
  if (pack || cmd == "d" || cmd == "rm") out << "  --dry-run              Preview without writing\n";
  if (cmd == "c" || cmd == "d") out << "  --no-clobber           Refuse to replace files\n";
  if (pack || cmd == "d" || cmd == "t" || cmd == "rm" || cmd == "compact" || cmd == "passwd")
    out << "  -q, --quiet            Suppress progress and summary\n";
  if (cmd == "passwd") out << "  --new-password <pw>    Set new password\n";
  if (supports_url(cmd))
    out << "\nRemote NAX requires a direct HTTP(S) URL with byte ranges and a strong ETag.\n";
  if (cmd == "probe") return;
  if (!all) {
    out << "\nRun 'nax " << cmd << " --help-all' for advanced options.\n";
    return;
  }
  out << "\nAdvanced options\n";
  if (cmd == "c") out << R"(  --plaintext-index      With -e, leave the index readable
  --force-format         Use the exact -o name, even for legacy suffixes
  Also accepts nax c <archive.nax> <inputs...>
)";
  if (pack) out << R"(  --keep-parents         Keep parent directory components
  --strip-components <N> Remove leading path components
  --no-smart-group       Use a single group
  --no-dedup             Disable content deduplication
  --page-size <size>     Override page size (K, M, G, minimum 4K)
  Large files spanning multiple pages can upgrade the archive to NAX 1.1.
)";
  if (cmd == "d") out << R"(  -o, --output <dir>     Alias for -C
  --no-smart-dir         Skip multi-root subdirectory
  -p, --preserve-permissions  Restore ownership and privileged bits as root
)";
  if (pack || cmd == "d") out << R"(  -P, --absolute-paths   Allow absolute paths and external symlinks
  --no-xattrs            Skip extended attributes
)";
  out << R"(  --password <pw>        Archive password (or NAX_PASSWORD)
  --password-stdin       Read one password line from stdin
  --no-input             Disable password prompts
)";
  if (cmd == "grep" || cmd == "peek") {
    out << "\n--budget accepts " << min_budget << " bytes to " << max_budget / (1024 * 1024)
        << "M. K and M use powers of 1024.\n"
           "Batch JSON reports truncated and stopped. Only local verify checks all data.\n";
    if (cmd == "grep")
      out << "Use a single-line UTF-8 literal (1-1024 bytes). Files with NUL in the sample are skipped.\n"
             "Remote searches stop at 64 MiB or 128 data page reads.\n"
             "  nax grep build.nax 'error:' ci/ --limit 5 --json\n";
    else
      out << "Use zero-based offsets. Previews allow 64 MiB of pages and 128 remote page reads.\n"
             "  nax peek build.nax ci/test.log --tail --limit 2048 --json\n";
  }
}

inline Result<std::size_t> parse_number(std::string_view flag, std::string_view value,
                                        std::size_t max = std::numeric_limits<std::size_t>::max()) {
  std::size_t n = 0;
  const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
  if (ec != std::errc{} || end != value.data() + value.size() || n > max)
    return fail(ErrorCode::InvalidArgument, std::format("Invalid value for {}: '{}'", flag, value));
  return n;
}

inline Result<std::uint32_t> parse_byte_size(std::string_view flag, std::string_view s) {
  std::uint32_t mult = 1;
  if (s.ends_with('K') || s.ends_with('k')) mult = 1u << 10;
  if (s.ends_with('M') || s.ends_with('m')) mult = 1u << 20;
  if (s.ends_with('G') || s.ends_with('g')) mult = 1u << 30;
  if (mult != 1) s.remove_suffix(1);
  auto n = parse_number(flag, s, std::numeric_limits<std::uint32_t>::max() / mult);
  if (!n) return std::unexpected(n.error());
  if (flag == "--page-size" && *n * mult < 4096)
    return fail(ErrorCode::InvalidArgument, "--page-size must be at least 4K");
  if (flag == "--budget" && (*n * mult < min_budget || *n * mult > max_budget))
    return fail(ErrorCode::InvalidArgument, "--budget must be between 256 bytes and 16M");
  return static_cast<std::uint32_t>(*n * mult);
}

inline std::string quoted_json(std::string_view s) {
  return "\"" + json_escape(s) + "\"";
}

struct CommandSpec {
  std::string_view name;
  std::string_view options;
  bool writes;
};

constexpr CommandSpec commands[] = {
    {"c", "--output --force --force-format --encrypt --plaintext-index --dry-run --no-clobber", true},
    {"a", "--dry-run", true},
    {"d", "--output --chdir --threads --quiet --no-smart-dir --no-xattrs --absolute-paths --preserve-permissions --dry-run --no-clobber", true},
    {"l", "--long --tree --jsonl --limit --offset", false},
    {"t", "--threads --quiet", false},
    {"rm", "--quiet --dry-run", true},
    {"compact", "--quiet", true},
    {"info", "", false},
    {"passwd", "--new-password --quiet", true},
    {"diff", "", false},
    {"cat", "", false},
    {"probe", "--jsonl", false},
    {"peek", "--offset --limit --tail --budget", false},
    {"grep", "--limit --budget", false},
    {"completion", "", false},
    {"capabilities", "", false},
};

inline void print_spec(const CommandSpec& spec) {
  std::cout << "{\"command\":" << quoted_json(spec.name) << ",\"writes\":"
            << (spec.writes ? "true" : "false") << ",\"options\":[";
  std::string flags(spec.options);
  if (spec.name == "c" || spec.name == "a")
    flags += " --chdir --level --threads --quiet --git-ignore --page-size --no-smart-group"
             " --no-xattrs --no-dedup --absolute-paths --keep-parents --strip-components";
  if (spec.name != "cat") flags += " --json";
  if (spec.name != "completion" && spec.name != "capabilities" && spec.name != "probe")
    flags += " --password --password-stdin --no-input";
  std::istringstream words(flags);
  bool first = true;
  for (std::string flag; words >> flag;) {
    if (!first) std::cout << ',';
    std::cout << quoted_json(flag);
    first = false;
  }
  std::cout << ']';
  if (spec.name == "peek")
    std::cout << ",\"limit_unit\":\"bytes\",\"default_limit\":" << preview_limit
              << ",\"max_limit\":" << MAX_PREVIEW_BYTES << ",\"max_project_files\":" << project_limit;
  if (spec.name == "grep")
    std::cout << ",\"limit_unit\":\"matches\",\"default_limit\":" << match_limit << ",\"literal\":true";
  if (spec.name == "grep" || spec.name == "peek")
    std::cout << ",\"budget_unit\":\"bytes\",\"default_batch_budget\":" << default_budget
              << ",\"min_budget\":" << min_budget << ",\"max_budget\":" << max_budget;
  if (supports_url(spec.name)) std::cout << ",\"remote_nax\":true";
  if (spec.name == "d") std::cout << ",\"remote_requires_paths\":true";
  if (spec.name == "probe") std::cout << ",\"max_read_bytes\":4096,\"requires_password\":false";
  std::cout << '}';
}

inline void print_capabilities() {
  std::cout << "{\"schema\":1,\"ok\":true,\"version\":" << quoted_json(NAX_VERSION)
            << ",\"formats\":{\"write\":[\"nax\"],\"read\":[\"nax\",\"libarchive\"]},\"commands\":[";
  bool first = true;
  for (const auto& spec : commands) {
    if (!first) std::cout << ',';
    print_spec(spec);
    first = false;
  }
  std::cout << "]}\n";
}

inline std::string result_prefix(std::string_view cmd, const fs::path& archive) {
  return "{\"schema\":1,\"ok\":true,\"command\":" + quoted_json(cmd)
       + ",\"archive\":" + quoted_json(source_label(archive.string()));
}

inline void start_result(std::string_view cmd, const fs::path& archive) {
  std::cout << result_prefix(cmd, archive);
}

inline void print_probe(std::string_view path, const FileProbe& p, bool json) {
  const auto& c = p.classification;
  if (!json) {
    std::cout << c.format << "  " << format_bytes(p.size) << "  " << group_category_name(c.group)
              << " (" << c.reason << ")";
    if (p.native) {
      const auto& n = *p.native;
      std::cout << std::format("  v{}.{}  {}", n.major, n.minor,
          n.encrypted_index ? "encrypted index" : n.encrypted ? "encrypted data, visible index" : "plaintext");
    }
    std::cout << '\n';
    return;
  }
  std::cout << "{\"schema\":1,\"ok\":true,\"command\":\"probe\",\"path\":" << quoted_json(path)
            << ",\"size\":" << p.size << ",\"format\":" << quoted_json(c.format)
            << ",\"group\":" << quoted_json(group_category_name(c.group))
            << ",\"reason\":" << quoted_json(c.reason) << ",\"bytes_read\":" << p.bytes_read
            << ",\"verified\":false";
  if (p.native) {
    const auto& n = *p.native;
    std::cout << ",\"checked\":\"header_footer\",\"version\":\"" << n.major << '.' << n.minor
              << "\",\"encrypted\":" << (n.encrypted ? "true" : "false")
              << ",\"encrypted_index\":" << (n.encrypted_index ? "true" : "false")
              << ",\"index_bytes\":" << n.index_bytes << ",\"index_raw_bytes\":" << n.index_raw_bytes;
  } else {
    std::cout << ",\"checked\":\"sample\"";
  }
  std::cout << "}\n";
}

// Format from the already checked bytes. Shrinking a reply must never trigger
// a second range request, or leave an incomplete escape in a JSON string.
inline std::optional<std::string> render_preview(std::string_view name, const MemberPreview& p,
                                                 bool json, bool tail, std::size_t budget,
                                                 std::string_view prefix = {}) {
  auto render = [&](std::size_t length) {
    auto bytes = std::span(p.bytes);
    const auto skip = tail ? bytes.size() - length : 0;
    auto offset = p.offset + skip;
    const auto partial = skip ? partial_character(bytes, skip) : p.leading_partial;
    bytes = bytes.subspan(skip, length);
    if (partial && preview_text_length(bytes.subspan(partial), true)) {
      bytes = bytes.subspan(partial);
      offset += partial;
    }
    const auto text = preview_text_length(bytes, offset + bytes.size() == p.size);
    if (text) bytes = bytes.first(*text);
    std::string data = bytes.empty() ? "" : text
        ? std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()) : to_hex(bytes);
    if (!json) {
      if (!text) data.insert(0, "hex  ");
      if (!data.empty() && data.back() != '\n') data += '\n';
      return std::string(prefix) + data;
    }
    const auto next = offset + bytes.size();
    return std::format("{}\"path\":{},\"size\":{},\"offset\":{},\"next_offset\":{},\"eof\":{},"
                       "\"checked\":\"{}\",\"encoding\":\"{}\",\"data\":{}}}",
                       prefix, quoted_json(name), p.size, offset, next, next == p.size,
                       p.bytes.size() == p.size ? "member" : p.bytes.empty() ? "index" : "pages",
                       text ? "utf-8" : "hex", quoted_json(data));
  };
  auto result = render(p.bytes.size());
  if (result.size() <= budget) return result;
  std::optional<std::string> best;
  std::size_t low = 1, high = std::min(budget, p.bytes.size());
  while (low <= high) {
    const auto mid = low + (high - low) / 2;
    auto smaller = render(mid);
    if (smaller.size() <= budget) {
      best = std::move(smaller);
      low = mid + 1;
    } else high = mid - 1;
  }
  return best;
}

inline Result<std::string> run_query(std::string_view cmd, std::span<const std::string> args,
                                     const ListOptions& opts, bool json, std::size_t offset,
                                     std::size_t limit, bool tail, std::optional<std::size_t> cap) {
  const fs::path archive = args.front();
  auto handle = open_nax_archive_v1(archive, opts.password, true, opts.allow_prompt);
  if (!handle) return std::unexpected(handle.error());
  MemberReader reader(*handle);
  auto out = json ? result_prefix(cmd, archive) + ",\"verified\":false," : std::string{};
  auto too_small = [] { return fail(ErrorCode::InvalidArgument, "Increase --budget to fit the result"); };
  if (cmd == "peek" && args.size() == 2) {
    auto p = reader.preview(args[1], offset, std::min(limit, cap.value_or(limit)), tail);
    if (!p) return std::unexpected(p.error());
    if (json) out += std::format("\"pages_read\":{},\"decoded_bytes\":{},", p->pages_read, p->decoded_bytes);
    auto reply = render_preview(args[1], *p, json, tail, cap.value_or(SIZE_MAX) - json, out);
    if (!reply) return too_small();
    if (json) *reply += '\n';
    return std::move(*reply);
  }

  const bool grep = cmd == "grep";
  const auto budget = cap.value_or(default_budget);
  const auto entries = reader.index().entries.size();
  if (json) out += std::format("\"entries\":{},\"{}\":[", entries, grep ? "matches" : "items");
  auto trailer = [&](std::string_view reason, std::size_t pages, std::uint64_t decoded, std::size_t skipped) {
    if (!json) return reason.empty() ? std::string{} : std::format("... ({})\n", reason);
    return std::format("],\"truncated\":{},\"stopped\":{},\"pages_read\":{},\"decoded_bytes\":{}{}}}\n",
        !reason.empty(), reason.empty() ? "null" : quoted_json(reason), pages, decoded,
        grep ? std::format(",\"binary_skipped\":{}", skipped) : "");
  };
  // Reserve the largest possible trailer before accepting any records.
  const auto reserve = trailer("page_budget", SIZE_MAX, UINT64_MAX, entries).size();
  if (out.size() + reserve > budget) return too_small();
  const auto capacity = budget - reserve;
  std::string_view stopped;
  std::size_t skipped = 0;
  bool first = true;
  auto add = [&](const std::string& item) {
    auto comma = json && !first;
    if (out.size() + comma + item.size() > capacity) return false;
    if (comma) out += ',';
    out += item;
    first = false;
    return true;
  };
  if (grep) {
    auto hits = search_members(reader, args[1], args.subspan(2), limit, [&](const SearchHit& hit) {
      return add(json ? std::format("{{\"path\":{},\"line\":{},\"offset\":{},\"text\":{}}}",
                                    quoted_json(hit.path), hit.line, hit.offset, quoted_json(hit.text))
                      : std::format("{}:{}:{}\n", json_escape(hit.path), hit.line, hit.text));
    });
    if (!hits) return std::unexpected(hits.error());
    stopped = hits->stopped;
    skipped = hits->binary_skipped;
  } else {
    auto paths = args.size() == 1 ? project_files(reader.index())
                                  : std::vector<std::string_view>(args.begin() + 1, args.end());
    if (args.size() == 1 && paths.size() > project_limit) {
      paths.resize(project_limit);
      stopped = "limit";
    }
    if (paths.empty() && !json) out = std::format("{} entries, no project entry points\n", entries);
    for (std::size_t i = 0; i < paths.size(); ++i) {
      auto available = capacity - out.size();
      if (available <= 1) { stopped = "budget"; break; }
      available -= json && !first;
      const auto share = available / (paths.size() - i);
      const auto prefix = json ? std::string("{") : std::format("==> {} <==\n", json_escape(paths[i]));
      auto p = reader.preview(paths[i], 0, std::min(limit, available));
      if (!p) {
        if (reader.exhausted()) { stopped = "page_budget"; break; }
        return std::unexpected(p.error());
      }
      auto item = render_preview(paths[i], *p, json, false, share, prefix);
      if (!item && share < available) item = render_preview(paths[i], *p, json, false, available, prefix);
      if (!item || !add(*item)) { stopped = "budget"; break; }
    }
  }
  out += trailer(stopped, reader.pages_read(), reader.decoded_bytes(), skipped);
  return out;
}

inline void print_summary_json(std::string_view cmd, const fs::path& archive, const ArchiveInfoSummary& s) {
  start_result(cmd, archive);
  std::cout << ",\"entries\":" << (s.regular_count + s.dir_count + s.symlink_count + s.hardlink_count)
            << ",\"files\":" << s.regular_count << ",\"original_bytes\":" << s.logical_raw_bytes
            << ",\"archive_bytes\":" << s.file_size << ",\"dead_bytes\":" << s.dead_bytes
            << ",\"dedup_saved_bytes\":" << s.dedup_saved_bytes
            << ",\"encrypted\":" << (s.encrypted_data ? "true" : "false")
            << ",\"encrypted_index\":" << (s.encrypted_index ? "true" : "false")
            << ",\"verified\":" << (cmd == "info" ? "false" : "true") << "}\n";
}

inline int print_changes(std::string_view cmd, const fs::path& archive, const OperationPlan& plan, bool json) {
  if (json) {
    start_result(cmd, archive);
    if (cmd == "diff") std::cout << ",\"identical\":" << (plan.items.empty() ? "true" : "false");
    else std::cout << ",\"dry_run\":true,\"bytes\":" << plan.bytes;
    if (cmd == "c") std::cout << ",\"output_exists\":" << (plan.output_exists ? "true" : "false");
    std::cout << ",\"items\":[";
  } else if (cmd != "diff") {
    std::cout << "Dry run: " << source_label(archive.string()) << (plan.output_exists ? " (exists)" : "")
              << ", " << plan.bytes << " bytes\n";
  }
  bool first = true;
  for (const auto& item : plan.items) {
    if (json) {
      if (!first) std::cout << ',';
      std::cout << "{\"path\":" << quoted_json(item.path) << ",\"action\":" << quoted_json(item.action);
      if (!item.target.empty()) std::cout << ",\"disk_path\":" << quoted_json(item.target);
      std::cout << '}';
    } else {
      std::cout << item.action << '\t' << item.path;
      if (!item.target.empty()) std::cout << '\t' << item.target;
      std::cout << '\n';
    }
    first = false;
  }
  if (json) std::cout << "]}\n";
  return 0;
}

// Recognize machine mode even for errors preceding --json. Skip option values
// so passwords, filenames and everything after -- retain their literal meaning.
inline bool machine_output(int argc, char** argv) {
  for (int i = 2; i < argc; ++i) {
    std::string_view arg = argv[i];
    if (arg == "--") break;
    if (arg == "--json" || arg == "--jsonl") return true;
    if (arg == "-C" || arg == "--chdir" || arg == "-o" || arg == "--out" || arg == "--output" ||
        arg == "--strip-components" || arg == "-l" || arg == "--level" || arg == "--page-size" ||
        arg == "--password" || arg == "--new-password" || arg == "-j" || arg == "--threads" ||
        arg == "--limit" || arg == "--offset" || arg == "--budget") ++i;
  }
  return false;
}

export [[nodiscard]] inline int run_cli(int argc, char** argv) {
  const TerminalInfo out_term = detect_terminal(false);
  const Style out_style(out_term.color_enabled);
  const TerminalInfo err_term = detect_terminal(true);
  const Style err_style(err_term.color_enabled);

  const bool json = machine_output(argc, argv);
  auto report_err = [&](const Error& e, std::string_view path = {}) -> int {
    if (json) {
      std::cerr << "{\"schema\":1,\"ok\":false";
      if (!path.empty()) std::cerr << ",\"path\":" << quoted_json(path);
      std::cerr << ",\"error\":{\"code\":" << quoted_json(error_code_name(e.code))
                << ",\"message\":" << quoted_json(e.message) << "}}\n";
    } else {
      std::cerr << err_style.red("error") << " [" << error_code_name(e.code) << "]: " << e.message << '\n';
    }
    return static_cast<int>(e.code);
  };
  auto invalid = [&](std::string message) {
    return report_err(make_error(ErrorCode::InvalidArgument, std::move(message)));
  };
  auto help = [&](std::string_view name, bool all) {
    if (!json) {
      print_help(name, all);
      return 0;
    }
    if (name.empty()) {
      print_capabilities();
      return 0;
    }
    for (const auto& spec : commands) {
      if (spec.name != name) continue;
      std::ostringstream text;
      print_help(name, true, text);
      std::cout << "{\"schema\":1,\"ok\":true,\"help\":" << quoted_json(text.str()) << ",\"spec\":";
      print_spec(spec);
      std::cout << "}\n";
      return 0;
    }
    return invalid("Unknown help topic");
  };
  if (argc < 2) {
    print_help();
    return static_cast<int>(ErrorCode::InvalidArgument);
  }

  const auto cmd = canonical_command(argv[1]);
  if (cmd == "-h" || cmd == "--help" || cmd == "help") {
    std::string_view topic;
    for (int i = 2; i < argc; ++i)
      if (std::string_view(argv[i]) != "--json") topic = canonical_command(argv[i]);
    return help(topic, false);
  }
  if (cmd == "-V" || cmd == "--version" || cmd == "version") {
    if (json) std::cout << "{\"schema\":1,\"ok\":true,\"version\":" << quoted_json(NAX_VERSION) << "}\n";
    else std::cout << "nax " << NAX_VERSION << '\n';
    return 0;
  }
  if (cmd == "capabilities" && (argc == 2 || (argc == 3 && std::string_view(argv[2]) == "--json"))) {
    print_capabilities();
    return 0;
  }
  if (cmd == "completion") {
    if (argc == 3 || (argc == 4 && std::string_view(argv[3]) == "--json")) {
      std::string_view shell = argv[2];
      if (shell == "-h" || shell == "--help" || shell == "--help-all") return help(cmd, false);
      auto script = completion_script(shell);
      if (!script.empty()) {
        if (json) std::cout << "{\"schema\":1,\"ok\":true,\"script\":" << quoted_json(script) << "}\n";
        else std::cout << script;
        return 0;
      }
    }
    return invalid("Usage: nax completion bash|zsh|fish");
  }

  bool dry_run = false, no_clobber = false, password_stdin = false;
  bool lines = false, array = false, human_view = false;
  bool has_offset = false, has_limit = false, tail = false;
  const bool query = cmd == "peek" || cmd == "grep";
  std::optional<std::size_t> budget;
  std::size_t offset = 0, limit = std::numeric_limits<std::size_t>::max();
  OperationPlan plan;
  std::optional<fs::path> output;
  bool positional_only = false;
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

    if (positional_only) {
      positionals.emplace_back(arg);
    } else if (arg == "--") {
      positional_only = true;
    } else if (arg == "-h" || arg == "--help" || arg == "--help-all") {
      return help(cmd, arg == "--help-all");
    } else if ((cmd == "probe" || query) && arg.starts_with('-') &&
               arg != "--json" && arg != "--no-input" && arg != "-" &&
               !(cmd == "probe" && arg == "--jsonl") &&
               !(query && (arg == "--password-stdin" || arg == "--password" ||
                           arg == "--limit" || arg == "--budget")) &&
               !(cmd == "peek" && (arg == "--offset" || arg == "--tail"))) {
      return invalid(std::format("Unsupported {} option '{}'", cmd, arg));
    } else if (arg == "--password-stdin") {
      password_stdin = true;
    } else if (arg == "--dry-run") {
      dry_run = true;
    } else if (arg == "--no-clobber") {
      no_clobber = true;
    } else if (query && arg == "--budget") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      auto n = parse_byte_size(arg, *v);
      if (!n) return report_err(n.error());
      budget = *n;
    } else if (arg == "--limit" || arg == "--offset") {
      if (cmd != "l" && !query) return invalid("This command does not accept --limit or --offset");
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      auto n = parse_number(arg, *v);
      if (!n) return report_err(n.error());
      if (arg == "--limit") {
        limit = *n;
        has_limit = true;
      } else {
        offset = *n;
        has_offset = true;
      }
    } else if (cmd == "peek" && arg == "--tail") {
      tail = true;
    } else if (arg == "-C" || arg == "--chdir") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      copts.path_opts.chdir = fs::path(*v);
      eopts.dest_dir = fs::path(*v);
    } else if (arg == "-o" || arg == "--out" || arg == "--output") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      if (cmd == "c") {
        if (output) return report_err(make_error(ErrorCode::InvalidArgument, "Specify -o only once"));
        output = *v;
      } else if (cmd == "d") {
        eopts.dest_dir = fs::path(*v);
      } else return report_err(make_error(ErrorCode::InvalidArgument, "-o requires c or d"));
    } else if (cmd == "c" && arg.size() > 1 && arg[0] == '-' && arg.find_first_not_of("efqP", 1) == std::string_view::npos) {
      copts.overwrite |= arg.contains('f');
      copts.encrypt |= arg.contains('e');
      copts.path_opts.preserve_absolute |= arg.contains('P');
      quiet |= arg.contains('q');
      copts.quiet = quiet;
    } else if (cmd == "c" && arg == "--force") {
      copts.overwrite = true;
    } else if (arg == "--keep-parents") {
      copts.path_opts.keep_parents = true;
    } else if (arg == "--strip-components") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      auto n = parse_number(arg, *v);
      if (!n) return report_err(n.error());
      copts.path_opts.strip_components = *n;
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
      auto n = parse_number(arg, *v, 22);
      if (!n) return report_err(n.error());
      copts.level_override = static_cast<std::int16_t>(*n);
    } else if (arg == "--page-size") {
      auto v = need_val(arg);
      if (!v) return report_err(v.error());
      auto psz = parse_byte_size(arg, *v);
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
      auto n = parse_number(arg, *v);
      if (!n) return report_err(n.error());
      copts.threads = *n;
      eopts.threads = *n;
    } else if (arg == "-q" || arg == "--quiet") {
      quiet = true;
      copts.quiet = true;
      eopts.quiet = true;
    } else if (arg == "--long" || arg == "-v") {
      human_view = true;
      lopts.view = ListOptions::View::Long;
    } else if (arg == "--tree") {
      human_view = true;
      lopts.view = ListOptions::View::Tree;
    } else if (arg == "--json") {
      array = true;
      lopts.view = ListOptions::View::Json;
    } else if (arg == "--jsonl") {
      lines = true;
      lopts.view = ListOptions::View::JsonLines;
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

  if (dry_run && cmd != "c" && cmd != "d" && cmd != "a" && cmd != "rm")
    return invalid("--dry-run requires create, extract, append or rm");
  if (no_clobber && (copts.overwrite || (cmd != "c" && cmd != "d")))
    return invalid("--no-clobber requires create or extract without --force");
  if ((lines && ((cmd != "l" && cmd != "probe") || array)) || (json && (human_view || cmd == "cat")))
    return invalid("Incompatible output options");
  if (!positionals.empty() && is_remote(positionals.front())) {
    if (cmd == "d" && positionals.size() == 1)
      return invalid("Select paths when extracting a remote NAX archive");
    if (!supports_url(cmd)) return invalid("This command requires a local archive");
  }
  if (cmd == "probe") {
    if (positionals.empty() || (!lines && positionals.size() != 1))
      return invalid("Expected one file, or use probe --jsonl for multiple files");
    int status = 0;
    for (const auto& path : positionals) {
      auto r = probe_file(path);
      const auto label = source_label(path);
      if (r) print_probe(label, *r, json);
      else {
        const auto rc = report_err(make_error(r.error().code, label + ": " + r.error().message), label);
        if (!status) status = rc;
      }
    }
    return status;
  }
  if (cmd == "peek") {
    if (positionals.empty()) return invalid("Expected an archive");
    if (positionals.size() != 2 && (tail || has_offset))
      return invalid("--offset and --tail require one exact member path");
    if (tail && has_offset) return invalid("Choose --offset or --tail");
    if (!has_limit) limit = preview_limit;
    if (!limit || limit > MAX_PREVIEW_BYTES) return invalid("--limit must be between 1 and 65536 bytes");
  } else if (cmd == "grep") {
    if (positionals.size() < 2) return invalid("Expected an archive and literal text");
    if (!has_limit) limit = match_limit;
    if (!limit) return invalid("--limit must be positive");
  }
  if (password_stdin) {
    if (copts.password) return invalid("Choose either --password or --password-stdin");
    std::string password;
    if (!std::getline(std::cin, password) || password.empty())
      return report_err(make_error(ErrorCode::PasswordRequired, "Expected a password line on stdin"));
    copts.password = eopts.password = lopts.password = password;
  }
  if (json || password_stdin) copts.allow_prompt = eopts.allow_prompt = lopts.allow_prompt = false;
  if (json) quiet = copts.quiet = eopts.quiet = true;
  if (dry_run) copts.preview = eopts.preview = &plan;
  eopts.no_clobber = no_clobber;

  if (query) {
    auto r = run_query(cmd, positionals, lopts, json, offset, limit, tail, budget);
    if (!r) return report_err(r.error());
    std::cout << *r;
    return 0;
  }

  if (cmd == "cat" || cmd == "diff") {
    if (positionals.size() != 2) return invalid("Expected an archive and a member or directory");
    if (cmd == "cat") {
      binary_stdout();
      auto r = stream_member(positionals[0], positionals[1], lopts, std::cout);
      return r ? 0 : report_err(r.error());
    }
    auto r = diff_archive(positionals[0], positionals[1], lopts);
    if (!r) return report_err(r.error());
    return print_changes(cmd, positionals[0], *r, json);
  }

  if (cmd == "c") {
    if (positionals.empty())
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax c <inputs...> [-o <output>]"));
    std::vector<fs::path> inputs(positionals.begin(), positionals.end());
    fs::path archive_path;
    auto has_suffix = [](const fs::path& p) {
      return to_ascii_lower(p.filename().string()).ends_with(".nax");
    };
    if (output) {
      archive_path = *output;
      if (!archive_path.has_filename() || archive_path.filename() == "." || archive_path.filename() == "..")
        return report_err(make_error(ErrorCode::InvalidArgument, "-o requires a filename"));
      if (!force_format && looks_like_legacy_filename(archive_path))
        return report_err(make_error(ErrorCode::Unsupported, "nax only creates .nax archives. Use --force-format for an exact name."));
      if (!force_format && !has_suffix(archive_path)) archive_path += ".nax";
    } else if (inputs.size() > 1 && has_suffix(inputs.front())) {
      archive_path = inputs.front();
      inputs.erase(inputs.begin());
    } else {
      auto targets = resolve_input_targets(inputs, copts.path_opts);
      if (!targets) return report_err(targets.error());
      if (inputs.size() > 1)
        return report_err(make_error(ErrorCode::InvalidArgument, "Multiple inputs require -o <output>"));
      archive_path = targets->front().disk_root.filename();
      if (archive_path.empty())
        return report_err(make_error(ErrorCode::InvalidArgument, "Use -o <output> for a filesystem root"));
      archive_path += ".nax";
    }

    auto res = create_archive(archive_path, inputs, copts);
    if (!res) return report_err(res.error());
    if (dry_run) return print_changes(cmd, archive_path, plan, json);
    if (json) print_summary_json(cmd, archive_path, *res);
    else if (!quiet) {
      std::cout << out_style.green("Created ") << archive_path.string()
                << std::format(" ({} entries, {} -> {}, ratio {})\n",
                               res->regular_count + res->dir_count + res->symlink_count + res->hardlink_count,
                               format_bytes(res->logical_raw_bytes),
                               format_bytes(res->file_size),
                               format_ratio(res->file_size, std::max<std::uint64_t>(1, res->logical_raw_bytes)));
    }
    return 0;
  }

  if (cmd == "d") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax d <archive> [filters...]"));
    }
    const fs::path archive_path(positionals[0]);
    for (std::size_t i = 1; i < positionals.size(); ++i) eopts.filters.push_back(positionals[i]);

    Result<std::size_t> res = (is_remote(positionals[0]) || is_nax_archive_file(archive_path))
        ? extract_archive(archive_path, eopts)
        : extract_legacy_archive(archive_path, eopts);
    if (!res) return report_err(res.error());
    if (!eopts.filters.empty() && *res == 0)
      return report_err(make_error(ErrorCode::NotFound, "No entries matched. Use 'nax l' to check archive paths."));
    if (dry_run) return print_changes(cmd, archive_path, plan, json);
    if (json) {
      start_result(cmd, archive_path);
      std::cout << ",\"entries\":" << *res;
      std::cout << "}\n";
    } else if (!quiet) {
      std::cout << out_style.green("Extracted ") << *res << " entries from "
                << source_label(archive_path.string()) << '\n';
    }
    return 0;
  }

  if (cmd == "l") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax list <archive> [filters...]"));
    }
    const fs::path archive_path(positionals[0]);
    for (std::size_t i = 1; i < positionals.size(); ++i) lopts.filters.push_back(positionals[i]);

    auto page = [&](const std::vector<ArchiveEntry>& entries) {
      auto rest = std::span(entries).subspan(std::min(offset, entries.size()));
      return rest.first(std::min(limit, rest.size()));
    };
    if (is_remote(positionals[0]) || is_nax_archive_file(archive_path)) {
      std::unordered_map<std::uint32_t, PageRecord> pages;
      std::unordered_map<std::uint32_t, GroupRecord> groups;
      auto entries = read_archive_entries_for_list(archive_path, lopts, &pages, &groups);
      if (!entries) return report_err(entries.error());
      print_entries(page(*entries), lopts, &pages, &groups, out_style);
    } else {
      auto entries = list_legacy_archive(archive_path, lopts.filters);
      if (!entries) return report_err(entries.error());
      print_entries(page(*entries), lopts, nullptr, nullptr, out_style);
    }
    return 0;
  }

  if (cmd == "a") {
    if (positionals.size() < 2) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax append <archive.nax> <inputs...>"));
    }
    const fs::path archive_path(positionals[0]);
    std::vector<fs::path> inputs;
    for (std::size_t i = 1; i < positionals.size(); ++i) inputs.emplace_back(positionals[i]);
    auto res = append_archive(archive_path, inputs, copts);
    if (!res) return report_err(res.error());
    if (dry_run) return print_changes(cmd, archive_path, plan, json);
    if (json) print_summary_json(cmd, archive_path, *res);
    else if (!quiet) {
      std::cout << out_style.green("Appended ") << "to " << archive_path.string()
                << std::format(" (now {} files, archive size {})\n",
                               res->regular_count, format_bytes(res->file_size));
    }
    return 0;
  }

  if (cmd == "rm") {
    if (positionals.size() < 2) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax rm <archive.nax> <patterns...>"));
    }
    const fs::path archive_path(positionals[0]);
    std::vector<std::string> patterns(positionals.begin() + 1, positionals.end());
    auto res = remove_entries(archive_path, patterns, copts.password, copts.allow_prompt, copts.preview);
    if (!res) return report_err(res.error());
    if (dry_run) return print_changes(cmd, archive_path, plan, json);
    if (json) {
      start_result(cmd, archive_path);
      std::cout << ",\"entries\":" << *res;
      std::cout << "}\n";
    } else if (!quiet) {
      std::cout << out_style.green("Removed ") << *res << " entries from "
                << source_label(archive_path.string()) << '\n';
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
    if (json) print_summary_json(cmd, archive_path, *res);
    else print_info_summary(*res, archive_path, out_style);
    return 0;
  }

  if (cmd == "t") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax verify <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = verify_archive(archive_path, copts.password, copts.threads, quiet, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (json) {
      start_result(cmd, archive_path);
      std::cout << ",\"verified\":true,\"pages\":" << res->pages_verified
                << ",\"entries\":" << res->entries_verified << ",\"bytes\":" << res->bytes_verified;
      std::cout << "}\n";
    } else if (!quiet) {
      std::cout << out_style.green("Verified OK: ")
                << std::format("{} pages, {} entries ({})\n",
                               res->pages_verified, res->entries_verified,
                               format_bytes(res->bytes_verified));
    }
    return 0;
  }

  if (cmd == "compact") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax compact <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = compact_archive(archive_path, copts.password, quiet, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (json) print_summary_json(cmd, archive_path, *res);
    else if (!quiet) {
      std::cout << out_style.green("Compacted ") << archive_path.string()
                << std::format(" (size {}, dead space 0 B)\n", format_bytes(res->file_size));
    }
    return 0;
  }

  if (cmd == "passwd") {
    if (positionals.empty()) {
      return report_err(make_error(ErrorCode::InvalidArgument, "Usage: nax passwd <archive.nax>"));
    }
    const fs::path archive_path(positionals[0]);
    auto res = rekey_archive(archive_path, copts.password, new_password, copts.allow_prompt);
    if (!res) return report_err(res.error());
    if (json) {
      start_result(cmd, archive_path);
      std::cout << "}\n";
    } else if (!quiet) {
      std::cout << out_style.green("Updated password for ") << source_label(archive_path.string()) << '\n';
    }
    return 0;
  }

  return report_err(make_error(ErrorCode::InvalidArgument,
                               std::format("Unknown command '{}' (run `nax --help`)", cmd)));
}

}  // namespace nax
