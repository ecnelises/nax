module;

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

export module nax.classifier;

import nax.core;
import nax.cpu;
import nax.format;
import nax.codec;

namespace nax {

namespace fs = std::filesystem;

export [[nodiscard]] inline double compute_shannon_entropy(std::span<const std::byte> sample) noexcept {
  if (sample.empty()) return 0.0;
  std::array<std::size_t, 256> counts{};
  for (std::byte b : sample) {
    ++counts[static_cast<std::uint8_t>(b)];
  }
  const double n = static_cast<double>(sample.size());
  double entropy = 0.0;
  for (std::size_t c : counts) {
    if (c == 0) continue;
    const double p = static_cast<double>(c) / n;
    entropy -= p * std::log2(p);
  }
  return entropy;
}

inline bool starts_with_bytes(std::span<const std::byte> data, std::initializer_list<std::uint8_t> magic) {
  if (data.size() < magic.size()) return false;
  std::size_t i = 0;
  for (std::uint8_t m : magic) {
    if (static_cast<std::uint8_t>(data[i++]) != m) return false;
  }
  return true;
}

inline bool is_known_media_or_compressed_ext(std::string_view ext) {
  static constexpr std::array<std::string_view, 29> kExts{
      ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".heic", ".heif",
      ".mp4", ".mkv", ".mov", ".avi", ".webm", ".m4v",
      ".mp3", ".aac", ".flac", ".ogg", ".opus", ".m4a",
      ".zip", ".gz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".nax", ".dmg",
  };
  if (ext == ".woff2" || ext == ".br") return true;
  return std::find(kExts.begin(), kExts.end(), ext) != kExts.end();
}

inline bool is_known_binary_ext(std::string_view ext) {
  static constexpr std::array<std::string_view, 13> kExts{
      ".o", ".obj", ".a", ".lib", ".so", ".dylib", ".dll", ".exe",
      ".pch", ".pcm", ".bmi", ".wasm", ".bin",
  };
  return std::find(kExts.begin(), kExts.end(), ext) != kExts.end();
}

inline bool is_known_text_filename(const fs::path& p) {
  const std::string name = to_ascii_lower(p.filename().string());
  if (name == "cmakelists.txt" || name == "makefile" || name == "gnumakefile" ||
      name == "dockerfile" || name == "license" || name == ".gitignore" ||
      name == ".naxignore" || name == ".gitattributes" || name == ".editorconfig" ||
      name.starts_with("readme")) {
    return true;
  }
  const std::string ext = to_ascii_lower(p.extension().string());
  static constexpr std::array<std::string_view, 28> kExts{
      ".c", ".cc", ".cpp", ".cxx", ".cppm", ".ixx", ".h", ".hh", ".hpp", ".hxx",
      ".rs", ".go", ".py", ".rb", ".js", ".mjs", ".ts", ".tsx", ".jsx",
      ".json", ".toml", ".yaml", ".yml", ".xml", ".html", ".css", ".md", ".txt",
  };
  if (std::find(kExts.begin(), kExts.end(), ext) != kExts.end()) return true;
  return ext == ".sh" || ext == ".zsh" || ext == ".bash" || ext == ".cmake" ||
         ext == ".sql" || ext == ".csv" || ext == ".log" || ext == ".ini" || ext == ".cfg";
}

inline bool looks_like_text(std::span<const std::byte> sample) noexcept {
  return cpu::text_sample(reinterpret_cast<const unsigned char*>(sample.data()), sample.size());
}

// Return the longest complete UTF-8 prefix when the byte limit cuts a
// character. Invalid encodings and terminal control bytes require hex.
export inline std::optional<std::size_t> preview_text_length(std::span<const std::byte> bytes, bool eof) {
  const auto* s = reinterpret_cast<const unsigned char*>(bytes.data());
  for (std::size_t i = 0; i < bytes.size();) {
    const unsigned b = s[i];
    if ((b < 32 && b != '\t' && b != '\r' && b != '\n') || b == 127) return std::nullopt;
    if (b < 128) { ++i; continue; }
    if (b < 0xc2 || b > 0xf4) return std::nullopt;
    const unsigned width = b < 0xe0 ? 2 : b < 0xf0 ? 3 : 4;
    for (unsigned j = 1; j < width; ++j) {
      if (i + j == bytes.size()) {
        if (eof || !i) return std::nullopt;
        return i;
      }
      const unsigned c = s[i + j];
      if (c < 0x80 || c > 0xbf) return std::nullopt;
      if (j == 1 && ((b == 0xe0 && c < 0xa0) || (b == 0xed && c > 0x9f) ||
                     (b == 0xf0 && c < 0x90) || (b == 0xf4 && c > 0x8f) ||
                     (b == 0xc2 && c < 0xa0))) return std::nullopt;
    }
    i += width;
  }
  return bytes.size();
}

// A tail may start inside a character. Look behind in the same extent
// only, so a binary prefix or a neighbouring file cannot be dropped as text.
inline bool continuation(std::byte b) { return (std::to_integer<unsigned>(b) & 0xc0) == 0x80; }

export inline std::size_t partial_character(std::span<const std::byte> extent, std::size_t pos) {
  if (pos >= extent.size() || !continuation(extent[pos])) return 0;
  auto start = pos;
  while (start && pos - start < 3 && continuation(extent[start])) --start;
  auto end = pos;
  while (end < extent.size() && end - start < 4 && continuation(extent[end])) ++end;
  if (end == extent.size() || !preview_text_length(extent.subspan(start, end - start), true)) return 0;
  return end - pos;
}

inline std::string_view compressed_signature(std::span<const std::byte> h) noexcept {
  if (starts_with_bytes(h, {'N','A','X',1})) return "nax";
  if (starts_with_bytes(h, {'P','K',3,4}) || starts_with_bytes(h, {'P','K',5,6})) return "zip";
  if (starts_with_bytes(h, {0x37,0x7a,0xbc,0xaf,0x27,0x1c})) return "7z";
  if (starts_with_bytes(h, {0x28,0xb5,0x2f,0xfd})) return "zstd";
  if (starts_with_bytes(h, {0x04,0x22,0x4d,0x18})) return "lz4";
  if (starts_with_bytes(h, {0x1f,0x8b,8})) return "gzip";
  if (starts_with_bytes(h, {'B','Z','h'})) return "bzip2";
  if (starts_with_bytes(h, {0xfd,0x37,0x7a,0x58,0x5a,0})) return "xz";
  if (starts_with_bytes(h, {0x89,'P','N','G',13,10,26,10})) return "png";
  if (starts_with_bytes(h, {0xff,0xd8,0xff})) return "jpeg";
  if (starts_with_bytes(h, {'G','I','F','8','7','a'}) ||
      starts_with_bytes(h, {'G','I','F','8','9','a'})) return "gif";
  if (h.size() >= 12 && starts_with_bytes(h, {'R','I','F','F'}) &&
      starts_with_bytes(h.subspan(8), {'W','E','B','P'})) return "webp";
  if (h.size() >= 12 && starts_with_bytes(h.subspan(4), {'f','t','y','p'})) return "iso-bmff";
  return {};
}

inline std::string_view executable_signature(std::span<const std::byte> h) noexcept {
  if (starts_with_bytes(h, {0x7f,'E','L','F'})) return "elf";
  if (starts_with_bytes(h, {0,'a','s','m'})) return "wasm";
  if (starts_with_bytes(h, {'M','Z'})) return "mz";
  if (starts_with_bytes(h, {0xfe,0xed,0xfa,0xce}) || starts_with_bytes(h, {0xfe,0xed,0xfa,0xcf}) ||
      starts_with_bytes(h, {0xce,0xfa,0xed,0xfe}) || starts_with_bytes(h, {0xcf,0xfa,0xed,0xfe}))
    return "mach-o";
  // CAFEBABE also begins Java class files.
  if (starts_with_bytes(h, {0xca,0xfe,0xba,0xbe}) || starts_with_bytes(h, {0xbe,0xba,0xfe,0xca}))
    return "fat-or-class";
  return {};
}

export struct FileClassification {
  std::string_view format;
  GroupCategory group;
  std::string_view reason;
};

// Format describes the bytes. The group is a packing hint, never a promise
// that a file is a valid archive or that its pages will use a particular codec.
export [[nodiscard]] inline FileClassification classify_sample(
    const fs::path& path, std::span<const std::byte> head) {
  using enum GroupCategory;
  if (head.empty()) return {"empty", DefaultData, "empty"};
  if (auto sig = compressed_signature(head); !sig.empty()) return {sig, StoreMedia, "signature"};
  if (head.size() >= 512 && starts_with_bytes(head.subspan(257), {'u','s','t','a','r'}))
    return {"tar", DefaultData, "signature"};
  if (head.size() >= 16 && std::memcmp(head.data(), "SQLite format 3", 16) == 0)
    return {"sqlite", DefaultData, "signature"};
  if (auto sig = executable_signature(head); !sig.empty()) return {sig, FastBinary, "signature"};
  if (head.size() >= 512 && compute_shannon_entropy(head) > 7.65)
    return {"binary", StoreMedia, "high_entropy"};
  if (starts_with_bytes(head, {0xff,0xfe}) || starts_with_bytes(head, {0xfe,0xff}))
    return {"text", TextHigh, "bom"};
  if (looks_like_text(head) && preview_text_length(head, head.size() < 4096))
    return {"text", TextHigh, "text_sample"};
  const std::string ext = to_ascii_lower(path.extension().string());
  if (is_known_media_or_compressed_ext(ext)) return {"binary", StoreMedia, "extension"};
  if (is_known_binary_ext(ext)) return {"binary", FastBinary, "extension"};
  if (is_known_text_filename(path) && std::ranges::find(head, std::byte{}) == head.end())
    return {"binary", TextHigh, "filename"};
  return {"binary", DefaultData, "fallback"};
}

export [[nodiscard]] inline GroupCategory classify_file(
    const fs::path& path, std::span<const std::byte> head) {
  return classify_sample(path, head).group;
}

// Entropy describes the byte histogram, not long-distance matches. A repeated
// block of random bytes can have the same histogram as an incompressible page.
// Search at byte granularity so a record need not have a power-of-two
// stride. A match only triggers a compression attempt, never page reuse.
export [[nodiscard]] inline bool try_store_compression(std::span<const std::byte> raw) noexcept {
  if (raw.size() < 16384) return false;
  const auto middle = raw.subspan(raw.size() / 2);
  if (compute_shannon_entropy(middle.first(4096)) <= 7.65) return true;
  constexpr std::size_t anchor = 32;
  const std::string_view sample(reinterpret_cast<const char*>(middle.data()),
                                std::min<std::size_t>(middle.size(), 128 * 1024 + anchor));
  return sample.substr(anchor).contains(sample.substr(0, anchor));
}

export [[nodiscard]] inline GroupRecord make_default_group(
    std::uint32_t group_id,
    GroupCategory cat,
    std::int16_t level_override = -1,
    std::uint32_t page_size_override = 0) {
  GroupRecord g;
  g.group_id = group_id;
  g.category = cat;
  g.name = std::string(group_category_name(cat));
  switch (cat) {
    case GroupCategory::StoreMedia:
      g.default_codec = CodecId::Store;
      g.codec_level = 0;
      g.target_page_size = 2U * 1024U * 1024U;
      break;
    case GroupCategory::TextHigh:
      g.default_codec = CodecId::Zstd;
      g.codec_level = (level_override >= 1) ? level_override : 9;
      g.target_page_size = 512U * 1024U;
      break;
    case GroupCategory::FastBinary:
    case GroupCategory::DefaultData:
      g.default_codec = CodecId::Zstd;
      g.codec_level = (level_override >= 1) ? level_override : 3;
      g.target_page_size = 2U * 1024U * 1024U;
      break;
    case GroupCategory::Uniform:
      g.default_codec = (level_override == 0) ? CodecId::Store : CodecId::Zstd;
      g.codec_level = (level_override >= 0) ? level_override : 3;
      g.target_page_size = 2U * 1024U * 1024U;
      break;
  }
  if (page_size_override > 0) {
    g.target_page_size = page_size_override;
  }
  return g;
}

export struct PathOptions {
  std::optional<fs::path> chdir;
  bool keep_parents = false;
  std::size_t strip_components = 0;
  bool preserve_absolute = false;
  bool respect_gitignore = false;
};

export struct ResolvedInput {
  fs::path disk_root;
  fs::path anchor_dir;
  bool include_root_itself = true;
};

inline std::vector<std::string> split_components(std::string_view p) {
  std::vector<std::string> out;
  std::size_t i = 0;
  while (i < p.size()) {
    while (i < p.size() && (p[i] == '/' || p[i] == '\\')) ++i;
    if (i >= p.size()) break;
    std::size_t j = i;
    while (j < p.size() && p[j] != '/' && p[j] != '\\') ++j;
    std::string_view comp = p.substr(i, j - i);
    if (comp != ".") {
      out.emplace_back(comp);
    }
    i = j;
  }
  return out;
}

inline fs::path common_parent_path(std::span<const fs::path> dirs) {
  if (dirs.empty()) return {};
  fs::path common = dirs.front();
  for (std::size_t idx = 1; idx < dirs.size(); ++idx) {
    fs::path next;
    auto it1 = common.begin();
    auto it2 = dirs[idx].begin();
    while (it1 != common.end() && it2 != dirs[idx].end() && *it1 == *it2) {
      next /= *it1;
      ++it1;
      ++it2;
    }
    common = std::move(next);
  }
  return common;
}

export [[nodiscard]] inline Result<std::vector<ResolvedInput>> resolve_input_targets(
    std::span<const fs::path> inputs, const PathOptions& opts) {
  if (inputs.empty()) {
    return fail(ErrorCode::InvalidArgument, "No input paths provided");
  }

  std::error_code ec;
  fs::path base_dir = opts.chdir ? fs::absolute(*opts.chdir, ec) : fs::current_path(ec);
  if (ec) {
    return fail(ErrorCode::IoError, std::format("Failed to resolve base directory: {}", ec.message()));
  }
  auto normalize = [](fs::path path) {
    path = path.lexically_normal();
    if (!path.has_filename() && path != path.root_path()) path = path.parent_path();
    return path;
  };
  base_dir = normalize(base_dir);

  std::vector<fs::path> abs_inputs;
  abs_inputs.reserve(inputs.size());
  bool any_abs_or_escape = false;

  for (const auto& raw : inputs) {
    if (raw.is_absolute()) {
      any_abs_or_escape = true;
      abs_inputs.push_back(normalize(raw));
    } else {
      const fs::path norm_rel = raw.lexically_normal();
      const std::string rel_str = norm_rel.generic_string();
      if (rel_str == ".." || rel_str.starts_with("../")) {
        any_abs_or_escape = true;
      }
      abs_inputs.push_back(normalize(base_dir / norm_rel));
    }
  }

  for (const auto& p : abs_inputs) {
    if (!fs::exists(fs::symlink_status(p, ec))) {
      return fail(ErrorCode::NotFound, std::format("Input path does not exist: '{}'", p.string()));
    }
  }

  std::vector<ResolvedInput> result;
  result.reserve(abs_inputs.size());

  if (abs_inputs.size() == 1) {
    const fs::path& p = abs_inputs[0];
    if (p == base_dir && !opts.keep_parents && !opts.preserve_absolute) {
      result.push_back(ResolvedInput{p, p, false});
      return result;
    }
    if (opts.preserve_absolute && inputs[0].is_absolute()) {
      result.push_back(ResolvedInput{p, p.root_path(), true});
      return result;
    }
    if (opts.keep_parents) {
      fs::path anchor = inputs[0].is_absolute() ? p.root_path() : base_dir;
      result.push_back(ResolvedInput{p, anchor, true});
      return result;
    }
    fs::path anchor = p.has_parent_path() ? p.parent_path() : p;
    result.push_back(ResolvedInput{p, anchor, true});
    return result;
  }

  if (opts.preserve_absolute) {
    for (std::size_t i = 0; i < abs_inputs.size(); ++i) {
      fs::path anchor = inputs[i].is_absolute() ? abs_inputs[i].root_path() : base_dir;
      result.push_back(ResolvedInput{abs_inputs[i], anchor, true});
    }
    return result;
  }

  if (opts.keep_parents || !any_abs_or_escape) {
    for (std::size_t i = 0; i < abs_inputs.size(); ++i) {
      fs::path anchor = inputs[i].is_absolute() ? abs_inputs[i].root_path() : base_dir;
      result.push_back(ResolvedInput{abs_inputs[i], anchor, true});
    }
    return result;
  }

  std::vector<fs::path> parents;
  parents.reserve(abs_inputs.size());
  for (const auto& p : abs_inputs) {
    parents.push_back(p.has_parent_path() ? p.parent_path() : p);
  }
  const fs::path common = common_parent_path(parents);
  for (const auto& p : abs_inputs) {
    result.push_back(ResolvedInput{p, common, true});
  }
  return result;
}

export [[nodiscard]] inline std::optional<std::string> format_archive_entry_path(
    const fs::path& disk_path,
    const fs::path& anchor_dir,
    std::size_t strip_components,
    bool preserve_absolute) {
  std::string raw_rel;
  if (preserve_absolute && disk_path.is_absolute() && anchor_dir == disk_path.root_path()) {
    raw_rel = disk_path.generic_string();
    auto comps = split_components(raw_rel);
    if (strip_components >= comps.size()) return std::nullopt;
    std::string out = "/";
    for (std::size_t i = strip_components; i < comps.size(); ++i) {
      if (i > strip_components) out.push_back('/');
      out.append(comps[i]);
    }
    return out;
  }

  fs::path rel = disk_path.lexically_normal().lexically_relative(anchor_dir.lexically_normal());
  std::string rel_str = rel.generic_string();
  if (rel_str.empty() || rel_str == ".") return std::nullopt;

  auto comps = split_components(rel_str);
  if (strip_components >= comps.size()) return std::nullopt;
  std::string out;
  for (std::size_t i = strip_components; i < comps.size(); ++i) {
    if (!out.empty()) out.push_back('/');
    out.append(comps[i]);
  }
  if (out.empty()) return std::nullopt;
  return out;
}

export [[nodiscard]] inline bool glob_match(std::string_view pattern, std::string_view text) {
  auto match_seg = [](auto& self, std::string_view pat, std::string_view txt) -> bool {
    while (!pat.empty()) {
      if (pat.size() >= 2 && pat[0] == '*' && pat[1] == '*') {
        while (pat.size() >= 2 && pat[0] == '*' && pat[1] == '*') {
          pat.remove_prefix(2);
          if (!pat.empty() && pat[0] == '/') pat.remove_prefix(1);
        }
        if (pat.empty()) return true;
        for (std::size_t k = 0; k <= txt.size(); ++k) {
          if (k == 0 || txt[k - 1] == '/') {
            if (self(self, pat, txt.substr(k))) return true;
          }
        }
        return false;
      }
      if (pat[0] == '*') {
        pat.remove_prefix(1);
        for (std::size_t k = 0; k <= txt.size(); ++k) {
          if (k > 0 && txt[k - 1] == '/') break;
          if (self(self, pat, txt.substr(k))) return true;
        }
        return false;
      }
      if (pat[0] == '?') {
        if (txt.empty() || txt[0] == '/') return false;
        pat.remove_prefix(1);
        txt.remove_prefix(1);
        continue;
      }
      if (txt.empty() || pat[0] != txt[0]) return false;
      pat.remove_prefix(1);
      txt.remove_prefix(1);
    }
    return txt.empty();
  };
  return match_seg(match_seg, pattern, text);
}

export class IgnoreMatcher {
 public:
  struct Rule {
    std::string base_prefix;
    std::string pattern;
    bool negated = false;
    bool dir_only = false;
    bool match_basename = false;
  };

  void add_ignore_file(const fs::path& file_path, std::string_view rel_dir_prefix) {
    std::ifstream in(file_path);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty() || line[0] == '#') continue;
      Rule r;
      r.base_prefix = std::string(rel_dir_prefix);
      std::string_view sv(line);
      if (sv[0] == '!') {
        r.negated = true;
        sv.remove_prefix(1);
      }
      if (sv.empty()) continue;
      if (sv.back() == '/') {
        r.dir_only = true;
        sv.remove_suffix(1);
      }
      if (sv.empty()) continue;
      if (sv[0] == '/') {
        sv.remove_prefix(1);
        r.match_basename = false;
      } else {
        r.match_basename = (sv.find('/') == std::string_view::npos);
      }
      r.pattern = std::string(sv);
      rules_.push_back(std::move(r));
    }
  }

  [[nodiscard]] bool is_ignored(std::string_view archive_rel_path, bool is_dir) const {
    const std::size_t slash = archive_rel_path.rfind('/');
    const std::string_view basename =
        (slash == std::string_view::npos) ? archive_rel_path : archive_rel_path.substr(slash + 1);
    if (basename == ".git" || basename == ".DS_Store") {
      return true;
    }

    bool ignored = false;
    for (const auto& r : rules_) {
      if (r.dir_only && !is_dir) continue;
      std::string_view rel_to_base = archive_rel_path;
      if (!r.base_prefix.empty()) {
        if (!archive_rel_path.starts_with(r.base_prefix)) continue;
        rel_to_base.remove_prefix(r.base_prefix.size());
        if (!rel_to_base.empty() && rel_to_base[0] == '/') rel_to_base.remove_prefix(1);
      }
      bool hit = false;
      if (r.match_basename) {
        const std::size_t s = rel_to_base.rfind('/');
        const std::string_view bn = (s == std::string_view::npos) ? rel_to_base : rel_to_base.substr(s + 1);
        hit = glob_match(r.pattern, bn);
      } else {
        hit = glob_match(r.pattern, rel_to_base);
      }
      if (hit) {
        ignored = !r.negated;
      }
    }
    return ignored;
  }

 private:
  std::vector<Rule> rules_;
};

export [[nodiscard]] inline Result<fs::path> validate_extract_path(
    std::string_view entry_path, const fs::path& dest_root, bool allow_absolute) {
  if (entry_path.empty()) {
    return fail(ErrorCode::SecurityViolation, "Empty archive entry path rejected");
  }
  if (entry_path.find('\0') != std::string_view::npos) {
    return fail(ErrorCode::SecurityViolation, "NUL byte in archive entry path rejected");
  }
  if (entry_path.size() >= 2 &&
      ((entry_path[0] >= 'A' && entry_path[0] <= 'Z') || (entry_path[0] >= 'a' && entry_path[0] <= 'z')) &&
      entry_path[1] == ':') {
    if (!allow_absolute) {
      return fail(ErrorCode::SecurityViolation,
                  std::format("Windows drive-letter path '{}' rejected (pass -P to allow)", entry_path));
    }
  }
  if (entry_path.front() == '/' || entry_path.front() == '\\') {
    if (!allow_absolute) {
      return fail(ErrorCode::SecurityViolation,
                  std::format("Absolute path '{}' rejected (pass -P to allow)", entry_path));
    }
  }

  const auto comps = split_components(entry_path);
  if (comps.empty()) {
    return fail(ErrorCode::SecurityViolation, "Empty normalized archive path rejected");
  }
  for (const auto& c : comps) {
    if (c == "..") {
      return fail(ErrorCode::SecurityViolation,
                  std::format("Path traversal component '..' in '{}' rejected", entry_path));
    }
  }

  if (allow_absolute && entry_path.front() == '/') {
    fs::path abs_target = "/";
    for (const auto& c : comps) abs_target /= c;
    return abs_target;
  }

  fs::path out = dest_root;
  for (const auto& c : comps) {
    out /= c;
  }
  return out;
}

export [[nodiscard]] inline Result<void> validate_symlink_target(
    const fs::path& link_location,
    std::string_view raw_target,
    const fs::path& dest_root,
    bool allow_absolute) {
  if (raw_target.empty()) {
    return fail(ErrorCode::SecurityViolation, "Empty symlink target rejected");
  }
  if (raw_target.find('\0') != std::string_view::npos) {
    return fail(ErrorCode::SecurityViolation, "NUL byte in symlink target rejected");
  }
  fs::path target_p(raw_target);
  if (target_p.is_absolute() || raw_target.front() == '/' || raw_target.front() == '\\') {
    if (!allow_absolute) {
      return fail(ErrorCode::SecurityViolation,
                  std::format("Absolute symlink target '{}' rejected (pass -P to allow)", raw_target));
    }
    return {};
  }

  const fs::path norm_root = dest_root.lexically_normal();
  const fs::path resolved = (link_location.parent_path() / target_p).lexically_normal();
  const fs::path rel = resolved.lexically_relative(norm_root);
  const std::string rel_s = rel.generic_string();
  if (rel.empty() || rel_s == ".." || rel_s.starts_with("../")) {
    return fail(ErrorCode::SecurityViolation,
                std::format("Symlink '{}' -> '{}' escapes destination directory",
                            link_location.string(), raw_target));
  }
  return {};
}

}  // namespace nax
