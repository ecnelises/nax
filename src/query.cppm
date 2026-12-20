module;

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <vector>

export module nax.query;

import nax.core;
import nax.cpu;
import nax.platform;
import nax.classifier;
import nax.format;
import nax.archive;

namespace nax {

// Select a small set of conventional project entry points from the index.
// Unrecognised archives get a count, never arbitrary samples of their files.
export inline std::vector<std::string_view> project_files(const ArchiveIndex& index) {
  using Candidate = std::tuple<std::size_t, int, std::string_view>;
  std::vector<Candidate> candidates;
  for (const auto& entry : index.entries) {
    if (entry.kind != EntryKind::Regular || !entry.raw_size) continue;
    const std::string_view path = entry.path;
    if (path.starts_with('.') || path.contains("/.")) continue;
    auto name = to_ascii_lower(path.substr(path.rfind('/') + 1));
    int rank = 0;
    if (name == "readme" || name == "readme.md" || name == "readme.rst" || name == "readme.txt") rank = 0;
    else if (name == "cmakelists.txt" || name == "package.swift" || name == "cargo.toml" ||
             name == "package.json" || name == "go.mod" || name == "pyproject.toml" ||
             name == "makefile" || name == "build.zig") rank = 1;
    else if (name == "main.c" || name == "main.cpp" || name == "main.rs" || name == "main.go" ||
             name == "main.swift" || name == "main.py" || name == "index.ts" || name == "index.js") rank = 2;
    else continue;
    candidates.emplace_back(std::ranges::count(path, '/'), rank, path);
  }
  std::ranges::sort(candidates);
  std::vector<std::string_view> paths;
  for (auto [depth, rank, path] : candidates) paths.push_back(path);
  return paths;
}

export struct SearchHit {
  std::string_view path;
  std::uint64_t line;
  std::uint64_t offset;
  std::string_view text;
};

export struct SearchResult {
  std::size_t count = 0;
  std::size_t binary_skipped = 0;
  std::string_view stopped;
};

using HitVisitor = std::function<bool(const SearchHit&)>;

// A line is a logical sequence across extents. Keep enough overlap for a
// literal crossing any page or window boundary, even for a multi-GiB line.
class LineSearch {
 public:
  LineSearch(std::string_view path, std::string_view literal, const HitVisitor& emit)
      : path_(path), literal_(literal), emit_(emit) {}

  bool feed(std::string_view input) {
    while (!input.empty()) {
      const auto block = input.substr(0, 64 * 1024);
      input.remove_prefix(block.size());
      // Most lines have no match. Search a block in one pass and count
      // newlines in bulk, keeping only the unfinished line's suffix.
      const auto base = seen_ - pending_.size();
      seen_ += block.size();
      std::string_view window = block;
      if (!pending_.empty()) {
        pending_.append(block);
        window = pending_;
      }
      std::size_t cursor = 0;
      for (;;) {
        if (matched_) {
          const auto nl = window.find('\n', cursor);
          if (nl == window.npos) { pending_.clear(); break; }
          ++line_;
          cursor = nl + 1;
          matched_ = false;
        }
        std::size_t lines;
        const auto rest = window.substr(cursor);
        const auto hit = cpu::find_literal(rest, literal_, lines);
        const auto before = rest.substr(0, hit);
        line_ += lines;
        const auto start = lines ? before.rfind('\n') + 1 : 0;
        if (hit == rest.npos) {
          const auto keep = std::min(before.size() - start, literal_.size() - 1 + context);
          pending_.assign(before.substr(before.size() - keep));
          break;
        }
        const auto pos = cursor + hit;
        if (!emit_match(window, cursor + start, pos, base)) return false;
        cursor = pos + literal_.size();
        matched_ = true;
      }
    }
    return true;
  }

 private:
  static constexpr std::size_t context = 96;

  bool emit_match(std::string_view window, std::size_t start, std::size_t pos, std::uint64_t base) {
    auto first = std::max(start, pos > context ? pos - context : 0);
    while (first < pos && (static_cast<unsigned char>(window[first]) & 0xc0) == 0x80) ++first;
    auto snippet = window.substr(first, pos - first + literal_.size() + context);
    const auto nl = snippet.find('\n');
    snippet = snippet.substr(0, nl);
    if (snippet.ends_with('\r')) snippet.remove_suffix(1);
    // Keep control sequences and malformed text out of JSON and terminals.
    auto valid = preview_text_length(std::as_bytes(std::span(snippet)), nl != snippet.npos);
    snippet = valid ? snippet.substr(0, *valid) : literal_;
    return emit_({path_, line_, base + pos, snippet});
  }

  std::string_view path_, literal_;
  const HitVisitor& emit_;
  std::string pending_;
  std::uint64_t seen_ = 0, line_ = 1;
  bool matched_ = false;
};

export inline Result<SearchResult> search_members(
    MemberReader& reader, std::string_view literal, std::span<const std::string> filters,
    std::size_t limit, const HitVisitor& emit) {
  if (!limit || literal.empty() || literal.size() > 1024 || literal.find_first_of("\r\n") != literal.npos ||
      !preview_text_length(std::as_bytes(std::span(literal)), true))
    return fail(ErrorCode::InvalidArgument, "Expected a nonempty UTF-8 literal of at most 1024 bytes and a positive limit");
  reader.allow_full_scan();
  SearchResult result;
  HitVisitor record = [&](const SearchHit& hit) {
    if (!emit(hit)) result.stopped = "budget";
    else if (++result.count == limit) result.stopped = "limit";
    return result.stopped.empty();
  };
  std::unordered_map<std::string_view, const ArchiveEntry*> targets;
  for (const auto& item : reader.index().entries) {
    if ((item.kind != EntryKind::Regular && item.kind != EntryKind::Hardlink) ||
        !entry_matches_filters(item.path, filters)) continue;
    const auto* entry = &item;
    if (item.kind == EntryKind::Hardlink) {
      if (targets.empty())
        for (const auto& e : reader.index().entries)
          if (e.kind == EntryKind::Regular) targets.emplace(e.path, &e);
      entry = targets.at(item.link_target);
    }
    LineSearch search(item.path, literal, record);
    bool first = true;
    auto done = reader.visit(*entry, 0, entry->raw_size, [&](auto extent, auto begin, auto size) {
      auto bytes = extent.subspan(begin, size);
      auto view = std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
      if (first && view.substr(0, 4096).contains('\0')) {
        ++result.binary_skipped;
        return false;
      }
      first = false;
      return search.feed(view);
    });
    if (!done) return std::unexpected(done.error());
    if (reader.exhausted()) result.stopped = "page_budget";
    if (!result.stopped.empty()) break;
  }
  return result;
}

}  // namespace nax
