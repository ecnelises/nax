#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if !defined(_WIN32)
#  include <sys/stat.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <sys/xattr.h>
#    include <sys/mount.h>
#  elif defined(__linux__)
#    include <sys/xattr.h>
#  endif
#endif

import nax.core;
import nax.cpu;
import nax.platform;
import nax.source;
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.archive;
import nax.query;
import nax.legacy;
import nax.cli;

namespace fs = std::filesystem;
using namespace nax;

struct TempDirGuard {
  fs::path dir;
  explicit TempDirGuard(std::string_view name) {
    std::array<std::byte, 16> id{};
    if (!random_bytes(id)) throw std::runtime_error("Cannot generate test directory name");
    dir = fs::temp_directory_path() / std::format("nax_test_{}_{}", name, to_hex(id));
    if (!fs::create_directory(dir)) throw std::runtime_error("Cannot reserve test directory");
  }
  ~TempDirGuard() {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
};

#define CHECK(cond)                                                                      \
  do {                                                                                   \
    if (!(cond)) {                                                                       \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
      return false;                                                                      \
    }                                                                                    \
  } while (false)

static void write_bytes_file(const fs::path& p, std::span<const std::byte> data) {
  if (p.has_parent_path()) fs::create_directories(p.parent_path());
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  if (!data.empty()) {
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
  }
  out.close();
}

static void write_text_file(const fs::path& p, std::string_view s) {
  write_bytes_file(p, std::span<const std::byte>(
                          reinterpret_cast<const std::byte*>(s.data()), s.size()));
}

static std::vector<std::byte> make_random_bytes(std::size_t n, std::uint32_t seed) {
  std::uint64_t x = seed + 0x9E3779B97F4A7C15ULL;
  std::vector<std::byte> out(n);
  for (auto& b : out) {
    x += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = x;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    b = static_cast<std::byte>(z & 0xFFU);
  }
  return out;
}

// Exercise exception unwinding from the standard library through an RAII frame.
static bool test_runtime_unwind() {
  fs::path missing;
  try {
    TempDirGuard temp("unwind");
    missing = temp.dir / "missing";
    (void)fs::file_size(missing);
  } catch (const fs::filesystem_error& error) {
    CHECK(error.path1() == missing);
    CHECK(!fs::exists(missing.parent_path()));
    return true;
  }
  return false;
}

static bool test_platform_fast_paths() {
  // Compare every byte class, unaligned loads, short tails and boundary ratios.
  std::array<unsigned char, 259> input{};
  for (unsigned value = 0; value < 256; ++value) {
    for (std::size_t n : {1, 8, 9, 10, 15, 16, 31, 32, 63, 64, 65, 127, 257}) {
      input.fill('a');
      for (std::size_t i = 1; i <= n; i += 9) input[i] = static_cast<unsigned char>(value);
      auto* p = input.data() + 1;
      std::size_t bad = 0;
      for (std::size_t i = 0; i < n; ++i) {
        auto x = p[i];
        if ((x < 32 && x != 9 && x != 10 && x != 13) || x == 127) ++bad;
      }
      CHECK(cpu::text_sample(p, n) == (value != 0 && bad <= n / 10));
      input[n] = 0;
      CHECK(!cpu::text_sample(p, n));
    }
  }
  // Exactly 90% printable, including allowed whitespace and high bytes.
  // Put the rejected byte in each possible lane and exercise short tails.
  alignas(8) std::array<unsigned char, 88> lanes{};
  for (unsigned offset = 0; offset < 8; ++offset) {
    auto* p = lanes.data() + offset;
    for (unsigned lane = 0; lane < 8; ++lane) {
      lanes.fill(0xff);
      for (unsigned j = 0; j < 8; ++j) {
        p[j * 8 + lane] = j % 2 ? 127 : 1;
        p[j * 8 + (lane + 1) % 8] = std::array{9, 10, 13}[j % 3];
      }
      CHECK(cpu::text_sample(p, 80));
      CHECK(!cpu::text_sample(p, 79));
      p[16 + lane] = 0;
      CHECK(!cpu::text_sample(p, 80));
    }
  }
  CHECK(!cpu::text_sample(nullptr, 0));
  // Use the standard library as the reference for overlapping matches,
  // unaligned starts, short tails and newline counts before the first hit.
  for (std::string_view needle : {"", "a", "ab", "aba", "aaaa", "aabaaa", "中文", "012345678901234567890"}) {
    for (std::size_t n = 0; n <= 96; ++n) {
      std::string s(n + 1, 'a');
      for (std::size_t i = 3; i < s.size(); i += 7) s[i] = '\n';
      if (n % 2) s.insert(1 + n / 2, needle);
      const auto data = std::string_view(s).substr(1);
      const auto pos = data.find(needle);
      const auto prefix = data.substr(0, pos);
      std::size_t lines = 99;
      CHECK(cpu::find_literal(data, needle, lines) == pos);
      CHECK(lines == static_cast<std::size_t>(std::count(prefix.begin(), prefix.end(), '\n')));
    }
  }
  TempDirGuard tmp("platform");
  auto bytes = make_random_bytes(65539, 91);
  write_bytes_file(tmp.dir / "payload", bytes);
  auto file = RandomAccessFile::open(tmp.dir / "payload", FileOpenMode::ReadOnly, ReadPattern::Sequential);
  CHECK(file);
  file->prefetch(0, bytes.size());
  auto map = file->map_readonly(ReadPattern::Random);
  file->close();
  CHECK(map.bytes().size() == bytes.size() && std::equal(bytes.begin(), bytes.end(), map.bytes().begin()));
  map = {};
  CHECK(file->map_readonly().bytes().empty());
  write_text_file(tmp.dir / "empty", "");
  auto empty = RandomAccessFile::open(tmp.dir / "empty", FileOpenMode::ReadOnly);
  CHECK(empty && empty->map_readonly().bytes().empty());
  for (int i = 0; i < 600; ++i) write_text_file(tmp.dir / std::to_string(i), "row");
  fs::create_directory(tmp.dir / "sub");
  auto items = list_directory(tmp.dir);
  CHECK(items && items->size() == 603);
#if defined(__APPLE__)
  struct statfs volume{};
  const bool apfs = ::statfs(tmp.dir.c_str(), &volume) == 0 && std::string_view(volume.f_fstypename) == "apfs";
#endif
  for (const auto& item : *items) {
#if defined(__APPLE__)
    if (apfs && item.path.filename() == "payload") CHECK(item.attributes.has_value());
#endif
    auto fast = read_native_metadata(item.path, false, &item);
    auto slow = read_native_metadata(item.path, false);
    CHECK(fast && slow && fast->kind == slow->kind && fast->size == slow->size);
    CHECK(fast->mtime_ns == slow->mtime_ns && fast->btime_ns == slow->btime_ns);
    CHECK(fast->dev == slow->dev && fast->ino == slow->ino && fast->nlink == slow->nlink);
    CHECK(fast->uid == slow->uid && fast->gid == slow->gid && fast->posix_mode == slow->posix_mode);
    CHECK(fast->bsd_flags == slow->bsd_flags);
  }
  const auto dest = tmp.dir / "existing";
  write_text_file(dest, "keep");
  CHECK(!clone_or_copy_file(tmp.dir / "payload", dest));
  auto kept = read_entire_file(dest);
  CHECK(kept && kept->size() == 4 && std::memcmp(kept->data(), "keep", 4) == 0);
  fs::create_directory(tmp.dir / "staged");
  write_text_file(tmp.dir / "staged/file", "data");
  CHECK(publish_tree(tmp.dir / "staged", tmp.dir / "sub"));
  CHECK(fs::is_empty(tmp.dir / "sub") && fs::exists(tmp.dir / "staged/file"));
  return true;
}

static bool test_classifier_and_entropy() {
  const auto text = make_default_group(0, GroupCategory::TextHigh);
  CHECK(text.codec_level == 9 && text.target_page_size == 512 * 1024);
  CHECK(make_default_group(0, GroupCategory::StoreMedia).target_page_size == 2 * 1024 * 1024);
  CHECK(make_default_group(0, GroupCategory::TextHigh, 1, 4096).target_page_size == 4096);
  CHECK(make_default_group(0, GroupCategory::FastBinary).codec_level == 3);
  CHECK(make_default_group(0, GroupCategory::FastBinary, 1).codec_level == 1);
  const auto rand_buf = make_random_bytes(4096, 42);
  CHECK(compute_shannon_entropy(rand_buf) > 7.8);
  CHECK(classify_file("unknown_blob.dat", rand_buf) == GroupCategory::StoreMedia);

  const std::string src = "#include <iostream>\nint main() { return 0; }\n";
  const auto src_span = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(src.data()), src.size());
  CHECK(classify_file("hello.cpp", src_span) == GroupCategory::TextHigh);

  const std::array<std::byte, 8> elf_head{
      std::byte{0x7F}, std::byte{'E'}, std::byte{'L'}, std::byte{'F'},
      std::byte{2}, std::byte{1}, std::byte{1}, std::byte{0}};
  CHECK(classify_file("a.out", elf_head) == GroupCategory::FastBinary);

  const std::array<std::byte, 8> macho_head{
      std::byte{0xCF}, std::byte{0xFA}, std::byte{0xED}, std::byte{0xFE},
      std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}};
  CHECK(classify_file("tool", macho_head) == GroupCategory::FastBinary);

  std::vector<std::byte> low_ent_bin(4096, std::byte{0});
  low_ent_bin[10] = std::byte{1};
  low_ent_bin[500] = std::byte{2};
  CHECK(classify_file("blob.raw", low_ent_bin) == GroupCategory::DefaultData);
  CHECK(classify_file("misnamed.zip", src_span) == GroupCategory::TextHigh);
  CHECK(classify_sample("misnamed.zip", elf_head).format == "elf");
  CHECK(classify_sample("misnamed.txt", low_ent_bin).group == GroupCategory::DefaultData);
  CHECK(classify_sample("empty", {}).format == "empty");
  CHECK(classify_sample("raw", std::vector<std::byte>(512, std::byte{0xff})).format == "binary");
  auto block = make_random_bytes(27001, 404);
  auto stream = block;
  for (int i = 0; i < 15; ++i) stream.insert(stream.end(), block.begin(), block.end());
  CHECK(classify_file("payload", std::span(stream).first(4096)) == GroupCategory::StoreMedia);
  CHECK(try_store_compression(stream));
  CHECK(!try_store_compression(make_random_bytes(stream.size(), 1)));
  return true;
}

static bool test_file_probe() {
  TempDirGuard tmp("probe");
  const auto data = tmp.dir / "payload";
  CHECK(!probe_file(tmp.dir));
  write_text_file(data, "");
  auto probe = probe_file(data);
  CHECK(probe && !probe->bytes_read && probe->classification.format == "empty");
  write_text_file(data, "PK\005\006");
  probe = probe_file(data);
  CHECK(probe && !probe->native && probe->classification.format == "zip");
  write_text_file(data, std::string("SQLite format 3\0", 16));
  probe = probe_file(data);
  CHECK(probe && !probe->native && probe->classification.format == "sqlite");
  write_text_file(data, std::string(257, '\0') + "ustar" + std::string(5000, '\0'));
  probe = probe_file(data);
  CHECK(probe && probe->bytes_read == 4096 && probe->classification.format == "tar");
  write_bytes_file(data, HEADER_MAGIC);
  CHECK(is_nax_archive_file(data));
  probe = probe_file(data);
  CHECK(!probe && probe.error().code == ErrorCode::FormatError);

  auto block = make_random_bytes(27001, 405);
  std::vector<std::byte> stream;
  for (int i = 0; i < 20; ++i) stream.insert(stream.end(), block.begin(), block.end());
  write_bytes_file(data, stream);
  const auto archive = tmp.dir / "no-extension";
  CreateOptions c;
  c.quiet = true;
  CHECK(create_archive(archive, std::array{data}, c));
  probe = probe_file(archive);
  CHECK(probe && probe->native && !probe->native->encrypted && probe->bytes_read == 224);
  CHECK(probe->classification.format == "nax" && probe->size < stream.size() / 4);
  auto bytes = read_entire_file(archive);
  CHECK(bytes);
  auto footer = FileFooter::deserialize(std::span(*bytes).last(FILE_FOOTER_SIZE));
  CHECK(footer && probe->native->index_bytes == footer->index_stored_size);
  (*bytes)[footer->index_offset] ^= std::byte{1};
  write_bytes_file(archive, *bytes);
  CHECK(probe_file(archive) && !verify_archive(archive, {}, 1, true));
  ++footer->index_offset;
  auto bad = footer->serialize();
  std::copy(bad.begin(), bad.end(), bytes->end() - FILE_FOOTER_SIZE);
  write_bytes_file(archive, *bytes);
  CHECK(!probe_file(archive));
  return true;
}

static bool test_multigroup_solid_and_multipage_roundtrip() {
  TempDirGuard tmp("multigroup");
  const fs::path src = tmp.dir / "src";
  fs::create_directories(src / "tiny");

  for (int i = 0; i < 50; ++i) {
    write_text_file(src / "tiny" / std::format("file_{:02}.txt", i),
                    std::format("Repeating text line {} for solid zstd compression test.\n", i));
  }
  const auto media = make_random_bytes(128 * 1024, 100);
  write_bytes_file(src / "clip.bin", media);

  std::vector<std::byte> elf(32 * 1024, std::byte{0x90});
  elf[0] = std::byte{0x7F};
  elf[1] = std::byte{'E'};
  elf[2] = std::byte{'L'};
  elf[3] = std::byte{'F'};
  write_bytes_file(src / "app", elf);

  write_bytes_file(src / "empty.dat", {});

  // 20 MiB compressible pattern file to force multi-page parallel split (with 128 KiB pages)
  std::vector<std::byte> big(20ULL * 1024 * 1024);
  for (std::size_t i = 0; i < big.size(); ++i) {
    big[i] = static_cast<std::byte>((i / 64 + (i % 13)) & 0xFF);
  }
  // Each logical page must also be a distinct physical page for this stress test.
  for (std::size_t i = 0; i < 160; ++i) big[i * 128 * 1024] = static_cast<std::byte>(i);
  write_bytes_file(src / "big_20m.dat", big);

  const fs::path nax_file = tmp.dir / "bundle.nax";
  CreateOptions copts;
  copts.threads = 4;
  copts.page_size_override = 128U * 1024U;
  copts.quiet = true;
  std::vector<fs::path> inputs{src};
  auto cres = create_archive(nax_file, inputs, copts);
  CHECK(cres.has_value());
  CHECK(cres->group_stats.size() >= 3);

  auto vres = verify_archive(nax_file, std::nullopt, 0, true);
  CHECK(vres.has_value());
  CHECK(vres->pages_verified >= 160);

  const fs::path out = tmp.dir / "out";
  ExtractOptions eopts;
  eopts.dest_dir = out;
  eopts.quiet = true;
  auto eres = extract_archive(nax_file, eopts);
  CHECK(eres.has_value());

  const fs::path root = out / "src";
  CHECK(fs::exists(root / "empty.dat"));
  CHECK(fs::file_size(root / "empty.dat") == 0);

  auto got_big = read_entire_file(root / "big_20m.dat");
  CHECK(got_big.has_value() && *got_big == big);
  {
    std::ostringstream output;
    CHECK(stream_member(nax_file, "src/big_20m.dat", {}, output));
    CHECK(output.view().size() == big.size() && std::memcmp(output.view().data(), big.data(), big.size()) == 0);
  }

  auto got_media = read_entire_file(root / "clip.bin");
  CHECK(got_media.has_value() && *got_media == media);

  auto got_elf = read_entire_file(root / "app");
  CHECK(got_elf.has_value() && *got_elf == elf);

  auto got_tiny = read_entire_file(root / "tiny" / "file_42.txt");
  CHECK(got_tiny.has_value());

  // Error propagation must also drain outstanding page decodes.
  auto handle = open_nax_archive_v1(nax_file, std::nullopt, true);
  CHECK(handle);
  auto offset = handle->index.pages.at(8).file_offset;
  handle->file.close();
  auto rw = RandomAccessFile::open(nax_file, FileOpenMode::ReadWriteExisting);
  std::array<std::byte, 1> damage{};
  CHECK(rw && rw->read_at(offset, damage));
  damage[0] ^= std::byte{1};
  CHECK(rw->write_at(offset, damage));
  rw->close();
  CHECK(!verify_archive(nax_file, std::nullopt, 1, true));
  CHECK(!verify_archive(nax_file, std::nullopt, 4, true));
  std::ostringstream partial;
  CHECK(!stream_member(nax_file, "src/big_20m.dat", {}, partial));
  CHECK(partial.view().size() < big.size());
  return true;
}

static bool rewrite_index(const fs::path& path, std::span<const std::byte> original,
                          const FileHeader& header, FileFooter footer, const ArchiveIndex& index) {
  auto bytes = index.serialize();
  bytes.insert(bytes.begin(), static_cast<std::byte>(CodecId::Store));
  footer.index_stored_size = bytes.size();
  footer.index_raw_size = bytes.size() - 1;
  std::copy_n(sha256(bytes).begin(), 16, footer.index_checksum16.begin());
  write_bytes_file(path, original.first(footer.index_offset));
  auto f = RandomAccessFile::open(path, FileOpenMode::ReadWriteExisting);
  CHECK(f && f->write_at(0, header.serialize()) && f->write_at(footer.index_offset, bytes));
  CHECK(f->write_at(footer.index_offset + bytes.size(), footer.serialize()));
  return true;
}

static bool test_ordered_pages() {
  TempDirGuard tmp("ordered_pages");
  const auto archive = tmp.dir / "image.nax";
  constexpr std::size_t page = 1024 * 1024;
  auto block = make_random_bytes(page, 313);
  auto bytes = block;
  bytes.resize(2 * page);  // Incompressible header, followed by a hole.
  bytes.insert(bytes.end(), block.begin(), block.end());
  bytes.resize(3 * page + 37, std::byte{42});
  write_bytes_file(tmp.dir / "data/image", bytes);
  CreateOptions c;
  c.page_size_override = page;
  c.threads = 3;
  c.quiet = true;
  auto created = create_archive(archive, std::array{tmp.dir / "data"}, c);
  CHECK(created && created->version_minor == 1 && created->dedup_saved_bytes == page);
  auto h = open_nax_archive_v1(archive, std::nullopt, true);
  CHECK(h && h->index.pages.size() == 3);
  const auto& entry = h->index.entries.back();
  CHECK(entry.page_digest && entry.extents.size() == 4);
  CHECK(entry.extents[0].page_id == entry.extents[2].page_id);
  CHECK(h->index.pages[0].codec == CodecId::Store && h->index.pages[1].codec == CodecId::Zstd);
  // Derive the expected ordered digest from the original bytes, independently
  // of the index, including the repeated page and the partial final page.
  BinaryWriter manifest;
  manifest.write_string_raw("NAX1-PAGES");
  manifest.write_u64(bytes.size());
  for (std::size_t i = 0; i < bytes.size(); i += page) {
    auto part = std::span(bytes).subspan(i, std::min(page, bytes.size() - i));
    manifest.write_u64(part.size());
    manifest.write_bytes(sha256(part));
  }
  CHECK(sha256(manifest.data()) == entry.content_sha256);
  h->file.close();
  std::ostringstream output;
  CHECK(stream_member(archive, entry.path, {}, output));
  CHECK(output.view().size() == bytes.size() && !std::memcmp(output.view().data(), bytes.data(), bytes.size()));
  auto slice = preview_member(archive, entry.path, {}, page - 3, 11);
  CHECK(slice && slice->pages_read == 2 && slice->decoded_bytes == 2 * page);
  CHECK(slice->bytes.size() == 11 && !std::memcmp(slice->bytes.data(), bytes.data() + page - 3, 11));
  auto end = preview_member(archive, entry.path, {}, bytes.size(), 16);
  CHECK(end && end->bytes.empty() && end->pages_read == 0);
  CHECK(!preview_member(archive, entry.path, {}, bytes.size() + 1, 1));
  CHECK(!preview_member(archive, entry.path, {}, 0, MAX_PREVIEW_BYTES + 1));
  ExtractOptions x;
  x.quiet = true;
  x.dest_dir = tmp.dir / "out";
  x.no_clobber = true;
  CHECK(extract_archive(archive, x));
  auto diff = diff_archive(archive, x.dest_dir, {});
  CHECK(diff && diff->items.empty());
  auto restored = read_entire_file(x.dest_dir / entry.path);
  CHECK(restored && *restored == bytes);
  (*restored)[page + 1] = std::byte{1};
  write_bytes_file(x.dest_dir / entry.path, *restored);
  diff = diff_archive(archive, x.dest_dir, {});
  CHECK(diff && diff->items.size() == 1 && diff->items.front().action == "modified");

  c.threads = 1;
  c.deduplicate = false;
  c.level_override = 0;
  const auto flat = tmp.dir / "stored.nax";
  CHECK(create_archive(flat, std::array{tmp.dir / "data"}, c));
  auto stored = open_nax_archive_v1(flat, std::nullopt, true);
  CHECK(stored && stored->index.pages.size() == 4);
  for (const auto& p : stored->index.pages) CHECK(p.codec == CodecId::Store);
  stored->file.close();
  x.no_clobber = false;
  CHECK(extract_archive(flat, x));
  restored = read_entire_file(x.dest_dir / entry.path);
  CHECK(restored && *restored == bytes);

  auto original = read_entire_file(archive);
  CHECK(original);
  for (int mode = 0; mode < 5; ++mode) {
    auto idx = h->index;
    auto& e = idx.entries.back();
    auto header = h->header;
    if (mode == 0) std::swap(e.extents[0], e.extents[1]);
    if (mode == 1) e.content_sha256[0] ^= std::byte{1};
    if (mode == 2) e.extents[2].page_id = e.extents[1].page_id;
    if (mode == 3) header.version_minor = 0;
    if (mode == 4) {
      --e.extents[0].length;
      --e.raw_size;
    }
    CHECK(rewrite_index(archive, *original, header, h->footer, idx));
    CHECK(!verify_archive(archive, std::nullopt, 3, true));
    CHECK(!extract_archive(archive, x));
    auto unchanged = read_entire_file(x.dest_dir / entry.path);
    CHECK(unchanged && *unchanged == bytes);
  }
  // A failed restore into an absent tree must leave no partial tree behind.
  (*original)[h->index.pages[0].file_offset + 7] ^= std::byte{1};
  write_bytes_file(archive, *original);
  CHECK(!preview_member(archive, entry.path, {}, 0, 5));
  CHECK(!preview_member(archive, entry.path, {}, 2 * page, 5));
  auto tail = preview_member(archive, entry.path, {}, 0, 12, true);
  CHECK(tail && tail->pages_read == 1 && tail->offset == bytes.size() - 12);
  CHECK(tail->bytes == std::vector<std::byte>(12, std::byte{42}));
  CHECK(!verify_archive(archive, {}, 2, true));
  x.dest_dir = tmp.dir / "failed";
  CHECK(!extract_archive(archive, x));
  CHECK(!fs::exists(x.dest_dir / "data"));
  return true;
}

static bool test_page_updates() {
  TempDirGuard tmp("page_updates");
  const auto archive = tmp.dir / "versions.nax";
  auto bytes = make_random_bytes(3 * 1024 * 1024 + 1, 67);
  write_text_file(tmp.dir / "old", "first");
  write_bytes_file(tmp.dir / "one", bytes);
  CreateOptions c;
  c.quiet = true;
  c.page_size_override = 1024 * 1024;
  c.encrypt = true;
  c.password = "pages";
  auto created = create_archive(archive, std::array{tmp.dir / "old"}, c);
  CHECK(created && created->version_minor == 0);
  auto first = append_archive(archive, std::array{tmp.dir / "one"}, c);
  CHECK(first && first->version_minor == 1);
  auto probe = probe_file(archive);
  CHECK(probe && probe->native && probe->native->minor == 1 && probe->native->encrypted_index);
  ListOptions list;
  list.password = c.password;
  auto sample = preview_member(archive, "one", list, 99, 321);
  CHECK(sample && sample->bytes.size() == 321 && !std::memcmp(sample->bytes.data(), bytes.data() + 99, 321));
  bytes[5] ^= std::byte{1};
  write_bytes_file(tmp.dir / "two", bytes);
  auto second = append_archive(archive, std::array{tmp.dir / "two"}, c);
  CHECK(second && second->total_page_raw_bytes == first->total_page_raw_bytes + c.page_size_override);
  CHECK(remove_entries(archive, std::array{std::string("old"), std::string("one")}, c.password));
  CHECK(compact_archive(archive, c.password, true, false));
  write_bytes_file(tmp.dir / "copy", bytes);
  auto third = append_archive(archive, std::array{tmp.dir / "copy"}, c);
  CHECK(third && third->total_page_raw_bytes == bytes.size());
  CHECK(verify_archive(archive, c.password, 1, true));
  ExtractOptions x;
  x.password = c.password;
  x.dest_dir = tmp.dir / "out";
  x.smart_dir = false;
  x.quiet = true;
  CHECK(extract_archive(archive, x));
  for (auto name : {"two", "copy"}) {
    auto file = read_entire_file(x.dest_dir / name);
    CHECK(file && *file == bytes);
  }
  return true;
}

static bool test_buffered_batches() {
  TempDirGuard tmp("batches");
  const auto src = tmp.dir / "src";
  for (unsigned i = 0; i < 160; ++i) {
    write_text_file(src / std::format("{:03}", i), std::string(i * 5, static_cast<char>('a' + i % 23)));
  }
  write_bytes_file(src / "042.big", make_random_bytes(3 * 1024 * 1024, 906));
  write_text_file(src / "050.log", std::string(900000, 'a'));
  write_text_file(src / "100.zeros", std::string(16384, '\0'));
  fs::create_directory(src / "200.empty");
  const auto archive = tmp.dir / "batch.nax";
  for (int level : {-1, 0, 9}) {
    CreateOptions c;
    c.quiet = true;
    c.threads = 4;
    c.overwrite = true;
    c.level_override = level;
    CHECK(create_archive(archive, std::array{src}, c));
    ExtractOptions x;
    x.quiet = true;
    x.threads = 3;
    x.dest_dir = tmp.dir / std::to_string(level);
    CHECK(extract_archive(archive, x));
    CHECK(fs::is_empty(x.dest_dir / "src/200.empty"));
    for (const auto& f : fs::directory_iterator(src)) {
      if (f.is_directory()) continue;
      auto got = read_entire_file(x.dest_dir / "src" / f.path().filename());
      auto original = read_entire_file(f.path());
      CHECK(original && got && *got == *original);
    }
  }
  return true;
}

static bool test_multipage_dedup_candidates() {
  TempDirGuard tmp("size_candidates");
  const auto src = tmp.dir / "src";
  const auto archive = tmp.dir / "pages.nax";
  const auto first = make_random_bytes(16385, 21);
  auto different = first;
  different.back() ^= std::byte{1};
  const auto unique = make_random_bytes(16386, 22);
  write_bytes_file(src / "a", first);
  write_bytes_file(src / "b", different);
  write_bytes_file(src / "c", first);
  write_bytes_file(src / "d", unique);
  CreateOptions c;
  c.quiet = true;
  c.page_size_override = 4096;
  auto created = create_archive(archive, std::array{src}, c);
  CHECK(created && created->dedup_saved_bytes == first.size());
  CHECK(created->total_page_raw_bytes == 2 * first.size() + unique.size());

  // The first incoming file of this size can reuse pages from the old index.
  write_bytes_file(tmp.dir / "append", different);
  auto appended = append_archive(archive, std::array{tmp.dir / "append"}, c);
  CHECK(appended && appended->total_page_raw_bytes == created->total_page_raw_bytes);
  CHECK(appended->dedup_saved_bytes == 2 * first.size());
  ExtractOptions x;
  x.quiet = true;
  x.smart_dir = false;
  x.dest_dir = tmp.dir / "out";
  CHECK(extract_archive(archive, x));
  for (auto name : {"src/a", "src/b", "src/c", "src/d", "append"}) {
    auto expected = read_entire_file(tmp.dir / name);
    auto actual = read_entire_file(x.dest_dir / name);
    CHECK(expected && actual && *actual == *expected);
  }
  c.deduplicate = false;
  auto plain = create_archive(tmp.dir / "plain.nax", std::array{src}, c);
  CHECK(plain && plain->total_page_raw_bytes == 3 * first.size() + unique.size());
  return true;
}

static bool test_dedup_and_cow_extraction() {
  TempDirGuard tmp("dedup");
  const fs::path src = tmp.dir / "dup_proj";
  fs::create_directories(src);

  const auto payload = make_random_bytes(256 * 1024, 777);
  for (int i = 0; i < 4; ++i) {
    write_bytes_file(src / std::format("copy_{}.bin", i), payload);
  }

  const fs::path nax_file = tmp.dir / "dedup.nax";
  CreateOptions copts;
  copts.quiet = true;
  std::vector<fs::path> inputs{src};
  auto cres = create_archive(nax_file, inputs, copts);
  CHECK(cres.has_value());
  CHECK(cres->dedup_saved_bytes == 3ULL * 256 * 1024);
  CHECK(fs::file_size(nax_file) < 350ULL * 1024);

  const fs::path out = tmp.dir / "out";
  ExtractOptions eopts;
  eopts.dest_dir = out;
  eopts.quiet = true;
  auto eres = extract_archive(nax_file, eopts);
  CHECK(eres.has_value());

  // Modify copy_0.bin and verify copy_1..copy_3 stay untouched (CoW independence)
  const fs::path p0 = out / "dup_proj" / "copy_0.bin";
  write_text_file(p0, "mutated");

  for (int i = 1; i < 4; ++i) {
    auto got = read_entire_file(out / "dup_proj" / std::format("copy_{}.bin", i));
    CHECK(got.has_value() && *got == payload);
  }
  return true;
}

static bool test_permissions_symlinks_hardlinks_xattr() {
  TempDirGuard tmp("meta");
  const fs::path src = tmp.dir / "meta_proj";
  fs::create_directories(src);

  const fs::path script = src / "run.sh";
  write_text_file(script, "#!/bin/sh\necho ok\n");
  const fs::path ro = src / "readonly.txt";
  write_text_file(ro, "immutable content");

#if !defined(_WIN32)
  CHECK(::chmod(script.c_str(), 0755) == 0);
  CHECK(::chmod(ro.c_str(), 0444) == 0);

  const fs::path sym = src / "link_to_run";
  CHECK(::symlink("run.sh", sym.c_str()) == 0);

  const fs::path hl_orig = src / "hl_a.txt";
  write_text_file(hl_orig, "hardlinked payload");
  const fs::path hl_link = src / "hl_b.txt";
  fs::create_hard_link(hl_orig, hl_link);

#  if defined(__APPLE__)
  const char* xkey = "com.nax.test";
  const char* xval = "apfs_xattr_ok";
  CHECK(::setxattr(script.c_str(), xkey, xval, std::strlen(xval), 0, XATTR_NOFOLLOW) == 0);
#  elif defined(__linux__)
  const char* xkey = "user.nax.test";
  const char* xval = "linux_xattr_ok";
  (void)::lsetxattr(script.c_str(), xkey, xval, std::strlen(xval), 0);
#  endif
#endif

  const fs::path nax_file = tmp.dir / "meta.nax";
  CreateOptions copts;
  copts.quiet = true;
  std::vector<fs::path> inputs{src};
  auto cres = create_archive(nax_file, inputs, copts);
  CHECK(cres.has_value());

  const fs::path out = tmp.dir / "out";
  ExtractOptions eopts;
  eopts.dest_dir = out;
  eopts.quiet = true;
  auto eres = extract_archive(nax_file, eopts);
  CHECK(eres.has_value());

  const fs::path ext_root = out / "meta_proj";
#if !defined(_WIN32)
  struct stat st_script{};
  CHECK(::lstat((ext_root / "run.sh").c_str(), &st_script) == 0);
  CHECK((st_script.st_mode & 0777) == 0755);

  struct stat st_ro{};
  CHECK(::lstat((ext_root / "readonly.txt").c_str(), &st_ro) == 0);
  CHECK((st_ro.st_mode & 0777) == 0444);
  // Restore write bit so TempDirGuard can clean up smoothly if needed
  (void)::chmod((ext_root / "readonly.txt").c_str(), 0644);
  (void)::chmod(ro.c_str(), 0644);

  CHECK(fs::is_symlink(ext_root / "link_to_run"));
  CHECK(fs::read_symlink(ext_root / "link_to_run") == "run.sh");

  struct stat st_a{}, st_b{};
  CHECK(::lstat((ext_root / "hl_a.txt").c_str(), &st_a) == 0);
  CHECK(::lstat((ext_root / "hl_b.txt").c_str(), &st_b) == 0);
  CHECK(st_a.st_ino == st_b.st_ino);
  CHECK(st_a.st_nlink == 2);

#  if defined(__APPLE__)
  char buf[64]{};
  const ssize_t xgot = ::getxattr((ext_root / "run.sh").c_str(), xkey, buf, sizeof(buf), 0, XATTR_NOFOLLOW);
  CHECK(xgot == static_cast<ssize_t>(std::strlen(xval)));
  CHECK(std::string_view(buf, static_cast<std::size_t>(xgot)) == xval);
  CHECK(!fs::exists(ext_root / "._run.sh"));
#  endif
#endif
  return true;
}

static bool test_natural_paths_and_gitignore() {
  TempDirGuard tmp("paths");
  const fs::path proj = tmp.dir / "deep" / "proj";
  fs::create_directories(proj / "sub");
  fs::create_directories(proj / ".git");

  write_text_file(proj / ".gitignore", "*.log\nbuild/\n");
  write_text_file(proj / ".git" / "HEAD", "ref: refs/heads/main\n");
  write_text_file(proj / "a.txt", "keep a");
  write_text_file(proj / "sub" / "b.txt", "keep b");
  write_text_file(proj / "sub" / "debug.log", "ignore me");
  write_text_file(proj / "build" / "out.o", "ignore dir");

  // Multi absolute path common-parent normalization
  const fs::path nax_multi = tmp.dir / "multi.nax";
  CreateOptions copts;
  copts.quiet = true;
  std::vector<fs::path> multi_inputs{proj / "a.txt", proj / "sub" / "b.txt"};
  auto cm = create_archive(nax_multi, multi_inputs, copts);
  CHECK(cm.has_value());

  ListOptions lopts;
  auto entries_m = read_archive_entries_for_list(nax_multi, lopts);
  CHECK(entries_m.has_value());
  CHECK(entries_m->size() == 2);
  CHECK((*entries_m)[0].path == "a.txt");
  CHECK((*entries_m)[1].path == "sub/b.txt");

  // --git-ignore test
  const fs::path nax_gi = tmp.dir / "gi.nax";
  copts.path_opts.respect_gitignore = true;
  std::vector<fs::path> gi_inputs{proj};
  auto cgi = create_archive(nax_gi, gi_inputs, copts);
  CHECK(cgi.has_value());

  auto entries_gi = read_archive_entries_for_list(nax_gi, lopts);
  CHECK(entries_gi.has_value());
  for (const auto& e : *entries_gi) {
    CHECK(e.path != "proj/.git" && !e.path.starts_with("proj/.git/"));
    CHECK(e.path.find("debug.log") == std::string::npos);
    CHECK(e.path.find("build/") == std::string::npos);
  }
  return true;
}

static bool test_anti_tar_bomb_extraction() {
  TempDirGuard tmp("tarbomb");
  const fs::path bomb_src = tmp.dir / "bomb_src";
  fs::create_directories(bomb_src);
  write_text_file(bomb_src / "a.txt", "A");
  write_text_file(bomb_src / "b.txt", "B");

  // Archive A: multiple root entries (a.txt, b.txt)
  const fs::path bomb_nax = tmp.dir / "mybomb.nax";
  CreateOptions copts;
  copts.quiet = true;
  std::vector<fs::path> inputs_a{bomb_src / "a.txt", bomb_src / "b.txt"};
  CHECK(create_archive(bomb_nax, inputs_a, copts).has_value());

  const fs::path dest_a = tmp.dir / "dest_a";
  ExtractOptions eopts;
  eopts.dest_dir = dest_a;
  eopts.quiet = true;
  CHECK(extract_archive(bomb_nax, eopts).has_value());
  CHECK(fs::exists(dest_a / "mybomb" / "a.txt"));
  CHECK(fs::exists(dest_a / "mybomb" / "b.txt"));
  CHECK(!fs::exists(dest_a / "a.txt"));

  // Archive B: single top-level directory "myproj"
  const fs::path single_src = tmp.dir / "myproj";
  fs::create_directories(single_src);
  write_text_file(single_src / "a.txt", "clean");
  const fs::path single_nax = tmp.dir / "clean.nax";
  std::vector<fs::path> inputs_b{single_src};
  CHECK(create_archive(single_nax, inputs_b, copts).has_value());

  const fs::path dest_b = tmp.dir / "dest_b";
  eopts.dest_dir = dest_b;
  CHECK(extract_archive(single_nax, eopts).has_value());
  CHECK(fs::exists(dest_b / "myproj" / "a.txt"));
  CHECK(!fs::exists(dest_b / "clean" / "myproj"));
  return true;
}

static bool write_test_index(const fs::path& out_path, std::span<const std::byte> raw_idx) {
  FileHeader hdr;
  (void)random_bytes(hdr.archive_uuid);
  std::vector<std::byte> framed;
  framed.push_back(static_cast<std::byte>(CodecId::Store));
  framed.insert(framed.end(), raw_idx.begin(), raw_idx.end());

  FileFooter ftr;
  ftr.index_offset = FILE_HEADER_SIZE;
  ftr.index_stored_size = framed.size();
  ftr.index_raw_size = raw_idx.size();
  const auto isum = sha256(framed);
  std::memcpy(ftr.index_checksum16.data(), isum.data(), 16);

  auto rf = RandomAccessFile::open(out_path, FileOpenMode::CreateTruncateReadWrite);
  if (!rf) return false;
  if (!rf->write_at(0, hdr.serialize())) return false;
  if (!rf->write_at(FILE_HEADER_SIZE, framed)) return false;
  if (!rf->write_at(FILE_HEADER_SIZE + framed.size(), ftr.serialize())) return false;
  rf->close();
  return true;
}

static bool test_v1_extensions() {
  FileHeader header;
  header.version_minor = FORMAT_VERSION_MINOR + 1;
  auto future = FileHeader::deserialize(header.serialize());
  CHECK(!future && future.error().code == ErrorCode::Unsupported);
  header.version_minor = 0;
  header.flags = 4;
  auto flags = FileHeader::deserialize(header.serialize());
  CHECK(!flags && flags.error().code == ErrorCode::Unsupported);

  TempDirGuard tmp("extensions");
  const auto archive = tmp.dir / "extra.nax";
  ArchiveIndex idx;
  ArchiveEntry entry;
  entry.path = "empty";
  entry.content_sha256 = sha256({});
  idx.entries.push_back(entry);
  auto raw = idx.serialize();
  // Replace the final zero TLV count with a single zero-length optional tag.
  raw[raw.size() - 2] = std::byte{1};
  raw.insert(raw.end(), {std::byte{42}, {}, {}, {}, {}, {}});
  CHECK(write_test_index(archive, raw));
  auto original = read_entire_file(archive);
  CHECK(original && verify_archive(archive, std::nullopt, 1, true));
  const auto other = tmp.dir / "other";
  write_text_file(other, "add");
  auto add = append_archive(archive, std::array{other}, {});
  auto rm = remove_entries(archive, std::array{std::string("empty")}, std::nullopt);
  auto compact = compact_archive(archive, std::nullopt, true);
  CHECK(!add && add.error().code == ErrorCode::Unsupported);
  CHECK(!rm && rm.error().code == ErrorCode::Unsupported);
  CHECK(!compact && compact.error().code == ErrorCode::Unsupported);
  auto after = read_entire_file(archive);
  CHECK(after && *after == *original);
  // A page digest cannot represent an empty entry.
  raw[raw.size() - 6] = static_cast<std::byte>(TlvTag::PageDigest);
  CHECK(!ArchiveIndex::deserialize(raw));
  return true;
}

static bool test_append_settings() {
  TempDirGuard tmp("append_settings");
  const auto archive = tmp.dir / "settings.nax";
  const auto first = tmp.dir / "first", second = tmp.dir / "second";
  write_text_file(first, std::string(10000, 'A'));
  write_text_file(second, std::string(9000, 'B'));
  CreateOptions opts;
  opts.quiet = true;
  opts.smart_group = false;
  opts.page_size_override = 65536;
  CHECK(create_archive(archive, std::array{first}, opts));
  opts.level_override = 0;
  opts.page_size_override = 4096;
  CHECK(append_archive(archive, std::array{second}, opts));
  auto h = open_nax_archive_v1(archive, std::nullopt, false, false);
  CHECK(h && h->index.groups.size() == 2 && h->index.pages.size() == 4);
  CHECK(h->index.groups[0].default_codec == CodecId::Zstd);
  CHECK(h->index.groups[1].default_codec == CodecId::Store);
  CHECK(h->index.entries.back().extents.size() == 3);
  for (const auto& page : h->index.pages)
    if (page.group_id == 1) CHECK(page.codec == CodecId::Store && page.raw_size <= 4096);
  return true;
}

static bool test_path_traversal_and_symlink_escape() {
  TempDirGuard tmp("security");
  const fs::path dest = tmp.dir / "sandbox" / "extract";
  fs::create_directories(dest);

  // Case 1: path traversal ../escape.txt
  {
    ArchiveIndex idx;
    ArchiveEntry evil;
    evil.path = "../escape.txt";
    evil.kind = EntryKind::Regular;
    evil.raw_size = 0;
    idx.entries.push_back(std::move(evil));

    const fs::path mal = tmp.dir / "trav.nax";
    CHECK(write_test_index(mal, idx.serialize()));

    ExtractOptions eopts;
    eopts.dest_dir = dest;
    eopts.smart_dir = false;
    eopts.quiet = true;
    auto res = extract_archive(mal, eopts);
    CHECK(!res.has_value());
    CHECK(res.error().code == ErrorCode::SecurityViolation);
    CHECK(!fs::exists(tmp.dir / "sandbox" / "escape.txt"));
  }

  // Case 2: symlink escape sub/evil -> ../../outside
  {
    ArchiveIndex idx;
    ArchiveEntry evil;
    evil.path = "sub/evil";
    evil.kind = EntryKind::Symlink;
    evil.link_target = "../../outside";
    idx.entries.push_back(std::move(evil));

    const fs::path mal = tmp.dir / "sym_esc.nax";
    CHECK(write_test_index(mal, idx.serialize()));

    ExtractOptions eopts;
    eopts.dest_dir = dest;
    eopts.smart_dir = false;
    eopts.quiet = true;
    auto res = extract_archive(mal, eopts);
    CHECK(!res.has_value());
    CHECK(res.error().code == ErrorCode::SecurityViolation);
    CHECK(!fs::exists(dest / "sub" / "evil"));
  }
  return true;
}

static bool test_encryption_tamper_and_rekey() {
  TempDirGuard tmp("crypto");
  const fs::path src = tmp.dir / "secret_dir";
  fs::create_directories(src);
  write_text_file(src / "secret.txt", "top secret payload repeated for compression");

  const fs::path nax_file = tmp.dir / "secret.nax";
  CreateOptions copts;
  copts.encrypt = true;
  copts.encrypt_index = true;
  copts.password = "hunter2";
  copts.quiet = true;
  std::vector<fs::path> inputs{src};
  CHECK(create_archive(nax_file, inputs, copts).has_value());

  auto scrypt = copts;
  scrypt.kdf_params.alg = KdfAlg::Scrypt;
  const auto alt = tmp.dir / "scrypt.nax";
  CHECK(create_archive(alt, inputs, scrypt));
  auto reopened = open_nax_archive_v1(alt, scrypt.password, true, false);
  CHECK(reopened && reopened->header.kdf.alg == KdfAlg::Scrypt);
  CHECK(verify_archive(alt, scrypt.password, 1, true, false));

  // Listing without password should fail with PasswordRequired when prompting is disabled
  {
    ListOptions lopts;
    lopts.allow_prompt = false;
    auto r = read_archive_entries_for_list(nax_file, lopts);
    CHECK(!r.has_value());
    CHECK(r.error().code == ErrorCode::PasswordRequired);
  }

  // Wrong password -> AuthFailed
  {
    ExtractOptions eopts;
    eopts.dest_dir = tmp.dir / "bad_out";
    eopts.password = "wrong_pw";
    eopts.quiet = true;
    auto r = extract_archive(nax_file, eopts);
    CHECK(!r.has_value());
    CHECK(r.error().code == ErrorCode::AuthFailed);
  }

  // Right password -> succeeds
  {
    ExtractOptions eopts;
    eopts.dest_dir = tmp.dir / "good_out";
    eopts.password = "hunter2";
    eopts.quiet = true;
    auto r = extract_archive(nax_file, eopts);
    CHECK(r.has_value());
    auto got = read_entire_file(tmp.dir / "good_out" / "secret_dir" / "secret.txt");
    CHECK(got.has_value());
  }

  // Rekey O(1) password rotation
  CHECK(rekey_archive(nax_file, "hunter2", "new_secret_99").has_value());
  {
    auto v_old = verify_archive(nax_file, "hunter2", 0, true);
    CHECK(!v_old.has_value());
    CHECK(v_old.error().code == ErrorCode::AuthFailed);

    auto v_new = verify_archive(nax_file, "new_secret_99", 0, true);
    CHECK(v_new.has_value());
  }

  // Tamper 1 byte in stored page 0 -> verify fails with AuthFailed
  {
    auto h = open_nax_archive_v1(nax_file, "new_secret_99", true);
    CHECK(h.has_value());
    CHECK(!h->index.pages.empty());
    const std::uint64_t tamper_off = h->index.pages[0].file_offset;
    h->file.close();

    auto rw = RandomAccessFile::open(nax_file, FileOpenMode::ReadWriteExisting);
    CHECK(rw.has_value());
    std::array<std::byte, 1> b{};
    CHECK(rw->read_at(tamper_off, b).has_value());
    b[0] = static_cast<std::byte>(static_cast<std::uint8_t>(b[0]) ^ 0xFFU);
    CHECK(rw->write_at(tamper_off, b).has_value());
    rw->close();

    auto vt = verify_archive(nax_file, "new_secret_99", 0, true);
    CHECK(!vt.has_value());
    CHECK(vt.error().code == ErrorCode::AuthFailed);
  }
  return true;
}

template <bool encrypted>
static bool test_transactional_append_rm_compact() {
  TempDirGuard tmp("tx");
  const fs::path src = tmp.dir / "proj";
  fs::create_directories(src);
  write_bytes_file(src / "keep.bin", make_random_bytes(128 * 1024, 1));
  write_bytes_file(src / "replace.bin", make_random_bytes(128 * 1024, 2));
  write_bytes_file(src / "drop.bin", make_random_bytes(128 * 1024, 3));

  const fs::path nax_file = tmp.dir / "tx.nax";
  CreateOptions copts;
  copts.encrypt = encrypted;
  if (encrypted) copts.password = "compact-test";
  copts.page_size_override = 64 * 1024;
  copts.quiet = true;
  std::vector<fs::path> inputs{src};
  CHECK(create_archive(nax_file, inputs, copts).has_value());

  // Append a new file and overwrite replace.bin
  const auto new_replace = make_random_bytes(128 * 1024, 99);
  CreateOptions aopts = copts;
  write_text_file(src / "added.txt", "newly appended");
  write_bytes_file(src / "replace.bin", new_replace);
  aopts.path_opts.chdir = tmp.dir;
  aopts.path_opts.keep_parents = false;
  std::vector<fs::path> app_inputs{fs::path("proj/added.txt"), fs::path("proj/replace.bin")};
  auto ares = append_archive(nax_file, app_inputs, aopts);
  CHECK(ares.has_value());
  CHECK(ares->dead_bytes > 0);

  // Remove proj/drop.bin
  std::vector<std::string> rm_pats{"proj/drop.bin"};
  auto rres = remove_entries(nax_file, rm_pats, copts.password);
  CHECK(rres.has_value() && *rres == 1);

  const std::uint64_t size_before_compact = fs::file_size(nax_file);
  auto cres = compact_archive(nax_file, copts.password, true);
  CHECK(cres.has_value());
  CHECK(cres->dead_bytes == 0);
  CHECK(fs::file_size(nax_file) < size_before_compact);
  CHECK(verify_archive(nax_file, copts.password, 0, true).has_value());

  const fs::path out = tmp.dir / "out";
  ExtractOptions eopts;
  eopts.password = copts.password;
  eopts.dest_dir = out;
  eopts.quiet = true;
  CHECK(extract_archive(nax_file, eopts).has_value());
  CHECK(!fs::exists(out / "proj" / "drop.bin"));
  CHECK(fs::exists(out / "proj" / "added.txt"));
  auto got_rep = read_entire_file(out / "proj" / "replace.bin");
  CHECK(got_rep.has_value() && *got_rep == new_replace);
  return true;
}

static bool test_legacy_tar_gz_and_bz2_extraction() {
#if !defined(_WIN32)
  TempDirGuard tmp("legacy");
  const fs::path src = tmp.dir / "src";
  fs::create_directories(src);
  write_text_file(src / "hello.txt", "hello from legacy tar\n");
  write_text_file(src / "second.txt", "second file\n");

  const fs::path tgz = tmp.dir / "bomb.tar.gz";
  const fs::path tbz2 = tmp.dir / "bomb.tar.bz2";

  const std::string cmd_gz = std::format("COPYFILE_DISABLE=1 tar -czf \"{}\" -C \"{}\" hello.txt second.txt",
                                         tgz.string(), src.string());
  const std::string cmd_bz2 = std::format("COPYFILE_DISABLE=1 tar -cjf \"{}\" -C \"{}\" hello.txt second.txt",
                                          tbz2.string(), src.string());
  CHECK(std::system(cmd_gz.c_str()) == 0);
  CHECK(std::system(cmd_bz2.c_str()) == 0);

  CHECK(!is_nax_archive_file(tgz));
  auto listed = list_legacy_archive(tgz);
  CHECK(listed.has_value() && listed->size() == 2);

  const fs::path out1 = tmp.dir / "out_gz";
  ExtractOptions eopts;
  eopts.dest_dir = out1;
  eopts.quiet = true;
  CHECK(extract_legacy_archive(tgz, eopts).has_value());
  CHECK(fs::exists(out1 / "bomb" / "hello.txt"));
  CHECK(fs::exists(out1 / "bomb" / "second.txt"));

  const fs::path out2 = tmp.dir / "out_bz2";
  eopts.dest_dir = out2;
  CHECK(extract_legacy_archive(tbz2, eopts).has_value());
  CHECK(fs::exists(out2 / "bomb" / "hello.txt"));
  auto got = read_entire_file(out2 / "bomb" / "hello.txt");
  CHECK(got.has_value());
  const std::string got_s(reinterpret_cast<const char*>(got->data()), got->size());
  CHECK(got_s == "hello from legacy tar\n");
#endif
  return true;
}

static bool test_roundtrip_matrix() {
  TempDirGuard tmp("matrix");
  const auto src = tmp.dir / "tree";
  fs::create_directories(src / "empty");
  const std::array sizes{0, 1, 63, 64, 65, 4095, 4096, 4097, 8191, 8192, 8193, 65536, 65537};
  for (int n : sizes) {
    write_bytes_file(src / "a b" / std::to_string(n), make_random_bytes(n, n));
    write_text_file(src / "文本" / std::to_string(n), std::string(n, 'a'));
  }
  fs::copy_file(src / "a b/65537", src / "copy");
  const auto archive = tmp.dir / "test.nax";
  for (int mode = 0; mode < 9; ++mode) {
    CreateOptions c;
    c.quiet = true;
    c.page_size_override = mode == 8 ? 0 : 4096;
    c.overwrite = mode > 0;
    c.level_override = std::array{-1, 0, 1, 9}[mode % 4];
    c.deduplicate = (mode & 1) == 0;
    c.smart_group = (mode & 2) == 0;
    c.threads = mode % 2 ? 1 : 4;
    c.encrypt = mode >= 4;
    c.encrypt_index = mode < 6;
    if (c.encrypt) c.password = "matrix";
    CHECK(create_archive(archive, std::array{src}, c));
    CHECK(verify_archive(archive, c.password, c.threads, true, false));
    ExtractOptions x;
    x.quiet = true;
    x.allow_prompt = false;
    x.threads = c.threads;
    x.cow_dedup_clone = (mode & 2) == 0;
    x.dest_dir = tmp.dir / std::to_string(mode);
    if (c.encrypt && !c.encrypt_index) {
      CHECK(read_archive_entries_for_list(archive, ListOptions{}));
      x.password = "incorrect";
      CHECK(!extract_archive(archive, x));
      CHECK(!fs::exists(x.dest_dir));
    }
    x.password = c.password;
    CHECK(extract_archive(archive, x));
    const auto restored = x.dest_dir / "tree";
    CHECK(fs::is_empty(restored / "empty"));
    for (const auto& item : fs::recursive_directory_iterator(src)) {
      const auto target = restored / item.path().lexically_relative(src);
      if (item.is_directory()) {
        CHECK(fs::is_directory(target));
      } else {
        auto before = read_entire_file(item.path());
        auto after = read_entire_file(target);
        CHECK(before && after && *before == *after);
      }
    }
  }
  return true;
}

static bool test_damaged_archive_rollback() {
  TempDirGuard tmp("damage");
  const auto src = tmp.dir / "data";
  const auto archive = tmp.dir / "data.nax";
  write_bytes_file(src / "a", make_random_bytes(12345, 7));
  write_text_file(src / "b", "small file");
  write_text_file(src / "c", "small file");
  CreateOptions c;
  c.quiet = true;
  c.threads = 2;
  c.page_size_override = 4096;
  CHECK(create_archive(archive, std::array{src}, c));
  auto h = open_nax_archive_v1(archive, std::nullopt, true);
  CHECK(h && h->index.pages.size() >= 4);
  h->file.close();
  auto original = read_entire_file(archive);
  CHECK(original);
  ExtractOptions x;
  x.quiet = true;
  x.threads = 2;
  x.dest_dir = tmp.dir / "out";
  const auto sentinel = make_random_bytes(39, 3);
  write_bytes_file(x.dest_dir / "data/a", sentinel);
  auto rejected = [&]() {
    CHECK(!verify_archive(archive, std::nullopt, 2, true, false));
    CHECK(!extract_archive(archive, x));
    auto existing = read_entire_file(x.dest_dir / "data/a");
    CHECK(existing && *existing == sentinel);
    CHECK(!fs::exists(x.dest_dir / "data/b"));
    for (const auto& item : fs::directory_iterator(x.dest_dir))
      CHECK(item.path().filename() == "data");
    return true;
  };
  for (std::size_t n : std::vector<std::size_t>{0, 1, FILE_HEADER_SIZE - 1, FILE_HEADER_SIZE,
                                               h->footer.index_offset, original->size() - 1}) {
    write_bytes_file(archive, std::span(*original).first(n));
    CHECK(rejected());
  }
  std::vector<std::size_t> offsets{0, FILE_HEADER_SIZE - 1, h->footer.index_offset,
                                   original->size() - FILE_FOOTER_SIZE, original->size() - 1};
  for (const auto& page : h->index.pages) offsets.push_back(page.file_offset + page.stored_size / 2);
  for (auto offset : offsets) {
    auto damaged = *original;
    damaged[offset] ^= std::byte{0x01};
    write_bytes_file(archive, damaged);
    CHECK(rejected());
    CHECK(!compact_archive(archive, std::nullopt, true, false));
    auto unchanged = read_entire_file(archive);
    CHECK(unchanged && *unchanged == damaged);
  }

  // Keep valid checksums on the outer index to exercise file-level verification.
  for (int mode = 0; mode < 7; ++mode) {
    auto idx = h->index;
    auto& split = idx.entries.at(1);
    CHECK(split.extents.size() >= 3);
    if (mode == 0) std::swap(split.extents[0], split.extents[1]);
    if (mode == 1) idx.entries.at(2).content_sha256[0] ^= std::byte{1};
    if (mode == 2) split.extents.front().offset_in_page = UINT64_MAX;
    if (mode == 3) split.extents.front().page_id = UINT32_MAX;
    if (mode == 4) idx.pages.back().page_id = idx.pages.front().page_id;
    if (mode == 5) idx.pages.front().file_offset = UINT64_MAX;
    if (mode == 6) {
      // A duplicate slice must still match the second entry's own digest.
      CHECK(idx.entries.at(2).extents.front().page_id == idx.entries.at(3).extents.front().page_id);
      idx.entries.at(3).content_sha256[0] ^= std::byte{1};
    }
    CHECK(rewrite_index(archive, *original, h->header, h->footer, idx));
    CHECK(rejected());
  }
  auto invalid = ArchiveIndex{}.serialize();
  std::fill_n(invalid.begin() + 16, 4, std::byte{0xff});
  CHECK(!ArchiveIndex::deserialize(invalid));
  auto compressed = compress_page_payload(CodecId::Zstd, 3, make_random_bytes(1024, 1));
  CHECK(compressed);
  CHECK(!decompress_page_payload(CodecId::Zstd, compressed->second, 1024));

  write_bytes_file(archive, *original);
  CHECK(extract_archive(archive, x));
  auto recovered = read_entire_file(x.dest_dir / "data/a");
  CHECK(recovered && *recovered == make_random_bytes(12345, 7));
  return true;
}

static bool test_update_cycles() {
  TempDirGuard tmp("cycles");
  const auto src = tmp.dir / "tree";
  const auto archive = tmp.dir / "versions.nax";
  const auto shared = make_random_bytes(32771, 74);
  write_bytes_file(src / "keep", shared);
  write_bytes_file(src / "change", shared);
  CreateOptions c;
  c.threads = 3;
  c.quiet = true;
  c.page_size_override = 4096;
  CHECK(create_archive(archive, std::array{src}, c));
  c.path_opts.chdir = tmp.dir;
  c.path_opts.keep_parents = true;
  for (int i = 0; i < 10; ++i) {
    auto next = i % 3 ? make_random_bytes(4097 * i, i) : shared;
    write_bytes_file(src / "change", next);
    write_bytes_file(src / "drop", make_random_bytes(8195, 55 + i));
    CHECK(append_archive(archive, std::array{fs::path("tree/change"), fs::path("tree/drop")}, c));
    auto removed = remove_entries(archive, std::array{std::string("tree/drop")}, std::nullopt);
    CHECK(removed && *removed == 1);
    auto compacted = compact_archive(archive, std::nullopt, true);
    CHECK(compacted && compacted->dead_bytes == 0);
    CHECK(verify_archive(archive, std::nullopt, 2, true));
    ExtractOptions x;
    x.dest_dir = tmp.dir / "out";
    x.quiet = true;
    x.threads = 2;
    CHECK(extract_archive(archive, x));
    auto kept = read_entire_file(x.dest_dir / "tree/keep");
    auto changed = read_entire_file(x.dest_dir / "tree/change");
    CHECK(kept && *kept == shared && changed && *changed == next);
    CHECK(!fs::exists(x.dest_dir / "tree/drop"));
  }
  return true;
}

static bool test_input_conflicts() {
  TempDirGuard tmp("conflicts");
  const auto archive = tmp.dir / "a.nax";
  const auto first = tmp.dir / "a/same";
  const auto second = tmp.dir / "b/same";
  write_text_file(first, "first");
  write_text_file(second, "second");
  CreateOptions c;
  c.quiet = true;
  CHECK(create_archive(archive, std::array{first}, c));
  auto original = read_entire_file(archive);
  CHECK(original);
  CHECK(!create_archive(archive, std::array{second}, c));
  CHECK(publish_exclusive(second, archive));
  CHECK(fs::exists(second));
  c.overwrite = true;
  CHECK(!create_archive(archive, std::array{archive}, c));
#if !defined(_WIN32)
  fs::create_symlink("../outside", tmp.dir / "escape");
  CHECK(!create_archive(archive, std::array{tmp.dir / "escape"}, c));
#endif
  c.path_opts.strip_components = 1;
  CHECK(!create_archive(archive, std::array{first, second}, c));
  CHECK(!append_archive(archive, std::array{first, second}, c));
  auto after = read_entire_file(archive);
  CHECK(after && *after == *original);
  return true;
}

static bool test_hardlink_updates() {
#if !defined(_WIN32)
  TempDirGuard tmp("links");
  const auto src = tmp.dir / "links";
  const auto archive = tmp.dir / "links.nax";
  const auto data = make_random_bytes(9123, 91);
  write_bytes_file(src / "a", data);
  fs::create_hard_link(src / "a", src / "b");
  fs::create_hard_link(src / "a", src / "c");
  CreateOptions c;
  c.quiet = true;
  CHECK(create_archive(archive, std::array{src}, c));
  ExtractOptions x;
  x.dest_dir = tmp.dir / "out";
  x.quiet = true;
  auto handle = open_nax_archive_v1(archive, std::nullopt, true);
  CHECK(handle);
  std::string primary;
  for (const auto& e : handle->index.entries) {
    if (e.kind == EntryKind::Hardlink) {
      primary = e.link_target;
      x.filters.push_back(e.path);
    }
  }
  CHECK(x.filters.size() == 2);
  auto link_preview = preview_member(archive, x.filters[0], {}, 3, 80);
  CHECK(link_preview && link_preview->bytes.size() == 80 && !std::memcmp(link_preview->bytes.data(), data.data() + 3, 80));
  const auto excluded = x.dest_dir / primary;
  write_text_file(excluded, "existing");
  CHECK(extract_archive(archive, x));
  CHECK(fs::equivalent(x.dest_dir / x.filters[0], x.dest_dir / x.filters[1]));
  CHECK(!fs::equivalent(excluded, x.dest_dir / x.filters[0]));
  CHECK(fs::file_size(excluded) == 8);

  x.dest_dir = tmp.dir / "conflict";
  x.filters.clear();
  const auto conflict = x.dest_dir / (primary == "links/b" ? "links/c" : "links/b");
  fs::create_directories(conflict);
  write_text_file(x.dest_dir / primary, "existing");
  CHECK(!extract_archive(archive, x));
  CHECK(fs::is_directory(conflict));
  CHECK(fs::file_size(x.dest_dir / primary) == 8);

  x.dest_dir = tmp.dir / "single";
  x.filters = {"links/b"};
  CHECK(extract_archive(archive, x));
  CHECK(!fs::exists(x.dest_dir / "links/a"));
  auto single = read_entire_file(x.dest_dir / "links/b");
  CHECK(single && *single == data);
  fs::remove(src / "a");
  write_text_file(src / "a", "replacement");
  c.path_opts.chdir = tmp.dir;
  c.path_opts.keep_parents = true;
  CHECK(append_archive(archive, std::array{fs::path("links/a")}, c));
  x.filters.clear();
  CHECK(extract_archive(archive, x));
  CHECK(fs::equivalent(x.dest_dir / "links/b", x.dest_dir / "links/c"));
  CHECK(!fs::equivalent(x.dest_dir / "links/a", x.dest_dir / "links/b"));
  CHECK(remove_entries(archive, std::array{std::string("links/b")}, std::nullopt));
  CHECK(compact_archive(archive, std::nullopt, true));
  x.dest_dir = tmp.dir / "new";
  CHECK(extract_archive(archive, x));
  auto last = read_entire_file(x.dest_dir / "links/c");
  CHECK(last && *last == data);
  CHECK(!fs::exists(x.dest_dir / "links/b"));
  fs::create_directory_symlink(src, tmp.dir / "redirect");
  x.dest_dir = tmp.dir / "redirect";
  CHECK(!extract_archive(archive, x));
  CHECK(!fs::exists(src / "links"));
#endif
  return true;
}

static bool test_member_queries() {
  TempDirGuard tmp("query");
  const auto root = tmp.dir / "src";
  write_text_file(root / "README.md", "welcome\n");
  write_text_file(root / "main.cpp", "int main() {}\n");
  write_text_file(root / ".hidden/README", "ignore");
  write_text_file(root / ".env", "ignore");
  write_text_file(root / "data", std::string_view("foo\0needle", 10));
  const auto log = std::string(4096, 'a') + std::string(4094, 'x') +
                   "needle needle\r\n好needle\n" + std::string(20000, 'x') + "needle";
  write_text_file(root / "test.log", log);
#if !defined(_WIN32)
  fs::create_hard_link(root / "test.log", root / "test-copy.log");
#endif
  CreateOptions opts;
  opts.quiet = true;
  opts.page_size_override = 4096;
  const auto archive = tmp.dir / "query.nax";
  CHECK(create_archive(archive, std::array{root}, opts));
  auto handle = open_nax_archive_v1(archive, {}, true);
  CHECK(handle);
  const auto files = project_files(handle->index);
  CHECK(files.size() == 2 && files[0] == "src/README.md" && files[1] == "src/main.cpp");
  MemberReader reader(*handle);
  CHECK(reader.preview(files[0], 0, 40) && reader.preview(files[1], 0, 40));
  CHECK(reader.pages_read() == 1);
  std::vector<std::uint64_t> offsets, lines;
  auto collect = [&](const SearchHit& hit) {
    offsets.push_back(hit.offset);
    lines.push_back(hit.line);
    return hit.text.contains("needle") && hit.text.size() <= 198;
  };
  const std::array<std::string, 1> filter{"src/test.*"};
  auto hits = search_members(reader, "needle", filter, 10, collect);
  CHECK(hits && hits->count == 3 && hits->stopped.empty());
  CHECK((offsets == std::vector<std::uint64_t>{8190, log.find("needle\n"), log.size() - 6}));
  CHECK((lines == std::vector<std::uint64_t>{1, 2, 3}));
  auto binary = search_members(reader, "needle", std::array<std::string, 1>{"src/data"}, 10, collect);
  CHECK(binary && binary->count == 0 && binary->binary_skipped == 1);
#if !defined(_WIN32)
  auto linked = search_members(reader, "needle", std::array<std::string, 1>{"src/test-copy.log"}, 10, collect);
  CHECK(linked && linked->count == 3);
#endif
  CHECK(!search_members(reader, "", {}, 1, collect));
  CHECK(!search_members(reader, "a\nb", {}, 1, collect));
  CHECK(!search_members(reader, std::string(1025, 'x'), {}, 1, collect));
  CHECK(source_label("https://example.test/artifact?ticket=secret") == "https://example.test/artifact");
  CHECK(!probe_file("https://example.test/a\r\nb"));

  // A limited search must not fetch a later damaged page. A full scan must fail.
  auto start = std::ranges::find_if(handle->index.entries, [](const auto& e) { return e.extents.size() > 3; });
  CHECK(start != handle->index.entries.end());
  const auto id = start->extents.back().page_id;
  auto page = std::ranges::find_if(handle->index.pages, [&](const auto& p) { return p.page_id == id; });
  CHECK(page != handle->index.pages.end());
  handle->file.close();
  auto bytes = read_entire_file(archive);
  CHECK(bytes);
  (*bytes)[page->file_offset] ^= std::byte{1};
  write_bytes_file(archive, *bytes);
  auto changed = open_nax_archive_v1(archive, {}, true);
  CHECK(changed);
  MemberReader limited(*changed);
  hits = search_members(limited, "needle", filter, 1, collect);
  CHECK(hits && hits->stopped == "limit" && hits->count == 1 && limited.pages_read() == 3);
  CHECK(!search_members(limited, "needle", filter, 10, collect));
  return true;
}

static bool test_cli() {
  TempDirGuard tmp("cli");
  struct RestoreDirectory {
    fs::path original = fs::current_path();
    ~RestoreDirectory() { fs::current_path(original); }
  } restore;
  fs::current_path(tmp.dir);
  std::string output, error;
  auto run = [&](std::vector<std::string> args) {
    std::vector<char*> argv;
    for (auto& arg : args) argv.push_back(arg.data());
    std::ostringstream out, err;
    auto* prev_out = std::cout.rdbuf(out.rdbuf());
    auto* prev_err = std::cerr.rdbuf(err.rdbuf());
    int rc = run_cli(static_cast<int>(argv.size()), argv.data());
    std::cout.rdbuf(prev_out);
    std::cerr.rdbuf(prev_err);
    output = out.str();
    error = err.str();
    return rc;
  };
  CHECK(run({"nax", "--help"}) == 0 && !output.contains("--no-smart-group"));
  CHECK(output.contains("nax peek") && output.contains("nax grep") && output.contains("nax help"));
  CHECK(run({"nax", "create", "--help"}) == 0 && output.contains("--force") && !output.contains("--tree"));
  CHECK(run({"nax", "c", "--help-all"}) == 0 && output.contains("--no-smart-group") && output.contains("NAX 1.1"));
  CHECK(run({"nax", "d", "--help"}) == 0 && output.contains("src/main.cpp") && !output.contains("--encrypt"));
  CHECK(output.contains("Remote extraction requires paths"));
  for (auto cmd : {"probe", "l", "d", "info", "cat", "peek", "grep"})
    CHECK(run({"nax", "help", cmd}) == 0 && output.contains("strong ETag"));
  CHECK(run({"nax", "help", "extract", "--json"}) == 0 && output.contains("\"remote_requires_paths\":true"));
  CHECK(run({"nax", "peek", "--help"}) == 0 && output.contains("16K for batches") && output.contains("next_offset"));
  CHECK(run({"nax", "grep", "--help-all"}) == 0 && output.contains("128 data page reads") && output.contains("--budget"));
  CHECK(run({"nax", "help", "peek", "--json"}) == 0 && output.contains("\"default_limit\":4096") &&
        output.contains("\"min_budget\":256") && output.contains("\"max_budget\":16777216"));
  CHECK(run({"nax", "completion", "--help-all"}) == 0 && output.contains("bash|zsh|fish"));
  for (auto shell : {"bash", "zsh", "fish"}) {
    CHECK(run({"nax", "completion", shell}) == 0 && output.contains("nax"));
    CHECK(output.contains("grep") && output.contains("peek") && output.contains("budget") && output.contains("16K"));
  }
  CHECK(run({"nax", "completion", "unknown"}) != 0);
  write_text_file("src/main.cpp", "code");
  write_text_file("src/other.txt", "other");
  write_text_file("a.txt", "hello");
  write_text_file("big.log", std::string(3 * 1024 * 1024, 'a'));
  CHECK(run({"nax", "c", "big.log"}) == 0);
  CHECK(run({"nax", "l", "big.log.nax", "--json"}) == 0);
  CHECK(output.contains("\"sha256\":\"\"") && output.contains("\"page_sha256\":\"") &&
        !output.contains("\"page_sha256\":\"\""));
  for (auto flag : {"--level", "--threads", "--strip-components", "--page-size"}) {
    for (auto value : {"", "-1", "1x", "18446744073709551616"}) {
      CHECK(run({"nax", "c", "a.txt", flag, value}) == 8 && error.contains(flag));
      CHECK(!fs::exists("a.txt.nax"));
    }
  }
  for (auto size : {"0", "K", "4095", "3K", "4G", "4294967296"})
    CHECK(run({"nax", "c", "a.txt", "--page-size", size}) == 8 && error.contains("--page-size"));
  CHECK(run({"nax", "c", "a.txt", "-l", "23"}) == 8 && error.contains("-l"));
  CHECK(run({"nax", "c", "a.txt", "-l", "22", "--page-size", "16k", "-j", "1", "-o", "limits"}) == 0);
  CHECK(run({"nax", "t", "limits.nax"}) == 0);
  CHECK(run({"nax", "capabilities", "--json"}) == 0 && output.contains("\"schema\":1"));
  CHECK(output.contains("\"command\":\"peek\"") && output.contains("\"command\":\"probe\""));
  CHECK(run({"nax", "probe", "big.log.nax", "--json"}) == 0 && output.contains("\"bytes_read\":224"));
  CHECK(run({"nax", "probe", "--password-stdin", "big.log.nax", "--json"}) == 8);
  write_bytes_file("broken", HEADER_MAGIC);
  CHECK(run({"nax", "probe", "--jsonl", "a.txt", "broken", "big.log.nax"}) == 2);
  CHECK(std::count(output.begin(), output.end(), '\n') == 2 && error.contains("\"path\":\"broken\""));
  CHECK(run({"nax", "l", "broken", "--json"}) == 2 && error.contains("FormatError"));
  CHECK(run({"nax", "d", "broken", "--json", "-C", "bad-out"}) == 2 && !fs::exists("bad-out"));
  write_text_file("中文", "零一二");
  write_text_file("control", "abc\033[1m");
  write_text_file("invalid", "ab\x80" "cd");
  write_text_file("empty-preview", "");
  CHECK(run({"nax", "c", "中文", "control", "invalid", "empty-preview", "-o", "samples"}) == 0);
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--limit", "5", "--json"}) == 0);
  CHECK(output.contains("\"data\":\"零\"") && output.contains("\"next_offset\":3") && output.contains("\"eof\":false"));
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--offset", "3", "--limit", "3", "--json"}) == 0);
  CHECK(output.contains("\"data\":\"一\""));
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--tail", "--limit", "5", "--json"}) == 0);
  CHECK(output.contains("\"data\":\"二\"") && output.contains("\"offset\":6") && output.contains("\"eof\":true"));
  CHECK(run({"nax", "peek", "samples.nax", "empty-preview", "--json"}) == 0 && output.contains("\"data\":\"\""));
  CHECK(run({"nax", "peek", "samples.nax", "control", "--json"}) == 0 && output.contains("\"encoding\":\"hex\""));
  CHECK(run({"nax", "peek", "samples.nax", "invalid", "--tail", "--limit", "3", "--json"}) == 0);
  CHECK(output.contains("\"data\":\"806364\""));
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--tail", "--offset", "0", "--json"}) == 8);
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--limit", "0", "--json"}) == 8);
  CHECK(run({"nax", "peek", "samples.nax", "中文", "--limit", "65537", "--json"}) == 8);
  CHECK(run({"nax", "peek", "samples.nax", "*", "--json"}) == 10 && output.empty());
  CHECK(run({"nax", "help", "grep", "--json"}) == 0 && output.contains("\"remote_nax\":true"));
  CHECK(run({"nax", "grep", "samples.nax", "一", "--json"}) == 0);
  CHECK(output.contains("\"line\":1,\"offset\":3") && output.contains("\"truncated\":false"));
  CHECK(run({"nax", "grep", "samples.nax", "一", "中文", "--limit", "1"}) == 0 && output.starts_with("中文:1:零一二\n"));
  CHECK(run({"nax", "grep", "samples.nax", "none", "--json"}) == 0 && output.contains("\"matches\":[]"));
  CHECK(run({"nax", "grep", "samples.nax", "一", "--offset", "0", "--json"}) == 8 && output.empty());
  CHECK(run({"nax", "grep", "samples.nax", "一", "--limit", "0", "--json"}) == 8 && output.empty());
  CHECK(run({"nax", "peek", "samples.nax", "--json"}) == 0 && output.contains("\"items\":[]"));
  CHECK(run({"nax", "peek", "samples.nax", "中文", "empty-preview", "--budget", "1K", "--json"}) == 0);
  CHECK(output.size() <= 1024 && output.find("中文") < output.find("empty-preview"));
  CHECK(run({"nax", "peek", "samples.nax", "中文", "missing", "--json"}) == 10 && output.empty());
  CHECK(run({"nax", "peek", "samples.nax", "中文", "control", "--tail"}) == 8);
  for (auto value : {"", "-1", "0", "100", "K", "17M", "4G"})
    CHECK(run({"nax", "peek", "samples.nax", "--budget", value, "--json"}) == 8 && output.empty());
  CHECK(run({"nax", "peek", "big.log.nax", "big.log", "--budget", "512", "--json"}) == 0);
  CHECK(output.size() <= 512 && output.ends_with("}\n") && output.contains("\"eof\":false"));
  CHECK(run({"nax", "help", "extract", "--json"}) == 0 && output.contains("--no-clobber"));
  CHECK(run({"nax", "c", "--bad", "--json"}) == 8 && output.empty() && error.contains("InvalidArgument"));
  CHECK(run({"nax", "c", "src", "--dry-run", "--json"}) == 0 && !fs::exists("src.nax"));
  CHECK(output.contains("src/main.cpp") && output.contains("\"bytes\":9"));
  CHECK(run({"nax", "c", "-f", "--no-clobber", "src"}) == 8);
  CHECK(run({"nax", "c", "src", "-o", "agent", "--json"}) == 0 && output.contains("\"verified\":true"));
  auto original = read_entire_file("agent.nax");
  CHECK(original);
  CHECK(run({"nax", "append", "agent.nax", "a.txt", "--dry-run", "--json"}) == 0 && output.contains("a.txt"));
  CHECK(run({"nax", "rm", "agent.nax", "src/*.txt", "--dry-run", "--json"}) == 0);
  CHECK(output.contains("other.txt") && !output.contains("main.cpp"));
  CHECK(run({"nax", "compact", "agent.nax", "--dry-run"}) == 8);
  auto after_preview = read_entire_file("agent.nax");
  CHECK(after_preview && *after_preview == *original);
  CHECK(run({"nax", "cat", "agent.nax", "src/main.cpp"}) == 0 && output == "code");
  CHECK(run({"nax", "cat", "agent.nax", "src/*.cpp"}) == 10 && output.empty());
  CHECK(run({"nax", "l", "agent.nax", "--jsonl", "--offset", "1", "--limit", "1"}) == 0);
  CHECK(std::count(output.begin(), output.end(), '\n') == 1 && output.contains("\"path\":"));
  CHECK(run({"nax", "d", "agent.nax", "-C", "agent-out", "--dry-run", "--json"}) == 0);
  CHECK(!fs::exists("agent-out") && output.contains("agent-out/src/main.cpp"));
  CHECK(run({"nax", "d", "agent.nax", "-C", "agent-out", "--no-clobber"}) == 0);
  CHECK(run({"nax", "diff", "agent.nax", "agent-out", "--json"}) == 0 && output.contains("\"identical\":true"));
  write_text_file("agent-out/src/main.cpp", "edit");
  fs::remove("agent-out/src/other.txt");
  write_text_file("agent-out/new", "new file");
  CHECK(run({"nax", "diff", "agent.nax", "agent-out", "--json"}) == 0);
  CHECK(output.contains("modified") && output.contains("removed") && output.contains("added"));
  CHECK(run({"nax", "d", "agent.nax", "-C", "agent-out", "--no-clobber", "--json"}) == 1);
  CHECK(output.empty() && error.contains("IoError") && !fs::exists("agent-out/src/other.txt"));
  CHECK(run({"nax", "d", "agent.nax", "-C", "agent-out", "--dry-run"}) == 0 && output.contains("replace"));
  write_text_file("--json", "literal");
  CHECK(run({"nax", "c", "-o", "literal", "--", "--json"}) == 0 && output.contains("Created"));
  CHECK(run({"nax", "c", "missing", "src"}) != 0 && error.contains("missing") && !error.contains("-o"));
  CHECK(run({"nax", "c", "a.txt", "src"}) != 0 && error.contains("-o"));
  CHECK(run({"nax", "c", "src/"}) == 0 && fs::exists("src.nax"));
  CHECK(run({"nax", "c", "src/"}) != 0 && error.contains("-f"));
  CHECK(run({"nax", "c", "a.txt", "-o", "src"}) != 0);
  CHECK(run({"nax", "c", "-fq", "src/"}) == 0 && output.empty());
  CHECK(run({"nax", "c", "a.txt"}) == 0 && fs::exists("a.txt.nax"));
  CHECK(run({"nax", "c", "src", "a.txt", "-o", "pkg.v2"}) == 0 && fs::exists("pkg.v2.nax"));
  CHECK(run({"nax", "c", "-o", "pkg.v2.nax", "src", "--force"}) == 0);
  CHECK(run({"nax", "c", "old.nax", "src", "a.txt"}) == 0);
  CHECK(run({"nax", "c", "old.nax", "a.txt", "-o", "bundle"}) == 0);
  CHECK(run({"nax", "c", "old.nax", "-o", "old", "-f"}) != 0);
  CHECK(run({"nax", "c", "src", "-o", "bad.zip"}) != 0);
  CHECK(run({"nax", "c", "src", "-o", "exact", "--force-format"}) == 0 && fs::exists("exact"));
  CHECK(run({"nax", "c", "src", "-ef", "--password", "test"}) == 0);
  CHECK(run({"nax", "t", "src.nax", "--password", "test"}) == 0);
  CHECK(run({"nax", "c", "-C", "src/", ".", "-f"}) == 0);
  CHECK(run({"nax", "d", "old.nax", "src/main.cpp", "-C", "one"}) == 0);
  CHECK(fs::exists("one/src/main.cpp") && !fs::exists("one/src/other.txt") && !fs::exists("one/a.txt"));
  CHECK(run({"nax", "d", "old.nax", "src/*.txt", "a.txt", "-o", "two"}) == 0);
  CHECK(fs::exists("two/src/other.txt") && fs::exists("two/a.txt") && !fs::exists("two/src/main.cpp"));
  CHECK(run({"nax", "d", "old.nax", "missing"}) != 0 && error.contains("No entries"));
  CHECK(run({"nax", "c", "."}) == 0);
  CHECK(run({"nax", "c", ".", "-f"}) == 0);
  auto name = tmp.dir.filename().string() + ".nax";
  CHECK(run({"nax", "l", name}) == 0 && !output.contains(name));
  return true;
}

int main() {
  struct TestCase {
    const char* name;
    bool (*fn)();
  };
  const TestCase cases[]{
      {"platform_fast_paths", test_platform_fast_paths},
      {"runtime_unwind", test_runtime_unwind},
      {"v1_extensions", test_v1_extensions},
      {"append_settings", test_append_settings},
      {"ordered_pages", test_ordered_pages},
      {"page_updates", test_page_updates},
      {"buffered_batches", test_buffered_batches},
      {"multipage_dedup_candidates", test_multipage_dedup_candidates},
      {"cli", test_cli},
      {"roundtrip_matrix", test_roundtrip_matrix},
      {"damaged_archive_rollback", test_damaged_archive_rollback},
      {"update_cycles", test_update_cycles},
      {"input_conflicts", test_input_conflicts},
      {"hardlink_updates", test_hardlink_updates},
      {"classifier_and_entropy", test_classifier_and_entropy},
      {"file_probe", test_file_probe},
      {"member_queries", test_member_queries},
      {"multigroup_solid_and_multipage_roundtrip", test_multigroup_solid_and_multipage_roundtrip},
      {"dedup_and_cow_extraction", test_dedup_and_cow_extraction},
      {"permissions_symlinks_hardlinks_xattr", test_permissions_symlinks_hardlinks_xattr},
      {"natural_paths_and_gitignore", test_natural_paths_and_gitignore},
      {"anti_tar_bomb_extraction", test_anti_tar_bomb_extraction},
      {"path_traversal_and_symlink_escape", test_path_traversal_and_symlink_escape},
      {"encryption_tamper_and_rekey", test_encryption_tamper_and_rekey},
      {"transactional_append_rm_compact", test_transactional_append_rm_compact<false>},
      {"encrypted_append_rm_compact", test_transactional_append_rm_compact<true>},
      {"legacy_tar_gz_and_bz2_extraction", test_legacy_tar_gz_and_bz2_extraction},
  };

  int failed = 0;
  for (const auto& tc : cases) {
    std::cout << "[RUN ] " << tc.name << '\n';
    if (tc.fn()) {
      std::cout << "[PASS] " << tc.name << '\n';
    } else {
      std::cout << "[FAIL] " << tc.name << '\n';
      ++failed;
    }
  }
  return failed == 0 ? 0 : 1;
}
