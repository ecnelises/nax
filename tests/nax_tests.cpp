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
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.archive;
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
  return true;
}

static bool test_classifier_and_entropy() {
  const auto text = make_default_group(0, GroupCategory::TextHigh);
  CHECK(text.codec_level == 9 && text.target_page_size == 512 * 1024);
  CHECK(make_default_group(0, GroupCategory::StoreMedia).target_page_size == 4 * 1024 * 1024);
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
    auto bytes = idx.serialize();
    bytes.insert(bytes.begin(), static_cast<std::byte>(CodecId::Store));
    auto footer = h->footer;
    footer.index_stored_size = bytes.size();
    footer.index_raw_size = bytes.size() - 1;
    std::copy_n(sha256(bytes).begin(), 16, footer.index_checksum16.begin());
    write_bytes_file(archive, std::span(*original).first(footer.index_offset));
    auto f = RandomAccessFile::open(archive, FileOpenMode::ReadWriteExisting);
    CHECK(f && f->write_at(footer.index_offset, bytes));
    CHECK(f->write_at(footer.index_offset + bytes.size(), footer.serialize()));
    f->close();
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
  CHECK(run({"nax", "create", "--help"}) == 0 && output.contains("--force") && !output.contains("--tree"));
  CHECK(run({"nax", "c", "--help-all"}) == 0 && output.contains("--no-smart-group"));
  CHECK(run({"nax", "d", "--help"}) == 0 && output.contains("src/main.cpp") && !output.contains("--encrypt"));
  for (auto shell : {"bash", "zsh", "fish"})
    CHECK(run({"nax", "completion", shell}) == 0 && output.contains("nax"));
  CHECK(run({"nax", "completion", "unknown"}) != 0);
  write_text_file("src/main.cpp", "code");
  write_text_file("src/other.txt", "other");
  write_text_file("a.txt", "hello");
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
  const std::array<TestCase, 22> cases{{
      {"platform_fast_paths", test_platform_fast_paths},
      {"runtime_unwind", test_runtime_unwind},
      {"v1_extensions", test_v1_extensions},
      {"append_settings", test_append_settings},
      {"multipage_dedup_candidates", test_multipage_dedup_candidates},
      {"cli", test_cli},
      {"roundtrip_matrix", test_roundtrip_matrix},
      {"damaged_archive_rollback", test_damaged_archive_rollback},
      {"update_cycles", test_update_cycles},
      {"input_conflicts", test_input_conflicts},
      {"hardlink_updates", test_hardlink_updates},
      {"classifier_and_entropy", test_classifier_and_entropy},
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
  }};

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
