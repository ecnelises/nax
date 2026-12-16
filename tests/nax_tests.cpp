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
#include <string>
#include <string_view>
#include <vector>

#if !defined(_WIN32)
#  include <sys/stat.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <sys/xattr.h>
#  elif defined(__linux__)
#    include <sys/xattr.h>
#  endif
#endif

import nax.core;
import nax.platform;
import nax.crypto;
import nax.codec;
import nax.format;
import nax.classifier;
import nax.archive;
import nax.legacy;

namespace fs = std::filesystem;
using namespace nax;

struct TempDirGuard {
  fs::path dir;
  explicit TempDirGuard(std::string_view name) {
    dir = fs::temp_directory_path() / std::format("nax_test_{}_{}", name, std::rand());
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);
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

static bool test_classifier_and_entropy() {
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

static bool write_malicious_nax(const fs::path& out_path, const ArchiveIndex& idx) {
  FileHeader hdr;
  (void)random_bytes(hdr.archive_uuid);
  const auto raw_idx = idx.serialize();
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
    CHECK(write_malicious_nax(mal, idx));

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
    CHECK(write_malicious_nax(mal, idx));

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

int main() {
  struct TestCase {
    const char* name;
    bool (*fn)();
  };
  const std::array<TestCase, 11> cases{{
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
