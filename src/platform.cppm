module;

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <io.h>
#  include <fcntl.h>
#  include <cstdio>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <grp.h>
#  include <pwd.h>
#  include <sys/ioctl.h>
#  include <sys/stat.h>
#  include <sys/mman.h>
#  include <sys/types.h>
#  include <termios.h>
#  include <unistd.h>
#  if defined(__APPLE__)
#    include <sys/clonefile.h>
#    include <sys/attr.h>
#    include <sys/vnode.h>
#    include <sys/xattr.h>
#  elif defined(__linux__)
#    include <linux/fs.h>
#    include <sys/syscall.h>
#    include <sys/xattr.h>
#  endif
#endif

export module nax.platform;

import nax.core;

namespace nax {

namespace fs = std::filesystem;

// Both names are on the same volume. The staging guard removes any leftover link.
export inline std::error_code publish_exclusive(const fs::path& staged, const fs::path& dest) {
#if defined(_WIN32)
  if (MoveFileW(staged.c_str(), dest.c_str())) return {};
  return {static_cast<int>(GetLastError()), std::system_category()};
#elif defined(__APPLE__)
  if (::renamex_np(staged.c_str(), dest.c_str(), RENAME_EXCL) == 0) return {};
  return {errno, std::generic_category()};
#else
  std::error_code ec;
  fs::create_hard_link(staged, dest, ec);
  return ec;
#endif
}

// A directory cannot use the hard-link fallback used for individual files.
export inline std::error_code publish_tree(const fs::path& staged, const fs::path& dest) {
#if defined(_WIN32) || defined(__APPLE__)
  return publish_exclusive(staged, dest);
#elif defined(__linux__) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
  if (::syscall(SYS_renameat2, AT_FDCWD, staged.c_str(), AT_FDCWD, dest.c_str(), RENAME_NOREPLACE) == 0)
    return {};
  if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP)
    return {errno, std::generic_category()};
#else
  (void)staged;
  (void)dest;
#endif
  return std::make_error_code(std::errc::operation_not_supported);
}

export enum class EntryKind : std::uint8_t {
  Regular = 0,
  Directory = 1,
  Symlink = 2,
  Hardlink = 3,
};

export struct NativeMetadata {
  EntryKind kind = EntryKind::Regular;
  std::uint64_t size = 0;
  std::int64_t mtime_ns = 0;
  std::int64_t btime_ns = 0;

  bool has_posix = false;
  std::uint32_t posix_mode = 0644;
  std::uint32_t uid = 0;
  std::uint32_t gid = 0;
  std::string uname;
  std::string gname;

  bool has_bsd_flags = false;
  std::uint32_t bsd_flags = 0;

  bool has_win_attrs = false;
  std::uint32_t win_attrs = 0;

  // Ephemeral device/inode metadata used during archive creation for hardlink detection
  std::uint64_t dev = 0;
  std::uint64_t ino = 0;
  std::uint64_t nlink = 1;

  std::string symlink_target;
  std::vector<std::pair<std::string, std::vector<std::byte>>> xattrs;
};

export struct TerminalInfo {
  bool is_tty = false;
  bool color_enabled = false;
  int width = 80;
};

#if !defined(_WIN32)
inline Error errno_error(ErrorCode code, std::string_view context, int err = errno) {
  return make_error(code, std::format("{}: {}", context, std::strerror(err)));
}
#else
inline Error win32_error(ErrorCode code, std::string_view context, DWORD err = GetLastError()) {
  LPSTR msg_buf = nullptr;
  DWORD len = FormatMessageA(
      FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
      nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
      reinterpret_cast<LPSTR>(&msg_buf), 0, nullptr);
  std::string msg = len > 0 && msg_buf ? std::string(msg_buf, len) : std::format("Win32 error {}", err);
  if (msg_buf) LocalFree(msg_buf);
  while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) {
    msg.pop_back();
  }
  return make_error(code, std::format("{}: {}", context, msg));
}
#endif

export enum class FileOpenMode {
  ReadOnly,
  CreateTruncateReadWrite,
  CreateExclusive,
  ReadWriteExisting,
  WriteExtent,
};

export enum class ReadPattern { Normal, Sequential, Random };

// The view owns its mapping independently of the file descriptor.
export class FileMapping {
  struct Unmap {
    std::size_t length = 0;
    void operator()(void* address) const noexcept {
#if defined(_WIN32)
      UnmapViewOfFile(address);
#else
      ::munmap(address, length);
#endif
    }
  };
  std::unique_ptr<void, Unmap> view_{nullptr, Unmap{}};
 public:
  FileMapping() = default;
  FileMapping(void* address, std::size_t n) : view_(address, Unmap{n}) {}
  [[nodiscard]] std::span<const std::byte> bytes() const noexcept {
    return {static_cast<const std::byte*>(view_.get()), view_ ? view_.get_deleter().length : 0};
  }
};

// Reuse a descriptor for the private, flat staging directory. A failed
// directory open falls back to full paths (also used by Win32).
export class StagingAccess {
  friend class RandomAccessFile;
#if !defined(_WIN32)
  int fd_ = -1;
#endif
 public:
  explicit StagingAccess([[maybe_unused]] const fs::path& dir) {
#if !defined(_WIN32)
    fd_ = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
#endif
  }
  StagingAccess(const StagingAccess&) = delete;
  StagingAccess& operator=(const StagingAccess&) = delete;
  ~StagingAccess() {
#if !defined(_WIN32)
    if (fd_ >= 0) ::close(fd_);
#endif
  }
};

export class RandomAccessFile {
 public:
  RandomAccessFile() = default;
  ~RandomAccessFile() { close(); }

  RandomAccessFile(const RandomAccessFile&) = delete;
  RandomAccessFile& operator=(const RandomAccessFile&) = delete;

  RandomAccessFile(RandomAccessFile&& other) noexcept : handle_(other.handle_) {
#if defined(_WIN32)
    other.handle_ = INVALID_HANDLE_VALUE;
#else
    other.handle_ = -1;
#endif
  }

  RandomAccessFile& operator=(RandomAccessFile&& other) noexcept {
    if (this != &other) {
      close();
      handle_ = other.handle_;
#if defined(_WIN32)
      other.handle_ = INVALID_HANDLE_VALUE;
#else
      other.handle_ = -1;
#endif
    }
    return *this;
  }

  [[nodiscard]] static Result<RandomAccessFile> open(
      const fs::path& path, FileOpenMode mode, ReadPattern pattern = ReadPattern::Normal,
      [[maybe_unused]] const StagingAccess* staging = nullptr) {
    RandomAccessFile f;
#if defined(_WIN32)
    DWORD access = GENERIC_READ;
    DWORD disp = OPEN_EXISTING;
    if (mode == FileOpenMode::CreateTruncateReadWrite || mode == FileOpenMode::CreateExclusive) {
      access = GENERIC_READ | GENERIC_WRITE;
      disp = mode == FileOpenMode::CreateExclusive ? CREATE_NEW : CREATE_ALWAYS;
    } else if (mode == FileOpenMode::ReadWriteExisting || mode == FileOpenMode::WriteExtent) {
      access = GENERIC_READ | GENERIC_WRITE;
      disp = OPEN_EXISTING;
    }
    DWORD flags = FILE_ATTRIBUTE_NORMAL;
    if (pattern == ReadPattern::Sequential) flags |= FILE_FLAG_SEQUENTIAL_SCAN;
    if (pattern == ReadPattern::Random) flags |= FILE_FLAG_RANDOM_ACCESS;
    // Multiple page workers may write disjoint extents of the same staging file.
    const DWORD share = FILE_SHARE_READ | (mode == FileOpenMode::WriteExtent ? FILE_SHARE_WRITE : 0);
    HANDLE h = CreateFileW(path.c_str(), access, share, nullptr, disp, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
      return std::unexpected(win32_error(ErrorCode::IoError, std::format("open '{}'", path.string())));
    }
    f.handle_ = h;
#else
    int flags = O_RDONLY;
    if (mode == FileOpenMode::CreateTruncateReadWrite || mode == FileOpenMode::CreateExclusive) {
      flags = O_RDWR | O_CREAT | (mode == FileOpenMode::CreateExclusive ? O_EXCL : O_TRUNC);
    } else if (mode == FileOpenMode::ReadWriteExisting || mode == FileOpenMode::WriteExtent) {
      flags = O_RDWR;
    }
#  ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#  endif
    int fd = staging && staging->fd_ >= 0
        ? ::openat(staging->fd_, path.filename().c_str(), flags | O_NOFOLLOW, 0644)
        : ::open(path.c_str(), flags, 0644);
    if (fd < 0) {
      return std::unexpected(errno_error(ErrorCode::IoError, std::format("open '{}'", path.string())));
    }
    f.handle_ = fd;
#  if defined(__APPLE__)
    if (pattern != ReadPattern::Normal) ::fcntl(fd, F_RDAHEAD, pattern == ReadPattern::Sequential ? 1 : 0);
    if (pattern == ReadPattern::Sequential) {
      const auto* setting = std::getenv("NAX_NOCACHE");
      if (setting && std::string_view(setting) == "1") ::fcntl(fd, F_NOCACHE, 1);
    }
#  elif defined(POSIX_FADV_SEQUENTIAL) && defined(POSIX_FADV_RANDOM)
    if (pattern != ReadPattern::Normal)
      ::posix_fadvise(fd, 0, 0, pattern == ReadPattern::Sequential ? POSIX_FADV_SEQUENTIAL : POSIX_FADV_RANDOM);
#  else
    (void)pattern;
#  endif
#endif
    return f;
  }

  // Hints are best effort. Never bypass the cache for pending archive verification.
  void prefetch(std::uint64_t offset, std::size_t length) const noexcept {
#if defined(__APPLE__)
    struct radvisory advice{static_cast<off_t>(offset), static_cast<int>(std::min<std::size_t>(length, INT32_MAX))};
    ::fcntl(handle_, F_RDADVISE, &advice);
#elif !defined(_WIN32) && defined(POSIX_FADV_WILLNEED)
    ::posix_fadvise(handle_, offset, length, POSIX_FADV_WILLNEED);
#else
    (void)offset;
    (void)length;
#endif
  }

  [[nodiscard]] FileMapping map_readonly(ReadPattern pattern = ReadPattern::Normal) const {
    const auto length = size();
    if (!length || !*length || *length > PTRDIFF_MAX) return {};
#if defined(_WIN32)
    (void)pattern;
    HANDLE mapping = CreateFileMappingW(handle_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping) return {};
    void* address = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, *length);
    CloseHandle(mapping);
    if (!address) return {};
#else
    void* address = ::mmap(nullptr, *length, PROT_READ, MAP_PRIVATE, handle_, 0);
    if (address == MAP_FAILED) return {};
#  if defined(MADV_SEQUENTIAL) && defined(MADV_RANDOM)
    if (pattern != ReadPattern::Normal)
      ::madvise(address, *length, pattern == ReadPattern::Sequential ? MADV_SEQUENTIAL : MADV_RANDOM);
#  else
    (void)pattern;
#  endif
#endif
    return FileMapping(address, *length);
  }

  [[nodiscard]] bool is_open() const noexcept {
#if defined(_WIN32)
    return handle_ != INVALID_HANDLE_VALUE;
#else
    return handle_ >= 0;
#endif
  }

  void close() noexcept {
#if defined(_WIN32)
    if (handle_ != INVALID_HANDLE_VALUE) {
      CloseHandle(handle_);
      handle_ = INVALID_HANDLE_VALUE;
    }
#else
    if (handle_ >= 0) {
      ::close(handle_);
      handle_ = -1;
    }
#endif
  }

  [[nodiscard]] Result<std::uint64_t> size() const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
#if defined(_WIN32)
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(handle_, &sz)) {
      return std::unexpected(win32_error(ErrorCode::IoError, "GetFileSizeEx"));
    }
    return static_cast<std::uint64_t>(sz.QuadPart);
#else
    struct stat st{};
    if (::fstat(handle_, &st) != 0) {
      return std::unexpected(errno_error(ErrorCode::IoError, "fstat"));
    }
    return static_cast<std::uint64_t>(st.st_size);
#endif
  }

  [[nodiscard]] Result<void> read_at(std::uint64_t offset, std::span<std::byte> buf) const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
    std::size_t done = 0;
    while (done < buf.size()) {
#if defined(_WIN32)
      OVERLAPPED ov{};
      const std::uint64_t cur = offset + done;
      ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
      ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
      const DWORD to_read = static_cast<DWORD>(
          std::min<std::size_t>(buf.size() - done, 0x7FFF0000ULL));
      DWORD got = 0;
      if (!ReadFile(handle_, buf.data() + done, to_read, &got, &ov)) {
        return std::unexpected(win32_error(ErrorCode::IoError, "ReadFile"));
      }
      if (got == 0) {
        return fail(ErrorCode::FormatError, "Unexpected EOF during positional read");
      }
      done += got;
#else
      const ssize_t got = ::pread(handle_, buf.data() + done, buf.size() - done,
                                  static_cast<off_t>(offset + done));
      if (got < 0) {
        if (errno == EINTR) continue;
        return std::unexpected(errno_error(ErrorCode::IoError, "pread"));
      }
      if (got == 0) {
        return fail(ErrorCode::FormatError, "Unexpected EOF during pread");
      }
      done += static_cast<std::size_t>(got);
#endif
    }
    return {};
  }

  [[nodiscard]] Result<std::size_t> read_up_to_at(std::uint64_t offset, std::span<std::byte> buf) const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
    std::size_t done = 0;
    while (done < buf.size()) {
#if defined(_WIN32)
      OVERLAPPED ov{};
      const std::uint64_t cur = offset + done;
      ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
      ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
      const DWORD to_read = static_cast<DWORD>(
          std::min<std::size_t>(buf.size() - done, 0x7FFF0000ULL));
      DWORD got = 0;
      if (!ReadFile(handle_, buf.data() + done, to_read, &got, &ov)) {
        if (GetLastError() == ERROR_HANDLE_EOF) break;
        return std::unexpected(win32_error(ErrorCode::IoError, "ReadFile"));
      }
      if (got == 0) break;
      done += got;
#else
      const ssize_t got = ::pread(handle_, buf.data() + done, buf.size() - done,
                                  static_cast<off_t>(offset + done));
      if (got < 0) {
        if (errno == EINTR) continue;
        return std::unexpected(errno_error(ErrorCode::IoError, "pread"));
      }
      if (got == 0) break;
      done += static_cast<std::size_t>(got);
#endif
    }
    return done;
  }

  [[nodiscard]] Result<void> write_at(std::uint64_t offset, std::span<const std::byte> buf) const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
    std::size_t done = 0;
    while (done < buf.size()) {
#if defined(_WIN32)
      OVERLAPPED ov{};
      const std::uint64_t cur = offset + done;
      ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFULL);
      ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
      const DWORD to_write = static_cast<DWORD>(
          std::min<std::size_t>(buf.size() - done, 0x7FFF0000ULL));
      DWORD written = 0;
      if (!WriteFile(handle_, buf.data() + done, to_write, &written, &ov)) {
        return std::unexpected(win32_error(ErrorCode::IoError, "WriteFile"));
      }
      if (written == 0) {
        return fail(ErrorCode::IoError, "Zero bytes written in WriteFile");
      }
      done += written;
#else
      const ssize_t written = ::pwrite(handle_, buf.data() + done, buf.size() - done,
                                       static_cast<off_t>(offset + done));
      if (written < 0) {
        if (errno == EINTR) continue;
        return std::unexpected(errno_error(ErrorCode::IoError, "pwrite"));
      }
      done += static_cast<std::size_t>(written);
#endif
    }
    return {};
  }

  [[nodiscard]] Result<void> truncate(std::uint64_t new_size) const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
#if defined(_WIN32)
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(new_size);
    if (!SetFilePointerEx(handle_, pos, nullptr, FILE_BEGIN) || !SetEndOfFile(handle_)) {
      return std::unexpected(win32_error(ErrorCode::IoError, "SetEndOfFile"));
    }
#else
    while (::ftruncate(handle_, static_cast<off_t>(new_size)) != 0) {
      if (errno == EINTR) continue;
      return std::unexpected(errno_error(ErrorCode::IoError, "ftruncate"));
    }
#endif
    return {};
  }

  [[nodiscard]] Result<void> sync() const {
    if (!is_open()) return fail(ErrorCode::IoError, "File not open");
#if defined(_WIN32)
    if (!FlushFileBuffers(handle_)) {
      return std::unexpected(win32_error(ErrorCode::IoError, "FlushFileBuffers"));
    }
#else
    while (::fsync(handle_) != 0) {
      if (errno == EINTR) continue;
      if (errno == EINVAL) break;
      return std::unexpected(errno_error(ErrorCode::IoError, "fsync"));
    }
#endif
    return {};
  }

 private:
#if defined(_WIN32)
  HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
  int handle_ = -1;
#endif
};

export [[nodiscard]] inline Result<bool> clone_file_cow(const fs::path& src, const fs::path& dst) {
#if defined(__APPLE__)
  if (::clonefile(src.c_str(), dst.c_str(), 0) == 0) {
    return true;
  }
  if (errno == ENOTSUP || errno == EXDEV || errno == EOPNOTSUPP) {
    return false;
  }
  return std::unexpected(errno_error(ErrorCode::IoError, std::format("clonefile '{}'", dst.string())));
#elif defined(__linux__)
  int sfd = ::open(src.c_str(), O_RDONLY | O_CLOEXEC);
  if (sfd < 0) {
    return std::unexpected(errno_error(ErrorCode::IoError, std::format("open '{}'", src.string())));
  }
  int dfd = ::open(dst.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  if (dfd < 0) {
    int err = errno;
    ::close(sfd);
    return std::unexpected(errno_error(ErrorCode::IoError, std::format("open '{}'", dst.string()), err));
  }
  const int rc = ::ioctl(dfd, FICLONE, sfd);
  const int err = errno;
  ::close(dfd);
  ::close(sfd);
  if (rc == 0) {
    return true;
  }
  std::error_code ec;
  fs::remove(dst, ec);
  if (err == EOPNOTSUPP || err == EXDEV || err == EINVAL || err == ENOTTY || err == ENOSYS) {
    return false;
  }
  return std::unexpected(errno_error(ErrorCode::IoError, "ioctl(FICLONE)", err));
#else
  (void)src;
  (void)dst;
  return false;
#endif
}

export [[nodiscard]] inline Result<bool> clone_or_copy_file(
    const fs::path& src, const fs::path& dst, std::optional<std::uint64_t> prefix_limit = std::nullopt) {
  if (!prefix_limit.has_value()) {
    auto cloned = clone_file_cow(src, dst);
    if (!cloned) return std::unexpected(cloned.error());
    if (*cloned) return true;
  } else {
    auto cloned = clone_file_cow(src, dst);
    if (!cloned) return std::unexpected(cloned.error());
    if (*cloned) {
      auto df = RandomAccessFile::open(dst, FileOpenMode::ReadWriteExisting);
      if (!df) return std::unexpected(df.error());
      auto tr = df->truncate(*prefix_limit);
      if (!tr) return std::unexpected(tr.error());
      return true;
    }
  }

  auto sf = RandomAccessFile::open(src, FileOpenMode::ReadOnly);
  if (!sf) return std::unexpected(sf.error());
  auto ssz = sf->size();
  if (!ssz) return std::unexpected(ssz.error());
  const std::uint64_t total = prefix_limit ? std::min(*prefix_limit, *ssz) : *ssz;

  auto df = RandomAccessFile::open(dst, FileOpenMode::CreateExclusive);
  if (!df) return std::unexpected(df.error());

  std::vector<std::byte> buf(1024 * 1024);
  std::uint64_t off = 0;
  while (off < total) {
    const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(buf.size(), total - off));
    auto r = sf->read_at(off, std::span<std::byte>(buf.data(), chunk));
    if (!r) return std::unexpected(r.error());
    auto w = df->write_at(off, std::span<const std::byte>(buf.data(), chunk));
    if (!w) return std::unexpected(w.error());
    off += chunk;
  }
  return false;
}

export [[nodiscard]] inline Result<std::vector<std::byte>> read_file_head(const fs::path& p, std::size_t max_bytes) {
  auto f = RandomAccessFile::open(p, FileOpenMode::ReadOnly);
  if (!f) return std::unexpected(f.error());
  std::vector<std::byte> buf(max_bytes);
  auto got = f->read_up_to_at(0, buf);
  if (!got) return std::unexpected(got.error());
  buf.resize(*got);
  return buf;
}

export [[nodiscard]] inline Result<std::vector<std::byte>> read_entire_file(const fs::path& p) {
  auto f = RandomAccessFile::open(p, FileOpenMode::ReadOnly);
  if (!f) return std::unexpected(f.error());
  auto sz = f->size();
  if (!sz) return std::unexpected(sz.error());
  std::vector<std::byte> buf(*sz);
  if (*sz > 0) {
    auto r = f->read_at(0, buf);
    if (!r) return std::unexpected(r.error());
  }
  return buf;
}

#if !defined(_WIN32)
inline std::string lookup_uname(uid_t uid) {
  static std::mutex mu;
  static std::unordered_map<std::uint32_t, std::string> cache;
  std::lock_guard lk(mu);
  if (auto it = cache.find(static_cast<std::uint32_t>(uid)); it != cache.end()) {
    return it->second;
  }
  std::string name;
  std::vector<char> buf(4096);
  struct passwd pwd{};
  struct passwd* res = nullptr;
  if (::getpwuid_r(uid, &pwd, buf.data(), buf.size(), &res) == 0 && res && res->pw_name) {
    name = res->pw_name;
  }
  cache.emplace(static_cast<std::uint32_t>(uid), name);
  return name;
}

inline std::string lookup_gname(gid_t gid) {
  static std::mutex mu;
  static std::unordered_map<std::uint32_t, std::string> cache;
  std::lock_guard lk(mu);
  if (auto it = cache.find(static_cast<std::uint32_t>(gid)); it != cache.end()) {
    return it->second;
  }
  std::string name;
  std::vector<char> buf(4096);
  struct group grp{};
  struct group* res = nullptr;
  if (::getgrgid_r(gid, &grp, buf.data(), buf.size(), &res) == 0 && res && res->gr_name) {
    name = res->gr_name;
  }
  cache.emplace(static_cast<std::uint32_t>(gid), name);
  return name;
}

inline std::optional<uid_t> lookup_uid(const std::string& name) {
  if (name.empty()) return std::nullopt;
  static std::mutex mu;
  static std::unordered_map<std::string, std::optional<uid_t>> cache;
  std::lock_guard lk(mu);
  if (auto it = cache.find(name); it != cache.end()) {
    return it->second;
  }
  std::optional<uid_t> out;
  std::vector<char> buf(4096);
  struct passwd pwd{};
  struct passwd* res = nullptr;
  if (::getpwnam_r(name.c_str(), &pwd, buf.data(), buf.size(), &res) == 0 && res) {
    out = res->pw_uid;
  }
  cache.emplace(name, out);
  return out;
}

inline std::optional<gid_t> lookup_gid(const std::string& name) {
  if (name.empty()) return std::nullopt;
  static std::mutex mu;
  static std::unordered_map<std::string, std::optional<gid_t>> cache;
  std::lock_guard lk(mu);
  if (auto it = cache.find(name); it != cache.end()) {
    return it->second;
  }
  std::optional<gid_t> out;
  std::vector<char> buf(4096);
  struct group grp{};
  struct group* res = nullptr;
  if (::getgrnam_r(name.c_str(), &grp, buf.data(), buf.size(), &res) == 0 && res) {
    out = res->gr_gid;
  }
  cache.emplace(name, out);
  return out;
}
#endif

export struct DirectoryItem {
  fs::path path;
#if defined(__APPLE__)
  std::optional<struct stat> attributes;
#endif
};

#if defined(__APPLE__)
// Darwin packs requested attributes in bitmap order with 4-byte alignment.
// Request only regular file attributes. Fall back to lstat for all other types.
#pragma pack(push, 4)
struct BulkFile {
  std::uint32_t length;
  attribute_set_t returned;
  attrreference_t name;
  dev_t device;
  fsobj_type_t type;
  timespec created, modified;
  uid_t owner;
  gid_t group;
  std::uint32_t mode, flags;
  std::uint64_t inode;
  std::uint32_t links;
  off_t size;
};
#pragma pack(pop)

inline bool bulk_directory(int fd, const fs::path& dir, std::vector<DirectoryItem>& items) {
  struct attrlist request{};
  request.bitmapcount = ATTR_BIT_MAP_COUNT;
  request.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE |
      ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK |
      ATTR_CMN_FLAGS | ATTR_CMN_FILEID;
  request.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_DATALENGTH;
  auto buffer = std::make_unique_for_overwrite<std::byte[]>(65536);
  for (;;) {
    int count = ::getattrlistbulk(fd, &request, buffer.get(), 65536, FSOPT_PACK_INVAL_ATTRS);
    if (count <= 0) return count == 0;
    std::size_t offset = 0;
    while (count--) {
      // Directory records omit file-only fields even with PACK_INVAL_ATTRS.
      BulkFile row{};
      if (sizeof(row.length) > 65536 - offset) return false;
      std::memcpy(&row.length, buffer.get() + offset, sizeof(row.length));
      if (row.length < offsetof(BulkFile, links) || row.length > 65536 - offset) return false;
      std::memcpy(&row, buffer.get() + offset, std::min<std::size_t>(row.length, sizeof(row)));
      if (!(row.returned.commonattr & ATTR_CMN_NAME) || row.name.attr_dataoffset < 0) return false;
      auto start = offsetof(BulkFile, name) + static_cast<std::size_t>(row.name.attr_dataoffset);
      auto len = row.name.attr_length;
      if (start >= row.length || len < 2 || len > row.length - start) return false;
      const char* name = reinterpret_cast<const char*>(buffer.get() + offset + start);
      if (name[len - 1] != 0) return false;
      DirectoryItem item{dir / name, std::nullopt};
      if (start >= sizeof(row) && row.type == VREG && (row.returned.commonattr & request.commonattr) == request.commonattr &&
          (row.returned.fileattr & request.fileattr) == request.fileattr) {
        auto& st = item.attributes.emplace();
        st.st_dev = row.device;
        st.st_ino = row.inode;
        st.st_mode = S_IFREG | (row.mode & 07777);
        st.st_nlink = row.links;
        st.st_size = row.size;
        st.st_birthtimespec = row.created;
        st.st_mtimespec = row.modified;
        st.st_uid = row.owner;
        st.st_gid = row.group;
        st.st_flags = row.flags;
      }
      items.push_back(std::move(item));
      offset += row.length;
    }
  }
}
#endif

export inline Result<std::vector<DirectoryItem>> list_directory(const fs::path& dir) {
  std::vector<DirectoryItem> items;
#if defined(__APPLE__)
  int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (fd >= 0) {
    bool ok = bulk_directory(fd, dir, items);
    ::close(fd);
    if (ok) return items;
    items.clear();
  }
#endif
  std::error_code ec;
  for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
    DirectoryItem item{};
    item.path = it->path();
    items.push_back(std::move(item));
  }
  if (ec) return fail(ErrorCode::IoError, std::format("directory_iterator '{}': {}", dir.string(), ec.message()));
  return items;
}

export [[nodiscard]] inline Result<NativeMetadata> read_native_metadata(
    const fs::path& p, bool capture_xattrs = true, [[maybe_unused]] const DirectoryItem* item = nullptr) {
  NativeMetadata meta;
#if defined(_WIN32)
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) {
    return std::unexpected(win32_error(ErrorCode::IoError, std::format("GetFileAttributesExW '{}'", p.string())));
  }
  meta.has_win_attrs = true;
  meta.win_attrs = fad.dwFileAttributes;

  auto filetime_to_ns = [](FILETIME ft) -> std::int64_t {
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100ns) return 0;
    return static_cast<std::int64_t>((uli.QuadPart - kEpochDiff100ns) * 100ULL);
  };
  meta.mtime_ns = filetime_to_ns(fad.ftLastWriteTime);
  meta.btime_ns = filetime_to_ns(fad.ftCreationTime);

  if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
    std::error_code ec;
    if (fs::is_symlink(p, ec)) {
      meta.kind = EntryKind::Symlink;
      auto target = fs::read_symlink(p, ec);
      if (ec) return fail(ErrorCode::IoError, std::format("read_symlink '{}': {}", p.string(), ec.message()));
      meta.symlink_target = target.generic_string();
      return meta;
    }
  }
  if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
    meta.kind = EntryKind::Directory;
    meta.size = 0;
  } else {
    meta.kind = EntryKind::Regular;
    meta.size = (static_cast<std::uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
  }
  (void)capture_xattrs;
  return meta;
#else
  struct stat st{};
#  if defined(__APPLE__)
  if (item && item->attributes) st = *item->attributes;
  else
#  endif
  if (::lstat(p.c_str(), &st) != 0) {
    return std::unexpected(errno_error(ErrorCode::IoError, std::format("lstat '{}'", p.string())));
  }

  if (S_ISREG(st.st_mode)) {
    meta.kind = EntryKind::Regular;
    meta.size = static_cast<std::uint64_t>(st.st_size);
  } else if (S_ISDIR(st.st_mode)) {
    meta.kind = EntryKind::Directory;
    meta.size = 0;
  } else if (S_ISLNK(st.st_mode)) {
    meta.kind = EntryKind::Symlink;
    meta.size = 0;
    std::error_code ec;
    auto target = fs::read_symlink(p, ec);
    if (ec) {
      return fail(ErrorCode::IoError, std::format("read_symlink '{}': {}", p.string(), ec.message()));
    }
    meta.symlink_target = target.generic_string();
  } else {
    return fail(ErrorCode::Unsupported, std::format("Unsupported special file type '{}'", p.string()));
  }

  meta.has_posix = true;
  meta.posix_mode = static_cast<std::uint32_t>(st.st_mode & 07777);
  meta.uid = static_cast<std::uint32_t>(st.st_uid);
  meta.gid = static_cast<std::uint32_t>(st.st_gid);
  meta.uname = lookup_uname(st.st_uid);
  meta.gname = lookup_gname(st.st_gid);
  meta.dev = static_cast<std::uint64_t>(st.st_dev);
  meta.ino = static_cast<std::uint64_t>(st.st_ino);
  meta.nlink = static_cast<std::uint64_t>(st.st_nlink);

#  if defined(__APPLE__)
  meta.mtime_ns = static_cast<std::int64_t>(st.st_mtimespec.tv_sec) * 1'000'000'000LL +
                  static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
  meta.btime_ns = static_cast<std::int64_t>(st.st_birthtimespec.tv_sec) * 1'000'000'000LL +
                  static_cast<std::int64_t>(st.st_birthtimespec.tv_nsec);
  meta.has_bsd_flags = true;
  meta.bsd_flags = static_cast<std::uint32_t>(st.st_flags);
#  else
  meta.mtime_ns = static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1'000'000'000LL +
                  static_cast<std::int64_t>(st.st_mtim.tv_nsec);
  meta.btime_ns = meta.mtime_ns;
#  endif

  if (capture_xattrs) {
#  if defined(__APPLE__)
    const ssize_t list_sz = ::listxattr(p.c_str(), nullptr, 0, XATTR_NOFOLLOW);
    if (list_sz > 0) {
      std::vector<char> names(static_cast<std::size_t>(list_sz));
      const ssize_t got = ::listxattr(p.c_str(), names.data(), names.size(), XATTR_NOFOLLOW);
      if (got > 0) {
        std::size_t pos = 0;
        while (pos < static_cast<std::size_t>(got)) {
          std::string_view name(names.data() + pos);
          pos += name.size() + 1;
          if (name.empty()) continue;
          // Skip transient provenance xattr on macOS which cannot always be re-applied cleanly
          if (name == "com.apple.provenance") continue;
          const ssize_t val_sz = ::getxattr(p.c_str(), name.data(), nullptr, 0, 0, XATTR_NOFOLLOW);
          if (val_sz >= 0) {
            std::vector<std::byte> val(static_cast<std::size_t>(val_sz));
            const ssize_t vgot = ::getxattr(p.c_str(), name.data(), val.data(), val.size(), 0, XATTR_NOFOLLOW);
            if (vgot >= 0) {
              val.resize(static_cast<std::size_t>(vgot));
              meta.xattrs.emplace_back(std::string(name), std::move(val));
            }
          }
        }
      }
    }
#  elif defined(__linux__)
    const ssize_t list_sz = ::llistxattr(p.c_str(), nullptr, 0);
    if (list_sz > 0) {
      std::vector<char> names(static_cast<std::size_t>(list_sz));
      const ssize_t got = ::llistxattr(p.c_str(), names.data(), names.size());
      if (got > 0) {
        std::size_t pos = 0;
        while (pos < static_cast<std::size_t>(got)) {
          std::string_view name(names.data() + pos);
          pos += name.size() + 1;
          if (name.empty()) continue;
          const ssize_t val_sz = ::lgetxattr(p.c_str(), name.data(), nullptr, 0);
          if (val_sz >= 0) {
            std::vector<std::byte> val(static_cast<std::size_t>(val_sz));
            const ssize_t vgot = ::lgetxattr(p.c_str(), name.data(), val.data(), val.size());
            if (vgot >= 0) {
              val.resize(static_cast<std::size_t>(vgot));
              meta.xattrs.emplace_back(std::string(name), std::move(val));
            }
          }
        }
      }
    }
#  endif
  }
  return meta;
#endif
}

inline bool looks_executable_hint(const fs::path& p, std::span<const std::byte> head) {
  if (head.size() >= 2 && static_cast<char>(head[0]) == '#' && static_cast<char>(head[1]) == '!') {
    return true;
  }
  if (head.size() >= 4) {
    const auto b0 = static_cast<std::uint8_t>(head[0]);
    const auto b1 = static_cast<std::uint8_t>(head[1]);
    const auto b2 = static_cast<std::uint8_t>(head[2]);
    const auto b3 = static_cast<std::uint8_t>(head[3]);
    if (b0 == 0x7F && b1 == 'E' && b2 == 'L' && b3 == 'F') return true;
    const std::uint32_t le = static_cast<std::uint32_t>(b0) | (static_cast<std::uint32_t>(b1) << 8) |
                             (static_cast<std::uint32_t>(b2) << 16) | (static_cast<std::uint32_t>(b3) << 24);
    if (le == 0xFEEDFACEU || le == 0xFEEDFACFU || le == 0xCEFAEDFEU || le == 0xCFFAEDFEU ||
        le == 0xBEBAFECAU || le == 0xCAFEBABEU) {
      return true;
    }
  }
  const std::string ext = to_ascii_lower(p.extension().string());
  return ext == ".exe" || ext == ".bat" || ext == ".cmd" || ext == ".sh" || ext == ".ps1";
}

#if !defined(_WIN32)
inline mode_t current_umask() {
  static std::mutex mu;
  std::lock_guard lk(mu);
  const mode_t m = ::umask(0);
  ::umask(m);
  return m;
}
#endif

export [[nodiscard]] inline Result<void> apply_native_metadata(
    const fs::path& p,
    const NativeMetadata& meta,
    std::span<const std::byte> first_bytes_hint,
    bool preserve_privileged_perms,
    bool apply_xattrs) {
#if defined(_WIN32)
  if (meta.kind != EntryKind::Symlink) {
    DWORD attrs = FILE_ATTRIBUTE_NORMAL;
    if (meta.has_win_attrs) {
      attrs = meta.win_attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE);
      if (attrs == 0) attrs = FILE_ATTRIBUTE_NORMAL;
    } else if (meta.has_posix) {
      DWORD mapped = FILE_ATTRIBUTE_ARCHIVE;
      if ((meta.posix_mode & 0200U) == 0 && meta.kind == EntryKind::Regular) {
        mapped |= FILE_ATTRIBUTE_READONLY;
      }
      if (meta.has_bsd_flags && (meta.bsd_flags & 0x8000U) != 0) {
        mapped |= FILE_ATTRIBUTE_HIDDEN;
      }
      attrs = mapped;
    }
    if (meta.kind == EntryKind::Directory) {
      attrs &= ~FILE_ATTRIBUTE_READONLY;
    }
    SetFileAttributesW(p.c_str(), attrs);
  }
  if (meta.mtime_ns > 0 && meta.kind != EntryKind::Symlink) {
    const DWORD flags = (meta.kind == EntryKind::Directory) ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
    HANDLE h = CreateFileW(p.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      constexpr std::uint64_t kEpochDiff100ns = 116444736000000000ULL;
      const std::uint64_t ticks = static_cast<std::uint64_t>(meta.mtime_ns / 100) + kEpochDiff100ns;
      FILETIME ft{};
      ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
      ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
      SetFileTime(h, nullptr, nullptr, &ft);
      CloseHandle(h);
    }
  }
  (void)first_bytes_hint;
  (void)preserve_privileged_perms;
  (void)apply_xattrs;
  return {};
#else
  if (apply_xattrs && !meta.xattrs.empty()) {
    for (const auto& [name, val] : meta.xattrs) {
      if (name == "com.apple.provenance") continue;
#  if defined(__APPLE__)
      if (::setxattr(p.c_str(), name.c_str(), val.data(), val.size(), 0, XATTR_NOFOLLOW) != 0) {
        if (errno != ENOTSUP && errno != EPERM) {
          return std::unexpected(errno_error(ErrorCode::IoError,
                                             std::format("setxattr '{}' on '{}'", name, p.string())));
        }
      }
#  elif defined(__linux__)
      if (::lsetxattr(p.c_str(), name.c_str(), val.data(), val.size(), 0) != 0) {
        if (errno != ENOTSUP && errno != EPERM) {
          return std::unexpected(errno_error(ErrorCode::IoError,
                                             std::format("lsetxattr '{}' on '{}'", name, p.string())));
        }
      }
#  endif
    }
  }

  if (preserve_privileged_perms && meta.has_posix && ::geteuid() == 0) {
    const uid_t target_uid = lookup_uid(meta.uname).value_or(static_cast<uid_t>(meta.uid));
    const gid_t target_gid = lookup_gid(meta.gname).value_or(static_cast<gid_t>(meta.gid));
    (void)::lchown(p.c_str(), target_uid, target_gid);
  }

  if (meta.kind != EntryKind::Symlink) {
    mode_t mode = 0644;
    if (meta.has_posix) {
      mode = static_cast<mode_t>(meta.posix_mode);
      if (!preserve_privileged_perms) {
        mode &= static_cast<mode_t>(~06000U);
      }
    } else if (meta.has_win_attrs) {
      if (meta.kind == EntryKind::Directory) {
        mode = 0755;
      } else {
        mode = looks_executable_hint(p, first_bytes_hint) ? 0755 : 0644;
        if ((meta.win_attrs & 0x01U) != 0) {
          mode &= static_cast<mode_t>(~0222U);
        }
      }
      mode &= static_cast<mode_t>(~current_umask());
    } else {
      mode = (meta.kind == EntryKind::Directory) ? 0755 : 0644;
    }

    if (::chmod(p.c_str(), mode) != 0) {
      return std::unexpected(errno_error(ErrorCode::IoError, std::format("chmod '{}'", p.string())));
    }
  }

#  if defined(__APPLE__)
  if (meta.has_bsd_flags && meta.bsd_flags != 0) {
    (void)::lchflags(p.c_str(), meta.bsd_flags);
  }
#  endif

  if (meta.mtime_ns > 0) {
    struct timespec times[2]{};
    times[0].tv_sec = 0;
    times[0].tv_nsec = UTIME_OMIT;
    times[1].tv_sec = static_cast<time_t>(meta.mtime_ns / 1'000'000'000LL);
    times[1].tv_nsec = static_cast<long>(meta.mtime_ns % 1'000'000'000LL);
    if (times[1].tv_nsec < 0) {
      times[1].tv_sec -= 1;
      times[1].tv_nsec += 1'000'000'000LL;
    }
    if (::utimensat(AT_FDCWD, p.c_str(), times, AT_SYMLINK_NOFOLLOW) != 0) {
      if (errno != ENOTSUP && errno != EPERM) {
        return std::unexpected(errno_error(ErrorCode::IoError, std::format("utimensat '{}'", p.string())));
      }
    }
  }
  return {};
#endif
}

export [[nodiscard]] inline Result<void> create_symlink_native(
    const fs::path& target, const fs::path& link_path, bool target_is_dir = false, bool replace = true) {
#if defined(_WIN32)
  (void)replace;
  DWORD flags = target_is_dir ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0;
  flags |= SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
  if (!CreateSymbolicLinkW(link_path.c_str(), target.c_str(), flags)) {
    return std::unexpected(win32_error(ErrorCode::IoError,
                                       std::format("CreateSymbolicLinkW '{}'", link_path.string())));
  }
  return {};
#else
  (void)target_is_dir;
  std::error_code ec;
  if (replace) fs::remove(link_path, ec);
  if (::symlink(target.c_str(), link_path.c_str()) != 0) {
    return std::unexpected(errno_error(ErrorCode::IoError, std::format("symlink '{}'", link_path.string())));
  }
  return {};
#endif
}

export [[nodiscard]] inline Result<void> create_hardlink_native(
    const fs::path& existing_target, const fs::path& new_link, bool replace = true) {
  std::error_code ec;
  if (replace) fs::remove(new_link, ec);
  fs::create_hard_link(existing_target, new_link, ec);
  if (ec) {
    return fail(ErrorCode::IoError,
                std::format("create_hard_link '{}' -> '{}': {}",
                            new_link.string(), existing_target.string(), ec.message()));
  }
  return {};
}

export inline void binary_stdout() {
#if defined(_WIN32)
  _setmode(_fileno(stdout), _O_BINARY);
#endif
}

export [[nodiscard]] inline TerminalInfo detect_terminal(bool stderr_stream = true) {
  TerminalInfo info;
#if defined(_WIN32)
  const DWORD std_handle_id = stderr_stream ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE;
  HANDLE h = GetStdHandle(std_handle_id);
  DWORD mode = 0;
  info.is_tty = (h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0);
  if (info.is_tty) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (GetConsoleScreenBufferInfo(h, &csbi)) {
      info.width = std::max(40, static_cast<int>(csbi.srWindow.Right - csbi.srWindow.Left + 1));
    }
  }
  const char* no_color = std::getenv("NO_COLOR");
  const char* term = std::getenv("TERM");
  info.color_enabled = info.is_tty && (no_color == nullptr || no_color[0] == '\0') &&
                       !(term && std::string_view(term) == "dumb");
#else
  const int fd = stderr_stream ? STDERR_FILENO : STDOUT_FILENO;
  info.is_tty = (::isatty(fd) == 1);
  const char* term = std::getenv("TERM");
  const bool is_dumb = (term != nullptr && std::string_view(term) == "dumb");
  if (info.is_tty && !is_dumb) {
    struct winsize ws{};
    if (::ioctl(fd, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
      info.width = static_cast<int>(ws.ws_col);
    }
  }
  const char* no_color = std::getenv("NO_COLOR");
  info.color_enabled = info.is_tty && !is_dumb && (no_color == nullptr || no_color[0] == '\0');
#endif
  return info;
}

inline Result<std::string> read_hidden_line_tty() {
#if defined(_WIN32)
  HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
  DWORD old_mode = 0;
  const bool is_console = (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &old_mode) != 0);
  if (is_console) {
    SetConsoleMode(h, old_mode & ~ENABLE_ECHO_INPUT);
  }
  std::string line;
  std::getline(std::cin, line);
  if (is_console) {
    SetConsoleMode(h, old_mode);
    std::cerr << '\n';
  }
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
#else
  int tty_fd = ::open("/dev/tty", O_RDWR);
  bool close_tty = true;
  if (tty_fd < 0) {
    if (::isatty(STDIN_FILENO) != 1) {
      return fail(ErrorCode::PasswordRequired,
                  "Cannot prompt for password in non-interactive stdin (pass --password or NAX_PASSWORD)");
    }
    tty_fd = STDIN_FILENO;
    close_tty = false;
  }

  struct termios old_t{};
  bool restored = true;
  if (::tcgetattr(tty_fd, &old_t) == 0) {
    struct termios new_t = old_t;
    new_t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    if (::tcsetattr(tty_fd, TCSANOW, &new_t) == 0) {
      restored = false;
    }
  }

  std::string line;
  char ch = 0;
  while (::read(tty_fd, &ch, 1) == 1) {
    if (ch == '\n' || ch == '\r') break;
    line.push_back(ch);
  }

  if (!restored) {
    (void)::tcsetattr(tty_fd, TCSANOW, &old_t);
  }
  std::cerr << '\n';
  if (close_tty) ::close(tty_fd);
  return line;
#endif
}

export [[nodiscard]] inline Result<std::string> prompt_password(
    std::string_view prompt, bool confirm = false) {
  if (const char* env_pw = std::getenv("NAX_PASSWORD"); env_pw != nullptr && env_pw[0] != '\0') {
    return std::string(env_pw);
  }
#if defined(_WIN32)
  if (_isatty(_fileno(stdin)) == 0 && _isatty(_fileno(stderr)) == 0) {
    return fail(ErrorCode::PasswordRequired,
                "Password required in non-interactive mode (pass --password or set NAX_PASSWORD)");
  }
#else
  if (::isatty(STDIN_FILENO) != 1 && ::isatty(STDERR_FILENO) != 1) {
    return fail(ErrorCode::PasswordRequired,
                "Password required in non-interactive mode (pass --password or set NAX_PASSWORD)");
  }
#endif
  std::cerr << prompt << std::flush;
  auto first = read_hidden_line_tty();
  if (!first) return std::unexpected(first.error());
  if (!confirm) return *first;

  std::cerr << "Confirm password: " << std::flush;
  auto second = read_hidden_line_tty();
  if (!second) return std::unexpected(second.error());
  if (*first != *second) {
    return fail(ErrorCode::InvalidArgument, "Passwords do not match");
  }
  return *first;
}

}  // namespace nax
