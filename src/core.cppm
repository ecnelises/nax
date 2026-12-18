module;

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <functional>
#include <iomanip>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

export module nax.core;

namespace nax {

export inline constexpr std::string_view NAX_VERSION = NAX_PROJECT_VERSION;

// Values are also the public process exit codes. Keep existing assignments stable.
export enum class ErrorCode : std::uint8_t {
  IoError = 1,
  FormatError = 2,
  CryptoError = 3,
  AuthFailed = 4,
  PasswordRequired = 5,
  CodecError = 6,
  SecurityViolation = 7,
  InvalidArgument = 8,
  LegacyArchiveError = 9,
  NotFound = 10,
  Unsupported = 11,
};

export struct Error {
  ErrorCode code{};
  std::string message;
};

export template <typename T>
using Result = std::expected<T, Error>;

export [[nodiscard]] inline Error make_error(ErrorCode code, std::string msg) {
  return Error{code, std::move(msg)};
}

export [[nodiscard]] inline std::unexpected<Error> fail(ErrorCode code, std::string msg) {
  return std::unexpected<Error>(Error{code, std::move(msg)});
}

export [[nodiscard]] constexpr std::string_view error_code_name(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::IoError: return "IoError";
    case ErrorCode::FormatError: return "FormatError";
    case ErrorCode::CryptoError: return "CryptoError";
    case ErrorCode::AuthFailed: return "AuthFailed";
    case ErrorCode::PasswordRequired: return "PasswordRequired";
    case ErrorCode::CodecError: return "CodecError";
    case ErrorCode::SecurityViolation: return "SecurityViolation";
    case ErrorCode::InvalidArgument: return "InvalidArgument";
    case ErrorCode::LegacyArchiveError: return "LegacyArchiveError";
    case ErrorCode::NotFound: return "NotFound";
    case ErrorCode::Unsupported: return "Unsupported";
  }
  return "Unknown";
}

export using Sha256Digest = std::array<std::byte, 32>;

export struct Sha256Hash {
  [[nodiscard]] std::size_t operator()(const Sha256Digest& d) const noexcept {
    std::uint64_t h = 14695981039346656037ULL;
    for (std::size_t i = 0; i < 32; i += 8) {
      std::uint64_t chunk = 0;
      std::memcpy(&chunk, d.data() + i, 8);
      h ^= chunk;
      h *= 1099511628211ULL;
    }
    return static_cast<std::size_t>(h);
  }
};

export [[nodiscard]] inline std::string to_hex(std::span<const std::byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (std::byte b : data) {
    auto v = static_cast<std::uint8_t>(b);
    out.push_back(kHex[v >> 4]);
    out.push_back(kHex[v & 0x0F]);
  }
  return out;
}

export [[nodiscard]] constexpr std::uint64_t align_up(std::uint64_t val, std::uint64_t align) noexcept {
  if (align <= 1) return val;
  const std::uint64_t rem = val % align;
  return rem == 0 ? val : val + (align - rem);
}

export [[nodiscard]] inline std::string to_ascii_lower(std::string_view sv) {
  std::string out(sv);
  for (char& ch : out) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return out;
}

export [[nodiscard]] inline std::string format_bytes(std::uint64_t bytes) {
  static constexpr std::array<const char*, 5> kUnits{"B", "KiB", "MiB", "GiB", "TiB"};
  if (bytes < 1024) {
    return std::format("{} B", bytes);
  }
  double val = static_cast<double>(bytes);
  std::size_t unit = 0;
  while (val >= 1024.0 && unit + 1 < kUnits.size()) {
    val /= 1024.0;
    ++unit;
  }
  return std::format("{:.2f} {}", val, kUnits[unit]);
}

export [[nodiscard]] inline std::string format_ratio(std::uint64_t stored, std::uint64_t raw) {
  if (raw == 0) {
    return "0.0%";
  }
  const double pct = (static_cast<double>(stored) * 100.0) / static_cast<double>(raw);
  return std::format("{:.1f}%", pct);
}

export [[nodiscard]] inline std::string format_rate(double bytes_per_sec) {
  if (bytes_per_sec < 0.0) bytes_per_sec = 0.0;
  static constexpr std::array<const char*, 5> kUnits{"B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"};
  std::size_t unit = 0;
  while (bytes_per_sec >= 1024.0 && unit + 1 < kUnits.size()) {
    bytes_per_sec /= 1024.0;
    ++unit;
  }
  if (unit == 0) {
    return std::format("{:.0f} {}", bytes_per_sec, kUnits[unit]);
  }
  return std::format("{:.2f} {}", bytes_per_sec, kUnits[unit]);
}

export class BinaryWriter {
 public:
  void reserve(std::size_t n) { buf_.reserve(n); }
  [[nodiscard]] std::size_t size() const noexcept { return buf_.size(); }
  [[nodiscard]] const std::vector<std::byte>& data() const noexcept { return buf_; }
  [[nodiscard]] std::vector<std::byte> take() noexcept { return std::move(buf_); }

  void write_u8(std::uint8_t v) { buf_.push_back(static_cast<std::byte>(v)); }

  void write_u16(std::uint16_t v) { write_le(v); }
  void write_i16(std::int16_t v) { write_le(static_cast<std::uint16_t>(v)); }
  void write_u32(std::uint32_t v) { write_le(v); }
  void write_i32(std::int32_t v) { write_le(static_cast<std::uint32_t>(v)); }
  void write_u64(std::uint64_t v) { write_le(v); }
  void write_i64(std::int64_t v) { write_le(static_cast<std::uint64_t>(v)); }

  void write_bytes(std::span<const std::byte> bytes) {
    buf_.insert(buf_.end(), bytes.begin(), bytes.end());
  }

  void write_string_raw(std::string_view sv) {
    const auto* ptr = reinterpret_cast<const std::byte*>(sv.data());
    buf_.insert(buf_.end(), ptr, ptr + sv.size());
  }

  void write_len_prefixed_u32(std::span<const std::byte> bytes) {
    write_u32(static_cast<std::uint32_t>(bytes.size()));
    write_bytes(bytes);
  }

  void pad_zero(std::size_t count) {
    buf_.resize(buf_.size() + count, std::byte{0});
  }

  void patch_u32(std::size_t offset, std::uint32_t v) {
    for (std::size_t i = 0; i < 4; ++i) {
      buf_[offset + i] = static_cast<std::byte>((v >> (i * 8)) & 0xFFU);
    }
  }

 private:
  template <typename UInt>
  void write_le(UInt v) {
    for (std::size_t i = 0; i < sizeof(UInt); ++i) {
      buf_.push_back(static_cast<std::byte>((v >> (i * 8)) & 0xFFU));
    }
  }

  std::vector<std::byte> buf_;
};

export class BinaryReader {
 public:
  explicit BinaryReader(std::span<const std::byte> data) noexcept : data_(data) {}

  [[nodiscard]] std::size_t offset() const noexcept { return pos_; }
  [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - pos_; }
  [[nodiscard]] bool eof() const noexcept { return pos_ == data_.size(); }

  [[nodiscard]] Result<std::uint8_t> read_u8() {
    if (remaining() < 1) {
      return fail(ErrorCode::FormatError, "Unexpected EOF reading u8");
    }
    return static_cast<std::uint8_t>(data_[pos_++]);
  }

  [[nodiscard]] Result<std::uint16_t> read_u16() { return read_le<std::uint16_t>(); }
  [[nodiscard]] Result<std::int16_t> read_i16() {
    auto v = read_le<std::uint16_t>();
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int16_t>(*v);
  }
  [[nodiscard]] Result<std::uint32_t> read_u32() { return read_le<std::uint32_t>(); }
  [[nodiscard]] Result<std::int32_t> read_i32() {
    auto v = read_le<std::uint32_t>();
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int32_t>(*v);
  }
  [[nodiscard]] Result<std::uint64_t> read_u64() { return read_le<std::uint64_t>(); }
  [[nodiscard]] Result<std::int64_t> read_i64() {
    auto v = read_le<std::uint64_t>();
    if (!v) return std::unexpected(v.error());
    return static_cast<std::int64_t>(*v);
  }

  [[nodiscard]] Result<std::span<const std::byte>> read_bytes(std::size_t n) {
    if (remaining() < n) {
      return fail(ErrorCode::FormatError, std::format("Unexpected EOF reading {} bytes", n));
    }
    auto slice = data_.subspan(pos_, n);
    pos_ += n;
    return slice;
  }

  [[nodiscard]] Result<void> skip(std::size_t n) {
    if (remaining() < n) {
      return fail(ErrorCode::FormatError, std::format("Unexpected EOF skipping {} bytes", n));
    }
    pos_ += n;
    return {};
  }

 private:
  template <typename UInt>
  Result<UInt> read_le() {
    if (remaining() < sizeof(UInt)) {
      return fail(ErrorCode::FormatError, "Unexpected EOF reading integer");
    }
    UInt v = 0;
    for (std::size_t i = 0; i < sizeof(UInt); ++i) {
      v |= static_cast<UInt>(static_cast<std::uint8_t>(data_[pos_ + i])) << (i * 8);
    }
    pos_ += sizeof(UInt);
    return v;
  }

  std::span<const std::byte> data_;
  std::size_t pos_ = 0;
};

}  // namespace nax
