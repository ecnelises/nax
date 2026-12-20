module;

#include <zstd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

export module nax.codec;

import nax.core;

namespace nax {

export enum class CodecId : std::uint8_t {
  Store = 0,
  Zstd = 1,
};

export [[nodiscard]] constexpr std::string_view codec_name(CodecId id) noexcept {
  switch (id) {
    case CodecId::Store: return "store";
    case CodecId::Zstd: return "zstd";
  }
  return "unknown";
}

export [[nodiscard]] inline Result<std::pair<CodecId, std::vector<std::byte>>> compress_page_payload(
    CodecId requested,
    int level,
    std::vector<std::byte> raw,
    bool adaptive = false) {
  if (requested == CodecId::Store || raw.empty()) {
    return std::pair<CodecId, std::vector<std::byte>>{
        CodecId::Store, std::move(raw)};
  }
  if (requested != CodecId::Zstd) {
    return fail(ErrorCode::CodecError, "Unsupported compression codec");
  }

  const std::size_t bound = ZSTD_compressBound(raw.size());
  std::vector<std::byte> out(bound);
  // Each worker owns its context. The one-shot API resets frame parameters.
  thread_local std::unique_ptr<ZSTD_CCtx, decltype(&ZSTD_freeCCtx)> context(
      ZSTD_createCCtx(), ZSTD_freeCCtx);
  if (!context) return fail(ErrorCode::CodecError, "Cannot allocate Zstd context");
  // More search can yield *larger* frames on structured text. Spend at most
  // 1/8 of the page on trial input, reusing both the context and output buffer.
  constexpr std::size_t probe = 16 * 1024;
  if (adaptive && level > 1 && raw.size() >= 16 * probe) {
    const auto* sample = raw.data() + (raw.size() - probe) / 2;
    auto trial = [&](int candidate) {
      return ZSTD_compressCCtx(context.get(), out.data(), out.size(), sample, probe, candidate);
    };
    const auto fast = trial(1);
    const auto standard = trial(level);
    if (!ZSTD_isError(fast) && !ZSTD_isError(standard) && fast <= standard) level = 1;
  }
  const std::size_t compressed_sz = ZSTD_compressCCtx(
      context.get(), out.data(), out.size(), raw.data(), raw.size(), level);
  if (ZSTD_isError(compressed_sz)) {
    return fail(ErrorCode::CodecError,
                std::format("ZSTD_compress failed: {}", ZSTD_getErrorName(compressed_sz)));
  }

  if (compressed_sz >= raw.size()) {
    return std::pair<CodecId, std::vector<std::byte>>{
        CodecId::Store, std::move(raw)};
  }
  out.resize(compressed_sz);
  return std::pair<CodecId, std::vector<std::byte>>{CodecId::Zstd, std::move(out)};
}

export [[nodiscard]] inline Result<std::vector<std::byte>> decompress_page_payload(
    CodecId actual,
    std::span<const std::byte> stored,
    std::uint64_t expected_raw_size) {
  if (actual == CodecId::Store) {
    if (stored.size() != expected_raw_size) {
      return fail(ErrorCode::CodecError,
                  std::format("Store payload size mismatch: got {}, expected {}",
                              stored.size(), expected_raw_size));
    }
    return std::vector<std::byte>(stored.begin(), stored.end());
  }
  if (actual != CodecId::Zstd) {
    return fail(ErrorCode::CodecError, "Unsupported decompression codec");
  }

  const auto frame_size = ZSTD_getFrameContentSize(stored.data(), stored.size());
  if (frame_size == ZSTD_CONTENTSIZE_ERROR ||
      (frame_size != ZSTD_CONTENTSIZE_UNKNOWN && frame_size != expected_raw_size))
    return fail(ErrorCode::CodecError, "Invalid Zstd frame size");
  std::vector<std::byte> out(static_cast<std::size_t>(expected_raw_size));
  // Each worker owns its context. The one-shot API resets frame parameters.
  thread_local std::unique_ptr<ZSTD_DCtx, decltype(&ZSTD_freeDCtx)> context(
      ZSTD_createDCtx(), ZSTD_freeDCtx);
  if (!context) return fail(ErrorCode::CodecError, "Cannot allocate Zstd context");
  const std::size_t decompressed_sz = ZSTD_decompressDCtx(
      context.get(), out.data(), out.size(), stored.data(), stored.size());
  if (ZSTD_isError(decompressed_sz)) {
    return fail(ErrorCode::CodecError,
                std::format("ZSTD_decompress failed: {}", ZSTD_getErrorName(decompressed_sz)));
  }
  if (decompressed_sz != expected_raw_size) {
    return fail(ErrorCode::CodecError,
                std::format("Decompressed size mismatch: got {}, expected {}",
                            decompressed_sz, expected_raw_size));
  }
  return out;
}

}  // namespace nax
