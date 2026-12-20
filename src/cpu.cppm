module;

// The RV64 instruction-count harness builds this module without a C++ runtime.
#if __STDC_HOSTED__
#  include <algorithm>
#  include <bit>
#  include <string_view>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#  include <immintrin.h>
#elif defined(__aarch64__) || defined(_M_ARM64)
#  if defined(_MSC_VER) && !defined(__clang__)
#    include <arm64_neon.h>
#  else
#    include <arm_neon.h>
#  endif
#elif defined(__riscv) && __riscv_xlen == 64
#  if defined(_WIN32) || defined(__APPLE__) || !defined(__unix__)
#    error "nax: RISC-V requires a POSIX target other than Darwin"
#  endif
#  if defined(__riscv_vector)
#    include <riscv_vector.h>
#  elif defined(__riscv_zbb) && __has_include(<riscv_bitmanip.h>)
#    include <riscv_bitmanip.h>
#    define NAX_ORC_B 1
#  endif
#else
#  error "nax requires x86-64, AArch64 or RV64"
#endif

export module nax.cpu;

static_assert(sizeof(void*) == 8, "nax requires a 64-bit ABI");

namespace nax::cpu {

using Byte = unsigned char;
using Size = decltype(sizeof(0));

#if __STDC_HOSTED__
// Count newlines while ruling out 16 candidate starts at a time. All
// potential matches still undergo a complete byte comparison.
export inline Size find_literal(std::string_view bytes, std::string_view text, Size& lines) noexcept {
  lines = 0;
  Size i = 0;
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__x86_64__) || defined(_M_X64)
  if (text.size() >= 2 && bytes.size() >= text.size()) {
    const auto starts = bytes.size() - text.size() + 1;
    auto last = text.find_last_not_of(text.front());
    if (last == text.npos) last = text.size() - 1;
    for (; starts - i >= 16; i += 16) {
      const auto* p = bytes.data() + i;
#  if defined(__aarch64__) || defined(_M_ARM64)
      const auto block = vld1q_u8(reinterpret_cast<const Byte*>(p));
      const auto tail = vld1q_u8(reinterpret_cast<const Byte*>(p + last));
      const auto hits = vandq_u8(vceqq_u8(block, vdupq_n_u8(text.front())),
                                 vceqq_u8(tail, vdupq_n_u8(text[last])));
      const bool possible = vmaxvq_u8(hits) != 0;
      const auto nl = vaddvq_u8(vshrq_n_u8(vceqq_u8(block, vdupq_n_u8('\n')), 7));
#  else
      const auto block = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
      const auto tail = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + last));
      const auto hits = _mm_and_si128(_mm_cmpeq_epi8(block, _mm_set1_epi8(text.front())),
                                     _mm_cmpeq_epi8(tail, _mm_set1_epi8(text[last])));
      const bool possible = _mm_movemask_epi8(hits) != 0;
      const auto nl = std::popcount(unsigned(_mm_movemask_epi8(_mm_cmpeq_epi8(block, _mm_set1_epi8('\n')))));
#  endif
      if (possible) {
        const auto hit = bytes.substr(i, text.size() + 15).find(text);
        if (hit != bytes.npos) {
          lines += std::ranges::count(bytes.substr(i, hit), '\n');
          return i + hit;
        }
      }
      lines += nl;
    }
  }
#endif
  const auto pos = bytes.find(text, i);
  lines += std::ranges::count(bytes.substr(i, pos == bytes.npos ? pos : pos - i), '\n');
  return pos;
}
#endif

// Fast path for bytes that cannot be controls. The scalar path handles
// whitespace exceptions, NUL and the exact 90% threshold.
#if defined(__x86_64__) || defined(_M_X64)
inline Size prefix16(const Byte* p, Size n) noexcept {
  Size i = 0;
  for (; n - i >= 16; i += 16) {
    auto x = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
    auto low = _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(31)), x);
    if (_mm_movemask_epi8(_mm_or_si128(low, _mm_cmpeq_epi8(x, _mm_set1_epi8(127))))) break;
  }
  return i;
}
#  if (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
__attribute__((target("avx2"))) inline Size prefix32(const Byte* p, Size n) noexcept {
  Size i = 0;
  for (; n - i >= 32; i += 32) {
    auto x = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + i));
    auto low = _mm256_cmpeq_epi8(_mm256_min_epu8(x, _mm256_set1_epi8(31)), x);
    if (_mm256_movemask_epi8(_mm256_or_si256(low, _mm256_cmpeq_epi8(x, _mm256_set1_epi8(127))))) break;
  }
  return i;
}
__attribute__((target("avx512bw,avx512f"))) inline Size prefix64(const Byte* p, Size n) noexcept {
  Size i = 0;
  for (; n - i >= 64; i += 64) {
    auto x = _mm512_loadu_si512(p + i);
    if (_mm512_cmplt_epu8_mask(x, _mm512_set1_epi8(32)) |
        _mm512_cmpeq_epi8_mask(x, _mm512_set1_epi8(127))) break;
  }
  return i;
}
#  endif
#endif

#if defined(__riscv) && !defined(__riscv_vector)
// Peel to an aligned word so strict-alignment targets issue one ld per
// eight bytes. Never read before the sample or beyond its last full word.
inline bool scalar_control(Byte x) noexcept {
#if defined(__riscv_zbs)
  constexpr auto whitespace = (1ULL << 9) | (1ULL << 10) | (1ULL << 13);
  return x == 127 || (x < 32 && !((whitespace >> x) & 1));
#else
  return x == 127 || (x < 32 && x != 9 && x != 10 && x != 13);
#endif
}

inline bool word_text(const Byte* p, Size n) noexcept {
  const auto limit = n / 10;
  Size bad = 0;
  const auto* end = p + n;
  while (p != end && (reinterpret_cast<Size>(p) & 7)) {
    if (!*p) return false;
    bad += scalar_control(*p++);
  }
  const auto words = static_cast<Size>(end - p) / 8;
  const auto* tail = p + words * 8;
  for (; p != tail; p += 8) {
    unsigned long long x;
    __builtin_memcpy(&x, __builtin_assume_aligned(p, 8), 8);
    // Guard bits keep carries and borrows inside each byte.
    constexpr auto high = 0x8080808080808080ULL;
    constexpr auto ones = 0x0101010101010101ULL;
    auto low = ~((x | high) - 32 * ones);
    auto del = (x & ~high) + ones;
    auto controls = (low | del) & ~x & high;
    if (!controls) continue;
#if defined(NAX_ORC_B)
    // orc.b sets every bit of each nonzero byte. Exclude TAB, LF and CR.
    if (__riscv_orc_b_64(x) != ~0ULL) return false;
    auto mask = __riscv_orc_b_64(x ^ (9 * ones)) & __riscv_orc_b_64(x ^ (10 * ones)) &
                __riscv_orc_b_64(x ^ (13 * ones));
    bad += __builtin_popcountll(controls & mask);
#else
    for (Size j = 0; j < 8; ++j) {
      if (!p[j]) return false;
      bad += scalar_control(p[j]);
    }
#endif
    if (bad > limit) return false;
  }
  for (; p != end; ++p) {
    if (!*p) return false;
    bad += scalar_control(*p);
  }
  return bad <= limit;
}
#else
inline Size printable_prefix(const Byte* p, Size n) noexcept {
#if defined(__x86_64__) || defined(_M_X64)
#  if (defined(__GNUC__) || defined(__clang__)) && !defined(_MSC_VER)
  static const auto scan = __builtin_cpu_supports("avx512bw") ? prefix64 :
                           __builtin_cpu_supports("avx2") ? prefix32 : prefix16;
  return scan(p, n);
#  else
  return prefix16(p, n);
#  endif
#elif defined(__aarch64__) || defined(_M_ARM64)
  Size i = 0;
  for (; n - i >= 16; i += 16) {
    auto x = vld1q_u8(p + i);
    if (vmaxvq_u8(vorrq_u8(vcltq_u8(x, vdupq_n_u8(32)), vceqq_u8(x, vdupq_n_u8(127))))) break;
  }
  return i;
#elif defined(__riscv_vector)
  const auto vl = __riscv_vsetvl_e8m1(n);
  auto x = __riscv_vle8_v_u8m1(p, vl);
  auto bad = __riscv_vmor_mm_b8(__riscv_vmsltu_vx_u8m1_b8(x, 32, vl),
                                __riscv_vmseq_vx_u8m1_b8(x, 127, vl), vl);
  auto i = __riscv_vfirst_m_b8(bad, vl);
  return i < 0 ? vl : static_cast<Size>(i);
#endif
}
#endif

export inline bool text_sample(const unsigned char* p, decltype(sizeof(0)) n) noexcept {
  if (!n) return false;
#if defined(__riscv) && !defined(__riscv_vector)
  return word_text(p, n);
#else
  Size bad = 0;
  for (Size i = 0; i < n;) {
    auto skip = printable_prefix(p + i, n - i);
    if (skip) {
      i += skip;
      continue;
    }
    const auto stop = i + (n - i < 8 ? n - i : 8);
    while (i < stop) {
      auto x = p[i++];
      if (!x) return false;
      if ((x < 32 && x != 9 && x != 10 && x != 13) || x == 127) ++bad;
    }
    if (bad > n / 10) return false;
  }
  return true;
#endif
}
}  // namespace nax::cpu
