module;

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

export module nax.format;

import nax.core;
import nax.crypto;
import nax.codec;
import nax.platform;

namespace nax {

export inline constexpr std::array<std::byte, 4> HEADER_MAGIC{
    std::byte{'N'}, std::byte{'A'}, std::byte{'X'}, std::byte{0x01}};
export inline constexpr std::array<std::byte, 4> FOOTER_MAGIC{
    std::byte{'X'}, std::byte{'A'}, std::byte{'N'}, std::byte{0x01}};

export inline constexpr std::uint16_t FORMAT_VERSION_MAJOR = 1;
export inline constexpr std::uint16_t FORMAT_VERSION_MINOR = 1;

export inline constexpr std::size_t FILE_HEADER_SIZE = 160;
export inline constexpr std::size_t FILE_FOOTER_SIZE = 64;

export inline constexpr std::uint64_t STORE_PAGE_ALIGNMENT = 16384;
export inline constexpr std::uint64_t COMPRESSED_PAGE_ALIGNMENT = 64;

export enum ArchiveFlags : std::uint32_t {
  ArchiveFlagNone = 0,
  ArchiveFlagEncryptedData = 1U << 0,
  ArchiveFlagEncryptedIndex = 1U << 1,
};

export enum class GroupCategory : std::uint8_t {
  StoreMedia = 0,
  TextHigh = 1,
  FastBinary = 2,
  DefaultData = 3,
  Uniform = 4,
};

export [[nodiscard]] constexpr std::string_view group_category_name(GroupCategory cat) noexcept {
  switch (cat) {
    case GroupCategory::StoreMedia: return ".store";
    case GroupCategory::TextHigh: return ".text";
    case GroupCategory::FastBinary: return ".binary";
    case GroupCategory::DefaultData: return ".data";
    case GroupCategory::Uniform: return ".uniform";
  }
  return ".unknown";
}

export struct FileHeader {
  std::uint16_t version_major = FORMAT_VERSION_MAJOR;
  std::uint16_t version_minor = 0;  // Upgrade only when emitting a v1.1 feature.
  std::uint32_t flags = ArchiveFlagNone;
  std::array<std::byte, 16> archive_uuid{};
  KdfParams kdf{};
  Nonce96 wrap_nonce{};
  std::array<std::byte, 32> wrapped_master_key{};
  GcmTag128 wrap_tag{};
  std::int64_t created_unix_ns = 0;

  [[nodiscard]] bool has_encrypted_data() const noexcept {
    return (flags & ArchiveFlagEncryptedData) != 0;
  }
  [[nodiscard]] bool has_encrypted_index() const noexcept {
    return (flags & ArchiveFlagEncryptedIndex) != 0;
  }
  [[nodiscard]] bool is_encrypted() const noexcept {
    return has_encrypted_data() || has_encrypted_index();
  }

  [[nodiscard]] std::array<std::byte, FILE_HEADER_SIZE> serialize() const {
    BinaryWriter w;
    w.reserve(FILE_HEADER_SIZE);
    w.write_bytes(HEADER_MAGIC);                                    // 0..3
    w.write_u16(version_major);                                     // 4..5
    w.write_u16(version_minor);                                     // 6..7
    w.write_u32(flags);                                             // 8..11
    w.write_bytes(archive_uuid);                                    // 12..27
    w.write_u8(static_cast<std::uint8_t>(kdf.alg));                 // 28
    w.pad_zero(3);                                                  // 29..31
    w.write_u32(kdf.mem_kib);                                       // 32..35
    w.write_u32(kdf.iterations);                                    // 36..39
    w.write_u32(kdf.lanes);                                         // 40..43
    w.write_bytes(kdf.salt);                                        // 44..59
    w.write_bytes(wrap_nonce);                                      // 60..71
    w.write_bytes(wrapped_master_key);                              // 72..103
    w.write_bytes(wrap_tag);                                        // 104..119
    w.write_i64(created_unix_ns);                                   // 120..127
    w.pad_zero(16);                                                 // 128..143
    const auto sum = sha256(std::span<const std::byte>(w.data().data(), 144));
    w.write_bytes(std::span<const std::byte>(sum.data(), 16));      // 144..159
    std::array<std::byte, FILE_HEADER_SIZE> out{};
    std::memcpy(out.data(), w.data().data(), FILE_HEADER_SIZE);
    return out;
  }

  [[nodiscard]] static Result<FileHeader> deserialize(std::span<const std::byte> data) {
    if (data.size() < FILE_HEADER_SIZE) {
      return fail(ErrorCode::FormatError, "File too small for NAX header");
    }
    if (!std::equal(HEADER_MAGIC.begin(), HEADER_MAGIC.end(), data.begin())) {
      return fail(ErrorCode::FormatError, "Invalid NAX header magic");
    }
    const auto expected_sum = sha256(data.subspan(0, 144));
    if (!std::equal(expected_sum.begin(), expected_sum.begin() + 16, data.begin() + 144)) {
      return fail(ErrorCode::FormatError, "NAX header checksum mismatch (file header corrupted)");
    }

    BinaryReader r(data.subspan(0, 144));
    (void)r.skip(4);
    FileHeader h;
    auto maj = r.read_u16();
    auto min = r.read_u16();
    auto flg = r.read_u32();
    auto uuid = r.read_bytes(16);
    auto kalg = r.read_u8();
    (void)r.skip(3);
    auto kmem = r.read_u32();
    auto kit = r.read_u32();
    auto klanes = r.read_u32();
    auto ksalt = r.read_bytes(16);
    auto wnonce = r.read_bytes(12);
    auto wkey = r.read_bytes(32);
    auto wtag = r.read_bytes(16);
    auto cts = r.read_i64();
    if (!maj || !min || !flg || !uuid || !kalg || !kmem || !kit || !klanes ||
        !ksalt || !wnonce || !wkey || !wtag || !cts) {
      return fail(ErrorCode::FormatError, "Truncated NAX header");
    }

    if (*maj != FORMAT_VERSION_MAJOR || *min > FORMAT_VERSION_MINOR) {
      return fail(ErrorCode::Unsupported,
                  std::format("Unsupported NAX version {}.{}", *maj, *min));
    }
    if ((*flg & ~(ArchiveFlagEncryptedData | ArchiveFlagEncryptedIndex)) != 0 ||
        std::any_of(data.begin() + 29, data.begin() + 32, [](auto b) { return b != std::byte{}; }) ||
        std::any_of(data.begin() + 128, data.begin() + 144, [](auto b) { return b != std::byte{}; })) {
      return fail(ErrorCode::Unsupported, "Unsupported NAX header extension");
    }

    h.version_major = *maj;
    h.version_minor = *min;
    h.flags = *flg;
    std::memcpy(h.archive_uuid.data(), uuid->data(), 16);
    h.kdf.alg = static_cast<KdfAlg>(*kalg);
    h.kdf.mem_kib = *kmem;
    h.kdf.iterations = *kit;
    h.kdf.lanes = *klanes;
    std::memcpy(h.kdf.salt.data(), ksalt->data(), 16);
    std::memcpy(h.wrap_nonce.data(), wnonce->data(), 12);
    std::memcpy(h.wrapped_master_key.data(), wkey->data(), 32);
    std::memcpy(h.wrap_tag.data(), wtag->data(), 16);
    h.created_unix_ns = *cts;
    return h;
  }
};

export struct FileFooter {
  std::uint64_t index_offset = 0;
  std::uint64_t index_stored_size = 0;
  std::uint64_t index_raw_size = 0;
  Nonce96 index_nonce{};
  std::array<std::byte, 16> index_checksum16{};

  [[nodiscard]] std::array<std::byte, FILE_FOOTER_SIZE> serialize() const {
    BinaryWriter w;
    w.reserve(FILE_FOOTER_SIZE);
    w.write_u64(index_offset);                                       // 0..7
    w.write_u64(index_stored_size);                                  // 8..15
    w.write_u64(index_raw_size);                                     // 16..23
    w.write_bytes(index_nonce);                                      // 24..35
    w.write_bytes(index_checksum16);                                 // 36..51
    const auto fsum = sha256(std::span<const std::byte>(w.data().data(), 52));
    w.write_bytes(std::span<const std::byte>(fsum.data(), 8));       // 52..59
    w.write_bytes(FOOTER_MAGIC);                                     // 60..63
    std::array<std::byte, FILE_FOOTER_SIZE> out{};
    std::memcpy(out.data(), w.data().data(), FILE_FOOTER_SIZE);
    return out;
  }

  [[nodiscard]] static Result<FileFooter> deserialize(std::span<const std::byte> data) {
    if (data.size() < FILE_FOOTER_SIZE) {
      return fail(ErrorCode::FormatError, "File too small for NAX footer");
    }
    if (!std::equal(FOOTER_MAGIC.begin(), FOOTER_MAGIC.end(), data.begin() + 60)) {
      return fail(ErrorCode::FormatError, "Invalid NAX footer magic (archive may be truncated)");
    }
    const auto expected_fsum = sha256(data.subspan(0, 52));
    if (!std::equal(expected_fsum.begin(), expected_fsum.begin() + 8, data.begin() + 52)) {
      return fail(ErrorCode::FormatError, "NAX footer checksum mismatch");
    }

    BinaryReader r(data.subspan(0, 52));
    auto off = r.read_u64();
    auto ssz = r.read_u64();
    auto rsz = r.read_u64();
    auto nonce = r.read_bytes(12);
    auto isum = r.read_bytes(16);
    if (!off || !ssz || !rsz || !nonce || !isum) {
      return fail(ErrorCode::FormatError, "Truncated NAX footer");
    }
    FileFooter f;
    f.index_offset = *off;
    f.index_stored_size = *ssz;
    f.index_raw_size = *rsz;
    std::memcpy(f.index_nonce.data(), nonce->data(), 12);
    std::memcpy(f.index_checksum16.data(), isum->data(), 16);
    return f;
  }
};

export struct GroupRecord {
  std::uint32_t group_id = 0;
  GroupCategory category = GroupCategory::DefaultData;
  CodecId default_codec = CodecId::Zstd;
  std::int16_t codec_level = 3;
  std::uint32_t target_page_size = 8U * 1024U * 1024U;
  std::string name;
};

export struct PageRecord {
  std::uint32_t page_id = 0;
  std::uint32_t group_id = 0;
  std::uint64_t file_offset = 0;
  std::uint64_t stored_size = 0;
  std::uint64_t raw_size = 0;
  CodecId codec = CodecId::Store;
  std::uint8_t flags = 0;  // bit 0: encrypted
  Nonce96 nonce{};
  Sha256Digest raw_sha256{};
};

export struct ExtentRecord {
  std::uint32_t page_id = 0;
  std::uint64_t offset_in_page = 0;
  std::uint64_t length = 0;
};

// A file commitment over whole pages, independent of physical offsets and IDs.
// Include the size and each boundary so that order and the final tail are bound.
export class PageDigest {
 public:
  explicit PageDigest(std::uint64_t size) {
    constexpr std::string_view domain = "NAX1-PAGES";
    hash_.update(std::as_bytes(std::span(domain)));
    length(size);
  }

  void add(std::uint64_t size, const Sha256Digest& digest) {
    length(size);
    hash_.update(digest);
  }
  Sha256Digest finalize() { return hash_.finalize(); }

 private:
  void length(std::uint64_t value) {
    std::array<std::byte, 8> bytes;
    for (unsigned i = 0; i < 8; ++i) bytes[i] = std::byte(value >> (8 * i));
    hash_.update(bytes);
  }
  Sha256Hasher hash_;
};

export enum class TlvTag : std::uint16_t {
  PosixMeta = 1,
  BsdFlags = 2,
  WinAttrs = 3,
  Xattrs = 4,
  PageDigest = 5,
};

export struct ArchiveEntry {
  std::string path;
  EntryKind kind = EntryKind::Regular;
  std::string link_target;
  std::uint64_t raw_size = 0;
  std::int64_t mtime_ns = 0;
  std::int64_t btime_ns = 0;
  Sha256Digest content_sha256{};
  bool page_digest = false;
  std::vector<ExtentRecord> extents;
  NativeMetadata platform_meta;
};

class StringPool {
 public:
  std::pair<std::uint32_t, std::uint32_t> intern(std::string_view s) {
    if (s.empty()) return {0U, 0U};
    if (auto it = map_.find(s); it != map_.end()) {
      return it->second;
    }
    const std::uint32_t off = static_cast<std::uint32_t>(blob_.size());
    const std::uint32_t len = static_cast<std::uint32_t>(s.size());
    blob_.append(s);
    map_.emplace(s, std::pair{off, len});
    return {off, len};
  }

  [[nodiscard]] const std::string& blob() const noexcept { return blob_; }

 private:
  std::string blob_;
  // Interned views refer to the immutable index for the duration of serialize().
  std::unordered_map<std::string_view, std::pair<std::uint32_t, std::uint32_t>> map_;
};

export struct ArchiveIndex {
  std::uint64_t dead_bytes = 0;
  std::vector<GroupRecord> groups;
  std::vector<PageRecord> pages;
  std::vector<ArchiveEntry> entries;
  // Opaque TLVs may reference string-pool offsets, which change on serialization.
  bool has_unknown_metadata = false;

  [[nodiscard]] std::vector<std::byte> serialize() const {
    StringPool pool;
    struct GroupRefs { std::uint32_t off, len; };
    struct EntryRefs {
      std::uint32_t path_off, path_len;
      std::uint32_t link_off, link_len;
      std::uint32_t uname_off, uname_len;
      std::uint32_t gname_off, gname_len;
      std::vector<std::pair<std::uint32_t, std::uint32_t>> xattr_keys;
    };

    std::vector<GroupRefs> grefs;
    grefs.reserve(groups.size());
    for (const auto& g : groups) {
      auto [off, len] = pool.intern(g.name);
      grefs.push_back({off, len});
    }

    std::vector<EntryRefs> erefs;
    erefs.reserve(entries.size());
    for (const auto& e : entries) {
      EntryRefs r{};
      std::tie(r.path_off, r.path_len) = pool.intern(e.path);
      std::tie(r.link_off, r.link_len) = pool.intern(e.link_target);
      if (e.platform_meta.has_posix) {
        std::tie(r.uname_off, r.uname_len) = pool.intern(e.platform_meta.uname);
        std::tie(r.gname_off, r.gname_len) = pool.intern(e.platform_meta.gname);
      }
      r.xattr_keys.reserve(e.platform_meta.xattrs.size());
      for (const auto& [k, _] : e.platform_meta.xattrs) {
        r.xattr_keys.push_back(pool.intern(k));
      }
      erefs.push_back(std::move(r));
    }

    BinaryWriter w;
    w.reserve(pool.blob().size() + groups.size() * 24 + pages.size() * 80 + entries.size() * 144 + 64);

    w.write_u64(dead_bytes);
    w.write_u64(pool.blob().size());
    w.write_string_raw(pool.blob());

    w.write_u32(static_cast<std::uint32_t>(groups.size()));
    for (std::size_t i = 0; i < groups.size(); ++i) {
      const auto& g = groups[i];
      w.write_u32(g.group_id);
      w.write_u8(static_cast<std::uint8_t>(g.category));
      w.write_u8(static_cast<std::uint8_t>(g.default_codec));
      w.write_i16(g.codec_level);
      w.write_u32(g.target_page_size);
      w.write_u32(grefs[i].off);
      w.write_u32(grefs[i].len);
    }

    w.write_u32(static_cast<std::uint32_t>(pages.size()));
    for (const auto& p : pages) {
      w.write_u32(p.page_id);
      w.write_u32(p.group_id);
      w.write_u64(p.file_offset);
      w.write_u64(p.stored_size);
      w.write_u64(p.raw_size);
      w.write_u8(static_cast<std::uint8_t>(p.codec));
      w.write_u8(p.flags);
      w.write_bytes(p.nonce);
      w.write_bytes(p.raw_sha256);
    }

    w.write_u32(static_cast<std::uint32_t>(entries.size()));
    for (std::size_t i = 0; i < entries.size(); ++i) {
      const auto& e = entries[i];
      const auto& r = erefs[i];
      w.write_u32(r.path_off);
      w.write_u32(r.path_len);
      w.write_u8(static_cast<std::uint8_t>(e.kind));
      w.write_u32(r.link_off);
      w.write_u32(r.link_len);
      w.write_u64(e.raw_size);
      w.write_i64(e.mtime_ns);
      w.write_i64(e.btime_ns);
      w.write_bytes(e.content_sha256);

      w.write_u32(static_cast<std::uint32_t>(e.extents.size()));
      for (const auto& ex : e.extents) {
        w.write_u32(ex.page_id);
        w.write_u64(ex.offset_in_page);
        w.write_u64(ex.length);
      }

      std::uint16_t tlv_count = 0;
      if (e.platform_meta.has_posix) ++tlv_count;
      if (e.platform_meta.has_bsd_flags) ++tlv_count;
      if (e.platform_meta.has_win_attrs) ++tlv_count;
      if (!e.platform_meta.xattrs.empty()) ++tlv_count;
      if (e.page_digest) ++tlv_count;
      w.write_u16(tlv_count);

      if (e.page_digest) {
        w.write_u16(static_cast<std::uint16_t>(TlvTag::PageDigest));
        w.write_u32(0);
      }
      if (e.platform_meta.has_posix) {
        w.write_u16(static_cast<std::uint16_t>(TlvTag::PosixMeta));
        w.write_u32(28);
        w.write_u32(e.platform_meta.posix_mode);
        w.write_u32(e.platform_meta.uid);
        w.write_u32(e.platform_meta.gid);
        w.write_u32(r.uname_off);
        w.write_u32(r.uname_len);
        w.write_u32(r.gname_off);
        w.write_u32(r.gname_len);
      }
      if (e.platform_meta.has_bsd_flags) {
        w.write_u16(static_cast<std::uint16_t>(TlvTag::BsdFlags));
        w.write_u32(4);
        w.write_u32(e.platform_meta.bsd_flags);
      }
      if (e.platform_meta.has_win_attrs) {
        w.write_u16(static_cast<std::uint16_t>(TlvTag::WinAttrs));
        w.write_u32(4);
        w.write_u32(e.platform_meta.win_attrs);
      }
      if (!e.platform_meta.xattrs.empty()) {
        BinaryWriter xw;
        xw.write_u32(static_cast<std::uint32_t>(e.platform_meta.xattrs.size()));
        for (std::size_t xi = 0; xi < e.platform_meta.xattrs.size(); ++xi) {
          xw.write_u32(r.xattr_keys[xi].first);
          xw.write_u32(r.xattr_keys[xi].second);
          xw.write_len_prefixed_u32(e.platform_meta.xattrs[xi].second);
        }
        w.write_u16(static_cast<std::uint16_t>(TlvTag::Xattrs));
        w.write_len_prefixed_u32(xw.data());
      }
    }

    return w.take();
  }

  [[nodiscard]] static Result<ArchiveIndex> deserialize(std::span<const std::byte> data) {
    BinaryReader r(data);
    ArchiveIndex idx;

    auto dead = r.read_u64();
    auto strtab_len = r.read_u64();
    if (!dead || !strtab_len) return fail(ErrorCode::FormatError, "Truncated index header");
    idx.dead_bytes = *dead;

    auto strtab_bytes = r.read_bytes(static_cast<std::size_t>(*strtab_len));
    if (!strtab_bytes) return std::unexpected(strtab_bytes.error());

    auto read_str = [&](std::uint32_t off, std::uint32_t len) -> Result<std::string> {
      if (static_cast<std::uint64_t>(off) + len > strtab_bytes->size()) {
        return fail(ErrorCode::FormatError, "String table slice out of bounds");
      }
      const char* p = reinterpret_cast<const char*>(strtab_bytes->data() + off);
      return std::string(p, len);
    };

    auto gcount = r.read_u32();
    if (!gcount) return std::unexpected(gcount.error());
    if (*gcount > r.remaining() / 20) return fail(ErrorCode::FormatError, "Invalid group count");
    idx.groups.reserve(*gcount);
    for (std::uint32_t i = 0; i < *gcount; ++i) {
      auto gid = r.read_u32();
      auto cat = r.read_u8();
      auto cod = r.read_u8();
      auto lvl = r.read_i16();
      auto psz = r.read_u32();
      auto noff = r.read_u32();
      auto nlen = r.read_u32();
      if (!gid || !cat || !cod || !lvl || !psz || !noff || !nlen) {
        return fail(ErrorCode::FormatError, "Truncated group record");
      }
      auto gname = read_str(*noff, *nlen);
      if (!gname) return std::unexpected(gname.error());
      idx.groups.push_back(GroupRecord{
          .group_id = *gid,
          .category = static_cast<GroupCategory>(*cat),
          .default_codec = static_cast<CodecId>(*cod),
          .codec_level = *lvl,
          .target_page_size = *psz,
          .name = std::move(*gname),
      });
    }

    auto pcount = r.read_u32();
    if (!pcount) return std::unexpected(pcount.error());
    if (*pcount > r.remaining() / 78) return fail(ErrorCode::FormatError, "Invalid page count");
    idx.pages.reserve(*pcount);
    for (std::uint32_t i = 0; i < *pcount; ++i) {
      auto pid = r.read_u32();
      auto gid = r.read_u32();
      auto foff = r.read_u64();
      auto ssz = r.read_u64();
      auto rsz = r.read_u64();
      auto cod = r.read_u8();
      auto flg = r.read_u8();
      auto nonce = r.read_bytes(12);
      auto rsha = r.read_bytes(32);
      if (!pid || !gid || !foff || !ssz || !rsz || !cod || !flg || !nonce || !rsha) {
        return fail(ErrorCode::FormatError, "Truncated page record");
      }
      PageRecord pr{};
      pr.page_id = *pid;
      pr.group_id = *gid;
      pr.file_offset = *foff;
      pr.stored_size = *ssz;
      pr.raw_size = *rsz;
      pr.codec = static_cast<CodecId>(*cod);
      pr.flags = *flg;
      std::memcpy(pr.nonce.data(), nonce->data(), 12);
      std::memcpy(pr.raw_sha256.data(), rsha->data(), 32);
      idx.pages.push_back(pr);
    }

    auto ecount = r.read_u32();
    if (!ecount) return std::unexpected(ecount.error());
    if (*ecount > r.remaining() / 79) return fail(ErrorCode::FormatError, "Invalid entry count");
    idx.entries.reserve(*ecount);
    for (std::uint32_t i = 0; i < *ecount; ++i) {
      auto poff = r.read_u32();
      auto plen = r.read_u32();
      auto kind = r.read_u8();
      auto loff = r.read_u32();
      auto llen = r.read_u32();
      auto rsz = r.read_u64();
      auto mt = r.read_i64();
      auto bt = r.read_i64();
      auto csha = r.read_bytes(32);
      auto ex_cnt = r.read_u32();
      if (!poff || !plen || !kind || !loff || !llen || !rsz || !mt || !bt || !csha || !ex_cnt) {
        return fail(ErrorCode::FormatError, "Truncated entry record");
      }
      auto path_str = read_str(*poff, *plen);
      auto link_str = read_str(*loff, *llen);
      if (!path_str) return std::unexpected(path_str.error());
      if (!link_str) return std::unexpected(link_str.error());

      ArchiveEntry e{};
      e.path = std::move(*path_str);
      e.kind = static_cast<EntryKind>(*kind);
      e.link_target = std::move(*link_str);
      e.raw_size = *rsz;
      e.mtime_ns = *mt;
      e.btime_ns = *bt;
      std::memcpy(e.content_sha256.data(), csha->data(), 32);
      e.platform_meta.kind = e.kind;
      e.platform_meta.size = e.raw_size;
      e.platform_meta.mtime_ns = e.mtime_ns;
      e.platform_meta.btime_ns = e.btime_ns;
      e.platform_meta.symlink_target = e.link_target;

      if (*ex_cnt > r.remaining() / 20) return fail(ErrorCode::FormatError, "Invalid extent count");
      e.extents.reserve(*ex_cnt);
      for (std::uint32_t ei = 0; ei < *ex_cnt; ++ei) {
        auto pid = r.read_u32();
        auto oip = r.read_u64();
        auto len = r.read_u64();
        if (!pid || !oip || !len) return fail(ErrorCode::FormatError, "Truncated extent record");
        e.extents.push_back(ExtentRecord{*pid, *oip, *len});
      }

      auto tlv_cnt = r.read_u16();
      if (!tlv_cnt) return std::unexpected(tlv_cnt.error());
      for (std::uint16_t ti = 0; ti < *tlv_cnt; ++ti) {
        auto tag = r.read_u16();
        auto vlen = r.read_u32();
        if (!tag || !vlen) return fail(ErrorCode::FormatError, "Truncated TLV header");
        auto vbytes = r.read_bytes(*vlen);
        if (!vbytes) return std::unexpected(vbytes.error());

        BinaryReader tr(*vbytes);
        switch (static_cast<TlvTag>(*tag)) {
          case TlvTag::PageDigest:
            if (*vlen || e.page_digest || e.kind != EntryKind::Regular || e.extents.size() < 2)
              return fail(ErrorCode::FormatError, "Invalid page digest marker");
            e.page_digest = true;
            break;
          case TlvTag::PosixMeta: {
            auto mode = tr.read_u32();
            auto uid = tr.read_u32();
            auto gid = tr.read_u32();
            auto uoff = tr.read_u32();
            auto ulen = tr.read_u32();
            auto goff = tr.read_u32();
            auto glen = tr.read_u32();
            if (!mode || !uid || !gid || !uoff || !ulen || !goff || !glen) {
              return fail(ErrorCode::FormatError, "Invalid PosixMeta TLV");
            }
            auto uname = read_str(*uoff, *ulen);
            auto gname = read_str(*goff, *glen);
            if (!uname) return std::unexpected(uname.error());
            if (!gname) return std::unexpected(gname.error());
            e.platform_meta.has_posix = true;
            e.platform_meta.posix_mode = *mode;
            e.platform_meta.uid = *uid;
            e.platform_meta.gid = *gid;
            e.platform_meta.uname = std::move(*uname);
            e.platform_meta.gname = std::move(*gname);
            break;
          }
          case TlvTag::BsdFlags: {
            auto bf = tr.read_u32();
            if (!bf) return std::unexpected(bf.error());
            e.platform_meta.has_bsd_flags = true;
            e.platform_meta.bsd_flags = *bf;
            break;
          }
          case TlvTag::WinAttrs: {
            auto wa = tr.read_u32();
            if (!wa) return std::unexpected(wa.error());
            e.platform_meta.has_win_attrs = true;
            e.platform_meta.win_attrs = *wa;
            break;
          }
          case TlvTag::Xattrs: {
            auto xc = tr.read_u32();
            if (!xc) return std::unexpected(xc.error());
            if (*xc > tr.remaining() / 12) return fail(ErrorCode::FormatError, "Invalid xattr count");
            e.platform_meta.xattrs.reserve(*xc);
            for (std::uint32_t xi = 0; xi < *xc; ++xi) {
              auto koff = tr.read_u32();
              auto klen = tr.read_u32();
              auto xlen = tr.read_u32();
              if (!koff || !klen || !xlen) return fail(ErrorCode::FormatError, "Invalid Xattrs TLV");
              auto key = read_str(*koff, *klen);
              if (!key) return std::unexpected(key.error());
              auto xval = tr.read_bytes(*xlen);
              if (!xval) return std::unexpected(xval.error());
              e.platform_meta.xattrs.emplace_back(
                  std::move(*key), std::vector<std::byte>(xval->begin(), xval->end()));
            }
            break;
          }
          default:
            idx.has_unknown_metadata = true;
            break;
        }
        if (tr.remaining()) idx.has_unknown_metadata = true;
      }

      idx.entries.push_back(std::move(e));
    }

    if (r.remaining()) idx.has_unknown_metadata = true;
    return idx;
  }
};

}  // namespace nax
