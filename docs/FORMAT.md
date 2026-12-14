# NAX Binary Archive Format Specification (v1.0)

All multi-byte integers are encoded in **little-endian** byte order. All paths and text metadata are **UTF-8**.

---

## 1. Overall File Layout

`nax` uses an **ELF-inspired Group + Paged Solid Frame + Trailing Index + Fixed Footer** layout designed for:
- Parallel multi-threaded compression/decompression across independent pages
- $O(1)$ random-access extraction of single files (decompressing only the containing page)
- Zero-copy `mmap` / CoW alignment on uncompressed `Store` pages
- Crash-safe, zero-relocation `append`, `rm`, and `passwd` updates via CoW clone + trailing index replacement

```text
+-------------------------------------------------------+ offset 0
| FileHeader (160 bytes)                                |
+-------------------------------------------------------+ offset 160
| Page 0  (aligned to 64B or 16KiB)                     |
| Page 1  (aligned to 64B or 16KiB)                     |
| ...                                                   |
| Page N-1                                              |
+-------------------------------------------------------+ footer.index_offset (64B aligned)
| Trailing Index Frame                                  |
|   (Optional AES-256-GCM ciphertext+tag)               |
|   [u8 index_codec_id][Zstd/Store ArchiveIndex bytes]  |
+-------------------------------------------------------+ EOF - 64
| FileFooter (64 bytes)                                 |
+-------------------------------------------------------+ EOF
```

### Page Alignment Rules
- **Unencrypted `CodecId::Store` pages**: aligned to **`16,384` bytes (16 KiB)** — satisfies macOS Apple Silicon VM page size, 4 KiB filesystem blocks, `mmap`, and Linux Btrfs/XFS `FICLONERANGE` alignment.
- **Compressed or encrypted pages**: aligned to **`64` bytes** (cache-line friendly).

---

## 2. FileHeader (160 bytes, offset `0`)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | `N A X \x01` (`0x4E 0x41 0x58 0x01`) |
| `4` | `2` | `version_major` | `1` |
| `6` | `2` | `version_minor` | `0` |
| `8` | `4` | `flags` | Bit 0: `EncryptedData` (`1`), Bit 1: `EncryptedIndex` (`2`) |
| `12` | `16` | `archive_uuid` | CSPRNG 128-bit archive UUID (bound into all AEAD AADs) |
| `28` | `1` | `kdf_alg` | `0` = None, `1` = Argon2id, `2` = Scrypt |
| `29` | `3` | `reserved0` | Zeroes |
| `32` | `4` | `kdf_mem_kib` | Argon2id memory cost in KiB (default `65536` = 64 MiB) |
| `36` | `4` | `kdf_iterations` | Argon2id iterations (default `3`) |
| `40` | `4` | `kdf_lanes` | Argon2id parallelism lanes (default `4`) |
| `44` | `16` | `kdf_salt` | CSPRNG 16-byte KDF salt |
| `60` | `12` | `wrap_nonce` | 96-bit AES-256-GCM nonce for master-key wrapping |
| `72` | `32` | `wrapped_master_key` | Encrypted 256-bit random data Master Key |
| `104` | `16` | `wrap_tag` | 128-bit GCM authentication tag (AAD = `"NAX1_MK_WRAP"`) |
| `120` | `8` | `created_unix_ns` | Signed 64-bit creation timestamp (ns since Unix epoch) |
| `128` | `16` | `reserved1` | Zeroes |
| `144` | `16` | `header_checksum16` | First 16 bytes of `SHA-256(header[0..144])` |

---

## 3. FileFooter (64 bytes, offset `EOF - 64`)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `8` | `index_offset` | Byte offset of Trailing Index Frame |
| `8` | `8` | `index_stored_size` | Stored byte length of Trailing Index Frame |
| `16` | `8` | `index_raw_size` | Uncompressed `ArchiveIndex` byte length |
| `24` | `12` | `index_nonce` | 96-bit AES-256-GCM nonce (if `EncryptedIndex` is set) |
| `36` | `16` | `index_checksum16` | First 16 bytes of `SHA-256(stored_index_frame)` |
| `52` | `8` | `footer_checksum8` | First 8 bytes of `SHA-256(footer[0..52])` |
| `60` | `4` | `magic` | `X A N \x01` (`0x58 0x41 0x4E 0x01`) |

---

## 4. Authenticated Encryption (AEAD)

- Cipher: **AES-256-GCM** with 96-bit CSPRNG nonces and 128-bit authentication tags appended to ciphertext.
- Envelope key wrapping allows `nax passwd` to rotate passwords in $O(1)$ by re-wrapping the 32-byte `MasterKey` in the 160-byte `FileHeader`.
- **Page AAD (33 bytes)**:
  `archive_uuid[16] || u32 group_id || u32 page_id || u8 actual_codec || u64 raw_size`
- **Index AAD (36 bytes)**:
  `archive_uuid[16] || "INDEX_NAX_V1"[12] || u64 index_raw_size`

---

## 5. Trailing `ArchiveIndex` Schema

Uncompressed `ArchiveIndex` payload:
1. `u64 dead_bytes` — Sum of `stored_size` of orphaned pages left by `append`/`rm` before `compact`.
2. `u64 strtab_size` + `strtab[strtab_size]` — Deduplicated UTF-8 string pool referenced by `(u32 offset, u32 length)`.
3. `u32 group_count` + `GroupRecord[]`:
   - `u32 group_id`, `u8 category` (`0=.store`, `1=.text`, `2=.binary`, `3=.data`, `4=.uniform`), `u8 default_codec` (`0=store`, `1=zstd`), `i16 codec_level`, `u32 target_page_size`, `u32 name_off`, `u32 name_len`.
4. `u32 page_count` + `PageRecord[]`:
   - `u32 page_id`, `u32 group_id`, `u64 file_offset`, `u64 stored_size`, `u64 raw_size`, `u8 actual_codec`, `u8 flags` (`bit 0 = encrypted`), `u8[12] nonce`, `u8[32] raw_sha256`.
5. `u32 entry_count` + `EntryRecord[]`:
   - `u32 path_off`, `u32 path_len`, `u8 kind` (`0=Regular`, `1=Directory`, `2=Symlink`, `3=Hardlink`), `u32 link_off`, `u32 link_len`, `u64 raw_size`, `i64 mtime_ns`, `i64 btime_ns`, `u8[32] content_sha256`
   - `u32 extent_count` + `(u32 page_id, u64 offset_in_page, u64 length)[]`
   - `u16 tlv_count` + `(u16 tag, u32 val_len, u8[val_len])[]`:
     - `Tag 1 (PosixMeta)`: `u32 mode`, `u32 uid`, `u32 gid`, `u32 uname_off`, `u32 uname_len`, `u32 gname_off`, `u32 gname_len`
     - `Tag 2 (BsdFlags)`: `u32 st_flags` (macOS `UF_HIDDEN`, etc.)
     - `Tag 3 (WinAttrs)`: `u32 dwFileAttributes` (`READONLY/HIDDEN/SYSTEM/ARCHIVE`)
     - `Tag 4 (Xattrs)`: `u32 count` + `(u32 key_off, u32 key_len, u32 val_len, u8[val_len])[]`
     - Unknown TLV tags are safely skipped for forward compatibility.
