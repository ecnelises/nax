# NAX Binary Archive Format Specification (v1.0 and v1.1)

All multi-byte integers are encoded in **little-endian** byte order. All paths and text metadata are **UTF-8**.

---

## 1. Overall File Layout

Readers locate the index from the fixed-size footer. Looking up a file
currently requires decoding the index. Only its referenced pages need
to be decompressed for a single-file read.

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
| `6` | `2` | `version_minor` | `0` or `1` |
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
- `passwd` rewraps the 32-byte master key in the header. Staging may still require copying the archive on filesystems without cloning.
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
     - `Tag 5 (PageDigest)`, v1.1 only. A zero-length marker changing the interpretation of `content_sha256` as described below.
     - Unknown TLV tags are length-delimited. See the update rules below.

### File digests and page reuse

An unmarked regular entry stores SHA-256 of its complete byte stream, including
the empty stream. A marked entry must be regular, have exactly one marker and
contain at least two extents. Each extent covers a nonempty page in full, with
offset zero. The entry stores SHA-256 of the following byte sequence.

```text
ASCII("NAX1-PAGES") || u64(file_size) ||
    (u64(page.raw_size) || page.raw_sha256[32]) for each extent in logical order
```

There is no terminating NUL. The sizes are little-endian and digests are raw
bytes. Repeated page references contribute once per occurrence. The reader
checks the ordered digest against the index, then checks decoded data against
each referenced page digest during verification or extraction. Restore
readback compares the actual bytes at each logical offset with the same
page digest. Changing the page boundaries can change the file digest.
Moving a page during compaction leaves it unchanged.

Group codec and level are defaults. Always decode using the page's actual
codec. A Store group can contain Zstd pages when interior data compresses
well. Deduplication may reuse a whole page from another group. Use that
page's original group ID, page ID and codec for AEAD.

## 6. Compatibility

The archive format version is independent of the CLI version. This reader
accepts v1.0 and v1.1. New archives start at v1.0. Writing a marked entry
during creation or append raises the minor version to 1. Older readers
reject these archives. Unmarked and marked entries can coexist in v1.1.
A newer minor or major version, nonzero reserved header bytes,
unknown header or page flags, and unrecognized group categories or codecs
are unsupported.

Unknown entry TLVs can be skipped for reading. An index with unknown TLVs,
extra bytes in a known TLV or trailing index data cannot be rewritten by
`append`, `rm` or `compact`. Copying opaque bytes into a rebuilt index could
invalidate offsets into the string pool.

Group IDs are contiguous from zero. Multiple groups may have the same
category but different compression levels or page sizes. Page IDs can
have gaps after compaction. Use the extent's page ID to locate a record.

For unencrypted archives, ignore the KDF and key-wrapping fields. Earlier
writers can populate them with default values. For encrypted archives use
the recorded algorithm. Scrypt uses N=32768, r=8, p=1. A writer without
Argon2id may select Scrypt when wrapping a key. A reader cannot substitute
one for the other.

See `tests/compatibility.py` in the source tree for independent Store
fixtures built from these tables and [the build guide](BUILD.md) for
cross-version checks.
