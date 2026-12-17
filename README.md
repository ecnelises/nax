# nax

A modern, fast, self-describing archive tool written in **C++23 Named Modules** (`CMake 3.28+`).

`nax` replaces legacy `tar` workflows with an **ELF-inspired Group + Paged Solid Frame + Trailing Index** binary format ([docs/FORMAT.md](docs/FORMAT.md)), multi-threaded Zstd compression, authenticated AES-256-GCM encryption, content deduplication, and copy-on-write (`clonefile` / `FICLONE`) atomic updates—while still supporting read-only listing and extraction of `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.zip`, and `.7z` via `libarchive`.

## Key Features

- **Smart Content-Aware Grouping**: Samples file headers (`4 KiB` magic bytes + Shannon entropy) to route incompressible media/archives into `.store` (`16 KiB`-aligned when unencrypted), executables into `.binary` (Zstd-3), source/text into `.text` (solid Zstd-9), and general data into `.data` (Zstd-3). Automatically falls back to `Store` if compression does not shrink a page.
- **Paged Solid Frames + Trailing Index**:
  - Multi-threaded compression, decompression, and verification across pages.
  - Selective extraction scans the index and decodes only pages needed by the selected files.
  - `append` and `rm` reuse existing pages and rewrite the index. `compact` reclaims orphaned pages while preserving authenticated page IDs.
- **SHA-256 Content Deduplication + CoW Extraction**: For multi-page files, creation and append hash data as pages are submitted. A preliminary hash pass is needed only when deduplication is enabled and a previously indexed file has the same size. Identical regular files share stored extents inside the archive and extract as independent CoW clones on APFS (`clonefile`) / Btrfs & XFS (`FICLONE`).
- **Built-in Authenticated Encryption**: Opt-in `-e / --encrypt` uses **AES-256-GCM** per page and index (with UUID/Group/Page/Codec/Size bound into AAD) and **Argon2id** key wrapping for password rotation without re-encrypting data pages via `nax passwd`.
- **Anti-Tar-Bomb & Traversal Defense**: Multi-root archives extract automatically into a `<stem>/` subdirectory; all paths and symlink targets are validated upfront to block `..` traversal and external symlink escapes.
- **Natural Path Handling & Cross-Platform Metadata**: Automatically anchors single absolute paths to their parent directory and strips the deepest common parent for multiple absolute paths; preserves POSIX permissions, macOS `st_flags` and native `xattr` (no `._*` AppleDouble files), Windows attributes, and `--git-ignore`.

## Integrity and recovery

- Before publishing a new or updated `.nax`, `c`, `append`, `rm` and `compact` reopen the staged archive, decode its pages and check each regular file's SHA-256 in logical byte order. This adds a full verification pass even for small updates. Encrypted archives require the password for these updates even with a plaintext index.
- `verify` runs these checks on an existing archive. It detects damage but cannot repair it. `passwd` reopens the new header with the new password and checks the master key. Run `verify` separately to check the payload.
- Native extraction reads back all selected regular files and creates links in a temporary directory before replacing existing files. Selected hard links remain linked even when the original name is excluded. Allow space for the restored data. Installation uses per-file renames, so a later filesystem or metadata error can leave a partially updated directory. Extract into an empty directory for a restore drill. Legacy extraction uses a separate libarchive path.
- Archive stable inputs. Concurrent edits are not a consistent snapshot. Keep an independent copy of irreplaceable data and periodically compare restored files with the originals. Use the same absolute-path policy when creating and restoring archives. Only use `-P` with trusted input.

## Build Requirements

- C++23 compiler with Named Modules support:
  - **macOS**: Homebrew `llvm@21` (`clang++` + paired `clang-scan-deps`)
  - **Linux**: Clang 18+ or GCC 14+
  - **Windows**: MSVC 19.38+ (Visual Studio 2022 17.8+) or LLVM Clang
- **CMake 3.28+** and **Ninja**
- **OpenSSL 3.2+**, **zstd**, **libarchive**

### Build & Test (macOS with Homebrew)

```sh
cmake --preset default
cmake --build --preset default
ctest --test-dir build/default --output-on-failure
```

### Build (Linux / Windows)

```sh
cmake --preset linux-clang   # or windows-msvc
cmake --build --preset linux-clang
ctest --test-dir build/linux-clang --output-on-failure
```

## CLI Quick Reference

```sh
# Use the local executable after the default build
export PATH="$PWD/build/default:$PATH"

# Create a smart-grouped .nax archive (natural path normalization, respect .gitignore)
nax c project.nax /abs/path/to/myproj --git-ignore

# Create an encrypted archive (AES-256-GCM + Argon2id)
nax c secret.nax ./docs ./src -e

# Inspect archive structure, groups, deduplication, and fragmentation
nax info project.nax

# List contents (compact, --long/-v, --tree, --json)
nax list project.nax --tree
nax list legacy.tar.bz2 --long

# Extract .nax or legacy (.tar.gz, .tar.bz2, .tar.xz, .zip, .7z) archives
nax verify project.nax
nax d project.nax -o ./output
nax d project.nax myproj/README.md -o ./selected
nax d legacy.tar.gz -o ./output

# Update the archive and rotate an encrypted archive password
nax append project.nax README.md
nax rm project.nax "myproj/build/*"
nax compact project.nax
nax verify secret.nax
nax passwd secret.nax
```

See [docs/ROADMAP.md](docs/ROADMAP.md) for current implementation status and future milestones.
