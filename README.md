# nax

A modern, fast, self-describing archive tool written in **C++23 Named Modules** (`CMake 3.28+`).

`nax` replaces legacy `tar` workflows with an **ELF-inspired Group + Paged Solid Frame + Trailing Index** binary format ([docs/FORMAT.md](docs/FORMAT.md)), multi-threaded Zstd compression, authenticated AES-256-GCM encryption, content deduplication, and copy-on-write (`clonefile` / `FICLONE`) atomic updates—while still supporting read-only listing and extraction of `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.zip`, and `.7z` via `libarchive`.

## Key Features

- **Smart Content-Aware Grouping**: Samples file headers (`4 KiB` magic bytes + Shannon entropy) to route incompressible media/archives into `.store` (`16 KiB`-aligned, zero CPU waste), executables into `.binary` (Zstd-1), source/text into `.text` (solid Zstd-9), and general data into `.data` (Zstd-3). Automatically falls back to `Store` if compression does not shrink a page.
- **Paged Solid Frames + Trailing Index**:
  - Multi-threaded compression, decompression, and verification across pages.
  - $O(1)$ selective file extraction (only decodes pages containing requested files).
  - Non-relocating `append`, `rm`, and `passwd` updates via CoW clone + trailing index rewrite (`compact` reclaims `dead_bytes`).
- **SHA-256 Content Deduplication + CoW Extraction**: Identical regular files share stored extents inside the archive and extract as independent CoW clones on APFS (`clonefile`) / Btrfs & XFS (`FICLONE`).
- **Built-in Authenticated Encryption**: Opt-in `-e / --encrypt` uses **AES-256-GCM** per page and index (with UUID/Group/Page/Codec/Size bound into AAD) and **Argon2id** key wrapping for $O(1)$ password rotation via `nax passwd`.
- **Anti-Tar-Bomb & Traversal Defense**: Multi-root archives extract automatically into a `<stem>/` subdirectory; all paths and symlink targets are validated upfront to block `..` traversal and external symlink escapes.
- **Natural Path Handling & Cross-Platform Metadata**: Automatically anchors single absolute paths to their parent directory and strips the deepest common parent for multiple absolute paths; preserves POSIX permissions, macOS `st_flags` and native `xattr` (no `._*` AppleDouble files), Windows attributes, and `--git-ignore`.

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
nax d project.nax -o ./output
nax d legacy.tar.gz -o ./output

# Transactional append, remove, compact, verify, and O(1) password rotation
nax append project.nax README.md
nax rm project.nax "build/*"
nax compact project.nax
nax verify secret.nax
nax passwd secret.nax
```

See [docs/ROADMAP.md](docs/ROADMAP.md) for current implementation status and future milestones.
