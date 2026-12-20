# AGENTS.md — Developer & Agent Guide for `nax`

## Project Overview

`nax` is a modern `tar` replacement written in **C++23** using **Modern CMake (`FILE_SET CXX_MODULES`)**.

### Strict Architectural Rules
1. **100% C++23 Named Modules — Zero Internal Headers**:
   - Do **not** create `.h` or `.hpp` files inside `src/` or `tests/`.
   - All project interfaces live in `.cppm` module interface units (`export module nax.<name>;`).
   - Standard library and third-party C library includes (`<openssl/...>`, `<archive.h>`, `<zstd.h>`, `<sys/...>`, `<windows.h>`) must stay strictly inside each `.cppm`'s **Global Module Fragment** (`module; ... export module nax.xxx;`).
   - Do not enable `CMAKE_EXPERIMENTAL_CXX_IMPORT_STD` (its UUID changes across CMake releases and breaks portability).
2. **Paired `clang++` and `clang-scan-deps` on macOS**:
   - AppleClang does not ship `clang-scan-deps`, and mismatched `clang-scan-deps` versions (e.g. an LLVM 22 binary on `PATH` paired with LLVM 21 `clang++`) will fail CMake module scanning.
   - Always use the paired Homebrew LLVM 21 toolchain via `CMakePresets.json` (`cmake --preset default` / `debug` / `release`).
3. **Self-Contained Core**:
   - Only depend on **OpenSSL**, **zstd**, **libarchive**, and OS system APIs. Do not add CLI parsing, JSON, or compression wrapper dependencies.

## Module Dependency DAG

Dependencies must remain strictly acyclic. The modules below appear in dependency order.

```text
nax.core     nax.cpu        nax.completion
nax.platform nax.crypto     nax.codec
nax.source   nax.format     nax.ui
nax.classifier
nax.archive
nax.query    nax.legacy
nax.cli
src/main.cpp
```

| Module | File | Responsibility |
| --- | --- | --- |
| `nax.core` | [src/core.cppm](src/core.cppm) | `Error`, `Result<T>` (`std::expected`), `Sha256Digest`, `BinaryWriter`/`BinaryReader`, formatting helpers |
| `nax.cpu` | [src/cpu.cppm](src/cpu.cppm) | Text sampling, literal search and newline counting |
| `nax.completion` | [src/completion.cppm.in](src/completion.cppm.in) | Shell completion scripts embedded at configure time |
| `nax.platform` | [src/platform.cppm](src/platform.cppm) | Positional `RandomAccessFile` (`pread`/`pwrite`/`OVERLAPPED`), `clone_file_cow` (`clonefile`/`FICLONE`), POSIX/macOS `xattr`/Windows metadata, TTY & password prompt |
| `nax.source` | [src/source.cppm](src/source.cppm) | Positional reads from local files or HTTP(S) ranges pinned to one ETag |
| `nax.crypto` | [src/crypto.cppm](src/crypto.cppm) | OpenSSL 3 SHA-256, CSPRNG, Argon2id/Scrypt KDF, AES-256-GCM AEAD, key wrapping, AAD builders |
| `nax.codec` | [src/codec.cppm](src/codec.cppm) | Zstd & Store page compression/decompression with auto-downgrade when compressed >= raw |
| `nax.format` | [src/format.cppm](src/format.cppm) | `NAX\x01` 160B header, `XAN\x01` 64B footer, `.strtab`, v1.0 and v1.1 index serialization including PageDigest |
| `nax.classifier` | [src/classifier.cppm](src/classifier.cppm) | Magic + Shannon entropy classifier, natural path normalization, `.gitignore` globbing, traversal/symlink guards |
| `nax.ui` | [src/ui.cppm](src/ui.cppm) | TTY-aware ANSI styling and Ninja-style throttled progress bar |
| `nax.archive` | [src/archive.cppm](src/archive.cppm) | File probing, checked member reads, bounded thread pool, dedup, parallel create/extract/verify, CoW transactional `append`/`rm`/`compact`/`passwd` |
| `nax.query` | [src/query.cppm](src/query.cppm) | Project entry point selection for `peek` and cross-page literal search for `grep` |
| `nax.legacy` | [src/legacy.cppm](src/legacy.cppm) | Read-only `libarchive` listing & 2-pass anti-tar-bomb safe extraction for `.tar.*`/`.zip`/`.7z` |
| `nax.cli` | [src/cli.cppm](src/cli.cppm) | CLI argument parsing, tree/long/JSON/info rendering, subcommand dispatch |

## Build & Verification Commands

```sh
cmake --preset default
cmake --build --preset default
ctest --test-dir build/default --output-on-failure
```

Verify no `.h`/`.hpp` files were introduced:
```sh
find src tests -name '*.h' -o -name '*.hpp'
```

## Documentation Discipline

- Keep [docs/FORMAT.md](docs/FORMAT.md) synchronized with any binary schema or TLV change in `src/format.cppm`.
- Update [docs/ROADMAP.md](docs/ROADMAP.md) when completing backlog features or adding new milestones.
- Add unit/integration tests in [tests/nax_tests.cpp](tests/nax_tests.cpp) for every new feature or bugfix.
