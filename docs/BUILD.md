# Building nax

Use CMake 3.28+, Ninja, OpenSSL 3.2+ (libssl and libcrypto), libarchive
and zstd. Python 3.9+ enables format and HTTP range tests. The latter
skips when loopback sockets are forbidden and exercises TLS when the
openssl command is available. Install mandoc for manual page checks.
On Apple Silicon, use Homebrew LLVM 21 with its matching clang-scan-deps.

## macOS development build

```sh
cmake --preset default
cmake --build --preset default
ctest --test-dir build/default --output-on-failure
```

## Linux

```sh
cmake --preset linux-clang
cmake --build --preset linux-clang
ctest --test-dir build/linux-clang --output-on-failure
```

## Platform backends

Use the `windows-msvc` preset from a Visual Studio developer shell with
the dependencies on CMake's search path. On BSD use Ninja and a matching
Clang and clang-scan-deps pair, as on Linux.

- x86-64 uses SSE2. GCC and Clang in GNU mode can dispatch to AVX2 or
  AVX-512BW at runtime. AArch64 uses NEON.
- RV64 on Unix defaults to aligned word scans. For known targets, set
  `CXXFLAGS=-march=rv64gc_zba_zbb_zbs` when configuring a fresh build.
  Zbb uses `orc.b` with compiler support for `riscv_bitmanip.h`. Zbs
  accelerates scalar whitespace tests. The compiler selects Zba instructions.
  `-march=rv64gcv` selects the vector path. These choices are compile-time,
  so keep generic packages on RV64GC.
- `nax.cpu` contains the byte scanner. Extend `nax.platform` for file
  mappings, access hints, staging handles and directory enumeration.
  Mapping failures fall back to positional reads.

Default verification maps pending archives of at least 1 MiB and
staged output files of at least 8 MiB. Set `NAX_MMAP=0` to disable mapping or `NAX_MMAP=1` to
also map existing archives for extraction, cat and verification. Use
the latter only on stable local files. Concurrent truncation can fault
a mapped reader. On macOS, `NAX_NOCACHE=1` requests uncached reads of
packing inputs of at least 8 MiB.

## Install and package

After the macOS build, install under a user-owned prefix and read the manual:

```sh
cmake --install build/default --prefix "$HOME/.local"
"$HOME/.local/bin/nax" --version
man -M "$HOME/.local/share/man" 1 nax
```

The install tree contains the CLI, nax(1), Bash/Zsh/Fish completions, README and format notes.
Keep the CMake install directories relative to the prefix.
CTest stages a private install, compares completion scripts and exercises archive updates,
JSON output and selective ZIP extraction. It also lints the manual when mandoc is available.

### Standalone macOS binary

The portable preset targets macOS 13.3 on Apple Silicon. Build it with
a recent Xcode SDK. The preset uses system libc++ and builds OpenSSL,
Zstandard, liblzma, LZ4 and libarchive from pinned sources. The first
build needs internet access. Downloads are cached in `build/macos-sources`
and checked against SHA-256 values in `packaging/macos-deps.sh`.
Use `NAX_JOBS` to adjust the number of dependency build jobs.

```sh
brew install cmake ninja llvm@21
cmake --preset portable
cmake --build --preset portable
ctest --preset portable --output-on-failure
cpack --config build/portable/CPackConfig.cmake -G TGZ
```

Copy `build/portable/nax` directly, or unpack the tarball in
`build/portable/packages/` to get the manual and completions as well.
CTest checks that the executable only links to macOS system libraries.
The default development build still uses Homebrew dylibs. Check the target
architecture and minimum macOS version before distributing the portable build.

### Direct macOS distribution

Local and CI builds use an ad hoc signature with the code-signing identifier
`com.ecnelises.nax`. This is a standalone Mach-O, without an app bundle.
For direct distribution, sign a copy with a Developer ID Application
identity and submit a ZIP of that copy for notarization. These steps are
manual. The last command uploads the ZIP to Apple.

```sh
release=$(mktemp -d)
cp build/portable/nax "$release/nax"
codesign --force --sign "$DEVELOPER_ID_APPLICATION" --identifier com.ecnelises.nax \
  --options runtime --timestamp "$release/nax"
codesign --verify --strict --verbose=2 "$release/nax"
ditto -c -k --keepParent "$release/nax" "$release/nax.zip"
xcrun notarytool submit "$release/nax.zip" --keychain-profile "$NOTARY_PROFILE" --wait
```

Wait for an Accepted result. Distribute that exact signed executable with
the project license and the notices from `build/portable/deps-13.3/licenses/`.
The normal CPack tarball contains the original ad hoc build. Standalone
executables cannot have a notarization ticket stapled to them. Gatekeeper
can retrieve the ticket online.

See Apple's [code signing guide](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac/)
and [notarization workflow](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow).

### Linux packages

Run `./packaging/linux.sh deb` on arm64 or x86_64 with Docker for a
Debian 13 package and a stripped, statically linked Linux executable.
`./packaging/linux.sh riscv64` cross-compiles both on Debian 13 and runs
the RISC-V binaries under QEMU. Find the results in `build/packages/`.
Use `./packaging/linux.sh rpm` for the Fedora 43 CI check.

DEBs and RPMs load OpenSSL, libarchive and zstd dynamically. Native packages
link the GNU runtimes from conda-forge GCC 14.4 statically and check for
a glibc symbol ceiling of 2.34. RISC-V uses Debian's cross toolchain
and checks for a glibc ceiling of 2.38.
The separate single binaries have no ELF interpreter or shared library
dependencies. HTTPS still needs CA certificates and name resolution can
use system NSS services.

For native builds, see `packaging/linux.Dockerfile` for dependencies.
Use `-DNAX_STATIC_GNU_RUNTIME=ON` to link local static runtimes (optional,
glibc requirements may vary). After building with the Linux preset, run
`cpack --config build/linux-clang/CPackConfig.cmake -G DEB` or use `-G RPM`.

## Comparing two versions

The four small-file v1.0 cases run in both directions. Each executable must support
`nax c output.nax tree`, `verify` and `d`. The first also reads independent v1.0
and v1.1 fixtures using `cat`, `list --json`, `verify` and `d`.

```sh
python3 tests/compatibility.py build/portable/nax /path/to/older/nax
```

## Shell completion

`cmake --install build/default --prefix <prefix>` installs the executable and Bash, Zsh and Fish completion files. Alternatively, with `nax` on PATH, load one script in your shell startup file.

```sh
# Bash
eval "$(nax completion bash)"
# Zsh, after compinit
eval "$(nax completion zsh)"
# Fish
nax completion fish | source
```
