# Building nax

Use CMake 3.28+, Ninja, OpenSSL 3.2+, libarchive and zstd. Python 3.9+
enables the v1 compatibility test. Install mandoc for manual page checks.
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

### Debian and Fedora packages from macOS

With Docker running (e.g. OrbStack), run either command from the repository root:

```sh
./packaging/linux.sh deb
./packaging/linux.sh rpm
```

The scripts build for the Docker engine's native architecture in Debian 13 or
Fedora 43. They run CTest, use CPack to generate dependency metadata, install the
package in the disposable container and check a restore before copying the file to
`build/packages/`. The build images remain cached locally.

On a native Linux build host, see the build dependencies in
`packaging/deb.Dockerfile` or `packaging/rpm.Dockerfile`. After building and testing
with the Linux preset, run the matching command:

```sh
cpack --config build/linux-clang/CPackConfig.cmake -G DEB
cpack --config build/linux-clang/CPackConfig.cmake -G RPM
```

Native output goes to `build/linux-clang/packages/` and installs under `/usr`.
Linux packages are unsigned. Both include the BSD-3-Clause license.

## Comparing two versions

Run the same four archive modes in both directions. Each executable must support
`nax c output.nax tree`, `verify` and `d`. The first must also support `cat`.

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
