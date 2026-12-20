# nax

A command-line archiver for macOS and Linux. NAX archives store a file
index at the end, so reading one file only requires the index and the
pages containing that file. Identical files and repeated whole pages can share data.
Version 0.2 reads NAX 1.0 and [1.1](docs/FORMAT.md). Creating or appending
a file over 2 MiB that spans pages writes 1.1, which nax 0.1 cannot read.

```sh
nax c README.md src docs -o project
nax l project.nax
nax t project.nax
nax d project.nax -C restored --no-clobber
```

Use `-e` to encrypt a new archive. The commands `l` and `d` also read tar,
zip and other formats supported by libarchive.

## Read without extracting

```sh
nax probe project.nax --json
nax peek project.nax --budget 4K
nax grep project.nax 'TODO' src/ --json
nax peek project.nax src/main.cpp --limit 1024
nax cat project.nax src/main.cpp
```

Pass a match's path and byte offset to `peek --offset N`. For
[remote reads](docs/CLI.md#remote-nax), use a direct HTTP(S) URL with
byte ranges and a strong ETag. Run `nax help grep --json` for options
and limits.

## Build

Build on Apple Silicon with a recent Xcode SDK and Homebrew.
The standalone binary targets macOS 13.3 and later. The first build
downloads and verifies the library sources.

```sh
brew install cmake ninja llvm@21
cmake --preset portable
cmake --build --preset portable
ctest --preset portable --output-on-failure
```

Copy `build/portable/nax` onto your PATH. To install the manual and shell
completions too, run `cmake --install build/portable --prefix "$HOME/.local"`.

## Before restoring

Extraction can replace files. Use an empty directory or `--no-clobber`.
Verification detects corruption but cannot repair it. Keep an independent
copy of important data.

[Build and packaging](docs/BUILD.md) · [CLI and automation](docs/CLI.md) ·
[Format](docs/FORMAT.md) · [Benchmarks](benchmarks/README.md)

[BSD-3-Clause](LICENSE)
