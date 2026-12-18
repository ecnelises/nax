# nax

A command-line archiver for macOS and Linux. NAX archives store a file
index at the end, so reading one file only requires the index and the
pages containing that file. Identical files share data within an archive.

```sh
nax c src docs -o project
nax l project.nax
nax cat project.nax src/main.cpp
nax t project.nax
nax d project.nax -C restored --no-clobber
```

Use `-e` when creating an encrypted archive. To preview an update, run
`nax rm project.nax 'docs/*' --dry-run`. The commands `l` and `d` also
read tar, zip and other formats supported by libarchive.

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
