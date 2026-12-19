# CLI benchmark

```sh
python3 benchmarks/run.py build/portable/nax --runs 9
```

Requires Python 3.9+ and a `tar` with `--zstd` support. Use `--baseline
/path/to/older/nax` to include an earlier build. CI runs `--quick` on smaller inputs to check
correctness without gating on speed.

Each tool creates an archive, restores it to an empty directory, then
extracts just the lexicographically last file to a second empty directory.
The script checks file names and SHA-256 after each restore outside the
timed section. Input generation uses seed 42. The three cases are 512
generated text files, 32 independent 1 MiB random files and 32 separate
copies of the same 1 MiB random file.

## Local results

Apple Silicon, macOS 27.2, portable builds, bsdtar 3.5.3 with libarchive
3.7.4. Median of nine runs after one warmup, rotating tool order with warm
filesystem caches. Baseline is `945d995`. The extra source sample used
172 files from Homebrew LLVM 21's `include/llvm/IR` in place of generated data.

| Dataset | Tool | Archive bytes | Create ms | Restore ms | One file ms |
|---|---|---:|---:|---:|---:|
| Text, 7.5 MiB | baseline | 2,040,328 | 85.62 | 111.88 | 9.52 |
| | nax | 1,816,037 | 40.06 | 86.91 | 5.74 |
| | tar --zstd | 2,093,406 | 55.43 | 60.28 | 13.83 |
| Random, 32 MiB | baseline | 33,572,606 | 42.30 | 32.03 | 13.17 |
| | nax | 33,572,863 | 27.98 | 13.91 | 7.13 |
| | tar --zstd | 33,595,128 | 40.51 | 27.18 | 19.09 |
| Duplicates, 32 MiB | baseline | 1,065,590 | 31.64 | 27.45 | 6.18 |
| | nax | 1,065,591 | 20.79 | 14.37 | 6.01 |
| | tar --zstd | 3,495,292 | 20.25 | 19.49 | 12.60 |
| LLVM IR, 9.1 MiB | baseline | 1,077,788 | 49.93 | 45.97 | 7.88 |
| | nax | 1,118,298 | 26.94 | 32.45 | 5.65 |
| | tar --zstd | 1,312,839 | 30.42 | 27.65 | 12.32 |

At Zstd level 9, 512 KiB text pages cut creation time on both text inputs.
The generated archive shrank 11%, while the LLVM archive grew 3.8%.
Use `--page-size 4M` to try a larger compression window on related source files.

Times include startup and default settings. Nax reopens and verifies new
archives and reads back restored files. Tar runs without an extra verification pass.
