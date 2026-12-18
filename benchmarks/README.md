# CLI benchmark

```sh
python3 benchmarks/run.py build/portable/nax
```

Requires Python 3.9+ and a `tar` with `--zstd` support. Use `--runs 9` to
increase the sample count. CI runs `--quick` on smaller inputs to check
correctness without gating on speed.

Each tool creates an archive, restores it to an empty directory, then
extracts just the lexicographically last file to a second empty directory.
The script checks file names and SHA-256 after each restore outside the
timed section. Input generation uses seed 42. The three cases are 512
generated text files, 32 independent 1 MiB random files and 32 separate
copies of the same 1 MiB random file.

## Local results

Apple Silicon, macOS 27.2, nax 0.1.0 portable, bsdtar 3.5.3 with libarchive
3.7.4 and zstd 1.5.8. Each cell is the median of five runs after one
warmup. Tool order alternates. The filesystem cache is left warm.

| Dataset | Tool | Archive bytes | Create ms | Restore ms | One file ms |
|---|---|---:|---:|---:|---:|
| Text, 7.5 MiB | nax | 2,040,315 | 96.11 | 127.19 | 10.59 |
| | tar --zstd | 2,092,306 | 57.75 | 62.83 | 14.34 |
| Random, 32 MiB | nax | 33,572,606 | 45.53 | 35.52 | 14.37 |
| | tar --zstd | 33,595,019 | 32.66 | 28.57 | 19.32 |
| Duplicates, 32 MiB | nax | 1,065,590 | 34.60 | 28.17 | 6.62 |
| | tar --zstd | 3,495,206 | 18.75 | 19.32 | 13.61 |

On these inputs, tar completed creation and full restores sooner. Nax
was faster for the selected file and used less space for duplicate files.
Times include process startup and each CLI's default compression settings.
Nax also reopens and verifies new archives and reads back restored data.
The benchmark measures that work and does not add a verification pass to tar.
