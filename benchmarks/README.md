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

Use `--case small` for 100,000 unique files and `--case large` for one
1 GiB random file. Repeat `--case` to select several datasets.
`--encrypted` compares nax builds with a benchmark-only password and skips tar.
`--quick` reduces these datasets to 128 files and 10 MiB.

## Local results

Apple Silicon, macOS 27.2, portable builds, bsdtar 3.5.3 with libarchive
3.7.4. Median of nine runs (three for 1 GiB) after one warmup, rotating tool
order with warm filesystem caches. Baseline is `d0e36e1`. Times include startup, archive
verification and staged readback in nax. Tar runs with default settings.

| Dataset | Tool | Archive bytes | Create ms | Restore ms | One file ms |
|---|---|---:|---:|---:|---:|
| Text, 7.5 MiB | baseline | 1,816,100 | 42.45 | 102.45 | 6.03 |
|  | nax | 1,816,102 | 24.99 | 81.81 | 6.21 |
|  | tar --zstd | 2,095,331 | 56.71 | 69.89 | 14.15 |
| Random, 32 MiB | baseline | 33,572,863 | 28.11 | 14.36 | 7.74 |
|  | nax | 33,572,863 | 27.52 | 13.54 | 7.77 |
|  | tar --zstd | 33,595,081 | 31.38 | 25.75 | 20.00 |
| Duplicates, 32 MiB | baseline | 1,065,591 | 21.88 | 13.99 | 6.45 |
|  | nax | 1,065,591 | 21.66 | 12.04 | 6.42 |
|  | tar --zstd | 3,495,254 | 20.00 | 17.99 | 13.58 |
| Random, 1 GiB | baseline | 1,073,768,032 | 1169.45 | 554.55 | 544.05 |
|  | nax | 1,073,768,032 | 782.03 | 549.75 | 524.57 |
|  | tar --zstd | 1,073,768,854 | 616.21 | 533.84 | 532.79 |

## RV64 text scanner

Run `python3 benchmarks/rv64.py /path/to/clang++` with QEMU system RISC-V
and either ld.lld or Zig. Use `--source path/to/cpu.cppm` for another revision.
The script builds all variants and checks each against a scalar reference
before measuring. Non-vector runs disable V. Zba, Zbb and Zbs are enabled
only for targets listing them.

Guest instructions per 4 KiB scan, averaged over eight starting alignments.
Three repetitions agreed exactly with Clang 21 -O3 and QEMU 11.0.2.
These counts include call overhead and do not measure hardware throughput.

| Target | ASCII | LF every 30 bytes | Tab every 8 bytes |
|---|---:|---:|---:|
| RV64GC | 6,307 | 20,464 | 59,464 |
| + Zba | 6,311 | 20,468 | 59,468 |
| + Zbb | 6,310 | 8,216 | 13,466 |
| + Zbs | 6,280 | 15,162 | 39,503 |
| + Zba, Zbb, Zbs | 6,278 | 8,184 | 13,434 |
