# CLI benchmark

```sh
python3 benchmarks/run.py build/default/nax --baseline build/baseline/nax --nax-only --runs 7 --max-load 12
python3 benchmarks/run.py build/default/nax --case shared --case sparse --case mixed
python3 benchmarks/run.py build/default/nax --source path/to/corpus --nax-only
```

Python 3.9+ and, unless using `--nax-only` or `--encrypted`, tar with
`--zstd` support. Use the same compiler, preset and linked libraries for
both builds. `--encrypted` uses a benchmark-only password. `--quick` runs
one small correctness pass without warmup.

Each rotation creates archives on the same input, runs native verification,
restores to an empty directory and extracts the last file separately. The
harness compares names and whole-file SHA-256 after both restores outside
the timers. Tool order rotates after each round. Times include process
startup, staging and the internal readback checks. Results show median
and median absolute deviation (MAD) after one warmup. The one-minute load
average is sampled before and after each tool. `--max-load` discards an
entire rotation above the ceiling, retries after five seconds and gives up
after three minutes. This measure includes the benchmark itself and can
miss short bursts of competing work.

The default cases use seed 42 and contain 512 text files, 32 independent
1 MiB random files or 32 identical copies. Other cases include `tiny`
(4,096 files), `small` (100,000 files), `large` (1 GiB), `mixed` (hex,
repeated records and random bytes), `records` (runs of high-entropy
records of different lengths), `shared` (six copies with distinct
local edits) and `sparse` (random islands in a mostly empty disk image).
Repeat `--case` or use `--source` with one regular file or a directory of
regular files. The harness copies the source into a temporary directory.

## Local comparison with f8d5eac

Apple Silicon, 16 logical CPUs, macOS 27.2, LLVM 21, default Release
preset, warm filesystem caches. Alternating baseline → candidate medians
in milliseconds, load 5.09–9.08 with a ceiling of 12. Both binaries report
CLI version 0.1.0. Archives from the candidate can use format 1.1.

| Input | Runs | Create | Verify | Restore | One file | Archive bytes |
|---|---:|---:|---:|---:|---:|---:|
| Text, 7.5 MiB | 7 | 31.45 → 24.98 | 12.25 → 11.90 | 82.25 → 36.83 | 11.85 → 11.46 | 1,816,052 → 1,716,971 |
| Random, 32 MiB | 7 | 33.55 → 24.87 | 14.37 → 14.20 | 18.96 → 16.00 | 13.80 → 12.80 | 33,572,861 → 33,573,182 |
| Duplicate, 32 MiB | 7 | 27.78 → 15.82 | 11.25 → 11.08 | 17.86 → 17.05 | 12.71 → 12.48 | 1,065,591 → 1,065,594 |
| Mixed, 80 MiB | 7 | 65.52 → 38.16 | 20.16 → 17.87 | 37.39 → 26.15 | 12.72 → 12.95 | 43,779,978 → 43,000,340 |
| Shared, 96 MiB | 7 | 98.94 → 26.14 | 23.79 → 12.65 | 31.07 → 26.08 | 21.20 → 15.94 | 100,779,122 → 29,394,058 |
| Sparse, 123 MiB | 7 | 110.67 → 21.31 | 55.85 → 13.03 | 74.92 → 37.21 | 75.56 → 43.28 | 129,000,471 → 134,543 |
| Tiny, 4,096 files | 5 | 98.97 → 79.42 | 12.81 → 12.35 | 566.41 → 139.65 | 13.71 → 12.65 | 197,706 → 198,595 |
| LLVM 21 headers, 32 MiB | 5 | 83.84 → 80.44 | 19.41 → 15.27 | 312.19 → 106.58 | 13.03 → 12.87 | 5,445,205 → 5,445,196 |
| libLLVM.dylib, 130 MiB | 5 | 140.63 → 51.80 | 69.06 → 22.78 | 82.78 → 36.95 | 83.12 → 37.63 | 38,035,616 → 38,368,225 |
| Random, 1 GiB | 3 | 789.77 → 310.90 | 362.07 → 44.45 | 536.55 → 183.86 | 542.79 → 188.44 | 1,073,768,032 → 1,073,777,470 |
| Shared, encrypted | 3 | 186.29 → 100.77 | 107.71 → 90.78 | 108.42 → 107.89 | 101.69 → 99.53 | 100,666,941 → 29,362,623 |

For 1 GiB, create MAD was 51.72 → 3.24 ms and restore MAD was 2.64 → 3.75 ms.
An earlier run before the final input metadata checks, at load 3.80–5.57,
measured 744 → 304 ms for creation and 523 → 183 ms for restore.
Sparse restore varied considerably (MAD 0.94 → 7.47 ms). Small differences
such as encrypted restore were inconsistent between runs.
These results cover new destinations. Existing directories still require
per-item installation. Test cold storage, merges and other CPUs separately.

### Larger directory

The 100,000-file case exceeded the load ceiling on the first attempt.
A separate run at load 5.86–11.70 completed a warmup and two measured
rotations. Creation took 2.06 → 1.59 s, verification 117 → 106 ms, full
restore 15.53 → 3.18 s and single-file extraction 58 → 48 ms. Archive size
was 4,760,702 → 4,783,589 bytes. The short run is evidence that the
directory speedup carries over to this scale. It gives little information
about variance.

### Memory cost

Separate macOS `/usr/bin/time -l` runs at load 9.04–9.77. Values are median
peak memory footprints in MiB over three runs, with default mapping.
Each restored file was compared byte for byte.

| Input | Create | Verify | Restore |
|---|---:|---:|---:|
| libLLVM.dylib | 153.4 → 136.4 | 55.1 → 59.8 | 170.5 → 65.2 |
| Random, 1 GiB | 16.1 → 85.9 | 18.4 → 48.7 | 67.3 → 65.4 |

Parallel reads keep more uncompressed data in flight. Use `-j` to limit
concurrency. The separate maximum resident set statistic includes mapped
pages. It reached 1,043.5 → 1,113.3 MiB during creation of the 1 GiB case.

## What changed the decision

- On libLLVM, 512 KiB pages were fast but grew the archive by about 4%.
  The 2 MiB setting gained most of the throughput at under 1% growth.
  Store throughput was similar across 1, 2 and 4 MiB.
- More directory concurrency cost time. In a separate 4,096-file sweep
  with 256 files per directory, four restore workers took 131 ms and 16
  took 162 ms. Small-file input batches now have both count and byte limits.
  For bulk data the larger pool still helped.
- Repeating a short input can turn a codec benchmark into a deduplication
  test. The independent random, shared and sparse cases measure different
  effects. For isolated compression tests disable deduplication or use
  the block comparison below.

### Codec comparison

`codec_sweep.py` compares installed C libraries on the same independent
blocks, checks every decoded block and excludes filesystem time. There
is no download step. LZ4 and Snappy are optional benchmark libraries.
Pass library paths explicitly if the dynamic loader cannot find them.

```sh
python3 benchmarks/codec_sweep.py --limit-mib 16 --page-kib 1024 --runs 5 \
  --zstd "$(brew --prefix zstd)/lib/libzstd.dylib" \
  --lz4 "$(brew --prefix lz4)/lib/liblz4.dylib" \
  --snappy "$(brew --prefix snappy)/lib/libsnappy.dylib" \
  "$(brew --prefix llvm@21)/include/llvm" "$(brew --prefix llvm@21)/lib/libLLVM.dylib"
```

Single-thread medians on the first 16 MiB of sorted LLVM headers, 1 MiB
blocks, five runs, one warmup. Load was about 6.7. Speeds include the
Python call boundary.

| Codec | Output/input | Encode MiB/s | Decode MiB/s |
|---|---:|---:|---:|
| Zstd -3 | 27.00% | 736 | 2,186 |
| Zstd 1 | 21.04% | 672 | 1,953 |
| Zstd 3 | 19.49% | 513 | 1,863 |
| Zstd 9 | 16.88% | 124 | 2,064 |
| LZ4 | 30.86% | 842 | 4,937 |
| Snappy | 30.51% | 1,037 | 4,123 |

LZ4 and Snappy decoded faster and produced larger blocks. On the generated
text, Zstd 1 compressed to 21.54% versus 23.58% at level 9 and 45.01%
with LZ4. This motivated sampling text pages before choosing a Zstd
level. The default still uses only Store and Zstd. Raw codec speeds do
not predict end-to-end archive throughput.

### Detecting repetition in high-entropy pages

The `records` case uses different random records of 8–96 KiB, each
repeated for 1–5 MiB. A fixed-stride detector missed a 27,001-byte
record. Searching for another copy of a 32-byte sequence in the next
128 KiB also caught unaligned repeats. A match triggers a Zstd 1 trial.
It never decides whether to reuse data.

With the rest of the 1.1 changes held constant, seven alternating rounds
at load 4.83–5.49 took 26.71 → 18.48 ms to pack this synthetic input.
Archive size fell from 44,451,097 to 2,146,266 bytes. Independent 32 MiB
random input took 24.67 → 24.69 ms and produced the same size. Repetition
outside the sample can still be missed.

LLVM header creation had a noisy initial result (86.64 → 146.66 ms,
candidate MAD 63.97 ms). After load fell, nine rounds at 7.57–7.97
measured 79.51 → 79.16 ms for creation and 112.05 → 117.49 ms for
restore. No consistent speedup appeared on this corpus.

### Searching archived logs

Same Apple Silicon Release setup. Compared a development build that
copied one line at a time with a block scan that filters candidate byte
pairs and counts newlines together. Seven alternating runs after warmup,
load 2.96–3.14, warm caches, millisecond median (MAD). The archive held
all three files, created with `--no-dedup`. Each command searched one
path with `--json`, including startup and decoding. Replies matched.

| Input | Literal | Line scan | Block scan |
|---|---|---:|---:|
| 64 MiB alternating short lines | search-marker at EOF | 136.39 (2.26) | 55.98 (1.92) |
| 69 MiB synthetic CI events | search-marker at EOF | 79.42 (1.52) | 66.22 (2.34) |
| 64 MiB single hex line | search-marker at EOF | 51.96 (0.12) | 54.99 (0.06) |
| 69 MiB synthetic CI events | elapsed=failed, absent | 81.75 (0.56) | 64.43 (0.32) |
| 64 MiB single hex line | elapsed=failed, absent | 94.35 (0.12) | 61.44 (0.06) |

The first block implementation used separate substring and newline scans.
It regressed the CI marker case from 88 to 107 ms. The combined scan
helped short lines and frequent false prefixes. A rare first byte on a
single long line still favored the earlier implementation.

## Earlier portable results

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
