"""Time complete CLI operations on deterministic inputs. Python 3.9+."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import platform
import random
import shutil
from statistics import median
import subprocess
import tempfile
from time import monotonic, perf_counter_ns, sleep


def generate(root, case, quick):
    root.mkdir()
    rng = random.Random(42)
    count = 16 if quick else 512
    if case in ("small", "tiny"):
        for i in range(128 if quick else (4096 if case == "tiny" else 100_000)):
            folder = root / f"{i // 1000:03d}"
            if i % 1000 == 0:
                folder.mkdir()
            (folder / f"{i:06d}.txt").write_bytes(f"{i:06d} ".encode() + b"sample data " * 16)
    elif case == "sparse":
        with (root / "disk.img").open("wb") as out:
            for i in range(2 if quick else 16):
                out.seek(i * 8 * 1024**2)
                out.write(rng.randbytes(8192))
            out.truncate(out.tell() + 3 * 1024**2)
    elif case == "records":
        # High byte entropy, but variable-length runs of repeated records.
        # Change both lengths independently of the archive page boundaries.
        with (root / "records.bin").open("wb") as out:
            for _ in range(2 if quick else 16):
                record = rng.randbytes(rng.randrange(8 * 1024, 96 * 1024))
                size = rng.randrange(1024**2, 5 * 1024**2)
                out.write((record * (1 + size // len(record)))[:size])
    elif case == "shared":
        # Equal-size files, distinct contents, some shared extents and a short tail.
        base = rng.randbytes((5 if quick else 16) * 1024**2 + 37)
        for i in range(2 if quick else 6):
            with (root / f"{i}.bin").open("wb") as out:
                out.write(base)
                out.seek((i * 1777777) % len(base))
                out.write(rng.randbytes(4096))
    elif case == "mixed":
        for i in range(12 if quick else 120):
            data = rng.randbytes(rng.randrange(1024, 1024**2))
            if i % 3 == 0:
                data = data.hex().encode("ascii")
            elif i % 3 == 1:
                data = (data[:128] + b"hello\n") * (len(data) // 134)
            (root / f"{i:04d}").write_bytes(data)
    elif case == "large":
        with (root / "large.bin").open("wb") as out:
            for _ in range(10 if quick else 1024):
                out.write(rng.randbytes(1024 * 1024))
    elif case == "text":
        for i in range(count):
            lines = (f"{i:04d} row={n:05d} value={rng.getrandbits(32):08x}\n" for n in range(512))
            (root / f"{i:04d}").write_text("".join(lines), encoding="ascii")
    else:
        block = rng.randbytes(1024 * 1024)
        for i in range(2 if quick else 32):
            if i and case == "random":
                block = rng.randbytes(len(block))
            (root / f"{i:04d}").write_bytes(block)


def file_hash(path):
    digest = sha256()
    with path.open("rb") as file:
        while block := file.read(1024 * 1024):
            digest.update(block)
    return digest.digest()


def hashes(folder):
    return {p.relative_to(folder): file_hash(p)
            for p in sorted(folder.rglob("*")) if p.is_file()}


def timed(work, cmd):
    start = perf_counter_ns()
    subprocess.run(cmd, cwd=work, stdout=subprocess.DEVNULL, check=True)
    return (perf_counter_ns() - start) / 1e6


def measure(work, tool, nax, expected, encrypted=False):
    archive = work / ("data.nax" if tool == "nax" else "data.tar.zst")
    out = work / "out"
    if tool == "nax":
        pack = [nax, "c", "data", "-o", archive, "-q"]
        unpack = [nax, "d", archive, "-C", out, "-q"]
        if encrypted:
            pack += ["--encrypt", "--no-input"]
            unpack += ["--no-input"]
    else:
        pack = ["tar", "--zstd", "-cf", archive, "data"]
        unpack = ["tar", "--zstd", "-xf", archive, "-C", out]
    elapsed = [timed(work, pack)]
    if tool == "nax":
        verify = [nax, "verify", archive, "-q", "--no-input"]
        elapsed.append(timed(work, verify))
    else:
        elapsed.append(None)
    last = max(expected)
    for member in (None, last):
        out.mkdir()
        elapsed.append(timed(work, unpack + ([member] if member else [])))
        if hashes(out) != (expected if member is None else {last: expected[last]}):
            raise RuntimeError(f"{tool}: restore mismatch for {member or 'full archive'}")
        shutil.rmtree(out)
    size = archive.stat().st_size
    archive.unlink()
    return [size, *elapsed]


def load():
    return os.getloadavg()[0] if hasattr(os, "getloadavg") else None


def run_round(work, tools, expected, args, iteration):
    # Repeat the entire rotation if a sample exceeds the ceiling. Never drop
    # only one binary's slow run or retry a failed correctness check.
    names = list(tools)
    start = iteration % len(names)
    deadline = monotonic() + 180
    while True:
        rows = {}
        loads = []
        for name in names[start:] + names[:start]:
            before = load()
            if args.max_load and before > args.max_load:
                break
            tool = "tar" if name == "tar+zstd" else "nax"
            rows[name] = measure(work, tool, tools[name], expected, args.encrypted)
            after = load()
            if args.max_load and after > args.max_load:
                break
            if before is not None:
                loads.extend((before, after))
        else:
            return rows, loads
        if monotonic() >= deadline:
            raise SystemExit("Load ceiling exceeded for 180s. Incomplete rotation discarded.")
        print(f"# load1 above {args.max_load}, waiting to restart rotation", flush=True)
        sleep(5)


def summarize(samples):
    if samples[0] is None:
        return "-"
    mid = median(samples)
    mad = median(abs(x - mid) for x in samples)
    return f"{mid:.2f}±{mad:.2f}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nax", type=Path)
    parser.add_argument("--baseline", type=Path, help="also time an earlier nax binary")
    parser.add_argument("--quick", action="store_true", help="small correctness run, no warmup")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--case", action="append", choices=[
        "text", "random", "duplicates", "tiny", "small", "large", "mixed", "shared", "sparse", "records"])
    parser.add_argument("--source", type=Path, help="copy a regular file or corpus directory for testing")
    parser.add_argument("--max-load", type=float, help="ceiling for the one-minute system load average")
    parser.add_argument("--nax-only", action="store_true", help="skip the tar comparison")
    parser.add_argument("--encrypted", action="store_true", help="test encrypted nax only")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    if args.max_load is not None and (load() is None or not args.max_load > 0):
        parser.error("--max-load requires load averages and a positive limit")
    if args.source and args.case:
        parser.error("choose --source or --case")
    tools = {}
    if args.baseline:
        tools["baseline"] = args.baseline.resolve(strict=True)
    tools["nax"] = args.nax.resolve(strict=True)
    if args.encrypted:
        os.environ["NAX_PASSWORD"] = "benchmark-only"
    elif not args.nax_only:
        tools["tar+zstd"] = "tar"
    print(platform.system(), platform.mac_ver()[0] or platform.release(), platform.machine())
    for tool in tools.values():
        print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
    print(f"# logical CPUs={os.cpu_count()}, times in ms (median±MAD), "
          f"runs={1 if args.quick else args.runs}")
    print("case tool input_B archive_B create_ms verify_ms extract_ms one_file_ms")
    cases = [args.source.name] if args.source else args.case or ("text", "random", "duplicates")
    for case in cases:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            data = work / "data"
            if args.source:
                source = args.source.resolve(strict=True)
                if source.is_dir():
                    if work.resolve().is_relative_to(source) or any(
                        p.is_symlink() or not (p.is_file() or p.is_dir()) for p in source.rglob("*")
                    ):
                        parser.error("use a regular file corpus outside the temporary directory, without links")
                    shutil.copytree(source, data)
                elif source.is_file():
                    data.mkdir()
                    shutil.copyfile(source, data / source.name)
                else:
                    parser.error("expected a file or directory")
            else:
                generate(data, case, args.quick)
            expected = hashes(work)
            if not expected:
                parser.error("no files to measure")
            total = sum((work / path).stat().st_size for path in expected)
            results = {name: [] for name in tools}
            loads = []
            for i in (range(1) if args.quick else range(-1, args.runs)):
                samples, readings = run_round(work, tools, expected, args, i)
                if i >= 0:
                    loads.extend(readings)
                    for name, sample in samples.items():
                        results[name].append(sample)
            if loads:
                print(f"# {case} load1={min(loads):.2f}..{max(loads):.2f}")
            for tool, samples in results.items():
                sizes, *ms = zip(*samples)
                print(case, tool, total, int(median(sizes)), *map(summarize, ms), flush=True)


if __name__ == "__main__":
    # Avoid macOS AppleDouble sidecars in the tar payload.
    os.environ["COPYFILE_DISABLE"] = "1"
    main()
