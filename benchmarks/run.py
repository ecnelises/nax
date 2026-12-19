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
from time import perf_counter_ns


def generate(root, case, quick):
    root.mkdir()
    rng = random.Random(42)
    count = 16 if quick else 512
    if case == "small":
        for i in range(128 if quick else 100_000):
            folder = root / f"{i // 1000:03d}"
            if i % 1000 == 0:
                folder.mkdir()
            (folder / f"{i:06d}.txt").write_bytes(f"{i:06d} ".encode() + b"sample data " * 16)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nax", type=Path)
    parser.add_argument("--baseline", type=Path, help="also time an earlier nax binary")
    parser.add_argument("--quick", action="store_true", help="small correctness run, no warmup")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--case", action="append", choices=["text", "random", "duplicates", "small", "large"])
    parser.add_argument("--encrypted", action="store_true", help="test encrypted nax only")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    tools = {}
    if args.baseline:
        tools["baseline"] = args.baseline.resolve(strict=True)
    tools["nax"] = args.nax.resolve(strict=True)
    if args.encrypted:
        os.environ["NAX_PASSWORD"] = "benchmark-only"
    else:
        tools["tar+zstd"] = "tar"
    print(platform.system(), platform.mac_ver()[0] or platform.release(), platform.machine())
    for tool in tools.values():
        print(subprocess.check_output([tool, "--version"], text=True).splitlines()[0])
    print("case tool input_B archive_B create_ms extract_ms one_file_ms")
    for case in args.case or ("text", "random", "duplicates"):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            generate(work / "data", case, args.quick)
            expected = hashes(work)
            total = sum((work / path).stat().st_size for path in expected)
            results = {name: [] for name in tools}
            for i in (range(1) if args.quick else range(-1, args.runs)):
                names = list(tools)
                start = i % len(names)
                for name in names[start:] + names[:start]:
                    tool = "tar" if name == "tar+zstd" else "nax"
                    sample = measure(work, tool, tools[name], expected, args.encrypted)
                    if i >= 0:
                        results[name].append(sample)
            for tool, samples in results.items():
                size, *ms = map(median, zip(*samples))
                print(case, tool, total, int(size), *(f"{t:.2f}" for t in ms), flush=True)


if __name__ == "__main__":
    # Avoid macOS AppleDouble sidecars in the tar payload.
    os.environ["COPYFILE_DISABLE"] = "1"
    main()
