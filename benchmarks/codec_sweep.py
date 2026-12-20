"""Compare independent blocks with locally installed codec libraries. Python 3.9+."""
import argparse
from contextlib import ExitStack
from ctypes import (CDLL, byref, c_int, c_size_t, c_void_p, create_string_buffer)
from ctypes.util import find_library
from itertools import chain
import os
from pathlib import Path
from statistics import median
from time import perf_counter_ns


def bind(library, name, result, *args):
    fn = getattr(library, name)
    fn.restype, fn.argtypes = result, args
    return fn


def codecs(args, cleanup):
    # Buffers and Zstd contexts are reused. Only one codec runs at a time.
    ptr, size = c_void_p, c_size_t
    z = CDLL(args.zstd)
    cc = bind(z, "ZSTD_createCCtx", ptr)()
    cleanup.callback(bind(z, "ZSTD_freeCCtx", size, ptr), cc)
    dc = bind(z, "ZSTD_createDCtx", ptr)()
    cleanup.callback(bind(z, "ZSTD_freeDCtx", size, ptr), dc)
    if not cc or not dc:
        raise MemoryError("Zstd allocation failed")
    enc = bind(z, "ZSTD_compressCCtx", size, ptr, ptr, size, ptr, size, c_int)
    dec = bind(z, "ZSTD_decompressDCtx", size, ptr, ptr, size, ptr, size)
    for level in [-3, -1, 1, 2, 3, 5, 9]:
        yield (f"zstd({level})", lambda src, dst, lvl=level: enc(cc, dst, len(dst), src, len(src), lvl),
               lambda src, n, dst: dec(dc, dst, len(dst), src, n))
    if args.lz4:
        lib = CDLL(args.lz4)
        pack = bind(lib, "LZ4_compress_default", c_int, ptr, ptr, c_int, c_int)
        unpack = bind(lib, "LZ4_decompress_safe", c_int, ptr, ptr, c_int, c_int)
        yield ("lz4", lambda src, dst: pack(src, dst, len(src), len(dst)),
               lambda src, n, dst: unpack(src, dst, n, len(dst)))
    if args.snappy:
        lib = CDLL(args.snappy)
        compress = bind(lib, "snappy_compress", c_int, ptr, size, ptr, ptr)
        decompress = bind(lib, "snappy_uncompress", c_int, ptr, size, ptr, ptr)

        def snappy(fn, src, n, dst):
            length = size(len(dst))
            if fn(src, n, dst, byref(length)):
                raise ValueError("Snappy codec error")
            return length.value

        yield ("snappy", lambda src, dst: snappy(compress, src, len(src), dst),
               lambda src, n, dst: snappy(decompress, src, n, dst))


def blocks(root, page, limit):
    paths = sorted(root.rglob("*")) if root.is_dir() else [root]
    pending = bytearray()
    for path in paths:
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            while part := stream.read(min(page - len(pending), limit)):
                pending += part
                limit -= len(part)
                if len(pending) == page:
                    yield bytes(pending)
                    pending.clear()
                if not limit:
                    if pending:
                        yield bytes(pending)
                    return
    if pending:
        yield bytes(pending)


def measure(data, codec, packed, raw):
    name, encode, decode = codec
    size = enc = dec = 0
    for block in data:
        start = perf_counter_ns()
        n = encode(block, packed)
        mid = perf_counter_ns()
        if not 0 < n <= len(packed):
            raise ValueError(f"{name} failed to encode")
        length = decode(packed, n, raw)
        stop = perf_counter_ns()
        if length != len(block) or raw[:length] != block:
            raise ValueError(f"{name} round trip failed")
        size += n
        enc += mid - start
        dec += stop - mid
    return size, enc, dec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--page-kib", type=int, default=1024)
    parser.add_argument("--limit-mib", type=int, default=32)
    parser.add_argument("--runs", type=int, default=5)
    for name in ("zstd", "lz4", "snappy"):
        parser.add_argument("--" + name, default=find_library(name))
    args = parser.parse_args()
    if not args.zstd or not 1 <= args.page_kib <= 65536 or min(args.runs, args.limit_mib) <= 0:
        parser.error("need libzstd, a 1..65536 KiB page and positive runs/limit")
    page = args.page_kib * 1024
    packed, raw = create_string_buffer(2 * page + 256), create_string_buffer(page)
    with ExitStack() as cleanup:
        available = list(codecs(args, cleanup))
        sweep(args, available, page, packed, raw)


def sweep(args, available, page, packed, raw):
    print("input codec bytes pct encode_MiB/s decode_MiB/s")
    for path in args.inputs:
        if hasattr(os, "getloadavg"):
            print(f"# {path} load1={os.getloadavg()[0]:.2f} cpus={os.cpu_count()}")
        data = list(blocks(path, page, args.limit_mib * 1024**2))
        total = sum(map(len, data))
        if not total:
            raise SystemExit(f"{path} has no input bytes")
        samples = {name: [] for name, *_ in available}
        for i in range(-1, args.runs):
            j = i % len(available)
            for codec in chain(available[j:], available[:j]):
                sample = measure(data, codec, packed, raw)
                if i >= 0:
                    samples[codec[0]].append(sample)
        for name, rows in samples.items():
            size, enc, dec = map(median, zip(*rows))
            speed = total * 1e9 / 1024**2
            print(path.name, name, int(size), f"{size * 100 / total:.2f}",
                  f"{speed / enc:.1f}", f"{speed / dec:.1f}", flush=True)


if __name__ == "__main__":
    main()
