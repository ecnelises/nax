"""Black-box NAX v1 checks, optionally against a second build."""
import hashlib
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import sys
import tempfile


def sha(data):
    return hashlib.sha256(data).digest()


def reference_archive():
    # Assemble a v1.0 Store archive directly from docs/FORMAT.md, without nax.
    data = b"format v1\n"
    header = pack("<4sHHI16s", b"NAX\x01", 1, 0, 0, bytes(range(16))).ljust(144, b"\0")
    header += sha(header)[:16]
    strings = b".storehello"
    index = pack("<QQ", 0, len(strings)) + strings
    index += pack("<IIBBhIII", 1, 0, 0, 0, 0, 16384, 0, 6)
    index += pack("<IIIQQQBB12s32s", 1, 0, 0, 16384, len(data), len(data), 0, 0, b"", sha(data))
    index += pack("<IIIBIIQqq32s", 1, 6, 5, 0, 0, 0, len(data), 0, 0, sha(data))
    index += pack("<IIQQH", 1, 0, 0, len(data), 0)
    frame = b"\0" + index
    prefix = header.ljust(16384, b"\0") + data.ljust(64, b"\0")
    footer = pack("<QQQ12s16s", len(prefix), len(frame), len(index), b"", sha(frame)[:16])
    return prefix + frame + footer + sha(footer)[:8] + b"XAN\x01"


def run(exe, *args, cwd=None):
    return subprocess.run([exe, *args], cwd=cwd, check=True, stdout=subprocess.PIPE, timeout=60).stdout


def exercise(writer, reader):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "tree").mkdir()
        files = {"tree/empty": b"", "tree/two words.txt": b"test\n" * 6000,
                 "tree/中文.bin": bytes(range(256)) * 31}
        for name, data in files.items():
            (root / name).write_bytes(data)
        for mode, flags in (("plain", []), ("stored", ["-l", "0"]),
                            ("encrypted", ["-e"]), ("visible", ["-e", "--plaintext-index"])):
            archive = mode + ".nax"
            auth = ["--password", "fixture"] if "-e" in flags else []
            run(writer, "c", archive, "tree", "--page-size", "4K", "-j", "1", *flags, *auth, cwd=root)
            blob = (root / archive).read_bytes()
            assert blob[:8] == b"NAX\x01\x01\0\0\0" and blob[-4:] == b"XAN\x01"
            assert sha(blob[:144])[:16] == blob[144:160]
            off, size = unpack_from("<QQ", blob, len(blob) - 64)
            assert off + size == len(blob) - 64 and off % 64 == 0
            assert sha(blob[off:-64])[:16] == blob[-28:-12]
            assert sha(blob[-64:-12])[:8] == blob[-12:-4]
            run(reader, "verify", archive, *auth, cwd=root)
            run(reader, "d", archive, "-C", mode, *auth, cwd=root)
            for name, data in files.items():
                assert (root / mode / name).read_bytes() == data, (mode, name)
            print(writer, "->", reader, mode, "OK")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization to enable assertions")
    current = Path(sys.argv[1]).resolve()
    other = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else current
    with tempfile.TemporaryDirectory() as root:
        sample = Path(root) / "v1.nax"
        sample.write_bytes(reference_archive())
        run(current, "verify", sample)
        assert run(current, "cat", sample, "hello") == b"format v1\n"
    exercise(other, current)
    if current != other:
        exercise(current, other)
