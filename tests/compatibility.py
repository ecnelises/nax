"""Black-box NAX v1 checks, optionally against a second build."""
import hashlib
import json
from pathlib import Path
from struct import pack, unpack_from
import subprocess
import sys
import tempfile


def sha(data):
    return hashlib.sha256(data).digest()


def reference_archive(paged=False):
    # Assemble both versions directly from docs/FORMAT.md. The v1.1 file
    # reuses one page and visits physical offsets out of order.
    blocks = [b"format v1\n", b"last"] if paged else [b"format v1\n"]
    order = [1, 0, 1] if paged else [0]
    data = b"".join(blocks[i] for i in order)
    digest = sha(data)
    if paged:
        manifest = b"NAX1-PAGES" + pack("<Q", len(data))
        for i in order:
            manifest += pack("<Q", len(blocks[i])) + sha(blocks[i])
        digest = sha(manifest)
    header = pack("<4sHHI16s", b"NAX\x01", 1, int(paged), 0, bytes(range(16))).ljust(144, b"\0")
    header += sha(header)[:16]
    strings = b".storehello"
    index = pack("<QQ", 0, len(strings)) + strings
    index += pack("<IIBBhIII", 1, 0, 0, 0, 0, 16384, 0, 6)
    index += pack("<I", len(blocks))
    prefix = header
    for i, block in enumerate(blocks):
        offset = (i + 1) * 16384
        prefix = prefix.ljust(offset, b"\0") + block.ljust(64, b"\0")
        index += pack("<IIQQQBB12s32s", i, 0, offset, len(block), len(block), 0, 0, b"", sha(block))
    index += pack("<IIIBIIQqq32sI", 1, 6, 5, 0, 0, 0, len(data), 0, 0, digest, len(order))
    for i in order:
        index += pack("<IQQ", i, 0, len(blocks[i]))
    index += pack("<HHI", 1, 5, 0) if paged else pack("<H", 0)
    frame = b"\0" + index
    footer = pack("<QQQ12s16s", len(prefix), len(frame), len(index), b"", sha(frame)[:16])
    return prefix + frame + footer + sha(footer)[:8] + b"XAN\x01", data, digest


def run(exe, *args, cwd=None):
    return subprocess.run([exe, *args], cwd=cwd, check=True, stdout=subprocess.PIPE, timeout=60).stdout


def check_help(exe):
    for spec in json.loads(run(exe, "capabilities", "--json"))["commands"]:
        topic = json.loads(run(exe, "help", spec["command"], "--json"))
        assert topic["spec"] == spec
        for option in spec["options"]:
            assert option in topic["help"], (spec["command"], option)


def check_queries(exe, root):
    data = ('好\t"\\ test README\n' * 1500).encode()
    (root / "README.md").write_bytes(data)
    (root / "Makefile").write_bytes(b"build\n")
    (root / ".env").write_bytes(b"not an entry point")
    run(exe, "c", "README.md", "Makefile", ".env", "-o", "code", "--page-size", "4K", "-q", cwd=root)
    for budget in (320, 512, 1024, 4096):
        def query(command, *args):
            reply = run(exe, command, "code.nax", *args, "--json", "--budget", str(budget), cwd=root)
            assert len(reply) <= budget and reply.endswith(b"\n")
            return json.loads(reply)

        for flags in ([], ["--tail"]):
            item = query("peek", "README.md", *flags)
            assert item["data"].encode() == data[item["offset"]:item["next_offset"]]
            assert item["data"] and item["eof"] == bool(flags)
        hits = query("grep", "test", "--limit", "500")
        assert hits["truncated"] and hits["stopped"] == "budget"
        for hit in hits["matches"]:
            assert hit["path"] == "README.md" and data[hit["offset"]:][:4] == b"test"
        sample = query("peek")
        assert all(item["path"] != ".env" for item in sample["items"])
        if budget >= 1024:
            assert [item["path"] for item in sample["items"]] == ["README.md", "Makefile"]
            assert not sample["truncated"]
            hit = hits["matches"][0]
            match = query("peek", hit["path"], "--offset", str(hit["offset"]), "--limit", "4")
            assert match["data"] == "test"
        raw = run(exe, "grep", "code.nax", "test", "--budget", str(budget), "--limit", "500", cwd=root)
        assert len(raw) <= budget and raw.endswith(b"... (budget)\n")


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
    check_help(current)
    with tempfile.TemporaryDirectory() as root:
        check_queries(current, Path(root))
        for paged in (False, True):
            sample = Path(root) / "v1.nax"
            blob, data, digest = reference_archive(paged)
            sample.write_bytes(blob)
            probe = json.loads(run(current, "probe", sample, "--json"))
            assert probe["version"] == f"1.{int(paged)}" and probe["bytes_read"] == 224
            assert not probe["verified"] and probe["checked"] == "header_footer"
            run(current, "verify", sample)
            assert run(current, "cat", sample, "hello") == data
            preview = json.loads(run(current, "peek", sample, "hello", "--offset", "2", "--limit", "5", "--json"))
            assert preview["data"].encode() == data[2:7] and preview["next_offset"] == 7
            assert preview["pages_read"] == (2 if paged else 1)
            assert not preview["verified"] and not preview["eof"]
            literal = "lastformat" if paged else "format"
            hits = json.loads(run(current, "grep", sample, literal, "--json"))
            assert len(hits["matches"]) == 1 and hits["matches"][0]["offset"] == 0
            assert not hits["truncated"] and not hits["verified"]
            entry, = json.loads(run(current, "list", sample, "--json"))
            assert entry["page_sha256" if paged else "sha256"] == digest.hex()
            assert entry["sha256" if paged else "page_sha256"] == ""
            out = Path(root) / str(paged)
            run(current, "d", sample, "-C", out)
            assert (out / "hello").read_bytes() == data
    exercise(other, current)
    if current != other:
        exercise(current, other)
