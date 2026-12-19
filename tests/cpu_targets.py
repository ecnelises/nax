"""Check instruction dispatch with a multi-target Clang, without target SDKs."""
from pathlib import Path
import subprocess
import sys

source = Path(__file__).resolve().parents[1] / "src" / "cpu.cppm"
command = [sys.argv[1], "-std=c++23", "-ffreestanding", "-nostdinc++", "-fsyntax-only", str(source)]
for target in ("x86_64-linux-gnu", "aarch64-linux-gnu", "x86_64-windows-msvc",
               "aarch64-windows-msvc", "x86_64-apple-darwin", "arm64-apple-darwin",
               "riscv64-freebsd", "riscv64-openbsd"):
    subprocess.run(command + ["-target", target], check=True)
for arch in ("rv64gc", "rv64gc_zba", "rv64gc_zbb", "rv64gc_zbs",
             "rv64gc_zba_zbb_zbs", "rv64gcv", "rv64gcv_zba_zbb_zbs"):
    subprocess.run(command + ["-target", "riscv64-linux-gnu", "-march=" + arch], check=True)
for target in ("i386-linux-gnu", "riscv64-windows-msvc", "riscv64-apple-darwin"):
    result = subprocess.run(command + ["-target", target], stderr=subprocess.PIPE, text=True)
    expected = "nax requires x86-64" if target.startswith("i386") else "nax: RISC-V requires"
    if not result.returncode or expected not in result.stderr:
        raise RuntimeError(f"expected an architecture diagnostic for {target}: {result.stderr}")
