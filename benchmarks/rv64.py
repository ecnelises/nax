"""Build all ISA variants, check correctness, then count guest instructions."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
arches = ("rv64gc", "rv64gc_zba", "rv64gc_zbb", "rv64gc_zbs",
          "rv64gc_zba_zbb_zbs", "rv64gcv", "rv64gcv_zba_zbb_zbs")
# Keep writable data off executable pages to avoid QEMU code invalidation.
layout = """ENTRY(_start)
SECTIONS {
  . = 0x80000000;
  .text : { *(.start) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) }
  . = ALIGN(4096);
  .bss : { *(.bss*) }
}
"""


def build(work, clang, arch, source):
    cc = [clang, "-target", "riscv64-linux-gnu", "-march=" + arch, "-nostdinc++",
          "-mcmodel=medany", "-std=c++23", "-ffreestanding", "-O3", "-fno-exceptions", "-fno-rtti"]
    ld = ["ld.lld"] if shutil.which("ld.lld") else ["zig", "ld.lld"]
    subprocess.run(cc + ["--precompile", source, "-o", "cpu.pcm"], cwd=work, check=True)
    subprocess.run(cc + ["-c", "cpu.pcm", "-o", "cpu.o"], cwd=work, check=True)
    for phase in ("check", "measure"):
        flags = ["-DMEASURE"] if phase == "measure" else []
        subprocess.run(cc + flags + ["-c", root / "benchmarks/rv64.cpp", "-fmodule-file=nax.cpu=cpu.pcm",
                                     "-o", "probe.o"], cwd=work, check=True)
        subprocess.run(ld + ["-T", "virt.ld", "cpu.o", "probe.o", "-o", arch + phase], cwd=work, check=True)


def probe(work, arch, phase):
    cpu = "rv64,v=" + ("true,vlen=256" if "gcv" in arch else "false")
    for ext in ("zba", "zbb", "zbs"):
        cpu += f",{ext}=" + ("true" if ext in arch else "false")
    cmd = ["qemu-system-riscv64", "-machine", "virt", "-cpu", cpu, "-display", "none",
           "-serial", "stdio", "-monitor", "none", "-bios", "none", "-kernel", arch + phase]
    if phase == "measure":
        cmd += ["-icount", "shift=0"]
    return subprocess.check_output(cmd, cwd=work, timeout=60, text=True).split()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clang", help="path to clang++ with the RISC-V backend")
    parser.add_argument("--source", type=Path, default=root / "src/cpu.cppm")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "virt.ld").write_text(layout)
        for arch in arches:
            build(work, args.clang, arch, args.source.resolve(strict=True))
        for arch in arches:
            probe(work, arch, "check")
        print("ISA ASCII LF30 TAB8 DEL11 NUL2048")
        for arch in arches:
            samples = [probe(work, arch, "measure") for _ in range(3)]
            if len(samples[0]) != 5 or not all(row == samples[0] for row in samples):
                raise RuntimeError(f"{arch}: inconsistent results {samples}")
            print(arch, *samples[0])


if __name__ == "__main__":
    main()
