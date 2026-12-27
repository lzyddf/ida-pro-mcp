"""Rebuild the small freestanding architecture fixtures using Zig 0.16 and NASM."""
from __future__ import annotations

import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TARGETS = {
    "x86": ("x86", []),
    "x64": ("x86_64", []),
    "armv7": ("arm", ["-mcpu=cortex_a9", "-marm"]),
    "thumb2": ("thumb", ["-mcpu=cortex_m4", "-mthumb"]),
    "arm64": ("aarch64", []),
    "arm64be": ("aarch64_be", []),
    "mips32be": ("mips", ["-mno-abicalls"]),
    "mips32le": ("mipsel", ["-mno-abicalls"]),
    "mips64be": ("mips64", ["-mno-abicalls"]),
    "mips64le": ("mips64el", ["-mno-abicalls"]),
    "ppc32be": ("powerpc", []),
    "ppc64be": ("powerpc64", ["-mabi=elfv2"]),
    "ppc64le": ("powerpc64le", []),
    "rv32": ("riscv32", []),
    "rv64": ("riscv64", []),
    "sparc64": ("sparc64", []),
    "s390x": ("s390x", []),
    "msp430": ("msp430", []),
    "avr": ("avr", ["-mcpu=atmega328p"]),
}


def build(folder: Path) -> None:
    for name, (target, flags) in {**TARGETS, "sensor": TARGETS["avr"]}.items():
        obj = folder / (name + ".o")
        opt = "-Oz" if target in {"msp430", "avr"} else "-O1"
        source = "sensor.c" if name == "sensor" else "fixture.c"
        subprocess.run([
            "zig", "cc", "-target", target + "-freestanding-none", *flags, opt,
            "-g0", "-fno-pic", "-ffreestanding", "-fno-stack-protector",
            "-fno-optimize-sibling-calls", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
            "-c", source, "-o", str(obj),
        ], cwd=ROOT, check=True)
        if name == "sensor":
            for text in (0, 0x1200):
                subprocess.run([
                    "zig", "ld.lld", "-e", "panel_start", "--image-base=0", f"-Ttext={text:#x}",
                    "--section-start=.data=0x2400", "-o", str(folder / f"sensor-{text:x}.elf"), str(obj),
                ], check=True)
            continue
        # The second AVR link changes just the data addresses in the leaf's load instructions.
        for label in (("avr", "avrother") if name == "avr" else (name,)):
            placement = []
            if name in {"avr", "msp430"}:
                data = "0x2100" if label == "avrother" else "0x2000"
                placement = ["--image-base=0", "-Ttext=0x400", f"--section-start=.data={data}"]
            subprocess.run([
                "zig", "ld.lld", "-e", "fixture_entry", *placement,
                "-o", str(folder / (label + ".elf")), str(obj),
            ], check=True)
    subprocess.run(["nasm", "-f", "bin", "dos16.asm", "-o", str(folder / "dos16.com")], cwd=ROOT, check=True)
    with zipfile.ZipFile(folder / "samples.zip", "w") as bundle:
        for path in sorted(folder.iterdir()):
            if path.suffix in {".elf", ".com"}:
                bundle.writestr(zipfile.ZipInfo(path.name), path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    (ROOT / "samples.zip").write_bytes((folder / "samples.zip").read_bytes())


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        build(Path(directory))
