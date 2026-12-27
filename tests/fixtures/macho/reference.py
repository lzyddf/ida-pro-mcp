"""Build address-set fingerprints independently of the MCP parser, using LLVM tools."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from io import BytesIO
from pathlib import Path


def fingerprint(rows):
    return hashlib.sha256(json.dumps(sorted(rows), separators=(",", ":")).encode()).hexdigest()


def operand(stream):
    result = 0
    for shift in range(0, 64, 7):
        byte = stream.read(1)
        if not byte:
            raise ValueError("Truncated call-site field")
        result += (byte[0] % 128) << shift
        if byte[0] < 128:
            return result
    raise ValueError("Overlong call-site field")


def reference(path: Path):
    def dump(option):
        return subprocess.check_output(["xcrun", "llvm-objdump", "--macho", option, str(path)], text=True)

    headers = dump("--private-headers")
    base = int(re.search(r"segname __TEXT\s+vmaddr (0x\w+)", headers)[1], 16)
    section = re.search(r"sectname __gcc_except_tab\s+segname \S+\s+addr (0x\w+)\s+size (0x\w+)\s+offset (\d+)", headers)
    delta = int(section[3]) + base - int(section[1], 16)
    starts = [int(x, 16) - base for x in dump("--function-starts").splitlines() if re.fullmatch(r"[0-9a-fA-F]{8,16}", x)]
    lsda = re.findall(r"function offset=(0x\w+), LSDA offset=(0x\w+)", dump("--unwind-info"))
    binary = path.read_bytes()
    stream = BytesIO(binary)
    sites = []
    for function, offset in lsda:
        owner = int(function, 16)
        stream.seek(delta + int(offset, 16))
        # All current reference files use omitted LPStart and unsigned LEB call-site fields.
        if stream.read(1) != b"\xff":
            raise ValueError("Unsupported LPStart in reference generator")
        if stream.read(1) != b"\xff":
            operand(stream)
        if stream.read(1) != b"\x01":
            raise ValueError("Unsupported call-site encoding in reference generator")
        length = operand(stream)
        end = stream.tell() + length
        while stream.tell() < end:
            start, size, pad, action = [operand(stream) for _ in range(4)]
            if pad:
                sites.append((owner, owner + pad, owner + start, owner + start + size, action))
        if stream.tell() != end:
            raise ValueError("Incomplete call-site table")
    pads = {(row[0], row[1]) for row in sites}
    return dict(sha256=hashlib.sha256(binary).hexdigest(), size=len(binary),
                starts=len(starts), starts_digest=fingerprint(starts), lsda=len(lsda),
                pads=len(pads), pads_digest=fingerprint(pads), sites_digest=fingerprint(sites))


if __name__ == "__main__":
    print(json.dumps([dict(name=Path(p).name, **reference(Path(p))) for p in sys.argv[1:]], indent=2))
