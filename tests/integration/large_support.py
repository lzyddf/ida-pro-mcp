"""Disposable real-binary benchmarks and independent cross-checks."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from time import perf_counter

from ida_pro_mcp.plugin.elf_layout import parse_layout
from ida_pro_mcp.spawner import locate_idat
from ida_pro_mcp.spawner.process_env import build_spawn_env


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def memory_mib(pid: int) -> float:
    if os.name == "nt":
        import win32api
        import win32process

        process = win32api.OpenProcess(0x410, False, pid)
        try:
            return round(win32process.GetProcessMemoryInfo(process)["WorkingSetSize"] / 1048576, 1)
        finally:
            process.Close()
    return round(int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])) / 1024, 1)


def oracle(binary: Path, database: Path) -> dict:
    work = binary.parent / "control"
    work.mkdir()
    # Even a read-only IDAPython session can repack or update its database
    # at shutdown. Never let the control pass rewrite what MCP will reopen.
    control = work / database.name
    shutil.copyfile(database, control)
    shutil.copyfile(Path(__file__).with_name("ida_oracle.py"), work / "check.py")
    offsets = parse_layout(binary.read_bytes()).local_entries
    (work / "offsets.json").write_text(json.dumps(list(offsets.items())))
    subprocess.run(
        [str(locate_idat()), "-A", "-Scheck.py", "-Lcheck.log", str(control)],
        cwd=work, env=build_spawn_env(package_root=""), check=True, timeout=300,
    )
    return json.loads((work / "oracle.json").read_text())


def check_relations(call, expected: dict) -> None:
    for tool, reverse in (("get_callers", True), ("get_callees", False)):
        related = defaultdict(set)
        for parent, target in expected["edges"]:
            src, dst = (target, parent) if reverse else (parent, target)
            related[hex(src)].add(hex(dst))
        for src, targets in related.items():
            assert targets <= {f["address"] for f in call(tool, {"function": src})}, (tool, src)
    if expected["entries"]:
        functions = call("list_functions", {"count": 0})["data"]
        mapped = {f["address"]: f.get("local_entry") for f in functions}
        globals_ = {g["address"] for g in call("list_globals", {"count": 0})["data"]}
        for start, body in expected["entries"]:
            assert hex(start) not in globals_
            assert mapped[hex(start)] == hex(body)


class Measurement:
    def __init__(self, sample: Path):
        self.result = dict(file=sample.name, bytes=sample.stat().st_size, sha256=digest(sample))
        self.times = self.result["times_s"] = {}
        self.memory = self.result["rss_MiB"] = {}

    def mark(self, key, started):
        self.times[key] = round(perf_counter() - started, 4)
        print(self.result["file"], key, self.times[key], flush=True)

    def save(self):
        if folder := os.environ.get("IDA_PRO_MCP_BENCH_DIR"):
            dest = Path(folder)
            dest.mkdir(exist_ok=True, parents=True)
            (dest / (self.result["file"] + ".json")).write_text(
                json.dumps(self.result, indent=2), encoding="utf-8",
            )
