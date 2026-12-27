"""Private workspaces for fresh EH analysis. Never open an adjacent user IDB."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..plugin.macho.reader import FAT, THIN
from .idb_artifacts import PACKED, check_database_lock


@dataclass(frozen=True)
class AnalysisCopy:
    directory: Path
    source: Path
    binary: Path
    eh_enabled: bool
    af2: int | None
    database: Path | None = None

    def cleanup(self) -> None:
        shutil.rmtree(self.directory, ignore_errors=True)


def configured_af2(directory: Path, idat: Path, env: dict[str, str], enabled: bool, timeout: float) -> int:
    """Read this installation's AF2 defaults in an empty IDB before the loader runs."""
    probe = directory / "settings.py"
    probe.write_text(
        "import ida_ida, ida_pro, json, pathlib\n"
        "settings = [ida_ida.inf_get_af2(), ida_ida.AF2_DOEH]\n"
        "pathlib.Path('options.json').write_text(json.dumps(settings))\n"
        "ida_pro.qexit(0)\n", encoding="utf-8",
    )
    subprocess.run(
        [str(idat), "-A", "-t", "-Ssettings.py", "-Lsettings.log"], cwd=directory, env=private_temp(env, directory),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        check=True, timeout=timeout,
    )
    flags, bit = json.loads((directory / "options.json").read_text(encoding="utf-8"))
    if not isinstance(flags, int) or not isinstance(bit, int) or bit <= 0:
        raise ValueError("Invalid IDA analysis settings")
    return flags | bit if enabled else flags & ~bit


def private_temp(env: dict[str, str], directory: Path) -> dict[str, str]:
    """Concurrent IDA -t jobs can choose the same temporary database name on Windows."""
    result = dict(env, TEMP=str(directory), TMP=str(directory), TMPDIR=str(directory))
    result.pop("IDA_MCP_AUTH_TOKEN", None)
    return result


def prepare(
    source: Path, enabled: bool, idat: Path, env: dict[str, str], timeout: float, database: Path | None = None,
) -> AnalysisCopy:
    if not source.is_file():
        raise FileNotFoundError(source)
    with source.open("rb") as stream:
        magic = stream.read(4)
    if magic not in THIN and magic not in FAT:
        raise ValueError("Use the original Mach-O binary for isolated analysis, not an IDB")
    if database is not None:
        if database.suffix.lower() not in PACKED or not database.is_file():
            raise ValueError("Select a closed, packed .i64 or .idb database")
        check_database_lock(database)
    directory = Path(tempfile.mkdtemp(prefix="ida-macho-")).resolve()
    try:
        flags = configured_af2(directory, idat, env, enabled, timeout) if database is None else None
        target = directory / "input" / source.name
        target.parent.mkdir()
        shutil.copyfile(source, target)
        packed = None
        if database:
            packed = target.with_name(target.name + database.suffix.lower())
            stat = database.stat()
            shutil.copyfile(database, packed)
            after = database.stat()
            if (stat.st_ino, stat.st_size, stat.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
                raise ValueError("Source database changed during the copy")
        return AnalysisCopy(directory, source, target, enabled, flags, packed)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
