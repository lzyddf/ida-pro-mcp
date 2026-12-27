"""Stage a fresh import beside its original input, restoring on startup failure."""
from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

PACKED = (".i64", ".idb")
COMPONENTS = (".id0", ".id1", ".id2", ".nam", ".til")


def artifacts(binary: Path) -> list[Path]:
    """Only manage the exact input's IDA suffixes, never a shared filename stem."""
    candidates = [binary.with_name(binary.name + suffix) for suffix in (*PACKED, *COMPONENTS)]
    return [path for path in candidates if path.exists() or path.is_symlink()]


def database_base(path: Path) -> Path:
    return path.with_suffix("") if path.suffix.lower() in PACKED else path


def existing_database(binary: Path) -> Path:
    """Open an unambiguous packed IDB directly, avoiding the batch loader's overwrite prompt."""
    if binary.suffix.lower() in (*PACKED, *COMPONENTS):
        return binary
    candidates = [Path(str(binary) + suffix) for suffix in PACKED]
    saved = [p for p in candidates if p.is_file() and not p.is_symlink()]
    return saved[0] if len(saved) == 1 else binary


def check_database_lock(binary: Path) -> None:
    """IDA locks its unpacked .id0. Never move a busy database out from under IDA."""
    component = Path(str(database_base(binary)) + ".id0")
    if not component.exists():
        return
    try:
        with component.open("r+b") as file:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # macOS treats flock and POSIX record locks as competing locks.
                fcntl.lockf(file, fcntl.LOCK_UN)
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise RuntimeError(f"Database is busy or inaccessible: {component}") from exc


@contextmanager
def recover_import(binary: Path) -> Iterator[Path | None]:
    """Preserve orphaned components before reopening the last saved image or repairing in IDA."""
    base = database_base(binary)
    paths = artifacts(base)
    loose = [path for path in paths if path.suffix in COMPONENTS]
    if not any(path.suffix == ".id0" for path in loose):
        yield None
        return
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError("Cannot recover linked or non-file database components")
    saved = any(path.suffix in PACKED for path in paths)
    backup = Path(tempfile.mkdtemp(prefix=f".{base.name}.recovery-", dir=base.parent))
    for path in loose:
        shutil.copy2(path, backup / path.name)
    try:
        if saved:
            for path in loose:
                path.unlink()
        yield backup
    except BaseException:
        for path in loose:
            shutil.copy2(backup / path.name, path)
        raise


@contextmanager
def fresh_import(binary: Path) -> Iterator[None]:
    if binary.suffix.lower() in (*PACKED, *COMPONENTS):
        raise ValueError("Fresh analysis requires the original binary, not an IDA database or component")
    existing = artifacts(binary)
    if any(path.is_symlink() or not path.is_file() for path in existing):
        raise ValueError("Refusing to replace a linked or non-file database component")
    backup = Path(tempfile.mkdtemp(prefix=f".{binary.name}.previous-", dir=binary.parent))
    moved: list[Path] = []
    try:
        for path in existing:
            path.rename(backup / path.name)
            moved.append(path)
        yield
    except BaseException:
        # Preserve any partial output away from the original database.
        for path in artifacts(binary):
            if path not in existing or path in moved:
                failed = backup / "failed"
                failed.mkdir(exist_ok=True)
                path.rename(failed / path.name)
        for path in moved:
            (backup / path.name).rename(path)
        if not any(backup.iterdir()):
            backup.rmdir()
        raise
    else:
        shutil.rmtree(backup, ignore_errors=True)
