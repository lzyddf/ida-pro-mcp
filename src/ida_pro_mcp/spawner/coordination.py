"""Interprocess locking and per-client leases for headless workers."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from collections.abc import Iterator
from contextvars import ContextVar
from pathlib import Path
from uuid import uuid4

from ..plugin import session
from ..plugin._pid_check import is_pid_alive

# The MCP transport provides a logical caller inside a shared HTTP proxy.
client_id: ContextVar[str] = ContextVar("ida_client", default="")


def _key(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


@contextlib.contextmanager
def session_lock(session_id: str, timeout: float = 30) -> Iterator[None]:
    """Hold the same kernel lock across discovery, launch and publication."""
    locks = session.base_dir() / "locks"
    locks.mkdir(exist_ok=True)
    deadline = time.monotonic() + timeout
    with (locks / _key(session_id)).open("a+b") as file:
        if os.name == "nt":
            import msvcrt

            def acquire():
                file.seek(0)
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            def acquire():
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)

        while True:
            try:
                acquire()
                break
            except (BlockingIOError, PermissionError) as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Database operation already in progress for {session_id}") from exc
                time.sleep(0.05)
        yield


def _directory(info: session.SessionInfo) -> Path:
    # Creation time separates successive workers reusing a stable path-based ID.
    key = _key(f"{info.session_id}/{info.pid}/{info.created_at}")
    return session.base_dir() / "leases" / key


class Leases:
    """One renewable lease per proxy/client and worker generation, under session_lock."""

    def __init__(self) -> None:
        self.proxy = uuid4().hex

    def _path(self, info: session.SessionInfo) -> Path:
        key = _key(self.proxy + "/" + client_id.get())
        return _directory(info) / f"{os.getpid()}-{key}"

    def owns(self, info: session.SessionInfo) -> bool:
        return self._path(info).exists()

    def acquire(self, info: session.SessionInfo) -> None:
        path = self._path(info)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()

    def renew(self, info: session.SessionInfo) -> None:
        """Only explicit opens create leases. Read-only observers can query existing IDBs."""
        if info.idle_timeout:
            with contextlib.suppress(FileNotFoundError):
                os.utime(self._path(info))

    def release(self, info: session.SessionInfo, *, administrative: bool = False) -> bool:
        directory = _directory(info)
        if not directory.exists():
            return True
        self._path(info).unlink(missing_ok=True)
        for path in directory.iterdir():
            pid = int(path.name.split("-", 1)[0])
            expired = info.idle_timeout and time.time() - path.stat().st_mtime >= info.idle_timeout
            if not administrative and not expired and is_pid_alive(pid):
                return False
            path.unlink(missing_ok=True)
        directory.rmdir()
        return True


def idle_expired(info: session.SessionInfo, last_activity: float) -> bool:
    """Called between requests in IDA. Opens and completed operations renew activity."""
    if not info.idle_timeout or time.monotonic() - last_activity < info.idle_timeout:
        return False
    try:
        with session_lock(info.session_id, timeout=0):
            directory = _directory(info)
            cutoff = time.time() - info.idle_timeout
            if directory.exists() and any(path.stat().st_mtime > cutoff for path in directory.iterdir()):
                return False
            # Stop advertising before allowing a new owner to take the lock.
            if session.get(info.session_id) != info:
                return False
            if directory.exists():
                for path in directory.iterdir():
                    path.unlink(missing_ok=True)
                directory.rmdir()
            session.remove(info.session_id)
            return True
    except (FileNotFoundError, TimeoutError):
        return False


def fingerprint(path: Path) -> str:
    st = path.stat()
    return f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}"


def check_input(path: Path, sid: str, *, remember: bool = False) -> None:
    """Detect a replaced executable before reusing a worker or its packed IDB."""
    if path.suffix.lower() in (".i64", ".idb"):
        return
    directory = session.base_dir() / "inputs"
    record = directory / _key(sid)
    stamp = fingerprint(path)
    if remember:
        directory.mkdir(exist_ok=True)
        temp = record.with_suffix(".tmp")
        temp.write_text(json.dumps({"fingerprint": stamp}), encoding="utf-8")
        os.replace(temp, record)
    elif record.exists() and json.loads(record.read_text(encoding="utf-8"))["fingerprint"] != stamp:
        raise RuntimeError(f"Input changed since analysis of {path}. Close its session and request fresh analysis.")
