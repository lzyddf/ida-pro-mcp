"""Sidecar registry for per-IDA MCP sessions.

Each headless ``idat -A`` instance the proxy spawns advertises itself by
writing one JSON file under :func:`sessions_dir` (``~/.ida-pro-mcp-headless/sessions/
<id>.json``). The proxy reads those files to discover which IDAs are
currently reachable and on which ephemeral port; :mod:`.headless_bootstrap`
writes the sidecar after ``idc.auto_wait()`` returns and the server is
up.

Design notes:

* All IO uses pure stdlib so this module is importable from the proxy
  process (which never imports the IDA SDK) as well as from inside IDA.
* :func:`derive_session_id` is deterministic on ``input_file``, so
  re-opening the same binary across IDA restarts re-uses the same
  session id -- callers that hard-code the id in scripts keep working.
* :func:`list_all` filters out *stale* entries (PID gone, JSON malformed)
  so callers don't need their own cleanup loop. Removing the file is
  best-effort -- a future write at the same id will overwrite anyway.
* The on-disk layout is intentionally trivial JSON. The private RPC credential
  stays in this owner-only file and is omitted from public session metadata.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import math
import os
import re
import tempfile
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ._pid_check import is_pid_alive

logger = logging.getLogger(__name__)


# Single root for both the sidecar dir and (later) headless launch logs.
# Lives in the user's home so it survives reboots and is per-user; we
# explicitly do *not* use ``/tmp`` because background ``tmpwatch``-style
# cleaners on some Linux distros would yank live sidecars out from under
# us.
def base_dir() -> Path:
    """Return the per-user root (``~/.ida-pro-mcp-headless``); created on first use."""
    root = Path.home() / ".ida-pro-mcp-headless"
    root.mkdir(parents=True, exist_ok=True)
    return root


def sessions_dir() -> Path:
    """Return the directory holding ``<session_id>.json`` files."""
    path = base_dir() / "sessions"
    path.mkdir(parents=True, exist_ok=True)
    return path


# Allowed in derived ids (anything else collapsed to ``-``). Hex digest is
# always appended, so collisions on the human-readable prefix are harmless.
_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _slug(text: str) -> str:
    cleaned = _SLUG_RE.sub("-", text).strip("-")
    return cleaned[:200] or "ida"  # Leave room for the digest, temporary suffix and log names.


def normalize_input_file(path: str | os.PathLike[str]) -> Path:
    """Return the canonical form of *path* used for session identity.

    :meth:`Spawner.open` and the ``session close --path`` CLI both map a
    user-supplied binary path to a session id, so the normalisation has to
    live in exactly one place: any difference (relative vs absolute, ``~``,
    symlinks) changes the sha1 input and therefore the derived id, which
    would make the two callers disagree about which session a path names.
    """
    return Path(os.fspath(path)).expanduser().resolve()


def session_id_for_path(path: str | os.PathLike[str]) -> str:
    """Return the session id that opening *path* would produce.

    Convenience wrapper over :func:`normalize_input_file` +
    :func:`derive_session_id` for callers that only hold a raw path.
    """
    binary = normalize_input_file(path)
    if binary.suffix.lower() in (".i64", ".idb") and binary.with_suffix("").is_file():
        binary = binary.with_suffix("")
    return derive_session_id(str(binary))


def derive_session_id(input_file: str | os.PathLike[str]) -> str:
    """Compute the session id for the analysed *input_file*.

    Format: ``<sanitized basename>-<sha1(input_file)[:8]>``. The hash
    makes the id stable across IDA restarts on the same binary, while
    the prefix keeps it human-readable when listed.

    *input_file* must be the original binary path, **not** the ``.i64``.
    Re-issuing :func:`Spawner.open` against the same binary therefore
    discovers the existing sidecar and re-uses it instead of spawning a
    second IDA.
    """
    raw = os.fspath(input_file)
    basename = os.path.basename(raw) or "ida"
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8]
    return f"{_slug(basename)}-{digest}"


@dataclass(frozen=True)
class SessionInfo:
    """Public on-disk shape of a sidecar entry.

    Order of fields determines the JSON key order; keep it human-friendly
    (``session_id`` first) for grep-ability when users open the file
    directly.
    """

    session_id: str
    host: str
    port: int
    pid: int
    idb_path: str
    input_file: str
    created_at: float   # seconds since epoch (UTC); float, not ISO, to keep
                        # round-tripping cheap and dependency-free

    rpc_token: str | None = field(default=None, repr=False)
    idle_timeout: float = 0
    analysis_source: str | None = None
    eh_enabled: bool | None = None

    def to_dict(self) -> dict[str, object]:
        public = asdict(self)
        public.pop("rpc_token")
        if not self.idle_timeout:
            public.pop("idle_timeout")
        if self.analysis_source is None:
            public.pop("analysis_source")
            public.pop("eh_enabled")
        return public

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> SessionInfo:
        if not isinstance(data, dict):
            raise ValueError("Expected a session object")
        for field_name in ("session_id", "host", "idb_path", "input_file"):
            value = data[field_name]
            if not isinstance(value, str) or not value:
                raise ValueError(f"Invalid session field {field_name}")
        for field_name in ("port", "pid"):
            if type(data[field_name]) not in (int, str):
                raise ValueError(f"Invalid session field {field_name}")
        port, pid = int(data["port"]), int(data["pid"])
        created_at = float(data["created_at"])
        idle_timeout = float(data.get("idle_timeout", 0))
        if not 1 <= port <= 65535 or not 1 <= pid <= 0xFFFFFFFF:
            raise ValueError("Invalid worker address or PID")
        if not math.isfinite(created_at) or not math.isfinite(idle_timeout) or idle_timeout < 0:
            raise ValueError("Invalid session timestamp or timeout")
        return cls(
            session_id=str(data["session_id"]),
            rpc_token=str(data["rpc_token"]) if data.get("rpc_token") else None,
            idle_timeout=idle_timeout,
            analysis_source=str(data["analysis_source"]) if data.get("analysis_source") else None,
            eh_enabled=data.get("eh_enabled") if isinstance(data.get("eh_enabled"), bool) else None,
            host=str(data["host"]),
            port=port,
            pid=pid,
            idb_path=str(data["idb_path"]),
            input_file=str(data["input_file"]),
            created_at=created_at,
        )


def _sidecar_path(session_id: str) -> Path:
    if not session_id or _SLUG_RE.search(session_id) or session_id in {".", ".."}:
        raise ValueError("Invalid session ID")
    return sessions_dir() / f"{session_id}.json"


def write(info: SessionInfo) -> Path:
    """Atomically write *info* to its sidecar file; return the path.

    Uses a tempfile-and-rename so a partially-written file is never
    observable. Any pre-existing entry with the same id is overwritten;
    re-opening the same IDB after a crash should *not* require manual
    cleanup, even if the previous IDA died without removing its sidecar.
    """
    target = _sidecar_path(info.session_id)
    payload = json.dumps(asdict(info), indent=2).encode("utf-8")

    fd, tmp_path = tempfile.mkstemp(
        prefix=f".{info.session_id}.", suffix=".tmp", dir=sessions_dir()
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        os.replace(tmp_path, target)
    except Exception:
        # Best-effort cleanup of the temp file if rename failed.
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_path)
        raise
    return target


def remove(session_id: str) -> None:
    """Delete the sidecar for *session_id*; missing files are not an error."""
    try:
        _sidecar_path(session_id).unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.warning("failed to remove session sidecar %s: %s", session_id, exc)


def get(session_id: str) -> SessionInfo | None:
    """Return the live :class:`SessionInfo` for *session_id*, or ``None``.

    "Live" means the JSON parses *and* the recorded PID is still
    running. Stale files (writer crashed) return ``None``; callers that
    want the raw payload should read the file directly.
    """
    return _read_live(_sidecar_path(session_id))


def list_all() -> list[SessionInfo]:
    """Return live sessions in creation order, ignoring unreadable files."""
    live = [info for path in _iter_sidecars() if (info := _read_live(path)) is not None]
    return sorted(live, key=lambda info: info.created_at)


def _iter_sidecars() -> Iterator[Path]:
    try:
        for child in sessions_dir().iterdir():
            if child.suffix == ".json" and child.is_file() and not child.is_symlink():
                yield child
    except FileNotFoundError:
        return


def _read_live(path: Path) -> SessionInfo | None:
    try:
        with path.open("rb") as stream:
            state = os.fstat(stream.fileno())
            raw = stream.read()
    except OSError:
        # A transient sharing violation does not establish that a worker died.
        return None

    try:
        info = SessionInfo.from_dict(json.loads(raw.decode("utf-8")))
        if info.session_id != path.stem or _SLUG_RE.search(info.session_id):
            raise ValueError("Session ID differs from the sidecar filename")
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        logger.debug("Session sidecar %s malformed: %s", path, exc)
    else:
        if is_pid_alive(info.pid):
            return info

    # Another worker may have atomically published a replacement while we
    # checked the old PID. Never discard a known newer generation.
    try:
        if os.path.samestat(state, path.stat(follow_symlinks=False)):
            path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.debug("Failed to drop stale sidecar %s: %s", path, exc)
    return None


def make_info(
    *,
    session_id: str,
    host: str,
    port: int,
    pid: int,
    idb_path: str,
    input_file: str,
    created_at: float | None = None,
    rpc_token: str | None = None,
    idle_timeout: float = 0,
    analysis_source: str | None = None,
    eh_enabled: bool | None = None,
) -> SessionInfo:
    """Convenience constructor that fills in ``created_at`` if missing."""
    return SessionInfo(
        session_id=session_id,
        host=host,
        port=port,
        pid=pid,
        idb_path=idb_path,
        input_file=input_file,
        created_at=time.time() if created_at is None else created_at,
        rpc_token=rpc_token,
        idle_timeout=idle_timeout,
        analysis_source=analysis_source,
        eh_enabled=eh_enabled,
    )
