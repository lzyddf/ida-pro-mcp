"""Integration tests for :class:`Spawner` driven by a fake idat binary.

The stand-in runs under the same PID as the process started by Popen. It
publishes a real sidecar and handles signals without requiring IDA.
"""
from __future__ import annotations

import shlex
import sys
import time
from pathlib import Path

import pytest

from ida_pro_mcp.plugin import session
from ida_pro_mcp.spawner import IdatNotFoundError, Spawner

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only fake idat")


@pytest.fixture()
def isolate_sessions_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    target = tmp_path / "ida-pro-mcp-headless"
    target.mkdir()
    monkeypatch.setattr(session, "base_dir", lambda: target)
    return target


@pytest.fixture()
def fake_binary(tmp_path: Path) -> Path:
    binary = tmp_path / "fixture.bin"
    binary.write_bytes(b"\x90" * 16)
    return binary


@pytest.fixture(scope="module")
def fake_idat_home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Use one launcher for the suite, including Python paths with spaces."""
    home = tmp_path_factory.mktemp("ida_home")
    launcher = home / "idat"
    worker = Path(__file__).with_name("_fake_idat.py")
    command = shlex.join([sys.executable, str(worker)])
    launcher.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
    launcher.chmod(0o755)
    return home


@pytest.fixture()
def fake_idat(
    monkeypatch: pytest.MonkeyPatch,
    fake_idat_home: Path,
    isolate_sessions_dir: Path,
) -> None:
    monkeypatch.setenv("IDA_PRO_HOME", str(fake_idat_home))
    monkeypatch.setenv("FAKE_IDAT_SESSION_DIR", str(isolate_sessions_dir))
    monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "publish")


class TestOpenHappyPath:
    def test_spawn_publishes_sidecar(self, fake_binary, fake_idat):
        spawner = Spawner(startup_timeout=10.0)
        result = spawner.open(fake_binary)
        try:
            assert result.reused is False
            info = result.session
            assert info.session_id == session.session_id_for_path(fake_binary)
            assert info.input_file == str(fake_binary.resolve())
            assert info.pid == spawner._handles[info.pid].pid
            assert session.get(info.session_id) == info
        finally:
            spawner.close(result.session.session_id, timeout=5.0)

    def test_open_reuses_existing_session(self, fake_binary, fake_idat):
        spawner = Spawner(startup_timeout=10.0)
        first = spawner.open(fake_binary)
        try:
            second = spawner.open(fake_binary)
            assert second.reused is True
            assert second.session.session_id == first.session.session_id
        finally:
            spawner.close(first.session.session_id, timeout=5.0)


class TestOpenFailures:
    def test_spawn_exit_before_sidecar_surfaces_logs(self, fake_binary, fake_idat, monkeypatch):
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "exit")
        spawner = Spawner(startup_timeout=5.0)
        with pytest.raises(RuntimeError, match="exit code 7") as caught:
            spawner.open(fake_binary)
        assert "boom" in str(caught.value)

    def test_spawn_timeout_kills_process(self, fake_binary, fake_idat, monkeypatch):
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "timeout")
        spawner = Spawner(startup_timeout=1.0)
        with pytest.raises(TimeoutError, match="did not become ready"):
            spawner.open(fake_binary, timeout=1.0)

    def test_missing_input_file_raises(self, tmp_path, fake_idat):
        spawner = Spawner()
        with pytest.raises(FileNotFoundError):
            spawner.open(tmp_path / "does_not_exist.bin")

    def test_no_idat_raises_idat_not_found(self, isolate_sessions_dir, fake_binary, monkeypatch):
        monkeypatch.delenv("IDA_PRO_HOME", raising=False)
        spawner = Spawner()
        with pytest.raises(IdatNotFoundError):
            spawner.open(fake_binary)


class TestClose:
    def test_close_signals_target(self, fake_binary, fake_idat):
        spawner = Spawner(startup_timeout=10.0)
        result = spawner.open(fake_binary)
        sid = result.session.session_id
        graceful = spawner.close(sid, timeout=5.0)
        assert graceful is True
        assert session.get(sid) is None

    def test_close_unknown_session_raises(self, isolate_sessions_dir: Path):
        spawner = Spawner()
        with pytest.raises(FileNotFoundError):
            spawner.close("ghost-12345678")

    def test_close_escalates_when_child_ignores_sigterm(self, fake_binary, fake_idat, monkeypatch):
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "ignore_sigterm")
        spawner = Spawner(startup_timeout=10.0)
        result = spawner.open(fake_binary)
        sid = result.session.session_id
        try:
            graceful = spawner.close(sid, timeout=1.0)
            assert graceful is False
            assert session.get(sid) is None
        finally:
            if session.get(sid) is not None:
                spawner.close(sid, timeout=0)


class TestFresh:
    def test_fresh_deletes_idb_artifacts(self, fake_binary, fake_idat):
        idb = fake_binary.with_suffix(fake_binary.suffix + ".i64")
        idb.write_bytes(b"old idb")
        til = fake_binary.with_suffix(fake_binary.suffix + ".til")
        til.write_bytes(b"old til")

        spawner = Spawner(startup_timeout=10.0)
        result = spawner.open(fake_binary, fresh=True)
        try:
            assert not idb.exists()
            assert not til.exists()
        finally:
            spawner.close(result.session.session_id, timeout=5.0)

    def test_fresh_refuses_when_session_running(self, fake_binary, fake_idat):
        spawner = Spawner(startup_timeout=10.0)
        result = spawner.open(fake_binary)
        try:
            with pytest.raises(RuntimeError, match="already running"):
                spawner.open(fake_binary, fresh=True)
        finally:
            spawner.close(result.session.session_id, timeout=5.0)


class TestConcurrency:
    def test_concurrent_open_does_not_double_spawn(
        self, fake_binary, fake_idat, isolate_sessions_dir, monkeypatch
    ):
        """Two threads opening the same binary at once must spawn exactly one IDA.

        Without the per-session-id spawn lock both ``open`` calls would
        observe ``existing is None`` and race to start a separate idat
        process. We slow the fake idat enough that the second call
        unambiguously enters while the first is still spawning.
        """
        import threading

        marker_dir = isolate_sessions_dir / "spawn_markers"
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "slow")
        spawner = Spawner(startup_timeout=10.0)

        results: dict[int, object] = {}

        def worker(idx: int) -> None:
            try:
                results[idx] = spawner.open(fake_binary)
            except Exception as exc:
                results[idx] = exc

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            assert not t.is_alive()

        first, second = results[0], results[1]
        assert not isinstance(first, Exception), first
        assert not isinstance(second, Exception), second
        assert first.session.session_id == second.session.session_id
        reused_flags = sorted([first.reused, second.reused])
        assert reused_flags == [False, True]
        assert len(list(marker_dir.iterdir())) == 1

        spawner.close(first.session.session_id, timeout=5.0)


class TestProcessHandleHygiene:
    def test_open_failure_does_not_retain_handle(self, fake_binary, fake_idat, monkeypatch):
        """Failed spawns must not leak a Popen handle into the bookkeeping dict."""
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "exit")
        spawner = Spawner(startup_timeout=5.0)
        with pytest.raises(RuntimeError, match="exit code 7"):
            spawner.open(fake_binary)
        assert spawner._handles == {}

    def test_open_timeout_does_not_retain_handle(self, fake_binary, fake_idat, monkeypatch):
        monkeypatch.setenv("FAKE_IDAT_BEHAVIOR", "timeout")
        spawner = Spawner(startup_timeout=1.0)
        with pytest.raises(TimeoutError):
            spawner.open(fake_binary, timeout=1.0)
        assert spawner._handles == {}


def test_session_id_stable_across_opens(fake_binary, fake_idat):
    """Open + close + reopen must produce the same session id."""
    spawner = Spawner(startup_timeout=10.0)
    first = spawner.open(fake_binary)
    spawner.close(first.session.session_id, timeout=5.0)
    deadline = time.monotonic() + 5.0
    while session.get(first.session.session_id) is not None and time.monotonic() < deadline:
        time.sleep(0.05)
    second = spawner.open(fake_binary)
    try:
        assert second.session.session_id == first.session.session_id
        assert second.reused is False
    finally:
        spawner.close(second.session.session_id, timeout=5.0)
