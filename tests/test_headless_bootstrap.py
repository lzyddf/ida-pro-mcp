"""Sanity checks for ``plugin.headless_bootstrap``.

Running the bootstrap end-to-end requires a real IDA, but two cheap
checks catch the most common breakages:

* ``compile`` validates the script parses (spotting syntax slip-ups
  introduced when refactoring shared helpers).
* Reading the file confirms it actually exists at the location the
  spawner advertises -- otherwise ``Spawner.open`` would happily issue
  ``idat -S<broken-path>`` and time out without explanation.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from ida_pro_mcp.plugin import readiness, session
from ida_pro_mcp.spawner.diagnostics import startup_warnings


def _bootstrap_path() -> Path:
    return Path(session.__file__).resolve().parent / "headless_bootstrap.py"


def test_bootstrap_script_exists_at_expected_location():
    assert _bootstrap_path().is_file()


def test_bootstrap_script_compiles():
    source = _bootstrap_path().read_text(encoding="utf-8")
    compile(source, str(_bootstrap_path()), "exec")


def test_bootstrap_script_advertises_session_id_arg():
    """The spawner relies on the script accepting ``--session-id``."""
    source = _bootstrap_path().read_text(encoding="utf-8")
    assert "--session-id" in source


def test_waits_for_jobs_enqueued_during_completion(monkeypatch):
    checks = iter([False, True])
    monkeypatch.setattr(readiness.ida_auto, "auto_wait", lambda: True)
    monkeypatch.setattr(readiness.ida_auto, "auto_is_ok", lambda: next(checks))
    assert readiness.wait_for_analysis(10) == 2


def test_cancelled_or_expired_analysis_never_publishes(monkeypatch):
    monkeypatch.setattr(readiness.ida_auto, "auto_wait", lambda: False)
    with pytest.raises(RuntimeError, match="cancelled"):
        readiness.wait_for_analysis(10)
    with pytest.raises(TimeoutError, match="still busy"):
        readiness.wait_for_analysis(0)


def test_startup_warning_scope_and_deduplication(tmp_path):
    log = tmp_path / "session.log"
    assert startup_warnings(log, 0) == ()
    prior = b"warning: previous database\n"
    log.write_bytes(prior + b"loading\n" + b"DATABASE IS CORRUPTED\n" * 3)
    assert startup_warnings(log, len(prior)) == ("3x DATABASE IS CORRUPTED",)
