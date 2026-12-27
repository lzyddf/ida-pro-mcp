"""Launch both isolated analysis modes with the requesting client's leases."""
from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import ExitStack
from contextvars import copy_context

from .macho_comparison import comparison_tool


def _wait_for_pair(spawner, tasks):
    """Keep the first worker leased while its partner finishes auto-analysis."""
    idle = getattr(spawner, "idle_timeout", 0)
    if not idle:
        return
    ready, pending = wait(tasks, return_when=FIRST_COMPLETED)
    while pending:
        for task in ready:
            if task.exception() is None:
                spawner.renew(task.result().session)
        _, pending = wait(pending, timeout=max(0.05, idle / 3))


def open_pair(spawner, dispatch, path: str, timeout: float | None, enabled_database=None, disabled_database=None):
    """Return both sessions for further inspection or release all leases on failure."""
    with ExitStack() as cleanup:
        tasks = []
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                for enabled, db in ((True, enabled_database), (False, disabled_database)):
                    tasks.append(pool.submit(
                        copy_context().run, spawner.open, path, timeout=timeout, eh_enabled=enabled, database=db,
                    ))
                _wait_for_pair(spawner, tasks)
        finally:
            for task in tasks:
                if task.exception() is None:
                    cleanup.callback(spawner.close, task.result().session.session_id)
        left, right = (task.result() for task in tasks)
        result = comparison_tool(dispatch)(left.session.session_id, right.session.session_id, count=10)
        if not result["left"]["eh_enabled"] or result["right"]["eh_enabled"]:
            raise RuntimeError("The two databases do not have the requested EH settings")
        cleanup.pop_all()
        return left, right, result
