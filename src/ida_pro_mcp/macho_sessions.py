"""Launch both isolated analysis modes with the requesting client's leases."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from contextvars import copy_context

from .macho_comparison import comparison_tool


def open_pair(spawner, dispatch, path: str, timeout: float | None, enabled_database=None, disabled_database=None):
    """Return both sessions for further inspection or release all leases on failure."""
    with ExitStack() as cleanup:
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks = [
                pool.submit(copy_context().run, spawner.open, path, timeout=timeout, eh_enabled=enabled, database=db)
                for enabled, db in ((True, enabled_database), (False, disabled_database))
            ]
        for task in tasks:
            if task.exception() is None:
                cleanup.callback(spawner.close, task.result().session.session_id)
        left, right = (task.result() for task in tasks)
        result = comparison_tool(dispatch)(left.session.session_id, right.session.session_id, count=10)
        if not result["left"]["eh_enabled"] or result["right"]["eh_enabled"]:
            raise RuntimeError("The two databases do not have the requested EH settings")
        cleanup.pop_all()
        return left, right, result
