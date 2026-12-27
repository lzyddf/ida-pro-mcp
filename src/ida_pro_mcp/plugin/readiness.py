"""Fence publication of a session on the state of the IDA analysis queues."""
from __future__ import annotations

import time

import ida_auto


def wait_for_analysis(timeout: float) -> int:
    deadline = time.monotonic() + timeout
    passes = 0
    while time.monotonic() < deadline:
        passes += 1
        if not ida_auto.auto_wait():
            raise RuntimeError("IDA auto-analysis was cancelled")
        if ida_auto.auto_is_ok():
            return passes
        # Finishing one pass can schedule additional type and usage analysis.
        if passes > 1:
            time.sleep(0.01)
    raise TimeoutError(f"IDA auto-analysis queues still busy after {passes} passes")
