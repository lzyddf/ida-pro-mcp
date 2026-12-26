"""Stand-in for the headless IDA process in the POSIX spawner tests."""
from __future__ import annotations

import os
import shlex
import signal
import sys
import time
from pathlib import Path


def _shutdown(_signum, _frame):
    raise SystemExit(0)


def main() -> int:
    print("fake idat started", file=sys.stderr, flush=True)
    autonomous, script, log, binary = sys.argv[1:]
    if autonomous != "-A" or not script.startswith("-S") or not log.startswith("-L"):
        raise ValueError("Unexpected idat arguments")
    bootstrap, session_id = script[2:].rsplit(" --session-id ", 1)
    if not Path(bootstrap).is_file():
        raise FileNotFoundError(bootstrap)
    (session_id,) = shlex.split(session_id)

    behavior = os.environ["FAKE_IDAT_BEHAVIOR"]
    if behavior == "exit":
        print("boom", file=sys.stderr, flush=True)
        return 7
    if behavior == "timeout":
        signal.pause()
        return 0

    sys.path.insert(0, os.environ["IDA_PRO_MCP_PACKAGE_ROOT"])
    from ida_pro_mcp.plugin import session

    base = Path(os.environ["FAKE_IDAT_SESSION_DIR"])
    session.base_dir = lambda: base
    if behavior == "slow":
        markers = base / "spawn_markers"
        markers.mkdir(exist_ok=True)
        (markers / str(os.getpid())).touch()
        time.sleep(0.5)

    # Install the handler before publishing readiness. The parent can close
    # the session as soon as it observes the sidecar.
    signal.signal(signal.SIGTERM, signal.SIG_IGN if behavior == "ignore_sigterm" else _shutdown)
    info = session.make_info(
        session_id=session_id,
        host="127.0.0.1",
        port=4321,
        pid=os.getpid(),
        idb_path=f"{binary}.i64",
        input_file=binary,
    )
    try:
        session.write(info)
        while True:
            signal.pause()
    finally:
        session.remove(session_id)


if __name__ == "__main__":
    sys.exit(main())
