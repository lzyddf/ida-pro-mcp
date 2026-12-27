"""In-IDA bootstrap for proxy-spawned ``idat -A`` processes.

This script runs **inside** a headless IDA Pro instance that the proxy CLI
launched via ``idat -A -S"<this-script> --session-id <id>" <binary>``. The
proxy waits for our sidecar to appear in :func:`session.sessions_dir` and
then dispatches JSON-RPC tool calls to the bound port.

Lifecycle:

1. Wait for IDA's auto-analysis to finish (``idc.auto_wait``); without this
   the LLM's first ``decompile_function`` call would race with the
   analyser and return half-baked output.
2. Bind the JSON-RPC HTTP server on an ephemeral port.
3. Install :mod:`plugin.idb_hooks` so cache invalidation flushes whenever
   tools mutate the database.
4. Install signal handlers before publishing the ready sidecar.
5. Serve requests on the main thread and poll the shutdown sentinel between requests.
6. On wake-up, remove the sidecar, stop the server, and ``ida_pro.qexit``.

Failure modes:

* Bad ``--session-id`` (empty / missing): we abort before binding so the
  proxy times out cleanly with no orphan port.
* Bind failure: :meth:`Server.bind` raises; we log to IDA's output window
  and ``qexit(1)`` so ``Popen.wait()`` on the proxy side observes a
  non-zero status.
* Anything raised below: best-effort sidecar removal in ``finally``,
  then ``qexit(1)``.

This file deliberately uses no relative imports inside ``ida_pro_mcp``
besides ``session`` -- IDA's batch invocation runs us before the parent
package's ``__init__`` has been loaded by anyone, and the import path is
arranged by the spawner via ``IDA_PRO_MCP_PACKAGE_ROOT``.
"""
from __future__ import annotations

import argparse
import atexit
import logging
import os
import signal
import sys

# The spawner sets this so we can ``import ida_pro_mcp`` without relying on
# IDA's ``site-packages`` knowing about the project. Stripping the
# environment variable in the parent doesn't break us either: ``import
# ida_pro_mcp`` still works if it was installed conventionally.
_PACKAGE_ROOT = os.environ.get("IDA_PRO_MCP_PACKAGE_ROOT")
if _PACKAGE_ROOT and _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)

import ida_ida
import ida_pro
import idc

from ida_pro_mcp.plugin import entries, idb_hooks, rpc_registry, session
from ida_pro_mcp.plugin.http_server import Server
from ida_pro_mcp.plugin.readiness import wait_for_analysis
from ida_pro_mcp.plugin.tools import load_tools
from ida_pro_mcp.policy import group_for
from ida_pro_mcp.spawner import kill_switch
from ida_pro_mcp.spawner.coordination import idle_expired

_log = logging.getLogger("ida_pro_mcp.headless")
if not _log.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("[MCP-headless] %(message)s"))
    _log.addHandler(_handler)
    _log.setLevel(logging.INFO)
    _log.propagate = False


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ida_pro_mcp.headless_bootstrap",
        description="Boot the IDA-side MCP server in headless mode.",
    )
    parser.add_argument(
        "--session-id",
        required=True,
        help="Session id chosen by the proxy; must match the sidecar filename.",
    )
    return parser.parse_args(argv)


def _install_signal_handlers(server: Server) -> None:
    """Signals run on the serving thread. Only set a flag from the handler."""
    def _handler(_signum: int, _frame: object) -> None:
        server.request_stop()

    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, _handler)
        except (OSError, ValueError):
            # ValueError on non-main thread or unsupported platform.
            _log.debug("could not install handler for %s", name)


def _cleanup(session_id: str, server: Server, sidecar_written: bool) -> None:
    """Idempotent teardown invoked from both ``finally`` and ``atexit``."""
    if sidecar_written:
        try:
            current = session.get(session_id)
            if current and current.pid == os.getpid():
                session.remove(session_id)
        except OSError as exc:
            _log.debug("sidecar removal failed: %s", exc)
    try:
        idb_hooks.uninstall()
    except Exception as exc:
        _log.debug("idb_hooks.uninstall failed: %s", exc)
    try:
        server.stop()
    except Exception as exc:
        _log.debug("server.stop failed: %s", exc)


class _BootstrapError(RuntimeError):
    """Raised by helpers when the bootstrap cannot proceed.

    Treated as a hard failure by :func:`main` -- it stops *server* (if any
    was bound), logs the message, and exits IDA with status 1 so the
    proxy's ``Popen.wait`` observes a non-zero status.
    """


def _wait_for_analysis() -> None:
    """Block until IDA's auto-analysis has stabilised.

    Skipping this races the analyser: the LLM's first ``decompile_function``
    call would hit half-baked function boundaries / type info. ``auto_wait``
    is the canonical "ready to query" gate Hex-Rays recommends for batch
    scripts, so we use it verbatim.
    """
    _log.info("auto_wait: waiting for analysis to complete")
    passes = wait_for_analysis(float(os.environ.get("IDA_MCP_ANALYSIS_TIMEOUT", "600")))
    _log.info("auto-analysis queues drained after %d pass(es)", passes)


def _bind_server() -> Server:
    """Construct + bind a :class:`Server`; raise on failure.

    The server is single-threaded by design: ``idat -A`` runs without a
    Qt event loop, so a worker-thread server would deadlock the moment
    any ``@idaread`` / ``@idawrite`` handler trampolined through
    ``execute_sync`` (the main thread, serving requests,
    would never service the queued callback). Running the request loop
    on the IDA main thread instead lets ``execute_sync`` short-circuit
    to a direct call and the deadlock disappears.
    """
    server = Server(rpc_token=os.environ.get("IDA_MCP_RPC_TOKEN"))
    try:
        server.bind()
    except OSError as exc:
        raise _BootstrapError(f"failed to bind RPC server: {exc}") from exc
    if server.bound_port is None:
        # Defensive: ``bind`` should have either raised or set the port,
        # but if a future refactor leaves it unset the proxy would just
        # spin waiting for a sidecar with port 0. Fail loud instead.
        server.stop()
        raise _BootstrapError("server reported no bound port after bind")
    return server


def _build_session_info(session_id: str, port: int) -> session.SessionInfo:
    """Collect IDA-side state into a :class:`SessionInfo` payload.

    The ``input_file`` check is the most common failure: ``idat -A`` was
    invoked without a target binary (e.g. a typo'd path the loader
    silently ignored). Surfacing this as ``_BootstrapError`` is friendlier
    than an empty sidecar that then makes the proxy's discovery code
    crash on the next dispatch.
    """
    input_file = os.environ.get("IDA_MCP_COPY_INPUT") or idc.get_input_file_path() or ""
    if not input_file:
        raise _BootstrapError("no input file loaded; cannot publish sidecar")
    idb_path = idc.get_idb_path() or input_file
    return session.make_info(
        session_id=session_id,
        host="127.0.0.1",
        rpc_token=os.environ.get("IDA_MCP_RPC_TOKEN"),
        idle_timeout=float(os.environ.get("IDA_MCP_IDLE_TIMEOUT", "0")),
        analysis_source=os.environ.get("IDA_MCP_ANALYSIS_SOURCE"),
        eh_enabled=_copy_eh(),
        port=port,
        pid=os.getpid(),
        idb_path=idb_path,
        input_file=input_file,
    )


def _publish_sidecar(info: session.SessionInfo) -> None:
    """Persist *info* so the proxy's :class:`SessionRegistry` discovers us."""
    try:
        session.write(info)
    except OSError as exc:
        raise _BootstrapError(f"failed to write session sidecar: {exc}") from exc


def _abort(server: Server | None, message: str) -> None:
    """Log *message*, best-effort stop *server*, then ``qexit(1)``.

    Centralises the early-exit pattern so :func:`main` reads as a flat
    sequence of "do this thing or abort" steps without duplicating the
    log + stop + qexit triplet at every failure site.
    """
    _log.error("%s", message)
    if server is not None:
        try:
            server.stop()
        except Exception:
            # Best-effort: if cleanup itself raises, the qexit(1) below
            # is still the right outcome -- we don't want to mask the
            # original error with a teardown failure.
            _log.debug("server.stop during abort raised", exc_info=True)
    ida_pro.qexit(1)


def _copy_eh() -> bool | None:
    if "IDA_MCP_COPY_EH" not in os.environ:
        return None
    return os.environ["IDA_MCP_COPY_EH"] == "1"


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(idc.ARGV[1:] if argv is None else argv)
    session_id: str = args.session_id

    load_tools()
    if "IDA_MCP_ALLOWED_METHODS" in os.environ:
        rpc_registry.allowed_methods = frozenset(os.environ["IDA_MCP_ALLOWED_METHODS"].split(","))
    requested = _copy_eh()
    if requested is not None:
        allowed = rpc_registry.allowed_methods
        rpc_registry.allowed_methods = frozenset(
            name for name in rpc_registry.methods
            if (allowed is None or name in allowed)
            and group_for(name, unsafe=rpc_registry.is_unsafe(name)) == "read"
        )
    try:
        _wait_for_analysis()
    except (RuntimeError, TimeoutError) as exc:
        _abort(None, str(exc))
        return
    if requested is not None and bool(ida_ida.inf_get_af2() & ida_ida.AF2_DOEH) != requested:
        _abort(None, "IDA did not apply the requested EH analysis setting")
        return
    entries.initialize()
    if requested is not None:
        from ida_pro_mcp.plugin.errors import IDAError
        from ida_pro_mcp.plugin.macho.database import snapshot

        try:
            snapshot()
        except IDAError as exc:
            _abort(None, str(exc))
            return

    try:
        server = _bind_server()
    except _BootstrapError as exc:
        _abort(None, str(exc))
        return

    idb_hooks.install()
    _install_signal_handlers(server)
    sentinel = kill_switch.kill_switch_path(session_id)

    try:
        if os.environ.get("IDA_MCP_FRESH") == "1":
            import ida_loader
            if not ida_loader.save_database(None, 0):
                raise _BootstrapError("Could not save the new database before replacing the previous one")
        info = _build_session_info(session_id, server.bound_port)
        _publish_sidecar(info)
    except _BootstrapError as exc:
        _abort(server, str(exc))
        return

    atexit.register(_cleanup, session_id, server, True)
    _log.info("session %s ready on port %d", session_id, server.bound_port)
    try:
        server.serve_in_current_thread(
            should_stop=lambda: sentinel.exists() or idle_expired(info, server.last_activity)
        )
    finally:
        atexit.unregister(_cleanup)
        kill_switch.cleanup(session_id)
        _cleanup(session_id, server, sidecar_written=True)
        ida_pro.qexit(0)


if __name__ == "__main__":
    main()
