"""Keep FastMCP responsive while synchronous IDA operations run in worker threads."""
from __future__ import annotations

import asyncio
import functools
import weakref
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import anyio

from .spawner.coordination import client_id


def transport_lifespan(spawner):
    @asynccontextmanager
    async def lifespan(mcp):
        owner = uuid4().hex
        try:
            yield {"ida_client": owner}
        finally:
            token = client_id.set(owner)
            try:
                if mcp.catalog:
                    mcp.catalog.loaded.pop(owner, None)
                if spawner is not None:
                    with anyio.CancelScope(shield=True):
                        await asyncio.to_thread(spawner.disconnect)
            finally:
                client_id.reset(token)

    return lifespan


def client_key(mcp) -> str:
    try:
        context = mcp.get_context().request_context
    except ValueError:  # Embedded callers using FastMCP.call_tool directly
        return ""
    return context.lifespan_context.get("ida_client", "")


class Dispatcher:
    """Scheduled operations for independent databases can proceed in parallel."""

    def __init__(self, list_sessions: Callable | None = None):
        self._list_sessions = list_sessions
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    def wrap(self, mcp, func: Callable, *, routed: bool = False) -> Callable:
        @functools.wraps(func)
        async def invoke(**params: Any) -> Any:
            token = client_id.set(client_key(mcp))
            try:
                if not routed:
                    return await asyncio.to_thread(func, **params)
                key = params.get("session")
                if key is None and self._list_sessions:
                    sessions = await asyncio.to_thread(self._list_sessions)
                    if len(sessions) == 1:
                        key = sessions[0].session_id
                        params["session"] = key
                lock = self._locks.setdefault(key or "", asyncio.Lock())
                await lock.acquire()
                # A cancelled request cannot interrupt a running native write. Keep
                # the slot until the worker finishes and never replay the operation.
                task = asyncio.create_task(asyncio.to_thread(func, **params))

                def finished(done: asyncio.Task) -> None:
                    lock.release()
                    if not done.cancelled():
                        done.exception()

                task.add_done_callback(finished)
                return await asyncio.shield(task)
            finally:
                client_id.reset(token)

        return invoke
