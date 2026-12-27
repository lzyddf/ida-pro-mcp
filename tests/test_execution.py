"""End-to-end proxy scheduling, pagination and output limits."""
from __future__ import annotations

import asyncio
import inspect
import threading
from types import SimpleNamespace

import pytest
from jsonschema import validate

from ida_pro_mcp.execution import Dispatcher, transport_lifespan
from ida_pro_mcp.output import OutputStore
from ida_pro_mcp.plugin.caches import invalidate_all
from ida_pro_mcp.plugin.tools import functions, listings
from ida_pro_mcp.server import build_mcp_server
from ida_pro_mcp.spawner.coordination import client_id


class Backend:
    def __init__(self, handler):
        self.handler = handler

    def make_dispatch(self):
        return self.handler

    def list_sessions(self):
        return []


def test_disconnect_waits_for_cancelled_open_and_releases_private_pages():
    entered = threading.Event()
    resume = threading.Event()
    events = []
    outputs = OutputStore(1024)
    context = SimpleNamespace()
    app = SimpleNamespace(
        outputs=outputs, catalog=None, get_context=lambda: SimpleNamespace(request_context=context),
    )

    def open_worker():
        entered.set()
        assert resume.wait(4)
        events.append(("opened", client_id.get()))

    spawner = SimpleNamespace(disconnect=lambda: events.append(("disconnect", client_id.get())))

    async def exercise():
        other = outputs.put("other", "x", "text")
        async with transport_lifespan(spawner)(app) as state:
            context.lifespan_context = state
            owner = state["ida_client"]
            page = outputs.put(owner, "secret", "text")
            task = asyncio.create_task(Dispatcher().wrap(app, open_worker)())
            assert await asyncio.to_thread(entered.wait, 2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            asyncio.get_running_loop().call_later(0.01, resume.set)
        assert events == [("opened", owner), ("disconnect", owner)]
        assert outputs.read("other", other["output_id"], 0, 1)["content"] == "x"
        with pytest.raises(ValueError, match="expired"):
            outputs.read(owner, page["output_id"], 0, 3)

    asyncio.run(exercise())


def test_two_databases_progress_while_one_worker_is_blocked():
    first_started = threading.Event()
    resume = threading.Event()
    calls = []

    def dispatch(name, params, sid):
        calls.append(sid)
        if params["address"] == "0x1":
            first_started.set()
            assert resume.wait(4)
        return "aa"

    server = build_mcp_server(Backend(dispatch), include_unsafe=False)

    async def exercise():
        async def read(sid, addr):
            return await server.call_tool("read_bytes", {"session": sid, "address": addr, "size": 1})

        first = asyncio.create_task(read("a", "0x1"))
        assert await asyncio.to_thread(first_started.wait, 2)
        second = asyncio.create_task(read("a", "0x2"))
        try:
            await asyncio.wait_for(read("b", "0x3"), timeout=2)
            assert calls == ["a", "b"]
        finally:
            resume.set()
        await asyncio.gather(first, second)
        assert calls == ["a", "b", "a"]

    asyncio.run(exercise())


def test_output_pages_roundtrip_and_validate():
    content = "value = 42\n" * 500
    server = build_mcp_server(Backend(lambda *_: content), include_unsafe=False, output_limit=1024)

    async def exercise():
        tools = {tool.name: tool for tool in await server.list_tools()}
        _, page = await server.call_tool("decompile_function_text", {"function": "test", "session": "a"})
        validate(page, tools["decompile_function_text"].outputSchema)
        result = page["content"]
        while page["truncated"]:
            _, page = await server.call_tool(
                "read_output", {"output_id": page["output_id"], "offset": page["next_offset"]}
            )
            result += page["content"]
        assert result == content

    asyncio.run(exercise())


def test_output_is_private_and_bounded():
    store = OutputStore(1024, capacity=2000)
    page = store.put("a", "abc" * 400, "text")
    with pytest.raises(ValueError, match="unavailable"):
        store.read("b", page["output_id"], 0, 3)
    store.put("b", "xyz" * 400, "text")
    with pytest.raises(ValueError, match="expired"):
        store.read("a", page["output_id"], 0, 3)


@pytest.mark.parametrize("encoding,size", [("hex_compact", 513), ("hex_spaced", 206), ("base64", 769)])
def test_oversized_read_fails_before_dispatch(encoding, size):
    server = build_mcp_server(Backend(lambda *_: pytest.fail("unexpected worker call")), include_unsafe=False)
    server.outputs = OutputStore(1024, capacity=1024)
    args = {"address": "0x10", "size": size, "output_format": encoding}
    with pytest.raises(ValueError, match="output budget"):
        asyncio.run(server.call_tool("read_bytes", args))
    server.outputs.check_request_size("read_bytes", {**args, "size": size - 1})


def test_function_page_only_materializes_requested_rows(monkeypatch):
    visited = []

    def by_index(i):
        visited.append(i)
        return SimpleNamespace(start_ea=i)

    monkeypatch.setattr(functions.entries.ida_funcs, "get_func_qty", lambda: 100_000)
    monkeypatch.setattr(functions.entries.ida_funcs, "getn_func", by_index)
    monkeypatch.setattr(functions, "make_function", lambda ea: {"address": hex(ea)})
    page = inspect.unwrap(functions.list_functions)(10, 10)
    assert page["total"] == 100_000 and page["next_offset"] == 20
    assert visited == list(range(10, 20))


def test_listing_cache_refreshes_on_invalidation(monkeypatch):
    monkeypatch.setattr(listings.ida_bytes, "get_flags", lambda _: 0)
    monkeypatch.setattr(listings.ida_bytes, "is_code", bool)
    names = [(10, "one")]
    monkeypatch.setattr(listings.idautils, "Names", lambda: iter(names))
    monkeypatch.setattr(listings.idaapi, "get_func", lambda ea: None)
    invalidate_all()
    try:
        assert listings.global_rows()[0]["name"] == "one"
        names[0] = (10, "two")
        assert listings.global_rows()[0]["name"] == "one"
        invalidate_all()
        assert listings.global_rows()[0]["name"] == "two"
    finally:
        invalidate_all()


def test_string_page_reads_only_requested_rows_then_reuses_them(monkeypatch):
    reads = []

    class Strings:
        size = 40

        def __getitem__(self, index):
            reads.append(index)
            return SimpleNamespace(ea=index, length=1)

    monkeypatch.setattr(listings.idautils, "Strings", Strings)
    invalidate_all()
    try:
        page = inspect.unwrap(listings.list_strings)
        assert page(12, 2)["next_offset"] == 14
        assert page(12, 2)["total"] == 40
        assert reads == [12, 13]
        assert page(0, 10, "ea=13,")["total"] == 1
        assert sorted(reads) == list(range(40))
    finally:
        invalidate_all()
