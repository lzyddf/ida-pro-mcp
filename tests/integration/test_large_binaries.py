"""Run against a directory containing only the selected unmodified binaries."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
from contextlib import ExitStack
from pathlib import Path
from time import perf_counter

import pytest

from ida_pro_mcp.comparison import comparison_tools
from ida_pro_mcp.server import build_mcp_server
from ida_pro_mcp.session_registry import SessionRegistry
from ida_pro_mcp.spawner import Spawner

from .large_support import Measurement, check_relations, digest, memory_mib, oracle


def samples():
    folder = os.environ.get("IDA_PRO_MCP_LARGE_SAMPLES")
    if not folder:
        return [pytest.param(None, marks=pytest.mark.skip(reason="set IDA_PRO_MCP_LARGE_SAMPLES"))]
    paths = [p for p in Path(folder).iterdir() if p.is_file() and not p.name.startswith(".")]
    if not paths:
        raise ValueError("The real binary corpus is empty")
    return sorted(paths, key=lambda p: (-p.stat().st_size, p.name))


async def exercise(app, sid, pid, stats):
    r = stats.result

    async def run(key, method, **kwargs):
        t = perf_counter()
        result = await app.call_tool(method, kwargs)
        stats.mark(key, t)
        value = result[1]
        if isinstance(value, dict) and "output_id" in value:
            parts = [value["content"]]
            while value["next_offset"] is not None:
                value = (await app.call_tool("read_output", {
                    "output_id": value["output_id"], "offset": value["next_offset"],
                }))[1]
                parts.append(value["content"])
            value = json.loads("".join(parts))
        return value["result"] if isinstance(value, dict) and set(value) == {"result"} else value

    async def call(key, method, **kwargs):
        return await run(key, method, session=sid, **kwargs)

    health = await call("health", "server_health")
    assert health["analysis_ready"]
    r.update(ida=health["ida_version"], processor=health["processor"])
    survey = await call("survey", "survey_binary", limit=3)
    assert survey["metadata"]["sha256"] == r["sha256"]
    n = r["functions"] = survey["function_count"]
    assert n > 0
    for group in ("functions", "strings", "globals"):
        first = await call(group + "_first", "list_" + group, count=10)
        assert first == await call(group + "_warm", "list_" + group, count=10)
        if group == "functions":
            assert first["total"] == n
    page = await call("middle", "list_functions", offset=n // 3, count=32)
    fn = min(page["data"], key=lambda f: abs(int(f["size"], 16) - 512))
    probe = await call("sample_probe", "server_health", probe_function=fn["address"], probe_max_size=4096)
    assert probe["analysis_ready"]
    stats.memory["before_index"] = memory_mib(pid)
    indexing = asyncio.create_task(call("index", "index_functions"))
    await asyncio.sleep(0.35)
    assert (await call("queued_health", "server_health"))["analysis_ready"]
    idx = await indexing
    assert idx["ready"] and idx["count"] == n
    stats.memory["after_index"] = memory_mib(pid)
    query = dict(count=5, sort_by="size", descending=True)
    for i in range(3):
        top = await call(f"query_{i}", "query_functions", **query)
        assert top["total"] == n and top["generation"] == idx["generation"]
    r["largest_size"] = top["data"][0]["size"]
    if r["largest_size"] > 1:
        limited = await call("limited_probe", "server_health", probe_function=top["data"][0]["address"],
                             probe_max_size=r["largest_size"] - 1)
        assert limited["probe_skipped"]
    # Measure equivalent total work as well as first-use latency.
    t = perf_counter()
    status = idx
    while not status["details_ready"]:
        previous = status
        status = (await app.call_tool("index_functions", {"session": sid, "batch_size": 2048}))[1]
        assert status["processed"] > previous["processed"] and status["generation"] == idx["generation"]
    stats.mark("remaining_profiles", t)
    stats.memory["after_full"] = memory_mib(pid)
    assert status["processed"] == n
    for i in range(2):
        diff = await run(f"self_compare_{i}", "compare_binaries", left_session=sid, right_session=sid,
                         offset=10 * i, count=10)
        assert set(diff["counts"]) <= {"unchanged", "unknown"}
        assert sum(diff["counts"].values()) == n
        r["self_compare_counts"] = diff["counts"]
    misses = [f"missing_{r['sha256']}_{i}" for i in range(20)]
    results = await call("miss_20", "lookup_functions", queries=misses)
    assert len(results) == len(misses) and all(item["error"] for item in results)
    await call("save", "save_database")
    assert status == await call("after_save", "get_index_status")
    assert top == await call("query_after_save", "query_functions", **query)
    await call("strings_after_save", "list_strings", count=10)


@pytest.mark.integration
@pytest.mark.parametrize("sample", samples(), ids=lambda p: p.name if p else "disabled")
def test_large_binary(tmp_path, sample):
    stats = Measurement(sample)
    binary = tmp_path / sample.name
    shutil.copyfile(sample, binary)
    startup = "open_cold"
    if directory := os.environ.get("IDA_PRO_MCP_LARGE_DATABASES"):
        saved = Path(directory) / sample.name / (sample.name + ".i64")
        if saved.is_file():
            shutil.copyfile(saved, Path(str(binary) + ".i64"))
            startup = "open_existing"
    spawner = Spawner(startup_timeout=1800)
    registry = SessionRegistry(timeout=900)
    app = build_mcp_server(registry, include_unsafe=True, spawner=spawner)
    t = perf_counter()
    result = spawner.open(binary)
    info = result.session
    try:
        assert not result.reused
        stats.mark(startup, t)
        stats.result["warnings"] = result.warnings
        stats.memory[startup] = memory_mib(info.pid)
        asyncio.run(exercise(app, info.session_id, info.pid, stats))
    finally:
        assert spawner.close(info.session_id, timeout=60)
        registry.invalidate(info.session_id)
    expected = oracle(binary, Path(info.idb_path))
    t = perf_counter()
    reopened = spawner.open(binary)
    try:
        stats.mark("reopen", t)
        call = registry.resolve(reopened.session.session_id).call
        assert call("survey_binary", {"limit": 0})["function_count"] == stats.result["functions"]
        check_relations(call, expected)
        stats.result.update(shared_edges=len(expected["edges"]), local_entries=len(expected["entries"]))
    finally:
        assert spawner.close(reopened.session.session_id, timeout=60)
    assert digest(binary) == digest(sample) == stats.result["sha256"]
    stats.save()


@pytest.mark.integration
@pytest.mark.skipif(not os.environ.get("IDA_PRO_MCP_PAIR_BINARY"), reason="set IDA_PRO_MCP_PAIR_BINARY")
def test_independent_databases_of_same_binary(tmp_path):
    source = Path(os.environ["IDA_PRO_MCP_PAIR_BINARY"])
    spawner = Spawner(startup_timeout=1800)
    registry = SessionRegistry(timeout=900)
    tools = {fn.__name__: fn for fn in comparison_tools(registry.make_dispatch())}
    sessions = []
    stats = Measurement(source)

    def close(sid):
        assert spawner.close(sid, timeout=60)

    with ExitStack() as stack:
        for label in ("left", "right"):
            folder = tmp_path / label
            folder.mkdir()
            path = folder / source.name
            shutil.copyfile(source, path)
            result = spawner.open(path)
            sid = result.session.session_id
            stack.callback(close, sid)
            assert not result.reused and sid not in sessions
            sessions.append(sid)
            client = registry.resolve(sid)
            assert client.call("get_metadata", {})["sha256"] == stats.result["sha256"]
            assert client.call("index_functions", {"full": True})["details_ready"]
        for page in range(3):
            start = perf_counter()
            diff = tools["compare_binaries"](*sessions, offset=10 * page, count=10)
            stats.mark(f"pair_page_{page}", start)
            assert set(diff["counts"]) <= {"unknown", "unchanged"}
            assert diff["counts"]["unchanged"] > 0
            stats.result["counts"] = diff["counts"]
    assert digest(source) == stats.result["sha256"]
    stats.result["file"] += ".pair"
    stats.save()
