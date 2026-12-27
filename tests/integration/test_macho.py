"""Exercise paired, private Mach-O databases with an independent address-set oracle."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import time
from pathlib import Path

import pytest

from ida_pro_mcp.plugin.jsonrpc import RemoteJSONRPCError
from ida_pro_mcp.plugin.macho.reader import read_image
from ida_pro_mcp.plugin.macho.unwind import read_unwind
from ida_pro_mcp.server import build_mcp_server
from ida_pro_mcp.session_registry import SessionRegistry
from ida_pro_mcp.spawner import Spawner

from .large_support import digest

CORPUS = Path(__file__).parents[1] / "fixtures" / "macho" / "corpus.json"


def _samples():
    folder = os.environ.get("IDA_PRO_MCP_MACHO_SAMPLES")
    if not folder:
        return [pytest.param(None, marks=pytest.mark.skip(reason="set IDA_PRO_MCP_MACHO_SAMPLES"))]
    paths = sorted(p for p in Path(folder).iterdir() if p.is_file() and not p.name.startswith("."))
    if not paths:
        raise ValueError("No Mach-O samples selected")
    return paths


def _fingerprint(rows):
    return hashlib.sha256(json.dumps(sorted(rows), separators=(",", ":")).encode()).hexdigest()


def _paged(call, name):
    cursor = 0
    while True:
        page = call(name, {"offset": cursor, "count": 4096})
        yield from page["data"]
        cursor = page["next_offset"]
        if cursor is None:
            return


def _verify(call, summary, expected, native_heads):
    base = int(summary["base"], 16)
    start = time.perf_counter()
    entries = [int(row["address"], 16) - base for row in _paged(call, "list_macho_function_starts")]
    elapsed = time.perf_counter() - start
    assert len(entries) == summary["linker_entries"] == len(set(entries)) and entries
    assert entries == sorted(entries)
    native = {int(row["address"], 16) - base for row in _paged(call, "list_functions")}
    assert len(native) == summary["native_functions"]
    if native_heads is not None:
        assert native == native_heads
    counts = summary["counts"]
    assert len(native.intersection(entries)) == counts["matched"]
    assert counts["matched"] + counts["missing"] + counts["merged"] == len(entries)
    pads = [(int(p["owner"], 16) - base, int(p["address"], 16) - base)
            for p in _paged(call, "list_landing_pads")]
    assert len(pads) == summary["landing_pads"]
    assert len({addr for _, addr in pads} & native) == counts["landing_pad"]
    if expected:
        assert _fingerprint(entries) == expected["starts_digest"]
        assert _fingerprint(pads) == expected["pads_digest"]
        assert summary["lsda_descriptors"] == summary["decoded_descriptors"] == expected["lsda"]
        assert summary["unwind_status"] == "ok"
    if pads:
        owner, pad = pads[len(pads) // 2]
        sites = call("get_landing_pad_sites", {"address": hex(base + pad), "count": 1})
        assert sites["data"] and sites["owner"] == hex(base + owner)
        logical = call("get_logical_function", {"address": hex(base + pad)})
        assert logical["address"] == sites["owner"] and logical["at_landing_pad"]
    for kind in ("merged", "missing", "landing_pad"):
        page = call("audit_function_boundaries", {"kind": kind, "count": 3})
        assert page["total"] == counts[kind]
        for row in page["data"]:
            if kind == "merged":
                assert row["ida_function"] != row["address"] and "fallthrough" in row["evidence"]
            if kind == "landing_pad":
                assert "handler_for" in row
    assert not call("get_index_status", {})["ready"]
    with pytest.raises(RemoteJSONRPCError, match="permission_denied"):
        call("save_database", {})
    return native, elapsed


async def _run(source, options, expected, reference):
    registry = SessionRegistry(timeout=600)
    spawner = Spawner(startup_timeout=3600)
    app = build_mcp_server(registry, include_unsafe=True, spawner=spawner)
    sessions = []
    result = {}
    try:
        started = time.perf_counter()
        pair = (await app.call_tool("open_macho_pair", {"path": str(source), **options}))[1]
        result["open_pair_seconds"] = round(time.perf_counter() - started, 4)
        heads = []
        for key in ("enabled", "disabled"):
            info = pair[key]
            sid = info["session_id"]
            sessions.append(sid)
            assert not info["reused"] and Path(info["input_file"]) != source
            assert Path(info["analysis_source"]) == source
            call = registry.resolve(sid).call
            summary = call("get_macho_summary", {})
            assert summary["eh_enabled"] == info["eh_enabled"] == (key == "enabled")
            native, seconds = _verify(call, summary, expected, reference.get(key))
            heads.append(native)
            result[key] = dict(summary, list_seconds=round(seconds, 4))
        assert sessions[0] != sessions[1]
        assert result["enabled"]["slice_sha256"] == result["disabled"]["slice_sha256"]
        assert result["enabled"]["linker_entries"] == result["disabled"]["linker_entries"]
        assert result["enabled"]["landing_pads"] == result["disabled"]["landing_pads"]
        comparison = pair["comparison"]
        assert comparison["eh_differs"]
        assert comparison["left_only"] == len(heads[0] - heads[1])
        assert comparison["right_only"] == len(heads[1] - heads[0])
        assert comparison["shared_heads"] == len(heads[0] & heads[1])
        result["difference"] = comparison["total"]
        started = time.perf_counter()
        again = (await app.call_tool("compare_macho_analyses", {
            "left_session": sessions[0], "right_session": sessions[1], "offset": 1, "count": 2,
        }))[1]
        result["compare_seconds"] = round(time.perf_counter() - started, 4)
        assert again["total"] == len(heads[0] ^ heads[1])
        assert again["data"] == comparison["data"][1:3]
    finally:
        try:
            for sid in sessions:
                closed = (await app.call_tool("close_file", {"session": sid}))[1]
                assert closed["graceful"]
        finally:
            spawner.disconnect()
    return result


@pytest.mark.integration
@pytest.mark.parametrize("sample", _samples(), ids=lambda p: p.name if p else "disabled")
def test_macho_readonly_pair(sample, tmp_path):
    source = tmp_path / sample.name
    shutil.copyfile(sample, source)
    checksum = digest(source)
    expected = next((entry for entry in json.loads(CORPUS.read_text()) if entry["sha256"] == checksum), None)
    if expected:
        data = source.read_bytes()
        unwind = read_unwind(data, read_image(data))
        assert _fingerprint((p.owner, p.address, *site) for p in unwind.pads for site in p.sites) == expected["sites_digest"]
        del data, unwind
    # A normal open next to this file would attempt to load or replace the sentinel.
    sentinel = Path(str(source) + ".i64")
    sentinel.write_bytes(os.urandom(1024))
    evidence = {}
    options = {}
    protected = [source, sentinel]
    for key, suffix in (("enabled", "ON"), ("disabled", "OFF")):
        if folder := os.environ.get("IDA_PRO_MCP_MACHO_" + suffix):
            case = Path(folder).resolve() / sample.name
            db = case / (sample.name + ".i64")
            options[key + "_database"] = str(db)
            protected.append(db)
            if (case / "heads.json").is_file():
                evidence[key] = set(json.loads((case / "heads.json").read_text()))

    def stamps():
        return [(p.stat().st_mtime_ns, digest(p)) for p in protected]

    before = stamps()
    try:
        result = asyncio.run(_run(source.resolve(), options, expected, evidence))
    finally:
        assert stamps() == before
        assert set(tmp_path.iterdir()) == {source, sentinel}
    result.update(file=sample.name, sha256=checksum, saved_databases=len(options))
    if folder := os.environ.get("IDA_PRO_MCP_BENCH_DIR"):
        dest = Path(folder)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / (sample.name + ".macho.json")).write_text(json.dumps(result, indent=2), encoding="utf-8")
