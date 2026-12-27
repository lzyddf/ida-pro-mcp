"""Live, disposable cross-architecture IDBs. Set IDA_PRO_MCP_ARCH_TESTS=1 to run."""
from __future__ import annotations

import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
from zipfile import ZipFile

import pytest

from ida_pro_mcp.client import IDARpcClient
from ida_pro_mcp.comparison import comparison_tools
from ida_pro_mcp.plugin.elf_layout import parse_layout
from ida_pro_mcp.plugin.jsonrpc import RemoteJSONRPCError
from ida_pro_mcp.session_registry import SessionRegistry
from ida_pro_mcp.spawner import Spawner

SAMPLES = Path(__file__).resolve().parents[1] / "fixtures" / "architectures" / "samples.zip"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("IDA_PRO_MCP_ARCH_TESTS") != "1", reason="enable IDA_PRO_MCP_ARCH_TESTS"),
]


@contextmanager
def database(tmp_path: Path, filename: str):
    with ZipFile(SAMPLES) as archive:
        sample = archive.read(filename)
    path = tmp_path / filename
    path.write_bytes(sample)
    spawner = Spawner(startup_timeout=60)
    result = spawner.open(path)
    info = result.session
    assert not result.reused
    try:
        client = IDARpcClient(host=info.host, port=info.port, rpc_token=info.rpc_token, timeout=30)
        assert client.call("get_metadata", {})["sha256"] == hashlib.sha256(sample).hexdigest()
        yield client, info
        assert Path(client.call("save_database", {})).is_file()
    finally:
        assert spawner.close(info.session_id, timeout=15)
        assert Path(info.idb_path).is_file()
        assert path.read_bytes() == sample


@pytest.mark.parametrize(
    ("filename", "values"),
    [("x64.elf", [8, 0x567, 0x1234]), ("ppc32be.elf", [1, 0x234, 0x5678])],
)
def test_bitfield_layout_and_flexible_tail(tmp_path, filename, values):
    with database(tmp_path, filename) as (client, _):
        client.call("declare_c_type", {
            "c_declaration": "struct Fields { unsigned int a:4; unsigned int b:12; unsigned int c:16; char tail[]; };"
        })
        names = client.call("list_globals", {"filter": "marker"})["data"]
        address = next(item["address"] for item in names if item["name"] == "marker")
        fields = client.call("get_structure_at_address", {"address": address, "struct_name": "Fields"})["members"]
        assert [int(f["value"].split()[0], 16) for f in fields[:3]] == values
        assert [f["bit_size"] for f in fields[:3]] == [4, 12, 16]
        assert fields[1]["bit_offset"] == 4
        assert [f["size"] for f in fields] == [1, 2, 2, 0]
        assert fields[-1]["value"] == "<unknown size>"


@pytest.mark.parametrize("filename", ["x86.elf", "x64.elf", "arm64.elf"])
def test_global_type_matches_database_compiler(tmp_path, filename):
    with database(tmp_path, filename) as (client, _):
        client.call("declare_c_type", {"c_declaration": "struct WidthProbe { unsigned long value; };"})
        member = client.call("get_structure", {"name": "WidthProbe"})["members"][0]
        width = int(member["size"], 16)
        assert width in (4, 8)
        for name, size in (("unsigned long", width), ("uint32_t", 4)):
            client.call("set_global_variable_type", {"target": "wide", "new_type": name})
            value = client.call("get_global_variable_value", {"target": "wide"})
            assert int(value, 16) == 0x1020304050607080 & ((1 << (size * 8)) - 1)


def test_local_type_after_prototype_and_failed_parse(tmp_path):
    with database(tmp_path, "x64.elf") as (client, _):
        client.call("set_function_prototype", {"function": "middle", "prototype": "int middle(int reading);"})
        args = {"function": "middle", "variable_name": "reading"}
        client.call("set_local_variable_type", {**args, "new_type": "unsigned int"})
        code = client.call("decompile_function_text", {"function": "middle"})
        assert "unsigned int reading" in code
        with pytest.raises(RemoteJSONRPCError) as exc:
            client.call("set_local_variable_type", {**args, "new_type": "unknown_type?"})
        assert exc.value.data["kind"] == "parse_failed"
        assert client.call("decompile_function_text", {"function": "middle"}) == code


@pytest.mark.parametrize("filename", ["sensor-0.elf", "sensor-1200.elf"])
def test_avr_split_entry_matches_entire_elf_symbol(tmp_path, filename):
    with database(tmp_path, filename) as (client, info):
        raw = Path(info.input_file).read_bytes()
        offset, length = parse_layout(raw).avr_entry
        functions = client.call("list_functions", {"count": 0})
        assert {fn["name"] for fn in functions["data"]} == {"scale_value", "integrate", "average", "panel_start"}
        assert functions["total"] == 4
        profile = client.call("get_function_profile", {"function": "panel_start"})
        assert profile["digest_complete"] and profile["code_bytes"] == length
        assert profile["digest"] == hashlib.sha256(raw[offset:offset + length]).hexdigest()
        assert set(profile["callees"]) == {"average", "integrate"}


def test_avr_wide_code_bytes_and_comparison(tmp_path):
    tools = {fn.__name__: fn for fn in comparison_tools(SessionRegistry().make_dispatch())}
    with database(tmp_path, "avr.elf") as (a, left), database(tmp_path, "avrother.elf") as (b, right):
        digests = []
        for client, info in ((a, left), (b, right)):
            profile = client.call("get_function_profile", {"function": "leaf"})
            # The linker places .text at file offset 0x400. leaf is 13 AVR words.
            code = Path(info.input_file).read_bytes()[0x400:0x41a]
            assert profile["code_bytes"] == len(code) == 26 and int(profile["size"], 16) == 13
            assert profile["digest_complete"]
            assert profile["digest"] == hashlib.sha256(code).hexdigest()
            digests.append(profile["digest"])
        assert digests[0] != digests[1]
        pair = {"left_session": left.session_id, "right_session": right.session_id}
        result = tools["compare_functions"](**pair, left_function="leaf", right_function="leaf")
        assert not result["identical_bytes"]
        changes = tools["compare_binaries"](**pair)["data"]
        assert any(item["change"] == "modified" and item["left"]["name"] == "leaf" for item in changes)


def test_dos16_structure_pointer_does_not_consume_next_field(tmp_path):
    with database(tmp_path, "dos16.com") as (client, _):
        segment = client.call("list_segments", {})[0]
        address = hex(int(segment["start"], 16) + 32)
        assert client.call("read_bytes", {"address": address, "size": 4}) == "34127856"
        client.call("declare_c_type", {"c_declaration": "struct DemoPointer { char *value; unsigned short tail; };"})
        result = client.call("get_structure_at_address", {"address": address, "struct_name": "DemoPointer"})
        metadata = client.call("get_metadata", {})
        assert metadata["address_bits"] == metadata["pointer_bits"] == 16
        _check_decompiler(client, "dos16", "start")
        pointer, tail = result["members"]
        assert pointer["size"] == 2 and pointer["value"] == "0x1234"
        assert tail["offset"] == "0x2" and tail["value"].startswith("0x5678")

# Per-configuration expectations are independent of IDA's inferred types.
ELF_TARGETS = {
    "x86": (32, "little"), "x64": (64, "little"),
    "armv7": (32, "little"), "thumb2": (32, "little"),
    "arm64": (64, "little"), "arm64be": (64, "big"),
    "mips32le": (32, "little"), "mips32be": (32, "big"),
    "mips64le": (64, "little"), "mips64be": (64, "big"),
    "ppc32be": (32, "big"), "ppc64le": (64, "little"), "ppc64be": (64, "big"),
    "rv32": (32, "little"), "rv64": (64, "little"),
    "sparc64": (64, "big"), "s390x": (64, "big"),
    "msp430": (16, "little"), "avr": (16, "little"),
}


def _check_decompiler(client, arch, target):
    initial = client.call("server_health", {})
    assert not initial["hexrays_ready"]
    assert initial["decompiler_status"] in {"unverified", "unavailable"}
    assert initial["last_decompilation"] is None
    health = client.call("server_health", {"probe_function": target})
    status = health["decompiler_status"]
    assert health["last_decompilation"]["status"] == status
    assert client.call("get_metadata", {})["decompiler_status"] == status
    if status == "ready":
        assert health["hexrays_initialized"] and health["hexrays_ready"]
        assert len(client.call("decompile_function_text", {"function": target})) > 20
        return
    # These targets have no installed decompiler on the reference installations.
    # An actual decompiler error on a supported target must fail the regression.
    if arch == "rv32" and health["ida_version"].startswith("9.0"):
        assert status == "license_unavailable"
    else:
        assert arch in {"sparc64", "s390x", "msp430", "avr", "dos16"}, health
        assert status in {"unavailable", "unsupported_architecture"}
    assert not health["hexrays_ready"]
    with pytest.raises(RemoteJSONRPCError) as error:
        client.call("decompile_function_text", {"function": target})
    assert error.value.data["kind"] == "decompiler_unavailable"


def _check_calls(client, arch, functions):
    leaf, middle, other, entry = (functions[name]["address"] for name in ("leaf", "middle", "other", "fixture_entry"))
    targets = client.call("get_callees", {"function": middle})
    assert [callee["address"] for callee in targets] == [leaf]
    incoming = client.call("get_callers", {"function": leaf})
    assert {fn["address"] for fn in incoming} == {middle, other} and len(incoming) == 2
    refs = client.call("get_xrefs_to", {"address": leaf})
    assert len([ref for ref in refs if ref["type"] == "code"]) >= 3
    if arch == "avr":
        for ref in refs:
            if ref["type"] == "code":
                outgoing = client.call("get_xrefs_from", {"address": ref["address"]})
                assert leaf in {row["address"] for row in outgoing if row["type"] == "code"}
    if arch.startswith("ppc64"):
        local = functions["leaf"]["local_entry"]
        assert int(local, 16) == int(leaf, 16) + 8  # ELFv2 fixture st_other = 0x60
        assert targets[0]["alternate_targets"] == [local]
        assert sum(ref.get("target") == local for ref in refs) == 3
        body = functions["middle"]["local_entry"]
        assert client.call("get_function", {"function": body}) == functions["middle"]
    graph = client.call("get_call_graph", {"function": entry, "max_depth": 2})
    assert {(e["source"], e["target"]) for e in graph["edges"]} == {
        (entry, middle), (entry, other), (middle, leaf), (other, leaf),
    }
    index = client.call("index_functions", {})
    assert index["ready"] and index["count"] == len(functions)
    rows = client.call("query_functions", {"calls_all": ["leaf"]})["data"]
    assert {row["address"] for row in rows} == {middle, other}


@pytest.mark.parametrize("arch", ELF_TARGETS)
def test_elf_analysis(tmp_path, arch):
    pointer_bits, order = ELF_TARGETS[arch]
    with database(tmp_path, arch + ".elf") as (client, info):
        survey = client.call("survey_binary", {"limit": 1})
        meta = survey["metadata"]
        assert meta["pointer_bits"] == pointer_bits
        assert meta["address_bits"] == meta["bitness"] == max(pointer_bits, 32)
        assert meta["byte_order"] == order
        assert meta["code_byte_bits"] == (16 if arch == "avr" else 8)
        assert meta["data_byte_bits"] == 8
        assert "abi" in meta
        if arch.startswith("ppc64"):
            assert meta["abi"] == "elfv2"
        assert client.call("server_health", {})["pid"] == info.pid
        page = client.call("list_functions", {"count": 0})
        functions = {fn["name"]: fn for fn in page["data"]}
        assert page["total"] == len(functions) == survey["function_count"]
        assert {"middle", "leaf", "other", "fixture_entry"} <= functions.keys()
        if arch == "avr":
            assert functions["fixture_entry"]["address"] == "0x44e"
            assert "fixture_entry" in {fn["name"] for fn in client.call("get_entry_points", {})}
        middle = functions["middle"]["address"]
        assert client.call("get_function", {"function": hex(int(middle, 16) + 1)})["address"] == middle
        _check_calls(client, arch, functions)
        cfg = client.call("get_function_cfg", {"function": "middle"})["blocks"]
        assert any(len(node["successors"]) >= 2 for node in cfg)
        by_id = {block["id"]: block for block in cfg}
        for block in cfg:
            for succ in block["successors"]:
                assert block["id"] in by_id[succ]["predecessors"]
        assert len(client.call("disassemble_function", {"function": middle})["lines"]) >= 4
        assert len(client.call("disassemble_function_text", {"function": middle}).splitlines()) >= 4
        detail = client.call("analyze_function", {"function": middle, "include": ["callers", "callees", "basic_blocks"]})
        assert len(detail["callers"]) == len(detail["callees"]) == 1
        assert detail["basic_blocks"] == cfg
        batch = client.call("lookup_functions", {"queries": ["leaf", "absent_symbol", "other"]})
        assert batch[0]["function"] and batch[1]["error"] and batch[2]["function"]
        profile = client.call("get_function_profile", {"function": "middle"})
        assert profile["digest_complete"] and len(profile["digest"]) == 64
        globals_by_name = {row["name"]: row["address"] for row in client.call("list_globals", {"count": 0})["data"]}
        for symbol, kind, value in [
            ("marker", "dword", "0x12345678"), ("wide", "qword", "0x1020304050607080"),
            ("record", {16: "word", 32: "dword", 64: "qword"}[pointer_bits], globals_by_name["marker"]),
        ]:
            assert client.call("read_value", {"address": globals_by_name[symbol], "kind": kind}) == value
        assert client.call("get_global_variable_value", {"target": "marker"}) == "0x12345678"
        blob = globals_by_name["bytes_fixture"]
        assert client.call("read_bytes", {"address": blob, "size": 17}) == "f7b231b231b25e182837a754fea4834256"
        hits = client.call("find_bytes", {
            "pattern": "B? ?1 B2", "start_address": blob, "end_address": hex(int(blob, 16) + 17),
        })
        assert hits["addresses"] == [hex(int(blob, 16) + n) for n in (1, 3)]
        _check_decompiler(client, arch, "middle")
