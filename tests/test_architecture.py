"""Architecture-specific regressions that also run with the SDK stubs."""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from ida_pro_mcp.comparison import binary_changes
from ida_pro_mcp.plugin import decomp, entries, memory, ranges
from ida_pro_mcp.plugin.analysis import profiles
from ida_pro_mcp.plugin.elf_layout import ElfLayout, _msp430_pointer_bits, parse_layout, read_layout
from ida_pro_mcp.plugin.errors import IDAError
from ida_pro_mcp.plugin.tools import functions
from ida_pro_mcp.plugin.tools.database import server_health
from ida_pro_mcp.plugin.tools.structures import _read_member_value


@pytest.mark.parametrize(("width", "octets"), [(1, 2), (2, 4), (3, 6)])
def test_instruction_length_uses_address_units(monkeypatch, width, octets):
    monkeypatch.setattr(ranges.ida_idaapi, "BADADDR", 2**64 - 1)
    monkeypatch.setattr(memory.ida_bytes, "bytesize", lambda _: width)
    data = bytes.fromhex("20910020aabb")
    monkeypatch.setattr(memory.ida_bytes, "get_bytes_and_mask", lambda ea, n: (data[:n], b"\xff"))
    assert memory.read_instruction(0x400, 2) == data[:octets]


@pytest.mark.parametrize(("big", "value"), [(False, 0x56), (True, 0x65)])
def test_bitfield_reads_only_the_bytes_it_spans(monkeypatch, big, value):
    def read(ea, size):
        assert (ea, size) == (0x120, 2)
        return b"\x66\x55"

    monkeypatch.setattr(memory, "read_exact", read)
    monkeypatch.setattr(memory.ida_ida, "inf_is_be", lambda: big)
    assert memory.read_bitfield(0x120, 4, 8) == value


def test_incomplete_profile_cannot_be_classified_as_unchanged(monkeypatch):
    row = {"address": "0x400", "name": "leaf", "size": "0x2"}
    monkeypatch.setattr(profiles, "get_function", lambda ea: row)
    monkeypatch.setattr(profiles, "code_items", lambda start: [start, start + 1])
    monkeypatch.setattr(profiles, "string_index", dict)
    monkeypatch.setattr(profiles, "basic_blocks", lambda _: [])
    monkeypatch.setattr(profiles, "get_analysis_func", lambda ea: SimpleNamespace(start_ea=ea))
    monkeypatch.setattr(profiles.idautils, "DecodeInstruction", lambda _: None)
    result = profiles.profile(0x400)
    assert not result["digest_complete"] and not result["digest"]
    assert binary_changes([result], [result], False)["counts"] == {"unknown": 1}


@pytest.mark.parametrize("size", [1, 2, 3, 4, 6, 8, 16])
@pytest.mark.parametrize("order", ["big", "little"])
def test_pointer_width_is_a_property_of_the_member(monkeypatch, size, order):
    raw = bytes(range(1, size + 1))

    def read(ea, width):
        assert (ea, width) == (0x120, size)
        return raw

    monkeypatch.setattr(memory, "read_exact", read)
    monkeypatch.setattr(memory.ida_ida, "inf_is_be", lambda: order == "big")
    member = SimpleNamespace(is_ptr=lambda: True)
    assert _read_member_value(0x120, member, size) == f"0x{int.from_bytes(raw, order):0{size * 2}X}"


def test_callers_cover_referenced_interior_heads(monkeypatch):
    monkeypatch.setattr(entries.ida_funcs, "get_fchunk", lambda _: None)
    monkeypatch.setattr(entries.idautils, "FuncItems", lambda _: [0x400, 0x404, 0x408])
    monkeypatch.setattr(entries.ida_bytes, "has_xref", bool)
    monkeypatch.setattr(entries.ida_bytes, "get_flags", lambda address: address != 0x404)
    refs = {0x400: [], 0x408: [0x1000, 0x1004, 0x1100]}
    monkeypatch.setattr(functions.idautils, "CodeRefsTo", lambda target, flow: refs[target])
    monkeypatch.setattr(functions.idautils, "DecodeInstruction", lambda ea: ea)
    monkeypatch.setattr(functions.ida_idp, "is_call_insn", lambda ea: ea != 0x1100)
    caller = {"address": "0x1000", "name": "caller", "size": "0x100"}
    monkeypatch.setattr(functions, "make_function", lambda *a, **kw: caller)
    assert functions.callers_at(0x400) == [caller]


@pytest.mark.parametrize("bad", [b"", b"\x7fELF" + bytes(100), b"\x7fELF\x02\x01" + b"\xff" * 100])
def test_invalid_elf_layout_falls_back_to_database(bad):
    assert parse_layout(bad) == ElfLayout()


def test_attributes_can_follow_large_unknown_vendor_and_other_scopes():
    def block(payload):
        return (len(payload) + 4).to_bytes(4, "little") + payload

    def subsection(kind, fields):
        return bytes([kind]) + (len(fields) + 5).to_bytes(4, "little") + fields

    header = b"A" + block(b"another\0" + bytes(2048))
    for model, bits in [(1, 16), (2, 32), (3, 32)]:
        vendor = b"mspabi\0" + subsection(2, b"\x08\x01") + subsection(1, bytes([4, 1, 8, model]))
        data = header + block(vendor)
        assert _msp430_pointer_bits(data) == bits
        assert _msp430_pointer_bits(data[:-1]) is None
        assert _msp430_pointer_bits(data, end=len(header)) is None
    assert _msp430_pointer_bits(b"A" + bytes(4)) is None


def test_instruction_digest_joins_runs_but_skips_gaps(monkeypatch):
    from ida_pro_mcp.plugin.analysis import digest

    reads = []

    def read(ea, units):
        reads.append((ea, units))
        return bytes(range(ea, ea + units))

    monkeypatch.setattr(digest, "read_instruction", read)
    state = digest.InstructionDigest()
    for ea, size in [(0, 2), (2, 3), (9, 1)]:
        state.append(ea, size)
    state.flush()
    assert reads == [(0, 5), (9, 1)]
    assert state.size == 6 and state.digest.digest() == hashlib.sha256(bytes([0, 1, 2, 3, 4, 9])).digest()


def test_local_entry_requires_two_contiguous_parts(monkeypatch):
    funcs = {0x200: SimpleNamespace(start_ea=0x200, end_ea=0x210),
             0x210: SimpleNamespace(start_ea=0x210, end_ea=0x300)}
    monkeypatch.setattr(entries, "_layout", ElfLayout(local_entries={0x100: 0x110}))
    monkeypatch.setattr(entries.ida_loader, "get_fileregion_ea", lambda offset: offset + 0x100)
    monkeypatch.setattr(entries.ida_funcs, "get_func", funcs.get)
    entries.entry_map.cache_clear()
    try:
        assert entries.canonical(0x210) == 0x200
        assert entries.parts(0x200) == (0x200, 0x210)
        funcs[0x200].end_ea -= 4
        entries.entry_map.cache_clear()
        assert entries.canonical(0x210) == 0x210
    finally:
        entries.entry_map.cache_clear()


def test_fixture_layouts_are_readable_without_an_ida_license(tmp_path):
    bundle = Path(__file__).parent / "fixtures" / "architectures" / "samples.zip"
    with ZipFile(bundle) as samples:
        assert samples.testzip() is None
        assert len(samples.namelist()) == 23
        for filename in ("ppc64be.elf", "ppc64le.elf"):
            data = samples.read(filename)
            layout = parse_layout(data)
            assert len(layout.local_entries) == 4
            assert {local - start for start, local in layout.local_entries.items()} == {8}
        assert parse_layout(samples.read("msp430.elf")).data_pointer_bits == 16
        assert parse_layout(samples.read("avr.elf")).data_pointer_bits == 16
        assert parse_layout(samples.read("ppc32be.elf")).local_entries == {}
    path = tmp_path / "input.elf"
    path.write_bytes(data)
    fingerprint = hashlib.sha256(data).digest()
    assert read_layout(str(path), fingerprint) == layout
    path.write_bytes(data + b"changed")
    assert read_layout(str(path), fingerprint) == ElfLayout()
    path.unlink()
    assert read_layout(str(path), fingerprint) == ElfLayout()


def test_hexrays_initialization_is_distinct_from_usable_license(monkeypatch):
    monkeypatch.setattr(decomp, "_status", "not_checked")
    monkeypatch.setattr(decomp, "_last_attempt", None)
    monkeypatch.setattr(decomp, "_cache_invalidated", False)
    monkeypatch.setattr(decomp.ida_hexrays, "init_hexrays_plugin", lambda: True)
    monkeypatch.setattr(decomp.ida_hexrays, "MERR_LICENSE", -5)
    monkeypatch.setattr(decomp.ida_hexrays, "hexrays_failure_t", lambda: SimpleNamespace(code=-5))
    monkeypatch.setattr(decomp.ida_hexrays, "decompile_func", lambda *_: None)
    assert decomp.initialize_decompiler()
    assert decomp.decompiler_status() == "unverified"
    with pytest.raises(IDAError, match="license"):
        decomp.decompile_checked(0x1000)
    assert decomp.initialize_decompiler()
    assert decomp.decompiler_status() == "license_unavailable"
    assert decomp.last_decompilation()["address"] == "0x1000"
    monkeypatch.setattr(decomp.ida_hexrays, "decompile_func", lambda *_: object())
    decomp.decompile_checked(0x2000)
    assert decomp.decompiler_status() == "ready"
    assert decomp.last_decompilation() == {"address": "0x2000", "status": "ready", "error": None}


def test_large_health_probe_can_be_skipped_without_faking_a_success(monkeypatch):
    import inspect

    from ida_pro_mcp.plugin.tools import database

    monkeypatch.setattr(database, "get_analysis_func", lambda _: SimpleNamespace(start_ea=9))
    monkeypatch.setattr(database, "get_function", lambda _: {"size": "0x10000"})
    monkeypatch.setattr(database.ida_auto, "auto_is_ok", lambda: True)
    monkeypatch.setattr(database.ida_ida, "inf_get_procname", lambda: "test")
    monkeypatch.setattr(database.idaapi, "get_kernel_version", lambda: "9")
    monkeypatch.setattr(database.idc, "get_idb_path", lambda: "test")
    monkeypatch.setattr(decomp, "initialize_decompiler", lambda: True)
    monkeypatch.setattr(decomp, "_status", "unverified")
    monkeypatch.setattr(decomp, "_last_attempt", None)
    monkeypatch.setattr(decomp, "decompile_checked", lambda _: pytest.fail("unexpected decompilation"))
    health = inspect.unwrap(server_health)("big", probe_max_size=1024)
    assert health["probe_skipped"] and not health["hexrays_ready"]
    assert health["last_decompilation"] is None
