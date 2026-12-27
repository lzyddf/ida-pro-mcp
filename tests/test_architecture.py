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
from ida_pro_mcp.plugin.elf_layout import ElfLayout, parse_layout, read_layout
from ida_pro_mcp.plugin.errors import IDAError
from ida_pro_mcp.plugin.tools import functions
from ida_pro_mcp.plugin.tools.structures import _read_member_value


@pytest.mark.parametrize(("width", "octets"), [(1, 2), (2, 4), (3, 6)])
def test_instruction_length_uses_address_units(monkeypatch, width, octets):
    monkeypatch.setattr(ranges.ida_idaapi, "BADADDR", 2**64 - 1)
    monkeypatch.setattr(memory.ida_bytes, "bytesize", lambda _: width)
    data = bytes.fromhex("20910020aabb")
    monkeypatch.setattr(memory.ida_bytes, "get_bytes_and_mask", lambda ea, n: (data[:n], b"\xff"))
    assert memory.read_instruction(0x400, 2) == data[:octets]


def test_incomplete_profile_cannot_be_classified_as_unchanged(monkeypatch):
    row = {"address": "0x400", "name": "leaf", "size": "0x2"}
    monkeypatch.setattr(profiles, "get_function", lambda ea: row)
    monkeypatch.setattr(profiles, "code_items", lambda start: [start, start + 1])
    monkeypatch.setattr(profiles, "string_index", dict)
    monkeypatch.setattr(profiles, "callees_at", lambda _: [])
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
        assert len(samples.namelist()) == 21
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
