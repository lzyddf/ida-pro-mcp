"""Exercise IDB patch workflows through the registered tool handlers."""
from __future__ import annotations

import pytest

from ida_pro_mcp.plugin import decomp, ida_sync, patches, ranges, rpc_registry
from ida_pro_mcp.plugin.errors import IDAError
from ida_pro_mcp.plugin.tools import patch as patch_tools

_START = 0x1000
_ORIGINAL = bytes.fromhex("10 20 30 40")


class FakePatchTable:
    def __init__(self):
        self.data = dict(enumerate(_ORIGINAL, _START))
        self.originals: dict[int, int] = {}

    def is_loaded(self, ea):
        return ea in self.data

    def nbits(self, _ea):
        return 8

    def get_item_head(self, ea):
        return ea

    def get_flags(self, _ea):
        return 0

    def is_code(self, flags):
        return flags == 1

    def get_db_byte(self, ea):
        return self.data[ea]

    def get_bytes(self, start, size):
        return bytes(self.data[ea] for ea in range(start, start + size))

    def patch_bytes(self, start, data):
        for ea, value in enumerate(data, start):
            self.patch_byte(ea, value)

    def patch_byte(self, ea, value):
        if value == self.data[ea]:
            return False
        self.originals.setdefault(ea, self.data[ea])
        self.data[ea] = value
        return True

    def visit_patched_bytes(self, start, end, visit):
        for ea, original in self.originals.items():
            if start <= ea < end:
                offset = 0x200 + ea - _START if ea < _START + 2 else -1
                visit(ea, offset, original, self.data[ea])
        return 0

    def revert_byte(self, ea):
        if ea not in self.originals:
            return False
        self.data[ea] = self.originals.pop(ea)
        return True


@pytest.fixture()
def db(monkeypatch):
    table = FakePatchTable()
    monkeypatch.setattr(ida_sync.idaapi, "execute_sync", lambda callback, _flags: callback(), raising=False)
    monkeypatch.setattr(patches, "ida_bytes", table)
    monkeypatch.setattr(ranges.ida_idaapi, "BADADDR", (1 << 64) - 1, raising=False)
    monkeypatch.setattr(decomp, "_cache_invalidated", False)
    return table


def test_patch_list_and_revert(db):
    call = rpc_registry.dispatch
    assert call("patch_bytes", {"address": "0x1000", "hex_bytes": "aa bb cc", "expected_hex": "102030"}) == {
        "address": "0x1000", "before": "102030", "after": "aabbcc",
    }
    assert call("patch_bytes", {"address": "0x1001", "hex_bytes": "dd"})["before"] == "bb"
    page = call("list_patches", {"start_address": "0x1001", "end_address": "0x1003", "count": 1})
    assert page == {
        "data": [{"address": "0x1001", "file_offset": "0x201", "original": "20", "patched": "dd"}],
        "total": 2,
        "next_offset": 1,
    }
    assert call("list_patches", {"offset": 2})["data"] == [
        {"address": "0x1002", "file_offset": None, "original": "30", "patched": "cc"},
    ]
    assert call("revert_patches", {"address": "0x1001", "size": 2}) == 2
    assert call("revert_patches", {"address": "0x1001", "size": 2}) == 0
    assert db.get_bytes(_START, 4) == bytes.fromhex("aa 20 30 40")


@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({"address": "0x1000", "hex_bytes": "a"}, "complete hex byte pairs"),
        ({"address": "0x1000", "hex_bytes": " "}, "at least one byte"),
        ({"address": "0x1000", "hex_bytes": "aabb", "expected_hex": "10"}, "same length"),
        ({"address": "0x1000", "hex_bytes": "aabb", "expected_hex": "1010"}, "do not match"),
        ({"address": "0x1003", "hex_bytes": "aabb"}, "No initialized byte at 0x1004"),
        ({"address": "0xffffffffffffffff", "hex_bytes": "aa"}, "Invalid patch range"),
    ],
)
def test_patch_validates_entire_input_before_writing(db, params, message):
    with pytest.raises(IDAError, match=message):
        rpc_registry.dispatch("patch_bytes", params)
    assert db.get_bytes(_START, 4) == _ORIGINAL
    assert not db.originals


def test_patch_rolls_back_short_write_and_preserves_earlier_patch(db, monkeypatch):
    db.patch_byte(_START, 0xAA)
    patch_bytes = db.patch_bytes
    monkeypatch.setattr(db, "patch_bytes", lambda start, replacement: patch_bytes(start, replacement[:2]))

    with pytest.raises(IDAError, match="previous bytes restored"):
        rpc_registry.dispatch("patch_bytes", {"address": "0x1000", "hex_bytes": "bb cc dd"})
    assert db.get_bytes(_START, 4) == bytes.fromhex("aa 20 30 40")
    assert db.originals == {_START: 0x10}


def test_assembly_is_complete_before_any_write(db, monkeypatch):
    seen = []
    encoded = {"first": (True, b"\xaa\xbb"), "second": (True, b"\xcc"), "invalid": (False, "invalid")}

    def assemble(ea, instruction):
        seen.append((ea, instruction))
        return encoded[instruction]

    monkeypatch.setattr(patch_tools.idautils, "Assemble", assemble, raising=False)

    with pytest.raises(IDAError, match="Failed to assemble at 0x1002"):
        rpc_registry.dispatch("patch_address_assembles", {"address": "0x1000", "instructions": "first; invalid"})
    assert db.get_bytes(_START, 4) == _ORIGINAL
    assert seen == [(_START, "first"), (_START + 2, "invalid")]

    seen.clear()
    result = rpc_registry.dispatch("patch_address_assembles", {"address": "0x1000", "instructions": "first;\nsecond"})
    assert result == "Patched 2 instructions"
    assert db.get_bytes(_START, 4) == bytes.fromhex("aa bb cc 40")
    assert seen == [(_START, "first"), (_START + 2, "second")]


def test_revert_can_resume_after_reported_partial_failure(db, monkeypatch):
    db.patch_bytes(_START, b"\xaa\xbb\xcc")
    revert_byte = db.revert_byte
    with monkeypatch.context() as scoped:
        scoped.setattr(db, "revert_byte", lambda ea: ea != _START + 1 and revert_byte(ea))
        with pytest.raises(IDAError, match=r"0x1001 after reverting 1 byte\(s\)"):
            rpc_registry.dispatch("revert_patches", {"address": "0x1000", "size": 4})

    assert db.get_bytes(_START, 4) == bytes.fromhex("10 bb cc 40")
    assert rpc_registry.dispatch("revert_patches", {"address": "0x1000", "size": 4}) == 2
    assert db.get_bytes(_START, 4) == _ORIGINAL


def test_revert_invalidates_pseudocode_cache_without_loading_hex_rays(db, monkeypatch):
    calls = []

    def init_hex_rays():
        calls.append("init")
        return True

    cfunc = object()
    monkeypatch.setattr(decomp.ida_hexrays, "init_hexrays_plugin", init_hex_rays, raising=False)
    monkeypatch.setattr(decomp.ida_hexrays, "clear_cached_cfuncs", lambda: calls.append("clear"), raising=False)
    monkeypatch.setattr(decomp.ida_hexrays, "hexrays_failure_t", object, raising=False)
    monkeypatch.setattr(decomp.ida_hexrays, "decompile_func", lambda *_args: cfunc, raising=False)

    db.patch_byte(_START, 0xAA)
    assert rpc_registry.dispatch("revert_patches", {"address": "0x1000", "size": 1}) == 1
    assert not calls
    assert decomp.decompile_checked(_START) is cfunc
    assert calls == ["init", "clear"]


def test_patch_reanalyzes_the_instruction_when_only_its_operand_changes(db, monkeypatch):
    marked = []
    waited = []
    monkeypatch.setattr(db, "get_item_head", lambda _ea: _START)
    monkeypatch.setattr(db, "get_item_end", lambda ea: ea + 4, raising=False)
    monkeypatch.setattr(db, "get_flags", lambda ea: int(ea == _START))
    monkeypatch.setattr(patches.ida_auto, "AU_USED", 6, raising=False)
    monkeypatch.setattr(patches.ida_auto, "auto_mark", lambda ea, queue: marked.append((ea, queue)), raising=False)

    def auto_wait_range(start, end):
        waited.append((start, end))
        return 1

    monkeypatch.setattr(patches.ida_auto, "auto_wait_range", auto_wait_range, raising=False)

    rpc_registry.dispatch("patch_bytes", {"address": "0x1001", "hex_bytes": "99aa"})
    rpc_registry.dispatch("revert_patches", {"address": "0x1001", "size": 2})

    assert marked == [(_START, 6), (_START, 6)]
    assert waited == [(_START, _START + 4), (_START, _START + 4)]


def test_patch_reports_committed_bytes_if_refresh_fails(db, monkeypatch):
    monkeypatch.setattr(patches, "_refresh_analysis", lambda _: False)
    with pytest.raises(IDAError, match="Patch applied, but instruction reanalysis failed"):
        rpc_registry.dispatch("patch_bytes", {"address": "0x1000", "hex_bytes": "aa"})
    assert db.get_db_byte(_START) == 0xAA
