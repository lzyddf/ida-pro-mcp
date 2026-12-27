"""Format and boundary regressions independent of the IDA SDK and the real corpus."""
from __future__ import annotations

import hashlib
import struct
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from ida_pro_mcp.macho_comparison import compare_snapshots
from ida_pro_mcp.macho_sessions import open_pair
from ida_pro_mcp.plugin.macho.boundaries import Boundaries
from ida_pro_mcp.plugin.macho.database import load_verified
from ida_pro_mcp.plugin.macho.reader import MachOError, read_image, uleb
from ida_pro_mcp.plugin.macho.unwind import read_unwind
from ida_pro_mcp.spawner import analysis_copy


def image(*, wide=True, order="<", starts=b"\x80\x08\x40\x00", lsda=None, cpu=None):
    """Executable code at a nonidentity mapping with two logical intervals."""
    data = bytearray(1024)
    base = 0x20000
    header = 32 if wide else 28
    segment = struct.Struct(order + ("II16s4Q4I" if wide else "II16s8I"))
    section = struct.Struct(order + ("16s16sQQ8I" if wide else "16s16s9I"))
    segsize = segment.size + section.size * 3
    cpu = cpu or (0x100000C if wide else 7)
    struct.pack_into(order + "7I", data, 0, 0xFEEDFACF if wide else 0xFEEDFACE, cpu, 0, 2, 2, segsize + 16, 0)
    segment.pack_into(data, header, 25 if wide else 1, segsize, b"__TEXT", base, 4096, 0, 1024, 7, 5, 3, 0)
    for i, (name, rva, size, offset) in enumerate([
        (b"__text", 1024, 128, 512), (b"__unwind_info", 1280, 64, 768),
        (b"__gcc_except_tab", 1536, 48, 896),
    ]):
        section.pack_into(data, header + segment.size + section.size * i,
                          name, b"__TEXT", base + rva, size, offset, *([0] * (7 if wide else 6)))
    struct.pack_into(order + "4I", data, header + segsize, 38, 16, 976, len(starts))
    data[976:976 + len(starts)] = starts
    struct.pack_into(order + "7I", data, 768, 1, 0, 0, 0, 0, 28, 2)
    struct.pack_into(order + "8I", data, 796, 1024, 0, 52, 1152, 0, 60, 1024, 1536)
    payload = lsda or bytes([255, 255, 1, 12, 0, 4, 60, 0, 4, 8, 60, 1, 12, 4, 0, 0])
    data[896:896 + len(payload)] = payload
    return bytes(data)


@pytest.mark.parametrize("wide", [False, True])
@pytest.mark.parametrize("order", ["<", ">"])
def test_linker_intervals_and_shared_cleanup(wide, order):
    raw = image(wide=wide, order=order)
    layout = read_image(raw)
    assert layout.starts == (1024, 1088)
    assert layout.interval(1023) is None
    assert layout.interval(1087) == (1024, 1088)
    assert layout.interval(1088) == (1088, 1152)
    assert layout.interval(1152) is None
    eh = read_unwind(raw, layout)
    assert eh.status == "ok" and eh.decoded == 1 and len(eh.pads) == 1
    pad = eh.pads[0]
    assert (pad.address, pad.owner) == (1084, 1024)
    assert pad.sites == [(1024, 1028, 0), (1028, 1036, 1)]
    native = {1024, 1084}
    analysis = Boundaries.build(layout, eh, native, lambda _: 1024)
    assert analysis.groups["matched"] == [1024]
    assert analysis.groups["merged"] == [1088]
    assert analysis.groups["landing_pad"] == [1084]
    assert analysis.pad_counts[1024] == 1
    assert native == {1024, 1084}
    assert Boundaries.build(layout, eh, native, lambda _: None).groups["missing"] == [1088]


def test_fat_input_honors_slice_offset_and_hash(tmp_path):
    code = image()
    other = image(cpu=0x1000007)
    raw = (struct.pack(">II", 0xCAFEBABE, 2)
           + struct.pack(">5I", 0x1000007, 0, 48, len(other), 0)
           + struct.pack(">5I", 0x100000C, 0, 48 + len(other), len(code), 0)
           + other + code)
    with pytest.raises(MachOError, match="unambiguous"):
        read_image(raw)
    path = tmp_path / "universal"
    path.write_bytes(raw)
    for digest in (hashlib.sha256(code).digest(), hashlib.sha256(raw).digest()):
        layout, eh, sha = load_verified(path, digest, 0x100000C)
        assert layout.slice_offset == 48 + len(other)
        assert sha == hashlib.sha256(code).hexdigest()
        assert eh.pads[0].address == 1084
    with pytest.raises(MachOError, match="hash differs"):
        load_verified(path, hashlib.sha256(other).digest(), 0x100000C)
    with pytest.raises(MachOError, match="cannot verify"):
        load_verified(path, None, 0x100000C)


@pytest.mark.parametrize("data", [b"", b"X" * 80, image()[:72], image(starts=b"\x80"), image(starts=b"\x03")])
def test_invalid_input_never_produces_linker_entries(data):
    with pytest.raises(MachOError):
        read_image(data)
    with pytest.raises(MachOError):
        uleb(bytes([255]) * 12, 0, 12)


@pytest.mark.parametrize("broken", [
    bytes([255, 255, 1, 90]), bytes([255, 255, 1, 4, 0, 4, 65, 0]),
    bytes([255, 255, 1, 8, 0, 8, 28, 0, 4, 8, 32, 1]), bytes([255, 255, 0x41, 4, 0, 4, 32, 1]),
])
def test_invalid_exception_data_preserves_linker_evidence(broken):
    raw = image(lsda=broken)
    layout = read_image(raw)
    eh = read_unwind(raw, layout)
    assert layout.starts == (1024, 1088)
    assert eh.status == "unavailable" and eh.problems and not eh.pads


def test_frame_fallback_and_unavailable_start_table():
    raw = bytearray(image(starts=b"\0"))
    layout = read_image(bytes(raw))
    sections = tuple(replace(s, name="__eh_frame") if s.name == "__unwind_info" else s
                     for s in layout.sections)
    layout = replace(layout, sections=sections)
    cie = struct.pack("<I", 0) + b"\x01zLR\0\x01\x78\x10\x02\x1b\x1b"
    second = len(cie) + 4
    pc = 1280 + second + 8
    fde = struct.pack("<IiiBi", second + 4, 1024 - pc, 64, 4, 1536 - (pc + 9))
    records = struct.pack("<I", len(cie)) + cie + struct.pack("<I", len(fde)) + fde
    raw[768:832] = records.ljust(64, b"\0")
    eh = read_unwind(bytes(raw), layout)
    assert eh.source == "__eh_frame" and eh.status == "ok"
    assert eh.owners == {1024: 1536} and eh.pads[0].address == 1084
    analysis = Boundaries.build(layout, eh, [1024, 1084, 1088], lambda _: None)
    assert analysis.groups["unverified"] == [1024, 1088]
    assert analysis.findings == [(1084, "landing_pad")]


def test_eh_mode_changes_only_the_sdk_flag(monkeypatch, tmp_path):
    def run(command, *, cwd, env, **kwargs):
        assert env["TMPDIR"] == env["TEMP"] == env["TMP"] == str(cwd)
        assert "IDA_MCP_AUTH_TOKEN" not in env
        (cwd / "options.json").write_text("[173, 4]")

    monkeypatch.setattr(analysis_copy.subprocess, "run", run)
    for enabled, expected in ((True, 173), (False, 169)):
        assert analysis_copy.configured_af2(tmp_path, Path("idat"), {"IDA_MCP_AUTH_TOKEN": "test"}, enabled, 1) == expected


def test_no_leases_left_if_pair_comparison_fails():
    closed = []

    def open_one(path, **options):
        return SimpleNamespace(session=SimpleNamespace(session_id=str(options["eh_enabled"])))

    def dispatch(*_):
        raise RuntimeError("comparison failed")

    with pytest.raises(RuntimeError, match="comparison failed"):
        open_pair(SimpleNamespace(open=open_one, close=closed.append), dispatch, "file", 10)
    assert sorted(closed) == ["False", "True"]


def test_comparison_uses_rvas_and_rejects_mismatched_slices():
    left = {"summary": {"slice_sha256": "same", "base": "0x10000", "eh_enabled": True},
            "heads": {"matched": [1], "landing_pad": [5]}}
    right = {"summary": {"slice_sha256": "same", "base": "0x40000", "eh_enabled": False},
             "heads": {"matched": [1, 7]}}
    diff = compare_snapshots(left, right, count=1)
    assert (diff["shared_heads"], diff["total"], diff["next_offset"]) == (1, 2, 1)
    assert diff["data"][0]["category"] == "landing_pad"
    assert diff["data"][0]["right_address"] == "0x40005"
    assert compare_snapshots(left, right, side="right")["data"][0]["rva"] == "0x7"
    right["summary"]["slice_sha256"] = "different"
    with pytest.raises(ValueError, match="same verified"):
        compare_snapshots(left, right)


def test_one_failed_open_releases_the_other_copy():
    closed = []

    def launch(path, *, eh_enabled, **_):
        if not eh_enabled:
            raise RuntimeError("startup failed")
        return SimpleNamespace(session=SimpleNamespace(session_id="live"))

    spawner = SimpleNamespace(open=launch, close=closed.append)
    with pytest.raises(RuntimeError, match="startup failed"):
        open_pair(spawner, None, "source", 10)
    assert closed == ["live"]


def test_first_worker_lease_is_renewed_while_other_analysis_is_busy():
    renewed = threading.Event()
    closed = []

    def launch(path, *, eh_enabled, **_):
        if not eh_enabled:
            assert renewed.wait(3)
            raise RuntimeError("second failed")
        return SimpleNamespace(session=SimpleNamespace(session_id="first"))

    spawner = SimpleNamespace(open=launch, close=closed.append, idle_timeout=1, renew=lambda _: renewed.set())
    with pytest.raises(RuntimeError, match="second failed"):
        open_pair(spawner, None, "source", 10)
    assert closed == ["first"]


def test_copy_never_adopts_an_adjacent_idb(tmp_path, monkeypatch):
    path = tmp_path / "program"
    path.write_bytes(image())
    original = tmp_path / "program.i64"
    original.write_bytes(b"untouched")
    monkeypatch.setattr(analysis_copy, "configured_af2", lambda *args: 0xABC)
    copy = analysis_copy.prepare(path, False, Path("idat"), {}, 30)
    try:
        assert not Path(str(copy.binary) + ".i64").exists()
        assert copy.directory != tmp_path and copy.af2 == 0xABC
    finally:
        copy.cleanup()
    clone = analysis_copy.prepare(path, True, Path("idat"), {}, 30, original)
    try:
        assert clone.af2 is None
        clone.database.write_bytes(b"changed copy")
        assert original.read_bytes() == b"untouched"
    finally:
        clone.cleanup()
