"""Bind verified Mach-O metadata to the current, possibly rebased, IDA database."""
from __future__ import annotations

import hashlib
import mmap
import os
from pathlib import Path

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idp
import ida_loader
import ida_nalt
import idaapi
import idautils

from ..caches import cached_rows
from ..errors import IDAError, IDAErrorKind
from ..format import format_ea
from .boundaries import Boundaries
from .reader import FAT, MachOError, read_image
from .unwind import read_unwind


def _cpu() -> int | None:
    processor = ida_ida.inf_get_procname().lower()
    family = {"metapc": 7, "arm": 12, "ppc": 18, "ppcl": 18}.get(processor)
    if family is None:
        return None
    return family | (0x01000000 if ida_ida.inf_is_64bit() else 0)


def owner(ea: int) -> int | None:
    fn = ida_funcs.get_func(ea)
    return fn.start_ea if fn else None


def load_verified(path: Path, expected: bytes, cpu: int | None):
    """Accept only the whole input hash or the selected universal slice hash."""
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if not expected:
            raise MachOError("Database has no input SHA-256, cannot verify Mach-O metadata")
        if data[:4] in FAT and cpu is None:
            raise MachOError("Cannot select a universal slice for this processor")
        image = read_image(data, cpu)
        with memoryview(data)[image.slice_offset:image.slice_offset + image.slice_size] as view:
            digest = hashlib.sha256(view).digest()
        if digest != expected and (not image.slice_offset or hashlib.sha256(data).digest() != expected):
            raise MachOError("Input hash differs from the analysed file")
        return image, read_unwind(data, image), digest.hex()


@cached_rows
def _snapshot(base: int) -> tuple[Boundaries, str]:
    try:
        image, unwind, digest = load_verified(
            Path(os.environ.get("IDA_MCP_COPY_INPUT") or ida_nalt.get_input_file_path()),
            ida_nalt.retrieve_input_file_sha256(), _cpu(),
        )
    except (OSError, ValueError, OverflowError) as exc:
        raise IDAError(f"Cannot read verified Mach-O metadata: {exc}", IDAErrorKind.INVALID_INPUT) from exc
    if image.bits != (64 if ida_ida.inf_is_64bit() else 32) or (image.order == ">") != ida_ida.inf_is_be():
        raise IDAError("Mach-O bitness or byte order differs from IDA", IDAErrorKind.INVALID_INPUT)
    for section in image.sections:
        if section.code:
            offset = ida_loader.get_fileregion_offset(base + section.start)
            if offset not in (section.offset, section.offset - image.slice_offset):
                raise IDAError("Mach-O section does not match IDA file mapping", IDAErrorKind.INVALID_INPUT)

    def relative_owner(rva):
        start = owner(base + rva)
        return None if start is None else start - base

    starts = (ida_funcs.getn_func(i).start_ea - base for i in range(ida_funcs.get_func_qty()))
    return Boundaries.build(image, unwind, starts, relative_owner), digest


def snapshot() -> tuple[Boundaries, str, int]:
    base = ida_nalt.get_imagebase()
    analysis, digest = _snapshot(base)
    return analysis, digest, base


def summary(analysis: Boundaries, digest: str, base: int) -> dict:
    image, eh = analysis.image, analysis.unwind
    return {
        "slice_sha256": digest, "slice_offset": image.slice_offset, "cpu_type": image.cpu,
        "processor": ida_ida.inf_get_procname(), "bits": image.bits, "base": format_ea(base),
        "ida_version": idaapi.get_kernel_version(), "eh_enabled": bool(ida_ida.inf_get_af2() & ida_ida.AF2_DOEH),
        "native_functions": len(analysis.heads), "linker_entries": len(image.starts),
        "linker_status": "ok" if image.starts else "no_entries",
        "lsda_descriptors": len(eh.owners), "decoded_descriptors": eh.decoded,
        "landing_pads": len(analysis.pads), "unwind_source": eh.source,
        "unwind_status": eh.status, "warnings": dict(eh.problems),
        "counts": analysis.counts(),
    }


def evidence(analysis: Boundaries, base: int, rva: int) -> dict:
    """Gather SDK evidence for one requested row, never render or redefine instructions."""
    ea = base + rva
    flags = ida_bytes.get_flags(ea)
    data = {"is_code": ida_bytes.is_code(flags), "fallthrough": ida_bytes.is_flow(flags)}
    previous = ida_bytes.prev_head(ea, base)
    if previous != ida_idaapi.BADADDR and ida_bytes.get_item_end(previous) == ea:
        data["previous_is_pad"] = previous - base in analysis.pads
        insn = idautils.DecodeInstruction(previous) if ida_bytes.is_code(ida_bytes.get_flags(previous)) else None
        if insn is not None and ida_idp.is_call_insn(insn):
            data["previous_call"] = format_ea(previous)
            target = next(iter(idautils.CodeRefsFrom(previous, 0)), None)
            fn = ida_funcs.get_func(target) if target is not None else None
            if fn is not None:
                data["callee_noreturn"] = bool(fn.flags & ida_funcs.FUNC_NORET)
    return data
