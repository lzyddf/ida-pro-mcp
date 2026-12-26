"""Read and modify IDA's patch table on the IDA main thread."""
from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass

import ida_auto
import ida_bytes

from .caches import cached_rows
from .decomp import invalidate_decompiler_cache
from .errors import IDAError, IDAErrorKind, ensure_ok
from .format import format_ea
from .ranges import validate_range

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Patch:
    address: int
    file_offset: int
    original: int
    patched: int


def collect_patches(start: int, end: int) -> list[Patch]:
    """Return a snapshot of patches at addresses in [start, end)."""
    validate_range(start, end, label="patch")
    patches: list[Patch] = []

    def collect(ea: int, file_offset: int, original: int, patched: int) -> int:
        patches.append(Patch(ea, file_offset, original, patched))
        return 0

    ensure_ok(ida_bytes.visit_patched_bytes(start, end, collect) == 0, "Failed to read IDB patches")
    return sorted(patches, key=lambda patch: patch.address)


@cached_rows
def patch_rows(start: int, end: int) -> list[Patch]:
    return collect_patches(start, end)


def _read_patch_target(start: int, end: int) -> bytes:
    # get_bytes can fill uninitialized locations with zero. Require an existing
    # byte at each address so every byte can be restored from the patch table.
    for ea in range(start, end):
        if not ida_bytes.is_loaded(ea):
            raise IDAError(f"No initialized byte at {format_ea(ea)}", IDAErrorKind.NOT_FOUND)
        if ida_bytes.nbits(ea) != 8:
            raise IDAError(f"Expected 8-bit bytes at {format_ea(ea)}", IDAErrorKind.INVALID_INPUT)

    raw = ida_bytes.get_bytes(start, end - start)
    if raw is None or len(raw) != end - start:
        raise IDAError(f"Failed to read patch target at {format_ea(start)}", IDAErrorKind.OPERATION_FAILED)
    return raw


def _rollback_write(start: int, before: bytes, previously_patched: set[int]) -> list[int]:
    failed = []
    for ea, value in enumerate(before, start):
        try:
            if ea in previously_patched:
                ida_bytes.patch_byte(ea, value)
            else:
                ida_bytes.revert_byte(ea)
            if ida_bytes.get_db_byte(ea) != value:
                failed.append(ea)
        except Exception:
            failed.append(ea)
    return failed


def _refresh_analysis(addresses: Iterable[int]) -> bool:
    invalidate_decompiler_cache()
    try:
        heads = {ida_bytes.get_item_head(ea) for ea in addresses}
        code = sorted(ea for ea in heads if ida_bytes.is_code(ida_bytes.get_flags(ea)))
        if not code:
            return True
        end = ida_bytes.get_item_end(code[-1])
        # Patched operands can change cross-references even when IDA keeps the
        # instruction boundaries. A headless worker must process this queue itself.
        for ea in code:
            ida_auto.auto_mark(ea, ida_auto.AU_USED)
        if ida_auto.auto_wait_range(code[0], end) < 0:
            logger.warning("Reanalysis of patched instructions was interrupted")
            return False
        return True
    except Exception:
        logger.exception("Failed to reanalyze patched instructions")
        return False


def apply_bytes(start: int, replacement: bytes, expected: bytes | None = None) -> bytes:
    """Patch a loaded range and return its bytes immediately before the write."""
    end = start + len(replacement)
    validate_range(start, end, label="patch")
    if expected is not None and len(expected) != len(replacement):
        raise IDAError("expected_hex must have the same length as hex_bytes", IDAErrorKind.INVALID_INPUT)

    before = _read_patch_target(start, end)
    if expected is not None and before != expected:
        raise IDAError(
            f"Current bytes at {format_ea(start)} do not match expected_hex",
            IDAErrorKind.OPERATION_FAILED,
        )
    if before == replacement:
        return before

    previously_patched = {patch.address for patch in collect_patches(start, end)}
    try:
        ida_bytes.patch_bytes(start, replacement)
        ensure_ok(ida_bytes.get_bytes(start, len(replacement)) == replacement, "Patch readback did not match")
    except Exception as exc:
        failed = _rollback_write(start, before, previously_patched)
        detail = (
            f"rollback failed for {len(failed)} byte(s), first at {format_ea(failed[0])}"
            if failed else "previous bytes restored"
        )
        raise IDAError(
            f"Failed to patch bytes at {format_ea(start)} ({detail})",
            IDAErrorKind.OPERATION_FAILED,
        ) from exc
    finally:
        refreshed = _refresh_analysis(
            ea for ea, (old, new) in enumerate(zip(before, replacement, strict=True), start) if old != new
        )

    ensure_ok(refreshed, "Patch applied, but instruction reanalysis failed. Use reanalyse_range to refresh.")
    return before


def revert_range(start: int, end: int) -> int:
    """Restore the original value of every patched byte in the range."""
    patches = collect_patches(start, end)
    if not patches:
        return 0
    attempted: list[int] = []
    try:
        for reverted, patch in enumerate(patches):
            attempted.append(patch.address)
            message = f"Failed to revert patch at {format_ea(patch.address)} after reverting {reverted} byte(s)"
            try:
                ok = ida_bytes.revert_byte(patch.address)
            except Exception as exc:
                raise IDAError(message, IDAErrorKind.OPERATION_FAILED) from exc
            ensure_ok(ok, message)
    finally:
        refreshed = _refresh_analysis(attempted)
    ensure_ok(refreshed, "Patches reverted, but instruction reanalysis failed. Use reanalyse_range to refresh.")
    return len(patches)
