"""Read-only Mach-O views. These never change IDA's native function boundaries."""
from __future__ import annotations

from typing import Any, Literal

import idc

from ..errors import IDAError, IDAErrorKind
from ..format import format_ea, parse_ea
from ..ida_sync import idaread
from ..macho.boundaries import Boundaries
from ..macho.database import evidence, snapshot, summary
from ..params import AddressParam, PageCountParam, PageOffsetParam
from ..registry import jsonrpc
from ._helpers import indexed_page

BoundaryKind = Literal[
    "issues", "all", "matched", "merged", "missing", "landing_pad", "ida_only", "stub", "outside", "unverified",
]


def _entry(analysis: Boundaries, base: int, rva: int) -> dict:
    interval = analysis.image.interval(rva)
    if not interval or interval[0] != rva:
        raise IDAError("Not a Mach-O linker entry", IDAErrorKind.NOT_FOUND)
    status = analysis.classification(rva)
    native = rva if status == "matched" else analysis.merged.get(rva)
    return {
        "address": format_ea(base + rva), "rva": format_ea(rva), "name": idc.get_name(base + rva) or None,
        "end_bound": format_ea(base + interval[1]), "source": "LC_FUNCTION_STARTS", "status": status,
        "ida_function": format_ea(base + native) if native is not None else None,
        "has_lsda": rva in analysis.unwind.owners, "landing_pads": analysis.pad_counts[rva],
    }


@jsonrpc
@idaread
def get_macho_summary() -> dict[str, Any]:
    """Report verified slice identity, EH setting, coverage and native vs linker boundary counts."""
    return summary(*snapshot())


@jsonrpc
@idaread
def list_macho_function_starts(offset: PageOffsetParam = 0, count: PageCountParam = 100) -> dict[str, Any]:
    """Page the logical LC_FUNCTION_STARTS view. end_bound is an upper bound, including possible padding."""
    analysis, _, base = snapshot()
    entries = analysis.image.starts
    return dict(indexed_page(len(entries), offset, count, lambda i: _entry(analysis, base, entries[i])),
                source="LC_FUNCTION_STARTS", available=bool(entries))


@jsonrpc
@idaread
def get_logical_function(address: AddressParam) -> dict[str, Any]:
    """Look up an address in the Mach-O linker intervals, including heads merged by IDA."""
    analysis, _, base = snapshot()
    rva = parse_ea(address) - base
    interval = analysis.image.interval(rva)
    if not interval:
        raise IDAError("Address outside known linker intervals", IDAErrorKind.NOT_FOUND)
    entry = _entry(analysis, base, interval[0])
    entry["exact_start"] = interval[0] == rva
    entry["at_landing_pad"] = rva in analysis.pads
    entry["evidence"] = evidence(analysis, base, interval[0])
    return entry


@jsonrpc
@idaread
def audit_function_boundaries(
    kind: BoundaryKind = "issues", offset: PageOffsetParam = 0, count: PageCountParam = 100,
) -> dict[str, Any]:
    """Inspect merged/missing linker entries, handler heads and unmatched IDA heads. No automatic edits."""
    analysis, digest, base = snapshot()
    rows = analysis.findings if kind == "issues" else analysis.all_rows if kind == "all" else None
    total = len(rows) if rows is not None else len(analysis.groups[kind])

    def describe(index):
        rva, category = rows[index] if rows is not None else (analysis.groups[kind][index], kind)
        if category in ("merged", "missing", "matched"):
            item = _entry(analysis, base, rva)
        else:
            item = {"address": format_ea(base + rva), "rva": format_ea(rva), "status": category,
                    "source": "ida", "name": idc.get_name(base + rva) or None}
        if rva in analysis.pads:
            item["handler_for"] = format_ea(base + analysis.pads[rva].owner)
        if category in ("merged", "missing"):
            item["evidence"] = evidence(analysis, base, rva)
        return item

    return dict(indexed_page(total, offset, count, describe), summary=summary(analysis, digest, base))


@jsonrpc
@idaread
def list_landing_pads(
    function: str | None = None, only_function_heads: bool = False,
    offset: PageOffsetParam = 0, count: PageCountParam = 100,
) -> dict[str, Any]:
    """List distinct exception landing pads, optionally restricted to one logical owner address."""
    analysis, _, base = snapshot()
    pads = analysis.pad_heads if only_function_heads else analysis.unwind.pads
    if function is not None:
        owner = parse_ea(function) - base
        pads = [p for p in pads if p.owner == owner]

    def describe(index):
        pad = pads[index]
        return {"address": format_ea(base + pad.address), "owner": format_ea(base + pad.owner),
                "is_ida_head": pad.address in analysis.heads, "protected_ranges": len(pad.sites),
                "has_cleanup": any(action == 0 for _, _, action in pad.sites)}

    return dict(indexed_page(len(pads), offset, count, describe),
                coverage=analysis.unwind.status, warnings=dict(analysis.unwind.problems))


@jsonrpc
@idaread
def get_landing_pad_sites(
    address: AddressParam, offset: PageOffsetParam = 0, count: PageCountParam = 100,
) -> dict[str, Any]:
    """Return protected ranges and raw LSDA actions for one landing pad. Action zero denotes cleanup."""
    analysis, _, base = snapshot()
    pad = analysis.pads.get(parse_ea(address) - base)
    if not pad:
        raise IDAError("No verified landing pad at this address", IDAErrorKind.NOT_FOUND)

    def describe(index):
        start, end, action = pad.sites[index]
        return {"start": format_ea(base + start), "end": format_ea(base + end), "action": action}

    return dict(indexed_page(len(pad.sites), offset, count, describe), owner=format_ea(base + pad.owner))


@jsonrpc
@idaread
def _macho_snapshot() -> dict[str, Any]:
    """Compact RVA sets for proxy-side cross-database comparison."""
    analysis, digest, base = snapshot()
    return {"summary": summary(analysis, digest, base),
            "heads": {k: v for k, v in analysis.groups.items() if k not in ("missing", "merged")}}
