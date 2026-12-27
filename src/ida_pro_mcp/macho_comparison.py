"""Compare read-only boundary observations for the same verified Mach-O slice."""
from __future__ import annotations

from collections import Counter
from typing import Annotated, Any, Literal

from pydantic import Field

from .plugin.tools._helpers import indexed_page

Side = Literal["both", "left", "right"]


def compare_snapshots(left: dict, right: dict, *, side: Side = "both", offset=0, count=100) -> dict:
    a, b = left["summary"], right["summary"]
    if not a["slice_sha256"] or a["slice_sha256"] != b["slice_sha256"]:
        raise ValueError("Boundary comparison requires the same verified Mach-O slice")
    if side not in ("both", "left", "right"):
        raise ValueError("Unknown comparison side")

    def flatten(snapshot):
        return {rva: kind for kind, group in snapshot["heads"].items() for rva in group}

    lheads, rheads = flatten(left), flatten(right)
    left_only = lheads.keys() - rheads.keys()
    right_only = rheads.keys() - lheads.keys()
    selected = left_only | right_only if side == "both" else left_only if side == "left" else right_only
    rows = sorted(selected)
    lbase, rbase = int(a["base"], 16), int(b["base"], 16)

    def row(i: int) -> dict:
        rva = rows[i]
        return {
            "rva": hex(rva), "left_address": hex(lbase + rva), "right_address": hex(rbase + rva),
            "side": "left" if rva in left_only else "right",
            "category": lheads.get(rva) or rheads[rva],
        }

    return {
        "left": a, "right": b, "eh_differs": a["eh_enabled"] != b["eh_enabled"],
        "shared_heads": len(lheads) - len(left_only), "left_only": len(left_only), "right_only": len(right_only),
        "left_only_by_kind": dict(Counter(lheads[v] for v in left_only)),
        "right_only_by_kind": dict(Counter(rheads[v] for v in right_only)),
        **indexed_page(len(rows), offset, count, row),
    }


def comparison_tool(dispatch):
    def compare_macho_analyses(
        left_session: str, right_session: str, side: Side = "both",
        offset: Annotated[int, Field(ge=0)] = 0, count: Annotated[int, Field(ge=0)] = 100,
    ) -> dict[str, Any]:
        """Compare function heads by RVA across two databases of the same Mach-O slice, including EH settings."""
        if not left_session or not right_session or left_session == right_session:
            raise ValueError("Select two distinct analysis sessions")
        left = dispatch("_macho_snapshot", {}, left_session)
        right = dispatch("_macho_snapshot", {}, right_session)
        return compare_snapshots(left, right, side=side, offset=offset, count=count)

    return compare_macho_analyses
