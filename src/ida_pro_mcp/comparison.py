"""Read-only comparisons across explicit database sessions."""
from __future__ import annotations

import re
from collections import Counter
from typing import Annotated, Any

from pydantic import Field

from .plugin.analysis.similarity import compare
from .plugin.tools._helpers import paginate

_AUTO_NAME = re.compile(r"^(?:sub|loc|j_sub|nullsub)_[0-9a-f]+$", re.I)


def _snapshot(dispatch, session: str) -> list[dict]:
    rows = []
    generation = None
    offset = 0
    while True:
        page = dispatch("query_functions", {"offset": offset, "count": 1000}, session)
        if generation is not None and page["generation"] != generation:
            raise RuntimeError("Function index changed during comparison. Repeat the query.")
        generation = page["generation"]
        rows.extend(page["data"])
        offset = page["next_offset"]
        if offset is None:
            return rows


def binary_changes(left: list[dict], right: list[dict], include_unchanged: bool) -> dict:
    """Match unique names first, then unique exact instruction-byte digests."""
    before = {row["address"]: row for row in left}
    after = {row["address"]: row for row in right}
    changes = []
    counts: Counter[str] = Counter()

    def record(kind: str, a: dict | None, b: dict | None):
        counts[kind] += 1
        if kind != "unchanged" or include_unchanged:
            changes.append({"change": kind, "left": a, "right": b})

    for key in ("name", "digest"):
        left_counts = Counter(row[key] for row in before.values())
        right_counts = Counter(row[key] for row in after.values())
        candidates = {row[key]: row for row in after.values() if right_counts[row[key]] == 1}
        for address, a in list(before.items()):
            identity = a[key]
            if not identity or left_counts[identity] != 1 or identity not in candidates:
                continue
            if key == "name" and _AUTO_NAME.match(identity):
                continue
            b = candidates[identity]
            if not a["digest"] or not b["digest"]:
                kind = "unknown"
            elif a["digest"] != b["digest"]:
                kind = "modified"
            elif a["name"] != b["name"]:
                kind = "renamed"
            else:
                kind = "unchanged"
            record(kind, a, b)
            del before[address]
            del after[b["address"]]
    for row in before.values():
        record("removed", row, None)
    for row in after.values():
        record("added", None, row)
    return {"counts": dict(counts), "changes": changes}


def comparison_tools(dispatch):
    def compare_functions(
        left_session: str, left_function: str, right_session: str, right_function: str,
    ) -> dict[str, Any]:
        """Compare two function profiles and report the score, evidence and exact byte equality."""
        left = dispatch("get_function_profile", {"function": left_function}, left_session)
        right = dispatch("get_function_profile", {"function": right_function}, right_session)
        return {"left": left, "right": right, **compare(left, right)}

    def find_similar_functions(
        source_session: str,
        function: str,
        target_session: str,
        limit: Annotated[int, Field(gt=0)] = 10,
        threshold: Annotated[float, Field(ge=0, le=1)] = 0,
    ) -> list[dict[str, Any]]:
        """Rank functions in the target IDB using instruction, CFG and reference overlap."""
        reference = dispatch("get_function_profile", {"function": function}, source_session)
        return dispatch("_rank_functions", {
            "reference": reference, "limit": limit, "threshold": threshold,
        }, target_session)

    def compare_binaries(
        left_session: str, right_session: str, include_unchanged: bool = False,
        offset: Annotated[int, Field(ge=0)] = 0, count: Annotated[int, Field(ge=0)] = 100,
    ) -> dict[str, Any]:
        """Compare indexed functions by unique symbol or exact code digest. Page the changes."""
        diff = binary_changes(
            _snapshot(dispatch, left_session), _snapshot(dispatch, right_session), include_unchanged
        )
        return {"counts": diff["counts"], **paginate(diff["changes"], offset, count)}

    def compare_types(
        left_session: str, right_session: str, name_contains: str = "",
        offset: Annotated[int, Field(ge=0)] = 0, count: Annotated[int, Field(ge=0)] = 100,
    ) -> dict[str, Any]:
        """Compare named local type declarations, ignoring ordinal differences."""
        left = dispatch("_type_declarations", {}, left_session)
        right = dispatch("_type_declarations", {}, right_session)
        changes = []
        for name in sorted(left.keys() | right.keys()):
            if name_contains.casefold() not in name.casefold() or left.get(name) == right.get(name):
                continue
            kind = "modified"
            if name not in left:
                kind = "added"
            elif name not in right:
                kind = "removed"
            changes.append({"name": name, "change": kind, "left": left.get(name), "right": right.get(name)})
        return dict(paginate(changes, offset, count))

    return [compare_functions, find_similar_functions, compare_binaries, compare_types]
