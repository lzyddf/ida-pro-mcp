"""Read-only comparisons across explicit database sessions."""
from __future__ import annotations

import re
from collections import Counter
from threading import Lock
from typing import Annotated, Any

from pydantic import Field

from .macho_comparison import comparison_tool
from .plugin.analysis.similarity import compare
from .plugin.tools._helpers import paginate

_AUTO_NAME = re.compile(r"^(?:sub|loc|j_sub|nullsub)_[0-9a-f]+$", re.I)


def _snapshot(dispatch, session: str) -> tuple[str, list[dict]]:
    rows = []
    generation = None
    offset = 0
    while True:
        page = dispatch("query_functions", {"offset": offset, "count": 4096}, session)
        if generation is not None and page["generation"] != generation:
            raise RuntimeError("Function index changed during comparison. Repeat the query.")
        generation = page["generation"]
        rows.extend(page["data"])
        offset = page["next_offset"]
        if offset is None:
            return generation, rows


def binary_changes(left: list[dict], right: list[dict], include_unchanged: bool) -> dict:
    """Anchor identical rows before resolving unique names and exact byte digests."""
    before = {row["address"]: row for row in left}
    after = {row["address"]: row for row in right}
    changes = []
    counts: Counter[str] = Counter()

    def record(kind: str, a: dict | None, b: dict | None):
        counts[kind] += 1
        if kind != "unchanged" or include_unchanged:
            changes.append({"change": kind, "left": a, "right": b})

    for address, a in list(before.items()):
        b = after.get(address)
        if b is not None and a == b:
            record("unchanged" if a["digest"] else "unknown", a, b)
            del before[address]
            del after[address]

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
    # Duplicated code on both sides does not identify which instance moved.
    ambiguous = {r["digest"] for r in before.values()} & {r["digest"] for r in after.values()}
    ambiguous.discard("")
    for row in before.values():
        record("unknown" if row["digest"] in ambiguous else "removed", row, None)
    for row in after.values():
        record("unknown" if row["digest"] in ambiguous else "added", None, row)
    return {"counts": dict(counts), "changes": changes}


class ComparisonCache:
    """Retain at most one bounded diff. Always revalidate both live sessions before use."""

    def __init__(self, dispatch):
        self.dispatch = dispatch
        self.lock = Lock()
        self.last = None

    def _versions(self, left: str, right: str):
        a = self.dispatch("get_index_status", {}, left)["generation"]
        b = a if right == left else self.dispatch("get_index_status", {}, right)["generation"]
        return a, b

    def changes(self, left: str, right: str, include_unchanged: bool) -> dict:
        key = left, right, include_unchanged
        with self.lock:
            cached = self.last
        if cached and cached[0] == key and cached[1] == self._versions(left, right):
            return cached[2]
        a, before = _snapshot(self.dispatch, left)
        b, after = (a, before) if left == right else _snapshot(self.dispatch, right)
        result = binary_changes(before, after, include_unchanged)
        if (a, b) != self._versions(left, right):
            raise RuntimeError("Function index changed during comparison. Repeat the query.")
        with self.lock:
            self.last = (key, (a, b), result) if len(result["changes"]) <= 100_000 else None
        return result


def comparison_tools(dispatch):
    cache = ComparisonCache(dispatch)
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
        """Compare functions by identical rows, unique symbols and digests. Ambiguities are unknown."""
        diff = cache.changes(left_session, right_session, include_unchanged)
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

    return [compare_functions, find_similar_functions, compare_binaries, compare_types, comparison_tool(dispatch)]
