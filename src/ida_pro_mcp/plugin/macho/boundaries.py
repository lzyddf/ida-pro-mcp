"""Classify native function heads against independent linker and exception records."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cached_property

from .reader import Image
from .unwind import LandingPad, Unwind

CLASS_NAMES = ("matched", "merged", "missing", "landing_pad", "ida_only", "stub", "outside", "unverified")
ISSUES = frozenset({"merged", "missing", "landing_pad", "ida_only"})


@dataclass
class Boundaries:
    image: Image
    unwind: Unwind
    heads: set[int]
    pads: dict[int, LandingPad]
    groups: dict[str, list[int]]
    merged: dict[int, int]
    pad_counts: Counter[int]

    @classmethod
    def build(cls, image: Image, unwind: Unwind, starts: Iterable[int], owner: Callable[[int], int | None]):
        heads = set(starts)
        pads = {pad.address: pad for pad in unwind.pads}
        groups = {key: [] for key in CLASS_NAMES}
        merged = {}
        for entry in image.starts:
            if entry in heads:
                kind = "matched"
            elif (physical := owner(entry)) is not None and physical != entry:
                kind = "merged"
                merged[entry] = physical
            else:
                kind = "missing"
            groups[kind].append(entry)
        for entry in sorted(heads.difference(image.starts)):
            if entry in pads:
                kind = "landing_pad"
            elif any(s.stubs and s.start <= entry < s.end for s in image.sections):
                kind = "stub"
            elif image.code(entry):
                kind = "ida_only" if image.starts else "unverified"
            else:
                kind = "outside"
            groups[kind].append(entry)
        return cls(image, unwind, heads, pads, groups, merged, Counter(p.owner for p in unwind.pads))

    def classification(self, entry: int) -> str:
        """Classify a known LC_FUNCTION_STARTS address."""
        if entry in self.heads:
            return "matched"
        return "merged" if entry in self.merged else "missing"

    def counts(self) -> dict[str, int]:
        return {key: len(values) for key, values in self.groups.items()}

    @cached_property
    def findings(self):
        return sorted((rva, key) for key in ISSUES for rva in self.groups[key])

    @cached_property
    def all_rows(self):
        return sorted((rva, key) for key, group in self.groups.items() for rva in group)

    @cached_property
    def pad_heads(self):
        return [p for p in self.unwind.pads if p.address in self.heads]
