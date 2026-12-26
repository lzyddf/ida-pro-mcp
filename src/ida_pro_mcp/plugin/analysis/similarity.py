"""Deterministic, explainable comparison of function profiles. Pure Python."""
from __future__ import annotations

from collections import Counter


def _overlap(left: Counter, right: Counter) -> float:
    total = (left | right).total()
    return (left & right).total() / total if total else 1.0


def compare(left: dict, right: dict) -> dict:
    """Weighted multiset overlap. Omit evidence absent in both functions."""
    weights = {"instructions": 5, "flow": 3, "strings": 2, "constants": 1, "callees": 1}
    scores = {}
    for field in weights:
        if left[field] or right[field]:
            scores[field] = _overlap(Counter(left[field]), Counter(right[field]))
    total = sum(weights[key] for key in scores)
    score = sum(weights[key] * value for key, value in scores.items()) / total if total else 0.0
    return {
        "score": round(score, 4),
        "evidence": {name: round(value, 4) for name, value in scores.items()},
        "identical_bytes": bool(left["digest"]) and left["digest"] == right["digest"],
    }
