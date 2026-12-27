"""A lazy, per-worker SQLite index. Queries only use bound parameters and known sort keys."""
from __future__ import annotations

import heapq
import json
from collections.abc import Iterable, Iterator
from uuid import uuid4

from ..caches import register_invalidator
from ..errors import IDAError, IDAErrorKind
from .similarity import compare

_SORTS = {
    "address": "sort_address", "name": "name COLLATE NOCASE", "size": "size",
    "calls": "calls", "strings": "strings", "blocks": "blocks",
}


class FunctionIndex:
    def __init__(self, profiles: Iterable[dict]):
        import sqlite3

        self.generation = uuid4().hex
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.count = 0
        try:
            self.db.executescript("""
                CREATE TABLE functions (
                    address TEXT PRIMARY KEY, sort_address TEXT, name TEXT, size INTEGER,
                    calls INTEGER, strings INTEGER, blocks INTEGER, digest TEXT, profile TEXT
                );
                CREATE TABLE refs (address TEXT, kind TEXT, value TEXT);
            """)
            with self.db:
                for item in profiles:
                    self._insert(item)
                self.db.executescript("""
                    CREATE INDEX by_reference ON refs(kind, value, address);
                    CREATE INDEX by_source ON refs(address, kind);
                    CREATE INDEX by_size ON functions(size);
                    CREATE INDEX by_address ON functions(sort_address);
                """)
        except BaseException:
            self.db.close()
            raise

    def _insert(self, item: dict) -> None:
        ea = item["address"]
        # Text keeps unsigned addresses above SQLite's signed 64-bit range intact.
        self.db.execute("INSERT INTO functions VALUES (?,?,?,?,?,?,?,?,?)", (
            ea, f"{int(ea, 16):016x}", item["name"], int(item["size"], 16),
            len(item["callees"]), len(item["strings"]), sum(item["flow"].values()),
            item["digest"], json.dumps(item, ensure_ascii=False),
        ))
        refs = [(ea, "call", name) for name in item["callees"]]
        refs.extend((ea, "string", text) for text in item["strings"])
        refs.extend((ea, kind, name) for name, kind in item["globals"])
        self.db.executemany("INSERT INTO refs VALUES (?,?,?)", refs)
        self.count += 1

    def query(
        self, *, name_contains="", min_size=0, max_size=None, has_strings=None,
        string_contains="", calls_all=None, global_name="", access="any",
        sort_by="address", descending=False, offset=0, count=100,
    ) -> dict:
        if sort_by not in _SORTS or (max_size is not None and max_size < min_size):
            raise IDAError("Invalid sort field or size range", IDAErrorKind.INVALID_INPUT)
        conditions = ["size >= ?"]
        args = [min_size]
        if name_contains:
            conditions.append("instr(lower(name),lower(?)) > 0")
            args.append(name_contains)
        if max_size is not None:
            conditions.append("size <= ?")
            args.append(max_size)
        if has_strings is not None:
            conditions.append("strings > 0" if has_strings else "strings = 0")
        if string_contains:
            conditions.append(
                "address IN (SELECT address FROM refs WHERE kind='string' AND instr(lower(value),lower(?))>0)"
            )
            args.append(string_contains)
        for name in dict.fromkeys(calls_all or []):
            conditions.append("address IN (SELECT address FROM refs WHERE kind='call' AND value=?)")
            args.append(name)
        if global_name:
            kinds = ("read", "write", "address") if access == "any" else (access,)
            placeholders = ",".join("?" for _ in kinds)
            conditions.append(f"address IN (SELECT address FROM refs WHERE kind IN ({placeholders}) AND value=?)")
            args.extend([*kinds, global_name])

        where = " AND ".join(conditions)
        total = self.db.execute(f"SELECT count(*) FROM functions WHERE {where}", args).fetchone()[0]
        order = _SORTS[sort_by] + (" DESC" if descending else " ASC")
        rows = self.db.execute(
            f"SELECT address,name,size,calls,strings,blocks,digest FROM functions WHERE {where} "
            f"ORDER BY {order},sort_address LIMIT ? OFFSET ?", [*args, count or -1, offset],
        )
        data = [dict(row) for row in rows]
        end = offset + len(data)
        return {
            "data": data, "total": total, "next_offset": end if end < total else None,
            "generation": self.generation,
        }

    def similar(self, reference: dict, limit: int, threshold: float) -> list[dict]:
        def candidates() -> Iterator[dict]:
            for row in self.db.execute("SELECT address,name,profile FROM functions ORDER BY sort_address"):
                score = compare(reference, json.loads(row["profile"]))
                if score["score"] >= threshold:
                    yield {"address": row["address"], "name": row["name"], **score}

        return heapq.nlargest(limit, candidates(), key=lambda row: (row["score"], row["identical_bytes"]))


_current: FunctionIndex | None = None


@register_invalidator
def invalidate_index() -> None:
    global _current
    if _current is not None:
        _current.db.close()
        _current = None


def index_status() -> dict:
    if _current is None:
        return {"ready": False, "count": 0, "generation": None}
    return {"ready": True, "count": _current.count, "generation": _current.generation}


def get_index(*, rebuild: bool = False) -> FunctionIndex:
    global _current
    if rebuild or _current is None:
        from ..entries import function_count, function_start
        from .profiles import profile

        rows = (profile(function_start(i)) for i in range(function_count()))
        new = FunctionIndex(rows)
        invalidate_index()
        _current = new
    return _current
