"""A lazy, per-worker SQLite index. Queries only use bound parameters and known sort keys."""
from __future__ import annotations

import heapq
import json
import zlib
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
        self.invalidated = False
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        # SQLite's built-in lower() handles ASCII only.
        self.db.create_function("casefold", 1, str.casefold, deterministic=True)
        self.count = self.processed = 0
        try:
            self.db.executescript("""
                CREATE TABLE functions (
                    address TEXT PRIMARY KEY, sort_address TEXT, name TEXT, size INTEGER,
                    calls INTEGER, strings INTEGER, blocks INTEGER, digest TEXT, profile BLOB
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
                    CREATE INDEX pending ON functions(sort_address) WHERE digest IS NULL;
                """)
        except BaseException:
            self.db.close()
            raise

    def _insert(self, item: dict) -> None:
        ea = item["address"]
        # Text keeps unsigned addresses above SQLite's signed 64-bit range intact.
        self.db.execute("INSERT INTO functions(address,sort_address,name,size) VALUES (?,?,?,?)", (
            ea, f"{int(ea, 16):016x}", item["name"], int(item["size"], 16),
        ))
        self.count += 1
        if "digest" in item:
            self._store_profile(item)
            self.processed += 1

    def _store_profile(self, item: dict) -> dict:
        ea = item["address"]
        fields = dict(calls=len(item["callees"]), strings=len(item["strings"]),
                      blocks=sum(item["flow"].values()), digest=item["digest"])
        # Ranking needs only these features. Avoid duplicating globals and all metadata.
        features = {k: item[k] for k in ("instructions", "flow", "constants", "strings", "callees", "digest")}
        encoded = json.dumps(features, separators=(",", ":"), ensure_ascii=False)
        payload = zlib.compress(encoded.encode(), 1) if len(encoded) >= 1024 else encoded
        self.db.execute(
            "UPDATE functions SET calls=:calls,strings=:strings,blocks=:blocks,digest=:digest,"
            "profile=:profile WHERE address=:address", dict(fields, profile=payload, address=ea),
        )
        refs = [(ea, "call", name) for name in item["callees"]]
        refs.extend((ea, "string", text) for text in item["strings"])
        refs.extend((ea, kind, name) for name, kind in item["globals"])
        self.db.executemany("INSERT INTO refs VALUES (?,?,?)", refs)
        return fields

    def _hydrate(self, rows: list[dict]) -> None:
        from .profiles import profile

        # Resolve SDK data before entering the transaction. Even read APIs
        # can fire IDB events and retire the active SQLite connection.
        for start in range(0, len(rows), 512):
            pending = []
            for row in rows[start:start + 512]:
                if row.get("digest") is None:
                    item = profile(int(row["address"], 16))
                    if self.invalidated or item["address"] != row["address"]:
                        raise IDAError(
                            "Database changed while building function profiles. Repeat the query.",
                            IDAErrorKind.OPERATION_FAILED,
                        )
                    pending.append((row, item))
            with self.db:
                for row, item in pending:
                    row.update(self._store_profile(item))
            self.processed += len(pending)

    def populate(self, batch_size: int = 0) -> None:
        """Fill missing profiles in atomic, resumable batches on IDA's main thread."""
        while self.processed < self.count:
            pending = self.db.execute(
                "SELECT address FROM functions WHERE digest IS NULL ORDER BY sort_address LIMIT ?",
                (min(512, batch_size) if batch_size else 512,),
            ).fetchall()
            if not pending:
                break
            self._hydrate([dict(row) for row in pending])
            if batch_size:
                batch_size -= len(pending)
                if not batch_size:
                    break

    def query(
        self, *, name_contains="", min_size=0, max_size=None, has_strings=None,
        string_contains="", calls_all=None, global_name="", access="any",
        sort_by="address", descending=False, offset=0, count=100,
    ) -> dict:
        if sort_by not in _SORTS or (max_size is not None and max_size < min_size):
            raise IDAError("Invalid sort field or size range", IDAErrorKind.INVALID_INPUT)
        if (sort_by in ("calls", "strings", "blocks") or has_strings is not None
                or string_contains or calls_all or global_name):
            self.populate()
        conditions = ["size >= ?"]
        args = [min_size]
        if name_contains:
            conditions.append("instr(casefold(name),?) > 0")
            args.append(name_contains.casefold())
        if max_size is not None:
            conditions.append("size <= ?")
            args.append(max_size)
        if has_strings is not None:
            conditions.append("strings > 0" if has_strings else "strings = 0")
        if string_contains:
            conditions.append(
                "address IN (SELECT address FROM refs WHERE kind='string' AND instr(casefold(value),?)>0)"
            )
            args.append(string_contains.casefold())
        for name in dict.fromkeys(calls_all or []):
            conditions.append("address IN (SELECT address FROM refs WHERE kind='call' AND value=?)")
            args.append(name)
        if global_name:
            kinds = ("read", "write", "address") if access == "any" else (access,)
            placeholders = ",".join("?" for _ in kinds)
            conditions.append(f"address IN (SELECT address FROM refs WHERE kind IN ({placeholders}) AND value=?)")
            args.extend([*kinds, global_name])

        where = " AND ".join(conditions)
        total = self.count if len(conditions) == 1 and not min_size else self.db.execute(
            f"SELECT count(*) FROM functions WHERE {where}", args
        ).fetchone()[0]
        order = _SORTS[sort_by] + (" DESC" if descending else " ASC")
        if sort_by != "address":
            order += ",sort_address"
        rows = self.db.execute(
            f"SELECT address,name,size,calls,strings,blocks,digest FROM functions WHERE {where} "
            f"ORDER BY {order} LIMIT ? OFFSET ?", [*args, count or -1, offset],
        )
        data = [dict(row) for row in rows]
        if self.processed < self.count:
            self._hydrate(data)
        end = offset + len(data)
        return {
            "data": data, "total": total, "next_offset": end if end < total else None,
            "generation": self.generation,
        }

    def similar(self, reference: dict, limit: int, threshold: float) -> list[dict]:
        self.populate()

        def candidates() -> Iterator[dict]:
            for row in self.db.execute("SELECT address,name,profile FROM functions ORDER BY sort_address"):
                raw = row["profile"]
                score = compare(reference, json.loads(zlib.decompress(raw) if isinstance(raw, bytes) else raw))
                if score["score"] >= threshold:
                    yield {"address": row["address"], "name": row["name"], **score}

        return heapq.nlargest(limit, candidates(), key=lambda row: (row["score"], row["identical_bytes"]))


_current: FunctionIndex | None = None


@register_invalidator
def invalidate_index() -> None:
    global _current
    if _current is not None:
        _current.invalidated = True
        _current.db.close()
        _current = None


def index_status() -> dict:
    if _current is None:
        return {"ready": False, "count": 0, "generation": None, "processed": 0, "details_ready": False}
    return {"ready": True, "count": _current.count, "generation": _current.generation,
            "processed": _current.processed, "details_ready": _current.processed == _current.count}


def get_index(*, rebuild: bool = False) -> FunctionIndex:
    global _current
    if rebuild or _current is None:
        from ..entries import function_count, function_start
        from ..funcs import get_function

        rows = (get_function(function_start(i)) for i in range(function_count()))
        new = FunctionIndex(rows)
        invalidate_index()
        _current = new
    return _current
