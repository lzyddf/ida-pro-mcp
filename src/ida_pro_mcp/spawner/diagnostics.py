"""Extract bounded, deduplicated loader diagnostics from the current startup only."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

_WARNING = re.compile(r"\b(?:warning|error|failed|fatal|corrupted|inconsistent|too many xrefs)\b", re.IGNORECASE)


def startup_warnings(log: Path, offset: int) -> tuple[str, ...]:
    try:
        with log.open("rb") as f:
            size = f.seek(0, 2)
            f.seek(max(offset if offset <= size else 0, size - 256 * 1024))
            text = f.read(256 * 1024).decode("utf-8", "replace")
    except OSError:
        return ()
    messages = Counter(line.strip()[:240] for line in text.splitlines() if _WARNING.search(line))
    return tuple(f"{n}x {line}" if n > 1 else line for line, n in messages.most_common(10))
