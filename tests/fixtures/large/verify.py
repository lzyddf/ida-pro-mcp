"""Check the optional reference corpus locally. No downloads or execution."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


def main():
    base = Path(__file__).resolve().parent
    folder = Path(os.environ.get("IDA_PRO_MCP_LARGE_SAMPLES", base / "inputs"))
    failed = []
    for entry in json.loads((base / "corpus.json").read_text(encoding="utf-8")):
        path = folder / entry["name"]
        if not path.is_file():
            failed.append(f"Missing {path.name}")
            continue
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != entry["sha256"]:
                failed.append(f"Different build of {path.name}")
                continue
        print(f"Verified {entry['build']} ({entry['arch']})")
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    main()
