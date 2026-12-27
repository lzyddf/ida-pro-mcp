"""Standalone IDAPython pass over a saved test database. No MCP imports."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

import ida_auto
import ida_funcs
import ida_idp
import ida_loader
import ida_pro
import idautils


def shared_calls():
    owners = defaultdict(set)
    for function in idautils.Functions():
        for start, end in idautils.Chunks(function):
            if start != function:
                owners[start, end].add(function)
    edges = set()
    for (start, end), parents in owners.items():
        if len(parents) < 2:
            continue
        for ea in idautils.Heads(start, end):
            insn = idautils.DecodeInstruction(ea)
            if insn is None or not ida_idp.is_call_insn(insn):
                continue
            for target in idautils.CodeRefsFrom(ea, 0):
                callee = ida_funcs.get_func(target)
                if callee:
                    owner = ida_funcs.get_func(ea).start_ea
                    edges.update((parent, callee.start_ea) for parent in parents - {owner})
    return sorted(edges)


def main():
    if not ida_auto.auto_wait():
        raise RuntimeError("Analysis interrupted")
    offsets = json.loads(Path("offsets.json").read_text())
    entries = [[ida_loader.get_fileregion_ea(ea) for ea in pair] for pair in offsets]
    Path("oracle.json").write_text(json.dumps(dict(edges=shared_calls(), entries=entries)))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        ida_pro.qexit(1)
    ida_pro.qexit(0)
