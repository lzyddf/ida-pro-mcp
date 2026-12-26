"""Extract stable function features on the IDA main thread, without decompiling."""
from __future__ import annotations

import hashlib
from collections import Counter

import ida_funcs
import ida_xref
import idaapi
import idautils
import idc

from ..funcs import get_function
from ..memory import read_exact
from ..tools.control_flow import basic_blocks
from ..tools.functions import callees_at
from .evidence import code_items, string_index


def profile(ea: int) -> dict:
    function = get_function(ea)
    start = int(function["address"], 16)
    digest = hashlib.sha256()
    instructions: Counter[str] = Counter()
    values: set[str] = set()
    strings: set[str] = set()
    globals_used: set[tuple[str, str]] = set()
    literals = string_index()
    for address in code_items(start):
        insn = idautils.DecodeInstruction(address)
        if insn is None:
            continue
        digest.update(read_exact(address, insn.size))
        operands = []
        for operand in insn:
            if operand.type == idaapi.o_void:
                break
            operands.append(str(operand.type))
            if operand.type == idaapi.o_imm:
                values.add(hex(operand.value))
        mnemonic = idc.print_insn_mnem(address).lower()
        instructions[f"{mnemonic} {','.join(operands)}"] += 1
        for ref in idautils.XrefsFrom(address, ida_xref.XREF_DATA):
            if ref.to in literals:
                strings.add(literals[ref.to]["string"])
            elif name := idc.get_name(ref.to):
                access = {ida_xref.dr_R: "read", ida_xref.dr_W: "write"}.get(ref.type, "address")
                globals_used.add((name, access))

    flow = Counter(
        f"{len(block['predecessors'])}:{len(block['successors'])}"
        for block in basic_blocks(ida_funcs.get_func(start))
    )
    return {
        **function,
        "digest": digest.hexdigest() if instructions else "",
        "instructions": dict(instructions), "flow": dict(flow),
        "constants": sorted(values), "strings": sorted(strings), "globals": sorted(globals_used),
        "callees": sorted({callee["name"] for callee in callees_at(start)}),
    }
