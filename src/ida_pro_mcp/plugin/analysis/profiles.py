"""Extract stable function features on the IDA main thread, without decompiling."""
from __future__ import annotations

from collections import Counter

import ida_xref
import idaapi
import idautils
import idc

from ..funcs import get_analysis_func, get_function
from ..tools.control_flow import basic_blocks
from ..tools.functions import add_callee, decoded_targets
from .digest import InstructionDigest
from .evidence import code_items, string_index


def profile(ea: int) -> dict:
    function = get_function(ea)
    start = int(function["address"], 16)
    digest = InstructionDigest()
    callees = {}
    instructions: Counter[str] = Counter()
    values: set[str] = set()
    strings: set[str] = set()
    globals_used: set[tuple[str, str]] = set()
    literals = string_index()
    for address in code_items(start):
        insn = idautils.DecodeInstruction(address)
        if insn is None:
            digest.valid = False
            continue
        digest.append(address, insn.size)
        for target in decoded_targets(address, insn):
            add_callee(callees, target)
        operands = []
        for operand in insn:
            if operand.type == idaapi.o_void:
                break
            operands.append(str(operand.type))
            if operand.type == idaapi.o_imm:
                values.add(hex(operand.value))
        # Rendering the disassembly can create or remove automatic names and
        # fire IDB hooks mid-index. Read the decoded processor identity instead.
        mnemonic = (insn.get_canon_mnem() or f"itype_{insn.itype}").lower()
        instructions[f"{mnemonic} {','.join(operands)}"] += 1
        for ref in idautils.XrefsFrom(address, ida_xref.XREF_DATA):
            if ref.to in literals:
                strings.add(literals[ref.to]["string"])
            elif name := idc.get_name(ref.to):
                access = {ida_xref.dr_R: "read", ida_xref.dr_W: "write"}.get(ref.type, "address")
                globals_used.add((name, access))

    digest.flush()
    flow = Counter(
        f"{len(block['predecessors'])}:{len(block['successors'])}"
        for block in basic_blocks(get_analysis_func(start))
    )
    return {
        **function,
        "digest": digest.digest.hexdigest() if digest.valid and instructions else "",
        "digest_complete": digest.valid and bool(instructions),
        "code_bytes": digest.size if digest.valid else None,
        "instructions": dict(instructions), "flow": dict(flow),
        "constants": sorted(values), "strings": sorted(strings), "globals": sorted(globals_used),
        "callees": sorted({callee["name"] for callee in callees.values()}),
    }
