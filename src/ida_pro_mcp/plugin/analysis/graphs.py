"""Bounded breadth-first traversal and selected component relationships."""
from __future__ import annotations

from collections import defaultdict, deque

from ..funcs import get_function
from ..models import CallEdge, CallGraph, Function
from ..tools.functions import callees_at, callers_at
from .evidence import global_names


def call_graph(root: Function, direction: str, depth: int, max_nodes: int) -> CallGraph:
    nodes = {root["address"]: root}
    edges: dict[tuple[str, str], CallEdge] = {}
    queue = deque([(root["address"], 0)])
    truncated = False
    while queue:
        address, level = queue.popleft()
        if level >= depth:
            continue
        for backwards in (False, True):
            if direction != "both" and backwards != (direction == "callers"):
                continue
            ea = int(address, 16)
            adjacent = callers_at(ea) if backwards else callees_at(ea)
            for item in adjacent:
                target = item["address"]
                if target not in nodes:
                    if len(nodes) >= max_nodes:
                        truncated = True
                        continue
                    node = get_function(int(target, 16), raise_error=False)
                    if node is None:
                        node = Function(address=target, name=item["name"], size="0x0")
                    else:
                        queue.append((target, level + 1))
                    nodes[target] = node
                src, dst = (target, address) if backwards else (address, target)
                edges[src, dst] = CallEdge(source=src, target=dst)
    return CallGraph(nodes=list(nodes.values()), edges=list(edges.values()), truncated=truncated)


def component_edges(functions: dict[str, Function]) -> dict:
    edges = []
    uses: dict[tuple[str, str], list[str]] = defaultdict(list)
    for source in functions:
        start = int(source, 16)
        for callee in callees_at(start):
            if callee["address"] in functions:
                edges.append(CallEdge(source=source, target=callee["address"]))
        for address, name in global_names(start).items():
            uses[address, name].append(source)
    shared = [
        {"address": address, "name": name, "functions": sources}
        for (address, name), sources in uses.items() if len(sources) > 1
    ]
    return {"edges": edges, "shared_globals": shared}
