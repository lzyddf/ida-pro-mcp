"""Compound analysis tools. Each request enters IDA's main thread once."""
from __future__ import annotations

from typing import Annotated, Any, Literal

import idc

from .. import entries
from ..analysis.evidence import constants, exports, lookups, referenced_strings
from ..analysis.graphs import call_graph, component_edges
from ..doc import Doc
from ..errors import IDAError
from ..funcs import get_analysis_func, get_function
from ..ida_sync import idaread
from ..models import CallGraph, Export, FunctionLookup, Page, String
from ..params import FilterParam, FunctionTargetParam, PageCountParam, PageOffsetParam
from ..registry import jsonrpc
from ._helpers import paginate, substring_filter
from .control_flow import basic_blocks
from .decompile import pseudocode
from .functions import callees_at, callers_at
from .listings import import_rows, segment_rows
from .metadata import current_metadata

Section = Literal["prototype", "pseudocode", "callers", "callees", "strings", "constants", "basic_blocks"]
Targets = Annotated[list[str], Doc("Function names or addresses, in request order")]


@jsonrpc
@idaread
def survey_binary(
    limit: Annotated[int, Doc("Maximum number of example symbols in each category", ge=0)] = 20,
) -> dict[str, Any]:
    """Summarize architecture, segments, entry points, imports, exports and function count."""
    imports = import_rows()
    exported = exports()
    return {
        "metadata": current_metadata(), "segments": segment_rows(),
        "function_count": entries.function_count(), "import_count": len(imports),
        "entry_count": len(exported), "imports": imports[:limit], "exports": exported[:limit],
    }


@jsonrpc
@idaread
def list_exports(
    offset: PageOffsetParam = 0, count: PageCountParam = 100, filter: FilterParam = "",
) -> Page[Export]:
    """List named IDA entries including export ordinals and forwarded names when available."""
    return paginate(substring_filter(exports(), filter, "name"), offset, count)


@jsonrpc
@idaread
def lookup_functions(queries: Targets) -> list[FunctionLookup]:
    """Resolve a batch of function names and addresses, reporting each missing function separately."""
    return list(lookups(queries))


@jsonrpc
@idaread
def get_function_strings(function: FunctionTargetParam) -> list[String]:
    """Return the string literals directly referenced by instructions in this function."""
    return referenced_strings(get_analysis_func(function).start_ea)


@jsonrpc
@idaread
def get_function_constants(function: FunctionTargetParam) -> list[dict[str, str]]:
    """Return immediate operands with their instruction addresses."""
    return constants(get_analysis_func(function).start_ea)


@jsonrpc
@idaread
def analyze_function(
    function: FunctionTargetParam,
    include: Annotated[list[Section] | None, Doc("Sections to return. Omit to include all sections.")] = None,
) -> dict[str, Any]:
    """Collect selected function details in one request, preserving results if decompilation fails."""
    func = get_analysis_func(function)
    ea = entries.canonical(func.start_ea)
    loaders = {
        "prototype": lambda: idc.get_type(entries.body_address(ea)) or idc.get_type(ea),
        "pseudocode": lambda: pseudocode(ea),
        "callers": lambda: callers_at(ea),
        "callees": lambda: callees_at(ea),
        "strings": lambda: referenced_strings(ea),
        "constants": lambda: constants(ea),
        "basic_blocks": lambda: basic_blocks(func),
    }
    result: dict[str, Any] = {"function": get_function(ea)}
    for section in loaders if include is None else dict.fromkeys(include):
        try:
            result[section] = loaders[section]()
        except IDAError as exc:
            result.setdefault("errors", {})[section] = str(exc)
    if "prototype" in result and not result["prototype"] and result.get("pseudocode"):
        result["prototype"] = result["pseudocode"].splitlines()[0]
    return result


@jsonrpc
@idaread
def analyze_component(functions: Targets) -> dict[str, Any]:
    """Find internal calls and shared globals among a set of functions."""
    queries = list(lookups(functions))
    selected = {row["function"]["address"]: row["function"] for row in queries if row["function"]}
    return {"functions": queries, **component_edges(selected)}


@jsonrpc
@idaread
def get_call_graph(
    function: FunctionTargetParam,
    direction: Literal["callers", "callees", "both"] = "callees",
    max_depth: Annotated[int, Doc("Maximum number of edges from the root", ge=0)] = 2,
    max_nodes: Annotated[int, Doc("Maximum graph size including the root", gt=0)] = 100,
) -> CallGraph:
    """Traverse the call graph. Edges always point from caller to callee."""
    return call_graph(get_function(get_analysis_func(function).start_ea), direction, max_depth, max_nodes)
