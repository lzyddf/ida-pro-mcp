"""Indexed function queries and worker-local operations for database comparison."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from ..analysis.index import get_index, index_status
from ..analysis.profiles import profile
from ..doc import Doc
from ..errors import IDAError, IDAErrorKind
from ..funcs import get_analysis_func
from ..ida_sync import idaread
from ..params import FunctionTargetParam, PageCountParam, PageOffsetParam
from ..registry import jsonrpc
from .listings import _format_local_type, type_by_ordinal, type_index


@jsonrpc
@idaread
def index_functions(
    rebuild: bool = False, full: bool = False,
    batch_size: Annotated[int, Doc("Build at most this many remaining profiles, zero for no limit", ge=0)] = 0,
) -> dict[str, Any]:
    """Index addresses, names and sizes. Use full or a positive batch_size to precompute profiles."""
    index = get_index(rebuild=rebuild)
    if full or batch_size:
        index.populate(batch_size)
    return index_status()


@jsonrpc
@idaread
def get_index_status() -> dict[str, Any]:
    """Report metadata readiness, processed profiles, details_ready, count and generation."""
    return index_status()


@jsonrpc
@idaread
def query_functions(
    name_contains: str = "",
    min_size: Annotated[int, Doc("Minimum function size in bytes", ge=0)] = 0,
    max_size: Annotated[int | None, Doc("Maximum function size in bytes", ge=0)] = None,
    has_strings: bool | None = None,
    string_contains: str = "",
    calls_all: Annotated[list[str] | None, Doc("Require calls to all of these exact symbol names")] = None,
    global_name: str = "",
    access: Literal["any", "read", "write", "address"] = "any",
    sort_by: Literal["address", "name", "size", "calls", "strings", "blocks"] = "address",
    descending: bool = False,
    offset: PageOffsetParam = 0,
    count: PageCountParam = 100,
) -> dict[str, Any]:
    """Filter functions by size, calls, referenced strings and global accesses. Build the index if needed."""
    if access != "any" and not global_name:
        raise IDAError("Specify global_name when filtering by access", IDAErrorKind.INVALID_INPUT)
    return get_index().query(
        name_contains=name_contains, min_size=min_size, max_size=max_size, has_strings=has_strings,
        string_contains=string_contains, calls_all=calls_all, global_name=global_name, access=access,
        sort_by=sort_by, descending=descending, offset=offset, count=count,
    )


@jsonrpc
@idaread
def get_function_profile(function: FunctionTargetParam) -> dict[str, Any]:
    """Summarize instruction shapes, CFG degrees, constants and references for a function."""
    return profile(get_analysis_func(function).start_ea)


@jsonrpc
@idaread
def _rank_functions(reference: dict, limit: int, threshold: float) -> list[dict]:
    """Score candidates in the destination worker without transferring its whole index."""
    return get_index().similar(reference, limit, threshold)


@jsonrpc
@idaread
def _type_declarations() -> dict[str, str]:
    """Compare declarations by name independently of local ordinal numbering."""
    return {
        name: _format_local_type(ordinal, type_by_ordinal(ordinal)).split("\n", 2)[-1].strip()
        for ordinal, name, _ in type_index()
    }
