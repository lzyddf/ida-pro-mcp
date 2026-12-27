"""Pin the wire contract of every public response model.

The TypedDicts in ``plugin.models`` are part of the JSON-RPC contract: their
field names appear verbatim in MCP responses, so silently renaming or
dropping a field is a breaking change for downstream clients. This test
locks the *intended* field set of each model so accidental drift fails CI
loudly.

When a field is genuinely added/removed/renamed, update the expected set
here as part of the same change so the contract update is explicit in
review.
"""
from __future__ import annotations

from typing import get_type_hints

from ida_pro_mcp.plugin import models

# Each entry: (model class, required-fields, optional-fields).
# "Optional" means ``NotRequired[...]`` in the TypedDict; required keys must
# always appear in valid responses.
_EXPECTED_FIELDS: list[tuple[type, set[str], set[str]]] = [
    (
        models.Metadata,
        {"path", "module", "base", "size", "md5", "sha256", "crc32", "filesize", "processor",
         "bitness", "byte_order", "file_type", "address_bits", "pointer_bits", "ida_pointer_bits",
         "code_byte_bits", "data_byte_bits", "abi", "decompiler_status"},
        set(),
    ),
    (models.DecompilationAttempt, {"address", "status", "error"}, set()),
    (
        models.DatabaseHealth,
        {"pid", "idb_path", "ida_version", "processor", "analysis_ready", "hexrays_ready",
         "hexrays_initialized", "decompiler_status", "last_decompilation"},
        {"probe_skipped"},
    ),
    (models.Export, {"address", "name", "ordinal", "forwarder"}, set()),
    (models.CallEdge, {"source", "target"}, set()),
    (models.CallGraph, {"nodes", "edges", "truncated"}, set()),
    (models.FunctionLookup, {"query", "function", "error"}, set()),
    (models.Function, {"address", "name", "size"}, {"local_entry", "source"}),
    (models.ConvertedNumber, {"decimal", "hexadecimal", "bytes", "ascii", "binary"}, set()),
    (models.Page, {"data", "total", "next_offset"}, set()),
    (models.Global, {"address", "name"}, set()),
    (models.Import, {"address", "imported_name", "module"}, set()),
    (models.String, {"address", "length", "string"}, set()),
    (models.DisassemblyLine, {"address", "instruction"}, {"segment", "label", "comments"}),
    (models.DecompiledLine, {"line", "text"}, {"address"}),
    (models.Argument, {"name", "type"}, set()),
    (models.StackFrameVariable, {"name", "offset", "size", "type"}, set()),
    (
        models.DisassemblyFunction,
        {"name", "start_ea", "stack_frame", "lines"},
        {"return_type", "arguments"},
    ),
    (models.Xref, {"address", "type", "function"}, {"target", "parents"}),
    (models.ByteSearchResult, {"addresses", "next_address"}, set()),
    (models.BasicBlock, {"id", "start", "end", "predecessors", "successors"}, set()),
    (models.FunctionCFG, {"function", "blocks"}, set()),
    (models.RangeAnalysisResult, {"start", "end", "rebuilt_code"}, set()),
    (models.StructureMember, {"name", "offset", "size", "type"}, {"bit_offset", "bit_size"}),
    (models.StructureDefinition, {"name", "size", "members"}, set()),
    (models.StructureMemberValue, {"name", "offset", "type", "size", "value"}, {"is_nested_udt", "bit_offset", "bit_size"}),
    (models.StructureAtAddress, {"struct_name", "address", "members"}, set()),
    (models.Callee, {"address", "name", "type"}, {"alternate_targets"}),
    (models.PatchResult, {"address", "before", "after"}, set()),
    (models.PatchedByte, {"address", "file_offset", "original", "patched"}, set()),
]


class TestFieldSets:
    def test_every_model_matches_expected_field_set(self):
        for cls, required, optional in _EXPECTED_FIELDS:
            keys = set(get_type_hints(cls).keys())
            expected = required | optional
            assert keys == expected, (
                f"{cls.__name__} fields drifted: expected {sorted(expected)}, got {sorted(keys)}"
            )

    def test_required_keys_match_typeddict_required_set(self):
        # ``__required_keys__`` is an authoritative source -- if it disagrees
        # with our table, the test table is wrong (or the model annotation is
        # missing ``NotRequired``).
        for cls, required, _optional in _EXPECTED_FIELDS:
            assert set(cls.__required_keys__) == required, (
                f"{cls.__name__} __required_keys__={sorted(cls.__required_keys__)} != "
                f"expected {sorted(required)}"
            )
