"""Expose only the permitted tools, optionally loading categories on demand."""
from __future__ import annotations

from collections import defaultdict

from mcp.types import ToolAnnotations

from .execution import client_key
from .policy import CORE, group_for


def annotations(name: str, unsafe: bool) -> ToolAnnotations:
    group = group_for(name, unsafe=unsafe)
    read = group == "read"
    return ToolAnnotations(
        readOnlyHint=read,
        destructiveHint=not read and name not in {"open_file", "open_macho_analysis", "open_macho_pair"},
        idempotentHint=read or name in {"set_comment", "revert_patches"},
        openWorldHint=False,
    )


class Catalog:
    def __init__(self, mcp):
        self.available: dict[str, list[str]] = defaultdict(list)
        self.loaded: dict[str, set[str]] = defaultdict(set)

        @mcp.tool(annotations=annotations("list_tool_groups", False))
        async def list_tool_groups() -> dict[str, list[str]]:
            """List the categories and tool names permitted by this server."""
            return dict(self.available)

        @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True))
        async def load_tool_group(group: str) -> list[str]:
            """Expose one permitted category in this client's tools/list."""
            if group not in self.available:
                raise ValueError(f"Unknown category {group!r}")
            self.loaded[client_key(mcp)].update(self.available[group])
            try:
                transport = mcp.get_context().session
            except ValueError:
                pass
            else:
                await transport.send_tool_list_changed()
            return self.available[group]

    def visible(self, client: str, name: str) -> bool:
        return name in CORE or name in self.loaded[client]
