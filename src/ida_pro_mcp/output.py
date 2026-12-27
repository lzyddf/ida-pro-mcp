"""Bound MCP output while preserving the existing structured response for small results."""
from __future__ import annotations

import asyncio
import json
import time
from collections import OrderedDict
from typing import Any
from uuid import uuid4

from mcp import types
from mcp.server.fastmcp import FastMCP

from .auth import BearerAuth
from .catalog import Catalog
from .execution import client_key
from .runtime_args import is_loopback


class OutputStore:
    def __init__(self, limit: int, *, capacity: int = 32_000_000, ttl: int = 600):
        if limit < 1024:
            raise ValueError("Output budget must be at least 1024 characters")
        self.limit = limit
        self.capacity = capacity
        self.ttl = ttl
        self._size = 0
        self._items: OrderedDict[str, tuple[str, float, str, str]] = OrderedDict()

    def _expire(self, incoming: int = 0) -> None:
        now = time.monotonic()
        while self._items:
            _, expires, _, content = next(iter(self._items.values()))
            if expires > now and self._size + incoming <= self.capacity:
                break
            self._items.popitem(last=False)
            self._size -= len(content)

    def put(self, owner: str, content: str, encoding: str) -> dict[str, Any]:
        if len(content) > self.capacity:
            raise ValueError("Result exceeds cache capacity. Narrow the query or request a smaller page.")
        self._expire(len(content))
        output_id = uuid4().hex
        self._items[output_id] = (owner, time.monotonic() + self.ttl, encoding, content)
        self._size += len(content)
        return self.read(owner, output_id, 0, self.limit)

    def discard_owner(self, owner: str) -> None:
        """Release still-live output pages when their transport closes."""
        expired = [key for key, item in self._items.items() if item[0] == owner]
        for key in expired:
            self._size -= len(self._items.pop(key)[3])

    def check_request_size(self, name: str, arguments: dict[str, Any]) -> None:
        """Reject known unpageable results before the worker allocates the buffer."""
        if name not in {"read_bytes", "convert_number"}:
            return
        try:
            width = int(arguments.get("size"))
        except (ValueError, TypeError, OverflowError):
            return  # Let the tool validate optional and malformed arguments.
        if name == "convert_number":
            minimum = 3 * width - 1  # space-separated hexadecimal
        else:
            encoding = arguments.get("output_format", "hex_compact")
            if encoding == "base64":
                minimum = 4 * ((width + 2) // 3)
            elif encoding == "hex_spaced":
                minimum = 5 * width - 1
            else:
                minimum = 2 * width
        if minimum > max(self.limit, self.capacity):
            raise ValueError("Requested size exceeds the output budget. Request a smaller size.")

    def read(self, owner: str, output_id: str, offset: int, count: int) -> dict[str, Any]:
        self._expire()
        item = self._items.get(output_id)
        if not item or item[0] != owner:
            raise ValueError("Output expired or unavailable")
        _, _, encoding, content = item
        if offset < 0 or offset > len(content) or count <= 0:
            raise ValueError("Invalid output offset or count")
        end = min(len(content), offset + min(count, self.limit))
        return {
            "output_id": output_id, "format": encoding, "total": len(content),
            "content": content[offset:end], "truncated": end < len(content),
            "next_offset": end if end < len(content) else None,
        }


def _serialize(result: Any) -> tuple[str, str]:
    if isinstance(result, tuple):
        value = result[1]
        if isinstance(value, dict) and value.keys() == {"result"} and isinstance(value["result"], str):
            return value["result"], "text"
    elif isinstance(result, dict):
        value = result
    else:
        return "\n".join(block.text for block in result if isinstance(block, types.TextContent)), "text"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")), "json"


class AnalysisMCP(FastMCP):
    """Expose cache continuation as a valid alternative to the normal MCP output."""

    def __init__(self, *args, output_limit: int = 48_000, token: str | None = None, minimal=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.outputs = OutputStore(output_limit)
        self.token = token
        self.catalog = Catalog(self) if minimal else None

        @self.tool(annotations=types.ToolAnnotations(readOnlyHint=True))
        async def read_output(output_id: str, offset: int = 0, count: int = 48000) -> dict[str, Any]:
            """Read the next part of a cached result using output_id and next_offset."""
            return self.outputs.read(client_key(self), output_id, offset, count)

    def _secure(self, app):
        if self.token:
            app.add_middleware(BearerAuth, token=self.token)
        elif not is_loopback(self.settings.host):
            raise ValueError("Set IDA_MCP_AUTH_TOKEN before serving MCP on a non-loopback address")
        return app

    def sse_app(self, mount_path=None):
        return self._secure(super().sse_app(mount_path))

    def streamable_http_app(self):
        return self._secure(super().streamable_http_app())

    async def list_tools(self):
        tools = await super().list_tools()
        if self.catalog:
            owner = client_key(self)
            tools = [tool for tool in tools if self.catalog.visible(owner, tool.name)]
        for tool in tools:
            if tool.outputSchema and tool.name != "read_output":
                schema = dict(tool.outputSchema)
                definitions = schema.pop("$defs", {})
                tool.outputSchema = {
                    "type": "object", "$defs": definitions, "anyOf": [
                        schema, {"type": "object", "required": ["output_id", "truncated", "content", "next_offset"]},
                    ],
                }
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        if self.catalog and not self.catalog.visible(client_key(self), name):
            raise ValueError(f"Load the permitted group for {name} first")
        self.outputs.check_request_size(name, arguments)
        result = await super().call_tool(name, arguments)
        if name == "read_output":
            return result
        content, encoding = await asyncio.to_thread(_serialize, result)
        if len(content) <= self.outputs.limit:
            return result
        page = self.outputs.put(client_key(self), content, encoding)
        return [types.TextContent(type="text", text=json.dumps(page, ensure_ascii=False))], page
