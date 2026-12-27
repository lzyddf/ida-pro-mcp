"""Permissions, authenticated transports and client tool discovery."""
from __future__ import annotations

import asyncio
import os
import threading

import pytest
from starlette.testclient import TestClient

from ida_pro_mcp.cli import _build_arg_parser
from ida_pro_mcp.client import IDARpcClient
from ida_pro_mcp.installer.config import build_mcp_config
from ida_pro_mcp.plugin import session
from ida_pro_mcp.plugin.errors import IDARpcTransportError
from ida_pro_mcp.plugin.http_server import Server
from ida_pro_mcp.plugin.jsonrpc import RemoteJSONRPCError
from ida_pro_mcp.plugin.registry import RPCRegistry
from ida_pro_mcp.policy import ToolPolicy
from ida_pro_mcp.server import build_mcp_server
from ida_pro_mcp.session_registry import SessionRegistry
from ida_pro_mcp.spawner import Spawner


def build(policy=ToolPolicy(), **kwargs):
    return build_mcp_server(SessionRegistry(), spawner=Spawner(), include_unsafe=True, policy=policy, **kwargs)


def test_read_only_cannot_be_overridden_by_unsafe():
    mcp = build(ToolPolicy(read_only=True))
    tools = asyncio.run(mcp.list_tools())
    assert all(tool.annotations.readOnlyHint for tool in tools)
    assert {"get_metadata", "analyze_function"} <= {tool.name for tool in tools}
    assert {"set_comment", "patch_bytes", "close_file", "save_database"}.isdisjoint(t.name for t in tools)


def test_minimal_groups_do_not_grant_new_permissions():
    mcp = build(ToolPolicy("minimal", groups="read,patch"))

    async def exercise():
        async def tools():
            return {tool.name for tool in await mcp.list_tools()}

        assert "patch_bytes" not in await tools()
        _, catalog = await mcp.call_tool("list_tool_groups", {})
        assert "patch" in catalog and "type_editing" not in catalog
        await mcp.call_tool("load_tool_group", {"group": "patch"})
        assert "patch_bytes" in await tools()
        assert "reanalyse_file" not in await tools()

    asyncio.run(exercise())


@pytest.mark.parametrize("transport", ["sse_app", "streamable_http_app"])
def test_http_authentication(transport):
    server = build(host="0.0.0.0", token="test-secret")
    with TestClient(getattr(server, transport)()) as client:
        assert client.get("/test").status_code == 401
        assert client.get("/test", headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.get("/test", headers={"Authorization": "Bearer test-secret"}).status_code == 404
    with pytest.raises(ValueError, match="IDA_MCP_AUTH_TOKEN"):
        getattr(build(host="0.0.0.0"), transport)()


def test_private_worker_token_and_rpc_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "base_dir", lambda: tmp_path)
    registry = RPCRegistry()

    @registry.register
    def example() -> str:
        return "ok"

    registry.allowed_methods = frozenset()
    server = Server(registry=registry, rpc_token="test-token")
    server.bind()
    info = session.make_info(
        session_id="test", pid=os.getpid(), host=server.host, port=server.bound_port,
        input_file="sample", idb_path="sample.i64", rpc_token="test-token",
    )
    session.write(info)
    assert "test-token" not in repr(info)
    assert "rpc_token" not in session.get("test").to_dict()
    thread = threading.Thread(target=server.serve_in_current_thread)
    thread.start()
    try:
        for size in (0, 4096, 256 * 1024):
            params = {"data": "a" * size} if size else {}
            with pytest.raises(IDARpcTransportError, match="401"):
                IDARpcClient(host=info.host, port=info.port).call("example", params)
        client = SessionRegistry().resolve("test")
        with pytest.raises(RemoteJSONRPCError, match="permission_denied"):
            client.call("example", {})
        registry.allowed_methods = frozenset({"example"})
        assert client.call("example", {}) == "ok"
    finally:
        server.stop()
        thread.join(2)


def test_policy_round_trips_through_config():
    config = build_mcp_config(ida_home="/ida", policy=ToolPolicy("minimal", True, "read"))
    args = _build_arg_parser().parse_args(config["args"][1:])
    assert args.read_only and args.profile == "minimal" and args.groups == "read"
    with pytest.raises(ValueError, match="Unknown permission"):
        ToolPolicy(groups="typo")


def test_remote_config_never_serializes_the_server_secret(monkeypatch):
    monkeypatch.setenv("IDA_MCP_AUTH_TOKEN", "private-key")
    config = build_mcp_config(transport="streamable-http", host="192.168.1.50")
    assert config["headers"] == {"Authorization": "Bearer REPLACE_WITH_IDA_MCP_AUTH_TOKEN"}
    assert "private-key" not in str(config)
