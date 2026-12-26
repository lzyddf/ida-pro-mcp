"""End-to-end smoke test against a real headless IDA process.

The normal suite uses lightweight IDA SDK stubs and remains runnable on CI.
Set ``IDA_PRO_HOME`` and ``IDA_PRO_MCP_INTEGRATION_BINARY`` to opt into this
test. The selected binary should be a disposable copy because IDA may create
or update database artefacts next to it.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from ida_pro_mcp.client import IDARpcClient
from ida_pro_mcp.plugin.jsonrpc import RemoteJSONRPCError
from ida_pro_mcp.spawner import IdatNotFoundError, Spawner, locate_idat

INTEGRATION_BINARY_ENV = "IDA_PRO_MCP_INTEGRATION_BINARY"


@pytest.fixture(scope="module")
def integration_binary() -> Path:
    """Resolve and validate the explicitly selected disposable sample."""
    raw = os.environ.get(INTEGRATION_BINARY_ENV)
    if not raw:
        pytest.skip(
            f"set {INTEGRATION_BINARY_ENV} to run the real-IDA integration test"
        )

    binary = Path(raw).expanduser().resolve()
    if not binary.is_file():
        pytest.fail(f"{INTEGRATION_BINARY_ENV} is not a file: {binary}", pytrace=False)

    try:
        locate_idat()
    except IdatNotFoundError as exc:
        pytest.fail(str(exc), pytrace=False)
    return binary


@pytest.mark.integration
def test_headless_ida_bootstrap_and_metadata_rpc(integration_binary: Path):
    """Exercise spawn, bootstrap, JSON-RPC dispatch, metadata, and shutdown."""
    spawner = Spawner()
    result = spawner.open(integration_binary)
    try:
        client = IDARpcClient(
            host=result.session.host,
            port=result.session.port,
            timeout=30,
            rpc_token=result.session.rpc_token,
        )
        metadata = client.call("get_metadata", {})

        health = client.call("server_health", {})
        assert health["pid"] == result.session.pid
        assert health["processor"] and health["ida_version"]
        if not result.reused:
            saved = client.call("save_database", {})
            assert Path(saved).is_file()
        assert metadata["module"]
        assert metadata["base"].startswith("0x")
        assert metadata["size"].startswith("0x")
        assert Path(metadata["path"]).resolve() == integration_binary
        segments = client.call("list_segments", {})
        if segments:
            unmapped = max(int(seg["end"], 16) for seg in segments)
            if unmapped + 8 < 2**64 - 1:
                with pytest.raises(RemoteJSONRPCError, match="initialized bytes"):
                    client.call("read_value", {"address": hex(unmapped), "kind": "qword"})
                with pytest.raises(RemoteJSONRPCError, match="initialized bytes"):
                    client.call("read_bytes", {"address": hex(unmapped), "size": 8})
    finally:
        # Never close a session that was already owned by another workflow.
        if not result.reused:
            assert spawner.close(result.session.session_id), 'IDA required forced termination'
            assert Path(result.session.idb_path).is_file()
