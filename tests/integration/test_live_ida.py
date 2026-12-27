"""End-to-end smoke test against a real headless IDA process.

The normal suite uses lightweight IDA SDK stubs and remains runnable on CI.
Set ``IDA_PRO_HOME`` and ``IDA_PRO_MCP_INTEGRATION_BINARY`` to opt into this
test. Always work on an isolated copy, including the reopen check.
"""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from ida_pro_mcp.client import IDARpcClient
from ida_pro_mcp.plugin.jsonrpc import RemoteJSONRPCError
from ida_pro_mcp.spawner import IdatNotFoundError, Spawner, locate_idat

INTEGRATION_BINARY_ENV = "IDA_PRO_MCP_INTEGRATION_BINARY"


@pytest.fixture
def integration_binary(tmp_path) -> Path:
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
    target = tmp_path / binary.name
    shutil.copyfile(binary, target)
    return target


@pytest.mark.integration
def test_headless_ida_bootstrap_and_metadata_rpc(integration_binary: Path):
    """Exercise spawn, bootstrap, JSON-RPC dispatch, metadata, and shutdown."""
    spawner = Spawner()
    result = spawner.open(integration_binary)
    try:
        assert not result.reused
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
        assert spawner.close(result.session.session_id), "IDA required forced termination"
        assert Path(result.session.idb_path).is_file()

    reopened = spawner.open(integration_binary)
    info = reopened.session
    try:
        assert not reopened.reused
        client = IDARpcClient(host=info.host, port=info.port, timeout=30, rpc_token=info.rpc_token)
        assert client.call("server_health", {})["analysis_ready"]
        restored = client.call("get_metadata", {})
        assert restored["sha256"] == metadata["sha256"]
        if restored["sha256"]:
            with integration_binary.open("rb") as stream:
                assert restored["sha256"] == hashlib.file_digest(stream, "sha256").hexdigest()
    finally:
        assert spawner.close(info.session_id)
