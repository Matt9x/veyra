"""Integration test: live Core <-> Runtime ZR-ABI/0.5 subprocess contract."""

from __future__ import annotations

import json
from pathlib import Path

from veritas.owner_migration import workspace_identity
from veritas.zr_abi_v05 import PROTOCOL_VERSION as CORE_PROTOCOL
from veritas.zr_abi_v05 import SCHEMA_DIGEST as CORE_SCHEMA_DIGEST
from veyra.paths import resolve_core_root
from zonghe_runtime.abi import OpenRunRequest
from zonghe_runtime.runtime.real_core_client_v05 import (
    PROTOCOL as RT_PROTOCOL,
    SCHEMA_DIGEST as RT_SCHEMA_DIGEST,
    RealCoreClientV05,
)

FROZEN_DIGEST = "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756"


def test_core_and_runtime_abi_v05_handshake_and_authority(tmp_path: Path) -> None:
    assert CORE_PROTOCOL == RT_PROTOCOL == "ZR-ABI/0.5"
    assert CORE_SCHEMA_DIGEST == RT_SCHEMA_DIGEST == FROZEN_DIGEST

    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "target.txt").write_text("evidence line\n", encoding="utf-8")

    host_cfg = {
        "task_id": "T-INT-ABI05",
        "workspace_id": workspace_identity(str(ws))["workspace_id"],
        "draft": {
            "draft_id": "draft-int-01",
            "schema_version": 3,
            "user_intent": "inspect target.txt",
            "request": {"value": "inspect target.txt", "origin": "user"},
            "success_conditions": [{"value": "read target.txt", "origin": "user"}],
            "allowed_paths": [{"value": ".", "origin": "user"}],
            "repo_root": str(ws),
        },
        "workspace_registry_path": str(tmp_path / "workspace-registry.sqlite3"),
        "entry_qualification": "offline_disposable_v05",
        "runtime_source_root": None,
        "budget": {
            "requests": 10,
            "tool_calls": 10,
            "tokens": 10000,
            "output_bytes": 100000,
            "wall_seconds": 600,
        },
        "capabilities": ["read"],
        "holder": "integration-host",
        "lease_expires_at": "2999-01-01T00:00:00Z",
        "tool_effects": {"read_file": "PURE_READ"},
    }
    host_path = tmp_path / "host.json"
    host_path.write_text(json.dumps(host_cfg), encoding="utf-8")

    client = RealCoreClientV05(
        core_root=resolve_core_root(),
        meta_root=tmp_path / "core-state",
        host_config=host_path,
    )
    try:
        opened = client.open_run(OpenRunRequest(spec_ref="T-INT-ABI05", idempotency_key="int-1"))
        assert opened.admitted is True
        assert opened.authority_epoch >= 1

        authority = client.task_authority(authority_epoch=opened.authority_epoch)
        assert authority.available is True
        assert authority.projection is not None
        assert authority.projection.request == "inspect target.txt"

        budget = client.budget_view()
        assert budget["budget"]["tool_calls"] == 10
        assert budget["occupied"]["tool_calls"] == 0

        owner = client.verify_owner()
        assert owner.valid is True
    finally:
        client.close()
