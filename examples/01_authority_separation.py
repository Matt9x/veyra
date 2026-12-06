"""Example 01: Veyra Core Authority Separation & Live ZR-ABI/0.5 Handshake.

Demonstrates two core invariants offline (zero LLM calls):
1. RunState refuses transition to DONE without VerificationConclusion.PASS.
2. Headless Veyra Runtime communicates with Veyra Core over ZR-ABI/0.5 subprocess RPC.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from veritas.contracts import VerificationConclusion
from veritas.owner_migration import workspace_identity
from veritas.state import Phase, RunState, StateTransitionError
from veyra.paths import resolve_core_root
from zonghe_runtime.abi import OpenRunRequest
from zonghe_runtime.runtime.real_core_client_v05 import RealCoreClientV05


def demo_runstate_gate() -> None:
    state = RunState(run_id="ex-01-run", task_id="ex-01-task")
    state.start()
    state.begin_verification()
    try:
        state.finish()
    except StateTransitionError as exc:
        print(f"[gate] Blocked premature DONE transition as expected: {exc}")
    state.verification_status = VerificationConclusion.PASS
    state.finish()
    assert state.phase == Phase.DONE
    print(f"[gate] Transitioned to {state.phase.value} only after PASS verdict.")


def demo_live_abi_v05_peer() -> None:
    core_root = resolve_core_root()
    with tempfile.TemporaryDirectory(prefix="veyra-ex01-") as tmp_str:
        root = Path(tmp_str)
        ws = root / "workspace"
        ws.mkdir()
        (ws / "notes.txt").write_text("hello veyra\n", encoding="utf-8")
        host_cfg = {
            "task_id": "T-EX01",
            "workspace_id": workspace_identity(str(ws))["workspace_id"],
            "draft": {
                "draft_id": "draft-ex01",
                "schema_version": 3,
                "user_intent": "inspect notes.txt",
                "request": {"value": "inspect notes.txt", "origin": "user"},
                "success_conditions": [{"value": "read notes.txt", "origin": "user"}],
                "allowed_paths": [{"value": ".", "origin": "user"}],
                "repo_root": str(ws),
            },
            "workspace_registry_path": str(root / "workspace-registry.sqlite3"),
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
            "holder": "example-01-host",
            "lease_expires_at": "2999-01-01T00:00:00Z",
            "tool_effects": {"read_file": "PURE_READ"},
        }
        host_path = root / "host.json"
        host_path.write_text(json.dumps(host_cfg), encoding="utf-8")

        client = RealCoreClientV05(
            core_root=core_root,
            meta_root=root / "core-state",
            host_config=host_path,
        )
        try:
            opened = client.open_run(OpenRunRequest(spec_ref="T-EX01", idempotency_key="ex01"))
            authority = client.task_authority(authority_epoch=opened.authority_epoch)
            owner = client.verify_owner()
            print(
                f"[abi-v05] protocol={client.protocol} run_id={opened.run_id} "
                f"epoch={opened.authority_epoch} owner_valid={owner.valid} "
                f"authority_available={authority.available}"
            )
        finally:
            client.close()


def main() -> int:
    demo_runstate_gate()
    demo_live_abi_v05_peer()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
