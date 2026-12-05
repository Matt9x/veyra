"""R9 C2-R2D — the current-head cross-boundary qualification (§37 of the C2 brief).

The scenario, on the ACTUAL final candidate heads, with no fixture standing in for either
side:

    Runtime Broker → RealCoreClient → the real Core ABI/0.4 peer (a real subprocess)

    open run            — `open_run` over the real wire
    real authorization  — `authorize_action` decided by Core's own permission evaluator
    real effect         — the FileWriteAdapter writes the workspace file exactly once
    durable outcome     — the Broker's durable SQLite log carries the SETTLED entry with the
                          result digest and the effect receipt on the typed AttemptRef
    real settle_effect  — the execution facts are reported to Core
    Core Observation    — Core constructs it from what IT verifies in its own workspace
    locator resolution  — a finish claim against Core's published locator resolves
    Core EvidenceRecord — Core mints it from the settled Observation (never from the claim)
    propose_finish      — Core authors the verdict

What is NOT acceptable per §37: MORE_EVIDENCE_REQUIRED *because the observation-origin
bridge does not exist*. The bridge now exists, and the assertion below is exactly that the
claimed locator RESOLVES (`residual_deficit` empty). A `REPAIR_REQUIRED` verdict is a
Core-owned gate outcome unrelated to observation origin — with this spec's criterion
declaring `read_file` as its evidence method while the honest provenance of the settled
observation is the Runtime's own tool id, the declared-method vocabulary refuses the source.
That is the boundary working, not a gap.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    FinishVerdict,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
    ProposeFinishRequest,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from zonghe_runtime.runtime import ActionIdentity, ActionProposal
from zonghe_runtime.runtime.authorizer import ActionAuthorizer
from zonghe_runtime.runtime.broker import Broker
from zonghe_runtime.runtime.effect_class import EffectClass, PermissionClass
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.tools import FileWriteAdapter, ToolRegistry, ToolRegistration

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"


@pytest.fixture()
def cross_boundary(tmp_path, monkeypatch):
    """Real peer + real broker + real durable log over one shared workspace."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    spec = {
        "task_id": "T-XBOUND", "spec_version": 2, "repo_root": str(workspace),
        "request": "write the effect file",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the file exists with the agreed content",
             "evidence_method": "read_file", "evidence_paths": ["effect.txt"]},
        ],
    }
    (meta / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    profile = tmp_path / "operator-profile.json"
    profile.write_text(
        json.dumps({"policy_version": "v2",
                    "rules": [{"capabilities": ["write"], "authorization": "allow"}]}),
        encoding="utf-8",
    )
    from zonghe_runtime.runtime.real_core_client import build_production_core_client

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "run-home"))
    client = build_production_core_client(
        core_root=CORE_ROOT, meta_root=meta, permission_profile=profile,
    )
    client.workspace = workspace
    client.meta = meta

    opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
    assert opened.admitted is True
    run_id = opened.run_id
    epoch = opened.authority_epoch

    # The Runtime's durable execution log for this run — the crash window's witness.
    from zonghe_runtime.runtime.durability import open_run_log

    durable_log = open_run_log(run_id="xbound-1", start_wall_time=0.0,
                               path=tmp_path / "run-home" / "xbound-1" / "run.db")
    adapter = FileWriteAdapter(
        path=workspace / "effect.txt", content_template="the agreed content",
        workspace_root=workspace,
    )
    broker = Broker(
        registry=ToolRegistry(
            (ToolRegistration(tool_id="file_write",
                              effect_class=EffectClass.RECONCILABLE_WRITE,
                              permission_class=PermissionClass.WRITE),)
        ),
        authorizer=ActionAuthorizer(core=client),
        adapter=adapter,
    )
    yield client, broker, adapter, durable_log, run_id, epoch, workspace
    client.close()


def test_the_observation_origin_chain_reaches_core_evidence(cross_boundary) -> None:
    client, broker, adapter, durable_log, run_id, epoch, workspace = cross_boundary

    # -- real authorization, over the wire, decided by Core's own evaluator ------------
    attempt_id = "xbound:att-1"
    invocation_id = "xbound:inv-1"
    dispatch = broker.dispatch(
        proposal=ActionProposal(tool_id="file_write", args_digest="args-A"),
        attempt_id=attempt_id,
        invocation_id=invocation_id,
        authority_epoch=epoch,
        log=durable_log,
        wall_time=1.0,
        attempt_number=1,
    )
    assert not dispatch.refused_before_start, dispatch.refusal_reason
    assert dispatch.observation is not None
    assert dispatch.observation.verdict.value == "SUCCEEDED"

    # -- the world effect happened EXACTLY ONCE, measured on the adapter ---------------
    assert [i.tool_id for i in adapter.invocations] == ["file_write"]

    # -- the outcome is DURABLE, with the settlement material on the typed ref ---------
    settled_entries = [
        chained.entry for chained in durable_log.entries
        if chained.entry.attempt is not None
        and chained.entry.attempt.phase in ("SETTLED_KNOWN", "SETTLED_UNKNOWN",
                                            "OBSERVED_KNOWN", "OBSERVED_UNKNOWN")
    ]
    assert settled_entries, "no durable SETTLED entry"
    ref = settled_entries[-1].attempt
    assert ref.effect_receipt == dispatch.observation.effect_receipt
    assert ref.payload_digest == dispatch.observation.payload_digest

    # -- real settle_effect: report the past execution, never dispatch a new one -------
    content = (workspace / "effect.txt").read_bytes()
    settled = client.settle_effect(
        SettleEffectRequest(
            invocation_id=invocation_id,
            tool="file_write",
            effect_class="RECONCILABLE_WRITE",
            args_digest="args-A",
            binding_digest=ActionIdentity(
                attempt_id=attempt_id, tool_id="file_write", args_digest="args-A",
            ).body_digest(),
            outcome="SUCCEEDED",
            affected_paths=dispatch.observation.affected_paths,
        ),
        authority_epoch=epoch,
    )
    assert not isinstance(settled, ABIRefusal), settled
    assert settled.outcome == "applied"
    assert settled.idempotent is False
    # The locator is CORE's derivation over the bytes CORE hashed in ITS workspace.
    expected_locator = f"file:effect.txt#{hashlib.sha256(content).hexdigest()}"
    assert settled.locators == (expected_locator,), settled.locators

    # -- Core holds the Observation; a replay is recognized, no second effect ----------
    replay = client.settle_effect(
        SettleEffectRequest(
            invocation_id=invocation_id,
            tool="file_write",
            effect_class="RECONCILABLE_WRITE",
            args_digest="args-A",
            binding_digest=ActionIdentity(
                attempt_id=attempt_id, tool_id="file_write", args_digest="args-A",
            ).body_digest(),
            outcome="SUCCEEDED",
            affected_paths=dispatch.observation.affected_paths,
        ),
        authority_epoch=epoch,
    )
    assert not isinstance(replay, ABIRefusal), replay
    assert replay.idempotent is True
    assert [i.tool_id for i in adapter.invocations] == ["file_write"], (
        "a settlement replay repeated the world effect"
    )

    # -- locator claim → Core EvidenceRecord → Core-authored verdict -------------------
    finished = client.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", expected_locator),)),
        authority_epoch=epoch,
    )
    assert not isinstance(finished, ABIRefusal), finished
    # The claim RESOLVED against the Observation Core settled: the observation-origin
    # bridge exists and works. §37's unacceptable outcome is MORE_EVIDENCE_REQUIRED-because-
    # no-observation; that cannot happen here.
    assert finished.residual_deficit == (), finished
    assert finished.verdict is not FinishVerdict.MORE_EVIDENCE_REQUIRED, finished
    assert finished.verdict is not FinishVerdict.BLOCKED, finished

    obligations = client.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
    assert obligations.available is True, obligations
    # The evidence id Core minted names the settled invocation (`ev-<invocation>-<n>`).
    assert obligations.projection["admitted_evidence"] == [f"C-1::ev-{invocation_id}-0"], (
        obligations.projection
    )

    # -- and the lease is real, too -----------------------------------------------------
    lease = client.lease(
        LeaseRequest(op=LeaseOp.ACQUIRE, holder="runtime-xbound", ttl_seconds=60),
        authority_epoch=epoch,
    )
    assert not isinstance(lease, ABIRefusal), lease
    assert lease.granted is True
