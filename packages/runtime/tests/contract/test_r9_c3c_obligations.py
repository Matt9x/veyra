"""R9 C3-C — OBLIGATIONS alignment: REAL Core is canonical, measured over the wire.

The chain under test:

    settle_effect -> Core Observation -> view(OBLIGATIONS) -> the Runtime's frontier

The state machine Core's own projection now reports (§13's four states, measured):

    open                — the criterion has NO material at Core (`unproven_criteria` names it;
                          the Runtime's frontier carries a Core-sourced term, so the
                          Scheduler produces evidence rather than proposing);
    material-present    — after a valid settlement the criterion's evidence path is covered
                          by a Core-held Observation: the criterion leaves `unproven_criteria`
                          (nothing falsely blocks the Scheduler) — and STILL nothing is
                          verified: no PASS, no DONE, no admitted binding exists;
    satisfied           — only `propose_finish` + the verifier admit evidence, and the
                          OBLIGATIONS projection then reports what Core bound;
    verification-dependent — the distinction between material and completion is carried in
                          the projection itself (`verification_status` stays None until a
                          verification is recorded).

REAL Core is canonical here: every answer comes from the real peer. FakeCore's pairing
vocabulary (`crit::ev` open obligations from a rig's declared pairs) is a deliberately
narrower subset — it models the completion handshake scenario, not the material
projection; this suite is the real-Core ground truth that subset must not contradict.
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    OpenRunRequest,
    ProposeFinishRequest,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime.frontier import FrontierTermKind, derive_frontier
from zonghe_runtime.runtime.real_core_client import build_production_core_client

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"


def _binding(tool: str, args_digest: str) -> str:
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


@pytest.fixture()
def obligations_world(tmp_path):
    """A real peer whose spec declares ONE criterion with a declared evidence path."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    spec = {
        "task_id": "T-C3C", "spec_version": 2, "repo_root": str(workspace),
        "request": "produce the effect file",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the effect file exists with the agreed payload",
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
    client = build_production_core_client(
        core_root=CORE_ROOT, meta_root=meta, permission_profile=profile,
    )
    client.workspace = workspace
    client.meta = meta
    opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
    client.epoch = opened.authority_epoch
    yield client, opened.authority_epoch, workspace
    client.close()


def _obligations(client, epoch: int) -> dict:
    answer = client.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
    assert not isinstance(answer, ABIRefusal), answer
    assert answer.available is True, answer
    return dict(answer.projection)


def _settle_effect(client, epoch: int, content: bytes = b"the agreed payload\n") -> dict:
    binding = _binding("file_writer", "args-A")
    authorized = client.authorize_action(
        AuthorizeActionRequest(
            invocation_id="inv-1", action="file_writer", args_digest="args-A",
            binding_digest=binding, effect_class="RECONCILABLE_WRITE",
        ),
        authority_epoch=epoch,
    )
    assert not isinstance(authorized, ABIRefusal), authorized
    (client.workspace / "effect.txt").write_bytes(content)
    settled = client.settle_effect(
        SettleEffectRequest(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
            affected_paths=("effect.txt",),
        ),
        authority_epoch=epoch,
    )
    assert not isinstance(settled, ABIRefusal), settled
    return settled.model_dump()


class TestRealObligationsAlignment:
    def test_before_settlement_the_obligation_is_open(self, obligations_world) -> None:
        client, epoch, workspace = obligations_world
        projection = _obligations(client, epoch)
        assert projection["unproven_criteria"] == ["C-1"]
        assert projection["admissible_evidence_ids"] == []
        assert projection["admissibility_source"] == "CORE"
        assert projection["verification_status"] is None

        # And the Runtime's frontier reads that as a Core-sourced term: the Scheduler
        # produces evidence, it does not propose.
        view = CoreFactView(
            open_obligations=tuple(projection["open_obligations"]),
            unproven_criteria=tuple(projection["unproven_criteria"]),
            admissible_evidence_ids=tuple(projection["admissible_evidence_ids"]),
        )
        from zonghe_runtime.runtime import ExecutionLog

        frontier = derive_frontier(
            log=ExecutionLog(run_id="r", start_wall_time=0.0),
            core_view=view, authority=None, authoritative_epoch=epoch,
        )
        kinds = {term.kind for term in frontier.terms}
        assert FrontierTermKind.UNPROVEN_CRITERION in kinds, frontier

    def test_after_settlement_material_is_present_but_nothing_is_verified(
        self, obligations_world
    ) -> None:
        client, epoch, workspace = obligations_world
        settled = _settle_effect(client, epoch)
        assert settled["outcome"] == "applied"

        projection = _obligations(client, epoch)
        # The material discharges the execution obligation: the criterion no longer reads
        # as unproven, so nothing falsely blocks the Scheduler.
        assert projection["unproven_criteria"] == []
        # ...and the material/verification distinction is carried in the projection itself.
        assert projection["verification_status"] is None

        # A settlement is not a verifier PASS: proposing with the Core-published locator
        # runs the verifier, which answers in its own vocabulary — and no DONE exists
        # anywhere on the wire.
        locator = settled["locators"][0]
        payload_bytes = b"the agreed payload\n"
        expected_locator = "file:effect.txt#" + hashlib.sha256(payload_bytes).hexdigest()
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", locator),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        # Core minted the evidence from the settled Observation (the claim resolved)...
        assert finished.residual_deficit == (), finished
        # ...and the VERDICT is Core's own — not a settlement echo, and not DONE.
        assert finished.verdict.value in {
            "REPAIR_REQUIRED", "MORE_EVIDENCE_REQUIRED", "PASS_WITH_WARNINGS", "PASS",
        }
        obligations_after = _obligations(client, epoch)
        # What the verifier admitted is now reported from Core's own verification record.
        assert obligations_after["verification_status"] == finished.verdict.value
        # No operation in the signed surface returned or set a DONE: the phase is the
        # peer's business and DONE is the sole finisher's — never the wire's.
        counters = client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=epoch)
        assert "DONE" not in str(counters.projection.get("phase", "")), counters

    def test_the_frontier_empties_after_settlement_so_the_scheduler_can_propose(
        self, obligations_world
    ) -> None:
        client, epoch, workspace = obligations_world
        _settle_effect(client, epoch)
        projection = _obligations(client, epoch)
        view = CoreFactView(
            open_obligations=tuple(projection["open_obligations"]),
            unproven_criteria=tuple(projection["unproven_criteria"]),
            admissible_evidence_ids=tuple(projection["admissible_evidence_ids"]),
        )
        from zonghe_runtime.runtime import ExecutionLog

        frontier = derive_frontier(
            log=ExecutionLog(run_id="r", start_wall_time=0.0),
            core_view=view, authority=None, authoritative_epoch=epoch,
        )
        core_terms = [t for t in frontier.terms if t.source.value == "CORE"]
        assert core_terms == [], frontier
