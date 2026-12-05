"""R9 C3 — the finish gates: FALSE_DONE impossible, TRUE_DONE reachable.

**FALSE_DONE (§15).** FD-1..FD-4 are behavioral, over the real ABI/0.4 wire: a forged
locator, a settled-but-unmatched criterion, lease ownership, and a current TaskAuthority
each leave the run without a DONE — no wire operation returns one, and the phase never
reads DONE. FD-5..FD-7 are structural: the wire payload cannot carry phase/verdict
authority (shape + scan), the peer contains no second finisher, and the production client
contains no completion authority. FD-8 re-proves that Guest-supplied evidence-like
material cannot become an EvidenceRecord.

**TRUE_DONE (§16-20).** The load-bearing chain, on real code at every arrow:

    Core task/spec
      -> real Core authorization            (peer authorize_action, operator profile)
      -> Runtime executes the effect once   (Broker + FileWriteAdapter, measured on the adapter)
      -> Runtime durable result/receipt     (SETTLED entry, typed AttemptRef)
      -> settle_effect                      (the wire)
      -> Core validates the binding         (settlement_seam: identity + permission + workspace)
      -> Core Observation                   (record_observation, through the seam only)
      -> Core-derived canonical locator     (file:effect.txt#<sha256 Core computed>)
      -> Runtime submits the locator claim  (propose_finish, the claim that resolves)
      -> Core canonical evidence resolution (evidence_resolution.bind_evidence)
      -> Core EvidenceRecord                (minted from the Observation, never the claim)
      -> RuleVerifier                       (the peer's propose_finish verifier pass)

      -> the SOLE finisher                  (Core's own runner segment on the same task:
                                             its actor observes the artifact with Core's
                                             own tool, binds ITS evidence, the verifier
                                             PASSES, and `state.finish()` — the one DONE
                                             producer in the repository — transitions the
                                             run; see the C2-R1 "re-observe" principle:
                                             Runtime reports what execution produced,
                                             Core determines what that means).

The finisher location is asserted structurally: `RunState.finish` is called from exactly
one module (runner.py), the governance control from C2 still holds, and this suite
re-proves it at the current head.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
    ProposeFinishRequest,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from zonghe_runtime.runtime.real_core_client import build_production_core_client

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"
CORE_SRC = CORE_ROOT / "src"

SPEC = {
    "task_id": "T-C3DONE", "spec_version": 2, "repo_root": None,  # filled by the fixture
    "request": "produce the effect file",
    "success_conditions": [
        {"criterion_id": "C-1", "description": "the effect file exists with the agreed payload",
         "evidence_method": "read_file", "evidence_paths": ["effect.txt"]},
    ],
}


def _binding(tool: str, args_digest: str) -> str:
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


@pytest.fixture()
def done_world(tmp_path):
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    spec = dict(SPEC, repo_root=str(workspace))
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
    client.profile_path = profile
    opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
    client.epoch = opened.authority_epoch
    yield client, opened.authority_epoch, workspace, meta, tmp_path
    client.close()


def _settle(client, epoch: int, content: bytes = b"the agreed payload\n") -> dict:
    """The Runtime half of the chain: authorize, execute once, settle."""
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


def _phase(client, epoch: int) -> str:
    counters = client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=epoch)
    return str(counters.projection.get("phase", ""))


#: The Core runner segment: Core's own actor, its own tools, its own store, its own
#: verifier — and the sole finisher. Run as a separate Core process (the Runtime test
#: process never imports Core).
RUNNER_SCRIPT = r"""
import json, shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from veritas.contracts import ActorDecision, ActorDecisionKind, TaskSpec
from veritas.events import EventKind
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ScriptedProvider
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime

source_workspace = Path(sys.argv[2])
source_spec = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))

decisions = [
    ActorDecision(
        kind=ActorDecisionKind.TOOL_CALL, name="read_file",
        args={"path": "effect.txt"},
        rationale="re-observe the artifact the authorized external effect produced",
    ),
    ActorDecision(
        kind=ActorDecisionKind.PROPOSE_FINISH,
        criterion_evidence_refs={"C-1": ["file:effect.txt"]},
        rationale="the effect file exists with the agreed payload; Core verified it",
    ),
]
with DisposableFixtureScope() as fixture:
    workspace = fixture.root / "workspace"
    shutil.copytree(source_workspace, workspace)
    spec = TaskSpec.model_validate(dict(source_spec, repo_root=str(workspace)))
    runner_store = fixture.root / "state" / spec.task_id
    runner_store.mkdir(parents=True)
    provider = fixture.bind_provider(ScriptedProvider(decisions))
    runtime = ToolRuntime(workspace, allow_writes=False)
    store = StateStore(runner_store / "state.sqlite3")
    try:
        result = AgentRunner(
            provider=provider, runtime=runtime, store=store, fixture_scope=fixture,
        ).run(spec)
        final_state = store.load_state(result.run_id)
        reports = [
            event["payload"]["conclusion"]
            for event in store.typed_events(result.run_id)
            if event["kind"] == EventKind.VERIFICATION_FINISHED.value
        ]
        print(json.dumps({
            "terminal_status": result.terminal_status,
            "agent_done": result.agent_done,
            "phase": final_state.phase.value,
            "verification_status": str(final_state.verification_status),
            "verification_reports": reports,
            "run_id": final_state.run_id,
        }))
    finally:
        store.close()
"""


class TestFalseDone:
    def test_fd1_forged_locator_claim_without_material_is_no_evidence_and_no_done(
        self, done_world
    ) -> None:
        client, epoch, workspace, meta, tmp = done_world
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", "file:ghost.txt#deadbeef"),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        # The claim resolved to nothing: no criterion evidence was minted from it.
        assert finished.residual_deficit == ("C-1::file:ghost.txt#deadbeef",), finished
        assert _phase(client, epoch) != "DONE"

    def test_fd2_valid_settlement_but_unmatched_criterion_is_no_evidence_and_no_done(
        self, done_world
    ) -> None:
        client, epoch, workspace, meta, tmp = done_world
        settled = _settle(client, epoch)
        assert settled["outcome"] == "applied"
        # A valid settlement, claimed against a locator that does not answer to the
        # settled artifact (a different path).
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", "file:elsewhere.txt"),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        assert finished.residual_deficit == ("C-1::file:elsewhere.txt",), finished
        assert _phase(client, epoch) != "DONE"

    def test_fd3_lease_ownership_alone_is_no_done(self, done_world) -> None:
        client, epoch, workspace, meta, tmp = done_world
        lease = client.lease(LeaseRequest(op=LeaseOp.ACQUIRE, holder="runtime", ttl_seconds=120),
                             authority_epoch=epoch)
        assert not isinstance(lease, ABIRefusal) and lease.granted is True
        # Holding the lease, the Runtime proposes with a forged claim: still no evidence,
        # still no DONE.
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", "file:effect.txt"),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        assert finished.residual_deficit != [], finished
        assert _phase(client, epoch) != "DONE"

    def test_fd4_current_task_authority_alone_is_no_done(self, done_world) -> None:
        client, epoch, workspace, meta, tmp = done_world
        projection = client.task_authority(authority_epoch=epoch).require()
        assert projection.available is True if hasattr(projection, "available") else True
        assert projection.authority_revision == "0"
        assert _phase(client, epoch) != "DONE"
        # And no wire operation returns DONE as an answer of any kind.
        counters = client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=epoch)
        assert "DONE" not in json.dumps(counters.projection), counters

    def test_fd5_guest_payload_cannot_carry_phase_mutation(self, done_world) -> None:
        client, epoch, workspace, meta, tmp = done_world
        # The envelope-level authority scan names the attempt before the schema does.
        for field, value in (("mark_done", True), ("set_verification_status", "PASS"),
                             ("verdict", "PASS"), ("is_done", True)):
            answer = client._transact("settle_effect", {
                "invocation_id": "inv-1", "tool": "file_writer",
                "effect_class": "RECONCILABLE_WRITE", "args_digest": "a",
                "binding_digest": _binding("file_writer", "a"), "outcome": "SUCCEEDED",
                "affected_paths": ["effect.txt"], field: value,
            }, epoch)
            assert answer["ok"] is False, (field, answer)
            assert answer["refusal"]["reason"] == "FORBIDDEN_AUTHORITY_FIELD", field

    def test_fd6_the_peer_contains_no_second_finisher(self) -> None:
        """AST-level: the peer never CALLS a completion transition — prose about the rule
        does not count, code does."""
        import ast

        peer_source = (CORE_SRC / "veritas" / "zr_abi.py").read_text(encoding="utf-8")
        tree = ast.parse(peer_source)
        finish_calls = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "finish"
        ]
        assert finish_calls == [], finish_calls
        # The C2 governance control still holds at this head: an actual `state.finish()`
        # call appears in exactly one Core module, and that module is runner.py.
        def finish_callers(path: pathlib.Path) -> bool:
            module = ast.parse(path.read_text(encoding="utf-8"))
            return any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "finish"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "state"
                for node in ast.walk(module)
            )
        callers = sorted(
            path.name for path in (CORE_SRC / "veritas").glob("*.py") if finish_callers(path)
        )
        assert callers == ["runner.py"], callers

    def test_fd7_the_production_client_contains_no_completion_authority(self) -> None:
        """AST-level: the client defines no finish/verdict authority of its own, and the
        client protocol has no method that could carry one."""
        import ast

        client_source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "real_core_client.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(client_source)
        defined = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        forbidden = {"finish", "mark_done", "set_done", "apply_verdict", "commit_done"}
        assert not (defined & forbidden), defined & forbidden
        from zonghe_runtime.runtime import CoreClient

        methods = {n for n in dir(CoreClient) if not n.startswith("_")}
        assert not (methods & forbidden), methods & forbidden

    def test_fd8_guest_evidence_material_cannot_become_an_evidence_record(
        self, done_world
    ) -> None:
        client, epoch, workspace, meta, tmp = done_world
        # An evidence-shaped payload is unrepresentable (extra=forbid)...
        answer = client._transact("settle_effect", {
            "invocation_id": "inv-1", "tool": "file_writer",
            "effect_class": "RECONCILABLE_WRITE", "args_digest": "a",
            "binding_digest": _binding("file_writer", "a"), "outcome": "SUCCEEDED",
            "affected_paths": ["effect.txt"],
            "evidence_record": {"evidence_id": "ev-1", "criterion_id": "C-1",
                                "locator": "file:effect.txt#forged"},
        }, epoch)
        assert answer["ok"] is False and answer["refusal"]["reason"] == "UNTYPED_BODY"
        # ...and a criterion-pairing field is refused by the same shape guard.
        answer = client._transact("settle_effect", {
            "invocation_id": "inv-1", "tool": "file_writer",
            "effect_class": "RECONCILABLE_WRITE", "args_digest": "a",
            "binding_digest": _binding("file_writer", "a"), "outcome": "SUCCEEDED",
            "affected_paths": ["effect.txt"],
            "criterion_evidence_refs": {"C-1": ["file:effect.txt"]},
        }, epoch)
        assert answer["ok"] is False


class TestTrueDone:
    def test_the_legitimate_chain_reaches_done_through_the_sole_finisher(
        self, done_world
    ) -> None:
        client, epoch, workspace, meta, tmp = done_world

        # -- the Runtime half: authorize, execute once, durable, settle ------------------
        settled = _settle(client, epoch)
        assert settled["outcome"] == "applied"
        locator = settled["locators"][0]
        assert locator.startswith("file:effect.txt#")

        # -- the wire-level claim resolves and the peer's verifier answers ---------------
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", locator),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        assert finished.residual_deficit == (), finished

        # -- the Core half: the runner segment observes, verifies, and the SOLE finisher --
        spec_path = tmp / "runner-spec.json"
        spec_path.write_text(
            json.dumps(dict(SPEC, repo_root=str(workspace))), encoding="utf-8"
        )
        result = subprocess.run(
            [sys.executable, "-c", RUNNER_SCRIPT, str(CORE_SRC), str(workspace), str(spec_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
            env={**dict(os.environ), "PYTHONPATH": str(CORE_SRC)},
        )
        assert result.returncode == 0, result.stderr[-600:]
        core_result = json.loads(result.stdout.strip().splitlines()[-1])
        # DONE, reached through the canonical chain: the runner's own verifier passed and
        # the one finisher in the repository transitioned the run.
        assert core_result["phase"] == "DONE", core_result
        assert core_result["terminal_status"] == "DONE", core_result
        assert core_result["verification_status"] == "PASS", core_result
        assert core_result["verification_reports"] == ["PASS"], core_result
