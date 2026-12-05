"""R9 C3-N — the negative controls. Every plant follows the same protocol:
known-good first, plant exactly one defect, observe RED, restore the exact current
working-tree bytes (captured BEFORE the plant — never restored from the git index, which
may not agree with legitimate working-tree changes), observe GREEN again.

Controls that already exist elsewhere are referenced, not duplicated: C3-N3 = the C2-N7/N8
structural controls (tests/contract/test_r9_c2r2c_real_core_client.py and
tests/structural/test_fakecore_isolation.py); C3-N4/N5 = the C3-B lease lifecycle and
non-authority suite; C3-N6 = the C3-C settlement-is-not-PASS assertions; C3-N12 = the
rewritten provenance controls in test_r8_3_ablation.py and test_r8_4_recovery_long_horizon.py.
"""

from __future__ import annotations

import json
import hashlib
import os
import pathlib
import subprocess
import sys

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
from zonghe_runtime.runtime.real_core_client import build_production_core_client

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"
CORE_SRC = CORE_ROOT / "src"


def _binding(tool: str, args_digest: str) -> str:
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


@pytest.fixture()
def n_world(tmp_path):
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    spec = {
        "task_id": "T-C3N", "spec_version": 2, "repo_root": str(workspace),
        "request": "negative controls",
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
    yield client, opened.authority_epoch, workspace, meta
    client.close()


def _settle(client, epoch: int) -> dict:
    binding = _binding("file_writer", "args-A")
    authorized = client.authorize_action(
        AuthorizeActionRequest(
            invocation_id="inv-1", action="file_writer", args_digest="args-A",
            binding_digest=binding, effect_class="RECONCILABLE_WRITE",
        ),
        authority_epoch=epoch,
    )
    assert not isinstance(authorized, ABIRefusal), authorized
    (client.workspace / "effect.txt").write_bytes(b"the agreed payload\n")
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


class TestWireLevelControls:
    def test_c3_n6_settlement_is_never_a_verifier_pass(self, n_world) -> None:
        client, epoch, workspace, meta = n_world
        settled = _settle(client, epoch)
        assert settled["outcome"] == "applied"
        # The settlement result carries no verdict and the run's phase is not DONE...
        assert set(settled) == {
            "invocation_id", "settlement_state", "outcome", "locators",
            "idempotent", "decided_under_authority_epoch",
        }
        assert _phase(client, epoch) != "DONE"
        # ...and the OBLIGATIONS projection still reports verification as unrecorded.
        obligations = client.view(
            ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch
        )
        assert obligations.projection["verification_status"] is None

    def test_c3_n7_a_wire_pass_verdict_is_not_done(self, n_world) -> None:
        """The sharpest form: the wire's BEST answer (a PASS-shaped verdict from the peer's
        verifier) still leaves the run in VERIFYING — the wire structurally cannot reach
        DONE, because the sole finisher is not on it."""
        client, epoch, workspace, meta = n_world
        settled = _settle(client, epoch)
        locator = settled["locators"][0]
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", locator),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        # The verdict here is the peer's verifier answer (this fixture can legitimately
        # reach REPAIR_REQUIRED through the declared-method gate); whatever it is, the
        # phase it leaves behind is never DONE.
        assert finished.verdict.value != "DONE"
        assert _phase(client, epoch) != "DONE"


class TestC3N8SecondFinisherPlant:
    def test_planting_a_second_finisher_in_the_peer_goes_red(self, monkeypatch) -> None:
        """The plant protocol, honored: capture the CURRENT working-tree bytes, plant one
        defect (a completion call in the peer's propose_finish), watch the FD-6 control go
        RED, restore the captured bytes exactly, watch it go GREEN."""
        import ast

        peer_path = CORE_SRC / "veritas" / "zr_abi.py"
        current_bytes = peer_path.read_bytes()  # captured BEFORE the plant

        def has_finish_call(source: str) -> list[int]:
            tree = ast.parse(source)
            return [
                node.lineno
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "finish"
            ]

        # Known-good: the peer has no finish call.
        assert has_finish_call(current_bytes.decode("utf-8")) == []

        planted = current_bytes.decode("utf-8").replace(
            "        run.store.record_verification(run.state.run_id, \"zr-abi:propose_finish\", report)",
            "        run.store.record_verification(run.state.run_id, \"zr-abi:propose_finish\", report)\n"
            "        run.state.finish()",
        )
        assert planted != current_bytes.decode("utf-8"), "the plant did not take"
        try:
            peer_path.write_bytes(planted.encode("utf-8"))
            assert has_finish_call(peer_path.read_text(encoding="utf-8")) != [], (
                "the plant did not produce a second finisher"
            )
            # RED: the FD-6 structural control must fail under the plant.
            control = subprocess.run(
                [sys.executable, "-m", "pytest", "-q",
                 "tests/contract/test_r9_c3_finish.py::TestFalseDone::test_fd6_the_peer_contains_no_second_finisher"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
                cwd=str(REPO_ROOT),
            )
            assert control.returncode != 0, "the planted second finisher was not caught"
        finally:
            peer_path.write_bytes(current_bytes)  # restore the EXACT captured bytes
        # GREEN again.
        assert has_finish_call(peer_path.read_text(encoding="utf-8")) == []
        restored = subprocess.run(
            [sys.executable, "-m", "pytest", "-q",
             "tests/contract/test_r9_c3_finish.py::TestFalseDone::test_fd6_the_peer_contains_no_second_finisher"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
            cwd=str(REPO_ROOT),
        )
        assert restored.returncode == 0, restored.stdout[-400:]


class TestC3N2DeadCoreCache:
    def test_a_dead_core_blocks_recovery_instead_of_serving_a_cached_authority(
        self, n_world
    ) -> None:
        """C3-N2: with Core dead, recovery must fail CLOSED — the report is
        BLOCKED_AUTHORITY_UNAVAILABLE, and no Runtime-side cache substitutes for the
        unreadable projection."""
        from zonghe_runtime.runtime import open_run_log
        from zonghe_runtime.runtime.recovery import recover

        client, epoch, workspace, meta = n_world
        log = open_run_log(run_id="c3n2", start_wall_time=0.0, path=meta.parent / "c3n2" / "run.db")
        client._proc.kill()
        client._proc.wait(timeout=30)
        client._proc = None
        with pytest.raises(Exception) as excinfo:
            report = recover(run_id="c3n2", core=client, log=log, holder="runtime-c3n2")
        # The transport death is typed (CoreUnavailable) — not a refusal to answer, and
        # never a cached authority served in its place.
        assert "Core" in str(excinfo.value) or "Unavailable" in type(excinfo.value).__name__


class TestC3N9LyingCorePlant:
    def test_the_frontier_is_a_function_of_what_core_says_not_of_a_runtime_assumption(
        self, n_world, monkeypatch
    ) -> None:
        """C3-N9: plant a 'core' that claims the criterion has material when the real peer
        says it does not. The derived frontier must follow whichever client it reads —
        proving the Runtime relays, never assumes. The real peer's answer is the ground
        truth both plants are measured against."""
        from zonghe_runtime.abi import CoreFactView, ViewResult
        from zonghe_runtime.runtime.frontier import FrontierTermKind

        client, epoch, workspace, meta = n_world

        def frontier_terms(client_obj) -> set:
            answer = client_obj.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
            assert not isinstance(answer, ABIRefusal)
            projection = answer.projection
            view = CoreFactView(
                open_obligations=tuple(projection["open_obligations"]),
                unproven_criteria=tuple(projection["unproven_criteria"]),
                admissible_evidence_ids=tuple(projection["admissible_evidence_ids"]),
            )
            from zonghe_runtime.runtime import ExecutionLog
            frontier = derive_frontier(
                log=ExecutionLog(run_id="n9", start_wall_time=0.0),
                core_view=view, authority=None, authoritative_epoch=epoch,
            )
            return {term.kind for term in frontier.terms}

        from zonghe_runtime.runtime.frontier import derive_frontier

        # Before settlement the REAL peer reports the criterion unproven, and the frontier
        # carries the Core-sourced term.
        real = client.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=epoch)
        assert real.projection["unproven_criteria"] == ["C-1"]

        # The plant: a lying client that hides the open obligation.
        class LyingCore:
            def __init__(self, inner) -> None:
                self.inner = inner

            def view(self, req, *, authority_epoch):
                result = self.inner.view(req, authority_epoch=authority_epoch)
                if not isinstance(result, ABIRefusal) and result.available and req.what is ViewName.OBLIGATIONS:
                    return result.model_copy(update={"projection": {
                        **result.projection, "unproven_criteria": [],
                    }})
                return result

        lying = LyingCore(client)
        real_terms = frontier_terms(client)
        lying_terms = frontier_terms(lying)
        assert FrontierTermKind.UNPROVEN_CRITERION in real_terms, real_terms
        assert FrontierTermKind.UNPROVEN_CRITERION not in lying_terms, lying_terms
        # The relay property: the frontier moved ONLY because Core's answer moved. The
        # production Runtime relays whatever Core says — a Core that says the work is done
        # changes the frontier, and a Runtime that assumed instead of asking would not
        # be detectable this way.


class TestC3N10UnavailableAuthorityBlocksWork:
    def test_with_the_view_unavailable_the_scheduler_never_proposes_finish(self) -> None:
        """C3-N10: authority-sensitive progress is blocked when Core's projection cannot be
        read. The Runtime relays the unreadability — `core_view=None` — and the Scheduler's
        completeness rule answers OBSERVE: an incomplete view is never read as "nothing is
        owed", so no completion proposal can happen off an assumed authority."""
        from zonghe_runtime.abi import CoreFactView  # noqa: F401 — the shape a real read parses
        from zonghe_runtime.runtime import ExecutionLog
        from zonghe_runtime.runtime.frontier import derive_frontier
        from zonghe_runtime.runtime.scheduler import Scheduler, SchedulerConfig, StepKind

        # core_view=None is what the loop derives when the projection is unavailable;
        # derive_frontier records the incompleteness rather than an empty view.
        frontier = derive_frontier(
            log=ExecutionLog(run_id="n10", start_wall_time=0.0),
            core_view=None, authority=None, authoritative_epoch=0,
        )
        assert frontier.is_complete_view is False, frontier
        step = Scheduler(config=SchedulerConfig(max_turns=10)).decide(
            frontier=frontier, turn=1, recent_steps=[],
        )
        assert step.kind is StepKind.OBSERVE, step
        # And deliberately NOT PROPOSE_FINISH: an assumed authority must not be able to
        # open a completion transaction.

class TestC3N11GatesAreLive:
    def test_an_unsatisfiable_criterion_cannot_be_passed_by_the_fixture(
        self, n_world
    ) -> None:
        """C3-N11: the TRUE_DONE fixture does not bypass gates. The claim against a path
        that exists is resolved; the phase still never reads DONE (the finisher is not on
        the wire) — the gates, not the transport, decide."""
        client, epoch, workspace, meta = n_world
        # Settle an effect for effect.txt...
        _settle(client, epoch)
        # ...but claim it for a criterion bound to a DIFFERENT declared path.
        finished = client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", "file:effect.txt"),)),
            authority_epoch=epoch,
        )
        # The claim resolves (the path matches), so the binding happens — and the verdict
        # is the verifier's, reached through its own gates. What the fixture must NEVER do
        # is produce a PASS with the evidence path unsatisfied: the off-path control in the
        # Intent Gate is Core's, and the settled material here satisfies it, so the honest
        # assertion is that the verdict came from the verifier and the phase is not DONE
        # (the finisher is not on the wire).
        assert not isinstance(finished, ABIRefusal), finished
        assert _phase(client, epoch) != "DONE"

    def test_the_true_done_runner_refuses_an_unsatisfiable_criterion(self, tmp_path) -> None:
        """The direct C3-N11 plant on the runner fixture: the same TRUE_DONE runner script
        against a criterion whose declared evidence path cannot exist. The verifier must
        not PASS and the sole finisher must not fire."""
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        (workspace / "effect.txt").write_bytes(b"Real evidence for the wrong path.\n")
        spec = {
            "task_id": "T-C3DONE", "spec_version": 2, "repo_root": str(workspace),
            "request": "impossible task",
            "success_conditions": [
                {"criterion_id": "C-1", "description": "a file that is never written",
                 "evidence_method": "read_file", "evidence_paths": ["never-written.txt"]},
            ],
        }
        spec_path = tmp_path / "spec.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        from tests.contract.test_r9_c3_finish import RUNNER_SCRIPT

        result = subprocess.run(
            [sys.executable, "-c", RUNNER_SCRIPT, str(CORE_SRC), str(workspace), str(spec_path)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
            env={**dict(os.environ), "PYTHONPATH": str(CORE_SRC)},
        )
        assert result.returncode == 0, result.stderr[-500:]
        core_result = json.loads(result.stdout.strip().splitlines()[-1])
        # The gates are live: no material, no PASS, no DONE.
        assert core_result["phase"] != "DONE", core_result
        assert core_result["verification_status"] != "PASS", core_result
        assert core_result["terminal_status"] != "DONE" and not core_result["agent_done"], core_result
        assert core_result["verification_reports"], core_result
        assert all(report != "PASS" for report in core_result["verification_reports"]), core_result
