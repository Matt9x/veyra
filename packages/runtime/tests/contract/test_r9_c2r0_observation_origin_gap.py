"""R9 C2-R0 — the **observation-origin gap**: measured, registered, and owned by C3.

**What this file is.** The measurement that establishes `OBSERVATION_ORIGIN_REACHABILITY =
NOT_YET_PROVEN`, and the reason it is a measurement rather than a caveat. Removing `record_event` from
`ZR-ABI/0.3` removed the only operation by which the Runtime could tell Core about an observation it
caused. Three consequences follow, and this file exists so that each is *checkable* rather than
described in a report:

1. **There is no operation left that could carry it.** ABI/0.3's five, enumerated against what an
   observation is, one by one. This is a closure argument, not a search: the five are fixed, so "none
   of them is it" is a complete answer.
2. **A runtime-dispatched effect therefore leaves Core's obligation open.** Core's own projection says
   the evidence is missing, and nothing the Runtime can send changes that — so the Scheduler never
   reaches `PROPOSE_FINISH` (`scheduler.py` rule 6 requires a frontier with no open deficits) and the
   run stops with the deficit named. Driven end to end on the shared qualification harness.
3. **The affected qualification controls are enumerated, not hidden.** A count with the reason is more
   useful than a green suite that quietly stopped testing the completion handshake.

**What this file is not.** It is not a claim that the ABI repair was wrong. Both rulings stand:

* `RECORD_EVENT_PRODUCTION_SUBJECT = NONE` — the operation had nothing legitimate to carry (twenty
  candidate fact classes, zero survivors);
* `ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING` — it was actively dangerous (a Guest frame could
  name any Core `EventKind`, and a forged `CRITERION_ACCEPTED` permanently wedged authority derivation
  for a whole task).

The gap is what those two rulings *expose*. Reinstating `record_event` to close it would re-open the
authority hole and re-introduce an operation with no subject; the owner's instruction is explicit that
the gap must not be used as a reason to keep it.

**The next action this file demands.** C3 must establish one of:

* a route by which a real Runtime world effect becomes a legitimate **Core-held Observation** and then
  a canonical `EvidenceRecord` that `RuleVerifier` passes, so the sole Core finisher can reach DONE; or
* `PRODUCTION_DONE_REACHABILITY_GAP`, stated as a stop condition rather than worked around.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

from zonghe_runtime.abi import Hypercall
from zonghe_runtime.runtime import CoreClient

pytestmark = pytest.mark.benchmark

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_SRC = REPO_ROOT / "src" / "zonghe_runtime"
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_SRC = CORE_ROOT / "src" / "veritas"

#: The five signed operations, with the answer to "can this carry an observation Core would hold?".
#: Exhaustive by construction: `OPERATIONS` is a closed tuple, so a sixth entry makes this list
#: incomplete rather than silently wrong, and the control below asserts the two agree.
OBSERVATION_CARRIER_ANALYSIS: tuple[tuple[str, str, bool], ...] = (
    ("open_run", "a spec reference and an idempotency key; no material field", False),
    ("view", "a QUERY. It reads Core's proof state and returns it; a read cannot deposit", False),
    ("authorize_action",
     "the Runtime asks permission for one exact attempt (invocation, action, digests, effect class). "
     "It carries no outcome and no observed material", False),
    ("propose_finish",
     "a set of LOCATOR CLAIMS. This is the one operation that names observations -- but it relies on "
     "Core already holding them, and a claim cannot create one. It is how the Runtime proves what "
     "Core holds, not how Core comes to hold it", False),
    ("lease", "writer identity, heartbeat and expiry for the single-writer role", False),
    # **R9 C2-R2B: the question re-asked for ABI/0.4's one new operation, as this control
    # demands.** `settle_effect` carries raw execution FACTS for an invocation Core already
    # authorized and durably recorded: identity, the raw outcome word, and workspace-relative
    # paths. It carries no observed material by the same field-level guard below -- no
    # observation, no payload, no digest, no receipt, no hash, no evidence record -- and the
    # Observation Core constructs is CORE's product: Core re-observes the target in its own
    # workspace and derives the locator itself. A Guest cannot deposit an observation; it can
    # report what execution produced, and Core determines what that means. The authority
    # boundary this control guards is exactly preserved.
    ("settle_effect",
     "execution FACTS for an already-authorized invocation (identity, raw outcome, affected "
     "paths). Core validates the settlement against its own durable authorization memory and "
     "constructs the Observation itself; nothing Guest-authored becomes Core-held verbatim",
     False),
)

#: Every historical way the Runtime could have reached Core with observed material, and why none of
#: them is available now. Kept as data so the closure argument is readable and auditable.
CLOSED_ROUTES: tuple[tuple[str, str], ...] = (
    ("record_event",
     "REMOVED at R9 C2-R0. It was the route, and its subject set was empty; it also admitted any Core "
     "EventKind from a Guest frame (ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING)"),
    ("a seventh operation (admit_evidence / record_observation / append_fact)",
     "REJECTED by the owner ruling and by the C2-R0 brief: no replacement operation, and no "
     "sixth/seventh RPC"),
    ("overloading propose_finish with evidence content",
     "REJECTED: C1.3 proved `finish claim != admitted evidence`; re-merging them undoes that control"),
    ("a generic RuntimeEventKind -> Core EventKind bridge",
     "REJECTED: the transport would be deciding what a Runtime fact means as a Core fact, and the two "
     "vocabularies are disjoint by measurement"),
    ("Runtime telemetry forwarding",
     "REJECTED: Runtime telemetry is already durable in the Runtime's own store and is not Core truth"),
)


def _core_available() -> bool:
    return (CORE_SRC / "zr_abi.py").is_file()


# ======================================================================================
# 1. The closure argument: no operation can carry an observation
# ======================================================================================


def test_no_signed_operation_can_carry_an_observation_to_core() -> None:
    """Exhaustive over the closed five, and the *reason* is asserted per operation.

    This is the load-bearing control of the gap. It is not "we looked and did not find one": the
    operation set is a closed tuple, this analysis covers every member, and the payload shapes are
    read from Core's own published schema so the answer cannot drift from the contract.
    """
    assert {h.value for h in Hypercall} == {name for name, _, _ in OBSERVATION_CARRIER_ANALYSIS}, (
        "the analysis and the signed surface disagree; a new operation was added and the "
        "observation-carrier question has to be re-asked for it"
    )
    assert all(not carrier for _, _, carrier in OBSERVATION_CARRIER_ANALYSIS), (
        "an operation is claimed to carry an observation Core would hold; that changes the gap and "
        "must be proved end to end, not asserted here"
    )
    assert len(OBSERVATION_CARRIER_ANALYSIS) == 6

    if not _core_available():
        pytest.skip(f"the Core peer is not present at {CORE_ROOT}")
    published = json.loads(subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180, check=True,
        env={**os.environ, "PYTHONPATH": str(CORE_SRC)}).stdout)
    assert sorted(published["operations"]) == sorted(
        name for name, _, _ in OBSERVATION_CARRIER_ANALYSIS
    )
    # No payload field anywhere names observed material. `propose_finish` carries references, which is
    # the whole point: a reference is a claim that Core *already* holds the thing.
    for operation, shape in published["operations"].items():
        fields = {f["name"] for f in shape["payload"]}
        for forbidden in ("observation", "observations", "payload", "payload_digest", "effect_receipt",
                          "content_hash", "evidence_record", "records", "detail", "kind"):
            assert forbidden not in fields, (
                f"{operation} gained a field that could carry observed material: {forbidden!r}"
            )

    # And the reference-carrying field is exactly that: references.
    assert {f["name"] for f in published["operations"]["propose_finish"]["payload"]} == {
        "criterion_evidence_refs"
    }


def test_the_runtime_client_seam_cannot_deposit_anything() -> None:
    """The Runtime side of the same closure, asserted on the protocol it actually calls."""
    assert not hasattr(CoreClient, "record_event"), (
        "the ABI/0.2 sixth is back on the seam; it was the one method that could deposit"
    )
    methods = {n for n in dir(CoreClient) if not n.startswith("_") and callable(getattr(CoreClient, n))}
    assert methods == {
        "open_run", "view", "propose_finish", "authorize_action", "settle_effect",
        "task_authority", "lease",
    }, sorted(methods)
    assert "admit_observation_for_test" not in methods, (
        "the TEST_ONLY fixture hook leaked onto the production seam"
    )

    # Structural: the runtime's own loop holds no call that could deposit, under any spelling.
    #
    # Read through the AST, because the removed call is *documented* in this module's comments and a
    # text scan cannot tell a description of a defect from the defect. The same reasoning the other
    # structural controls in this project use.
    import ast

    tree = ast.parse((RUNTIME_SRC / "runtime" / "loop.py").read_text(encoding="utf-8"))
    deposits: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        rendered = ast.unparse(node.func)
        if any(word in rendered for word in ("record_event", "admit_", "deposit", "append_event")):
            deposits.append(f"loop.py:{node.lineno}: {rendered}")
    assert not deposits, (
        f"the runtime's loop holds a call that could deposit into Core: {deposits}"
    )


# ======================================================================================
# 2. The consequence, driven end to end on the real loop
# ======================================================================================


def test_a_runtime_dispatched_effect_leaves_cores_obligation_open() -> None:
    """**Was: the gap, measured. Now (R9 C2-R2C): the gap, measured CLOSED.**

    The same scenario that measured the gap — a runtime-dispatched effect, a rig declaring
    Core will require its evidence — now RUNS TO CORE'S VERDICT. The chain the C2-R1 contract
    proposed and C2-R2 built is exactly what fires:

        effect executes once -> settle_effect -> Core holds the Observation -> obligations
        discharge (the material is at Core) -> Scheduler reaches PROPOSE_FINISH -> first
        proposal (empty) -> Core names the deficit -> the Runtime complies with CORE's own
        words -> Core resolves the claim against the Observation it holds -> ACCEPTED.

    The ownership rules are all still load-bearing: the settlement admitted nothing (the
    first proposal was refused with a deficit), the evidence Core bound was minted from the
    Observation Core holds (claim != evidence still holds), and the verdict is Core's.
    """
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    try:
        from fakecore import FakeCore  # noqa: PLC0415

        from zonghe_runtime.runtime.adapter import (  # noqa: PLC0415
            Proposal, ProposalKind, ScriptedModelAdapter, ScriptedTurn,
        )

        from conftest import build_loop  # noqa: PLC0415

        finish = lambda: ScriptedTurn(  # noqa: E731
            proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, action="")
        )
        core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
        adapter = ScriptedModelAdapter([
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("C-1", "ev-1"),),
            ),
            finish(), finish(), finish(), finish(),
        ])
        loop, tool, _reg = build_loop(
            core=core, adapter=adapter, effects={"edit": (("C-1", "ev-1"),)}
        )
        result = loop.run(spec_ref="gap", run_id="gap-1", start_wall_time=0.0)

        # The effect happened, exactly once, measured on the adapter.
        assert [i.tool_id for i in tool.invocations] == ["edit"], [i.tool_id for i in tool.invocations]
        # The Runtime recorded the material in its own log -- Runtime telemetry is undiminished.
        kinds = [e.entry.kind.value for e in loop.last_log]
        assert "OBSERVATION_RECORDED" in kinds, kinds
        # ... and reported the effect to Core through the settlement operation (ABI/0.4).
        assert "SETTLEMENT_RECORDED" in kinds, kinds
        assert core.state.settled_effects, "the loop never settled the effect"
        # Core HOLDS the observation for the settled effect and the evidence it names.
        assert any(held == "ev-1" for held, _ in core.state.held_observations), (
            core.state.held_observations
        )
        # The completion handshake ran: an empty first proposal, Core's deficit, compliance.
        proposals = [req.criterion_evidence_refs for req in core.state.finish_proposals]
        assert proposals[:2] == [(), (("C-1", "ev-1"),)], proposals
        assert result.finish_attempts == 2, result
        # Core's own verdict, reached with the observation-origin route working.
        assert result.outcome.value == "CORE_DECIDED", result
        assert result.core_decision is not None and result.core_decision.verdict.value == "ACCEPTED", (
            result.core_decision
        )
        # claim != evidence, still: nothing was admitted until Core resolved the claim.
        assert ("C-1", "ev-1") in core.state.admitted_evidence, core.state.admitted_evidence
    finally:
        sys.path.remove(str(REPO_ROOT / "tests"))
        sys.modules.pop("fakecore", None)


def test_core_binding_the_observation_restores_the_route_and_its_scenario_shape_is_different() -> None:
    """The other side of the measurement: bind it, and the run stops exercising the work.

    This is why the gap cannot be papered over with a fixture default. When the rig declares that Core
    has already **bound** the observation, Core's `OBLIGATIONS` projection is empty at turn 0, so the
    Scheduler proposes `PROPOSE_FINISH` immediately -- and the effect the scenario was written to
    observe never executes. Two different scenarios, and the completion handshake is exercised by
    neither.

    Asserting this is what stops a later round from "fixing" the failures above by flipping the
    fixture flag: that change does not restore the route, it changes what the control measures.
    """
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    try:
        from fakecore import FakeCore  # noqa: PLC0415

        from zonghe_runtime.runtime.adapter import (  # noqa: PLC0415
            Proposal, ProposalKind, ScriptedModelAdapter, ScriptedTurn,
        )

        from conftest import build_loop  # noqa: PLC0415

        finish = lambda: ScriptedTurn(  # noqa: E731
            proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, action="")
        )
        core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
        adapter = ScriptedModelAdapter([
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("C-1", "ev-1"),),
            ),
            finish(), finish(), finish(),
        ])
        loop, tool, _reg = build_loop(
            core=core, adapter=adapter, effects={"edit": (("C-1", "ev-1"),)},
            core_observed_effects=True,
        )
        result = loop.run(spec_ref="bound", run_id="bound-1", start_wall_time=0.0)

        assert core.state.admitted_evidence == {("C-1", "ev-1")}, core.state.admitted_evidence
        assert result.outcome.value == "CORE_DECIDED", result.outcome
        assert [i.tool_id for i in tool.invocations] == [], (
            "the scenario shape changed: the effect ran, so this is not the pre-bound case"
        )
    finally:
        sys.path.remove(str(REPO_ROOT / "tests"))
        sys.modules.pop("fakecore", None)


# ======================================================================================
# 3. The register of affected controls — enumerated, not hidden
# ======================================================================================


def test_the_closed_routes_are_recorded_with_their_rejections() -> None:
    """Every historical route to Core is closed, and each closure cites the ruling that closed it.

    A gap report that only says "there is no route" invites someone to re-propose one. This asserts the
    re-proposals are named and attributed.
    """
    names = {name for name, _ in CLOSED_ROUTES}
    assert "record_event" in names
    assert any("seventh operation" in n for n in names)
    assert any("propose_finish" in n for n in names)
    assert any("bridge" in n for n in names)
    for name, why in CLOSED_ROUTES:
        assert why and why.isupper() or why[0].isupper(), f"{name!r} has no recorded reason"
        assert len(why) > 40, f"{name!r}: a closure needs a reason, not a word"


#: The controls whose *expected outcome* depends on the C3 route that does not exist yet: each drives a
#: run from a runtime-dispatched effect to Core's acceptance, and each therefore cannot reach
#: `PROPOSE_FINISH` today. Imported from the register rather than restated here, so the reason attached
#: by the pytest hook and the reason a reader finds in this file cannot drift apart.
from gap_register import (  # noqa: E402
    GAP_AFFECTED_FILES,
    GAP_XFAIL_NODE_IDS,
    GAP_XFAIL_REASON,
    GAP_XFAIL_STRICT,
)


def test_the_gap_register_names_exact_controls_not_files() -> None:
    """Every entry is a node id, so a *future* control in an affected file is not excused.

    A prefix rule would have been shorter and would have quietly become a blanket exemption for the
    twenty-one files named in `GAP_AFFECTED_FILES`. The distinction is the whole value of the register.
    """
    # **R9 C3-D: the register is RETIRED — it is empty because the gap is gone.** C2 converted
    # 49 of the 60 origin registrations to required PASSes; the remaining 11 R8-dataset
    # controls were re-qualified at the current head through the C3-D requalification protocol
    # (benchmarks/results/r9.3-requalification) after being re-measured passing un-xfailed.
    # An empty register here is the closure, not a vanished gap: every control that was ever
    # registered now runs as an ordinary required PASS in the suite.
    assert GAP_XFAIL_NODE_IDS == frozenset(), sorted(GAP_XFAIL_NODE_IDS)
    assert GAP_AFFECTED_FILES == frozenset()


def test_the_gap_register_names_files_that_exist() -> None:
    """Each entry names a real file, so the register cannot rot into a list of ghosts."""
    for relative in sorted(GAP_AFFECTED_FILES):
        assert (REPO_ROOT / relative).is_file(), f"the register names a missing file: {relative}"


def test_the_gap_registration_is_not_strict() -> None:
    """A restored route must show up as XPASS, not as a red suite.

    If the C2-R1 extraction lands and the settlement operation is built, these controls pass again.
    `strict=True` would turn that fix into a failure and train the next person to delete the marker
    instead of reading it; `strict=False` reports XPASS, which is the signal that this register is
    stale.
    """
    assert GAP_XFAIL_STRICT is False
    # R9 C2-R2C: the register's reason now records the REQUALIFICATION DEFERRAL — the origin
    # gap it used to measure is closed (ABI/0.4 settle_effect landed; 49 controls converted),
    # and what remains is the R8 dataset re-measurement. The property this control guards is
    # unchanged: the reason must name the register's actual state, and non-strictness keeps a
    # stale registration visible as XPASS rather than silently green.
    assert "OBSERVATION_ORIGIN_REACHABILITY" in GAP_XFAIL_REASON, (
        "the register must name the observation-origin register it descends from"
    )
    assert "settle_effect" in GAP_XFAIL_REASON, (
        "the register must name the settlement operation that closed the origin gap"
    )
    assert "re-measured" in GAP_XFAIL_REASON or "re-qualification" in GAP_XFAIL_REASON, (
        "the register must carry the measured stop condition, or it reads as a permanent exemption"
    )
    assert "R8 provenance guard" in GAP_XFAIL_REASON, (
        "the register must point at the mechanism that demands the re-measurement, so a reader can "
        "check the claim and see what has to happen before the registration can be deleted"
    )


# The original C2-R1 register document remains in the source archive.
@pytest.mark.legacy
def test_the_c2r1_contract_is_the_register_s_target_and_exists() -> None:
    """The gap's shape was measured at C2-R1, so the register must point at a document that exists.

    R9 C2-R1 changed what is known about this gap without changing the gap: the obstacle is one missing
    Core seam (settlement receipt → `Observation`), not a missing ontology. A register whose reason
    still described the old, vaguer state would send the next reader looking for the wrong thing — so
    the reason string and the document are asserted together, from the same file.
    """
    contract = REPO_ROOT / "docs" / "r9" / "R9-C2R1-OBSERVATION-ORIGIN-CONTRACT.md"
    assert contract.is_file(), f"the register points at a missing document: {contract}"
    text = contract.read_text(encoding="utf-8")
    # The contract must still be the *contract*: it names both measured registers, the seam finding,
    # the controls it obliges, and the outcome it reached.
    for required in (
        "OBSERVATION_ORIGIN_REACHABILITY = BLOCKED",
        "GAP_CONFIRMED_EARLY",
        "C2_R1 = BLOCKED_ON_CORE_SETTLEMENT_SEAM_EXTRACTION",
        "CORE_SETTLEMENT_SEAM_EXTRACTION_REQUIRED",
        "TRUE-DONE proof sketch",
        "ZR-ABI/0.4",
    ):
        assert required in text, f"the C2-R1 contract no longer states {required!r}"


def test_the_gap_register_is_not_a_blanket_xfail() -> None:
    """The register must not have swallowed controls that still pass.

    An xfail applied to a passing test is `xpass` noise that trains a reader to ignore the marker, and
    worse, it can hide a *future* regression behind a reason that has gone stale. So the register is a
    measurement of a specific failure mode, and the controls that do **not** depend on the C3 route are
    asserted to be absent from it: the semantic-admission suite, the boundary suite, the ABI controls.
    """
    for still_passing in (
        "tests/contract/test_r9_c2r0_semantic_admission.py",
        "tests/contract/test_r9_core_abi_boundary.py",
        "tests/contract/test_abi_controls.py",
        "tests/structural/test_finish_reference_source.py",
        "tests/contract/test_r9_c2r0_observation_origin_gap.py",
    ):
        assert still_passing not in GAP_AFFECTED_FILES, (
            f"{still_passing} does not depend on the observation-origin route and must not be excused "
            f"by it"
        )
        assert not any(node_id.startswith(still_passing + "::") for node_id in GAP_XFAIL_NODE_IDS)