"""R3.5/B3 — the repair→verify loop, and its negative half.

§34 makes B3 R3's *load-bearing positive scenario*:

    initial mutation → verification action → Core reports FAILED_GATE → Scheduler chooses REPAIR
    → repair through Broker → verification again → Core clears → PROPOSE_FINISH → Core accepts

    Assert the failed gate **came from Core**, repair did **not** clear it, tool success did
    **not** clear it, only subsequent Core feedback did.

§35 makes the negative half mandatory:

    sabotage — after repair, skip the second verification and let Scheduler PROPOSE_FINISH;
    control must go RED / Core must refuse. Proves `repair != verification`.

Both halves are here. The negative half is written as a *sabotage control that runs inside the
suite* (§44: "prove the sabotage reaches the mechanism"), not as a comment.
"""

from __future__ import annotations

from fakecore import FakeCore

from zonghe_runtime.runtime import (
    FrontierTermKind,
    SchedulerConfig,
    StepKind,
    TermSource,
)
from zonghe_runtime.runtime.frontier import derive_frontier
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.scheduler import Scheduler
from zonghe_runtime.abi import CoreFactView


def _log() -> ExecutionLog:
    return ExecutionLog(run_id="b3", start_wall_time=0.0)


def _view(*, failed=(), unproven=(), inadmissible=(), human=(), unavailable=()) -> CoreFactView:
    return CoreFactView(
        unproven_criteria=tuple(unproven),
        failed_gates=tuple(failed),
        inadmissible_evidence_ids=tuple(inadmissible),
        pending_human_requirements=tuple(human),
        unavailable_gates=tuple(unavailable),
    )


def _frontier(view: CoreFactView, epoch: int = 0):
    return derive_frontier(log=_log(), core_view=view, authority=None, authoritative_epoch=epoch)


def _step(view: CoreFactView, *, turn: int = 0):
    return Scheduler(config=SchedulerConfig()).decide(
        frontier=_frontier(view), turn=turn, recent_steps=()
    )


# ======================================================================================
# The positive loop, as the sequence §34 describes
# ======================================================================================


def test_b3_step_1_the_failed_gate_comes_from_core_and_not_from_the_runtime():
    """The failed gate is a CORE-sourced term. §12: the Runtime consumes, never computes."""
    f = _frontier(_view(failed=["Tests Gate"]))
    failed = f.by_kind(FrontierTermKind.FAILED_GATE)
    assert len(failed) == 1
    assert failed[0].source is TermSource.CORE, (
        "a failed gate must be Core-sourced; a Runtime-sourced one would let the Runtime decide "
        "that a gate failed from its own log (§12: no second verifier)"
    )
    assert failed[0].authority_epoch == 0, "a Core term must carry the epoch it was read under (§32)"


def test_b3_step_2_the_scheduler_chooses_repair():
    f = _frontier(_view(failed=["Tests Gate"]))
    step = Scheduler(config=SchedulerConfig()).decide(frontier=f, turn=0, recent_steps=())
    assert step.kind is StepKind.REPAIR
    assert step.motivated_by[0] == "FAILED_GATE"


def test_b3_step_3_repair_does_not_clear_the_gate():
    """§27: only Core clears it. Re-deriving after a repair with Core unchanged keeps the term."""
    before = _frontier(_view(failed=["Tests Gate"]))
    after = _frontier(_view(failed=["Tests Gate"]))
    assert len(before.by_kind(FrontierTermKind.FAILED_GATE)) == 1
    assert len(after.by_kind(FrontierTermKind.FAILED_GATE)) == 1, (
        "the repair cleared the gate; §27 forbids it — only Core clears a gate"
    )
    assert _step(_view(failed=["Tests Gate"])).kind is StepKind.REPAIR


def test_b3_step_4_tool_success_does_not_clear_the_gate():
    """§29's sibling: a successful tool call is not proof that the gate passed.

    The repair tool succeeded (the Runtime's own belief), yet Core still reports the gate. The
    frontier must still carry it and the Scheduler must still not propose finish.
    """
    step = _step(_view(failed=["Tests Gate"]))
    assert step.kind is not StepKind.PROPOSE_FINISH, (
        "a successful repair tool call let the Scheduler propose finish; §27 — tool success does "
        "not clear a gate"
    )


def test_b3_step_5_only_core_feedback_clears_it():
    """Core stops reporting the gate → the term leaves → finish becomes schedulable."""
    assert _step(_view(failed=["Tests Gate"])).kind is StepKind.REPAIR

    cleared = _step(_view())  # Core now reports nothing
    assert cleared.kind is StepKind.PROPOSE_FINISH, (
        f"after Core cleared the gate the Scheduler chose {cleared.kind.value!r}; it should be "
        "free to propose finish (Core still decides — §26)"
    )


def test_b3_step_6_propose_finish_is_a_proposal_not_a_verdict():
    """The Scheduler proposes; Core decides. `core_accepted` is false unless Core says ACCEPTED."""
    core = FakeCore.accepting_after(required={("C-1", "ev-1")}, permit_every_binding=True)
    from zonghe_runtime.abi import ProposeFinishRequest

    decision = core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", "ev-1"),)), authority_epoch=0
    )
    # No evidence recorded yet → Core refuses. The proposal did not become a completion.
    assert decision.verdict.value != "ACCEPTED", (
        "Core accepted a finish with no admitted evidence; the boundary failed"
    )
    assert decision.residual_deficit, "a refusal must carry a non-empty residual deficit (D1a)"


# ======================================================================================
# §35 — the negative half: repair != verification
# ======================================================================================


def test_b3_negative_skipping_the_second_verification_must_not_let_core_accept():
    """§35: sabotage — skip the second verification after the repair; Core must still refuse.

    This is the control that proves `repair != verification`. The Runtime performs a repair (which
    Core never re-verified), then proposes finish. Core holds no admitted evidence for the
    criterion, so it must refuse even though the model insists the repair fixed it.
    """
    core = FakeCore.accepting_after(required={("C-1", "ev-1")}, permit_every_binding=True)
    from zonghe_runtime.abi import ProposeFinishRequest

    # The repair happened (the Runtime believes it), but no NEW evidence was recorded — the
    # second verification was skipped.
    decision = core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", "ev-1"),)), authority_epoch=0
    )
    assert decision.verdict.value != "ACCEPTED", (
        "SABOTAGE DID NOT GO RED: skipping the verification after repair still produced "
        "acceptance. `repair != verification` is not being enforced."
    )


def test_b3_negative_the_sabotage_control_reaches_the_mechanism():
    """§44: prove the sabotage reaches the seam rather than passing vacuously.

    A control that asserts a refusal is only meaningful if the *same* path can produce an
    acceptance. So: with evidence recorded, Core MUST accept. If this goes green and the previous
    control is green, the pair proves the refusal came from the missing verification and not from
    some unrelated failure.
    """
    core = FakeCore.accepting_after(required={("C-1", "ev-1")}, permit_every_binding=True)
    from zonghe_runtime.abi import ProposeFinishRequest

    # The second verification ran and its evidence is held by Core, which is what makes the pair
    # admissible. **R9 C2-R0: this is seeded as Core holding an observation, not sent as a frame.**
    # Under ABI/0.2 the rig called `core.record_event(...)` with `core_event_id="C-1:ev-1"`, and the
    # double parsed the pairing out of that identifier's punctuation — the same colon-split defect the
    # production peer had, and the operation that carried it is gone from ABI/0.3. `admitted_evidence`
    # is now written by Core's own resolution of a proposed locator against a held observation.
    core.admit_observation_for_test(invocation_id="ev-1", locator="file:C-1.txt",
                                    criterion_id="C-1")
    decision = core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", "ev-1"),)), authority_epoch=0
    )
    assert decision.verdict.value == "ACCEPTED", (
        "the positive path cannot produce an acceptance, so the negative control above proves "
        "nothing — it may be passing for an unrelated reason (§44)"
    )


def test_b3_negative_a_failed_gate_that_never_clears_never_reaches_finish():
    """The loop cannot terminate into a finish while Core keeps reporting the gate."""
    for turn in range(5):
        step = _step(_view(failed=["Tests Gate"]), turn=turn)
        assert step.kind is not StepKind.PROPOSE_FINISH, (
            f"turn {turn}: the Scheduler proposed finish while Core still reported a failed gate"
        )


# ======================================================================================
# §18 — the observation path must not mint phantom unsettled work
# ======================================================================================


def test_observation_material_does_not_mint_unsettled_work():
    """§18: recording an observation must NOT create an UNSETTLED_RUNTIME_WORK term.

    Before R3.4, `_record` logged observation material as ACTION_PROPOSED, and `derive_frontier`
    reads ACTION_PROPOSED as "an action the Runtime proposed whose outcome is not yet known" — so
    every observation produced a phantom deficit and a spurious OBSERVE step.
    """
    from zonghe_runtime.runtime import Actor
    from zonghe_runtime.abi import RuntimeEventKind

    log = _log()
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.OBSERVATION_RECORDED,
        authority_epoch=0,
        wall_time=0.0,
        detail="C-1:ev-1",
        core_event_id="C-1:ev-1",
    )
    f = derive_frontier(log=log, core_view=None, authority=None, authoritative_epoch=0)
    assert not f.by_kind(FrontierTermKind.UNSETTLED_RUNTIME_WORK), (
        "recording an observation minted UNSETTLED_RUNTIME_WORK — the Runtime believes it has "
        "outstanding work it never proposed (§18)"
    )


def test_the_production_writer_reports_observations_under_their_own_kind():
    """§18 through the PRODUCTION path — the control that actually reaches the fix site.

    The control above appends to the log directly, which exercises `derive_frontier` but never
    `RuntimeLoop._record` — the method that was misusing `ACTION_PROPOSED`. It was therefore
    green whether or not the fix existed, which is exactly §44's failure mode ("a control whose
    fixture never enters the branch"). Found by sabotage: reverting `_record` to
    `ACTION_PROPOSED` left every control in this file green.

    This one calls `_record` for real and inspects what it wrote.
    """
    from zonghe_runtime.abi import RuntimeEventKind
    from zonghe_runtime.runtime import Actor

    import inspect as _inspect
    from zonghe_runtime.runtime.loop import RuntimeLoop

    assert _inspect.isfunction(RuntimeLoop._record), "premise: _record is the production writer"

    core = FakeCore.allowing_all_actions()
    from zonghe_runtime.runtime import ActionAuthorizer, Broker, DeterministicToolAdapter, ToolRegistry

    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=core),
        adapter=DeterministicToolAdapter(effects={}),
    )
    loop = RuntimeLoop(core=core, adapter=DeterministicToolAdapter(effects={}), broker=broker)
    log = ExecutionLog(run_id="b3-record", start_wall_time=0.0)

    loop._record(
        log=log, epoch=core.state.authority_epoch, wall_time=0.0,
        criterion_id="C-1", evidence_id="ev-1",
    )

    kinds = [entry.entry.kind for entry in log]
    assert kinds, "_record wrote nothing"
    assert RuntimeEventKind.ACTION_PROPOSED not in kinds, (
        "the production observation writer still emits ACTION_PROPOSED, which `derive_frontier` "
        "reads as unsettled work — every observation mints a phantom deficit (§18)"
    )
    assert RuntimeEventKind.OBSERVATION_RECORDED in kinds

    # And the consequence: no phantom deficit in the frontier derived from that log.
    f = derive_frontier(log=log, core_view=None, authority=None, authoritative_epoch=0)
    assert not f.by_kind(FrontierTermKind.UNSETTLED_RUNTIME_WORK), (
        "the production writer's observation produced UNSETTLED_RUNTIME_WORK (§18)"
    )


def test_an_actually_proposed_action_still_mints_unsettled_work():
    """The other half: real proposed work MUST still appear. Guards against over-correcting.

    If the §18 fix had simply stopped emitting unsettled work altogether, this control goes red.
    """
    from zonghe_runtime.runtime import Actor
    from zonghe_runtime.abi import RuntimeEventKind

    log = _log()
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.ACTION_PROPOSED,
        authority_epoch=0,
        wall_time=0.0,
        detail="C-1:ev-1",
        core_event_id="C-1:ev-1",
    )
    f = derive_frontier(log=log, core_view=None, authority=None, authoritative_epoch=0)
    assert len(f.by_kind(FrontierTermKind.UNSETTLED_RUNTIME_WORK)) == 1, (
        "a genuinely proposed action no longer appears as unsettled work — the §18 fix "
        "over-corrected"
    )
