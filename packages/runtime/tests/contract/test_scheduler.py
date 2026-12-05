"""R1.3 controls — the scheduler is small, and cannot decide anything.

The owner's §10 prohibitions, each turned into a check:
  - "Implement only the signed R1 step kinds" → the enum is exactly six.
  - "Do not resurrect REVALIDATE as a step" → asserted absent from StepKind.
  - "Do not add PlannerManager/TrapManager/DebtManager/SensoriumManager/HypervisorManager"
    → asserted absent from the module surface.
  - "Scheduler never authorizes effects / changes Criterion / changes permission / accepts
    Evidence / decides PASS / decides DONE" → asserted on the outcome types' *fields*.
"""

from __future__ import annotations

import dataclasses
import pathlib

import pytest

from zonghe_runtime.runtime import (
    Actor,
    ExecutionLog,
    Frontier,
    FrontierTerm,
    FrontierTermKind,
    FrontierTermState,
    StepKind,
    Step,
    Scheduler,
    SchedulerConfig,
    StopForSafety,
    AskHuman,
    Terminate,
    TerminationKind,
    TermSource,
)
from zonghe_runtime.abi import CoreFactView, RuntimeEventKind


def _ctx(kind: FrontierTermKind, key: str, state: FrontierTermState = FrontierTermState.OPEN) -> FrontierTerm:
    source = TermSource.RUNTIME if kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK else TermSource.CORE
    return FrontierTerm(
        kind=kind,
        source=source,
        key=key,
        state=state,
        authority_epoch=None if source is TermSource.RUNTIME else 0,
    )


def _f(*terms: FrontierTerm, unavailable: tuple[str, ...] = ()) -> Frontier:
    return Frontier(
        run_id="run-1",
        terms=terms,
        derived_under_authority_epoch=0,
        unavailable_projections=unavailable,
    )


# ======================================================================================
# The signed vocabulary
# ======================================================================================


def test_step_kinds_are_exactly_the_signed_six() -> None:
    assert {k.value for k in StepKind} == {
        "EXECUTE",
        "OBSERVE",
        "REPAIR",
        "ASK_HUMAN",
        "DELEGATE",
        "PROPOSE_FINISH",
    }


def test_revalidate_is_not_a_step_kind() -> None:
    """R0.5 retired it. Its return would be a regression, not a feature."""
    assert "REVALIDATE" not in {k.value for k in StepKind}
    import zonghe_runtime.runtime.scheduler as sm

    assert "REVALIDATE" in sm.REVALIDATE_IS_A_FRONTIER_FACT_NOT_A_STEP


def test_no_manager_classes_exist() -> None:
    """Owner §10, by name."""
    import zonghe_runtime.runtime.scheduler as sm

    surface = " ".join(dir(sm)).lower()
    for banned in ("plannermanager", "trapmanager", "debtmanager", "sensoriummanager", "hypervisormanager"):
        assert banned not in surface, f"{banned} is forbidden in R1"


# ======================================================================================
# "Scheduler never decides" — enforced on the outcome types
# ======================================================================================


def test_scheduler_outcomes_have_no_verdict_bearing_field() -> None:
    """The structural claim: there is nowhere to put a PASS or a DONE."""
    banned = ("verdict", "passed", "pass", "done", "completed", "criterion", "permission", "allowed")
    for cls in (Step, StopForSafety, AskHuman, Terminate):
        fields = {f.name.lower() for f in dataclasses.fields(cls)}
        for name in fields:
            for token in banned:
                assert token not in name.split("_"), f"{cls.__name__}.{name} looks like authority"


def test_only_outcome_unions_are_returnable() -> None:
    """`decide` returns exactly one of the four outcome types."""
    import typing

    sig = typing.get_type_hints(Scheduler.decide)
    assert "return" in sig
    # Exactly one outcome per call — asserted by calling and checking the type.
    out = Scheduler().decide(frontier=_f(), turn=0)
    assert isinstance(out, (Step, StopForSafety, AskHuman, Terminate)) and not isinstance(out, tuple)


# ======================================================================================
# The decision procedure
# ======================================================================================


def test_empty_complete_frontier_proposes_finish() -> None:
    out = Scheduler().decide(frontier=_f(), turn=0)
    assert isinstance(out, Step) and out.kind is StepKind.PROPOSE_FINISH


def test_incomplete_frontier_does_not_propose_finish() -> None:
    """An unreadable view must not become a proposal. This is the VACUOUS_PASS guard."""
    f = _f(unavailable=("OBLIGATIONS",))
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, Step)
    assert out.kind is not StepKind.PROPOSE_FINISH
    assert out.kind is StepKind.OBSERVE


def test_pending_human_requirement_blocks_everything() -> None:
    f = _f(
        _ctx(FrontierTermKind.PENDING_HUMAN_REQUIREMENT, "h-1"),
        _ctx(FrontierTermKind.OPEN_OBLIGATION, "o-1"),
    )
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, AskHuman)


def test_settles_outstanding_work_first() -> None:
    f = _f(
        _ctx(FrontierTermKind.UNSETTLED_RUNTIME_WORK, "unsettled:i-1", FrontierTermState.AWAITING_VERIFICATION),
        _ctx(FrontierTermKind.OPEN_OBLIGATION, "o-1"),
    )
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, Step) and out.kind is StepKind.OBSERVE


def test_repaired_evidence_is_repaired_not_reasserted() -> None:
    f = _f(_ctx(FrontierTermKind.INADMISSIBLE_EVIDENCE, "e-1"))
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, Step) and out.kind is StepKind.REPAIR


def test_unavailable_gate_is_defiicit_not_pass() -> None:
    """Core I12: the scheduler observes an unreadable gate; it never proposes finish on it."""
    f = _f(_ctx(FrontierTermKind.UNAVAILABLE_GATE, "g-1", FrontierTermState.UNRESOLVED))
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, Step)
    assert out.kind is StepKind.OBSERVE
    assert out.kind is not StepKind.PROPOSE_FINISH


def test_unproven_criterion_drives_execute() -> None:
    f = _f(_ctx(FrontierTermKind.UNPROVEN_CRITERION, "c-1"))
    out = Scheduler().decide(frontier=f, turn=0)
    assert isinstance(out, Step) and out.kind is StepKind.EXECUTE


# ======================================================================================
# Bounds are outcomes, never exceptions (AP22 / D1a)
# ======================================================================================


def test_turn_bound_is_a_typed_termination_with_a_residual_deficit() -> None:
    s = Scheduler(config=SchedulerConfig(max_turns=3))
    out = s.decide(frontier=_f(_ctx(FrontierTermKind.OPEN_OBLIGATION, "o-1")), turn=3)
    assert isinstance(out, Terminate)
    assert out.kind is TerminationKind.BUDGET_EXHAUSTED
    assert out.deficit == ("o-1",), "a bound leaves a non-empty residual deficit, not empty success"


def test_turn_bound_is_not_raised_as_an_exception() -> None:
    """The Corpus counter-case (SWE-agent #1491) swallowed a cost limit in a bare except."""
    s = Scheduler(config=SchedulerConfig(max_turns=1))
    try:
        out = s.decide(frontier=_f(), turn=99)
    except Exception as e:  # noqa: BLE001
        pytest.fail(f"a bound must be an outcome, not a raised exception; got {e!r}")
    assert isinstance(out, Terminate)


def test_safety_stop_requires_a_non_empty_deficit() -> None:
    with pytest.raises(ValueError, match="NON-EMPTY residual deficit"):
        StopForSafety(reason="gave up", deficit=())


def test_safety_stop_requires_a_reason() -> None:
    with pytest.raises(ValueError, match="must carry a reason"):
        StopForSafety(reason="", deficit=("x",))


def test_churn_becomes_repair_then_a_safety_stop() -> None:
    """The doom-loop path, and it must terminate.

    First detection: REPAIR (cheap, allowed). Repeat of the same motivator: STOP_FOR_SAFETY
    with a residual deficit. The LangGraph #6731 counter-case is a loop that only ends at a
    recursion-limit error; this one ends in a typed stop.
    """
    s = Scheduler(config=SchedulerConfig(repeated_step_limit=3))
    f = _f(_ctx(FrontierTermKind.OPEN_OBLIGATION, "o-1"))
    same = [(StepKind.EXECUTE, "OPEN_OBLIGATION:o-1")] * 3

    first = s.decide(frontier=f, turn=1, recent_steps=same)
    assert isinstance(first, Step) and first.kind is StepKind.REPAIR

    escalated = s.decide(frontier=f, turn=2, recent_steps=same + [(StepKind.REPAIR, "OPEN_OBLIGATION:o-1")])
    assert isinstance(escalated, StopForSafety)
    assert escalated.deficit == ("o-1",)


def test_a_step_must_name_its_motivator() -> None:
    """Scheduling on proof state is the claim; an unmotivated step contradicts it."""
    with pytest.raises(ValueError, match="must name the frontier term"):
        Step(kind=StepKind.EXECUTE, motivated_by=("", ""))
    with pytest.raises(ValueError):
        Step(kind=StepKind.EXECUTE, motivated_by=())


# ======================================================================================
# The scheduler never reads the log directly (its input is the frontier)
# ======================================================================================


def test_scheduler_does_not_accept_a_log_or_a_core_client() -> None:
    """Scheduling on anything but the derived frontier would be a second input path."""
    import inspect

    params = set(inspect.signature(Scheduler.decide).parameters)
    for forbidden in ("log", "core", "core_client", "bridge", "store"):
        assert forbidden not in params, f"Scheduler.decide takes {forbidden}; its input is the frontier"
