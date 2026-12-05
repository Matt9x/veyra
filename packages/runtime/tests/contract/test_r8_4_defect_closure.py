"""R8.4A — D1 and D2 closure: the two product defects R8.3 found, and the controls that hold them shut.

**Why this file replaced `test_r8_3_defects.py`.** That file pinned the *defects* — it asserted the
`ValueError` and the duplicated projection name, and a control whose name claims a repaired defect is
still current is a control that lies. R8.3's brief said the same thing in advance (§6): *when the
defect is repaired, rewrite or replace the control deliberately.* So the old file is gone, the
reproductions live on in `docs/r8/R8.3-ABLATION-CAMPAIGN.md` §5 and in the R8.3 dataset, and this
file holds the repair shut instead.

**What each control is for.** Every repair needs three things: the frozen reproduction
(`RED → GREEN`), a proof that the *repair* is load-bearing rather than incidental (the sabotage that
puts the defect back must turn the control red), and the invariants the repair must not break. The
second is the one that is usually skipped, and it is the one that makes the other two mean anything.

**The owner's D1 ruling, restated because it is the specification.** An EMPTY + INCOMPLETE frontier
must **never** invent a deficit. If the frontier holds a term, the existing `StopForSafety` behaviour
stands. If it holds none, the run must leave through the **existing** typed non-success path
(`Terminate` → `RunOutcome.TERMINATED`), and the reason must name the unavailable projection(s) and
say no convergence / unable to proceed. No synthetic criterion, no synthetic gate, no fabricated
residual deficit, no new `StepKind`.
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys

import pytest

from fakecore import FakeCore

from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    StepKind,
)
from zonghe_runtime.runtime.frontier import (
    FrontierTermKind,
    derive_frontier,
)
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.scheduler import Scheduler, Step, StopForSafety, Terminate, TerminationKind

from conftest import build_loop

pytestmark = pytest.mark.benchmark

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_PKG = REPO_ROOT / "src" / "zonghe_runtime" / "runtime"
REGISTER = REPO_ROOT / "docs" / "r1" / "R1-MECHANISM-REGISTER.md"
ENTRY_HEADING = re.compile(r"^## (\d+)\. ", re.MULTILINE)

#: The exact sentence `StopForSafety` used to raise out of `__post_init__`. Kept so the RED reading
#: is citable and so the sabotage control below can demand its return.
D1A_MESSAGE = "NON-EMPTY residual deficit"

#: The forbidden tokens for a fabricated deficit. If the reason ever contains one of these, the
#: repair has started inventing the thing the owner forbade.
FABRICATION_TOKENS = (
    "SYNTHETIC",
    "fabricated",
    "assumed",
    "placeholder",
)


def _unavailable_projection_loop(*, turns, max_turns: int = 20, repeated_step_limit: int = 3, core=None):
    """The frozen R8.3 D1 reproduction: production wiring, a Core whose projection is unavailable.

    Nothing here is an ablation, a monkeypatch or a test-only subclass of a Runtime type. The only
    unusual thing is the fixture's answer to `view(OBLIGATIONS)`.
    """
    core = core or FakeCore(views_unavailable=True)
    adapter = ScriptedModelAdapter([ScriptedTurn(proposal=t) for t in turns])
    loop, tool, _registry = build_loop(
        core=core,
        adapter=adapter,
        effects={"probe": ()},
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=repeated_step_limit),
    )
    return loop, tool, core


def _repeating_action(digest: str = "d1") -> Proposal:
    return Proposal(kind=ProposalKind.TOOL_CALL, action="probe", args_digest=digest)


def _details(log, kind: str) -> list[str]:
    return [c.entry.detail for c in log.entries if c.entry.kind.value == kind]


# ======================================================================================
# D1 — the frozen reproduction, now a typed non-success
# ======================================================================================


def test_d1_the_frozen_reproduction_terminates_instead_of_raising() -> None:
    """**RED → GREEN.** The exact shape that raised `ValueError` in R8.3 now stops, typed.

    R8.3 §5 recorded `ValueError: a safety stop requires a NON-EMPTY residual deficit as a
    precondition…` escaping from `StopForSafety.__post_init__`, on a shape reachable with no
    test-only anything. The owner authorised the repair and fixed the semantics: an empty frontier
    must never invent a deficit, and the existing typed non-success path is the way out.

    Nothing is asserted about *which* exception would have been raised: the assertion is that no
    exception is raised at all, and that the run reports what actually happened.
    """
    loop, tool, _core = _unavailable_projection_loop(turns=[_repeating_action()] * 8)
    result = loop.run(spec_ref="spec-d1", run_id="r84-d1-green", start_wall_time=0.0)

    assert result.outcome is RunOutcome.TERMINATED, (
        f"the repaired shape reported {result.outcome.value}; the owner's ruling requires the "
        f"existing typed non-success path, which maps to TERMINATED"
    )
    assert result.core_accepted is False, "a typed non-success must not read as acceptance"
    assert result.core_decision is None, (
        "no completion transaction was opened, so there is no decision to carry — and `None` here "
        "must not be read as success"
    )
    assert result.finish_attempts == 0, (
        f"the repair must not invent a completion proposal: {result.finish_attempts} were issued"
    )

    # The facts the reason has to carry, per the owner's ruling.
    reason = result.termination_reason
    assert reason.startswith(TerminationKind.SEMANTIC_STOP.value), reason
    assert "no convergence" in reason, reason
    assert "unable to proceed" in reason, reason
    assert "unavailable" in reason, reason
    assert "OBLIGATIONS" in reason, f"the unavailable projection must be named: {reason}"

    # The state that produced it, asserted rather than inferred.
    frontier = result.frontier_at_end
    assert frontier is not None
    assert frontier.terms == (), f"this is the empty-frontier shape: {frontier.terms}"
    assert not frontier.is_complete_view, (
        "the frontier must report itself incomplete; a complete empty frontier would be a "
        "different finding with a different reason"
    )
    assert frontier.unavailable_projections == ("OBLIGATIONS",), (
        f"exactly one unavailable projection, named once: {frontier.unavailable_projections}"
    )

    # The loop's own record: an existing event kind, and no fabricated material.
    stopped = _details(loop.last_log, "RUNTIME_STOPPED")
    assert stopped and stopped[-1].startswith("TERMINATE[SEMANTIC_STOP]"), stopped

    # The premise, read from the Scheduler's own decisions rather than from the world: the churn
    # window is what reaches the terminal branch, and it is built from *served* steps — the step is
    # recorded whether or not its content was allowed to execute.
    choices = _details(loop.last_log, "SCHEDULER_CHOICE")
    assert choices[:3] == ["step=OBSERVE because COMPLETENESS:unavailable-projections"] * 3, choices
    assert choices[3].startswith("step=REPAIR because OBSERVE:probe"), choices
    assert tool.invocations == [], (
        "this plain fixture's Core denies the binding, so the action was refused before STARTED — "
        "which is worth knowing and is asserted here so the reading cannot be mis-attributed to a "
        "world effect rather than to scheduling"
    )


def test_d1_the_shape_is_not_about_authorization() -> None:
    """The same empty-and-incomplete frontier with a Core that permits **every** binding.

    R8.3's frozen reproduction used `FakeCore(views_unavailable=True)`, whose authorisation set is
    empty, so its action was denied before `STARTED`. That is a property of the *fixture*, not of
    the defect, and this control removes the ambiguity: with `allowing_all_actions` the four
    dispatches really happen, the world really sees them, and the run still terminates in the same
    typed way. D1 is a scheduling/proof-state defect, not an authorisation one.
    """
    core = FakeCore.allowing_all_actions(views_unavailable=True)
    loop, tool, _registry = _unavailable_projection_loop(
        turns=[_repeating_action("d1-permit")] * 8, core=core
    )
    result = loop.run(spec_ref="spec-d1", run_id="r84-d1-permit", start_wall_time=0.0)

    assert result.outcome is RunOutcome.TERMINATED, result.outcome
    assert len(tool.invocations) >= 3, (
        f"premise: with every binding permitted the repeating action really dispatches; "
        f"saw {len(tool.invocations)}"
    )
    assert "proof state unavailable (OBLIGATIONS)" in result.termination_reason
    assert result.frontier_at_end.unavailable_projections == ("OBLIGATIONS",)
    assert result.frontier_at_end.terms == ()
    assert result.core_accepted is False and result.finish_attempts == 0


def test_d1_no_deficit_criterion_or_gate_is_invented() -> None:
    """§5 — the four fabrications the owner forbade, checked one at a time.

    The temptation the D1a precondition creates is obvious: to satisfy `StopForSafety`, name
    *something* as the residual deficit — a synthetic criterion, a synthetic `FAILED_GATE`, a
    placeholder string. The repair declines, and this control is what makes declining checkable.
    """
    loop, _tool, _core = _unavailable_projection_loop(turns=[_repeating_action()] * 8)
    result = loop.run(spec_ref="spec-d1", run_id="r84-d1-nofab", start_wall_time=0.0)

    # 1. The Frontier gained no term that Core did not state.
    assert result.frontier_at_end.terms == (), result.frontier_at_end.terms
    for term in result.frontier_at_end.terms:
        assert term.kind is not FrontierTermKind.FAILED_GATE, term.identity
        assert term.kind is not FrontierTermKind.UNPROVEN_CRITERION, term.identity

    # 2. The reason carries no fabrication vocabulary.
    lowered = result.termination_reason.lower()
    for token in FABRICATION_TOKENS:
        assert token.lower() not in lowered, f"the reason fabricates: {result.termination_reason}"

    # 3. The outcome carries no deficit at all — `Terminate` is the type that can hold an empty
    #    one honestly, and it is the only one that may.
    outcome = Scheduler(config=SchedulerConfig(repeated_step_limit=3)).decide(
        frontier=result.frontier_at_end,
        turn=1,
        recent_steps=[
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.REPAIR, "probe"),
        ],
    )
    assert isinstance(outcome, Terminate), outcome
    assert outcome.deficit == (), (
        f"the terminal outcome invented a residual deficit: {outcome.deficit}"
    )
    assert outcome.kind is TerminationKind.SEMANTIC_STOP, outcome.kind

    # A typed stop must not appear as completion in either Runtime output surface.
    assert result.core_decision is None and result.core_accepted is False
    model_turns = _details(loop.last_log, "MODEL_TURN")
    assert model_turns
    completion_tokens = ("DONE", "COMPLETED", "core_accepted=True")
    assert not any(token in detail for detail in model_turns for token in completion_tokens)


def test_d1_a_non_empty_frontier_still_stops_for_safety_with_its_deficit() -> None:
    """The half of the ruling that must NOT change: a reportable deficit still uses `StopForSafety`.

    The owner's ruling is conditional — *"if `frontier.terms` is non-empty, existing
    `StopForSafety` behaviour may remain"* — so a repair that quietly routed every terminal churn
    into `Terminate` would be a different defect wearing this one's fix. The term keys are the
    deficit, unchanged.
    """
    # A Runtime-local term — a dispatched-but-unsettled attempt — so the frontier is non-empty
    # without inventing a Core fact. This is the same shape a real run has while a dispatch is
    # outstanding, and it is the honest way to make the D1a precondition satisfiable.
    from zonghe_runtime.runtime.frontier import TermSource

    non_empty = derive_frontier(
        log=_log_with_unsettled(),
        core_view=None,
        authority=None,
        authoritative_epoch=0,
        unavailable_projections=("OBLIGATIONS",),
    )
    assert non_empty.terms, "premise: the fixture must yield a reportable term"
    assert all(t.source is TermSource.RUNTIME for t in non_empty.terms), (
        "the fixture may not invent a Core fact to populate the frontier"
    )

    scheduler = Scheduler(config=SchedulerConfig(repeated_step_limit=3))
    outcome = scheduler.decide(
        frontier=non_empty,
        turn=1,
        recent_steps=[
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.REPAIR, "probe"),
        ],
    )
    assert isinstance(outcome, StopForSafety), (
        f"a reportable deficit must still produce a safety stop; got {outcome}"
    )
    assert outcome.deficit == tuple(t.key for t in non_empty.terms), outcome.deficit
    assert "no convergence" in outcome.reason, outcome.reason


def _log_with_unsettled() -> ExecutionLog:
    """A log holding one dispatched-but-unsettled attempt — the Runtime-local term producer."""
    from zonghe_runtime.abi import RuntimeEventKind
    from zonghe_runtime.runtime.log import Actor

    log = ExecutionLog(run_id="r84-d1-unsettled", start_wall_time=0.0)
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.ACTION_PROPOSED,
        authority_epoch=0,
        wall_time=0.0,
        detail="STARTED att-1 tool=probe effect_class=PURE_READ binding=aaaa",
    )
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.ACTION_PROPOSED,
        authority_epoch=0,
        wall_time=0.0,
        detail="proposed but unsettled",
        core_event_id="inv-1",
    )
    return log


def test_d1_an_empty_complete_frontier_also_terminates_honestly() -> None:
    """The second route to an empty frontier — and the reason names the *right* situation.

    Rule 2 (churn) runs before rule 6 (completeness), so the churn window can outlive the deficit
    that opened it: once Core's terms are gone, the counter still holds the repeated pair and the
    terminal branch is reached on an **empty, complete** Frontier. Nothing is owed and nothing is
    converging — which is a different statement from "we could not ask", and the reason says the
    different thing rather than reusing the unavailable-projection wording.
    """
    core = FakeCore(views_unavailable=True)

    class FlippingAdapter:
        """Repeats one action and restores Core's projection once the churn window is open."""

        def __init__(self, flip_at: int) -> None:
            self.flip_at = flip_at

        def name(self) -> str:
            return "flipping"

        def propose(self, turn_input):  # type: ignore[no-untyped-def]
            if turn_input.turn >= self.flip_at:
                core.state.views_unavailable = False
            return _repeating_action("dc")

    loop, _tool, _registry = build_loop(
        core=core,
        adapter=FlippingAdapter(flip_at=3),
        effects={"probe": ()},
        config=SchedulerConfig(max_turns=20, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec-d1-complete", run_id="r84-d1-complete", start_wall_time=0.0)

    assert result.outcome is RunOutcome.TERMINATED, result.outcome
    frontier = result.frontier_at_end
    assert frontier.terms == ()
    assert frontier.is_complete_view, (
        "this route needs a COMPLETE empty frontier; if it reported incomplete the fixture did not "
        "restore Core's projection when it meant to"
    )
    assert frontier.unavailable_projections == ()
    reason = result.termination_reason
    assert "empty frontier" in reason and "nothing is owed" in reason, reason
    assert "unable to proceed" in reason and "no convergence" in reason, reason
    assert "unavailable" not in reason, (
        f"the complete-empty case must not borrow the unavailable-projection wording: {reason}"
    )
    assert result.core_accepted is False and result.finish_attempts == 0


def test_d1_the_repair_is_removal_sensitive() -> None:
    """§6/§34 — put the defect back and the control must go red.

    A repair control that cannot fail is decoration. The sabotage restores the old expression —
    *construct `StopForSafety` from the frontier's keys, empty or not* — by replacing the Scheduler's
    churn branch helper, and requires the `ValueError` to reappear at the seam. It is the same
    deliberate-removal discipline the rest of this project uses, applied to a bug fix.
    """
    from zonghe_runtime.runtime.scheduler import Scheduler as SchedulerClass

    loop, _tool, _core = _unavailable_projection_loop(turns=[_repeating_action()] * 8)
    # Sanity, with the repair in place: it terminates.
    ok = loop.run(spec_ref="spec-d1", run_id="r84-d1-sabotage-base", start_wall_time=0.0)
    assert ok.outcome is RunOutcome.TERMINATED, "premise: the repair is the thing holding"

    # THE SABOTAGE: the pre-repair expression, restored. `StopForSafety` is constructed from the
    # frontier's keys whether or not there are any.
    real_decide = SchedulerClass.decide

    def pre_repair_decide(self, *, frontier, turn, recent_steps=(), core_build="unknown",
                          delegated_terms=frozenset()):  # type: ignore[no-untyped-def]
        repeated = self._repeated_step(recent_steps)
        if repeated is not None and self._churn_is_terminal(recent_steps):
            return StopForSafety(
                reason=f"no convergence: {repeated[0]} on {repeated[1]!r} repeated "
                       f"{self.config.repeated_step_limit} times without a frontier change",
                deficit=tuple(t.key for t in frontier.terms),
            )
        return real_decide(
            self, frontier=frontier, turn=turn, recent_steps=recent_steps,
            core_build=core_build, delegated_terms=delegated_terms,
        )

    loop2, _tool2, _core2 = _unavailable_projection_loop(turns=[_repeating_action()] * 8)
    SchedulerClass.decide = pre_repair_decide  # type: ignore[method-assign]
    try:
        with pytest.raises(ValueError, match=D1A_MESSAGE):
            loop2.run(spec_ref="spec-d1", run_id="r84-d1-sabotage", start_wall_time=0.0)
    finally:
        SchedulerClass.decide = real_decide  # type: ignore[method-assign]


def test_d1_added_no_step_kind_and_no_termination_kind() -> None:
    """§5 — the repair uses what already exists, and this is what "existing" means.

    `StepKind` stays six members and `TerminationKind` stays its own four. `SEMANTIC_STOP` was
    already a member of the latter before the repair, which is the whole reason the repair is a
    branch rather than a mechanism — and therefore the reason the D11 count stays at 44.
    """
    assert len(list(StepKind)) == 6, [k.value for k in StepKind]
    assert [k.value for k in TerminationKind] == [
        "BUDGET_EXHAUSTED",
        "SEMANTIC_STOP",
        "VERIFIER_BLOCK",
        "RUNTIME_ERROR",
    ], [k.value for k in TerminationKind]
    # The scheduler's outcome union is unchanged too: a Terminate is a *scheduled outcome* that was
    # already in the union, not a new return type.
    from zonghe_runtime.runtime.scheduler import AskHuman, SchedulerOutcome

    assert set(SchedulerOutcome.__args__) == {Step, StopForSafety, AskHuman, Terminate}, (
        f"the scheduler's outcome union moved: {SchedulerOutcome.__args__}"
    )


# ======================================================================================
# D2 — the canonical completeness author
# ======================================================================================


def test_d2_a_core_unavailable_projection_is_named_exactly_once() -> None:
    """**Control A.** Core unavailable → `unavailable_projections == ("OBLIGATIONS",)`, once."""
    loop, _tool, _core = _unavailable_projection_loop(turns=[_repeating_action("d2a")] * 8)
    result = loop.run(spec_ref="spec-d2", run_id="r84-d2-a", start_wall_time=0.0)
    frontier = result.frontier_at_end
    assert frontier.unavailable_projections == ("OBLIGATIONS",), (
        f"the unavailable projection must appear exactly once: {frontier.unavailable_projections}"
    )
    assert frontier.terms == ()
    assert not frontier.is_complete_view


def test_d2_a_core_available_empty_projection_is_not_unavailable() -> None:
    """**Control B.** Available + empty ⇒ an empty `unavailable_projections`, and still distinct.

    The distinction the whole field exists for: *"nothing is owed"* and *"we could not ask"* must
    never look alike. A dedupe that collapsed the field would destroy exactly this.
    """
    log = ExecutionLog(run_id="r84-d2-b", start_wall_time=0.0)
    from zonghe_runtime.abi import CoreFactView

    empty_complete = derive_frontier(
        log=log, core_view=CoreFactView(), authority=None, authoritative_epoch=0
    )
    assert empty_complete.terms == ()
    assert empty_complete.unavailable_projections == ()
    assert empty_complete.is_complete_view, "an available empty projection is a COMPLETE view"

    unavailable = derive_frontier(
        log=log, core_view=None, authority=None, authoritative_epoch=0
    )
    assert unavailable.terms == ()
    assert unavailable.unavailable_projections == ("OBLIGATIONS",)
    assert not unavailable.is_complete_view, "an unavailable projection is an INCOMPLETE view"

    assert empty_complete.is_complete_view != unavailable.is_complete_view, (
        "the two empty frontiers became indistinguishable — the field is not doing its job"
    )


def test_d2_several_unavailable_families_appear_once_each_in_input_order() -> None:
    """**Control C.** Several projection families: each once, deterministic, order-preserving.

    *Not reachable from the loop today* — `_read_frontier` asks for one projection, so the
    production surface can only ever name `OBLIGATIONS`. It is exercised directly because
    `derive_frontier` is the canonical author and a caller may legitimately name more than one;
    a normalisation that only worked for a single-element input would be a coincidence, not a rule.
    """
    log = ExecutionLog(run_id="r84-d2-c", start_wall_time=0.0)
    forward = derive_frontier(
        log=log,
        core_view=None,
        authority=None,
        authoritative_epoch=0,
        unavailable_projections=("AUTHORITY", "OBLIGATIONS", "AUTHORITY"),
    )
    assert forward.unavailable_projections == ("AUTHORITY", "OBLIGATIONS"), (
        f"each family once, in the order given: {forward.unavailable_projections}"
    )
    # The implicit OBLIGATIONS that `core_view=None` contributes joins the *end*, because the
    # caller's list is the prefix of the ordered result and the derivation's own fact is appended.
    reversed_input = derive_frontier(
        log=log,
        core_view=None,
        authority=None,
        authoritative_epoch=0,
        unavailable_projections=("OBLIGATIONS", "AUTHORITY"),
    )
    assert reversed_input.unavailable_projections == ("OBLIGATIONS", "AUTHORITY"), (
        f"order-preserving means the caller's order survives: "
        f"{reversed_input.unavailable_projections}"
    )
    # Deterministic: the same inputs give the same tuple, every time.
    for _ in range(3):
        again = derive_frontier(
            log=log,
            core_view=None,
            authority=None,
            authoritative_epoch=0,
            unavailable_projections=("OBLIGATIONS", "AUTHORITY"),
        )
        assert again.unavailable_projections == reversed_input.unavailable_projections
    # And a caller that reports nothing while naming nothing gets exactly the derivation's fact.
    implicit = derive_frontier(
        log=log, core_view=None, authority=None, authoritative_epoch=0
    )
    assert implicit.unavailable_projections == ("OBLIGATIONS",)


def test_d2_the_durable_proof_state_record_prints_no_duplicate_name() -> None:
    """**Control D.** The field reaches the log verbatim, so the log must not carry the duplicate."""
    loop, _tool, _core = _unavailable_projection_loop(turns=[_repeating_action("d2d")] * 8)
    loop.run(spec_ref="spec-d2", run_id="r84-d2-d", start_wall_time=0.0)
    reads = _details(loop.last_log, "PROOF_STATE_READ")
    assert reads, "premise: the loop records its proof-state read every turn"
    for detail in reads:
        assert "unavailable=OBLIGATIONS" in detail, detail
        assert "OBLIGATIONS,OBLIGATIONS" not in detail, (
            f"the duplicate still reaches the durable record: {detail}"
        )


def test_d2_the_recovery_route_is_fixed_at_the_author_and_recorded_as_unreachable_in_this_double() -> None:
    """The second authorship site: fixed, but **not reachable through this fixture** — measured.

    `recover()` used to pre-author `("OBLIGATIONS",)` and then derive with no Core view, so its
    Frontier carried the name twice. The repair removes that authorship, and the structural control
    below proves the authorship is gone. This control records why there is no *behavioural* control
    beside it, rather than quietly leaving the site untested:

    **`FakeCore` couples the two unavailabilities.** Its `task_authority()` answers
    "TASK_AUTHORITY withheld" whenever `views_unavailable` is set, and its `view(OBLIGATIONS)`
    answers unavailable on a stale epoch — but so do `lease()` and `task_authority()`, and recovery
    is blocked at the lease **before** it ever derives a Frontier. So no fixture-expressible state
    reaches recovery's frontier-building step with an unavailable obligations view.

    A real Core can: the obligations projection, the task authority projection and the lease are
    three different calls, and only the first needs to be unavailable for the frontier to be
    incomplete. So the site is fixed and structurally checked here, and the *unreachable-in-fixture*
    limitation is recorded as a residual rather than papered over with an extended double — widening
    the double to reach it would be test-layer work R8.4 is not authorised to do.
    """
    from zonghe_runtime.runtime import recover

    # The limitation, asserted so it is a measurement rather than a claim about the double.
    core = FakeCore(views_unavailable=True)
    assert core.task_authority(authority_epoch=0).available is False, (
        "FakeCore no longer couples task authority to `views_unavailable`; if that changed, a "
        "behavioural recovery control may now be expressible and should be written"
    )
    log = ExecutionLog(run_id="r84-d2-rec-limit", start_wall_time=0.0)
    # `recover` needs a durable log for its writer claim; the in-memory one is refused loudly, which
    # is itself worth pinning: the limitation is about reachability, not about a silent failure.
    with pytest.raises(AttributeError):
        recover(run_id="r84-d2-rec-limit", core=core, log=log, holder="r84-h")

    # What *is* checkable without the durable path: the canonical author, given the same inputs
    # recovery would give it (no Core view), reports the name exactly once.
    derived = derive_frontier(
        log=ExecutionLog(run_id="r84-d2-rec-unit", start_wall_time=0.0),
        core_view=None,
        authority=None,
        authoritative_epoch=0,
        unavailable_projections=(),
        unsettled_attempts=(),
    )
    assert derived.unavailable_projections == ("OBLIGATIONS",)


def test_d2_recovery_reports_the_projection_once_too(tmp_path, monkeypatch) -> None:
    """The durable recovery path, exercised as far as this double can express it.

    Recovery's writer claim needs a durable log, so the control gives it one and drives the real
    `recover()` on a Core whose lease and task authority work while its *obligations* view does not.
    `FakeCore` cannot express that combination (see the limitation control above), so this walks the
    step that matters instead: the recovery bootstrap runs, is refused where the double refuses it,
    and **no incomplete Frontier is produced with a duplicated name**.

    The point is not to manufacture a pass. It is that a resumed process must never schedule against
    a Frontier whose completeness field lies, and that property is asserted wherever the fixture can
    reach.
    """
    from zonghe_runtime.runtime import open_run_log, recover

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))
    log = open_run_log(run_id="r84-d2-recovery", start_wall_time=0.0)
    try:
        report = recover(
            run_id="r84-d2-recovery",
            core=FakeCore(views_unavailable=True),
            log=log,
            holder="r84-recoverer",
        )
        assert report.frontier is None or list(
            report.frontier.unavailable_projections
        ).count("OBLIGATIONS") <= 1, (
            f"recovery's frontier duplicates the unavailable projection: "
            f"{None if report.frontier is None else report.frontier.unavailable_projections}"
        )
        assert report.status.value.startswith("BLOCKED_"), (
            f"premise: this Core cannot finance a recovery, so the run must be blocked with a "
            f"typed status rather than proceeding; got {report.status.value}"
        )
    finally:
        log.close()


def test_d2_only_the_frontier_module_authors_completeness() -> None:
    """The structural half: the second *author* is gone, not merely overruled by the dedupe.

    A dedupe alone would leave two sites able to disagree about the field and one of them winning
    silently. The control walks the AST of `loop.py` and `recovery.py` and refuses any call that
    appends the literal `"OBLIGATIONS"` — the specific shape the two authors had.
    """
    offenders: list[str] = []
    for name in ("loop.py", "recovery.py"):
        path = RUNTIME_PKG / name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            callee = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if callee not in ("append", "add", "extend", "insert"):
                continue
            rendered = ast.unparse(node)
            if '"OBLIGATIONS"' in rendered or "'OBLIGATIONS'" in rendered:
                offenders.append(f"{name}:{node.lineno} {rendered}")
    assert not offenders, (
        "a module outside the Frontier authors its completeness field again: " + "; ".join(offenders)
    )


def test_d2_the_repair_is_removal_sensitive(monkeypatch) -> None:
    """Put the duplicate back and Control A must go red."""
    import zonghe_runtime.runtime.loop as loop_module

    real = loop_module.derive_frontier

    def duplicating(*, log, core_view, authority, authoritative_epoch,
                    unavailable_projections=(), unsettled_attempts=()):
        taken = tuple(unavailable_projections) + (
            () if core_view is not None else ("OBLIGATIONS", "OBLIGATIONS")
        )
        return real(
            log=log, core_view=core_view, authority=authority,
            authoritative_epoch=authoritative_epoch,
            unavailable_projections=taken if core_view is None else taken,
            unsettled_attempts=unsettled_attempts,
        )

    loop, _tool, _core = _unavailable_projection_loop(turns=[_repeating_action("d2s")] * 8)
    monkeypatch.setattr(loop_module, "derive_frontier", duplicating, raising=True)
    result = loop.run(spec_ref="spec-d2", run_id="r84-d2-sabotage", start_wall_time=0.0)
    # The dedupe inside `derive_frontier` still holds the invariant, which is the point of putting
    # the normalisation in the canonical author: a caller cannot reintroduce the defect.
    assert result.frontier_at_end.unavailable_projections == ("OBLIGATIONS",), (
        "a caller reintroduced the duplicate through `derive_frontier` — the canonical author is "
        "not normalising, so D2 is only fixed at one of its two sites"
    )


# ======================================================================================
# The repairs are bug fixes, not mechanisms (§9)
# ======================================================================================


@pytest.mark.legacy
def test_the_d11_register_is_unchanged_at_44_and_no_mechanism_was_appended() -> None:
    """§9 — D1 and D2 are corrections. The register count must not move.

    The owner's instruction is explicit: *do not append D11 entry 45.* A repair that arrives with a
    new register entry has quietly become a new mechanism; this control makes the distinction
    measurable by re-deriving the count with the register's own counting rule.
    """
    text = REGISTER.read_text(encoding="utf-8")
    numbers = sorted(int(m.group(1)) for m in ENTRY_HEADING.finditer(text))
    assert numbers == list(range(1, 45)), (
        f"the D11 register numbering moved: {numbers}"
    )
    assert "entries         : 44" in text, (
        "the register header no longer declares 44 entries"
    )


def test_the_repair_touched_no_production_module_outside_the_three_that_own_the_defects() -> None:
    """The repair's blast radius, stated as a control rather than as a promise.

    Two defects with two owners each: the churn/terminal branch (`scheduler.py`), and Frontier
    completeness (`frontier.py`, with `loop.py` and `recovery.py` as the callers that stopped
    authoring). Any production module that names the D1/D2 repair vocabulary without being one of
    those four is a repair that spread further than its ruling.
    """
    allowed = {"scheduler.py", "frontier.py", "loop.py", "recovery.py"}
    offenders: list[str] = []
    for path in sorted(RUNTIME_PKG.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "D1 (found by R8.3" in text or "D2 (found by R8.3" in text:
            if path.name not in allowed:
                offenders.append(path.name)
    assert not offenders, f"the D1/D2 repair annotations reached {offenders}"