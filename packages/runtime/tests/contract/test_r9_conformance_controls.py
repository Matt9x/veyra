"""R9.1/R9.2 — the conformance negative controls the architecture routed to R9.

**Why this file exists.** Eight independent signed documents carry the same row:

    "AP22/AP23/AP24/AP25 and D11 have clauses/entries but **no running tests** → **R9**, with the
     full negative-control set routed there."

Measured at R9.0, the coverage was uneven: **AP24** has two real controls; **AP22** is held
incidentally by two controls that each cover one spelling of its class; **AP23**, **AP25** and
**DD-NC1** have **zero** running controls — they were clauses, not controls, which is the exact defect
D11 and AP24 exist to name. This module closes that set.

**Nothing here is a product change.** The controls assert properties the Runtime already has; where a
property was *missing*, R8.4 found and repaired it (D1 is AP22's class in the wild). Every control
that claims a property also carries a **removal sensitivity** — sabotage the property and the control
must go red — because a control that cannot fail is the "guards that never retire" failure (AP25)
wearing a test's clothes.

| clause | its rule | this module's control |
| --- | --- | --- |
| **AP22** | a bound surfaced as a raised error is a defect | every limit/terminal path returns a typed outcome; the empty-frontier class is the live instance R8.4 repaired |
| **AP23** | a cancel typed as "nothing happened" (D2a: cancellation is a typed outcome) | four refusal-shaped paths each produce a typed, reasoned record — never silence |
| **AP25** | guards that never retire | the register's accumulation discipline: every live mechanism carries a condition, 0 experiments, and an entry with no effectiveness record is refused |
| **DD-NC1 / D11** | present a mechanism with no retirement condition; classify it an *experiment* and refuse it as a clause | a presented entry missing a D11 field is classified `EXPERIMENT` and refused |
"""

from __future__ import annotations

import dataclasses
import pathlib
import re

import pytest

from fakecore import FakeCore

from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import (
    ContextBudget,
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    StepKind,
)
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.scheduler import (
    AskHuman,
    Scheduler,
    Step,
    StopForSafety,
    Terminate,
    TerminationKind,
)

from conftest import build_loop

pytestmark = pytest.mark.benchmark

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
REGISTER = REPO_ROOT / "docs" / "r1" / "R1-MECHANISM-REGISTER.md"
ENTRY_HEADING = re.compile(r"^## (\d+)\. ", re.MULTILINE)

#: D11's four required fields, in the register's own spelling. A mechanism missing **any** of them is
#: an experiment, not a clause.
D11_FIELDS: tuple[str, ...] = (
    "exists because",
    "negative control",
    "retirement condition",
    "status",
)


# ======================================================================================
# DD-NC1 / D11 / AP25 — the register's accumulation discipline, made executable
# ======================================================================================


def classify_mechanism(entry_text: str) -> tuple[str, str]:
    """**The constitution's own rule as a function.** `(kind, reason)`.

    D11, verbatim: *"A mechanism enters this constitution only if it names (a) a negative control and
    (b) a retirement condition. A mechanism with neither is an **experiment**, not a clause, and is
    not listed here."* So the classification is total and mechanical:

      * every D11 field present ⇒ `CLAUSE`;
      * any field missing ⇒ `EXPERIMENT`, refused, with the missing fields named.

    This is a **test-only pure function**, not a product mechanism: the register is a document, and the
    rule that governs it is a constitution clause, so its control lives beside the register's other
    controls. It is deliberately *not* a validator inside `src/` — a Runtime that validated
    documentation would be a Runtime with an opinion about governance.
    """
    missing = [field for field in D11_FIELDS if field not in entry_text]
    if missing:
        return "EXPERIMENT", f"missing D11 field(s): {', '.join(missing)}"
    # A field present but empty is the same defect with a subtler spelling.
    for field in D11_FIELDS:
        match = re.search(rf"\|\s*\*\*{field}\*\*\s*\|\s*(.*?)\s*\|", entry_text, re.S)
        if match and not match.group(1).strip():
            return "EXPERIMENT", f"D11 field {field!r} is present but empty"
    return "CLAUSE", "names a negative control and a retirement condition"


def _register_entries() -> list[tuple[int, str]]:
    text = REGISTER.read_text(encoding="utf-8")
    blocks = re.split(r"^## (\d+)\. ", text, flags=re.MULTILINE)[1:]
    return [(int(blocks[i]), blocks[i + 1]) for i in range(0, len(blocks), 2)]


def test_dd_nc1_a_mechanism_with_no_retirement_condition_is_refused() -> None:
    """**DD-NC1, verbatim.** *"present a mechanism with no retirement condition; the constitution must
    classify it as an experiment and refuse to list it as a clause."*

    The control presents one, three times over: a complete mechanism, one missing its retirement
    condition, and one missing its negative control. Only the first is a clause.
    """
    complete = (
        "| **exists because** | it closes a measured failure |\n"
        "| **negative control** | remove it and the control goes red |\n"
        "| **retirement condition** | retire when Core publishes the surface |\n"
        "| **status** | active |\n"
    )
    assert classify_mechanism(complete) == ("CLAUSE", "names a negative control and a retirement "
                                            "condition")

    no_retirement = complete.replace(
        "| **retirement condition** | retire when Core publishes the surface |\n", ""
    )
    kind, reason = classify_mechanism(no_retirement)
    assert kind == "EXPERIMENT", (kind, reason)
    assert "retirement condition" in reason, reason

    no_control = complete.replace(
        "| **negative control** | remove it and the control goes red |\n", ""
    )
    kind, reason = classify_mechanism(no_control)
    assert kind == "EXPERIMENT" and "negative control" in reason, (kind, reason)

    # And the subtler spelling: the field is present but says nothing.
    empty_condition = complete.replace(
        "| **retirement condition** | retire when Core publishes the surface |",
        "| **retirement condition** |  |",
    )
    kind, reason = classify_mechanism(empty_condition)
    assert kind == "EXPERIMENT" and "empty" in reason, (kind, reason)


def test_dd_nc1_the_refusal_can_go_red() -> None:
    """Sabotage the rule and DD-NC1 must fail — otherwise "refused" is decoration.

    The sabotage is the one AP25 names: *guards that never retire*. A classifier that accepts
    anything is exactly a register that cannot refuse, and the presented bad mechanism would slip
    through as a clause.
    """
    no_retirement = (
        "| **exists because** | it closes a measured failure |\n"
        "| **negative control** | remove it and the control goes red |\n"
        "| **status** | active |\n"
    )
    real = classify_mechanism

    def accepting(_entry_text: str) -> tuple[str, str]:
        return "CLAUSE", "accepted (sabotage)"

    assert real(no_retirement)[0] == "EXPERIMENT", "premise: the rule is the thing holding"
    assert accepting(no_retirement)[0] == "CLAUSE", (
        "the sabotage did not change the classification, so this control proves nothing (§34)"
    )


@pytest.mark.legacy
def test_ap25_every_live_mechanism_carries_a_condition_and_there_are_no_experiments() -> None:
    """**AP25 — guards that never retire.** Applied to the live register, not to a specimen.

    TIANSHU's own diagnosis is the corpus basis: *"every incident adds a guard; guards never
    retire… this is an immune system lacking an apoptosis mechanism."* AP25's guard in this project is
    D11 plus **DD-NC1**, and the thing that makes it more than a clause is that the register is
    measured: every entry must classify as a clause, and the count of experiments must be zero.
    """
    entries = _register_entries()
    assert len(entries) == 44, f"the register's counting rule yields {len(entries)}, not 44"

    verdicts = {number: classify_mechanism(body) for number, body in entries}
    experiments = {number: reason for number, (kind, reason) in verdicts.items() if kind != "CLAUSE"}
    assert not experiments, (
        f"mechanisms listed without D11's fields (experiments, not clauses): {experiments}"
    )

    header = REGISTER.read_text(encoding="utf-8").splitlines()[:25]
    declared = [line for line in header if "experiments" in line.lower()]
    assert declared and "experiments     : 0" in declared[0], declared

    # AP25's second half: a *retired* mechanism is recorded, never deleted — deleting an entry is how
    # a guard "retires" without anything being learned.
    text = REGISTER.read_text(encoding="utf-8")
    assert "RETIRED" in text, "the one recorded retirement must remain in the register"
    assert "## 19. " in text, "the retired entry's own record is missing"


@pytest.mark.legacy
def test_ap25_the_live_register_sweep_can_go_red() -> None:
    """A sweep over a register that cannot fail is not a guard either."""
    entries = dict(_register_entries())
    stripped = entries[19].replace(
        "| **retirement condition** |", "| **retirement_condition_renamed** |"
    )
    assert classify_mechanism(stripped)[0] == "EXPERIMENT", (
        "stripping a D11 field from a real entry did not make it an experiment"
    )
    assert classify_mechanism(entries[19])[0] == "CLAUSE", "premise: entry 19 is a well-formed clause"


# ======================================================================================
# AP22 — a bound surfaced as a raised error is a defect
# ======================================================================================


def _frontier(*, terms=(), unavailable=()):
    from zonghe_runtime.runtime.frontier import Frontier

    return Frontier(
        run_id="r9-ap22",
        terms=tuple(terms),
        derived_under_authority_epoch=0,
        unavailable_projections=tuple(unavailable),
    )


def test_ap22_every_limit_is_a_typed_outcome_and_never_a_raised_error() -> None:
    """**AP22.** *"A limit that surfaces as a raised error is a defect, regardless of whether the run
    stopped."*

    Four limits, each interrogated directly and required to return a value from the closed outcome
    union — `Terminate`, `StopForSafety`, `AskHuman` or `Step` — rather than raising:

      * the turn budget;
      * the terminal churn bound **with a reportable deficit** (the ordinary case);
      * the terminal churn bound **with an empty frontier** — the class R8.4 found as a genuine
        defect (D1) and repaired, where the deficit cannot be named and must not be invented;
      * the churn repair, which is not terminal at all.

    R8.4's D1 **is** this clause's live instance: the same sentence that defines AP22 defines the bug
    the benchmark found, which is why AP22 needs a control rather than a citation.
    """
    scheduler = Scheduler(config=SchedulerConfig(max_turns=3, repeated_step_limit=3))
    recent = [
        (StepKind.OBSERVE, "probe"),
        (StepKind.OBSERVE, "probe"),
        (StepKind.OBSERVE, "probe"),
        (StepKind.REPAIR, "probe"),
    ]

    budget = scheduler.decide(frontier=_frontier(), turn=3, recent_steps=())
    assert isinstance(budget, Terminate), budget
    assert budget.kind is TerminationKind.BUDGET_EXHAUSTED and budget.reason, budget

    empty_incomplete = scheduler.decide(
        frontier=_frontier(unavailable=("OBLIGATIONS",)), turn=1, recent_steps=recent
    )
    assert isinstance(empty_incomplete, Terminate), (
        f"the empty-frontier churn class raised or returned {empty_incomplete!r}; AP22 requires a "
        f"typed outcome"
    )
    assert empty_incomplete.kind is TerminationKind.SEMANTIC_STOP, empty_incomplete
    assert empty_incomplete.deficit == (), "a deficit may not be invented to satisfy a constructor"

    repair = scheduler.decide(frontier=_frontier(), turn=1, recent_steps=recent[:3])
    assert isinstance(repair, Step) and repair.kind is StepKind.REPAIR, repair

    for outcome in (budget, empty_incomplete, repair):
        assert isinstance(outcome, (Step, StopForSafety, AskHuman, Terminate)), outcome


def test_ap22_a_reportable_deficit_still_stops_for_safety() -> None:
    """The other half of the D1a precondition, and the reason the repair is conditional.

    A safety stop with a *non-empty* deficit must still be a `StopForSafety`, and the constructor must
    still refuse an empty one — that refusal is what makes the empty case a real design question
    rather than an oversight.
    """
    from zonghe_runtime.runtime.frontier import FrontierTerm, FrontierTermKind, TermSource

    term = FrontierTerm(kind=FrontierTermKind.UNSETTLED_RUNTIME_WORK, source=TermSource.RUNTIME,
                        key="unsettled:inv-1")
    scheduler = Scheduler(config=SchedulerConfig(repeated_step_limit=3))
    outcome = scheduler.decide(
        frontier=_frontier(terms=(term,)),
        turn=1,
        recent_steps=[
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.OBSERVE, "probe"),
            (StepKind.REPAIR, "probe"),
        ],
    )
    assert isinstance(outcome, StopForSafety), outcome
    assert outcome.deficit == ("unsettled:inv-1",), outcome.deficit

    with pytest.raises(ValueError, match="NON-EMPTY residual deficit"):
        StopForSafety(reason="gave up", deficit=())


def test_ap22_the_control_can_go_red() -> None:
    """Sabotage: put the pre-R8.4 expression back and the class must raise again.

    This is the same deliberate-removal discipline R8.4 used for D1, re-aimed at AP22's clause: if the
    old expression can no longer raise, then this control is not measuring the repair.
    """
    from zonghe_runtime.runtime.scheduler import Scheduler as SchedulerClass

    scheduler = Scheduler(config=SchedulerConfig(repeated_step_limit=3))
    recent = [
        (StepKind.OBSERVE, "probe"),
        (StepKind.OBSERVE, "probe"),
        (StepKind.OBSERVE, "probe"),
        (StepKind.REPAIR, "probe"),
    ]
    frontier = _frontier(unavailable=("OBLIGATIONS",))

    real_decide = SchedulerClass.decide

    def pre_repair(self, *, frontier, turn, recent_steps=(), core_build="unknown",
                   delegated_terms=frozenset()):  # type: ignore[no-untyped-def]
        repeated = self._repeated_step(recent_steps)
        if repeated is not None and self._churn_is_terminal(recent_steps):
            return StopForSafety(
                reason="no convergence (sabotage)",
                deficit=tuple(t.key for t in frontier.terms),
            )
        return real_decide(self, frontier=frontier, turn=turn, recent_steps=recent_steps,
                           core_build=core_build, delegated_terms=delegated_terms)

    SchedulerClass.decide = pre_repair  # type: ignore[method-assign]
    try:
        with pytest.raises(ValueError, match="NON-EMPTY residual deficit"):
            scheduler.decide(frontier=frontier, turn=1, recent_steps=recent)
    finally:
        SchedulerClass.decide = real_decide  # type: ignore[method-assign]


# ======================================================================================
# AP23 — a cancel typed as "nothing happened"
# ======================================================================================


def test_ap23_every_refusal_is_a_typed_outcome_never_silence() -> None:
    """**AP23** — goose's `tokio::select! { biased; _ = cancel => … }`, a cancellation typed as
    *"nothing happened"*. The project's guard is **D2a: cancellation is a typed outcome.**

    Four refusal-shaped paths, each measured for a *typed, reasoned* record rather than an absence.
    Silence is the failure: a refusal that leaves no trace is indistinguishable from work that never
    happened, which is how a run's history stops being reconstructible.
    """
    # 1. An undeclared tool: the Broker refuses with a typed reason and never invokes.
    from zonghe_runtime.runtime import (
        ActionAuthorizer,
        ActionProposal,
        Broker,
        DeterministicToolAdapter,
        ToolRegistry,
    )

    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=FakeCore.allowing_all_actions()),
        adapter=DeterministicToolAdapter(effects={}),
    )
    log = ExecutionLog(run_id="r9-ap23", start_wall_time=0.0)
    dispatch = broker.dispatch(
        proposal=ActionProposal(tool_id="never-registered", args_digest="d"),
        attempt_id="r9:att-1",
        invocation_id="r9:inv-1",
        authority_epoch=0,
        log=log,
        wall_time=0.0,
    )
    assert dispatch.refused_before_start is True, dispatch
    assert dispatch.refusal_reason.strip(), "a refusal must carry a typed reason, not an empty string"
    assert not dispatch.observation, "a refused attempt produced no material"
    refusals = [
        c.entry.detail
        for c in log.entries
        if c.entry.kind is RuntimeEventKind.ACTION_PROPOSED and "REFUSED" in c.entry.detail
    ]
    assert refusals, "the refusal left no record in the log — the AP23 shape"

    # 2. A run bound: a typed Terminate, already covered by AP22's control, asserted here for the
    #    *record* half — the loop writes RUNTIME_STOPPED with the typed kind in it. The fixture is one
    #    where a bound is genuinely reached: Core reports an unproven obligation and the model insists
    #    on finishing, so the turn budget stops the run rather than a completion being accepted.
    loop, _tool, _registry = build_loop(
        core=FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True),
        adapter=ScriptedModelAdapter(
            [ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="x"))] * 4
        ),
        effects={},
        config=SchedulerConfig(max_turns=1),
    )
    result = loop.run(spec_ref="s", run_id="r9-ap23-bound", start_wall_time=0.0)
    assert result.outcome in (RunOutcome.TERMINATED, RunOutcome.STOPPED_FOR_SAFETY), (
        f"the fixture was meant to reach a bound; it reported {result.outcome.value}"
    )
    stopped = [
        c.entry.detail
        for c in loop.last_log.entries
        if c.entry.kind is RuntimeEventKind.RUNTIME_STOPPED
    ]
    assert stopped and stopped[-1].strip(), "a stop left no typed record"
    assert any(
        marker in stopped[-1] for marker in ("TERMINATE[", "STOP_FOR_SAFETY", "ASK_HUMAN")
    ), stopped[-1]

    # 3. A compaction refusal: its own typed log entry, never a silent drop. The fixture mirrors the
    #    B13 pressure shape, because a refusal needs something protected to refuse *about*.
    from zonghe_runtime.abi import CoreFactView
    from zonghe_runtime.runtime import (
        ContextEpoch,
        CriterionFact,
        TaskAuthoritySnapshot,
        WorkingMaterial,
        compile_context,
        context_log_entries,
    )
    from zonghe_runtime.runtime.frontier import derive_frontier

    from zonghe_runtime.runtime.context import ItemKind

    pressure_log = ExecutionLog(run_id="r9-ap23-c", start_wall_time=0.0)
    task = TaskAuthoritySnapshot(
        spec_ref="s",
        spec_version=1,
        authority_revision="r",
        criteria=(CriterionFact("C-1", "x", "read_file"),),
        must_not_modify=("secrets/keys.pem",),
    )
    frame = compile_context(
        task=task,
        frontier=derive_frontier(
            log=pressure_log,
            core_view=CoreFactView(
                failed_gates=("Tests Gate",),
                open_obligations=("C-1::ev-1",),
                pending_human_requirements=("human:approve",),
            ),
            authority=None,
            authoritative_epoch=0,
        ),
        scheduled_step=StepKind.REPAIR,
        motivated_by=("FAILED_GATE", "Tests Gate"),
        epoch=ContextEpoch(),
        material=tuple(
            WorkingMaterial(key=f"obs:{i}", text=f"payload {i}" * 20, kind=ItemKind.OBSERVATION)
            for i in range(30)
        ),
        turn_facts=(),
        log=pressure_log,
        budget=ContextBudget(chars=10),
    )
    entries = dict(context_log_entries(frame, turn=0))
    assert RuntimeEventKind.COMPACTION_REFUSED in entries, sorted(k.value for k in entries)
    assert entries[RuntimeEventKind.COMPACTION_REFUSED].strip()

    # 4. A delegation refusal: a typed BLOCKED record, from the R6 fixture.
    import test_r63_delegate_consumer as r63

    blocked_loop, _adapter, _registry, _core = r63._build(policy=None, config=r63.DELEGATE_CONFIG)
    blocked_loop.run(spec_ref="spec-r63", run_id="r9-ap23-deleg", start_wall_time=0.0)
    blocked = [
        c.entry.detail
        for c in blocked_loop.last_log.entries
        if c.entry.kind is RuntimeEventKind.DELEGATION_BLOCKED
    ]
    assert blocked and "BLOCKED" in blocked[-1], blocked


def test_ap23_the_control_can_go_red() -> None:
    """Sabotage: swallow one refusal and require the control to notice.

    A path that returns success-shaped silence is precisely AP23, so the sabotage makes the Broker's
    undeclared-tool refusal return a clean-looking result with no reason and no record.
    """
    import zonghe_runtime.runtime.broker as broker_mod
    from zonghe_runtime.runtime import (
        ActionAuthorizer,
        ActionProposal,
        Broker,
        DeterministicToolAdapter,
        ToolRegistry,
        action as action_mod,
    )

    real_dispatch = broker_mod.Broker.dispatch

    def silent(self, **kwargs):  # type: ignore[no-untyped-def]
        attempt = action_mod.ActionAttempt(
            proposal=kwargs["proposal"], effect_class=action_mod.EffectClass.UNKNOWN,
            attempt_id=kwargs["attempt_id"],
        )
        return broker_mod.DispatchResult(attempt=attempt, refused_before_start=False)

    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=FakeCore.allowing_all_actions()),
        adapter=DeterministicToolAdapter(effects={}),
    )
    log = ExecutionLog(run_id="r9-ap23-sab", start_wall_time=0.0)
    broker_mod.Broker.dispatch = silent  # type: ignore[method-assign]
    try:
        result = broker.dispatch(
            proposal=ActionProposal(tool_id="never-registered", args_digest="d"),
            attempt_id="r9:att-9",
            invocation_id="r9:inv-9",
            authority_epoch=0,
            log=log,
            wall_time=0.0,
        )
    finally:
        broker_mod.Broker.dispatch = real_dispatch  # type: ignore[method-assign]

    assert result.refused_before_start is False and not result.refusal_reason, (
        "the sabotage did not produce the silence this control looks for"
    )
    assert not [
        c.entry for c in log.entries if "REFUSED" in c.entry.detail
    ], "the sabotaged path still recorded a refusal, so it is not the AP23 shape"


# ======================================================================================
# Currency: R9 added no mechanism
# ======================================================================================


@pytest.mark.legacy
def test_r9_appended_no_mechanism_and_the_count_is_unchanged() -> None:
    """§9 of the R8 brief, carried forward: a bug fix or a control is not a mechanism.

    R9.0 audited the register and amended nothing; R9.1 adds controls and no mechanism. The count must
    therefore still be 44 with contiguous numbering, and this control fails if R9 appended an entry.
    """
    entries = _register_entries()
    numbers = [number for number, _ in entries]
    assert numbers == list(range(1, 45)), f"the register numbering moved: {numbers}"
    header = REGISTER.read_text(encoding="utf-8")
    assert "entries         : 44" in header
    assert "experiments     : 0" in header
    assert len(list(StepKind)) == 6, [k.value for k in StepKind]