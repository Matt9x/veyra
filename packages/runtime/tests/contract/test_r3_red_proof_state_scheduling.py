"""R3.1 — RED: the Runtime cannot be driven by Core's proof state.

**These controls are written RED and are expected to FAIL on this commit.**

§23 of the R3 brief:

    Before implementation, construct fixture scenarios where Core says
    (A) gate failed, (B) required verification unavailable,
    (C) evidence inadmissible/stale, (D) human verification required;
    prove the current Runtime either cannot represent the state or does not
    change scheduling because of it. Preserve these RED readings in Git.

§45 requires the RED commit to precede the GREEN implementation, and §44 requires the control to
demonstrate that it reaches the mechanism. So each control below asserts the **desired** R3 behaviour
and fails for a *specific, named, measured* reason rather than with a generic assertion error. The
docstring on each one states the exact reason it is red and how that was measured — the failure message
is the RED reading.

Why this file is not sabotage-based: a RED control here has nothing to sabotage. The mechanism has
never existed, so the "absence proof" is that the scenario runs to completion and the Runtime makes the
WRONG scheduling decision. That is a stronger reading than an ImportError, and §44's warning about
"red for the wrong reason" is exactly what it avoids.

The fixture models Core's *real* projection shape (measured in
`docs/r3/R3-PROJECTION-GAP-MEASUREMENT.md` §1.1): `CoreFactView` already declares
`unavailable_gates`, `inadmissible_evidence_ids` and `pending_human_requirements`, and
`FakeCore.view(OBLIGATIONS)` does **not** return them. A fixture that returns them is modelling an
EXISTING Core-owned fact through an EXISTING signed ABI field, so no ABI proposal is needed to
write these tests; the production *reader* is what is missing.
"""

from __future__ import annotations

import fakecore
import pytest
from fakecore import FakeCore

from zonghe_runtime.runtime import (
    Frontier,
    FrontierTermKind,
    SchedulerConfig,
    StepKind,
    TermSource,
)
from zonghe_runtime.runtime.frontier import KIND_SOURCE, derive_frontier
from zonghe_runtime.runtime.scheduler import Scheduler
from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime import ExecutionLog


# ======================================================================================
# The measurement, stated once so every control below cites the same fact.
# ======================================================================================

#: §1.2 of the projection-gap measurement. `loop.py:562` is the ONLY production
#: construction site of `CoreFactView`, and it passes these three keywords and no others.
#: The three keywords NOT in this frozenset are the R3 gap.
POPULATED_BY_PRODUCTION = frozenset(
    {"open_obligations", "unproven_criteria", "admissible_evidence_ids"}
)

#: The three `CoreFactView` fields whose frontier kinds are therefore unreachable.
UNPOPULATED_BY_PRODUCTION = frozenset(
    {"unavailable_gates", "inadmissible_evidence_ids", "pending_human_requirements"}
)


def _fresh_log(run_id: str = "r3-red") -> ExecutionLog:
    return ExecutionLog(run_id=run_id, start_wall_time=0.0)


def _scheduler() -> Scheduler:
    return Scheduler(config=SchedulerConfig())


def _loop_with(core: FakeCore):
    """A production `RuntimeLoop` over a fake core, built the same way the suite's builder does.

    Kept local rather than importing `conftest.build_loop` because the RED controls need to call
    the *production* `_read_frontier` directly, and `build_loop` returns a loop only after wiring a
    Broker. The wiring here is the minimum a loop needs to be constructed: adapter, registry,
    broker. No dispatch happens in these controls.
    """
    from zonghe_runtime.runtime import (
        ActionAuthorizer,
        Broker,
        DeterministicToolAdapter,
        ToolRegistry,
    )
    from zonghe_runtime.runtime.loop import RuntimeLoop

    registry = ToolRegistry(())
    broker = Broker(
        registry=registry,
        authorizer=ActionAuthorizer(core=core),
        adapter=DeterministicToolAdapter(effects={}),
    )
    return RuntimeLoop(core=core, adapter=DeterministicToolAdapter(effects={}), broker=broker)


# ======================================================================================
# 0. The premise itself, as a control. If this goes GREEN the gap is closed.
# ======================================================================================


def test_green_production_reads_every_core_projection_field():
    """GREEN (was RED): the production reader now asks Core for every family the ABI declares.

    Written RED at commit `2e8a4b6`, where it proved the gap: `CoreFactView(` appeared once
    (`loop.py:562`) and passed three of six fields, leaving scheduler rules 3 / 5a / 5b as
    unreachable branches. It is inverted here rather than deleted, because the hazard it guards
    against is not "the field is missing" but "someone adds a field to `CoreFactView` and never
    wires the reader" — which is exactly how the R3 gap was created.

    It now asserts the property the gap violated: **every** Core-owned family the ABI declares is
    read by the production construction site.
    """
    import ast
    import pathlib

    src_root = pathlib.Path(__file__).resolve().parents[2] / "src"
    assert src_root.is_dir(), f"expected production sources at {src_root}"

    construction_kwargs: list[set[str]] = []
    for path in sorted(src_root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name != "CoreFactView":
                continue
            construction_kwargs.append({kw.arg for kw in node.keywords if kw.arg})

    assert construction_kwargs, "no production CoreFactView construction found — premise changed"

    populated: set[str] = set()
    for kwargs in construction_kwargs:
        populated |= kwargs

    # Every Core-owned family must be read. `admissibility_source` is excluded: it is a fixed
    # Literal["CORE"] with a default, not something Core reports per-run.
    core_reported = {
        name
        for name, field in CoreFactView.model_fields.items()
        if name != "admissibility_source"
    }
    never_read = core_reported - populated
    assert not never_read, (
        f"the production reader never asks Core for {sorted(never_read)}. These are declared "
        "Core-owned families whose scheduler rules are therefore dead branches (AP24's mirror: "
        "a consumer with no signal)."
    )


# ======================================================================================
# (B) REQUIRED VERIFICATION UNAVAILABLE — §28: UNAVAILABLE != PASS
# ======================================================================================


def test_green_baseline_the_scheduler_already_honours_an_unavailable_gate():
    """GREEN BASELINE (B): the *scheduler* half of §28 is already correct. Not a RED control.

    This control passes at the RED commit, and that is the point: it records that
    `derive_frontier` relays an unavailable gate **and** the Scheduler answers `OBSERVE` rather
    than treating the unreadable gate as passed. R3 therefore has nothing to build here.

    Why it is written down rather than deleted: if the fix in R3.2 accidentally regressed the
    scheduler's treatment of an unreadable gate, this is the control that would go red. It is a
    **regression guard on a behaviour R3 must preserve**, and its name says GREEN so that no
    reader mistakes it for evidence the R3 defect exists.

    The corresponding RED control is the next one, which measures the *production reader*.
    """
    log = _fresh_log()
    core_view = CoreFactView(
        unproven_criteria=(),
        open_obligations=(),
        unavailable_gates=("Typecheck Gate",),
    )

    frontier = derive_frontier(
        log=log,
        core_view=core_view,
        authority=None,
        authoritative_epoch=0,
    )

    unavailable = frontier.by_kind(FrontierTermKind.UNAVAILABLE_GATE)
    assert len(unavailable) == 1, "derive_frontier failed to relay an unavailable gate"
    assert unavailable[0].source is TermSource.CORE
    assert unavailable[0].state.value == "UNRESOLVED", (
        "an unavailable gate must be UNRESOLVED, never satisfied (§28)"
    )

    step = _scheduler().decide(frontier=frontier, turn=0, recent_steps=())
    assert step.kind is StepKind.OBSERVE, (
        f"REGRESSION: Core reported a required gate UNAVAILABLE and the Scheduler chose "
        f"{step.kind.value!r}. §28 requires OBSERVE — 'unavailable is a deficit, never a pass'."
    )


def test_red_the_loop_never_asks_core_for_an_unavailable_gate():
    """RED (B'): the production reader — `_read_frontier` cannot see an unavailable gate.

    This is the control that names the fix site. It calls the production method
    `RuntimeLoop._read_frontier` on a `FakeCore` that reports an unavailable gate, and asserts the
    derived frontier carries the term.

    Measured reason it is red: `_read_frontier` (`loop.py:562-566`) constructs `CoreFactView` from
    **three** projection keys and never reads `unavailable_gates`, so no matter what Core reports,
    the term cannot reach the frontier. The scheduler rule is fine (see the GREEN baseline above);
    the information never arrives.

    Desired R3 behaviour: `_read_frontier` reads every `CoreFactView` field Core supplies.
    """
    from zonghe_runtime.runtime.loop import RuntimeLoop  # noqa: F401 — documents the fix site

    core = FakeCore.with_unavailable_gate("Typecheck Gate")

    loop = _loop_with(core)
    frontier, _view, _unavailable = loop._read_frontier(
        log=_fresh_log(), epoch=core.state.authority_epoch
    )

    terms = frontier.by_kind(FrontierTermKind.UNAVAILABLE_GATE)
    assert len(terms) == 1, (
        "RED: Core reported a required gate UNAVAILABLE and `_read_frontier` produced no "
        "UNAVAILABLE_GATE term. The projection field exists ('unavailable_gates') and "
        "`derive_frontier` reads it; the production reader never fills it, so §28's rule is a "
        "dead branch. Frontier: " + frontier.describe()
    )


# ======================================================================================
# (C) INADMISSIBLE / STALE EVIDENCE — §29: tool success != criterion proven
# ======================================================================================


def test_green_baseline_the_scheduler_already_repairs_on_inadmissible_evidence():
    """GREEN BASELINE (C): the *scheduler* half of §29 is already correct. Not a RED control.

    Passes at the RED commit. Records that when an `INADMISSIBLE_EVIDENCE` term is present, the
    Scheduler chooses `REPAIR` rather than re-asserting or finishing. R3 has nothing to build
    here; this is the regression guard that the fix in R3.2 must not break.

    The corresponding RED control is `test_red_evidence_inadmissible_in_core_leaves_no_deficit`,
    which measures the production reader.
    """
    log = _fresh_log()
    core_view = CoreFactView(
        unproven_criteria=("C-1",),
        open_obligations=(),
        inadmissible_evidence_ids=("ev-stale-1",),
    )

    frontier = derive_frontier(
        log=log,
        core_view=core_view,
        authority=None,
        authoritative_epoch=0,
    )

    inadmissible = frontier.by_kind(FrontierTermKind.INADMISSIBLE_EVIDENCE)
    assert len(inadmissible) == 1, "derive_frontier failed to relay inadmissible evidence"
    assert inadmissible[0].source is TermSource.CORE

    step = _scheduler().decide(frontier=frontier, turn=0, recent_steps=())
    assert step.kind is StepKind.REPAIR, (
        f"REGRESSION: Core refused evidence as inadmissible and the Scheduler chose "
        f"{step.kind.value!r}. §29 requires REPAIR — a successful tool call whose evidence was "
        "refused must leave a deficit and must not read as proof."
    )


def test_red_evidence_inadmissible_in_core_leaves_no_deficit():
    """RED (C'): the production reader — `_read_frontier` cannot see refused evidence.

    Measured reason it is red: `_read_frontier` builds `CoreFactView` from three projection keys
    and never reads `inadmissible_evidence_ids`, so Core can refuse every piece of evidence the
    Runtime offers and the frontier will still be empty. Combined with the composite control at the
    end of this file, that is the path by which a model's insistence reaches `PROPOSE_FINISH`.

    Desired R3 behaviour: refused evidence reaches the frontier as a deficit, so §29 holds against
    the production path and not merely against a hand-built view.
    """
    core = FakeCore.with_inadmissible_evidence("ev-stale-1")

    loop = _loop_with(core)
    frontier, _view, _unavailable = loop._read_frontier(
        log=_fresh_log(), epoch=core.state.authority_epoch
    )

    terms = frontier.by_kind(FrontierTermKind.INADMISSIBLE_EVIDENCE)
    assert len(terms) == 1, (
        "RED: Core reported evidence as INADMISSIBLE and `_read_frontier` produced no "
        "INADMISSIBLE_EVIDENCE term. §29 requires that refused evidence leave a deficit — and "
        "'tool succeeded' must not be readable as 'criterion proven'. Frontier: "
        + frontier.describe()
    )


# ======================================================================================
# (D) HUMAN VERIFICATION REQUIRED — §13: PENDING_HUMAN_REQUIREMENT -> ASK_HUMAN
# ======================================================================================


def test_red_pending_human_requirement_does_not_reach_the_scheduler():
    """RED (D): the production reader — a required human decision never reaches the Scheduler.

    Desired R3 behaviour: `PENDING_HUMAN_REQUIREMENT` reaches the frontier and the Scheduler's
    rule 3 (its highest non-bound priority) returns `ASK_HUMAN`.

    Measured reason it is red: `pending_human_requirements` is declared on `CoreFactView` and
    consumed by the scheduler (`scheduler.py:251`), and `derive_frontier` fills the kind
    (`frontier.py:266`) — but `loop.py:562-566` never passes the field, so production never
    constructs the term. This control goes through the *production* reader, which is the half
    the GREEN baseline next to it cannot cover.
    """
    core = FakeCore.requiring_human("human:approve-criterion-change")

    loop = _loop_with(core)
    frontier, _view, _unavailable = loop._read_frontier(
        log=_fresh_log(), epoch=core.state.authority_epoch
    )

    humans = frontier.by_kind(FrontierTermKind.PENDING_HUMAN_REQUIREMENT)
    assert len(humans) == 1, (
        "RED: Core requires a human decision and `_read_frontier` produced no "
        "PENDING_HUMAN_REQUIREMENT term. §13 requires PENDING_HUMAN_REQUIREMENT -> ASK_HUMAN, "
        "and rule 3 is the Scheduler's highest non-bound priority — but it is unreachable "
        "because the projection field is never read. Frontier: " + frontier.describe()
    )


# ======================================================================================
# (A) FAILED GATE — §27: only Core clears it; tool success does not
# ======================================================================================


def test_green_a_failed_gate_drives_repair_and_is_not_conflated_with_refused_evidence():
    """GREEN (was RED 'failed gate has no frontier representation'): a failed gate drives REPAIR.

    The RED reading it replaces proved two things by measurement:
      1. `CoreFactView` had no carrier for a failed gate, and
      2. no existing field reached `REPAIR` — an unproven criterion drove `EXECUTE`, and the only
         other route to `REPAIR` was `INADMISSIBLE_EVIDENCE`.

    That second point is why the proposal was made at all, and it is what this control now pins:
    a failed gate must reach `REPAIR` **as a failed gate**, not by masquerading as refused
    evidence. The two assertions below therefore check the step kind *and* that the motivating
    term is the failed gate rather than an inadmissible-evidence term.

    §27: the Runtime does not invent the repair; the Scheduler chooses REPAIR and only Core
    clears the gate.
    """
    log = _fresh_log()
    core_view = CoreFactView(
        unproven_criteria=("C-1",),
        failed_gates=("Tests Gate",),
    )

    frontier = derive_frontier(
        log=log,
        core_view=core_view,
        authority=None,
        authoritative_epoch=0,
    )

    failed = frontier.by_kind(FrontierTermKind.FAILED_GATE)
    assert len(failed) == 1, "a failed gate must be representable in the frontier"
    assert failed[0].source is TermSource.CORE

    step = _scheduler().decide(frontier=frontier, turn=0, recent_steps=())
    assert step.kind is StepKind.REPAIR, (
        f"a failed gate drove {step.kind.value!r}; §34 requires REPAIR"
    )
    # Not conflated: the motivation names the failed gate, not an evidence-refusal term.
    assert step.motivated_by == failed[0].identity, (
        f"the REPAIR was motivated by {step.motivated_by!r} rather than the failed gate "
        f"{failed[0].identity!r} — §27 and §29 must stay distinct"
    )


def test_green_the_failed_gate_carrier_exists_and_remains_core_sourced():
    """GREEN (was RED 'a failed gate cannot be expressed in the signed ABI'): the carrier exists.

    Its RED reading was the absence proof: `CoreFactView` carried `unavailable_gates` but no
    carrier for a gate that FAILED, even though Core owns the fact
    (`GateCoverage.gates_failed` / `blocking_checks` / verdict `REPAIR_REQUIRED`).

    The carrier was added under §11 step 3 as a **declared** proposal
    (`docs/r3/R3-ABI-PROPOSAL-FAILED-GATE.md`). This control is the regression guard: it fails
    if the field is ever removed, and — the part that matters more — if the term is ever
    re-sourced to the Runtime, which would let the Runtime invent a failed gate from its own log
    and violate §10 in the exact way `KIND_SOURCE` exists to prevent.
    """
    fields = CoreFactView.model_fields
    assert "failed_gates" in fields, (
        "the failed-gate carrier was removed; §34's B3 loop depends on it"
    )
    # A failed gate must stay distinguishable from an unavailable one — Core's own distinction.
    assert "unavailable_gates" in fields

    assert KIND_SOURCE[FrontierTermKind.FAILED_GATE] is TermSource.CORE, (
        "FAILED_GATE must be Core-sourced; a Runtime-sourced failed gate would let the Runtime "
        "declare a gate failed from its own log (§10, §12)"
    )


def test_green_core_deficit_prevents_propose_finish_through_the_loop():
    """GREEN (was RED 'core deficit does not prevent propose finish'): the R3 thesis, satisfied.

    The RED reading was the defect in one line: with an empty frontier and a complete view, the
    Scheduler chose `PROPOSE_FINISH` while Core held blocking proof-state debt the Runtime had
    never asked about. §26 requires the opposite, as a *scheduling rule* rather than a verdict.

    It now runs the **production** reader (`_read_frontier`) against a Core that reports blocking
    debt, and asserts the Scheduler no longer proposes finish — without the loop ever consulting
    Core's finish authority. The completion boundary is untouched: this is scheduling, not a
    verdict (§26).
    """
    core = FakeCore.with_failed_gate("Tests Gate")
    loop = _loop_with(core)
    frontier, _view, _unavailable = loop._read_frontier(
        log=_fresh_log(), epoch=core.state.authority_epoch
    )

    assert frontier.terms, (
        "Core reported blocking debt and the frontier is still empty — the production reader "
        "did not relay it"
    )

    step = _scheduler().decide(frontier=frontier, turn=0, recent_steps=())
    assert step.kind is not StepKind.PROPOSE_FINISH, (
        "§26: the Scheduler chose PROPOSE_FINISH while a Core-origin blocking deficit is "
        "visible. It must not, even if the model repeatedly emits finish."
    )
    assert step.kind is StepKind.REPAIR, (
        f"a Core-origin blocking deficit drove {step.kind.value!r}; §34 requires REPAIR"
    )
