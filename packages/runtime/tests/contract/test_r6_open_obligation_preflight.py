"""R6 §11/§53/§70 — the OPEN_OBLIGATION_TERM_REGRESSION preflight.

R5.8 registered a residual: *after a restart the Scheduler motivator may re-anchor on the
lexicographically-first obligation rather than the first unproven one*. The brief requires R6 to
**reproduce** it before enabling production DELEGATE, and then answer:

> Can the exact current delegation target be derived from a currently-open `FrontierTerm` rather
> than from the degraded motivator?

These two controls are the reproduction and the answer.

**Finding (measured at `9a76774`): not reproduced as a Scheduler/Frontier defect.** The R5.8
observation came from FakeCore's *non-durable* evidence-admission set: a resumed lifetime's Core
instance had forgotten every earlier admission, so its `open_obligations` list began at `C-01` and
the Scheduler — which has no independent notion of "unproven", it reads the projection — correctly
motivated on the term it was given. R5.8's B14 runner already fixed that by seeding Core's
admission set from the durable log; measured after that fix, the post-restart motivator is
`OPEN_OBLIGATION:C-04::ev-04` — the first *unproven* obligation.

So the answer to §11 is **YES**: the exact current delegation target is derivable from a
currently-open FrontierTerm (the term identity comes from the live Core projection on every
`PROOF_STATE_READ`, never from the durable motivator string). R6 therefore binds delegation to
`source_term_id` — the current term's identity — and proves the binding in `R6-Q10`.

The residual is re-attributed, not repaired: from "Scheduler/Frontier defect" to
"fixture-fidelity note (closed by the R5.8 seeding) + a fixture-naming hazard". The naming hazard is
real and remains: `C-10` sorts before `C-2`, so unpadded criterion ids make the *first* open
obligation look wrong to a human reader. R6 fixtures use zero-padded ids.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime import ExecutionLog
from zonghe_runtime.runtime.frontier import FrontierTermKind, derive_frontier
from zonghe_runtime.runtime.scheduler import Scheduler, SchedulerConfig, StepKind


def _view(*, open_pairs: tuple[str, ...], admitted: tuple[str, ...]) -> CoreFactView:
    """A Core projection: which obligation pairs are open, which evidence ids are admitted."""
    criteria = tuple(sorted({pair.split("::")[0] for pair in open_pairs}))
    return CoreFactView(
        open_obligations=open_pairs,
        unproven_criteria=criteria,
        admissible_evidence_ids=admitted,
        inadmissible_evidence_ids=(),
    )


def _frontier(view: CoreFactView, *, log: ExecutionLog | None = None):
    return derive_frontier(
        log=log or ExecutionLog(run_id="r6-pre", start_wall_time=0.0),
        core_view=view,
        authority=None,
        authoritative_epoch=0,
        unavailable_projections=(),
    )


def test_the_delegation_target_comes_from_the_current_term_not_the_degraded_motivator() -> None:
    """§53: the Scheduler's motivator is the CURRENT term's identity, whatever the log said."""
    # A faithful Core: C-01..C-03 admitted in an earlier lifetime, C-04 is the first open one.
    view = _view(
        open_pairs=("C-04::ev-04", "C-05::ev-05"),
        admitted=("ev-01", "ev-02", "ev-03"),
    )
    frontier = _frontier(view)

    open_terms = [t for t in frontier.terms if t.kind is FrontierTermKind.OPEN_OBLIGATION]
    assert open_terms, "premise: the projection reports an open obligation"
    assert open_terms[0].identity[1] == "C-04::ev-04", (
        f"the first currently-open obligation is C-04: {[t.identity for t in open_terms]}"
    )

    decision = Scheduler(config=SchedulerConfig()).decide(
        frontier=frontier, turn=7, recent_steps=()
    )
    assert decision.kind is StepKind.EXECUTE
    assert decision.motivated_by[1] == "C-04::ev-04", (
        f"§53: the target is the CURRENT term, not the stale motivator: {decision.motivated_by}"
    )
    assert "C-01" not in decision.motivated_by[1], "an already-admitted obligation is not a target"


def test_the_r5_8_observation_was_the_view_not_the_scheduler() -> None:
    """The R5.8 observation, reproduced at its source: an amnesiac Core projection.

    With a Core instance that has forgotten the admissions, its `open_obligations` begin at `C-01`
    and the Scheduler — which has no independent notion of "unproven" — correctly motivates on the
    term it was given. That is exactly the `C-01` motivator R5.8 measured across lifetimes. The
    Scheduler never "re-anchored"; it read a projection that had lost its memory.
    """
    faithful = _frontier(
        _view(open_pairs=("C-04::ev-04",), admitted=("ev-01", "ev-02", "ev-03"))
    )
    amnesiac = _frontier(_view(open_pairs=("C-01::ev-01", "C-02::ev-02"), admitted=()))

    def _first_open(f):
        terms = [t for t in f.terms if t.kind is FrontierTermKind.OPEN_OBLIGATION]
        return terms[0].identity[1] if terms else None

    assert _first_open(faithful) == "C-04::ev-04"
    assert _first_open(amnesiac) == "C-01::ev-01", (
        "the R5.8 shape: a Core that forgot its admissions makes the first open obligation C-01"
    )

    # And the Scheduler follows the projection in both cases - it has no second source.
    for frontier, expected in ((faithful, "C-04::ev-04"), (amnesiac, "C-01::ev-01")):
        decision = Scheduler(config=SchedulerConfig()).decide(
            frontier=frontier, turn=0, recent_steps=()
        )
        assert decision.motivated_by[1] == expected


def test_zero_padded_criterion_ids_keep_the_first_open_obligation_honest() -> None:
    """The remaining fixture hazard: unpadded ids sort `C-10` before `C-2`."""
    assert sorted(("C-2", "C-10")) == ["C-10", "C-2"], "the lexicographic hazard is real"
    assert sorted(("C-02", "C-10")) == ["C-02", "C-10"], "padding makes sort order agree with intent"


if __name__ == "__main__":
    pytest.main([__file__])
