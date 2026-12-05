"""R1.2 controls — the frontier is derived, non-writable, and honest about absence.

The owner's §8 ruling and §19 exit gate:
  - "Frontier is: DERIVED, NON-WRITABLE AS AUTHORITY"
  - exit gate includes "transcript deletion leaves Frontier authority-independent"

The tests below are grouped by the four obligations in `04-…` §1, plus the two properties the
owner singled out (no mutable store; never invent a Core fact).
"""

from __future__ import annotations

import dataclasses

import pytest

from zonghe_runtime.abi import AuthorityProjection, CoreFactView, RuntimeEventKind
from zonghe_runtime.runtime import (
    Actor,
    ExecutionLog,
    Frontier,
    FrontierTerm,
    FrontierTermKind,
    FrontierTermState,
    TermSource,
    Transition,
    classify_transition,
    derive_frontier,
    is_progress,
)


def _log(*events: tuple[RuntimeEventKind, str | None]) -> ExecutionLog:
    log = ExecutionLog(run_id="run-1", start_wall_time=0.0)
    for i, (kind, ref) in enumerate(events):
        log.append(
            actor=Actor.RUNTIME,
            kind=kind,
            authority_epoch=0,
            wall_time=float(i),
            core_event_id=ref,
        )
    return log


def _view(**kw: object) -> CoreFactView:
    return CoreFactView(**kw)  # type: ignore[arg-type]


# ======================================================================================
# Obligation 3 (and the owner's "no mutable store"): non-writable by type
# ======================================================================================


def test_frontier_has_no_mutators() -> None:
    f = derive_frontier(log=_log(), core_view=_view(), authority=None, authoritative_epoch=0)
    public = {n for n in dir(f) if not n.startswith("_")}
    for forbidden in ("add", "remove", "set", "update", "append", "clear", "patch", "put"):
        assert forbidden not in public, f"Frontier.{forbidden} would make it a store"


def test_frontier_and_terms_are_frozen() -> None:
    from dataclasses import FrozenInstanceError

    f = derive_frontier(
        log=_log(),
        core_view=_view(unproven_criteria=("c-1",)),
        authority=None,
        authoritative_epoch=0,
    )
    with pytest.raises(FrozenInstanceError):
        f.terms = ()  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        f.terms[0].state = FrontierTermState.UNRESOLVED  # type: ignore[misc]


def test_no_satisfied_state_exists() -> None:
    """The frontier cannot express 'this is proven'. That is what keeps it non-authoritative."""
    states = {s.value for s in FrontierTermState}
    for banned in ("SATISFIED", "PROVEN", "PASSED", "COMPLETE", "DONE"):
        assert banned not in states, f"FrontierTermState.{banned} would be a second verdict"


# ======================================================================================
# The owner's "do not invent Core facts" — enforced by the source table
# ======================================================================================


def test_core_sourced_kind_cannot_be_filled_from_the_runtime() -> None:
    with pytest.raises(ValueError, match="CORE-sourced term"):
        FrontierTerm(
            kind=FrontierTermKind.UNPROVEN_CRITERION,
            source=TermSource.RUNTIME,
            key="c-1",
        )


def test_runtime_local_kind_cannot_claim_a_core_source() -> None:
    with pytest.raises(ValueError, match="RUNTIME-sourced term"):
        FrontierTerm(
            kind=FrontierTermKind.UNSETTLED_RUNTIME_WORK,
            source=TermSource.CORE,
            key="x",
            authority_epoch=0,
        )


def test_core_term_must_carry_its_epoch() -> None:
    """An unattributed Core term is unverifiable, so it is refused."""
    with pytest.raises(ValueError, match="must carry the authority_epoch"):
        FrontierTerm(
            kind=FrontierTermKind.OPEN_OBLIGATION,
            source=TermSource.CORE,
            key="o-1",
        )


def test_runtime_term_must_not_claim_an_epoch() -> None:
    with pytest.raises(ValueError, match="must not claim an authority_epoch"):
        FrontierTerm(
            kind=FrontierTermKind.UNSETTLED_RUNTIME_WORK,
            source=TermSource.RUNTIME,
            key="x",
            authority_epoch=3,
        )


def test_the_runtime_cannot_invent_a_criterion_from_its_own_log() -> None:
    """A log full of work does not create a Core criterion.

    This is the test that would catch a plausible bug: the Runtime marking a criterion
    "proven" because it did a lot of work.
    """
    log = _log(
        (RuntimeEventKind.ACTION_PROPOSED, "crit-1:ev-1"),
        (RuntimeEventKind.FINISH_PROPOSED, "crit-1:ev-1"),
    )
    f = derive_frontier(log=log, core_view=_view(), authority=None, authoritative_epoch=0)
    assert f.by_kind(FrontierTermKind.UNPROVEN_CRITERION) == ()
    # The only terms are Runtime-local, and they do not name a criterion as proven.
    for t in f.terms:
        assert t.source is TermSource.RUNTIME


# ======================================================================================
# Obligation 1: recomputable
# ======================================================================================


def test_derivation_is_pure_and_repeatable() -> None:
    log = _log((RuntimeEventKind.ACTION_PROPOSED, "crit-1:ev-1"))
    view = _view(unproven_criteria=("crit-2",), open_obligations=("ob-1",))
    a = derive_frontier(log=log, core_view=view, authority=None, authoritative_epoch=0)
    b = derive_frontier(log=log, core_view=view, authority=None, authoritative_epoch=0)
    assert a == b


def test_derivation_order_is_deterministic() -> None:
    view = _view(unproven_criteria=("z", "a", "m"), open_obligations=("q", "b"))
    f = derive_frontier(log=_log(), core_view=view, authority=None, authoritative_epoch=0)
    keys = [t.identity for t in f.terms]
    assert keys == sorted(keys)


# ======================================================================================
# Unavailable ≠ empty (Core I12 / VACUOUS_PASS, applied to the frontier)
# ======================================================================================


def test_core_unavailable_produces_no_core_terms_and_records_it() -> None:
    """THE important behaviour: 'nothing owed' and 'we could not ask' must not look alike."""
    f = derive_frontier(log=_log(), core_view=None, authority=None, authoritative_epoch=0)
    assert f.by_kind(FrontierTermKind.UNPROVEN_CRITERION) == ()
    assert "OBLIGATIONS" in f.unavailable_projections
    assert f.is_complete_view is False


def test_an_available_but_empty_view_is_complete() -> None:
    f = derive_frontier(log=_log(), core_view=_view(), authority=None, authoritative_epoch=0)
    assert f.terms == ()
    assert f.is_complete_view is True


def test_unavailable_gate_is_a_deficit_not_a_pass() -> None:
    """Core I12: an unavailable gate counts as a deficit. It never becomes satisfied."""
    f = derive_frontier(
        log=_log(),
        core_view=_view(unavailable_gates=("gate-7",)),
        authority=None,
        authoritative_epoch=0,
    )
    gate = f.by_kind(FrontierTermKind.UNAVAILABLE_GATE)[0]
    assert gate.state is FrontierTermState.UNRESOLVED
    assert gate.state is not FrontierTermState.OPEN  # it is *unknown*, not merely pending


# ======================================================================================
# THE OWNER'S EXIT CONTROL — transcript deletion leaves the frontier authority-independent
# ======================================================================================


def test_transcript_deletion_leaves_frontier_authority_independent() -> None:
    """The owner's §19 exit gate, verbatim.

    Two derivations from the same Core view: one log has a transcript of model chatter, the
    other has none. Every Core-sourced term — and every authority binding — must be identical,
    because authority does not come from the transcript.
    """
    view = _view(unproven_criteria=("crit-1",), open_obligations=("ob-1",))
    authority = AuthorityProjection(authority_epoch=0, may_execute=True, may_delegate=False)

    log_with = _log(
        (RuntimeEventKind.MODEL_TURN, None),
        (RuntimeEventKind.MODEL_TURN, None),
        (RuntimeEventKind.SCHEDULER_CHOICE, None),
    )
    log_without = _log()  # transcript deleted entirely

    with_t = derive_frontier(log=log_with, core_view=view, authority=authority, authoritative_epoch=0)
    without_t = derive_frontier(log=log_without, core_view=view, authority=authority, authoritative_epoch=0)

    core_kinds = {
        FrontierTermKind.UNPROVEN_CRITERION,
        FrontierTermKind.OPEN_OBLIGATION,
        FrontierTermKind.INADMISSIBLE_EVIDENCE,
        FrontierTermKind.UNAVAILABLE_GATE,
        FrontierTermKind.PENDING_HUMAN_REQUIREMENT,
    }
    assert with_t.by_kind(FrontierTermKind.UNPROVEN_CRITERION) == without_t.by_kind(
        FrontierTermKind.UNPROVEN_CRITERION
    )
    for k in core_kinds:
        assert with_t.by_kind(k) == without_t.by_kind(k), f"{k.value} depended on the transcript"
    assert with_t.derived_under_authority_epoch == without_t.derived_under_authority_epoch


def test_authority_epoch_comes_from_core_not_the_log() -> None:
    """A log written under epoch 0 cannot bind the frontier to epoch 0 if Core says 9."""
    log = _log((RuntimeEventKind.MODEL_TURN, None))  # epoch 0 in the log
    f = derive_frontier(
        log=log,
        core_view=_view(unproven_criteria=("c",)),
        authority=AuthorityProjection(authority_epoch=9, may_execute=True, may_delegate=False),
        authoritative_epoch=9,  # Core's word
    )
    assert f.derived_under_authority_epoch == 9
    assert f.by_kind(FrontierTermKind.UNPROVEN_CRITERION)[0].authority_epoch == 9


# ======================================================================================
# The progress relation (§26.1) — relational, never numeric
# ======================================================================================


def _frontier(*terms: FrontierTerm) -> Frontier:
    return Frontier(run_id="run-1", terms=terms, derived_under_authority_epoch=0)


def _core_term(kind: FrontierTermKind, key: str, state: FrontierTermState = FrontierTermState.OPEN) -> FrontierTerm:
    return FrontierTerm(kind=kind, source=TermSource.CORE, key=key, state=state, authority_epoch=0)


def test_discovering_a_deficit_is_progress() -> None:
    prev = _frontier(_core_term(FrontierTermKind.UNPROVEN_CRITERION, "c-1"))
    nxt = _frontier(
        _core_term(FrontierTermKind.UNPROVEN_CRITERION, "c-1"),
        _core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-9"),
    )
    t = classify_transition(prev, nxt)
    assert t is Transition.DISCOVERED
    assert is_progress(t)


def test_a_growing_frontier_is_not_a_failing_run() -> None:
    """The withdrawn claim, tested: more deficits can be progress."""
    prev = _frontier()
    nxt = _frontier(_core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"))
    assert is_progress(classify_transition(prev, nxt))


def test_resolution_when_core_stops_reporting() -> None:
    prev = _frontier(_core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"))
    nxt = _frontier()
    assert classify_transition(prev, nxt) is Transition.RESOLVED


def test_reclassification_is_progress_and_not_resolution() -> None:
    prev = _frontier(_core_term(FrontierTermKind.UNAVAILABLE_GATE, "g", FrontierTermState.OPEN))
    nxt = _frontier(_core_term(FrontierTermKind.UNAVAILABLE_GATE, "g", FrontierTermState.UNRESOLVED))
    t = classify_transition(prev, nxt)
    assert t is Transition.RECLASSIFIED
    assert is_progress(t)


def test_churn_is_the_only_non_progress() -> None:
    same = _frontier(_core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"))
    other = _frontier(_core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"))
    t = classify_transition(same, other)
    assert t is Transition.CHURN
    assert not is_progress(t)


def test_a_duplicate_discovery_is_churn_not_progress() -> None:
    prev = _frontier(_core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"))
    nxt = _frontier(
        _core_term(FrontierTermKind.OPEN_OBLIGATION, "ob-1"),
        _core_term(FrontierTermKind.UNPROVEN_CRITERION, "c-1"),
    )
    t = classify_transition(prev, nxt, duplicated_keys=frozenset({("UNPROVEN_CRITERION", "c-1")}))
    assert t is Transition.CHURN


def test_no_numeric_progress_api_exists() -> None:
    """There is no scalar and no percentage. Asserted on the module surface."""
    import zonghe_runtime.runtime.frontier as fm

    for name in dir(fm):
        low = name.lower()
        for banned in ("score", "percentage", "deficit_count", "progress_pct", "monotonic"):
            assert banned not in low, f"{name} looks like a scalar progress measure"
