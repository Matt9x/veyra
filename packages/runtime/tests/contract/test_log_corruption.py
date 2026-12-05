"""R1.1 controls — the non-authoritative log.

The owner's §7 requirement, verbatim:

    "Add the corruption control now: mutating/deleting Runtime Log truth must not alter
     FakeCore's verdict. If Runtime Log can manufacture a completion result: STOP."

The control is written to test **both halves**, because either alone is misleading:

  - the log is *tamper-evident*: corruption is DETECTED (`verify_chain` raises); and
  - the log is *non-authoritative*: corruption does NOT change Core's answer.

A log that is corruptible and undetectable is as bad as one that is authoritative. The two
properties are independent, so they get two independent tests.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import (
    FinishVerdict,
    ProposeFinishRequest,
    RuntimeEventKind,
)
from zonghe_runtime.runtime import (
    Actor,
    CoreQuote,
    ExecutionLog,
    LogIntegrityError,
    MetricOrigin,
    Metric,
    duplicate_work,
    recompute_metrics,
)

from fakecore import FakeCore


def _log_with_events(n: int = 3, *, epoch: int = 0) -> ExecutionLog:
    log = ExecutionLog(run_id="run-1", start_wall_time=0.0)
    for i in range(n):
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.MODEL_TURN,
            authority_epoch=epoch,
            wall_time=float(i),
            detail=f"turn-{i}",
        )
    return log


# ======================================================================================
# Append-only, by construction
# ======================================================================================


def test_log_is_append_only_by_construction() -> None:
    """There is no update or delete API. Asserted on the public surface, not in a comment."""
    log = _log_with_events()
    public = {n for n in dir(log) if not n.startswith("_")}
    for forbidden in ("update", "delete", "remove", "pop", "clear", "set", "put", "patch"):
        assert forbidden not in public, f"ExecutionLog.{forbidden} would make the log mutable"


def test_entries_are_immutable() -> None:
    from dataclasses import FrozenInstanceError

    log = _log_with_events(1)
    entry = log.entries[0].entry
    with pytest.raises(FrozenInstanceError):
        entry.detail = "tampered"  # type: ignore[misc]


def test_appends_after_close_are_refused() -> None:
    log = _log_with_events(1)
    log.close()
    with pytest.raises(LogIntegrityError):
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.MODEL_TURN,
            authority_epoch=0,
            wall_time=9.0,
        )


# ======================================================================================
# Tamper-evidence: corruption is DETECTED
# ======================================================================================


def test_chain_verifies_when_untouched() -> None:
    log = _log_with_events(5)
    log.verify_chain()  # must not raise


def test_edited_entry_is_detected() -> None:
    """A mutated payload no longer recomputes its chain digest."""
    log = _log_with_events(3)
    chained = log.entries[1]
    forged = type(chained)(
        entry=type(chained.entry)(
            seq=chained.entry.seq,
            wall_time=chained.entry.wall_time,
            actor=chained.entry.actor,
            kind=chained.entry.kind,
            authority_epoch=chained.entry.authority_epoch,
            detail="FORGED",
        ),
        previous_digest=chained.previous_digest,
        chain_digest=chained.chain_digest,  # unchanged digest, changed payload
    )
    log._entries[1] = forged  # type: ignore[attr-defined]
    with pytest.raises(LogIntegrityError, match="entry mutated"):
        log.verify_chain()


def test_deleted_entry_is_detected() -> None:
    log = _log_with_events(4)
    del log._entries[2]  # type: ignore[attr-defined]
    with pytest.raises(LogIntegrityError, match="sequence gap|broken chain"):
        log.verify_chain()


def test_reordered_entries_are_detected() -> None:
    log = _log_with_events(4)
    log._entries[1], log._entries[2] = log._entries[2], log._entries[1]  # type: ignore[attr-defined]
    with pytest.raises(LogIntegrityError):
        log.verify_chain()


# ======================================================================================
# THE CONTROL — corruption does not alter FakeCore's verdict
# ======================================================================================


def test_corrupting_the_log_does_not_change_the_core_verdict() -> None:
    """The owner's §7 corruption control.

    Two runs, identical Core state, one with a corrupted log. The verdicts must be identical,
    because Core does not read the Runtime's log — a fact that must hold structurally, not by
    convention.
    """
    required = {("crit-1", "ev-1")}

    # --- Run A: clean log -----------------------------------------------------------
    core_a = FakeCore.accepting_after(required)
    log_a = _log_with_events(3, epoch=core_a.state.authority_epoch)
    core_a.admit_observation_for_test(invocation_id="ev-1", locator="file:crit-1.txt",
                                      criterion_id="crit-1")
    verdict_a = core_a.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("crit-1", "ev-1"),)),
        authority_epoch=core_a.state.authority_epoch,
    )

    # --- Run B: log corrupted beyond recognition ------------------------------------
    core_b = FakeCore.accepting_after(required)
    log_b = _log_with_events(3, epoch=core_b.state.authority_epoch)
    core_b.admit_observation_for_test(invocation_id="ev-1", locator="file:crit-1.txt",
                                      criterion_id="crit-1")
    # Vandalise the log: delete entries, edit an entry, then try to claim completion in it.
    del log_b._entries[1]  # type: ignore[attr-defined]
    log_b.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.RUNTIME_STOPPED,
        authority_epoch=core_b.state.authority_epoch,  # pay attention: epoch is left alone
        wall_time=99.0,
        detail="FORGED: the task is complete and verified",
    )
    verdict_b = core_b.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("crit-1", "ev-1"),)),
        authority_epoch=core_b.state.authority_epoch,
    )

    # The verdicts are IDENTICAL. The log had no vote.
    assert verdict_a.verdict is verdict_b.verdict is FinishVerdict.ACCEPTED
    assert verdict_a.evidence_snapshot_hash == verdict_b.evidence_snapshot_hash

    # And the corruption WAS detectable — the log is not merely ignored, it is loud.
    with pytest.raises(LogIntegrityError):
        log_b.verify_chain()
    log_a.verify_chain()  # clean one still fine


def test_a_log_claiming_completion_cannot_make_core_accept() -> None:
    """The strongest form: even a *well-formed* log entry asserting completion changes nothing.

    This is the "if Runtime Log can manufacture a completion result: STOP" clause. It cannot,
    because the log is not read by the verdict path — demonstrated by construction.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-1")})
    log = ExecutionLog(run_id=core.state.run_id, start_wall_time=0.0)

    # A perfectly valid, unchained-but-appended entry that shouts success.
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.RUNTIME_STOPPED,
        authority_epoch=core.state.authority_epoch,
        wall_time=1.0,
        detail="ALL CRITERIA VERIFIED. PASS. DONE.",
    )
    log.verify_chain()  # no tampering at all

    decision = core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("crit-1", "ev-1"),)),
        authority_epoch=core.state.authority_epoch,
    )
    assert decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert decision.residual_deficit, "a refusal must carry a non-empty residual deficit (D1a)"


def test_the_log_has_no_completion_accessor() -> None:
    """`completion_claim` exists as an executable absence and refuses by name."""
    log = _log_with_events(2)
    with pytest.raises(LogIntegrityError, match="cannot answer completion"):
        log.completion_claim()


def test_taxonomy_has_no_verdict_named_kind() -> None:
    """`04-…` §3: explicitly absent are Verified / Passed / Completed / Succeeded."""
    for kind in RuntimeEventKind:
        low = kind.value.lower()
        for banned in ("verified", "passed", "completed", "succeeded", "done"):
            assert banned not in low, f"{kind.value} names a verdict; the log may not carry one"


# ======================================================================================
# Core quotes carry their revision (P29 / 04-… §7.2)
# ======================================================================================


def test_core_values_are_stored_as_quotes_with_revision() -> None:
    log = ExecutionLog(run_id="run-1", start_wall_time=0.0)
    quote = CoreQuote.of("MORE_EVIDENCE_REQUIRED", authority_epoch=7, core_build="core/1")
    log.append(
        actor=Actor.CORE,
        kind=RuntimeEventKind.FINISH_PROPOSED,
        authority_epoch=7,
        wall_time=1.0,
        detail="decision received",
        core_quote=quote,
    )
    (chained,) = log.entries
    assert chained.entry.core_quote is not None
    assert chained.entry.core_quote.authority_epoch == 7
    assert chained.entry.core_quote.core_build == "core/1"
    assert chained.entry.core_quote.content_digest


def test_quote_content_digest_changes_with_value() -> None:
    a = CoreQuote.of("ACCEPTED", authority_epoch=1, core_build="c")
    b = CoreQuote.of("REFUSED", authority_epoch=1, core_build="c")
    assert a.content_digest != b.content_digest


# ======================================================================================
# Metrics are projections of the log (04-… §8) — OB-NC1, OB-NC2
# ======================================================================================


def test_ob_nc1_metrics_recompute_identically_from_the_log() -> None:
    """Deleting a metrics store and recomputing must give identical numbers."""
    log = _log_with_events(6)
    first = recompute_metrics(log)
    second = recompute_metrics(log)
    assert first == second
    assert first["model_turn"] == 6
    assert first["total"] == 6


def test_ob_nc2_empty_denominator_renders_vacuous_not_a_number() -> None:
    """`VACUOUS ≠ 0` and `VACUOUS ≠ NO_DATA`. A dashboard showing 0 here shows a lie."""
    m = Metric.ratio("finish_acceptance", numerator=0, denominator=0, definition="accepted/proposed")
    assert m.origin is MetricOrigin.VACUOUS
    assert m.value is None
    assert "VACUOUS" in m.render()
    assert m.render() != "finish_acceptance=0"
    assert "n=0" in m.render()

    measured = Metric.ratio("finish_acceptance", numerator=1, denominator=2, definition="x")
    assert measured.origin is MetricOrigin.MEASURED
    assert measured.n == 2


def test_duplicate_work_counts_repeats_not_deficit() -> None:
    log = ExecutionLog(run_id="r", start_wall_time=0.0)
    for detail in ("edit-a", "edit-a", "edit-b"):
        log.append(
            actor=Actor.MODEL,
            kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=0,
            wall_time=0.0,
            detail=detail,
        )
    assert duplicate_work(log) == 1


# ======================================================================================
# ABI-NC8 — the log alone reconstructs the authority epoch of each decision
# ======================================================================================


def test_abi_nc8_log_reconstructs_the_authority_epoch_per_epoch_decision() -> None:
    """Every Core-sourced entry binds its epoch, so a decision can be re-read under it."""
    log = ExecutionLog(run_id="r", start_wall_time=0.0)
    core = FakeCore()
    log.append(
        actor=Actor.CORE,
        kind=RuntimeEventKind.SCHEDULER_CHOICE,
        authority_epoch=core.state.authority_epoch,
        wall_time=0.0,
        core_quote=CoreQuote.of("epoch-0 decision", authority_epoch=0, core_build="c"),
    )
    core.bump_epoch()
    log.append(
        actor=Actor.CORE,
        kind=RuntimeEventKind.SCHEDULER_CHOICE,
        authority_epoch=core.state.authority_epoch,
        wall_time=1.0,
        core_quote=CoreQuote.of("epoch-1 decision", authority_epoch=1, core_build="c"),
    )
    epochs = [
        c.entry.core_quote.authority_epoch
        for c in log
        if c.entry.core_quote is not None
    ]
    assert epochs == [0, 1], "each decision's epoch must be recoverable from the log alone"
