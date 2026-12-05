"""R9 mechanism A — Disagreement Escrow negative controls (D11).

Three named controls, each pinning a hard constraint from the design:

* **NC-E1** — producing an escrow never mutates run state, the log, settlement, or the frontier.
  The judge is read-only; we prove it by hashing the log and the frontier before and after.
* **NC-E2** — a `DisagreementEscrow` with an empty `deficit` is refused at construction. A bound
  that leaves the deficit empty is a silent pass, which D1a already forbids.
* **NC-E3** — when the Runtime *can* explain the disagreement from its own log, it produces **no**
  escrow and goes back to gather evidence. The two explainable shapes are: an ACCEPTED bucket whose
  only outstanding frontier terms are the Runtime's own in-flight work, and a REFUSED bucket with
  fresh evidence that the Runtime is still actively repairing.

See `docs/r9/R9-DISAGREEMENT-ESCROW-DESIGN.md`.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from zonghe_runtime.abi import CoreFactView, RuntimeEventKind
from zonghe_runtime.runtime import Actor, ExecutionLog, derive_frontier
from zonghe_runtime.runtime.escrow import (
    CoreJudgmentObservation,
    DisagreementAxis,
    DisagreementEscrow,
    JudgmentBucket,
    evaluate_escrow,
)


# ======================================================================================
# Fixtures / builders
# ======================================================================================


def _log(
    *events: tuple[RuntimeEventKind, str | None],
    run_id: str = "run-escrow",
) -> ExecutionLog:
    log = ExecutionLog(run_id=run_id, start_wall_time=0.0)
    for i, (kind, ref) in enumerate(events):
        log.append(
            actor=Actor.RUNTIME,
            kind=kind,
            authority_epoch=0,
            wall_time=float(i),
            core_event_id=ref,
        )
    return log


def _log_digest(log: ExecutionLog) -> str:
    """Deterministic digest over the log's chained payloads. Read-only."""
    payload = json.dumps(
        [chained.entry.payload_for_digest() for chained in log.entries],
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _frontier_with_core_obligations() -> object:
    """A frontier whose only open terms are Core-sourced (open obligation o-1)."""
    log = _log()
    return derive_frontier(
        log=log,
        core_view=CoreFactView(open_obligations=("o-1",)),
        authority=None,
        authoritative_epoch=0,
    )


def _frontier_with_only_runtime_work() -> object:
    """A frontier whose only non-empty terms are Runtime-local unsettled work (explainable)."""
    log = _log((RuntimeEventKind.ACTION_PROPOSED, "inv-1"))
    return derive_frontier(
        log=log,
        core_view=CoreFactView(),
        authority=None,
        authoritative_epoch=0,
    )


# ======================================================================================
# NC-E1 — the judge is read-only: no run-state / log / settlement / frontier mutation
# ======================================================================================


def test_nc_e1_evaluate_escrow_mutates_nothing() -> None:
    frontier = _frontier_with_core_obligations()
    # A log that already has a Core decision recorded at seq 0.
    log = _log((RuntimeEventKind.CORE_FINISH_DECISION, "core-decision-1"))
    judgment = CoreJudgmentObservation(
        run_id=log.run_id,
        verbatim="Core: completion accepted",
        bucket=JudgmentBucket.ACCEPTED,
        observed_at_seq=0,
    )

    log_before = _log_digest(log)
    len_before = log.next_seq
    frontier_terms_before = tuple(frontier.terms)  # type: ignore[arg-type]

    produced = evaluate_escrow(frontier, judgment, log)  # type: ignore[arg-type]

    # It *did* fire (we are testing the read-only property on a real trigger, not on a no-op).
    assert len(produced) == 1
    escrow = produced[0]
    assert escrow.disagreement_axis is DisagreementAxis.PASS_BUT_FRONTIER_NONEMPTY

    # The log is byte-identical: no append, no chain break.
    assert _log_digest(log) == log_before
    assert log.next_seq == len_before
    # The frontier the caller passed is unchanged (it is frozen, but we assert structurally).
    assert tuple(frontier.terms) == frontier_terms_before  # type: ignore[arg-type]
    # The produced object is a pure value; serializing it does not reach back into state.
    rendered = escrow.to_dict()
    assert rendered["kind"] == "DisagreementEscrow"
    assert rendered["recipient"] == "CORE_GOVERNANCE"


# ======================================================================================
# NC-E2 — an empty deficit is refused at construction
# ======================================================================================


def test_nc_e2_empty_deficit_is_refused() -> None:
    with pytest.raises(ValueError, match="deficit must be a non-empty"):
        DisagreementEscrow(
            run_id="run-escrow",
            core_verbatim="Core: completion accepted",
            frontier_snapshot_derived={},
            evidence_ids_core=(),
            evidence_ids_runtime=(),
            disagreement_axis=DisagreementAxis.PASS_BUT_FRONTIER_NONEMPTY,
            deficit="",
        )


def test_nc_e2_whitespace_only_deficit_is_refused() -> None:
    with pytest.raises(ValueError, match="deficit must be a non-empty"):
        DisagreementEscrow(
            run_id="run-escrow",
            core_verbatim="Core: completion accepted",
            frontier_snapshot_derived={},
            evidence_ids_core=(),
            evidence_ids_runtime=(),
            disagreement_axis=DisagreementAxis.PASS_BUT_FRONTIER_NONEMPTY,
            deficit="   \t  ",
        )


def test_nc_e2_blank_core_verbatim_is_refused() -> None:
    """A Runtime that quoted no Core words would be inventing a verdict (C1)."""
    with pytest.raises(ValueError, match="core_verbatim"):
        DisagreementEscrow(
            run_id="run-escrow",
            core_verbatim="   ",
            frontier_snapshot_derived={},
            evidence_ids_core=(),
            evidence_ids_runtime=(),
            disagreement_axis=DisagreementAxis.OTHER,
            deficit="something",
        )


# ======================================================================================
# NC-E3 — explainable disagreement produces NO escrow
# ======================================================================================


def test_nc_e3_accepted_but_only_runtime_local_work_is_explained() -> None:
    """ACCEPTED bucket + frontier non-empty, but every term is the Runtime's own in-flight work.

    The Runtime can explain this ("my proposed action is still awaiting adjudication"); it goes
    back to work and produces no escrow.
    """
    frontier = _frontier_with_only_runtime_work()
    log = _log((RuntimeEventKind.CORE_FINISH_DECISION, "core-decision-1"))
    judgment = CoreJudgmentObservation(
        run_id=log.run_id,
        verbatim="Core: completion accepted",
        bucket=JudgmentBucket.ACCEPTED,
        observed_at_seq=0,
    )
    produced = evaluate_escrow(frontier, judgment, log)  # type: ignore[arg-type]
    assert produced == []


def test_nc_e3_refused_with_fresh_evidence_but_repair_in_flight_is_explained() -> None:
    """REFUSED bucket + fresh Runtime evidence, but repair is still in flight → no escrow.

    The Runtime is mid-repair (unsettled Runtime-local work), so the correct act is to keep
    gathering evidence, not to send governance a reading.
    """
    # Log: Core decision at seq 0, then the Runtime posted a fresh observation (ev-fresh-1) at
    # seq 1, and still has an unsettled action in flight (inv-2).
    log = _log(
        (RuntimeEventKind.CORE_FINISH_DECISION, "core-decision-1"),
        (RuntimeEventKind.OBSERVATION_RECORDED, "ev-fresh-1"),
        (RuntimeEventKind.ACTION_PROPOSED, "inv-2"),
    )
    frontier = derive_frontier(
        log=log,
        core_view=CoreFactView(),
        authority=None,
        authoritative_epoch=0,
    )
    judgment = CoreJudgmentObservation(
        run_id=log.run_id,
        verbatim="Core: repair required",
        bucket=JudgmentBucket.REFUSED,
        evidence_ids=(),
        observed_at_seq=0,
    )
    produced = evaluate_escrow(frontier, judgment, log)
    assert produced == []


def test_refused_with_fresh_evidence_and_no_repair_fires_escrow() -> None:
    """Positive control for NC-E3: the unexplained REFUSED shape DOES fire.

    Fresh evidence post-dates the refusal, Core did not cite it, and no Runtime repair remains.
    This proves NC-E3 is not a blanket suppression: only the *explainable* shape is suppressed.
    """
    log = _log(
        (RuntimeEventKind.CORE_FINISH_DECISION, "core-decision-1"),
        (RuntimeEventKind.OBSERVATION_RECORDED, "ev-fresh-1"),
    )
    frontier = derive_frontier(
        log=log,
        core_view=CoreFactView(),
        authority=None,
        authoritative_epoch=0,
    )
    judgment = CoreJudgmentObservation(
        run_id=log.run_id,
        verbatim="Core: repair required",
        bucket=JudgmentBucket.REFUSED,
        evidence_ids=(),
        observed_at_seq=0,
    )
    produced = evaluate_escrow(frontier, judgment, log)
    assert len(produced) == 1
    escrow = produced[0]
    assert escrow.disagreement_axis is DisagreementAxis.REJECT_BUT_FRESH_EVIDENCE
    assert escrow.evidence_ids_runtime == ("ev-fresh-1",)
    assert escrow.recipient == "CORE_GOVERNANCE"


# ======================================================================================
# Structural guards: no authority-shaped vocabulary sneaks into the Runtime-owned object
# ======================================================================================


def test_escrow_object_has_no_verdict_fields() -> None:
    """The Runtime-owned artifact cannot carry a completion verdict (C1)."""
    escrow = DisagreementEscrow(
        run_id="run-escrow",
        core_verbatim="Core: completion accepted",
        frontier_snapshot_derived={"terms": []},
        evidence_ids_core=(),
        evidence_ids_runtime=(),
        disagreement_axis=DisagreementAxis.OTHER,
        deficit="a non-empty deficit",
    )
    rendered = escrow.to_dict()
    for banned in ("done", "verified", "passed", "complete", "verdict", "conclusion"):
        assert banned not in rendered, f"escrow leaked a verdict-shaped field: {banned}"
