"""R3 §41 — the observability of the proof-state feedback path.

The owner's §41:

    "Add only metrics needed to understand R3 (verification feedback reads, frontier
     reclassifications, verification actions, repair cycles, finish proposals, Core refusals,
     authority refreshes, churn events). No verification score / confidence percentage /
     completion probability. Metric origin stays MEASURED / VACUOUS / NO_DATA."

Two inherited rules govern every control below, and both are measured rather than asserted:

- **`Metrics = f(log)`** (`10-OBSERVABILITY-AND-METRICS.md` §9). No number here lives in a store;
  all of them are recomputed from the log. `OB-NC1` is therefore discharged by recomputation,
  and an empty log yields `VACUOUS` rather than `0` (§8 / Core's `VACUOUS_PASS`).
- **Counts, not scores.** A count answers "how many times did this happen", which is a fact about
  the run. A score answers "how near the end are we", which is a verdict the Runtime is not
  allowed to hold. Every metric below is a count.

**One metric is deliberately `NO_DATA`.** `verification_actions` cannot be measured: there is no
verification-purpose axis in the Runtime, §16/§17 forbid overloading `EffectClass` to fake one,
and R3 does not need one — §37 routes verification actions through the same Broker as every other
action. Reporting `0` would be a number the instrument never produced; `NO_DATA` says which fact
is missing. That is what the third origin class exists for.
"""

from __future__ import annotations

import pytest

from fakecore import FakeCore
from zonghe_runtime.abi import FinishVerdict, RuntimeEventKind
from zonghe_runtime.runtime import (
    Actor,
    Proposal,
    ProposalKind,
    RunOutcome,
    ScriptedModelAdapter,
    ScriptedTurn,
    duplicate_work,
)
from zonghe_runtime.runtime.log import (
    ExecutionLog,
    MetricOrigin,
    proof_state_detail,
    proof_state_metrics,
)

from conftest import build_loop

PROOF_STATE_METRIC_NAMES = (
    "authority_refreshes",
    "churn_events",
    "core_refusals",
    "finish_proposals",
    "frontier_reclassifications",
    "proof_state_reads",
    "repair_cycles",
    "verification_actions",
)


def _log(run_id: str = "r3-metrics") -> ExecutionLog:
    return ExecutionLog(run_id=run_id, start_wall_time=0.0)


def _read(log: ExecutionLog, *, turn: int, epoch: int = 0, kinds=(), unavailable=()) -> None:
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.PROOF_STATE_READ,
        authority_epoch=epoch,
        wall_time=float(turn),
        detail=proof_state_detail(turn=turn, epoch=epoch, kinds=kinds, unavailable=unavailable),
    )


def _choice(log: ExecutionLog, *, step: str, epoch: int = 0, turn: int = 0) -> None:
    log.append(
        actor=Actor.SCHEDULER,
        kind=RuntimeEventKind.SCHEDULER_CHOICE,
        authority_epoch=epoch,
        wall_time=float(turn),
        detail=f"step={step} because FAILED_GATE:g1",
    )


def _proposal(log: ExecutionLog, *, turn: int = 0) -> None:
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.FINISH_PROPOSED,
        authority_epoch=0,
        wall_time=float(turn),
        detail="finish proposed to Core paired=1",
    )


def _decision(log: ExecutionLog, *, verdict: FinishVerdict, turn: int = 0) -> None:
    from zonghe_runtime.runtime.log import CoreQuote

    log.append(
        actor=Actor.CORE,
        kind=RuntimeEventKind.CORE_FINISH_DECISION,
        authority_epoch=0,
        wall_time=float(turn),
        detail=f"decision={verdict.value}",
        core_quote=CoreQuote.of(verdict.value, authority_epoch=0, core_build="fixture"),
    )


# ======================================================================================
# The vocabulary itself
# ======================================================================================


def test_the_r3_metric_set_is_exactly_the_eight_feedback_facts() -> None:
    """§41: "Add only metrics needed to understand R3". Eight, and no more."""
    metrics = proof_state_metrics(_log())
    assert tuple(sorted(metrics)) == PROOF_STATE_METRIC_NAMES, (
        f"the R3 metric set drifted: {tuple(sorted(metrics))}"
    )


def test_metrics_are_a_pure_function_of_the_log() -> None:
    """`10-…` §9 / OB-NC1: recomputing from the same log must give the same numbers.

    A metric that differs between two recomputations is stored state wearing a metric's name.
    """
    log = _log()
    _read(log, turn=0, kinds=("UNPROVEN_CRITERION",))
    _read(log, turn=1, kinds=("UNPROVEN_CRITERION", "FAILED_GATE"))
    _choice(log, step="REPAIR", turn=1)
    _proposal(log, turn=2)
    _decision(log, verdict=FinishVerdict.REFUSED, turn=2)

    first = proof_state_metrics(log)
    second = proof_state_metrics(log)
    assert {k: (m.value, m.origin.value, m.n) for k, m in first.items()} == {
        k: (m.value, m.origin.value, m.n) for k, m in second.items()
    }, "recomputation from the same log diverged — this is stored state, not a metric"


def test_no_r3_metric_is_a_score() -> None:
    """§41: no verification score, confidence percentage, or completion probability.

    The check is on the *vocabulary*, because a banned idea that arrives under a permitted name
    is still the banned idea. Counting finish proposals is permitted; scoring how near the run is
    to finishing is not — that number would be a completion verdict the Runtime may not hold.
    """
    banned = (
        "score",
        "confidence",
        "probability",
        "percentage",
        "percent",
        "progress",
        "completion_rate",
        "done_rate",
        "readiness",
        "likelihood",
    )
    for name, metric in proof_state_metrics(_log()).items():
        blob = f"{name} {metric.definition} {metric.render()}".lower()
        offenders = [t for t in banned if t in blob]
        assert not offenders, (
            f"metric {name!r} carries banned vocabulary {offenders}: {metric.definition!r}. "
            "§41 forbids any score-shaped measurement of verification."
        )


def test_an_empty_log_is_vacuous_and_not_zero() -> None:
    """§8 / D10: a denominator of zero entries is `VACUOUS`, never `0`.

    `0` would read as "the Runtime never read Core's proof state", which is a claim about a run
    that produced no evidence at all. `VACUOUS` says the measurement's precondition was never met.
    """
    metrics = proof_state_metrics(_log())
    for name, metric in metrics.items():
        if name == "verification_actions":
            continue  # NO_DATA by construction; asserted separately
        assert metric.origin is MetricOrigin.VACUOUS, (
            f"{name} reported {metric.render()} over an empty log; it must be VACUOUS"
        )
        assert metric.value is None, f"{name} published a number over an empty log"
        assert metric.n == 0


def test_verification_actions_is_no_data_because_no_purpose_axis_exists() -> None:
    """§41 + §16/§17: the instrument is absent, so the metric says so.

    There is no verification-purpose axis in the Runtime, and R3 deliberately does not add one:
    overloading `EffectClass` would fuse permission, effect and purpose into one field, and
    nothing R3 needs requires the split. A `0` here would be indistinguishable from "the Runtime
    never verified anything", which is false — it verified, the whole B3 scenario is about it.
    """
    log = _log()
    _read(log, turn=0)
    metric = proof_state_metrics(log)["verification_actions"]
    assert metric.origin is MetricOrigin.NO_DATA, (
        f"verification_actions reported {metric.render()}. Without a purpose axis the instrument "
        "does not exist; NO_DATA is the only honest reading."
    )
    assert metric.value is None
    assert "purpose" in metric.definition.lower(), (
        "the metric must name the instrument that is missing, not merely report nothing"
    )


# ======================================================================================
# Each fact, counted
# ======================================================================================


def test_proof_state_reads_are_counted() -> None:
    """§41 "verification feedback reads": how many times the Runtime re-derived from Core."""
    log = _log()
    for turn in range(3):
        _read(log, turn=turn)
    metric = proof_state_metrics(log)["proof_state_reads"]
    assert metric.origin is MetricOrigin.MEASURED
    assert metric.value == 3.0, metric.render()
    assert metric.n == 3


def test_frontier_reclassifications_count_changes_not_reads() -> None:
    """§41 "frontier reclassifications": only a *changed* Core-origin signature counts.

    Three reads, two distinct signatures → one reclassification. This is the number that
    distinguishes "Core has been saying the same thing" from "Core's proof state moved", which is
    the entire point of §1's return path.
    """
    log = _log()
    _read(log, turn=0, kinds=("UNPROVEN_CRITERION",))
    _read(log, turn=1, kinds=("UNPROVEN_CRITERION",))
    _read(log, turn=2, kinds=("UNPROVEN_CRITERION", "FAILED_GATE"))
    metrics = proof_state_metrics(log)
    assert metrics["proof_state_reads"].value == 3.0
    assert metrics["frontier_reclassifications"].value == 1.0, (
        f"three reads with two distinct signatures gave {metrics['frontier_reclassifications'].render()}"
    )


def test_a_read_core_could_not_answer_is_a_read_and_a_change() -> None:
    """§28/§38: unavailable is neither passed nor failed, and it must be visible as both.

    A projection that goes unavailable is a state change in what Core says, so it reclassifies —
    and it is still a read, so it does not silently vanish from the denominator.
    """
    log = _log()
    _read(log, turn=0, kinds=("UNPROVEN_CRITERION",), unavailable=())
    _read(log, turn=1, kinds=(), unavailable=("OBLIGATIONS",))
    metrics = proof_state_metrics(log)
    assert metrics["proof_state_reads"].value == 2.0, (
        "§38: a read Core could not answer was dropped from the count"
    )
    assert metrics["frontier_reclassifications"].value == 1.0, (
        "§28: required-but-unavailable produced no reclassification — it would be invisible"
    )


def test_repair_cycles_are_counted_from_the_scheduler_choice() -> None:
    """§41 "repair cycles": the REPAIR steps the Scheduler actually chose."""
    log = _log()
    _choice(log, step="EXECUTE", turn=0)
    _choice(log, step="REPAIR", turn=1)
    _choice(log, step="REPAIR", turn=2)
    assert proof_state_metrics(log)["repair_cycles"].value == 2.0


def test_finish_proposals_and_core_refusals_are_separate_facts() -> None:
    """§41 "finish proposals" and "Core refusals" are not two readings of one number.

    Before R3.6 the log recorded Core's answer *under the proposal's own kind*, so a refusal and
    the proposal that provoked it were indistinguishable, and "how many times did we propose"
    could not be separated from "how many times did Core answer". Two proposals, of which the
    first was refused: 2 and 1.
    """
    log = _log()
    _proposal(log, turn=0)
    _decision(log, verdict=FinishVerdict.REFUSED, turn=0)
    _proposal(log, turn=1)
    _decision(log, verdict=FinishVerdict.ACCEPTED, turn=1)
    metrics = proof_state_metrics(log)
    assert metrics["finish_proposals"].value == 2.0, metrics["finish_proposals"].render()
    assert metrics["core_refusals"].value == 1.0, (
        f"an ACCEPTED answer was counted as a refusal, or a refusal was missed: "
        f"{metrics['core_refusals'].render()}"
    )


def test_authority_refreshes_count_epoch_transitions() -> None:
    """§31/§32: every Core term is bound to an authority epoch; a change is an event."""
    log = _log()
    for i, epoch in enumerate((0, 0, 1, 1, 2)):
        _read(log, turn=i, epoch=epoch)
    assert proof_state_metrics(log)["authority_refreshes"].value == 2.0


def test_churn_events_is_the_existing_duplicate_work_metric() -> None:
    """§20: churn reaches the *existing* convergence mechanism; no new loop bound, no new metric.

    The assertion is equality with `duplicate_work(log)`, which is the point: R3 adds a name to an
    existing measurement rather than a second measurement of the same thing.
    """
    log = _log()
    _choice(log, step="REPAIR", turn=0)
    _choice(log, step="REPAIR", turn=1)  # identical (kind, detail) → one repeat
    _choice(log, step="EXECUTE", turn=2)
    metrics = proof_state_metrics(log)
    assert metrics["churn_events"].value == float(duplicate_work(log)) == 1.0


# ======================================================================================
# The production writers, not just the arithmetic
# ======================================================================================


def _b1_run():
    """The B1 fixture (an accepted run with Core's one refusal in the middle)."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    loop, _tool, _reg = build_loop(
        core=core, adapter=adapter, effects={"edit": (("crit-1", "ev-1"),)}
    )
    result = loop.run(spec_ref="spec-r3-metrics", run_id="r3-metrics", start_wall_time=0.0)
    return loop, result


def test_the_running_loop_records_every_proof_state_read() -> None:
    """§41 on the production path: the loop must write the reads it makes.

    A metric function that counts `PROOF_STATE_READ` entries is worth nothing if the loop never
    writes one. This control runs the loop and measures what it actually wrote.
    """
    loop, result = _b1_run()
    assert result.outcome is RunOutcome.CORE_DECIDED
    log = loop.last_log
    assert log is not None, "the loop kept no handle to its log; a run could never be observed"
    metrics = proof_state_metrics(log)
    assert metrics["proof_state_reads"].origin is MetricOrigin.MEASURED
    assert metrics["proof_state_reads"].value is not None
    assert metrics["proof_state_reads"].value >= 2.0, (
        f"the loop ran {result.turns} turns but recorded "
        f"{metrics['proof_state_reads'].render()} proof-state reads"
    )
    kinds = {e.entry.kind for e in log.entries}
    assert RuntimeEventKind.PROOF_STATE_READ in kinds


def test_the_running_loop_separates_its_proposal_from_cores_answer() -> None:
    """The B1 handshake, measured on the log: two proposals, one of them refused.

    Core answers the first proposal with `MORE_EVIDENCE_REQUIRED` and the second with `ACCEPTED`.
    So a metric that cannot tell a proposal from an answer would report either 4 or 1 here.
    """
    loop, _result = _b1_run()
    metrics = proof_state_metrics(loop.last_log)
    assert metrics["finish_proposals"].value == 2.0, (
        f"the B1 handshake is propose → refused → comply → accepted; got "
        f"{metrics['finish_proposals'].render()} proposals"
    )
    assert metrics["core_refusals"].value == 1.0, (
        f"exactly one of the two answers is a non-acceptance; got "
        f"{metrics['core_refusals'].render()}"
    )


# ======================================================================================
# §44 — deliberate removal: each control must be able to go red
# ======================================================================================
#
# A metric control that stays green no matter what is not a control. Each of the three below
# removes one half of the mechanism *inside the test process* and asserts the number degrades in
# the specific way the sabotage predicts — so if the metric were reading something other than it
# claims, the sabotage would have no effect and the assertion would fail.


def test_deliberate_removal_without_the_canonical_step_prefix_repair_cycles_go_dark() -> None:
    """Remove `step=` (the pre-R3.6 prose form) and REPAIR steps become uncountable.

    This is the control that justifies the prefix at all: without it, §41's "repair cycles" would
    have to parse an English sentence.
    """
    log = _log()
    log.append(
        actor=Actor.SCHEDULER,
        kind=RuntimeEventKind.SCHEDULER_CHOICE,
        authority_epoch=0,
        wall_time=0.0,
        detail="REPAIR because FAILED_GATE:g1",  # the old form: prose, no key
    )
    assert len(log) == 1, "premise: a repair step was scheduled"
    assert proof_state_metrics(log)["repair_cycles"].value == 0.0, (
        "a non-canonical SCHEDULER_CHOICE was counted as a repair cycle — the metric is guessing"
    )


def test_deliberate_removal_writing_cores_answer_as_a_proposal_conflates_the_counts() -> None:
    """The pre-R3.6 behaviour: one kind for both facts. One refusal becomes invisible.

    Two proposals reached Core and one was refused. Written the old way — Core's answer under
    `FINISH_PROPOSED`, verdict in the detail — the refusal has nowhere to live.
    """
    log = _log()
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.FINISH_PROPOSED,
        authority_epoch=0,
        wall_time=0.0,
        detail="finish proposed to Core paired=0",
    )
    log.append(
        actor=Actor.CORE,
        kind=RuntimeEventKind.FINISH_PROPOSED,  # the old conflation
        authority_epoch=0,
        wall_time=0.0,
        detail="decision=REFUSED",
    )
    metrics = proof_state_metrics(log)
    assert metrics["finish_proposals"].value == 2.0, "both entries land in the proposal count"
    assert metrics["core_refusals"].value == 0.0, (
        "the sabotage failed to hide the refusal, so `core_refusals` is not measuring what it "
        "claims — the control cannot go red"
    )


def test_deliberate_removal_a_constant_signature_hides_every_reclassification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Neutralise the signature and a frontier that moved looks like a frontier that held still.

    `frontier_reclassifications` exists to distinguish "Core keeps saying the same thing" from
    "Core's proof state moved". If it can be flattened to zero while the two reads differ, the
    metric is measuring the signature rather than something incidental.
    """
    from zonghe_runtime.runtime import log as log_module

    monkeypatch.setattr(log_module, "proof_state_signature", lambda detail: "-", raising=True)

    log = _log()
    _read(log, turn=0, kinds=("UNPROVEN_CRITERION",))
    _read(log, turn=1, kinds=("UNPROVEN_CRITERION", "FAILED_GATE"))
    metrics = proof_state_metrics(log)
    assert metrics["proof_state_reads"].value == 2.0, "premise: two reads happened"
    assert metrics["frontier_reclassifications"].value == 0.0, (
        "with the signature flattened the reclassification should vanish; it did not, so the "
        "metric is not reading the signature"
    )
