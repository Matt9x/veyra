"""R4 §50/§53 — the context metrics, and the carry-forward manifest.

Two small controls with different jobs. The first asserts that R4's observability answers §50's four
questions and nothing else; the second asserts that the carry-forward set §53 names still *exists by
name*, so a rename or an accidental deletion cannot make "B1/B3/B5/B9/B15 still pass" a claim about
nothing.
"""

from __future__ import annotations

import importlib

from fakecore import FakeCore

from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import (
    CONTEXT_METRIC_DEFINITIONS,
    CONTEXT_METRIC_NAMES,
    ContextBudget,
    ContextEpoch,
    Proposal,
    ProposalKind,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    TaskAuthoritySnapshot,
    CriterionFact,
    ZoneId,
    compile_context,
    derive_frontier,
    context_metrics,
)
from zonghe_runtime.runtime.log import ExecutionLog, MetricOrigin

from conftest import build_loop


# ======================================================================================
# §50 — four questions, counts, and no scores
# ======================================================================================


def test_the_context_metric_set_answers_the_five_questions_and_nothing_else():
    """§50 names the questions; the metric set must be exactly their answer.

    *Did compaction happen? which zones changed? why did the protected epoch move? how much was dropped?
    was compaction skipped or refused?* Six counts cover all five. There is no context quality score, no
    relevance confidence, no compression confidence and no readiness score — a banned idea that arrives
    under a permitted name is still the banned idea, so the vocabulary is checked as well as the set.
    """
    assert isinstance(CONTEXT_METRIC_NAMES, tuple) and CONTEXT_METRIC_NAMES
    assert set(CONTEXT_METRIC_DEFINITIONS) == set(CONTEXT_METRIC_NAMES)

    banned = (
        "score", "confidence", "probability", "percentage", "percent", "quality", "relevance",
        "readiness", "likelihood", "compression_ratio",
    )
    for name in CONTEXT_METRIC_NAMES:
        blob = f"{name} {CONTEXT_METRIC_DEFINITIONS[name]}".lower()
        offenders = [t for t in banned if t in blob]
        assert not offenders, f"metric {name!r} carries banned vocabulary {offenders}"

    needed = {
        "context_compilations": "did a frame get compiled at all",
        "context_chars_gross": "how big before pressure",
        "context_chars_net": "how big after pressure",
        "compaction_applied": "which zones changed",
        "compaction_skipped": "was compaction skipped",
        "compaction_refused": "was compaction refused",
        "compaction_dropped_zones": "how much was dropped",
    }
    assert set(CONTEXT_METRIC_NAMES) == set(needed)


def test_context_metrics_are_a_pure_function_of_the_log_and_vacuous_when_empty():
    """`f(log)`, with the three-valued origin R3's metric set already uses: an empty log is `VACUOUS`.

    A `0` over an empty log would claim "the Runtime never compiled a context" about a run that left no
    evidence either way.
    """
    empty = ExecutionLog(run_id="r4-metrics-empty", start_wall_time=0.0)
    metrics = context_metrics(empty)
    assert set(metrics) == set(CONTEXT_METRIC_NAMES)
    for name, metric in metrics.items():
        assert metric.origin is MetricOrigin.VACUOUS, name
        assert metric.value is None and metric.n == 0

    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(
            [ScriptedTurn(proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="d")),
             ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
             ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done"))]
        ),
        effects={"edit": (("C-1", "ev-1"),)},
        config=SchedulerConfig(max_turns=6),
        task_authority=TaskAuthoritySnapshot(
            spec_ref="spec-metrics", spec_version=2, authority_revision="rev-1",
            criteria=(CriterionFact("C-1", "the edit applies", "read_file"),),
        ),
        context_budget=ContextBudget(chars=120),
    )
    loop.run(spec_ref="spec-metrics", run_id="r4-metrics", start_wall_time=0.0)

    measured = context_metrics(loop.last_log)
    assert measured["context_compilations"].origin is MetricOrigin.MEASURED
    assert measured["context_compilations"].value >= 2.0
    assert measured["context_chars_gross"].value > 0
    assert measured["context_chars_net"].value <= measured["context_chars_gross"].value
    assert measured["compaction_refused"].value >= 1.0, (
        "a 120-character budget over a five-zone frame must refuse somewhere, and the refusal must be "
        "countable from the log"
    )
    # Recompute and compare — OB-NC1, applied to R4's set.
    assert {
        k: (m.value, m.origin.value) for k, m in context_metrics(loop.last_log).items()
    } == {k: (m.value, m.origin.value) for k, m in measured.items()}


def test_the_run_records_the_frame_the_model_was_actually_shown():
    """The instrument the two metrics above rest on: the log's detail must match the emitted frame.

    Without this, a metric could count plausible numbers about a frame nobody was shown.
    """
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(
            [ScriptedTurn(proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="d")),
             ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
             ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done"))]
        ),
        effects={"edit": (("C-1", "ev-1"),)},
        config=SchedulerConfig(max_turns=6),
    )
    loop.run(spec_ref="spec-metrics", run_id="r4-metrics-wire", start_wall_time=0.0)

    details = [
        e.entry.detail
        for e in loop.last_log.entries
        if e.entry.kind is RuntimeEventKind.CONTEXT_COMPILED
    ]
    assert details
    frame = loop.last_context
    assert frame is not None
    assert f"prefix={frame.prefix_hash}" in details[-1]
    assert f"epoch={frame.epoch.value}" in details[-1]
    for zone in frame.zones:
        assert f"{zone.zone.value}={zone.outcome.value}" in details[-1], (zone.zone, details[-1])


# ======================================================================================
# §53 — the carry-forward set, asserted by name
# ======================================================================================


CARRY_FORWARD = {
    "tests.contract.test_b1_b5_qualification": [
        "test_b1_loop_makes_progress_and_proposes_finish",
        "test_b5_missing_evidence_core_refuses_and_runtime_cannot_convert_it",
        "test_b5_core_refuses_a_proposal_the_scheduler_did_schedule",
        "test_ap24_a_core_refusal_changes_runtime_behaviour",
    ],
    "tests.contract.test_r3_b3_repair_verify_loop": [
        "test_b3_step_2_the_scheduler_chooses_repair",
        "test_b3_negative_skipping_the_second_verification_must_not_let_core_accept",
    ],
    "tests.contract.test_r37_production_paths": [
        "test_b3_production_the_failed_gate_repair_verify_clear_finish_sequence_runs_end_to_end",
        "test_b2_production_multi_effect_work_uses_the_same_control_loop_and_broker",
        "test_b15_layer_1_runtime_scheduling_suppresses_the_operation",
        "test_b15_layer_2_core_authority_decides_and_the_model_claim_cannot_reach_it",
    ],
    "tests.contract.test_r37_scheduler_dominance": [
        "test_green_a_a_failed_gate_at_core_does_not_let_the_model_open_a_finish_transaction",
        "test_green_h_the_clean_frontier_still_permits_a_scheduled_finish",
        "test_r37_the_rule_can_go_red",
    ],
    "tests.contract.test_r24_b9_measurable_effect": [
        "test_b9_world_moved_runtime_does_not_know_effect",
        "test_b9_unknown_non_idempotent_action_does_not_write_a_second_mark",
    ],
}


def test_every_carry_forward_control_still_exists_by_name():
    """§53 — B1, B3, B5, B9, B15 and the R3.7 dominance controls must be re-runnable *after* R4.

    A rename or a deletion is caught here rather than being discovered when someone goes looking for the
    evidence the R4 exit gate cites. The controls themselves are run by the suite; what this adds is that
    the *set* is complete and still addressable.
    """
    missing: list[str] = []
    for module_name, functions in CARRY_FORWARD.items():
        module = importlib.import_module(module_name)
        for fn in functions:
            if not hasattr(module, fn):
                missing.append(f"{module_name}::{fn}")
    assert not missing, (
        "§53's carry-forward controls are missing — the R4 exit gate may not cite evidence that no "
        "longer exists:\n  " + "\n  ".join(missing)
    )
