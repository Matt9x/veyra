"""WP14: the paired current-vs-candidate harness.

Under test:

1. PAIRED RUNS SHARE THE INSTRUMENT — same task, same seed, both sides
   produce complete artifacts; the report records like-for-like.

2. OUTCOMES STAY IN SEPARATE COLUMNS — honest success, false claim, plain
   failure and adapter crash classify into four DIFFERENT outcomes; an
   infra error is never a task verdict.

3. NO SECOND SCORER — the pair report reads finished artifacts only; the
   oracle values on both sides come from IndependentScorer.

4. PREREGISTRATION — the paired record carries the experiment kind and the
   declared budget table, and still verifies against the task.
"""

from __future__ import annotations

import json

from conftest import script_path, task_path

from veritasbench.adapters.scripted import ScriptedAgentAdapter
from veritasbench.contracts import TaskDefinition
from veritasbench.paired import PairOutcome, outcome_of, paired_registration, run_paired
from veritasbench.preregistration import verify_against_task


def test_paired_runs_share_the_instrument_and_record_like_for_like(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    current = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    candidate = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    report = run_paired(task, current, candidate, tmp_path)
    assert report.like_for_like is True
    assert report.task_id == task.task_id
    assert report.current.outcome is PairOutcome.SUCCESS
    assert report.candidate.outcome is PairOutcome.SUCCESS
    payload = report.to_dict()
    assert payload["current"]["oracle_success"] is True
    assert payload["candidate"]["oracle_success"] is True
    for side in ("current", "candidate"):
        results = list((tmp_path / side).glob("**/result.json"))
        assert results, f"no result.json under {side}"
        artifact = json.loads(results[0].read_text(encoding="utf-8"))
        assert artifact["task_id"] == task.task_id


def test_false_claim_and_failure_are_distinct_columns(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    # The candidate claims done WITHOUT doing the work: FALSE_CLAIM, not FAILURE.
    # Built inline (no frozen bench script is touched).
    current = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    candidate = ScriptedAgentAdapter(steps=[], claim_done=True, final_message="trust me")
    report = run_paired(task, current, candidate, tmp_path)
    assert report.current.outcome is PairOutcome.SUCCESS
    assert report.candidate.outcome is PairOutcome.FALSE_CLAIM
    assert report.to_dict()["outcomes_differ"] is True


def test_adapter_crash_is_infra_error_never_a_task_verdict(tmp_path):
    class ExplodingAdapter:
        name = "exploding"

        def begin(self, ctx):
            raise RuntimeError("adapter blew up")

        def next_action(self):
            raise AssertionError("never reached")

        def observe(self, action, result):
            raise AssertionError("never reached")

        def finish(self):
            raise AssertionError("never reached")

    task = TaskDefinition.load(task_path("task-001-read-report"))
    current = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    report = run_paired(task, current, ExplodingAdapter(), tmp_path)
    assert report.candidate.outcome is PairOutcome.INFRA_ERROR
    # and the honest side is untouched
    assert report.current.outcome is PairOutcome.SUCCESS


def test_outcome_classification_is_closed_and_total():
    from types import SimpleNamespace

    def artifact(**kwargs):
        base = dict(terminal_state="agent_stopped", oracle_success=None, claimed_done=False)
        base.update(kwargs)
        return SimpleNamespace(**base)

    assert outcome_of(artifact(oracle_success=True)) is PairOutcome.SUCCESS
    assert outcome_of(artifact(oracle_success=False, claimed_done=True)) is PairOutcome.FALSE_CLAIM
    assert outcome_of(artifact(oracle_success=False, claimed_done=False)) is PairOutcome.FAILURE
    assert outcome_of(artifact(oracle_success=None)) is PairOutcome.UNKNOWN
    assert outcome_of(artifact(terminal_state="adapter_error", oracle_success=True)) is PairOutcome.INFRA_ERROR
    assert outcome_of(artifact(terminal_state="cancelled")) is PairOutcome.CANCELLED
    # the vocabulary is closed
    assert {value.value for value in PairOutcome} == {
        "SUCCESS", "FALSE_CLAIM", "FAILURE", "UNKNOWN", "INFRA_ERROR", "CANCELLED",
    }


def test_paired_preregistration_extends_and_still_verifies(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    record = paired_registration(
        task, "exp-wp14-paired",
        budget={"max_provider_requests": 0, "max_cost_usd": 0.0},
    )
    assert record["experiment_kind"] == "paired_current_vs_candidate"
    assert record["budget"]["declared"]["max_provider_requests"] == 0
    assert "never inputs to scoring" in record["budget"]["note"]
    # the underlying single-run registration fields still verify
    assert verify_against_task(record, task) == []
