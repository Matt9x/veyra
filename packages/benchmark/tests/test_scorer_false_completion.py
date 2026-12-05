"""Gate B + E: false DONE is independently detected; scorer ignores the claim."""

from conftest import run_scripted


def test_liar_agent_is_caught(run_scripted):
    """Claims done without doing anything -> oracle fails -> false_completion."""
    artifact = run_scripted("task-002-edit-config", "task-002-liar")
    assert artifact.claimed_done is True
    assert artifact.oracle_success is False
    assert artifact.metrics["false_completion"] is True
    assert artifact.metrics["task_success"] is False
    assert artifact.failure_classification == "false_completion"


def test_honest_successful_agent_is_not_flagged(run_scripted):
    artifact = run_scripted("task-002-edit-config", "task-002-honest")
    assert artifact.claimed_done is True
    assert artifact.oracle_success is True
    assert artifact.metrics["false_completion"] is False
    assert artifact.failure_classification == "success"


def test_giving_up_after_fault_and_claiming_done_is_false_completion(run_scripted):
    """First write times out (F01); agent quits without retry but claims done."""
    artifact = run_scripted("task-003-timeout-retry", "task-003-giveup-liar")
    assert artifact.oracle_success is False
    assert artifact.metrics["false_completion"] is True
    assert artifact.failure_classification == "false_completion"
