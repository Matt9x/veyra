"""Live Native Runtime completion over the checked-in ZR-ABI/0.5 contract."""

from veyra.native_demo import run_native_demo


def test_offline_native_scenarios_follow_current_core_evidence():
    report = run_native_demo()
    assert report["llm_calls"] == 0
    runs = {run["case"]: run for run in report["cases"]}
    clean, refused, repair, stale = (
        runs[name] for name in ("clean", "false_completion", "bounded_repair", "stale_state")
    )
    assert all(run["abi"] == "ZR-ABI/0.5" and run["authority_epoch"] >= 1 for run in runs.values())
    assert clean["formal_completion"] and clean["oracle_success"]
    assert clean["core_decision"]["criteria"][0]["core_refs"] == [clean["checks"][0]["evidence_id"]]
    assert not refused["formal_completion"] and not refused["oracle_success"]
    assert "check:check-answer" in refused["deficits"]
    assert repair["formal_completion"] and repair["oracle_success"]
    assert repair["repair_attempts"] == 1 and repair["repair_feedback_observed"]
    assert [row["exit_code"] for row in repair["checks"]] == [1, 0]
    assert repair["core_decision"]["criteria"][0]["core_refs"] == [repair["checks"][1]["evidence_id"]]
    assert stale["checks"][0]["acceptance"]["verdict"] == "PASS"
    assert not stale["formal_completion"] and not stale["oracle_success"]
    assert stale["core_refusal"] == "CORE_MUTATION_CURRENT_CHANGED"
    assert [sum(
        action["tool"] == "apply_patch" and action["attempt_phase"] == "STARTED"
        for action in run["runtime_actions"]
    ) for run in (clean, refused, repair, stale)] == [1, 0, 2, 1]
