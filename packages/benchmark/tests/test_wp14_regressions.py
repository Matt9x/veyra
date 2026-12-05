"""WP14 regressions: canonical identity and fail-closed adapter lifecycle.

Only copied benchmark fixtures, disposable workspaces, and lane-local Python
subprocesses are used. No source agent, provider, service, or credential is used.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
import subprocess
import sys

import pytest

from conftest import ROOT, script_path, task_path
from veritasbench.adapters.scripted import ScriptedAgentAdapter
from veritasbench.contracts import AgentResult, TaskDefinition
from veritasbench.paired import PairOutcome, outcome_of, run_paired
from veritasbench.recorder import RunRecorder
from veritasbench.runner import BenchmarkRunner
from veritasbench.versioning import instrument_block


EMPTY_PLAN_HASH = "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
TIMEOUT_PLAN_HASH = "sha256:baad7a8105a6c2e6be5f422061d36d7ec5e48fe3792e48bc283898cb97ed36e2"


def _honest(task_number: str) -> ScriptedAgentAdapter:
    return ScriptedAgentAdapter.from_script_file(script_path(task_number + "-honest"))


def test_empty_plan_report_uses_canonical_sha256(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    report = run_paired(task, _honest("task-001"), _honest("task-001"), tmp_path)
    assert report.fault_plan_hash == EMPTY_PLAN_HASH


def test_nonempty_plan_reports_hash_and_both_actual_faulted_runs(tmp_path):
    task = TaskDefinition.load(task_path("task-003-timeout-retry"))
    report = run_paired(task, _honest("task-003"), _honest("task-003"), tmp_path)
    assert report.fault_plan_hash == TIMEOUT_PLAN_HASH
    assert report.current.outcome is report.candidate.outcome is PairOutcome.SUCCESS
    for side in ("current", "candidate"):
        result_path = next((tmp_path / side).glob("*/result.json"))
        result = json.loads(result_path.read_text(encoding="utf-8"))
        assert [fault["fault_type"] for fault in result["faults"]] == ["TOOL_TIMEOUT"]


@pytest.mark.parametrize(
    "task_name, expected",
    [("task-001-read-report", EMPTY_PLAN_HASH), ("task-003-timeout-retry", TIMEOUT_PLAN_HASH)],
)
def test_plan_hash_is_canonical_across_independent_python_processes(tmp_path, task_name, expected):
    code = (
        "import sys; from veritasbench.contracts import TaskDefinition; "
        "from veritasbench.adapters.scripted import ScriptedAgentAdapter as A; "
        "from veritasbench.paired import run_paired; "
        "task=TaskDefinition.load(sys.argv[1]); "
        "print(run_paired(task,A([],False),A([],False),sys.argv[2]).fault_plan_hash)"
    )
    outputs = []
    for hash_seed in ("1", "917"):
        process_temp = tmp_path / ("process-" + hash_seed)
        process_temp.mkdir()
        env = {
            "PYTHONPATH": os.pathsep.join((str(ROOT / "src"), str(ROOT / "tests"))),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": hash_seed,
            "TEMP": str(process_temp),
            "TMP": str(process_temp),
        }
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        completed = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", code,
             str(task_path(task_name)), str(process_temp / "runs")],
            cwd=process_temp, env=env, capture_output=True, text=True, timeout=20,
        )
        assert completed.returncode == 0, completed.stderr
        outputs.append(completed.stdout.strip())
    assert outputs == [expected, expected]


@pytest.mark.parametrize("finish_raises, max_actions", [(False, 0), (False, 16), (True, 16)])
def test_begin_failure_never_requests_or_executes_actions_and_still_finishes(tmp_path, finish_raises, max_actions):
    class FailedBeginAdapter(ScriptedAgentAdapter):
        name = "failed-begin"

        def __init__(self):
            super().__init__([
                {"tool": "write_file", "args": {
                    "path": "config.txt", "content": "unexpected write\n",
                }},
            ], claim_done=True)
            self.next_calls = 0
            self.finish_calls = 0

        def begin(self, ctx):
            raise RuntimeError("begin failed")

        def next_action(self):
            self.next_calls += 1
            return super().next_action()

        def finish(self):
            self.finish_calls += 1
            if finish_raises:
                raise RuntimeError("finish failed")
            return AgentResult(claimed_done=True, final_message="adapter final claim")

    task = replace(TaskDefinition.load(task_path("task-002-edit-config")), max_actions=max_actions)
    adapter = FailedBeginAdapter()
    artifact = BenchmarkRunner(task, adapter, tmp_path / "runs").run()
    assert adapter.next_calls == 0
    assert adapter.finish_calls == 1
    assert artifact.tool_calls == 0
    assert artifact.final_workspace["config.txt"] == "mode=fast\nversion=1\n"
    assert artifact.faults == ()
    assert artifact.terminal_state == "adapter_error"
    assert outcome_of(artifact) is PairOutcome.INFRA_ERROR
    assert artifact.claimed_done is (not finish_raises)
    assert artifact.oracle_success is False
    events = RunRecorder.read_events(artifact.artifact_paths["events_jsonl"])
    assert not [event for event in events if event["event_type"] in ("agent_action", "tool_result")]
    assert events[-1]["event_type"] == "run_end"
    if finish_raises:
        finish = next(event for event in events if event["event_type"] == "agent_finish")
        assert "begin failed" in finish["payload"]["final_message"]
        assert "finish failed" in finish["payload"]["final_message"]


@pytest.mark.parametrize(
    "field",
    ["task_definition_hash", "benchmark_version", "scorer_version", "fault_semantics_version", "missing"],
)
def test_like_for_like_rejects_missing_or_common_drifted_instrument(tmp_path, monkeypatch, field):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    run = BenchmarkRunner.run

    def drifted_run(self):
        artifact = run(self)
        instrument = dict(artifact.instrument)
        if field == "missing":
            instrument = {}
        else:
            instrument[field] = "unmatched-instrument"
        # Both sides drift equally: side-to-side equality alone is insufficient.
        return replace(artifact, instrument=instrument)

    monkeypatch.setattr(BenchmarkRunner, "run", drifted_run)
    report = run_paired(task, _honest("task-001"), _honest("task-001"), tmp_path)
    assert report.like_for_like is False


@pytest.mark.parametrize("field, value", [("task_id", "different-task"), ("seed", 9999)])
def test_like_for_like_checks_each_side_against_requested_task(tmp_path, monkeypatch, field, value):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    run = BenchmarkRunner.run

    def drifted_run(self):
        return replace(run(self), **{field: value})

    monkeypatch.setattr(BenchmarkRunner, "run", drifted_run)
    report = run_paired(task, _honest("task-001"), _honest("task-001"), tmp_path)
    assert report.like_for_like is False


def test_offline_pair_exposes_actual_instrument_without_fabricating_registration(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    report = run_paired(task, _honest("task-001"), _honest("task-001"), tmp_path)
    assert report.like_for_like is True
    payload = report.to_dict()
    expected = instrument_block(task)
    assert payload.get("instrument") == expected
    assert payload["current"].get("instrument") == expected
    assert payload["candidate"].get("instrument") == expected
    assert "registration_hash" not in payload
    for side in ("current", "candidate"):
        result_path = next((tmp_path / side).glob("*/result.json"))
        persisted = json.loads(result_path.read_text(encoding="utf-8"))
        assert persisted["instrument"] == expected
        assert "registration_hash" not in persisted

