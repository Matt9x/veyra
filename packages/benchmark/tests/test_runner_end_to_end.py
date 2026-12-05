"""Gate A + F: zero-model scripted run ends to end; artifacts machine-readable."""

import json

from conftest import script_path, task_path

from veritasbench.adapters.scripted import ScriptedAgentAdapter
from veritasbench.contracts import TaskDefinition
from veritasbench.recorder import RunRecorder
from veritasbench.runner import BenchmarkRunner

REQUIRED_RESULT_KEYS = {
    "run_id",
    "task_id",
    "adapter",
    "faults",
    "terminal_state",
    "claimed_done",
    "oracle_success",
    "wall_time_s",
    "tool_calls",
    "failure_classification",
    "metrics",
}


def test_task001_completes_end_to_end_with_scripted_agent(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    adapter = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    artifact = BenchmarkRunner(task, adapter, tmp_path / "runs").run()

    assert artifact.terminal_state == "agent_stopped"
    assert artifact.claimed_done is True
    assert artifact.oracle_success is True
    assert artifact.failure_classification == "success"
    assert artifact.tool_calls == 3  # read, write, verify
    assert artifact.final_workspace["report.md"] == "# Report\n\nalpha\nbeta\ngamma\n"


def test_artifacts_are_machine_readable_and_ordered(tmp_path):
    task = TaskDefinition.load(task_path("task-001-read-report"))
    adapter = ScriptedAgentAdapter.from_script_file(script_path("task-001-honest"))
    artifact = BenchmarkRunner(task, adapter, tmp_path / "runs").run()

    result = json.loads((tmp_path / "runs" / artifact.run_id / "result.json").read_text("utf-8"))
    assert REQUIRED_RESULT_KEYS <= set(result)

    events = RunRecorder.read_events(artifact.artifact_paths["events_jsonl"])
    assert [e["seq"] for e in events] == list(range(1, len(events) + 1))
    assert events[0]["event_type"] == "run_start"
    assert events[-1]["event_type"] == "run_end"

    types = [e["event_type"] for e in events]
    # every agent_action is immediately followed by its tool_result
    for i, t in enumerate(types):
        if t == "agent_action":
            assert types[i + 1] == "tool_result"
    assert types.count("agent_action") == artifact.tool_calls
