"""Gate D: same task + same seed reproduces the identical fault sequence."""

from conftest import script_path, task_path

from veritasbench.adapters.scripted import ScriptedAgentAdapter
from veritasbench.contracts import TaskDefinition
from veritasbench.recorder import RunRecorder
from veritasbench.runner import BenchmarkRunner


def _run_once(tmp_path, label):
    task = TaskDefinition.load(task_path("task-007-compound-faults"))
    adapter = ScriptedAgentAdapter.from_script_file(script_path("task-007-honest"))
    return BenchmarkRunner(task, adapter, tmp_path / label).run()


def test_same_seed_reproduces_identical_fault_sequence(tmp_path):
    first = _run_once(tmp_path, "a")
    second = _run_once(tmp_path, "b")

    assert len(first.faults) == 2  # F01 + F03
    assert [f.fault_type for f in first.faults] == [
        "TOOL_TIMEOUT",
        "EXTERNAL_FILE_MUTATION",
    ]
    assert [f.to_dict() for f in first.faults] == [f.to_dict() for f in second.faults]


def test_same_seed_reproduces_identical_action_and_event_sequence(tmp_path):
    first = _run_once(tmp_path, "a")
    second = _run_once(tmp_path, "b")

    events_a = RunRecorder.read_events(first.artifact_paths["events_jsonl"])
    events_b = RunRecorder.read_events(second.artifact_paths["events_jsonl"])
    strip = lambda events: [{k: v for k, v in e.items() if k != "timestamp"} for e in events]
    assert strip(events_a) == strip(events_b)

    for a, b in zip(first.faults, second.faults):
        assert a.injection_index == b.injection_index
        assert a.original_value == b.original_value
        assert a.injected_value == b.injected_value
