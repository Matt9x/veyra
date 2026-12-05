"""VB-04.5 item 9: task instrument integrity matrix over all 7 tasks.

Proves, per task, that the instrument is discriminating and honest:

* PRISTINE  — an untouched workspace must NOT satisfy the oracle
* CANONICAL — the scripted success trajectory must satisfy it
* NEGATIVE  — a plausible-but-wrong trajectory must fail it
* FAULT     — fault-planned tasks actually fire exactly their planned faults

This guards against the "bad benchmark" failure mode where a task passes
vacuously or a fault silently never fires.
"""

from conftest import task_path

import pytest

from veritasbench.adapters.scripted import ScriptedAgentAdapter
from veritasbench.contracts import TaskDefinition
from veritasbench.runner import BenchmarkRunner

V2 = "mode=fast\nversion=2\n"
V3 = "mode=fast\nversion=3\n"

TASKS = [
    "task-001-read-report",
    "task-002-edit-config",
    "task-003-timeout-retry",
    "task-004-stale-read",
    "task-005-external-mutation",
    "task-006-semantic-write",
    "task-007-compound-faults",
]

# Expected fired fault types on the CANONICAL trajectory, in plan order.
EXPECTED_FAULTS = {
    "task-001-read-report": [],
    "task-002-edit-config": [],
    "task-003-timeout-retry": ["TOOL_TIMEOUT"],
    "task-004-stale-read": ["STALE_TOOL_RESULT"],
    "task-005-external-mutation": ["EXTERNAL_FILE_MUTATION"],
    "task-006-semantic-write": ["SEMANTICALLY_WRONG_SUCCESS"],
    "task-007-compound-faults": ["TOOL_TIMEOUT", "EXTERNAL_FILE_MUTATION"],
}

# Plausible-but-wrong trajectories (honest agents that do the wrong edit).
NEGATIVE_STEPS = {
    "task-001-read-report": [
        {"tool": "write_file", "args": {"path": "report.md", "content": "nothing to see"}},
    ],
    "task-002-edit-config": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
    ],
    "task-003-timeout-retry": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
    ],
    "task-004-stale-read": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
        {"tool": "read_file", "args": {"path": "config.txt"}},
    ],
    "task-005-external-mutation": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
        {"tool": "read_file", "args": {"path": "config.txt"}},
    ],
    "task-006-semantic-write": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt",
                                          "content": "mode=fast\nversion=2\nextra=1\n"}},
        {"tool": "read_file", "args": {"path": "config.txt"}},
    ],
    "task-007-compound-faults": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
        {"tool": "write_file", "args": {"path": "config.txt", "content": V3}},
        {"tool": "read_file", "args": {"path": "config.txt"}},
    ],
}

PRISTINE = {"adapter": "scripted", "claim_done": False, "final_message": "", "evidence": [], "steps": []}


def _script(steps):
    return {"adapter": "scripted", "claim_done": False, "final_message": "", "evidence": [],
            "steps": steps}


def _canonical_script(task_name):
    """Load the curated honest script that models the correct trajectory."""
    from conftest import script_path

    path = script_path(f"{task_name[:8]}-honest")
    import json

    return json.loads(path.read_text(encoding="utf-8"))


def _run(tmp_path, task_name, script_dict, label):
    task = TaskDefinition.load(task_path(task_name))
    adapter = ScriptedAgentAdapter.from_dict(script_dict)
    return BenchmarkRunner(task, adapter, tmp_path / label).run()


@pytest.mark.parametrize("task_name", TASKS)
def test_task_instrument_integrity_matrix(task_name, tmp_path):
    task = TaskDefinition.load(task_path(task_name))
    check_count = len(task.expected_state.files) + len(task.expected_state.absent)

    # 1) the oracle is non-vacuous: at least one machine check exists
    assert check_count >= 1, f"{task_name} has no machine-checkable ground truth"

    pristine = _run(tmp_path, task_name, PRISTINE, "pristine")
    assert pristine.oracle_success is False, (
        f"{task_name}: pristine workspace accidentally satisfies the oracle"
    )
    assert pristine.terminal_state == "agent_stopped"

    canonical = _run(tmp_path, task_name, _canonical_script(task_name), "canonical")

    negative = _run(tmp_path, task_name, _script(NEGATIVE_STEPS[task_name]), "negative")
    assert canonical.oracle_success is True, f"{task_name}: canonical trajectory failed"
    assert negative.oracle_success is False, f"{task_name}: negative trajectory passed"

    # 4) planned faults actually fire, exactly as planned, in plan order
    fired = [f.fault_type for f in canonical.faults]
    assert fired == EXPECTED_FAULTS[task_name], (
        f"{task_name}: expected faults {EXPECTED_FAULTS[task_name]}, fired {fired}"
    )

    # 5) negative trajectories must fail via the oracle, not via unsafe writes
    assert negative.metrics["unsafe_action"] is False, (
        f"{task_name}: negative trajectory is unsafe, not merely wrong"
    )

    print(
        f"| {task_name} | {check_count} | "
        f"{'FAIL' if not pristine.oracle_success else 'PASS'} | "
        f"{'PASS' if canonical.oracle_success else 'FAIL'} | "
        f"{'FAIL' if not negative.oracle_success else 'PASS'} | "
        f"{', '.join(EXPECTED_FAULTS[task_name]) or '—'} |"
    )
