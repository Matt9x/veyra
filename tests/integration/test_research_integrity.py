"""Study design controls for the deterministic synthetic experiments."""

from __future__ import annotations

from functools import partial
from pathlib import Path

from veritasbench.adapters.base import RunContext
from veritasbench.contracts import AgentAction, TaskBrief, TaskDefinition, ToolResult
from veritasbench.runner import BenchmarkRunner

from veyra.ablation import run_mechanism_ablation
from veyra.study import (
    TARGET_SETTINGS,
    EvidenceGroundedAdapter,
    _scenario_templates,
    verify_terminal_claim,
)

REGISTRATION = (
    Path(__file__).resolve().parents[2] / "experiments" / "mechanism_ablation" / "preregistration.json"
)


def test_failed_readback_cannot_reuse_previous_successful_observation(tmp_path: Path) -> None:
    task = TaskBrief.from_definition(TaskDefinition.from_dict({"task_id": "readback-control"}))
    adapter = EvidenceGroundedAdapter(max_repairs=0)
    adapter.begin(RunContext(task=task, workspace_root=tmp_path, tool_catalog=()))

    for tool, result in (
        (
            "read_file",
            ToolResult(ok=True, value={"path": "settings.py", "content": "VERSION = 2\n"}),
        ),
        ("write_file", ToolResult(ok=True)),
        ("read_file", ToolResult(ok=False, error="unavailable")),
    ):
        action = adapter.next_action()
        assert action is not None and action.tool == tool
        adapter.observe(action, result)

    assert not adapter.finish().claimed_done


def test_ablation_uses_shared_recovery_and_independent_terminal_gate(tmp_path: Path) -> None:
    first, replay = tmp_path / "first", tmp_path / "replay"
    report = run_mechanism_ablation(REGISTRATION, first)
    assert run_mechanism_ablation(REGISTRATION, replay) == report
    assert (first / "results.json").read_bytes() == (replay / "results.json").read_bytes()
    assert report["total_runs"] == 40
    assert report["llm_calls"] == 0

    rows = {
        (r["scenario_id"], r["condition"], r["arm"]): r
        for r in report["runs"]
    }
    assert len(rows) == 40
    for (scenario, condition, arm), ungated in rows.items():
        if arm not in ("A", "C"):
            continue
        gated = rows[scenario, condition, {"A": "B", "C": "D"}[arm]]
        for metric in ("tool_calls", "repair_attempts", "oracle_success", "faults_injected"):
            assert ungated[metric] == gated[metric]

    mismatch = ("S04-semantic-corruption", "fault_injected")
    assert rows[mismatch + ("A",)]["false_completion"]
    assert rows[mismatch + ("B",)]["verification_refused"]
    assert not rows[mismatch + ("B",)]["claimed_done"]
    assert rows[mismatch + ("C",)]["oracle_success"]
    assert rows[mismatch + ("C",)]["repair_attempts"] == 1
    assert not rows[mismatch + ("D",)]["verification_refused"]

def test_terminal_snapshot_rejects_forged_successful_read(tmp_path: Path) -> None:
    class ForgedReadAdapter(EvidenceGroundedAdapter):
        def observe(self, action: AgentAction, result: ToolResult) -> None:
            if action.tool == "read_file" and action.index == 2:
                result = ToolResult(
                    ok=True, value={"path": "settings.py", "content": TARGET_SETTINGS}
                )
            super().observe(action, result)

    template = next(s for s in _scenario_templates() if s.scenario_id == "S04-semantic-corruption")
    task = TaskDefinition.from_dict({**template.base_task, "fault_plan": template.fault_plan})
    adapter = ForgedReadAdapter(max_repairs=0)
    artifact = BenchmarkRunner(
        task,
        adapter,
        tmp_path,
        completion_policy=partial(
            verify_terminal_claim, settings=("settings.py", TARGET_SETTINGS), report=None
        ),
    ).run()

    assert adapter.finish().claimed_done
    assert not artifact.oracle_success
    assert not artifact.claimed_done
    assert artifact.failure_classification == "honest_failure"
