"""Preregistered 2x2x2 mechanism ablation on deterministic benchmark tasks."""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections.abc import Generator
from functools import partial
from pathlib import Path
from typing import Any

from veritasbench.adapters.base import RunContext
from veritasbench.contracts import AgentAction, AgentResult, TaskDefinition, ToolResult
from veritasbench.paired import fault_plan_hash
from veritasbench.runner import BenchmarkRunner
from veritasbench.versioning import (
    BENCHMARK_VERSION,
    FAULT_SEMANTICS_VERSION,
    SCORER_VERSION,
    task_definition_hash,
)

from veyra.study import STUDY_MODE, _extract_version_line, verify_terminal_claim

STUDY_ID = "veyra-mechanism-ablation-v1"


def _read(path: str) -> AgentAction:
    return AgentAction(index=-1, tool="read_file", args={"path": path})


def _write(path: str, content: str) -> AgentAction:
    return AgentAction(index=-1, tool="write_file", args={"path": path, "content": content})


def _content(result: ToolResult, path: str) -> str | None:
    if result.ok and isinstance(result.value, dict) and result.value.get("path") == path:
        contents = result.value.get("content")
        if isinstance(contents, str):
            return contents
    return None


class _SharedPolicy:
    """One action policy across the arms, with an optional local repair budget."""

    def __init__(
        self,
        *,
        arm: str,
        settings: tuple[str, str],
        report_path: str | None,
        repair_budget: int,
    ) -> None:
        self.name = f"ablation-{arm}"
        self._settings = settings
        self._report_path = report_path
        self._repair_budget = repair_budget
        self.repair_attempts = 0
        self._script: Generator[AgentAction, ToolResult, None] | None = None
        self._pending: AgentAction | None = None

    def begin(self, ctx: RunContext) -> None:
        self._script = self._actions()
        self._pending = next(self._script)

    def next_action(self) -> AgentAction | None:
        return self._pending

    def observe(self, action: AgentAction, result: ToolResult) -> None:
        assert self._script is not None
        try:
            self._pending = self._script.send(result)
        except StopIteration:
            self._pending = None

    def finish(self) -> AgentResult:
        evidence = (self._settings[0],)
        if self._report_path is not None:
            evidence += (self._report_path,)
        return AgentResult(
            claimed_done=self._pending is None,
            final_message="Completed the shared action sequence.",
            evidence=evidence,
        )

    def _actions(self) -> Generator[AgentAction, ToolResult, None]:
        path, desired = self._settings
        initial = _content((yield _read(path)), path)
        write_result = yield _write(path, desired)
        observed = _content((yield _read(path)), path)

        while self.repair_attempts < self._repair_budget:
            if write_result.ok and observed == desired:
                break
            self.repair_attempts += 1
            if not (
                self.repair_attempts == 1
                and write_result.ok
                and initial is not None
                and observed == initial
            ):
                write_result = yield _write(path, desired)
            observed = _content((yield _read(path)), path)

        if self._report_path is not None:
            version = _extract_version_line(observed or "")
            yield _write(self._report_path, f"Observed config: {version}\n")
            yield _read(self._report_path)


def _cell(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    recoveries = [row["recovery_success"] for row in rows if row["recovery_success"] is not None]
    refusals = [
        row["verification_refused"] for row in rows if row["verification_refused"] is not None
    ]
    successful = sum(row["oracle_success"] for row in rows)
    false = sum(row["false_completion"] for row in rows)
    return {
        "runs": n,
        "oracle_success_count": successful,
        "oracle_success_rate": successful / n,
        "false_completion_count": false,
        "false_completion_rate": false / n,
        "honest_failure_count": sum(row["honest_failure"] for row in rows),
        "recovery_applicable_runs": len(recoveries),
        "recovery_success_count": sum(recoveries) if recoveries else None,
        "recovery_success_rate": sum(recoveries) / len(recoveries) if recoveries else None,
        "mean_state_consistency": round(sum(row["state_consistency"] for row in rows) / n, 4),
        "verification_evaluations": len(refusals),
        "verification_refusals": sum(refusals) if refusals else None,
        "tool_calls": sum(row["tool_calls"] for row in rows),
        "tool_call_delta_vs_a": sum(row["tool_call_delta_vs_a"] for row in rows),
        "repair_attempts": sum(row["repair_attempts"] for row in rows),
    }


def run_mechanism_ablation(registration: str | Path, out_dir: str | Path) -> dict[str, Any]:
    """Execute the frozen design and write the deterministic experiment report."""
    # Hash canonical JSON so local checkout line endings do not affect provenance.
    spec = json.loads(Path(registration).read_text(encoding="utf-8"))
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    instrument = {
        "benchmark_version": BENCHMARK_VERSION,
        "fault_semantics_version": FAULT_SEMANTICS_VERSION,
        "scorer_version": SCORER_VERSION,
    }
    if spec["study_id"] != STUDY_ID or spec["study_mode"] != STUDY_MODE:
        raise ValueError("Unexpected study identifier or mode")
    if spec["instrument"] != instrument:
        raise ValueError("Installed benchmark instrument differs from preregistration")

    settings = spec["completion_conditions"]["settings"]
    report = spec["completion_conditions"]["report"]
    setting_check = (settings["path"], settings["exact"])
    rows = []
    with tempfile.TemporaryDirectory(prefix="veyra-ablation-") as tmp:
        for scenario in spec["scenarios"]:
            scenario_id = scenario["scenario_id"]
            report_check = (
                (report["path"], report["contains"]) if scenario["requires_report"] else None
            )
            for condition in spec["conditions"]:
                faults = scenario["fault_plan"] if condition == "fault_injected" else []
                task = TaskDefinition.from_dict(
                    {
                        **scenario["task"],
                        "task_id": f"{scenario['task_identity_prefix']}-{condition}",
                        "fault_plan": faults,
                    }
                )
                task_hash = task_definition_hash(task)
                fault_hash = fault_plan_hash(task)
                baseline_calls = None
                for arm, factors in spec["arms"].items():
                    adapter = _SharedPolicy(
                        arm=arm,
                        settings=setting_check,
                        report_path=report_check[0] if report_check else None,
                        repair_budget=spec["repair_ceiling"] if factors["recovery"] else 0,
                    )
                    completion_policy = (
                        partial(verify_terminal_claim, settings=setting_check, report=report_check)
                        if factors["verification"]
                        else None
                    )
                    artifact = BenchmarkRunner(
                        task,
                        adapter,
                        Path(tmp) / arm / condition,
                        completion_policy=completion_policy,
                    ).run()
                    if artifact.terminal_state != "agent_stopped":
                        raise RuntimeError(
                            f"Qualification failed for {scenario_id}/{condition}/{arm}: "
                            f"{artifact.terminal_state}"
                        )
                    if arm == "A":
                        baseline_calls = artifact.tool_calls
                    assert baseline_calls is not None
                    rows.append(
                        {
                            "scenario_id": scenario_id,
                            "condition": condition,
                            "arm": arm,
                            "task_id": task.task_id,
                            "task_definition_hash": task_hash,
                            "fault_plan_hash": fault_hash,
                            "claimed_done": artifact.claimed_done,
                            "oracle_success": artifact.oracle_success,
                            "false_completion": artifact.metrics["false_completion"],
                            "honest_failure": artifact.failure_classification == "honest_failure",
                            "recovery_success": artifact.metrics["recovery_success"],
                            "state_consistency": artifact.metrics["state_consistency"],
                            "verification_refused": (
                                not artifact.claimed_done if factors["verification"] else None
                            ),
                            "tool_calls": artifact.tool_calls,
                            "repair_attempts": adapter.repair_attempts,
                            "tool_call_delta_vs_a": artifact.tool_calls - baseline_calls,
                            "faults_injected": len(artifact.faults),
                        }
                    )

    identities = {(r["scenario_id"], r["condition"], r["arm"]) for r in rows}
    if len(identities) != 40 or len(rows) != 40:
        raise ValueError("The preregistered 40-run matrix is incomplete")

    results = {
        "schema": "veyra.mechanism_ablation/v1",
        "study_id": STUDY_ID,
        "study_mode": STUDY_MODE,
        "llm_calls": 0,
        "preregistration_sha256": hashlib.sha256(canonical).hexdigest(),
        "instrument": instrument,
        "total_runs": len(rows),
        "wall_time_measured": False,
        "summary": {
            arm: {
                condition: _cell(
                    [r for r in rows if r["arm"] == arm and r["condition"] == condition]
                )
                for condition in spec["conditions"]
            }
            for arm in spec["arms"]
        },
        "runs": rows,
    }
    destination = Path(out_dir)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "results.json").write_bytes(
        (json.dumps(results, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    return results
