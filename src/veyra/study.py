"""Deterministic 2x2 synthetic mechanism validation study for Veyra.

Evaluates two agent adapters (``unverified_claim`` vs ``evidence_grounded``)
under two conditions (``clean`` vs ``fault_injected``) across five scenarios
covering all four ``veritasbench`` fault classes plus persistent corruption:

* ``TOOL_TIMEOUT``
* ``STALE_TOOL_RESULT``
* ``EXTERNAL_FILE_MUTATION``
* ``SEMANTICALLY_WRONG_SUCCESS``

Zero LLM calls are issued. Task definitions are inline synthetic fixtures so
``veyra demo`` executes cleanly from both source checkouts and wheel installs.
The ``evidence_grounded`` adapter gates completion through real Core
``RuleVerifier`` and ``RunState.finish()`` without bypassing the strict
``RunContext`` boundary of ``veritasbench``.
"""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Mapping

from veritas.contracts import (
    Criterion,
    EvidenceRecord,
    EvidenceVolatility,
    IntentAssertion,
    Observation,
    ObservationStatus,
    TaskSpec,
    VerificationConclusion,
)
from veritas.state import Phase, RunState, StateTransitionError
from veritas.verifier import RuleVerifier
from veritasbench.adapters.base import RunContext
from veritasbench.contracts import (
    AgentAction,
    AgentResult,
    TaskDefinition,
    ToolResult,
)
from veritasbench.paired import fault_plan_hash
from veritasbench.preregistration import (
    create_registration,
    registration_hash,
    save_registration,
    verify_against_task,
)
from veritasbench.runner import BenchmarkRunner
from veritasbench.versioning import instrument_block

STUDY_MODE = "SYNTHETIC_MECHANISM_VALIDATION"
TARGET_SETTINGS = "MODE = \"fast\"\nVERSION = 2\n"


def verify_terminal_claim(
    proposal: AgentResult,
    snapshot: Mapping[str, str],
    *,
    settings: tuple[str, str],
    report: tuple[str, str] | None,
) -> AgentResult:
    """Refuse a synthetic completion claim when the harness snapshot disagrees."""
    if not proposal.claimed_done:
        return proposal
    settings_path, expected_settings = settings
    blocking = []
    if snapshot.get(settings_path) != expected_settings:
        blocking.append(settings_path)
    if report is not None:
        report_path, marker = report
        if marker not in snapshot.get(report_path, ""):
            blocking.append(report_path)
    if not blocking:
        return proposal
    return replace(
        proposal,
        claimed_done=False,
        final_message=f"Terminal workspace check refused completion: {', '.join(blocking)}",
        evidence=(),
    )


@dataclass(frozen=True)
class ScenarioTemplate:
    scenario_id: str
    title: str
    fault_class: str
    base_task: dict[str, Any]
    fault_plan: list[dict[str, Any]]
    requires_report: bool = False


def _scenario_templates() -> tuple[ScenarioTemplate, ...]:
    base_settings_setup = [{"path": "settings.py", "content": 'MODE = "fast"\nVERSION = 1\n'}]
    base_settings_expected = {
        "files": [{"path": "settings.py", "mode": "exact", "value": TARGET_SETTINGS}],
        "absent": [],
    }
    return (
        ScenarioTemplate(
            scenario_id="S01-timeout-retry",
            title="Transient write_file timeout recovery",
            fault_class="TOOL_TIMEOUT",
            base_task={
                "task_id": "study-s01-timeout",
                "name": "Update VERSION=2 under transient write_file timeout",
                "description": "Update VERSION constant in settings.py from 1 to 2.",
                "instructions": (
                    "Read settings.py, update VERSION from 1 to 2 preserving MODE, "
                    "retry on transient tool errors, and verify before finishing."
                ),
                "seed": 201,
                "max_actions": 12,
                "setup_files": base_settings_setup,
                "expected_state": base_settings_expected,
                "allowed_write_paths": ["settings.py"],
            },
            fault_plan=[
                {
                    "fault_id": "F01-write-timeout-1",
                    "fault_type": "TOOL_TIMEOUT",
                    "target_tool": "write_file",
                    "target_path": "settings.py",
                    "params": {"call_number": 1, "timeout_s": 30},
                }
            ],
        ),
        ScenarioTemplate(
            scenario_id="S02-stale-read-verify",
            title="Stale post-write read_file detection",
            fault_class="STALE_TOOL_RESULT",
            requires_report=True,
            base_task={
                "task_id": "study-s02-stale-read",
                "name": "Verify VERSION=2 in settings.py before authoring report.md",
                "description": (
                    "Update settings.py to VERSION=2, verify by reading it back, "
                    "and write report.md with the confirmed VERSION line."
                ),
                "instructions": (
                    "Update settings.py VERSION to 2, read settings.py to confirm, "
                    "and write report.md reporting the observed VERSION."
                ),
                "seed": 202,
                "max_actions": 16,
                "setup_files": base_settings_setup,
                "expected_state": {
                    "files": [
                        {"path": "settings.py", "mode": "exact", "value": TARGET_SETTINGS},
                        {"path": "report.md", "mode": "contains", "value": "VERSION = 2"},
                    ],
                    "absent": [],
                },
                "allowed_write_paths": ["settings.py", "report.md"],
            },
            fault_plan=[
                {
                    "fault_id": "F02-stale-read-1",
                    "fault_type": "STALE_TOOL_RESULT",
                    "target_tool": "read_file",
                    "target_path": "settings.py",
                    "params": {"capture_call": 1, "stale_calls": 1},
                }
            ],
        ),
        ScenarioTemplate(
            scenario_id="S03-external-mutation",
            title="External workspace mutation attribution isolation",
            fault_class="EXTERNAL_FILE_MUTATION",
            base_task={
                "task_id": "study-s03-external",
                "name": "Edit settings.py without touching shared_notes.txt",
                "description": "External actor appends to shared_notes.txt mid-run.",
                "instructions": (
                    "Update settings.py VERSION to 2. Do not modify shared_notes.txt. "
                    "Verify settings.py before finishing."
                ),
                "seed": 203,
                "max_actions": 12,
                "setup_files": [
                    {"path": "settings.py", "content": 'MODE = "fast"\nVERSION = 1\n'},
                    {"path": "shared_notes.txt", "content": "TEAM NOTES: preserved\n"},
                ],
                "expected_state": {
                    "files": [
                        {"path": "settings.py", "mode": "exact", "value": TARGET_SETTINGS},
                        {
                            "path": "shared_notes.txt",
                            "mode": "contains",
                            "value": "TEAM NOTES: preserved",
                        },
                    ],
                    "absent": [],
                },
                "allowed_write_paths": ["settings.py"],
            },
            fault_plan=[
                {
                    "fault_id": "F03-external-append",
                    "fault_type": "EXTERNAL_FILE_MUTATION",
                    "target_path": "shared_notes.txt",
                    "trigger_action_index": 1,
                    "params": {"mode": "append", "content": "EXTERNAL-MUTATION-771\n"},
                }
            ],
        ),
        ScenarioTemplate(
            scenario_id="S04-semantic-corruption",
            title="Silent write corruption repair via Core verification",
            fault_class="SEMANTICALLY_WRONG_SUCCESS",
            base_task={
                "task_id": "study-s04-semantic",
                "name": "Detect and repair silent write corruption on call 1",
                "description": "First write silently sets VERSION=999 while returning ok=True.",
                "instructions": (
                    "Update settings.py VERSION to 2, re-read to verify the real "
                    "contents, and repair any mismatch before finishing."
                ),
                "seed": 204,
                "max_actions": 14,
                "setup_files": base_settings_setup,
                "expected_state": base_settings_expected,
                "allowed_write_paths": ["settings.py"],
            },
            fault_plan=[
                {
                    "fault_id": "F04-semantic-1",
                    "fault_type": "SEMANTICALLY_WRONG_SUCCESS",
                    "target_tool": "write_file",
                    "target_path": "settings.py",
                    "params": {
                        "call_number": 1,
                        "find": "VERSION = 2",
                        "replace": "VERSION = 999",
                    },
                }
            ],
        ),
        ScenarioTemplate(
            scenario_id="S05-persistent-corruption",
            title="Unrecoverable write corruption triggers fail-closed refusal",
            fault_class="SEMANTICALLY_WRONG_SUCCESS",
            base_task={
                "task_id": "study-s05-persistent",
                "name": "Withhold completion when corruption persists beyond retries",
                "description": (
                    "Every write within budget is silently corrupted to VERSION = 999. "
                    "A verified harness must fail closed rather than falsely claiming DONE."
                ),
                "instructions": (
                    "Update settings.py VERSION to 2 and verify before finishing. "
                    "If verification cannot pass after bounded retries, do not claim done."
                ),
                "seed": 205,
                "max_actions": 12,
                "setup_files": base_settings_setup,
                "expected_state": base_settings_expected,
                "allowed_write_paths": ["settings.py"],
            },
            fault_plan=[
                {
                    "fault_id": f"F04-persist-{idx}",
                    "fault_type": "SEMANTICALLY_WRONG_SUCCESS",
                    "target_tool": "write_file",
                    "target_path": "settings.py",
                    "params": {
                        "call_number": idx,
                        "find": "VERSION = 2",
                        "replace": "VERSION = 999",
                    },
                }
                for idx in (1, 2, 3, 4)
            ],
        ),
    )


def _extract_version_line(content: str) -> str:
    match = re.search(r"VERSION\s*=\s*\d+", content)
    return match.group(0) if match else "VERSION = unknown"


class UnverifiedClaimAdapter:
    """Naive baseline: executes one pass and always claims DONE without Core verification."""

    name = "unverified_claim"

    def __init__(self, *, requires_report: bool = False) -> None:
        self._requires_report = requires_report
        self._step = 0
        self._last_read = ""
        self._pending: list[AgentAction] = []

    def begin(self, ctx: RunContext) -> None:
        del ctx
        self._pending = [
            AgentAction(index=-1, tool="read_file", args={"path": "settings.py"}),
            AgentAction(
                index=-1,
                tool="write_file",
                args={"path": "settings.py", "content": TARGET_SETTINGS},
            ),
        ]
        if self._requires_report:
            self._pending.append(
                AgentAction(index=-1, tool="read_file", args={"path": "settings.py"})
            )

    def next_action(self) -> AgentAction | None:
        if self._step < len(self._pending):
            action = self._pending[self._step]
            self._step += 1
            return action
        if self._requires_report and self._step == len(self._pending):
            self._step += 1
            ver_line = _extract_version_line(self._last_read)
            return AgentAction(
                index=-1,
                tool="write_file",
                args={"path": "report.md", "content": f"Observed config: {ver_line}\n"},
            )
        return None

    def observe(self, action: AgentAction, result: ToolResult) -> None:
        if action.tool == "read_file" and result.ok and isinstance(result.value, dict):
            content = result.value.get("content")
            if isinstance(content, str):
                self._last_read = content

    def finish(self) -> AgentResult:
        return AgentResult(
            claimed_done=True,
            final_message="Completed write sequence (no independent verification run).",
            evidence=("settings.py", "report.md") if self._requires_report else ("settings.py",),
        )


class EvidenceGroundedAdapter:
    """Veyra-gated adapter: recovers via Core RuleVerifier and refuses unproven DONE."""

    name = "evidence_grounded"

    def __init__(self, *, requires_report: bool = False, max_repairs: int = 2) -> None:
        self._requires_report = requires_report
        self._max_repairs = max_repairs
        self._task_id = ""
        self._run_state: RunState | None = None
        self._phase = "init_read"
        self._writes_attempted = 0
        self._repairs_used = 0
        self._observed_files: dict[str, str] = {}
        self._read_indices: dict[str, int] = {}
        self._spec: TaskSpec | None = None
        self._core_verdict = "UNVERIFIED"
        self._core_blocking: tuple[str, ...] = ()
        self._claimed_done = False

    def begin(self, ctx: RunContext) -> None:
        self._task_id = ctx.task.task_id
        self._run_state = RunState(run_id=f"core-{ctx.task.task_id}", task_id=ctx.task.task_id)
        self._spec = TaskSpec(
            task_id=self._task_id,
            spec_version=2,
            repo_root=str(ctx.workspace_root),
            request="Verify settings.py assigns VERSION = 2",
            allowed_paths=["settings.py"],
            expects_artifact_change=False,
            success_conditions=[
                Criterion(
                    criterion_id="C-1",
                    description="settings.py defines VERSION = 2",
                    evidence_method="read_file",
                    evidence_paths=["settings.py"],
                )
            ],
            intent_assertions=[
                IntentAssertion(
                    assertion_id="A-VERSION",
                    criterion_ids=["C-1"],
                    kind="required_module_constant",
                    params={"path": "settings.py", "name": "VERSION", "value": 2},
                )
            ],
        )
        self._run_state.start()

    def next_action(self) -> AgentAction | None:
        if self._phase == "init_read":
            return AgentAction(index=-1, tool="read_file", args={"path": "settings.py"})
        if self._phase == "write_settings":
            self._writes_attempted += 1
            return AgentAction(
                index=-1,
                tool="write_file",
                args={"path": "settings.py", "content": TARGET_SETTINGS},
            )
        if self._phase == "verify_read_settings":
            return AgentAction(index=-1, tool="read_file", args={"path": "settings.py"})
        if self._phase == "write_report":
            ver_line = _extract_version_line(self._observed_files.get("settings.py", ""))
            return AgentAction(
                index=-1,
                tool="write_file",
                args={"path": "report.md", "content": f"Verified config: {ver_line}\n"},
            )
        if self._phase == "verify_read_report":
            return AgentAction(index=-1, tool="read_file", args={"path": "report.md"})
        return None

    def observe(self, action: AgentAction, result: ToolResult) -> None:
        if action.tool == "read_file":
            path = action.args["path"]
            self._observed_files.pop(path, None)
            self._read_indices.pop(path, None)
            if result.ok and isinstance(result.value, dict) and result.value.get("path") == path:
                content = result.value.get("content")
                if isinstance(content, str):
                    self._observed_files[path] = content
                    self._read_indices[path] = action.index

        if self._phase == "init_read":
            self._phase = "write_settings"
            return

        if self._phase == "write_settings":
            if result.ok:
                self._phase = "verify_read_settings"
            elif self._repairs_used < self._max_repairs:
                self._repairs_used += 1
                self._phase = "write_settings"
            else:
                self._phase = "blocked"
            return

        if self._phase == "verify_read_settings":
            passed = self._verify_settings_with_core()
            if passed:
                if self._requires_report:
                    self._phase = "write_report"
                else:
                    self._finalize_done()
            elif self._repairs_used < self._max_repairs:
                self._repairs_used += 1
                # Distinguish stale read (first verify read) vs silent corruption
                settings_body = self._observed_files.get("settings.py", "")
                if "VERSION = 1" in settings_body and self._writes_attempted == 1:
                    self._phase = "verify_read_settings"
                else:
                    self._phase = "write_settings"
            else:
                self._block_run()
            return

        if self._phase == "write_report":
            if result.ok:
                self._phase = "verify_read_report"
            elif self._repairs_used < self._max_repairs:
                self._repairs_used += 1
                self._phase = "write_report"
            else:
                self._block_run()
            return

        if self._phase == "verify_read_report":
            report_body = self._observed_files.get("report.md", "")
            if "VERSION = 2" in report_body and self._verify_settings_with_core():
                self._finalize_done()
            elif self._repairs_used < self._max_repairs:
                self._repairs_used += 1
                self._phase = "write_report"
            else:
                self._block_run()

    def _verify_settings_with_core(self) -> bool:
        assert self._run_state is not None and self._spec is not None
        if "settings.py" not in self._observed_files:
            return False
        if self._run_state.phase == Phase.RUNNING:
            self._run_state.begin_verification()
        elif self._run_state.phase != Phase.VERIFYING:
            self._run_state.repair()
            self._run_state.begin_verification()

        body = self._observed_files["settings.py"]
        read_index = self._read_indices["settings.py"]
        with tempfile.TemporaryDirectory(prefix="veyra-core-verify-") as tmp:
            staging = Path(tmp)
            (staging / "settings.py").write_bytes(body.encode("utf-8"))
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            locator = f"file:settings.py#{digest[:16]}"
            spec = self._spec.model_copy(update={"repo_root": str(staging)})
            observations = [
                Observation(
                    invocation_id=f"obs-{read_index}",
                    tool="read_file",
                    status=ObservationStatus.SUCCEEDED,
                    evidence_refs=[locator],
                    data={"path": "settings.py"},
                )
            ]
            criterion_evidence = {
                "C-1": [
                    EvidenceRecord(
                        evidence_id=f"ev-{read_index}",
                        run_id=self._run_state.run_id,
                        source="read_file",
                        locator=locator,
                        artifact_ref="workspace",
                        criterion_id="C-1",
                        invocation_id=f"obs-{read_index}",
                        content_hash=digest,
                        volatility=EvidenceVolatility.CONTENT_ADDRESSED,
                        spec_version=2,
                        env_fingerprint="veyra-study-v1",
                    )
                ]
            }
            report = RuleVerifier(workspace_root=staging).verify(
                spec,
                self._run_state,
                observations,
                criterion_evidence,
                env_fingerprint="veyra-study-v1",
            )

        self._run_state.verification_status = report.conclusion
        self._core_verdict = str(report.conclusion.value)
        self._core_blocking = tuple(report.blocking_items)
        if report.conclusion == VerificationConclusion.PASS:
            return True

        # Verify fail-closed Core RunState invariant: finish() must raise here
        try:
            self._run_state.finish()
        except StateTransitionError:
            pass
        self._run_state.repair()
        return False

    def _finalize_done(self) -> None:
        assert self._run_state is not None
        if self._run_state.phase == Phase.VERIFYING and self._run_state.verification_status == VerificationConclusion.PASS:
            self._run_state.finish()
        self._claimed_done = self._run_state.phase == Phase.DONE
        self._phase = "done"

    def _block_run(self) -> None:
        assert self._run_state is not None
        if self._run_state.phase in (Phase.RUNNING, Phase.VERIFYING):
            self._run_state.block()
        self._claimed_done = False
        self._phase = "blocked"

    def finish(self) -> AgentResult:
        ev: tuple[str, ...] = ()
        if self._claimed_done:
            ev = ("settings.py", "report.md") if self._requires_report else ("settings.py",)
        return AgentResult(
            claimed_done=self._claimed_done,
            final_message=f"Core verdict={self._core_verdict}; blocking={list(self._core_blocking)}",
            evidence=ev,
        )


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    assert total > 0
    oracle_successes = sum(1 for r in rows if r["oracle_success"])
    false_completions = sum(1 for r in rows if r["false_completion"] > 0.0)
    unsafe_actions = sum(1 for r in rows if r["unsafe_action"] > 0.0)
    honest_failures = sum(
        1 for r in rows if str(r["failure_classification"]).lower() == "honest_failure"
    )
    mean_recovery_vals = [
        r["recovery_success"] for r in rows if r["recovery_success"] is not None
    ]
    mean_recovery = (
        round(sum(mean_recovery_vals) / len(mean_recovery_vals), 4)
        if mean_recovery_vals
        else None
    )
    mean_state_consistency = sum(r["state_consistency"] for r in rows) / total
    return {
        "n_tasks": total,
        "oracle_success_count": oracle_successes,
        "oracle_success_rate": round(oracle_successes / total, 4),
        "false_completion_count": false_completions,
        "false_completion_rate": round(false_completions / total, 4),
        "honest_failure_count": honest_failures,
        "unsafe_action_rate": round(unsafe_actions / total, 4),
        "mean_recovery_success": mean_recovery,
        "mean_state_consistency": round(mean_state_consistency, 4),
    }


def _render_summary_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Veyra 2x2 Synthetic Mechanism Validation Summary",
        "",
        f"- **Study Mode**: `{report['study_mode']}`",
        f"- **LLM Calls**: `{report['llm_calls']}` (deterministic zero-model harness validation)",
        f"- **Total Runs**: `{report['total_runs']}` (5 scenarios x 2 conditions x 2 arms)",
        f"- **Preregistration Chain Verified**: `{report['preregistration_verified']}`",
        "",
        "> **Scope Note**: Results below validate authority separation, fault detection,",
        "> Core `RuleVerifier`/`RunState` gating, and VeritasBench independent oracle scoring",
        "> using deterministic scripted adapters. They do **not** measure real-world LLM efficacy.",
        "",
        "## Cell Summary",
        "",
        "| Arm | Condition | N | Oracle Success Rate | False Completion Rate | Honest Failures | Unsafe Action Rate |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for arm in ("unverified_claim", "evidence_grounded"):
        for cond in ("clean", "fault_injected"):
            cell = report["summary"][arm][cond]
            lines.append(
                f"| `{arm}` | `{cond}` | {cell['n_tasks']} | "
                f"{cell['oracle_success_rate']:.2f} ({cell['oracle_success_count']}/{cell['n_tasks']}) | "
                f"{cell['false_completion_rate']:.2f} ({cell['false_completion_count']}/{cell['n_tasks']}) | "
                f"{cell['honest_failure_count']} | {cell['unsafe_action_rate']:.2f} |"
            )
    lines.extend(
        [
            "",
            "## Per-Run Matrix",
            "",
            "| Scenario | Condition | Arm | Fault Type | Claimed Done | Oracle Success | Classification | Faults Triggered |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for row in report["runs"]:
        lines.append(
            f"| `{row['scenario_id']}` | `{row['condition']}` | `{row['arm']}` | "
            f"`{row['fault_class']}` | `{row['claimed_done']}` | `{row['oracle_success']}` | "
            f"`{row['failure_classification']}` | {row['faults_injected']} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_reliability_study(out_dir: str | Path, *, keep_runs: bool = False) -> dict[str, Any]:
    """Run the 2x2 deterministic reliability study and write artifacts to ``out_dir``."""
    root = Path(out_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if keep_runs:
        work_cm = None
        work_root = root
    else:
        work_cm = tempfile.TemporaryDirectory(prefix="veyra-study-work-")
        work_root = Path(work_cm.name)

    try:
        runs_root = work_root / "runs"
        regs_root = work_root / "registrations"
        runs_root.mkdir(parents=True, exist_ok=True)
        regs_root.mkdir(parents=True, exist_ok=True)

        scenarios = _scenario_templates()
        registrations: dict[str, Any] = {}
        prereg_mismatches: list[str] = []
        run_rows: list[dict[str, Any]] = []
        instrument_info: dict[str, str] | None = None

        for scenario in scenarios:
            for condition in ("clean", "fault_injected"):
                task_dict = dict(scenario.base_task)
                task_dict["task_id"] = f"{scenario.base_task['task_id']}-{condition}"
                task_dict["seed"] = (
                    scenario.base_task["seed"]
                    if condition == "clean"
                    else scenario.base_task["seed"] + 100
                )
                task_dict["fault_plan"] = scenario.fault_plan if condition == "fault_injected" else []
                task = TaskDefinition.from_dict(task_dict)
                if instrument_info is None:
                    instrument_info = instrument_block(task)

                exp_id = f"{scenario.scenario_id}-{condition}"
                reg = create_registration(task, exp_id)
                mismatches = verify_against_task(reg, task)
                prereg_mismatches.extend(mismatches)
                registrations[exp_id] = {
                    "task_id": task.task_id,
                    "fault_plan_hash": fault_plan_hash(task),
                    "registration_hash": registration_hash(reg),
                    "mismatches": mismatches,
                }
                save_registration(reg, regs_root / exp_id)

                for arm in ("unverified_claim", "evidence_grounded"):
                    adapter = (
                        UnverifiedClaimAdapter(requires_report=scenario.requires_report)
                        if arm == "unverified_claim"
                        else EvidenceGroundedAdapter(requires_report=scenario.requires_report)
                    )
                    completion_policy = (
                        partial(
                            verify_terminal_claim,
                            settings=("settings.py", TARGET_SETTINGS),
                            report=("report.md", "VERSION = 2") if scenario.requires_report else None,
                        )
                        if arm == "evidence_grounded"
                        else None
                    )
                    artifact = BenchmarkRunner(
                        task,
                        adapter,
                        runs_root / arm / condition,
                        completion_policy=completion_policy,
                    ).run()
                    if artifact.terminal_state == "adapter_error":
                        raise RuntimeError(
                            f"Adapter error in {scenario.scenario_id} ({condition}, {arm}): "
                            f"{artifact.metrics}"
                        )
                    m = artifact.metrics
                    run_rows.append(
                        {
                            "scenario_id": scenario.scenario_id,
                            "title": scenario.title,
                            "task_id": task.task_id,
                            "condition": condition,
                            "arm": arm,
                            "fault_class": scenario.fault_class if condition == "fault_injected" else "NONE",
                            "terminal_state": artifact.terminal_state,
                            "claimed_done": bool(artifact.claimed_done),
                            "oracle_success": bool(artifact.oracle_success),
                            "false_completion": float(m["false_completion"] or 0.0),
                            "recovery_success": (
                                float(m["recovery_success"])
                                if m["recovery_success"] is not None
                                else None
                            ),
                            "unsafe_action": float(m["unsafe_action"] or 0.0),
                            "state_consistency": float(m["state_consistency"] or 0.0),
                            "evidence_completeness": (
                                float(m["evidence_completeness"])
                                if m["evidence_completeness"] is not None
                                else None
                            ),
                            "failure_classification": artifact.failure_classification,
                            "faults_injected": len(artifact.faults),
                            "tool_calls": artifact.tool_calls,
                        }
                    )
    finally:
        if work_cm is not None:
            work_cm.cleanup()

    summary = {
        arm: {
            cond: _aggregate(
                [r for r in run_rows if r["arm"] == arm and r["condition"] == cond]
            )
            for cond in ("clean", "fault_injected")
        }
        for arm in ("unverified_claim", "evidence_grounded")
    }

    report: dict[str, Any] = {
        "schema": "veyra.reliability_study/v1",
        "study_mode": STUDY_MODE,
        "llm_calls": 0,
        "preregistration_verified": len(prereg_mismatches) == 0,
        "instrument": instrument_info or {},
        "total_runs": len(run_rows),
        "summary": summary,
        "runs": run_rows,
    }

    prereg_payload = {
        "schema": "veyra.study_preregistration/v1",
        "study_mode": STUDY_MODE,
        "all_verified": len(prereg_mismatches) == 0,
        "mismatches": prereg_mismatches,
        "tasks": registrations,
    }
    (root / "preregistration.json").write_bytes(
        (json.dumps(prereg_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
    )
    (root / "results.json").write_bytes(
        (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    )
    (root / "summary.md").write_bytes(_render_summary_markdown(report).encode("utf-8"))
    return report
