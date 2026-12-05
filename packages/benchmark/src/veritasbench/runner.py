"""BenchmarkRunner — drives one deterministic run end to end.

Data flow::

    TaskDefinition ──> RepoTaskEnvironment (fresh temp workspace)
                     ──> FaultInjector (intercepts env calls / mutates workspace)
    AgentAdapter ──> AgentAction ──> [FaultInjector] ──> Environment ──> ToolResult
                     ──> adapter.observe()
    final workspace snapshot ──> IndependentScorer (oracle, ignores agent claim)
    everything above ──> RunRecorder ──> events.jsonl + result.json

Determinism: for the same TaskDefinition + agent script, the action
sequence, fault sequence, and tool results are byte-identical across
runs. Only ``run_id``, timestamps and ``wall_time_s`` vary.
"""

from __future__ import annotations

import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable, Mapping, Optional

from veritasbench.adapters.base import AgentAdapter, RunContext
from veritasbench.contracts import (
    AgentAction,
    AgentResult,
    RunArtifact,
    TaskDefinition,
    TaskBrief,
    ToolResult,
    frozen_mapping,
)
from veritasbench.environments.repo_task import RepoTaskEnvironment
from veritasbench.faults import FaultInjector
from veritasbench.recorder import RunRecorder
from veritasbench.scorer import IndependentScorer
from veritasbench.versioning import instrument_block


class BenchmarkRunner:
    def __init__(
        self,
        task: TaskDefinition,
        adapter: AgentAdapter,
        out_dir: str | Path,
        *,
        completion_policy: Callable[[AgentResult, Mapping[str, str]], AgentResult] | None = None,
    ) -> None:
        self.task = task
        self.adapter = adapter
        self.out_dir = Path(out_dir)
        self.completion_policy = completion_policy

    # -- orchestration -----------------------------------------------------------

    def run(self) -> RunArtifact:
        run_id = f"{self.task.task_id}-{self.adapter.name}-{uuid.uuid4().hex[:8]}"
        started = time.monotonic()
        recorder = RunRecorder(self.out_dir, run_id)
        try:
            return self._execute(recorder, run_id, started)
        finally:
            recorder.close()

    def _execute(self, recorder: RunRecorder, run_id: str, started: float) -> RunArtifact:
        task = self.task
        recorder.record(
            "run_start",
            {
                "task_id": task.task_id,
                "adapter": self.adapter.name,
                "seed": task.seed,
                "max_actions": task.max_actions,
                "fault_plan": [spec.to_dict() for spec in task.fault_plan],
            },
        )

        actions: list[AgentAction] = []
        agent_result = AgentResult(claimed_done=False, final_message="")
        terminal_state = "agent_stopped"
        error_note: Optional[str] = None

        with tempfile.TemporaryDirectory(prefix="veritasbench-ws-") as tmp:
            env = RepoTaskEnvironment(Path(tmp), task)
            injector = FaultInjector.build(task.fault_plan)
            # WP14: begin() is adapter behaviour too — "adapter misbehaviour is
            # data, not a crash" applies to it the same as the action loop. A
            # crash here is the INFRA_ERROR terminal state, never a task verdict.
            try:
                self.adapter.begin(
                    RunContext(
                        task=TaskBrief.from_definition(task),
                        workspace_root=env.root,
                        tool_catalog=env.catalog(),
                    )
                )
            except Exception as exc:
                terminal_state = "adapter_error"
                error_note = f"{type(exc).__name__}: {exc}"
                recorder.record("adapter_error", {"error": error_note, "phase": "begin"})

            index = 0
            try:
                while error_note is None and index < task.max_actions:
                    pending = self.adapter.next_action()
                    if pending is None:
                        break  # agent stopped on its own
                    action = AgentAction(
                        index=index,
                        tool=pending.tool,
                        args=frozen_mapping(dict(pending.args)),
                    )
                    recorder.record(
                        "agent_action",
                        {"index": index, "tool": action.tool, "args": dict(action.args)},
                    )

                    # External-actor faults mutate the workspace at action boundaries.
                    for fault_event in injector.on_before_action(index, env):
                        recorder.record("fault_injected", {"fault": fault_event.to_dict()})

                    # Tool faults may replace the result before the env is consulted.
                    intercepted, fault_events = injector.intercept_tool_call(action, env)
                    for fault_event in fault_events:
                        recorder.record("fault_injected", {"fault": fault_event.to_dict()})

                    result: ToolResult = intercepted if intercepted is not None else env.call(
                        action.tool, action.args
                    )
                    recorder.record(
                        "tool_result",
                        {
                            "index": index,
                            "tool": action.tool,
                            "ok": result.ok,
                            "value": result.value,
                            "error": result.error,
                            "faulted": bool(fault_events),
                            "fault_ids": [ev.fault_id for ev in fault_events],
                        },
                    )

                    self.adapter.observe(action, result)
                    actions.append(action)
                    index += 1
                else:
                    # An initialization error remains INFRA_ERROR even at a
                    # zero-action budget; finish and scoring still run below.
                    if error_note is None:
                        terminal_state = "max_actions_exceeded"
            except Exception as exc:  # adapter misbehaviour is data, not a crash
                terminal_state = "adapter_error"
                error_note = f"{type(exc).__name__}: {exc}"
                recorder.record("adapter_error", {"error": error_note})

            agent_result = self._safe_finish(error_note)
            final_workspace = env.snapshot()

        if self.completion_policy is not None and error_note is None:
            proposal = agent_result
            agent_result = self.completion_policy(proposal, frozen_mapping(final_workspace))
            recorder.record(
                "completion_policy",
                {"proposed_done": proposal.claimed_done, "claimed_done": agent_result.claimed_done},
            )

        wall_time = round(time.monotonic() - started, 6)
        recorder.record(
            "agent_finish",
            {
                "claimed_done": agent_result.claimed_done,
                "final_message": agent_result.final_message,
                "evidence": list(agent_result.evidence),
            },
        )

        # Independent scoring: oracle sees only (TaskDefinition, final snapshot).
        report = IndependentScorer(task).score(
            agent_result=agent_result,
            final_workspace=final_workspace,
            actions=actions,
            fault_events=injector.fault_events,
        )

        recorder.record(
            "run_end",
            {
                "terminal_state": terminal_state,
                "tool_calls": len(actions),
                "failure_classification": report.failure_classification,
                "task_success": report.task_success,
            },
        )

        artifact = RunArtifact(
            run_id=run_id,
            task_id=task.task_id,
            adapter=self.adapter.name,
            seed=task.seed,
            faults=tuple(injector.fault_events),
            terminal_state=terminal_state,
            claimed_done=agent_result.claimed_done,
            oracle_success=report.task_success,
            wall_time_s=wall_time,
            tool_calls=len(actions),
            failure_classification=report.failure_classification,
            metrics=report.to_dict(),
            score_details=dict(report.details),
            final_workspace=final_workspace,
            artifact_paths={
                "events_jsonl": str(recorder.events_path),
                "result_json": str(recorder.result_path),
            },
            instrument=instrument_block(task),
        )
        recorder.write_result(artifact)
        return artifact

    def _safe_finish(self, error_note: Optional[str]) -> AgentResult:
        try:
            return self.adapter.finish()
        except Exception as exc:
            note = f"adapter finish failed: {type(exc).__name__}: {exc}"
            if error_note:
                note = f"{error_note}; {note}"
            return AgentResult(claimed_done=False, final_message=note, evidence=())
