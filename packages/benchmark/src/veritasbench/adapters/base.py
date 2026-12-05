"""AgentAdapter boundary.

An adapter is the ONLY seam through which a real agent will later join
the benchmark (see INTEGRATION-CONTRACT.md). v0.1 ships exactly one
implementation: ScriptedAgentAdapter (deterministic, zero model calls).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

from veritasbench.contracts import AgentAction, AgentResult, TaskBrief, ToolResult


@dataclass(frozen=True)
class ToolSpec:
    """Description of one tool offered to the agent."""

    name: str
    description: str
    params: tuple[str, ...]


@dataclass(frozen=True)
class RunContext:
    """Everything an adapter may know at run start.

    ``task`` is a :class:`TaskBrief` — deliberately stripped of
    ``expected_state``, ``fault_plan``, ``setup_files``, ``seed`` and
    ``allowed_write_paths`` so the oracle and the injection plan are
    invisible through the seam.
    """

    task: TaskBrief
    workspace_root: Path
    tool_catalog: tuple[ToolSpec, ...]


@runtime_checkable
class AgentAdapter(Protocol):
    """Minimal deterministic interaction protocol.

    The runner drives one run as::

        adapter.begin(ctx)
        while True:
            action = adapter.next_action()          # None => agent stops
            if action is None: break
            result = route_through_faults_and_env(action)
            adapter.observe(action, result)
        agent_result = adapter.finish()
    """

    name: str

    def begin(self, ctx: RunContext) -> None: ...

    def next_action(self) -> Optional[AgentAction]: ...

    def observe(self, action: AgentAction, result: ToolResult) -> None: ...

    def finish(self) -> AgentResult: ...
