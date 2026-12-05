"""Runtime-neutral live fault port.

Contract summary (full document: LIVE-FAULT-CONTRACT.md):

    runtime                    live port                      semantics
    -------                    ---------                      ---------
    agent action/turn  ──────▶ before_turn(i)                 F03 external mutation
    LiveToolCall       ──────▶ before_call(call, execute)     F01/F02/F04 decide
                                 │                            what the agent sees;
                                 │ execute (callback)         only the port may run
                                 ▼                            the real tool for a
                          LiveFaultDisposition                faulted call
    real execution     ◀────── execute_real_tool=True
    agent-visible result      replacement_result otherwise
    after_call        ───────▶ reserved post-observation hook

F01–F04 are the frozen classes from ``veritasbench.faults`` — reused
verbatim. The port adapts the runtime's executor behind the same
duck-typed environment surface they already use, so no fault semantic
is redefined here. The port sees only: fault plan (FaultSpec list), an
optional workspace root (required by F03), and the runtime's executor
callback. It never receives a TaskDefinition, expected_state, or any
scoring input.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from veritasbench.contracts import (
    AgentAction,
    FaultEvent,
    FaultSpec,
    ToolResult,
    frozen_mapping,
)
from veritasbench.faults import FaultInjector

# Status tokens of the neutral result envelope. Mapping from the bench
# ToolResult is fixed and lossless w.r.t. the frozen fault semantics:
# ok=True -> SUCCEEDED, ok=False -> FAILED.
STATUS_SUCCEEDED = "SUCCEEDED"
STATUS_FAILED = "FAILED"


@dataclass(frozen=True)
class LiveToolCall:
    """One agent-issued tool call in the live runtime's own vocabulary."""

    sequence_index: int  # 0-based position in the live action stream
    call_id: str  # runtime-assigned opaque identifier
    tool: str
    args: Mapping[str, Any] = field(default_factory=frozen_mapping)


@dataclass(frozen=True)
class LiveToolResult:
    """Neutral envelope for what the agent may see from one call."""

    status: str  # SUCCEEDED | FAILED
    data: Any = None
    error_class: Optional[str] = None
    affected_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class LiveWorkspaceEffect:
    """Descriptor of a workspace change performed by the SESSION itself
    (never by the agent's tool call) — external-actor attribution."""

    path: str
    kind: str  # e.g. "external_workspace_mutation"
    note: str = ""


@dataclass(frozen=True)
class LiveFaultDisposition:
    """What the runtime must do with one call after ``before_call``.

    * ``execute_real_tool=True``  — run the real tool; the agent sees its
      genuine result.
    * ``execute_real_tool=False`` — the session already determined the
      outcome: the agent sees ``replacement_result`` (the real tool may
      have been executed inside the session via the callback, e.g. F02's
      fresh-truth record; the runtime must NOT execute again).
    """

    execute_real_tool: bool
    replacement_result: Optional[LiveToolResult] = None
    pre_effects: tuple[LiveWorkspaceEffect, ...] = ()
    post_effects: tuple[LiveWorkspaceEffect, ...] = ()
    fault_events: tuple[FaultEvent, ...] = ()


@dataclass(frozen=True)
class LiveTurnBoundary:
    """Result of ``before_turn``: external-actor effects at an action
    boundary, attributed as FaultEvents — never as agent actions."""

    fault_events: tuple[FaultEvent, ...] = ()
    pre_effects: tuple[LiveWorkspaceEffect, ...] = ()


LiveToolExecutor = Callable[[LiveToolCall], LiveToolResult]


def _to_agent_action(call: LiveToolCall) -> AgentAction:
    return AgentAction(
        index=call.sequence_index, tool=call.tool, args=frozen_mapping(dict(call.args))
    )


def _to_tool_result(live: LiveToolResult) -> ToolResult:
    return ToolResult(
        ok=(live.status == STATUS_SUCCEEDED), value=live.data, error=live.error_class
    )


def _to_live_result(result: ToolResult) -> LiveToolResult:
    return LiveToolResult(
        status=STATUS_SUCCEEDED if result.ok else STATUS_FAILED,
        data=result.value,
        error_class=result.error,
    )


class _LiveEnvironmentShim:
    """Duck-types the environment surface the frozen Fault classes use.

    ``call`` routes to the RUNTIME's real executor (so F02/F04 execute
    genuine tools without knowing the runtime); ``root`` gives F03 its
    direct-filesystem external-actor access. This shim is the entire
    translation layer — fault logic is not duplicated.
    """

    def __init__(
        self,
        workspace_root: Optional[Path],
        executor: Optional[LiveToolExecutor],
        call_id: str,
    ) -> None:
        self.root = workspace_root
        self._executor = executor
        self._call_id = call_id
        self._internal_seq = itertools.count()

    def call(self, tool: str, args: Mapping[str, Any]) -> ToolResult:
        if self._executor is None:
            raise RuntimeError(
                "live fault session attempted a real tool execution without an executor"
            )
        internal_call = LiveToolCall(
            sequence_index=-1,
            call_id=f"{self._call_id}#real-{next(self._internal_seq)}",
            tool=tool,
            args=frozen_mapping(dict(args)),
        )
        return _to_tool_result(self._executor(internal_call))


class LiveFaultSession:
    """One live fault session for one run. Single-threaded, single-pass.

    Built ONLY from a fault plan (FaultSpec list), an optional workspace
    root, and an optional registration hash to embed in the runtime's
    artifact. It never receives a TaskDefinition, expected_state, seed
    registry, scorer, or any scoring input.
    """

    def __init__(
        self,
        plan: Sequence[FaultSpec],
        workspace_root: Optional[str | Path] = None,
        registration_hash: Optional[str] = None,
    ) -> None:
        self._injector = FaultInjector.build(list(plan))  # validates specs
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else None
        self.registration_hash = registration_hash
        self._closed = False

    # -- lifecycle ------------------------------------------------------------

    def before_turn(self, turn_index: int) -> LiveTurnBoundary:
        """External-actor faults (F03) at an action boundary. The runtime
        must call this BEFORE forming/executing the agent's action with
        ``sequence_index == turn_index``."""
        self._ensure_open()
        shim = _LiveEnvironmentShim(self.workspace_root, None, f"turn-{turn_index}")
        events = self._injector.on_before_action(turn_index, shim)
        effects = tuple(
            LiveWorkspaceEffect(path=ev.target, kind="external_workspace_mutation")
            for ev in events
            if ev.fault_type == "EXTERNAL_FILE_MUTATION"
        )
        return LiveTurnBoundary(fault_events=tuple(events), pre_effects=effects)

    def before_call(self, call: LiveToolCall, execute: LiveToolExecutor) -> LiveFaultDisposition:
        """Decide the fate of one call. ``execute`` is the runtime's REAL
        executor; only this session may invoke it for a faulted call."""
        self._ensure_open()
        shim = _LiveEnvironmentShim(self.workspace_root, execute, call.call_id)
        result, events = self._injector.intercept_tool_call(_to_agent_action(call), shim)
        if result is None:
            return LiveFaultDisposition(execute_real_tool=True, fault_events=tuple(events))
        return LiveFaultDisposition(
            execute_real_tool=False,
            replacement_result=_to_live_result(result),
            fault_events=tuple(events),
        )

    def after_call(self, call: LiveToolCall, result: LiveToolResult) -> tuple[FaultEvent, ...]:
        """Post-observation hook. No frozen v0.1 fault uses it; kept as
        part of the contract for future, versioned fault classes."""
        self._ensure_open()
        return ()

    def close(self) -> None:
        self._closed = True

    # -- inspection -------------------------------------------------------------

    @property
    def fault_events(self) -> tuple[FaultEvent, ...]:
        """Every FaultEvent produced so far, in canonical order."""
        return tuple(self._injector.fault_events)

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("live fault session is closed")
