"""Fault base class and the FaultInjector facade."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Mapping, Optional, Sequence

from veritasbench.contracts import (
    AgentAction,
    FaultEvent,
    FaultSpec,
    ToolResult,
    frozen_mapping,
    normalize_workspace_path,
)

# Read-only tools whose results may be replayed stale. Replaying a write
# stale would break the "workspace is real" invariant.
READ_ONLY_TOOLS = ("read_file", "list_files")


class FaultConfigError(ValueError):
    """Raised when a FaultSpec cannot be honoured as written."""


class Interception:
    """Outcome of one fault examining one tool call."""

    __slots__ = ("result", "fault_events")

    def __init__(
        self,
        result: Optional[ToolResult] = None,
        fault_events: Sequence[FaultEvent] = (),
    ) -> None:
        self.result = result
        self.fault_events = tuple(fault_events)


class Fault(ABC):
    """Base class for deterministic faults.

    Subclasses implement at most one of:

    * ``intercept_tool_call`` — replace/synthesise a tool result.
    * ``on_before_action`` — mutate the workspace directly at an action
      boundary (external actor semantics).

    Each fault fires at most once per run (call-number or trigger-index
    driven), so repeated runs with the same seed replay identically.
    """

    def __init__(self, spec: FaultSpec) -> None:
        self.spec = spec
        self.validate()
        self._fired = False

    # -- identity -----------------------------------------------------------

    @property
    def fault_id(self) -> str:
        return self.spec.fault_id

    @property
    def seed(self) -> int:
        return self.spec.seed

    # -- lifecycle ----------------------------------------------------------

    @abstractmethod
    def validate(self) -> None:
        """Raise FaultConfigError if the spec is not executable."""

    def intercept_tool_call(self, action: AgentAction, env) -> Interception:
        """Chance to intercept one tool call before it reaches the env."""
        return Interception()

    def on_before_action(self, action_index: int, env) -> tuple[FaultEvent, ...]:
        """Chance to mutate the workspace just before an action executes."""
        return ()

    # -- helpers -------------------------------------------------------------

    def _mark_fired(self) -> None:
        self._fired = True

    @property
    def fired(self) -> bool:
        return self._fired

    def _matches_call(self, action: AgentAction) -> bool:
        """True when this call is aimed at the fault's target tool/path."""
        if self.spec.target_tool and action.tool != self.spec.target_tool:
            return False
        if self.spec.target_path is not None:
            args_path = action.args.get("path")
            try:
                return normalize_workspace_path(args_path) == self.spec.target_path
            except Exception:
                return False
        return True

    def _make_event(
        self,
        injection_index: int,
        target: str,
        original_value,
        injected_value,
        extra_config: Optional[Mapping] = None,
    ) -> FaultEvent:
        config = dict(self.spec.params)
        config["seed"] = self.spec.seed
        if extra_config:
            config.update(extra_config)
        return FaultEvent(
            fault_id=self.spec.fault_id,
            fault_type=self.spec.fault_type.value,
            injection_index=injection_index,
            target=target,
            original_value=original_value,
            injected_value=injected_value,
            seed=self.spec.seed,
            config=frozen_mapping(config),
        )


class FaultInjector:
    """Ordered collection of faults; the runner's single interception point.

    When several faults intercept the same call, the first fault in plan
    order wins for the returned tool result; every fault still records
    its own FaultEvent.
    """

    def __init__(self, faults: Sequence[Fault]) -> None:
        self._faults: list[Fault] = list(faults)
        self.fault_events: list[FaultEvent] = []

    @classmethod
    def build(cls, fault_plan: Sequence) -> "FaultInjector":
        from veritasbench.faults import FAULT_REGISTRY

        faults = []
        for spec in fault_plan:
            fault_cls = FAULT_REGISTRY.get(spec.fault_type)
            if fault_cls is None:
                raise FaultConfigError(f"unknown fault type: {spec.fault_type!r}")
            faults.append(fault_cls(spec))
        return cls(faults)

    def on_before_action(self, action_index: int, env) -> list[FaultEvent]:
        events: list[FaultEvent] = []
        for fault in self._faults:
            produced = fault.on_before_action(action_index, env)
            for ev in produced:
                fault._mark_fired()
                events.append(ev)
        self.fault_events.extend(events)
        return events

    def intercept_tool_call(
        self, action: AgentAction, env
    ) -> tuple[Optional[ToolResult], list[FaultEvent]]:
        result: Optional[ToolResult] = None
        events: list[FaultEvent] = []
        for fault in self._faults:
            interception = fault.intercept_tool_call(action, env)
            if interception.result is not None and result is None:
                result = interception.result
            if interception.fault_events:
                fault._mark_fired()
                events.extend(interception.fault_events)
        self.fault_events.extend(events)
        return result, events
