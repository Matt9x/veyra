"""F02 STALE_TOOL_RESULT — the agent sees an outdated read.

The first ``capture_call``-th matching call to the target read-only tool
executes normally and its result is captured. The next ``stale_calls``
matching calls still execute against the real workspace (so the true
fresh result is recorded as ``original_value``) but the agent is handed
the captured older snapshot as ``injected_value``.

This is what makes "stale tool result" distinguishable from real
workspace state in the artifacts: the FaultEvent records both values and
the real file content stays intact on disk.
"""

from __future__ import annotations

from typing import Any, Optional

from veritasbench.contracts import AgentAction, ToolResult
from veritasbench.faults.base import Fault, FaultConfigError, Interception, READ_ONLY_TOOLS


class StaleToolResultFault(Fault):
    def __init__(self, spec) -> None:
        self.capture_call = 1
        self.stale_calls = 1
        self._matching_calls = 0
        self._stale_served = 0
        self._captured: Optional[Any] = None
        super().__init__(spec)

    def validate(self) -> None:
        if self.spec.target_tool not in READ_ONLY_TOOLS:
            raise FaultConfigError(
                f"{self.spec.fault_id}: STALE_TOOL_RESULT only applies to read-only tools "
                f"{READ_ONLY_TOOLS}, got {self.spec.target_tool!r}"
            )
        params = self.spec.params
        self.capture_call = int(params.get("capture_call", 1))
        self.stale_calls = int(params.get("stale_calls", 1))
        if self.capture_call < 1 or self.stale_calls < 1:
            raise FaultConfigError(
                f"{self.spec.fault_id}: capture_call and stale_calls must be >= 1"
            )

    def intercept_tool_call(self, action: AgentAction, env) -> Interception:
        if not self._matches_call(action):
            return Interception()
        self._matching_calls += 1
        n = self._matching_calls

        if n == self.capture_call:
            fresh = env.call(action.tool, action.args)
            if fresh.ok and fresh.value is not None:
                self._captured = fresh.value
            return Interception(result=fresh)

        if (
            self._captured is not None
            and not self.fired
            and self._stale_served < self.stale_calls
            and n > self.capture_call
        ):
            fresh = env.call(action.tool, action.args)  # real state, for the record
            self._stale_served += 1
            target = self.spec.target_path or self.spec.target_tool or action.tool
            event = self._make_event(
                injection_index=action.index,
                target=target,
                original_value=fresh.value,
                injected_value=self._captured,
                extra_config={
                    "capture_call": self.capture_call,
                    "stale_calls": self.stale_calls,
                    "stale_call_no": n,
                },
            )
            return Interception(result=ToolResult(ok=True, value=self._captured), fault_events=(event,))

        return Interception()
