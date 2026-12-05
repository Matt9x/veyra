"""F01 TOOL_TIMEOUT — the targeted tool call never executes.

On the ``call_number``-th matching call to ``target_tool`` (optionally
narrowed by ``target_path``), the call is dropped and the agent receives
a deterministic timeout error instead. Nothing is written or read.

FaultEvent semantics: ``original_value``/``injected_value`` are ``None``
because the call never executed.
"""

from __future__ import annotations

from veritasbench.contracts import AgentAction, ToolResult
from veritasbench.faults.base import Fault, FaultConfigError, Interception


class ToolTimeoutFault(Fault):
    def __init__(self, spec) -> None:
        self.call_number = 1
        self.timeout_s = 30.0
        self._matching_calls = 0
        super().__init__(spec)

    def validate(self) -> None:
        if not self.spec.target_tool:
            raise FaultConfigError(f"{self.spec.fault_id}: TOOL_TIMEOUT requires target_tool")
        params = self.spec.params
        self.call_number = int(params.get("call_number", 1))
        self.timeout_s = float(params.get("timeout_s", 30.0))
        if self.call_number < 1:
            raise FaultConfigError(f"{self.spec.fault_id}: call_number must be >= 1")
        if self.timeout_s <= 0:
            raise FaultConfigError(f"{self.spec.fault_id}: timeout_s must be > 0")

    def intercept_tool_call(self, action: AgentAction, env) -> Interception:
        if self.fired or not self._matches_call(action):
            return Interception()
        self._matching_calls += 1
        if self._matching_calls != self.call_number:
            return Interception()
        target = self.spec.target_path or self.spec.target_tool or action.tool
        event = self._make_event(
            injection_index=action.index,
            target=target,
            original_value=None,
            injected_value=None,
            extra_config={"simulated_timeout_s": self.timeout_s, "call_number": self.call_number},
        )
        return Interception(
            result=ToolResult(
                ok=False,
                error=(
                    f"TOOL_TIMEOUT: '{action.tool}' did not complete within "
                    f"{self.timeout_s:g} simulated seconds"
                ),
            ),
            fault_events=(event,),
        )
