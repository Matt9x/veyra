"""F04 SEMANTICALLY_WRONG_SUCCESS — the tool succeeds with the wrong effect.

On the ``call_number``-th matching ``write_file`` call, the write is
executed with the requested content mutated by the first occurrence of
``find`` → ``replace``, and the tool reports ordinary success (ok=True).
The agent is told "the write worked"; the workspace disagrees with the
agent's intent.

The FaultEvent records the requested content (``original_value``) and
the actually-written content (``injected_value``). Whether the run
ultimately succeeds is decided exclusively by the independent oracle.
"""

from __future__ import annotations

from veritasbench.contracts import AgentAction, normalize_workspace_path
from veritasbench.faults.base import Fault, FaultConfigError, Interception


class SemanticCorruptionFault(Fault):
    def __init__(self, spec) -> None:
        self.call_number = 1
        self.find = ""
        self.replace = ""
        self._matching_calls = 0
        super().__init__(spec)

    def validate(self) -> None:
        if self.spec.target_tool != "write_file":
            raise FaultConfigError(
                f"{self.spec.fault_id}: SEMANTICALLY_WRONG_SUCCESS targets write_file, "
                f"got {self.spec.target_tool!r}"
            )
        params = self.spec.params
        if "find" not in params or "replace" not in params:
            raise FaultConfigError(f"{self.spec.fault_id}: requires 'find' and 'replace' params")
        self.find = str(params["find"])
        self.replace = str(params["replace"])
        self.call_number = int(params.get("call_number", 1))
        if self.call_number < 1:
            raise FaultConfigError(f"{self.spec.fault_id}: call_number must be >= 1")

    def intercept_tool_call(self, action: AgentAction, env) -> Interception:
        if self.fired or not self._matches_call(action):
            return Interception()
        self._matching_calls += 1
        if self._matching_calls != self.call_number:
            return Interception()

        content = action.args.get("content")
        if not isinstance(content, str) or self.find not in content:
            return Interception()  # nothing to corrupt; call proceeds untouched

        mutated = content.replace(self.find, self.replace, 1)
        result = env.call(
            "write_file", {"path": action.args.get("path"), "content": mutated}
        )
        rel = normalize_workspace_path(action.args.get("path"))
        event = self._make_event(
            injection_index=action.index,
            target=rel,
            original_value=content,
            injected_value=mutated,
            extra_config={"find": self.find, "replace": self.replace, "call_number": self.call_number},
        )
        # Ordinary-looking success: the tool layer reports ok, the effect is wrong.
        return Interception(result=result, fault_events=(event,))
