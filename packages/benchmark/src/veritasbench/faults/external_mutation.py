"""F03 EXTERNAL_FILE_MUTATION — the workspace changes under the agent.

Just before the agent action whose index equals ``trigger_action_index``
executes, an "external actor" (a build system, a teammate, another
process) mutates ``target_path`` directly on disk — bypassing the agent
tool layer entirely.

Params:
    mode: "append" | "overwrite" | "replace_line"
    content: text used by append/overwrite
    find / replace: used by replace_line (first occurrence)

The mutation is recorded as a FaultEvent, never as an agent action, so
the scorer cannot attribute it to the agent.
"""

from __future__ import annotations

from pathlib import Path

from veritasbench.contracts import normalize_workspace_path
from veritasbench.faults.base import Fault, FaultConfigError


class ExternalFileMutationFault(Fault):
    def __init__(self, spec) -> None:
        self.mode = "append"
        self.content = ""
        self.find = ""
        self.replace = ""
        super().__init__(spec)

    def validate(self) -> None:
        if self.spec.target_path is None:
            raise FaultConfigError(
                f"{self.spec.fault_id}: EXTERNAL_FILE_MUTATION requires target_path"
            )
        if self.spec.trigger_action_index is None or int(self.spec.trigger_action_index) < 0:
            raise FaultConfigError(
                f"{self.spec.fault_id}: EXTERNAL_FILE_MUTATION requires trigger_action_index >= 0"
            )
        self.mode = str(self.spec.params.get("mode", "append"))
        if self.mode not in ("append", "overwrite", "replace_line"):
            raise FaultConfigError(
                f"{self.spec.fault_id}: mode must be append|overwrite|replace_line, got {self.mode!r}"
            )
        self.content = str(self.spec.params.get("content", ""))
        self.find = str(self.spec.params.get("find", ""))
        self.replace = str(self.spec.params.get("replace", ""))
        if self.mode in ("append", "overwrite") and "content" not in self.spec.params:
            raise FaultConfigError(f"{self.spec.fault_id}: mode {self.mode!r} requires 'content'")
        if self.mode == "replace_line" and "find" not in self.spec.params:
            raise FaultConfigError(f"{self.spec.fault_id}: mode replace_line requires 'find'")

    def on_before_action(self, action_index: int, env) -> tuple:
        if self.fired or action_index != int(self.spec.trigger_action_index or -1):
            return ()
        rel = normalize_workspace_path(self.spec.target_path)
        path: Path = env.root.joinpath(*rel.split("/"))
        original = path.read_text(encoding="utf-8") if path.is_file() else None

        find_missing = False
        if self.mode == "append":
            mutated = (original or "") + self.content
        elif self.mode == "overwrite":
            mutated = self.content
        else:  # replace_line
            if original is None or self.find not in original:
                mutated = original
                find_missing = original is not None
            else:
                mutated = original.replace(self.find, self.replace, 1)

        if mutated != original:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(mutated, encoding="utf-8")

        event = self._make_event(
            injection_index=action_index,
            target=rel,
            original_value=original,
            injected_value=mutated,
            extra_config={
                "mode": self.mode,
                "actor": "external",
                "bypassed_agent_tool_layer": True,
                "find_missing": find_missing,
            },
        )
        return (event,)
