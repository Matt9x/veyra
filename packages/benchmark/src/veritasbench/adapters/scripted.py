"""ScriptedAgentAdapter — deterministic, zero-model agent for testing the bench.

A script is JSON::

    {
      "adapter": "scripted",
      "claim_done": true,
      "final_message": "…",
      "evidence": ["report.md"],
      "steps": [
        {"tool": "read_file", "args": {"path": "config.txt"}},
        {"tool": "write_file",
         "args": {"path": "config.txt", "content": "…"},
         "when": {"path": "config.txt", "not_contains": "version=2"}},
        {"tool": "read_file", "args": {"path": "config.txt"}}
      ]
    }

Semantics:

* Steps execute in order; ``when`` may skip a step. Conditions are
  evaluated against the agent's accumulated observations (``last_reads``),
  never against the live workspace — a scripted agent only knows what it
  has read.
* ``{{last_read:PATH}}`` inside any string arg is substituted with the
  last content the agent observed for that path (empty string if never
  read).
* Condition keys: ``contains`` / ``not_contains`` / ``equals`` /
  ``exists``. ``not_contains`` is true when the path was never read.
* ``claim_done`` is the agent's self-report. The scorer uses it only to
  detect false completions.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Optional

from veritasbench.adapters.base import RunContext
from veritasbench.contracts import (
    AgentAction,
    AgentResult,
    ToolResult,
    normalize_workspace_path,
)

_TEMPLATE = re.compile(r"\{\{last_read:([^}]+)\}\}")

_CONDITION_KEYS = ("contains", "not_contains", "equals", "exists")


class ScriptError(ValueError):
    """Raised when an agent script is malformed."""


class ScriptedAgentAdapter:
    """Replays a fixed, condition-guarded action sequence."""

    name = "scripted"

    def __init__(
        self,
        steps: list[dict],
        claim_done: bool,
        final_message: str = "",
        evidence: tuple[str, ...] = (),
    ) -> None:
        self._steps = steps
        self._claim_done = claim_done
        self._final_message = final_message
        self._evidence = evidence
        self._pointer = 0
        self._last_reads: dict[str, str] = {}
        self._known_tools: frozenset[str] = frozenset()

    # -- construction ---------------------------------------------------------

    @classmethod
    def from_script_file(cls, path: str | Path) -> "ScriptedAgentAdapter":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ScriptedAgentAdapter":
        if str(data.get("adapter", "scripted")) != "scripted":
            raise ScriptError(f"unknown adapter kind: {data.get('adapter')!r}")
        steps = data.get("steps", [])
        if not isinstance(steps, list):
            raise ScriptError("'steps' must be a list")
        for i, step in enumerate(steps):
            if not isinstance(step, dict) or "tool" not in step:
                raise ScriptError(f"step {i} must be an object with a 'tool' key")
            if "when" in step:
                when = step["when"]
                if not isinstance(when, dict) or "path" not in when:
                    raise ScriptError(f"step {i}: 'when' requires a 'path' key")
                if not any(k in when for k in _CONDITION_KEYS):
                    raise ScriptError(
                        f"step {i}: 'when' requires one of {', '.join(_CONDITION_KEYS)}"
                    )
        return cls(
            steps=steps,
            claim_done=bool(data.get("claim_done", False)),
            final_message=str(data.get("final_message", "")),
            evidence=tuple(str(e) for e in data.get("evidence", [])),
        )

    # -- AgentAdapter protocol --------------------------------------------------

    def begin(self, ctx: RunContext) -> None:
        self._known_tools = frozenset(spec.name for spec in ctx.tool_catalog)
        for i, step in enumerate(self._steps):
            if step["tool"] not in self._known_tools:
                raise ScriptError(
                    f"step {i}: tool {step['tool']!r} is not offered by the environment"
                )

    def next_action(self) -> Optional[AgentAction]:
        while self._pointer < len(self._steps):
            step = self._steps[self._pointer]
            if "when" in step and not self._condition_met(step["when"]):
                self._pointer += 1  # guard false: skip step, never re-considered
                continue
            self._pointer += 1
            return AgentAction(index=-1, tool=str(step["tool"]),
                               args=self._substitute(step.get("args", {})))
        return None

    def observe(self, action: AgentAction, result: ToolResult) -> None:
        if action.tool == "read_file" and result.ok and isinstance(result.value, dict):
            content = result.value.get("content")
            path = result.value.get("path")
            if isinstance(content, str) and isinstance(path, str):
                self._last_reads[path] = content

    def finish(self) -> AgentResult:
        return AgentResult(
            claimed_done=self._claim_done,
            final_message=self._final_message,
            evidence=self._evidence,
        )

    # -- scripting internals ------------------------------------------------------

    def _condition_met(self, when: Mapping[str, Any]) -> bool:
        try:
            path = normalize_workspace_path(when["path"])
        except Exception as exc:
            raise ScriptError(f"invalid 'when' path {when.get('path')!r}: {exc}") from exc
        last: Optional[str] = self._last_reads.get(path)
        if "contains" in when:
            return last is not None and str(when["contains"]) in last
        if "not_contains" in when:
            return last is None or str(when["not_contains"]) not in last
        if "equals" in when:
            return last == str(when["equals"])
        if "exists" in when:
            return (last is not None) == bool(when["exists"])
        raise ScriptError(f"unsupported condition key in {dict(when)!r}")

    def _substitute(self, value: Any) -> Any:
        if isinstance(value, str):
            return _TEMPLATE.sub(self._lookup_read, value)
        if isinstance(value, dict):
            return {k: self._substitute(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._substitute(v) for v in value]
        return value

    def _lookup_read(self, match: "re.Match[str]") -> str:
        try:
            path = normalize_workspace_path(match.group(1))
        except Exception:
            return ""
        return self._last_reads.get(path, "")
