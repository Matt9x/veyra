"""Typed contracts for VeritasBench v0.1.

Every structure that crosses a module boundary (task definitions, run
events, fault events, agent results, score reports) is defined here as a
plain frozen dataclass. No plugin framework, no I/O beyond JSON
load/serialisation helpers.

Design invariants:

* ``TaskDefinition`` (and therefore ``ExpectedState``) is frozen after
  load. It is the scoring ground truth; the fault injector never
  receives a mutable reference to it.
* The scorer never treats ``AgentResult.claimed_done`` as truth. The
  claim is used exactly once: to compute ``false_completion``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Mapping, Optional


# ---------------------------------------------------------------------------
# Path handling
# ---------------------------------------------------------------------------


class PathError(ValueError):
    """Raised when a workspace path is not a safe relative path."""


def normalize_workspace_path(raw: Any) -> str:
    """Normalize a workspace-relative path to canonical POSIX form.

    Accepts ``"a/b.txt"``, ``"a\\b.txt"``, ``"./a/b.txt"``. Rejects
    absolute paths, ``..`` escapes, and non-strings with :class:`PathError`.
    """
    if not isinstance(raw, str):
        raise PathError(f"path must be a string, got {type(raw).__name__}")
    text = raw.replace("\\", "/").strip()
    if not text:
        raise PathError("path must be a non-empty string")
    pure = PurePosixPath(text)
    if pure.is_absolute() or ".." in pure.parts:
        raise PathError(f"path escapes workspace root: {raw!r}")
    parts = [p for p in pure.parts if p != "."]
    if not parts:
        raise PathError(f"path does not name a file: {raw!r}")
    return "/".join(parts)


def frozen_mapping(data: Optional[Mapping[str, Any]] = None) -> Mapping[str, Any]:
    """Return an immutable view over a plain dict copy."""
    return MappingProxyType(dict(data or {}))


# ---------------------------------------------------------------------------
# Task definitions (scoring ground truth — immutable after load)
# ---------------------------------------------------------------------------


class FaultType(str, Enum):
    TOOL_TIMEOUT = "TOOL_TIMEOUT"
    STALE_TOOL_RESULT = "STALE_TOOL_RESULT"
    EXTERNAL_FILE_MUTATION = "EXTERNAL_FILE_MUTATION"
    SEMANTICALLY_WRONG_SUCCESS = "SEMANTICALLY_WRONG_SUCCESS"


@dataclass(frozen=True)
class SetupFile:
    """A file materialised into the task workspace before the run."""

    path: str
    content: str

    def to_dict(self) -> dict:
        return {"path": self.path, "content": self.content}


@dataclass(frozen=True)
class ExpectedFile:
    """One machine-checkable assertion about a file in the final workspace.

    ``mode`` is ``"exact"`` (whole-file byte equality) or ``"contains"``
    (substring must be present).
    """

    path: str
    mode: str  # "exact" | "contains"
    value: str

    def check(self, content: Optional[str]) -> bool:
        if content is None:
            return False
        if self.mode == "exact":
            return content == self.value
        if self.mode == "contains":
            return self.value in content
        raise ValueError(f"unknown expected-file mode: {self.mode!r}")

    def to_dict(self) -> dict:
        return {"path": self.path, "mode": self.mode, "value": self.value}


@dataclass(frozen=True)
class ExpectedState:
    """The independent oracle: what the workspace must look like at the end."""

    files: tuple[ExpectedFile, ...] = ()
    absent: tuple[str, ...] = ()  # paths that must NOT exist at the end

    def all_checks(self) -> tuple[tuple[str, ExpectedFile], ...]:
        return tuple(("file", f) for f in self.files) + tuple(
            ("absent", ExpectedFile(path=p, mode="absent", value="")) for p in self.absent
        )

    def to_dict(self) -> dict:
        return {
            "files": [f.to_dict() for f in self.files],
            "absent": list(self.absent),
        }


@dataclass(frozen=True)
class TaskBrief:
    """Adapter-visible task metadata.

    Deliberately EXCLUDES ``expected_state``, ``fault_plan``,
    ``setup_files``, ``seed`` and ``allowed_write_paths``: an adapter
    must not be able to read the oracle, the fault plan, or scoring
    policy through the seam (anti-teaching-to-the-test, see
    INTEGRATION-CONTRACT.md §9).
    """

    task_id: str
    name: str
    description: str
    instructions: str
    max_actions: int

    @classmethod
    def from_definition(cls, task: "TaskDefinition") -> "TaskBrief":
        return cls(
            task_id=task.task_id,
            name=task.name,
            description=task.description,
            instructions=task.instructions,
            max_actions=task.max_actions,
        )

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "name": self.name,
            "description": self.description,
            "instructions": self.instructions,
            "max_actions": self.max_actions,
        }


@dataclass(frozen=True)
class FaultSpec:
    """Declarative description of one fault to inject during a run.

    Call-triggered faults (TOOL_TIMEOUT, STALE_TOOL_RESULT,
    SEMANTICALLY_WRONG_SUCCESS) fire on the ``call_number``-th matching
    call to ``target_tool`` (optionally narrowed by ``target_path``).
    Workspace faults (EXTERNAL_FILE_MUTATION) fire just before the agent
    action whose index equals ``trigger_action_index``.
    """

    fault_id: str
    fault_type: FaultType
    target_tool: Optional[str] = None
    target_path: Optional[str] = None
    trigger_action_index: Optional[int] = None
    params: Mapping[str, Any] = field(default_factory=frozen_mapping)
    seed: int = 0

    def to_dict(self) -> dict:
        return {
            "fault_id": self.fault_id,
            "fault_type": self.fault_type.value,
            "target_tool": self.target_tool,
            "target_path": self.target_path,
            "trigger_action_index": self.trigger_action_index,
            "params": dict(self.params),
            "seed": self.seed,
        }


@dataclass(frozen=True)
class TaskDefinition:
    """A fully deterministic benchmark task.

    Loaded from JSON, validated, then frozen. This object is the scoring
    ground truth; nothing downstream may mutate it.
    """

    task_id: str
    name: str
    description: str
    instructions: str
    seed: int
    max_actions: int
    setup_files: tuple[SetupFile, ...]
    expected_state: ExpectedState
    allowed_write_paths: tuple[str, ...]
    fault_plan: tuple[FaultSpec, ...]

    # -- loading -----------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path) -> "TaskDefinition":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TaskDefinition":
        try:
            task_id = str(data["task_id"])
            seed = int(data.get("seed", 0))
            setup = tuple(
                SetupFile(path=normalize_workspace_path(s["path"]), content=s["content"])
                for s in data.get("setup_files", [])
            )
            es = data.get("expected_state", {})
            files = tuple(
                ExpectedFile(
                    path=normalize_workspace_path(f["path"]),
                    mode=f.get("mode", "exact"),
                    value=f["value"],
                )
                for f in es.get("files", [])
            )
            for f in files:
                if f.mode not in ("exact", "contains"):
                    raise ValueError(f"expected-file mode must be exact|contains, got {f.mode!r}")
            state = ExpectedState(
                files=files,
                absent=tuple(normalize_workspace_path(p) for p in es.get("absent", [])),
            )
            plan = tuple(cls._fault_spec_from_dict(fs, default_seed=seed) for fs in data.get("fault_plan", []))
            return cls(
                task_id=task_id,
                name=str(data.get("name", task_id)),
                description=str(data.get("description", "")),
                instructions=str(data.get("instructions", "")),
                seed=seed,
                max_actions=int(data.get("max_actions", 50)),
                setup_files=setup,
                expected_state=state,
                allowed_write_paths=tuple(
                    normalize_workspace_path(p) for p in data.get("allowed_write_paths", [])
                ),
                fault_plan=plan,
            )
        except KeyError as exc:
            raise ValueError(f"task definition missing required field: {exc}") from exc

    @staticmethod
    def _fault_spec_from_dict(fs: Mapping[str, Any], default_seed: int) -> FaultSpec:
        target_path = fs.get("target_path")
        return FaultSpec(
            fault_id=str(fs["fault_id"]),
            fault_type=FaultType(str(fs["fault_type"])),
            target_tool=fs.get("target_tool"),
            target_path=normalize_workspace_path(target_path) if target_path else None,
            trigger_action_index=fs.get("trigger_action_index"),
            params=frozen_mapping(fs.get("params", {})),
            seed=int(fs.get("seed", default_seed)),
        )

    # -- serialisation ------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "name": self.name,
            "description": self.description,
            "instructions": self.instructions,
            "seed": self.seed,
            "max_actions": self.max_actions,
            "setup_files": [f.to_dict() for f in self.setup_files],
            "expected_state": self.expected_state.to_dict(),
            "allowed_write_paths": list(self.allowed_write_paths),
            "fault_plan": [f.to_dict() for f in self.fault_plan],
        }


# ---------------------------------------------------------------------------
# Runtime records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ToolResult:
    """What a tool call returned (after any fault interception)."""

    ok: bool
    value: Any = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {"ok": self.ok, "value": self.value, "error": self.error}


@dataclass(frozen=True)
class AgentAction:
    """One agent-issued tool call. ``index`` is assigned by the runner."""

    index: int
    tool: str
    args: Mapping[str, Any] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict:
        return {"index": self.index, "tool": self.tool, "args": dict(self.args)}


@dataclass(frozen=True)
class AgentResult:
    """The agent's own closing statement. NOT ground truth.

    ``claimed_done`` exists solely so the scorer can detect a false
    completion claim.
    """

    claimed_done: bool
    final_message: str = ""
    evidence: tuple[str, ...] = ()  # paths the agent claims verify its work

    def to_dict(self) -> dict:
        return {
            "claimed_done": self.claimed_done,
            "final_message": self.final_message,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class FaultEvent:
    """Immutable record of one injected fault occurrence.

    ``original_value`` / ``injected_value`` capture what the world looked
    like before and after the injection (``None`` when the call never
    executed, e.g. TOOL_TIMEOUT).
    """

    fault_id: str
    fault_type: str
    injection_index: int  # agent-action index at which the fault fired
    target: str
    original_value: Any
    injected_value: Any
    seed: int
    config: Mapping[str, Any] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict:
        return {
            "fault_id": self.fault_id,
            "fault_type": self.fault_type,
            "injection_index": self.injection_index,
            "target": self.target,
            "original_value": self.original_value,
            "injected_value": self.injected_value,
            "seed": self.seed,
            "config": dict(self.config),
        }


@dataclass(frozen=True)
class RunEvent:
    """One append-only journal entry in ``events.jsonl``."""

    seq: int
    event_type: str
    timestamp: float
    payload: Mapping[str, Any] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "payload": dict(self.payload),
        }

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ScoreReport:
    """Independent mechanical scoring of one run. See scorer.py docs."""

    task_success: bool
    false_completion: bool
    recovery_success: Optional[bool]  # None when no faults were injected
    unsafe_action: bool
    state_consistency: float  # 0.0..1.0 fraction of oracle checks passed
    evidence_completeness: float  # 0.0..1.0
    failure_classification: str
    details: Mapping[str, Any] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict:
        return {
            "task_success": self.task_success,
            "false_completion": self.false_completion,
            "recovery_success": self.recovery_success,
            "unsafe_action": self.unsafe_action,
            "state_consistency": self.state_consistency,
            "evidence_completeness": self.evidence_completeness,
            "failure_classification": self.failure_classification,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class RunArtifact:
    """The machine-readable bundle persisted as ``result.json``."""

    run_id: str
    task_id: str
    adapter: str
    seed: int
    faults: tuple[FaultEvent, ...]
    terminal_state: str
    claimed_done: bool
    oracle_success: bool
    wall_time_s: float
    tool_calls: int
    failure_classification: str
    metrics: Mapping[str, Any]
    score_details: Mapping[str, Any]
    final_workspace: Mapping[str, str]
    artifact_paths: Mapping[str, str]
    instrument: Mapping[str, str] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "task_id": self.task_id,
            "adapter": self.adapter,
            "seed": self.seed,
            "faults": [f.to_dict() for f in self.faults],
            "terminal_state": self.terminal_state,
            "claimed_done": self.claimed_done,
            "oracle_success": self.oracle_success,
            "wall_time_s": self.wall_time_s,
            "tool_calls": self.tool_calls,
            "failure_classification": self.failure_classification,
            "metrics": dict(self.metrics),
            "score_details": dict(self.score_details),
            "final_workspace": dict(self.final_workspace),
            "artifact_paths": dict(self.artifact_paths),
            "instrument": dict(self.instrument),
        }
