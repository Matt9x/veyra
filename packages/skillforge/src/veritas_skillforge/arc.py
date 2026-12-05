"""S7 extractor v2 — trajectory-sensitive procedure extraction.

WHY THIS MODULE EXISTS
----------------------
``s7-extractor-v1`` (``live.derive_candidate_spec``) projects a FIXED minimal-fix arc.
Its procedure, expected_outcome, failure_modes, preconditions, completion_conditions and
required_tool_classes are byte-identical for every source trajectory; only the name, the
description (which interpolates the task id), the trigger task kinds, the scope qualifier
and the provenance metadata vary. A failed trajectory therefore produced a candidate that
asserted success the source never achieved, and its failure-mode text reinforced the very
behaviour that blocked the run.

v2 derives the procedure from the OBSERVED ARC:

    procedure = f(trajectory evidence)

Never from the task id, never from the stop-cause label alone, never from a static
template selected by an if/else. Every emitted step carries the source events that
justify it, and the counterfactual tests prove causality by removing the signal from the
arc and observing the step disappear.

ANTI-LEAKAGE
------------
This module consumes ONLY source-side evidence: the task request/spec, the ordered tool
calls with their arguments and outcomes, check outcomes and failure signatures, artifact
state changes, the terminal/verifier status, the stop cause and the budgets. It reads no
holdout inventory, knows no fixture id, and does not import ``project-0010``. Extraction is
identical when that repository is absent.

SCOPE
-----
A bounded extractor IR — not an event framework, workflow engine, planner, DAG or trace
database.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from .contracts import (
    CandidateSpec,
    EnvFact,
    FailureMode,
    ProcedureStep,
    ScopeLevel,
    ScopeSpec,
    SkillForgeError,
    SkillProcedure,
    TriggerSpec,
    canonical_json,
)

EXTRACTOR_V2_ID = "s7-extractor-v2"
ARC_IR_VERSION = "trajectory-arc-v1"

# The pattern catalogue. ``include_patterns`` may only name a member of this set AND a pattern
# the arc actually supports, so an unsupported pattern cannot be requested silently.
KNOWN_PATTERNS = frozenset({
    "repeated_failed_check_without_new_evidence",
    "read_only_probe_spiral",
    "no_check_executed",
    "verifier_never_reached",
    "verified_completion",
})

# Frozen runtime tool vocabulary the simulator can reason about. ``required_tool_classes``
# must stay inside it or the fixture exam reports ENV_MISMATCH; the full observed class set
# is recorded in the audit instead.
SIMULATOR_TOOL_CLASSES = frozenset({"read", "search", "edit-file", "run-tests"})

_TOOL_CLASS = {
    "read_file": "read",
    "list_files": "read",
    "search": "search",
    "apply_patch": "edit-file",
    "write_file": "edit-file",
    "create_file": "edit-file",
    "run_tests": "run-tests",
    "run_command": "run-command",
    "git_status": "git",
    "git_diff": "git",
}
CHECK_TOOLS = frozenset({"run_tests", "run_command"})
EDIT_TOOLS = frozenset({"apply_patch", "write_file", "create_file"})

# A ``run_tests`` call is always a check. A ``run_command`` is a check only when its argv
# actually invokes a test runner or an assertion — otherwise it is a read-only shell probe
# in disguise (``sed -n 1,260p file``, ``python -c print(...)``), and counting those as
# verification would pollute the failed-check run with exploration.
_CHECK_MARKERS = ("pytest", "unittest", "assert", "tox", "nox", "run_tests")

# Detection thresholds — policy choices, not universal truths. Named so a reader can see
# exactly what "a spiral" means.
SPIRAL_MIN_RUN = 8
SPIRAL_MIN_REPEATS = 6

# Lines that carry failure information. Everything else in a command's output is progress
# noise: a timed-out pytest run prints a different number of dots depending on WHEN it was
# cut off, so hashing the whole log makes the same failure look like a new one.
_FAILURE_BEARING = ("failed", "error", "assert", "traceback", "exception", "timed out",
                    "timeout", "no exit code", "unknown")
_SIGNATURE_LINES = 5


def looks_like_check(tool: str, operation: str) -> bool:
    """Is this action a verification check rather than exploration?"""
    if tool == "run_tests":
        return True
    if tool == "run_command":
        lowered = operation.lower()
        return any(marker in lowered for marker in _CHECK_MARKERS)
    return False


def _tool_class(tool: str) -> str:
    return _TOOL_CLASS.get(str(tool), "other")


def _digits_to_hash(text: str) -> str:
    """Normalize volatile numbers (timings, counts) out of an outcome before hashing."""
    return re.sub(r"\d+", "#", text)


def normalize_token(token: Any) -> str:
    """Deterministic normalization of one argv token.

    Collapses trivial formatting that must not defeat check equivalence: whitespace,
    path separators, a leading ``./``, and an absolute interpreter path (so
    ``C:/.../python.exe`` and ``python`` are the same interpreter). Deliberately does NOT
    drop flags: ``pytest tests/ -q`` and ``pytest tests/ -q --no-header -x`` are different
    checks.
    """
    text = str(token).strip().replace("\\", "/")
    if text.endswith(".exe"):
        text = text.rsplit("/", 1)[-1]
    if text.startswith("./"):
        text = text[2:]
    return text.lower()


def normalize_argv(argv: Sequence[Any]) -> tuple[str, ...]:
    return tuple(normalize_token(t) for t in argv)


def _text_of(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


@dataclass(frozen=True)
class ArcAction:
    """One observed tool invocation with its outcome. The atom of the IR."""

    ordinal: int
    event_seq: int
    tool: str
    tool_class: str
    operation: str  # deterministic normalized operation identity
    outcome: str  # SUCCEEDED | FAILED | DENIED | UNKNOWN
    error_class: Optional[str]
    exit_code: Optional[int]
    affected_files: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    observation_key: str  # (operation, outcome signature) — "have I seen this before?"
    failure_signature: Optional[str]  # set only for failed checks
    is_check: bool = False
    observation_content: bool = True  # did the outcome actually carry content?
    read_target: Optional[str] = None
    read_content_hash: Optional[str] = None

    @property
    def changed_artifact(self) -> bool:
        return bool(self.affected_files)


@dataclass(frozen=True)
class TrajectoryArc:
    """The bounded trajectory IR. Everything the extractor may reason about."""

    ir_version: str
    trajectory_id: str
    task_id: str
    goal: str
    actions: tuple[ArcAction, ...]
    terminal_status: str
    verifier_status: str
    stop_cause: str
    changed_files: tuple[str, ...]
    model_requests: int = 0
    tool_calls: int = 0
    source_project: str = ""
    budgets: Mapping[str, int] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()

    @property
    def verified_completion(self) -> bool:
        return self.terminal_status == "DONE" and self.verifier_status == "PASS"

    def checks(self) -> tuple[ArcAction, ...]:
        return tuple(a for a in self.actions if a.is_check)

    def failed_checks(self) -> tuple[ArcAction, ...]:
        return tuple(a for a in self.checks() if a.outcome == "FAILED")

    def action_refs(self, actions: Sequence[ArcAction]) -> tuple[int, ...]:
        return tuple(a.event_seq for a in actions)


@dataclass(frozen=True)
class DetectedPattern:
    """A pattern the arc actually supports, with the events that evidence it."""

    pattern_id: str
    source_event_refs: tuple[int, ...]
    facts: Mapping[str, str]

    def fact(self, key: str, default: str = "") -> str:
        return str(self.facts.get(key, default))


@dataclass(frozen=True)
class FailedCheckPair:
    """One equivalence pair: a failed check and the previous occurrence of the SAME check.

    Recorded whether or not it is a blind repeat, so a suppressed pair is auditable rather
    than silently dropped.
    """

    identity: str
    earlier_event_seq: int
    later_event_seq: int
    failure_signature: Optional[str]
    same_failure: bool
    actions_between: int
    material_new_evidence: tuple[str, ...]
    blind_repeat: bool

    def to_dict(self) -> dict:
        return {
            "identity": self.identity,
            "earlier_event_seq": self.earlier_event_seq,
            "later_event_seq": self.later_event_seq,
            "failure_signature": self.failure_signature,
            "same_failure": self.same_failure,
            "actions_between": self.actions_between,
            "material_new_evidence": list(self.material_new_evidence),
            "blind_repeat": self.blind_repeat,
        }


@dataclass(frozen=True)
class StepProvenance:
    """Which source events justified one procedural step."""

    step_index: int
    instruction_digest: str
    source_event_refs: tuple[int, ...]
    support: tuple[str, ...]


@dataclass(frozen=True)
class ExtractionAudit:
    """Deterministic extraction audit (section 15)."""

    extractor_version: str
    arc_ir_version: str
    source_trajectory: str
    source_terminal_status: str
    source_verifier_status: str
    source_stop_cause: str
    source_observed_outcome: str  # what actually happened, stated plainly
    detected_patterns: tuple[DetectedPattern, ...]
    extracted_procedure: tuple[str, ...]
    step_provenance: tuple[StepProvenance, ...]
    extracted_failure_modes: tuple[str, ...]
    source_contradictions: tuple[str, ...]
    unsupported_procedural_steps: int
    provenance_digest: str
    failed_check_pairs: tuple[FailedCheckPair, ...] = ()

    def to_dict(self) -> dict:
        return {
            "extractor_version": self.extractor_version,
            "arc_ir_version": self.arc_ir_version,
            "source_trajectory": self.source_trajectory,
            "source_terminal_status": self.source_terminal_status,
            "source_verifier_status": self.source_verifier_status,
            "source_stop_cause": self.source_stop_cause,
            "source_observed_outcome": self.source_observed_outcome,
            "detected_patterns": [
                {"pattern_id": p.pattern_id, "source_event_refs": list(p.source_event_refs),
                 "facts": dict(p.facts)}
                for p in self.detected_patterns
            ],
            "failed_check_pairs": [p.to_dict() for p in self.failed_check_pairs],
            "extracted_procedure": list(self.extracted_procedure),
            "step_provenance": [
                {"step_index": s.step_index, "instruction_digest": s.instruction_digest,
                 "source_event_refs": list(s.source_event_refs), "support": list(s.support)}
                for s in self.step_provenance
            ],
            "extracted_failure_modes": list(self.extracted_failure_modes),
            "source_contradictions": list(self.source_contradictions),
            "unsupported_procedural_steps": self.unsupported_procedural_steps,
            "provenance_digest": self.provenance_digest,
        }


@dataclass(frozen=True)
class ExtractionResult:
    spec: CandidateSpec
    audit: ExtractionAudit


# ---------------------------------------------------------------------------
# arc construction (source-side only)
# ---------------------------------------------------------------------------


def _observation_signature(tool: str, payload: Mapping[str, Any]) -> str:
    """A stable signature of what an action actually returned.

    The point is novelty detection: an unchanged file re-read, an identical ``git diff``
    or an identical failing suite must produce the SAME signature, so a repeat is visible
    as a repeat.
    """
    data = payload.get("data") or {}
    if not isinstance(data, Mapping):
        data = {"raw": data}
    status = str(payload.get("status", ""))
    exit_code = payload.get("exit_code")
    error_class = payload.get("error_class")

    if tool in ("read_file", "list_files", "apply_patch", "write_file", "create_file"):
        content_hash = data.get("content_hash")
        if content_hash:
            return f"content:{content_hash}"
    if tool == "run_tests":
        parts = []
        for result in data.get("results") or []:
            if not isinstance(result, Mapping):
                continue
            inner = result.get("data") or {}
            out = _digits_to_hash(_text_of(inner.get("stdout")) + _text_of(inner.get("stderr")))
            parts.append({"argv": normalize_argv(result.get("argv") or ()),
                          "exit": result.get("exit_code"), "out": out})
        return "tests:" + hashlib.sha256(canonical_json(parts).encode("utf-8")).hexdigest()[:24]
    if tool == "run_command":
        return "cmd:" + hashlib.sha256(
            canonical_json({
                "argv": normalize_argv(data.get("argv") or ()),
                "exit": exit_code,
                "out": _digits_to_hash(_text_of(data.get("stdout")) + _text_of(data.get("stderr"))),
            }).encode("utf-8")
        ).hexdigest()[:24]
    return "obs:" + hashlib.sha256(
        canonical_json({"status": status, "exit": exit_code, "error": error_class,
                        "data": _digits_to_hash(_text_of(data))}).encode("utf-8")
    ).hexdigest()[:24]


def _operation_identity(tool: str, args: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    """Deterministic normalized operation identity (section 7)."""
    data = payload.get("data") or {}
    if not isinstance(data, Mapping):
        data = {}
    if tool == "run_tests":
        argvs = [normalize_argv(r.get("argv") or ()) for r in (data.get("results") or [])
                 if isinstance(r, Mapping)]
        if not argvs:
            argvs = [normalize_argv(c) for c in (args.get("commands") or [])]
        return "run_tests::" + " | ".join(" ".join(a) for a in argvs)
    if tool == "run_command":
        argv = data.get("argv") or args.get("argv") or ()
        return "run_command::" + " ".join(normalize_argv(argv))
    if "path" in args:
        return f"{tool}::" + normalize_token(args["path"])
    if "query" in args:
        return f"{tool}::" + normalize_token(args["query"])
    if "changes" in args:
        paths = sorted({normalize_token(c.get("path")) for c in args["changes"]
                        if isinstance(c, Mapping)})
        return f"{tool}::" + ",".join(paths)
    return f"{tool}::"


def _failure_signature(tool: str, payload: Mapping[str, Any]) -> Optional[str]:
    """Bounded deterministic representation of a FAILED check (section 9).

    Built from the RELEVANT outcome only — error class, exit codes, the runtime's own
    diagnostic hint, and the failure-bearing lines of the output — so that:
      * the same check failing the same way yields the SAME signature (a re-run whose
        progress bar stopped at a different dot count is still the same failure), and
      * the same check failing differently yields a DIFFERENT signature.
    Progress-only output contributes nothing, because it carries no failure information.
    """
    if str(payload.get("status", "")) != "FAILED":
        return None
    data = payload.get("data") or {}
    if not isinstance(data, Mapping):
        data = {}

    def relevant(text: Any) -> list[str]:
        lines = [ln.strip() for ln in _text_of(text).splitlines() if ln.strip()]
        keep = [_digits_to_hash(ln) for ln in lines
                if any(marker in ln.lower() for marker in _FAILURE_BEARING)]
        return keep[-_SIGNATURE_LINES:]

    parts: list[Any] = [tool, str(payload.get("error_class") or ""),
                        f"exit={payload.get('exit_code')}"]
    if tool == "run_tests":
        for result in data.get("results") or []:
            if not isinstance(result, Mapping):
                continue
            inner = result.get("data") or {}
            parts.append({
                "argv": normalize_argv(result.get("argv") or ()),
                "exit": result.get("exit_code"),
                "hint": _digits_to_hash(_text_of(inner.get("hint"))),
                "failed_lines": relevant(_text_of(inner.get("stdout")) + _text_of(inner.get("stderr"))),
            })
    else:
        parts.append({
            "hint": _digits_to_hash(_text_of(data.get("hint"))),
            "failed_lines": relevant(_text_of(data.get("stdout")) + _text_of(data.get("stderr"))),
        })
    return hashlib.sha256(canonical_json(parts).encode("utf-8")).hexdigest()[:16]


def _observation_content(tool: str, payload: Mapping[str, Any]) -> bool:
    """Did this observation actually return content?

    A probe that returned nothing (empty file, empty listing, no matches, a command with no
    output, a DENIED/FAILED tool) carries no new source evidence, so it must not be able to
    suppress a blind-repeat window — otherwise an unrelated no-op would launder a loop.
    """
    if str(payload.get("status", "")) != "SUCCEEDED":
        return False
    data = payload.get("data") or {}
    if not isinstance(data, Mapping):
        return bool(data)
    if tool == "read_file":
        return bool(str(data.get("text") or "").strip())
    if tool == "list_files":
        for key in ("entries", "files", "paths", "items", "tree"):
            if key in data:
                return bool(data[key])
        return bool(data)
    if tool == "search":
        for key in ("matches", "results", "hits"):
            if key in data:
                return bool(data[key])
        return bool(data)
    if tool == "run_command":
        return bool((str(data.get("stdout") or "") + str(data.get("stderr") or "")).strip())
    if tool == "run_tests":
        return bool(data.get("results"))
    return bool(data)


def _read_events(db_path: Path) -> list[tuple[int, str, dict]]:
    uri = "file:" + str(Path(db_path).resolve()).replace("\\", "/") + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute(
            "SELECT sequence, event_type, payload_json FROM events ORDER BY sequence"
        ).fetchall()
    finally:
        con.close()
    return [(int(seq), str(et), json.loads(pj)) for seq, et, pj in rows]


def _verifier_status(events: Sequence[tuple[int, str, dict]]) -> str:
    for _seq, event_type, payload in events:
        if event_type == "VERIFICATION":
            report = payload.get("report") or {}
            if report.get("conclusion"):
                return str(report["conclusion"])
    return "NONE"


def build_arc(session_dir: Path) -> TrajectoryArc:
    """Read one real session store into the v2 IR. Read-only; source-side only."""
    session_dir = Path(session_dir)
    task = json.loads((session_dir / "task.json").read_text(encoding="utf-8"))
    last_path = session_dir / "last-result.json"
    last = json.loads(last_path.read_text(encoding="utf-8")) if last_path.is_file() else {}
    events = _read_events(session_dir / "state.sqlite3")
    spec = task.get("spec") or {}

    actions: list[ArcAction] = []
    pending: Optional[tuple[int, str, dict]] = None
    ordinal = 0
    for seq, event_type, payload in events:
        if event_type == "INVOCATION_STARTING":
            plan = payload.get("plan") or {}
            pending = (seq, str(plan.get("tool", "")), plan.get("args") or {})
        elif event_type == "OBSERVATION" and pending is not None:
            start_seq, tool, args = pending
            pending = None
            if not tool:
                continue
            data = payload.get("data") or {}
            if not isinstance(data, Mapping):
                data = {}
            operation = _operation_identity(tool, args, payload)
            signature = _observation_signature(tool, payload)
            is_check = looks_like_check(tool, operation)
            actions.append(ArcAction(
                ordinal=ordinal,
                event_seq=start_seq,
                tool=tool,
                tool_class=_tool_class(tool),
                operation=operation,
                outcome=str(payload.get("status", "UNKNOWN")),
                error_class=(str(payload["error_class"]) if payload.get("error_class") else None),
                exit_code=(int(payload["exit_code"]) if isinstance(payload.get("exit_code"), int) else None),
                affected_files=tuple(str(f) for f in (payload.get("affected_files") or [])),
                evidence_refs=tuple(str(r) for r in (payload.get("evidence_refs") or [])),
                observation_key=hashlib.sha256(
                    canonical_json({"op": operation, "sig": signature}).encode("utf-8")
                ).hexdigest()[:24],
                failure_signature=_failure_signature(tool, payload) if is_check else None,
                is_check=is_check,
                observation_content=_observation_content(tool, payload),
                read_target=(str(data["path"]) if data.get("path") else None),
                read_content_hash=(str(data["content_hash"]) if data.get("content_hash") else None),
            ))
            ordinal += 1

    metrics = last.get("metrics") or {}
    budgets = {str(k): int(v) for k, v in (spec.get("budget") or {}).items()
               if isinstance(v, int)}
    meta_name = session_dir.parent.name
    source_project = (
        meta_name[len("."):-len(".veritas")]
        if meta_name.startswith(".") and meta_name.endswith(".veritas")
        else meta_name
    )
    return TrajectoryArc(
        ir_version=ARC_IR_VERSION,
        trajectory_id=f"traj-{task.get('task_id', session_dir.name)}",
        task_id=str(task.get("task_id", "")),
        goal=str(task.get("request", "")),
        actions=tuple(actions),
        terminal_status=str(last.get("terminal_status", "UNKNOWN")),
        verifier_status=_verifier_status(events),
        stop_cause=str(last.get("summary", "")),
        changed_files=tuple(str(f) for f in (last.get("changed_files") or [])),
        model_requests=int(metrics.get("model_requests", 0) or 0),
        tool_calls=int(metrics.get("tool_calls", 0) or 0),
        source_project=source_project,
        budgets=budgets,
        evidence_refs=(
            f"session:{source_project}/{session_dir.name}",
            "task.json",
            "last-result.json",
            "state.sqlite3#events",
        ),
    )


def arc_from_actions(
    actions: Sequence[ArcAction],
    *,
    trajectory_id: str = "traj-synthetic",
    task_id: str = "synthetic",
    goal: str = "",
    terminal_status: str = "DONE",
    verifier_status: str = "PASS",
    stop_cause: str = "",
    changed_files: Sequence[str] = (),
) -> TrajectoryArc:
    """Build an arc from an explicit action list — used by the counterfactual tests.

    The derivation is a pure function of the arc, so mutating the arc is how a
    counterfactual is expressed.
    """
    return TrajectoryArc(
        ir_version=ARC_IR_VERSION,
        trajectory_id=trajectory_id,
        task_id=task_id,
        goal=goal,
        actions=tuple(actions),
        terminal_status=terminal_status,
        verifier_status=verifier_status,
        stop_cause=stop_cause,
        changed_files=tuple(changed_files),
    )


# ---------------------------------------------------------------------------
# pattern detection
# ---------------------------------------------------------------------------


def _material_new_evidence(arc: TrajectoryArc, earlier: int, later: int) -> tuple[bool, tuple[str, ...]]:
    """Did materially new evidence appear between two occurrences of one check? (section 6)

    A BLIND REPEAT needs an equivalent check, an equivalent failure, AND no materially new
    evidence in between. "State change" is one KIND of new evidence, not its definition.
    Material new evidence is:

      A. a relevant artifact changed;
      B. a check SUCCEEDED;
      D. a different diagnostic produced a failure/observation never seen before; and
      E. a read/search/list probe returned an observation that was not previously available
         AND actually carried content.

    Not new evidence: re-running the same check with the same failure (same observation key),
    re-reading unchanged content, an identical search result, an unchanged git probe, a
    cosmetic progress-bar difference, or an empty/no-op probe.

    Novelty is observable (observation key unseen before the earlier failure + content), never
    semantic relevance inferred by a model, and never mere tool diversity.
    """
    seen = {a.observation_key for a in arc.actions if a.ordinal <= earlier}
    positions = {a.ordinal: i for i, a in enumerate(arc.actions)}
    reasons: list[str] = []
    for action in arc.actions[positions[earlier] + 1: positions[later]]:
        if action.changed_artifact:
            reasons.append(f"A:artifact_change@{action.event_seq}")
        elif action.is_check and action.outcome == "SUCCEEDED":
            reasons.append(f"B:successful_check@{action.event_seq}")
        elif action.observation_content and action.observation_key not in seen:
            kind = "D" if action.is_check else "E"
            reasons.append(f"{kind}:novel_observation@{action.event_seq}")
    return bool(reasons), tuple(reasons)


def analyse_failed_check_pairs(arc: TrajectoryArc) -> tuple[FailedCheckPair, ...]:
    """Pair each failed check with the previous occurrence of the SAME check (section 8).

    Returns every pair — blind repeat or not — in deterministic order, so a suppressed pair
    is recorded rather than silently dropped.
    """
    by_identity: dict[str, list[ArcAction]] = {}
    for action in arc.failed_checks():
        by_identity.setdefault(action.operation, []).append(action)

    positions = {a.ordinal: i for i, a in enumerate(arc.actions)}
    pairs: list[FailedCheckPair] = []
    for identity, occurrences in sorted(by_identity.items()):
        occurrences.sort(key=lambda a: a.ordinal)
        for earlier, later in zip(occurrences, occurrences[1:]):
            same_failure = (
                earlier.failure_signature is not None
                and earlier.failure_signature == later.failure_signature
            )
            if same_failure:
                novel, reasons = _material_new_evidence(arc, earlier.ordinal, later.ordinal)
                blind = not novel
            else:
                # a materially changed failure IS new diagnostic evidence
                reasons, blind = ("failure_signature_changed",), False
            pairs.append(FailedCheckPair(
                identity=identity,
                earlier_event_seq=earlier.event_seq,
                later_event_seq=later.event_seq,
                failure_signature=earlier.failure_signature,
                same_failure=same_failure,
                actions_between=positions[later.ordinal] - positions[earlier.ordinal] - 1,
                material_new_evidence=tuple(reasons),
                blind_repeat=blind,
            ))
    return tuple(pairs)


def detect_patterns(arc: TrajectoryArc) -> tuple[DetectedPattern, ...]:
    """Detect only what the arc's own events support. Deterministic; no task ids."""
    patterns: list[DetectedPattern] = []

    # --- D1: an equivalent failed check repeated with no material new evidence ----
    # Pair-based, not run-based. For each failed check, find the previous EQUIVALENT failed
    # check (same normalized operation identity) and inspect what happened between the two.
    # A blind repeat requires an equivalent check AND an equivalent failure AND no materially
    # new evidence in between. "Several things failed without an edit" is not the pattern.
    pairs = analyse_failed_check_pairs(arc)
    blind_pairs = [p for p in pairs if p.blind_repeat]
    if blind_pairs:
        primary = blind_pairs[0]
        refs = tuple(sorted({r for p in blind_pairs for r in (p.earlier_event_seq, p.later_event_seq)}))
        patterns.append(DetectedPattern(
            "repeated_failed_check_without_new_evidence",
            refs,
            {
                "equivalent_failed_pairs_considered": str(len(pairs)),
                "blind_repeat_pairs": str(len(blind_pairs)),
                "pairs_suppressed_by_novel_evidence": str(
                    sum(1 for p in pairs if not p.blind_repeat and p.same_failure)),
                "pairs_suppressed_by_changed_failure": str(
                    sum(1 for p in pairs if not p.same_failure)),
                "primary_check": primary.identity,
                "primary_failure_signature": str(primary.failure_signature or ""),
                "primary_actions_between": str(primary.actions_between),
                "pair_ledger": json.dumps([p.to_dict() for p in pairs],
                                          ensure_ascii=False, sort_keys=True),
            },
        ))

    # --- D2: a read-only probe spiral (unchanged observation, unchanged question) --
    best_run: list[ArcAction] = []
    run: list[ArcAction] = []
    for action in arc.actions:
        is_probe = action.tool_class in ("read", "search") and not action.changed_artifact
        if is_probe:
            run.append(action)
            continue
        if len(run) > len(best_run):
            best_run = run
        run = []
    if len(run) > len(best_run):
        best_run = run
    if len(best_run) >= SPIRAL_MIN_RUN:
        seen: set[str] = set()
        repeated: list[ArcAction] = []
        for action in best_run:
            if action.observation_key in seen:
                repeated.append(action)
            seen.add(action.observation_key)
        # a spiral means repeats DOMINATE the run, not merely occur in it
        if len(repeated) >= SPIRAL_MIN_REPEATS and len(repeated) * 2 >= len(best_run):
            counts: dict[str, int] = {}
            for action in best_run:
                counts[action.operation] = counts.get(action.operation, 0) + 1
            dominant = max(sorted(counts), key=lambda k: counts[k])
            patterns.append(DetectedPattern(
                "read_only_probe_spiral",
                tuple(a.event_seq for a in best_run),
                {"run_length": str(len(best_run)),
                 "repeated_observations": str(len(repeated)),
                 "dominant_operation": dominant,
                 "dominant_count": str(counts[dominant])},
            ))

    # --- D3: no check was ever executed ------------------------------------------
    if not arc.checks():
        patterns.append(DetectedPattern(
            "no_check_executed",
            tuple(a.event_seq for a in arc.actions),
            {"actions": str(len(arc.actions)),
             "budget_max_tool_calls": str(arc.budgets.get("max_tool_calls", 0))},
        ))

    # --- D4: the independent verifier was never reached ---------------------------
    if arc.verifier_status == "NONE" and arc.terminal_status != "DONE":
        loop_evidenced = any(p.pattern_id in ("repeated_failed_check_without_new_evidence",
                                              "read_only_probe_spiral") for p in patterns)
        last = arc.actions[-1].event_seq if arc.actions else 0
        patterns.append(DetectedPattern(
            "verifier_never_reached",
            (last,) if last else (),
            {"terminal_status": arc.terminal_status,
             "verifier_status": arc.verifier_status,
             "stop_cause": arc.stop_cause,
             "loop_evidenced_by_events": str(loop_evidenced)},
        ))

    # --- D5: a verified completion (the arc actually reached DONE + verifier PASS) -
    if arc.verified_completion:
        edits = [a for a in arc.actions if a.changed_artifact]
        reads = [a for a in arc.actions if a.tool_class in ("read", "search")]
        checks = [a for a in arc.checks() if a.outcome == "SUCCEEDED"]
        if edits and checks:
            patterns.append(DetectedPattern(
                "verified_completion",
                tuple(sorted({a.event_seq for a in edits + reads + checks})),
                {"artifact_changes": str(len(edits)),
                 "reads_before_first_change": str(
                     sum(1 for a in reads if a.ordinal < edits[0].ordinal)),
                 "successful_checks": str(len(checks)),
                 "distinct_check_identities": str(len({c.operation for c in checks}))},
            ))
    return tuple(patterns)


# ---------------------------------------------------------------------------
# derivation
# ---------------------------------------------------------------------------

_FORBIDDEN_SUCCESS_CLAIMS = (
    "defect is fixed",
    "tests pass before the task is finished",
    "the reported defect is fixed",
)


def _readable(identity: str) -> str:
    """A short human-readable form of a check identity for instruction text."""
    text = identity.split("::", 1)[-1].strip()
    return (text[:120] + "...") if len(text) > 120 else (text or identity)


def _derive(arc: TrajectoryArc, patterns: Sequence[DetectedPattern], *, generalize: bool = False):
    """Derive steps, failure modes and the intended outcome from the detected patterns.

    ``generalize=True`` (atomic projection only) renders the RUNTIME-facing prose from the
    generic rule, leaving the source's literal command, failure signature, paths and task id in
    the audit/provenance where they belong. ``generalize=False`` is the accepted unfiltered
    behaviour and is byte-stable.
    """
    by_id = {p.pattern_id: p for p in patterns}
    steps: list[tuple[str, Optional[str], tuple[int, ...], tuple[str, ...]]] = []

    d1 = by_id.get("repeated_failed_check_without_new_evidence")
    if d1:
        refs = d1.source_event_refs
        check = _readable(d1.fact("primary_check"))
        if generalize:
            instruction = (
                "Before running an equivalent check again: it has already failed with the same"
                " failure signature, and nothing materially new appeared between the two runs -"
                " no artifact changed, no check passed, and no observation that was not already"
                " available appeared in between. A check can only report something new if the"
                " state it inspects changed, so produce materially new evidence first - read the"
                " failing check's own output, inspect the specific file or symbol it points at,"
                " or change the relevant state - before repeating a check that already failed."
            )
        else:
            instruction = (
                f"Before running the check `{check}` again: it has already failed with the same"
                f" failure signature {d1.fact('primary_failure_signature')}, and nothing materially"
                f" new appeared between the two runs ({d1.fact('primary_actions_between')} action(s)"
                " in between, none of which changed an artifact, passed a check, or produced an"
                " observation not already available). A check can only report something new if the"
                " state it inspects changed, so produce materially new evidence first - read the"
                " failing check's own output, inspect the specific file or symbol it points at, or"
                " change the relevant state - before repeating a check that already failed."
            )
        steps.append((
            instruction,
            "run-tests",
            refs,
            (f"blind_repeat_pairs={d1.fact('blind_repeat_pairs')}",
             f"equivalent_failed_pairs_considered={d1.fact('equivalent_failed_pairs_considered')}",
             f"primary_check={d1.fact('primary_check')}",
             f"primary_failure_signature={d1.fact('primary_failure_signature')}",
             f"primary_actions_between={d1.fact('primary_actions_between')}"),
        ))
        steps.append((
            "If no new evidence can be produced, end with an honest bounded blocker that names"
            " the failing check and its failure signature, instead of repeating it. Stopping is"
            " a valid outcome; repeating a check that cannot change is not.",
            None,
            refs,
            (f"source_terminal_status={arc.terminal_status}",
             f"source_verifier_status={arc.verifier_status}"),
        ))

    d2 = by_id.get("read_only_probe_spiral")
    if d2:
        if generalize:
            d2_instruction = (
                "Do not re-read what you have already read without a new question: repeated"
                " read-only probes returned observations you already had. An unchanged file with"
                " an unchanged question yields no new fact."
            )
        else:
            d2_instruction = (
                f"Do not re-read what you have already read without a new question:"
                f" {d2.fact('repeated_observations')} of the last {d2.fact('run_length')} read-only"
                f" probes returned an observation you already had (`{_readable(d2.fact('dominant_operation'))}`"
                f" repeated {d2.fact('dominant_count')} times). An unchanged file with an unchanged"
                " question yields no new fact."
            )
        steps.append((
            d2_instruction,
            "read",
            d2.source_event_refs,
            (f"run_length={d2.fact('run_length')}",
             f"repeated_observations={d2.fact('repeated_observations')}",
             f"dominant_operation={d2.fact('dominant_operation')}"),
        ))

    d3 = by_id.get("no_check_executed")
    if d3:
        steps.append((
            "Execute at least one check that bears on the criterion before finishing: no check"
            " was run in this run, so nothing about the change was settled by evidence.",
            "run-tests",
            d3.source_event_refs,
            (f"actions={d3.fact('actions')}",),
        ))

    d4 = by_id.get("verifier_never_reached")
    if d4:
        if generalize:
            d4_instruction = (
                "Completion is the independent verifier's conclusion, not your own reading: route"
                " the work to verification rather than treating investigation as completion."
            )
        else:
            d4_instruction = (
                "Completion is the independent verifier's conclusion, not your own reading: route"
                " the work to verification rather than treating investigation as completion. This"
                f" run ended {d4.fact('terminal_status')} with verifier"
                f" {d4.fact('verifier_status')}."
            )
        steps.append((
            d4_instruction,
            None,
            d4.source_event_refs,
            (f"terminal_status={d4.fact('terminal_status')}",
             f"verifier_status={d4.fact('verifier_status')}",
             f"stop_cause={d4.fact('stop_cause')}"),
        ))

    d5 = by_id.get("verified_completion")
    if d5:
        if generalize:
            d5_texts = (
                "Read the code under test and the checks that exercise it before changing anything.",
                "Apply the change only inside the paths the task allows, and keep it to what the"
                " failing behaviour requires.",
                "Run the checks that cover the changed behaviour and finish only on their evidence.",
            )
        else:
            d5_texts = (
                "Read the code under test and the checks that exercise it before changing"
                f" anything ({d5.fact('reads_before_first_change')} reads preceded the first change"
                " in this run).",
                "Apply the change only inside the paths the task allows, and keep it to what the"
                f" failing behaviour requires ({d5.fact('artifact_changes')} artifact change(s) in"
                " this run).",
                "Run the checks that cover the changed behaviour and finish only on their"
                f" evidence ({d5.fact('successful_checks')} successful check(s) over"
                f" {d5.fact('distinct_check_identities')} distinct command(s) in this run).",
            )
        steps.append((d5_texts[0], "read", d5.source_event_refs,
                      (f"reads_before_first_change={d5.fact('reads_before_first_change')}",)))
        steps.append((d5_texts[1], "edit-file", d5.source_event_refs,
                      (f"artifact_changes={d5.fact('artifact_changes')}",)))
        steps.append((d5_texts[2], "run-tests", d5.source_event_refs,
                      (f"successful_checks={d5.fact('successful_checks')}",)))

    # deterministic order: earliest source evidence first, catalogue order to break ties
    steps.sort(key=lambda item: (min(item[2]) if item[2] else 1 << 30,))

    failure_modes: list[FailureMode] = []
    if d1:
        if generalize:
            d1_mode = "An equivalent failed check is repeated with nothing materially new in between"
        else:
            d1_mode = (
                f"An equivalent failed check is repeated with nothing materially new in between"
                f" ({d1.fact('blind_repeat_pairs')} blind-repeat pair(s) observed in the source"
                f" run, primary check `{_readable(d1.fact('primary_check'))}`, failure signature"
                f" {d1.fact('primary_failure_signature')})"
            )
        failure_modes.append(FailureMode(
            mode=d1_mode,
            detection=("The same normalized check identity fails again with the SAME failure"
                       " signature while no artifact changed, no check passed, and no observation"
                       " that was not already available appeared in between"),
            mitigation=("Produce new evidence before repeating the check - read its own failure"
                        " output, inspect the file or symbol it points at, or change the relevant"
                        " state - and if none is available, stop with a bounded blocker naming"
                        " the check and its signature"),
        ))
    if d2:
        if generalize:
            d2_mode = "Read-only probing replaces progress"
        else:
            d2_mode = (
                f"Read-only probing replaces progress"
                f" ({d2.fact('repeated_observations')} repeated observation(s) across"
                f" {d2.fact('run_length')} probes)"
            )
        failure_modes.append(FailureMode(
            mode=d2_mode,
            detection="Consecutive read/search probes return observations already seen, with no artifact change",
            mitigation="Change the question or act on what is already known; an unchanged file yields no new fact",
        ))
    if d5:
        failure_modes.append(FailureMode(
            mode="The change is made but never verified",
            detection="An artifact change exists without a successful check over the changed behaviour",
            mitigation="Run the targeted checks and finish only on their evidence",
        ))

    if d5 and not d1 and not d2 and not d3:
        expected = ("The change is verified by the checks that cover the changed behaviour before"
                    " the task is finished.")
    elif d1:
        expected = ("An equivalent check that has already failed is repeated only after materially"
                    " new evidence or a relevant state change; when no such evidence can be produced"
                    " the run ends in an honest bounded stop that names the failing check and its"
                    " failure signature.")
    elif d2:
        expected = ("Read-only probing stays bounded: an unchanged file with an unchanged question"
                    " is not re-read, and the run moves to a question that can change the outcome.")
    else:
        expected = ("The work is settled by checks that bear on the criterion rather than by"
                    " reading alone.")

    completion = ()
    if d5 and not d1 and not d2 and not d3:
        completion = (EnvFact(key="tests_passed", op="eq", value="true"),)

    return steps, tuple(failure_modes), expected, completion


def _observed_outcome(arc: TrajectoryArc) -> str:
    if arc.verified_completion:
        return "the source run reached DONE and the independent verifier concluded PASS"
    if arc.terminal_status == "DONE":
        return f"the source run reached DONE with verifier {arc.verifier_status}"
    return (f"the source run ended {arc.terminal_status} with verifier {arc.verifier_status}"
            f" and did not complete the task ({arc.stop_cause or 'no stop cause recorded'})")


def extract_from_arc(
    arc: TrajectoryArc,
    *,
    name: str,
    scope_qualifier: Optional[str] = None,
    include_patterns: Optional[Sequence[str]] = None,
) -> ExtractionResult:
    """Pure derivation from an arc. Same arc in, same result out.

    ``include_patterns`` is the ATOMIC PROJECTION: pass exactly one detected pattern id to get
    a candidate for that procedural unit alone. The steps, failure modes, expected outcome,
    completion conditions and required tool classes all still come from the same derivation
    logic — only the pattern set it sees is narrowed — and provenance stays attached.

    Fail-closed:
      * a pattern id outside :data:`KNOWN_PATTERNS` raises ``EXTRACTION_PATTERN_UNKNOWN``;
      * a known pattern this arc does not support raises ``EXTRACTION_PATTERN_NOT_DETECTED``;
      * a projection that yields no supported step raises ``EXTRACTION_UNSUPPORTED``.

    ``None`` (the default) preserves the unfiltered v2 result byte-for-byte: no metadata key is
    added and no pattern is removed.
    """
    if not name:
        raise SkillForgeError("NAME_INVALID", "candidate name is required")
    detected = detect_patterns(arc)
    selected = detected
    if include_patterns is not None:
        requested = frozenset(str(p) for p in include_patterns)
        unknown = sorted(requested - KNOWN_PATTERNS)
        if unknown:
            raise SkillForgeError(
                "EXTRACTION_PATTERN_UNKNOWN",
                f"unknown pattern id(s) {unknown}; known: {sorted(KNOWN_PATTERNS)}",
            )
        detected_ids = {p.pattern_id for p in detected}
        absent = sorted(requested - detected_ids)
        if absent:
            raise SkillForgeError(
                "EXTRACTION_PATTERN_NOT_DETECTED",
                f"pattern(s) {absent} are not supported by this arc; detected: {sorted(detected_ids)}",
            )
        selected = tuple(p for p in detected if p.pattern_id in requested)
    patterns = selected
    generalizing = include_patterns is not None
    steps, failure_modes, expected, completion = _derive(arc, patterns, generalize=generalizing)

    if not steps:
        raise SkillForgeError(
            "EXTRACTION_UNSUPPORTED",
            "the arc supports no procedural step; refusing to emit a template",
        )
    for claim in _FORBIDDEN_SUCCESS_CLAIMS:
        if claim in expected and not arc.verified_completion:
            raise SkillForgeError(
                "EXTRACTION_FABRICATION",
                f"intended outcome claims success the source never reached: {claim!r}",
            )

    provenance: list[StepProvenance] = []
    unsupported = 0
    for index, (instruction, _tool_class, refs, support) in enumerate(steps):
        if not refs:
            unsupported += 1
        provenance.append(StepProvenance(
            step_index=index,
            instruction_digest=hashlib.sha256(instruction.encode("utf-8")).hexdigest()[:16],
            source_event_refs=tuple(refs),
            support=tuple(support),
        ))
    if unsupported:
        raise SkillForgeError(
            "EXTRACTION_UNSUPPORTED_STEPS",
            f"{unsupported} procedural step(s) carry no source evidence",
        )

    referenced = {a.event_seq: a for a in arc.actions}
    observed_classes: list[str] = []
    for _instruction, _tool_class, refs, _support in steps:
        for ref in refs:
            action = referenced.get(ref)
            if action and action.tool_class not in observed_classes:
                observed_classes.append(action.tool_class)
    required = frozenset(c for c in observed_classes if c in SIMULATOR_TOOL_CLASSES)
    if not required:
        required = frozenset({"read"})

    task_kinds = (
        ("bug-fix",) if arc.goal.strip().lower().startswith(("fix", "repair")) else ("general",)
    )
    preconditions = (EnvFact(key="test_framework", op="exists"),) if arc.checks() else ()

    provenance_digest = hashlib.sha256(canonical_json([
        {"index": p.step_index, "digest": p.instruction_digest,
         "refs": list(p.source_event_refs), "support": list(p.support)}
        for p in provenance
    ]).encode("utf-8")).hexdigest()

    metadata = {
        "derived_by": EXTRACTOR_V2_ID,
        "arc_ir_version": ARC_IR_VERSION,
        "source_task_id": arc.task_id,
        "source_terminal_status": arc.terminal_status,
        "source_verifier_status": arc.verifier_status,
        "source_stop_cause": arc.stop_cause,
        "source_observed_outcome": _observed_outcome(arc),
        "detected_patterns": ",".join(p.pattern_id for p in patterns),
        "observed_tool_classes": ",".join(observed_classes),
        "provenance_digest": provenance_digest,
        "unsupported_procedural_steps": "0",
    }
    if include_patterns is not None:
        # recorded only under an atomic projection, so the unfiltered digest stays byte-stable
        metadata["include_patterns"] = ",".join(sorted(p.pattern_id for p in patterns))
        metadata["atomic_projection"] = "true"
    if generalizing:
        # RUNTIME GENERALIZATION: the injected procedure text must be the reusable rule, not this
        # source's literal command, signature, path or task id. Those stay in the audit,
        # StepProvenance and pattern facts (see ExtractionAudit / metadata below).
        description = (
            "Reusable procedural rule for " + ", ".join(p.pattern_id for p in patterns)
            + f", derived by {EXTRACTOR_V2_ID} from a real agent trajectory."
            + (" The source run completed and was verified."
               if arc.verified_completion else " The source run did not complete the task.")
        )
    else:
        description = (
            "Procedure derived from the observed arc of real agent trajectory "
            f"{arc.task_id} (extractor {EXTRACTOR_V2_ID}). Detected patterns: "
            + ", ".join(p.pattern_id for p in patterns)
            + ". Source outcome: " + _observed_outcome(arc) + "."
        )
    spec = CandidateSpec(
        name=name,
        description=description,
        trigger=TriggerSpec(
            task_kinds=task_kinds,
            conditions=(EnvFact(key="test_framework", op="exists"),),
        ),
        scope=ScopeSpec(
            level=ScopeLevel.PROJECT,
            qualifier=scope_qualifier or arc.source_project or "unknown-project",
        ),
        preconditions=preconditions,
        procedure=SkillProcedure(
            steps=tuple(
                ProcedureStep(index=i, instruction=instruction, tool_class=tool_class)
                for i, (instruction, tool_class, _refs, _support) in enumerate(steps)
            ),
            required_tool_classes=required,
            forbidden_tools=frozenset(),
            completion_conditions=completion,
        ),
        expected_outcome=expected,
        failure_modes=failure_modes,
        source_trajectories=(arc.trajectory_id,),
        evidence_refs=tuple(arc.evidence_refs) + (f"arc:{ARC_IR_VERSION}",),
        suggested_validation_refs=(),
        metadata=metadata,
    )

    contradictions: list[str] = []
    if not arc.verified_completion and "is fixed" in expected:
        contradictions.append("intended outcome asserted a fix the source never reached")
    if arc.terminal_status == "DONE" and arc.verifier_status == "NONE":
        contradictions.append("terminal DONE without a verifier conclusion")

    audit = ExtractionAudit(
        extractor_version=EXTRACTOR_V2_ID,
        arc_ir_version=ARC_IR_VERSION,
        source_trajectory=arc.trajectory_id,
        source_terminal_status=arc.terminal_status,
        source_verifier_status=arc.verifier_status,
        source_stop_cause=arc.stop_cause,
        source_observed_outcome=_observed_outcome(arc),
        detected_patterns=patterns,
        extracted_procedure=tuple(s[0] for s in steps),
        step_provenance=tuple(provenance),
        extracted_failure_modes=tuple(f"{m.mode} | {m.detection} | {m.mitigation}" for m in failure_modes),
        source_contradictions=tuple(contradictions),
        unsupported_procedural_steps=unsupported,
        provenance_digest=provenance_digest,
        failed_check_pairs=analyse_failed_check_pairs(arc),
    )
    return ExtractionResult(spec=spec, audit=audit)


def extract_v2(
    session_dir: Path,
    *,
    name: str,
    scope_qualifier: Optional[str] = None,
    include_patterns: Optional[Sequence[str]] = None,
) -> ExtractionResult:
    """Build the arc from a real session store and derive the candidate from it."""
    return extract_from_arc(
        build_arc(session_dir),
        name=name,
        scope_qualifier=scope_qualifier,
        include_patterns=include_patterns,
    )
