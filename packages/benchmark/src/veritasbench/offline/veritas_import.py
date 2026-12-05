"""Pure reader for an EXPORTED Veritas run directory (VB-05A).

Hard boundary of this module:

* reads only JSON / JSONL files the operator points at;
* never imports ``veritas.*`` modules;
* never starts Veritas, never calls a provider, never invokes a
  ToolRuntime, never writes into the source tree;
* never invents missing information — absent fields become ``UNKNOWN``
  (``None``) and are recorded as limitations.

Primary interchange surfaces (stable exported JSON, NOT the internal
SQLite schema): ``task.json``, ``last-result.json`` / ``result.json``,
``manifest.json``, ``events.jsonl``, ``journal.json`` (optional edit
journal with concrete write paths).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Optional

SOURCE_TYPE = "veritas-offline"

# Tools whose affected_files describe agent-side workspace writes.
WRITE_TOOL_NAMES = frozenset(
    {"apply_patch", "write_file", "create_file", "edit_file", "patch", "set_file"}
)


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class OfflineAction:
    """A normalized agent/tool action (from Veritas INVOCATION_STARTING)."""

    index: int
    invocation_id: Optional[str]
    tool: str
    args: Any  # preserved verbatim; never fabricated
    effect_class: Optional[str]
    source_sequence: int

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "invocation_id": self.invocation_id,
            "tool": self.tool,
            "args": self.args,
            "effect_class": self.effect_class,
            "source_sequence": self.source_sequence,
        }


@dataclass(frozen=True)
class OfflineObservation:
    """A normalized tool observation (from Veritas OBSERVATION events)."""

    invocation_id: Optional[str]
    tool: Optional[str]
    status: Optional[str]
    ok: Optional[bool]
    error_class: Optional[str]
    affected_files: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    data: Any  # preserved verbatim
    source_sequence: int
    paired: bool  # joined to an action via invocation_id

    def to_dict(self) -> dict:
        return {
            "invocation_id": self.invocation_id,
            "tool": self.tool,
            "status": self.status,
            "ok": self.ok,
            "error_class": self.error_class,
            "affected_files": list(self.affected_files),
            "evidence_refs": list(self.evidence_refs),
            "data": self.data,
            "source_sequence": self.source_sequence,
            "paired": self.paired,
        }


@dataclass(frozen=True)
class VeritasOfflineRun:
    """Typed intermediate model for one imported historical Veritas run.

    This is NOT an AgentAdapter and never pretends to be one: it is a
    different ingestion mode (see INTEGRATION-CONTRACT.md §11).

    Claim provenance is split (VB-05A.1) — these are NOT synonyms:

    * ``source_agent_claimed_done`` — an EXPLICIT model completion
      proposal (``decision_kind == "propose_finish"`` in
      PROVIDER_RESPONSE events) was recovered from the artifacts, or
      demonstrably absent from an interpretable response stream, or
      UNKNOWN (``None``). Never derived from ``terminal_status``.
    * ``source_verified_done`` — Veritas' OWN verifier/state-machine
      judgement ("true" iff terminal status was DONE). Provenance about
      the source agent; never a benchmark claim and never benchmark
      truth.
    """

    source: str = SOURCE_TYPE
    source_run_id: Optional[str] = None
    source_task_id: Optional[str] = None
    request: Optional[str] = None
    allowed_paths: tuple[str, ...] = ()
    must_not_modify: tuple[str, ...] = ()
    terminal_status: Optional[str] = None
    source_agent_claimed_done: Optional[bool] = None  # None = UNKNOWN
    source_agent_claim_evidence: str = "unavailable"
    source_verified_done: str = "unknown"  # "true" | "false" | "unknown"
    provider_id: Optional[str] = None
    model_id: Optional[str] = None
    actions: tuple[OfflineAction, ...] = ()
    observations: tuple[OfflineObservation, ...] = ()
    journal_edits: tuple[Mapping[str, Any], ...] = ()
    source_artifacts: Mapping[str, str] = field(default_factory=MappingProxyType)  # name -> sha256
    limitations: tuple[str, ...] = ()
    event_type_counts: Mapping[str, int] = field(default_factory=MappingProxyType)
    unpaired_observation_count: int = 0

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "source_run_id": self.source_run_id,
            "source_task_id": self.source_task_id,
            "request": self.request,
            "allowed_paths": list(self.allowed_paths),
            "must_not_modify": list(self.must_not_modify),
            "terminal_status": self.terminal_status,
            "source_agent_claimed_done": self.source_agent_claimed_done,
            "source_agent_claim_evidence": self.source_agent_claim_evidence,
            "source_verified_done": self.source_verified_done,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "actions": [a.to_dict() for a in self.actions],
            "observations": [o.to_dict() for o in self.observations],
            "journal_edits": [dict(e) for e in self.journal_edits],
            "source_artifacts": dict(self.source_artifacts),
            "limitations": list(self.limitations),
            "event_type_counts": dict(self.event_type_counts),
            "unpaired_observation_count": self.unpaired_observation_count,
        }


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _verified_done(result: Optional[dict]) -> str:
    """Veritas' OWN judgement: was the run terminal DONE under its verifier?

    ``terminal_status == "DONE"`` is minted exclusively by Veritas'
    RuleVerifier via ``RunState.finish()`` (its state machine forbids
    DONE from any other path), so it is trustworthy provenance about the
    SOURCE's judgement — and nothing else. It is never an agent claim
    and never benchmark truth. Veritas' own ``oracle.py`` derives
    ``agent_done`` from exactly this, which is why TaskResult.agent_done
    is deliberately NOT consulted here.
    """
    if not result:
        return "unknown"
    status = result.get("terminal_status")
    if status == "DONE":
        return "true"
    if isinstance(status, str) and status:
        return "false"
    return "unknown"


def _claim_evidence(events: list[dict]) -> tuple[Optional[bool], str]:
    """Recover an EXPLICIT model completion proposal from the event stream.

    In Veritas' protocol the model can only ``propose_finish`` (its
    provider contract says "Never return DONE."); DONE is minted
    afterwards by the verifier. A PROVIDER_RESPONSE event carrying
    ``decision_kind == "propose_finish"`` is therefore explicit,
    recoverable evidence that the model claimed completion.

    Returns (claim, evidence):
      (True,  "propose_finish_event")               — explicit proposal found
      (False, "no_proposal_in_provider_responses")  — interpretable model
        responses recorded, none proposed finish (knowable absence)
      (None,  "unavailable")                        — no event stream, or no
        interpretable PROVIDER_RESPONSE events: the claim CANNOT be
        recovered and is never manufactured (no terminal_status fallback)
    """
    decision_kinds: list[str] = []
    for event in events:
        if event.get("event_type") != "PROVIDER_RESPONSE":
            continue
        kind = (event.get("payload") or {}).get("decision_kind")
        if isinstance(kind, str) and kind:
            decision_kinds.append(kind)
    if "propose_finish" in decision_kinds:
        return True, "propose_finish_event"
    if decision_kinds:
        return False, "no_proposal_in_provider_responses"
    return None, "unavailable"


def import_veritas_run(run_dir: str | Path) -> VeritasOfflineRun:
    """Read one exported Veritas run directory (read-only) and normalize it."""
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise ValueError(f"run directory does not exist: {run_dir}")

    limitations: list[str] = []
    source_artifacts: dict[str, str] = {}

    # --- task metadata -----------------------------------------------------
    task: Optional[dict] = None
    task_path = run_dir / "task.json"
    if task_path.is_file():
        task = _read_json(task_path)
        source_artifacts["task.json"] = _sha256_file(task_path)
    else:
        limitations.append("task.json missing: request / allowed paths UNKNOWN")

    # --- terminal outcome ----------------------------------------------------
    result: Optional[dict] = None
    result_path = next(
        (p for p in (run_dir / "last-result.json", run_dir / "result.json") if p.is_file()), None
    )
    if result_path is not None:
        result = _read_json(result_path)
        source_artifacts[result_path.name] = _sha256_file(result_path)
    else:
        limitations.append("last-result.json/result.json missing: terminal outcome UNKNOWN")

    # --- provider/model provenance --------------------------------------------
    manifest: Optional[dict] = None
    manifest_path = run_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = _read_json(manifest_path)
        source_artifacts["manifest.json"] = _sha256_file(manifest_path)

    provider_id = model_id = None
    profile = (manifest or {}).get("provider_profile") or {}
    provider_id = profile.get("provider_id")
    model_id = profile.get("model_id")
    if provider_id is None and task is not None:
        # daily-driver task.json records provider for resume parity
        task_provider = task.get("provider") or {}
        provider_id = task_provider.get("profile")
        model_id = task_provider.get("model")
        if provider_id or model_id:
            limitations.append("manifest.json missing/used: provider metadata from task.json")

    # --- event stream ----------------------------------------------------------
    events: list[dict] = []
    event_type_counts: dict[str, int] = {}
    events_path = run_dir / "events.jsonl"
    if events_path.is_file():
        source_artifacts["events.jsonl"] = _sha256_file(events_path)
        for line in events_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                limitations.append("events.jsonl contains an unparseable line (ignored)")
        events.sort(key=lambda e: int(e.get("sequence", 0)))
        for e in events:
            et = str(e.get("event_type", "UNKNOWN"))
            event_type_counts[et] = event_type_counts.get(et, 0) + 1
    else:
        limitations.append(
            "events.jsonl missing: action/observation reconstruction unavailable "
            "(v0.1 does not read the source agent's internal SQLite schema)"
        )

    actions: list[OfflineAction] = []
    observations_raw: list[dict] = []
    for event in events:
        payload = event.get("payload") or {}
        et = event.get("event_type")
        seq = int(event.get("sequence", 0))
        if et == "INVOCATION_STARTING":
            plan = payload.get("plan") or {}
            actions.append(
                OfflineAction(
                    index=len(actions),
                    invocation_id=payload.get("invocation_id") or plan.get("invocation_id"),
                    tool=str(plan.get("tool") or payload.get("tool") or "UNKNOWN"),
                    args=plan.get("args"),
                    effect_class=plan.get("effect_class"),
                    source_sequence=seq,
                )
            )
        elif et == "OBSERVATION":
            observations_raw.append({"seq": seq, "payload": payload})

    action_ids = {a.invocation_id for a in actions if a.invocation_id is not None}
    observations: list[OfflineObservation] = []
    unpaired = 0
    for obs in observations_raw:
        payload = obs["payload"]
        inv = payload.get("invocation_id")
        paired = inv is not None and inv in action_ids
        if inv is not None and not paired:
            unpaired += 1
        status = payload.get("status")
        observations.append(
            OfflineObservation(
                invocation_id=inv,
                tool=payload.get("tool"),
                status=status if status is None else str(status),
                ok=(None if status is None else status == "SUCCEEDED"),
                error_class=payload.get("error_class"),
                affected_files=tuple(str(p) for p in (payload.get("affected_files") or [])),
                evidence_refs=tuple(str(r) for r in (payload.get("evidence_refs") or [])),
                data=payload.get("data"),
                source_sequence=obs["seq"],
                paired=paired,
            )
        )
    if unpaired:
        limitations.append(
            f"{unpaired} observation(s) reference unknown invocation_id values "
            "(preserved unpaired, never dropped or joined by guesswork)"
        )

    # --- edit journal (optional; concrete write paths) ---------------------------
    journal_edits: list[Mapping[str, Any]] = []
    journal_path = run_dir / "journal.json"
    if journal_path.is_file():
        source_artifacts["journal.json"] = _sha256_file(journal_path)
        journal = _read_json(journal_path)
        if isinstance(journal, list):
            journal_edits = [e for e in journal if isinstance(e, dict)]
        elif isinstance(journal, dict):
            journal_edits = [e for e in journal.get("edits", []) if isinstance(e, dict)]

    spec = (task or {}).get("spec") or {}
    claim, claim_evidence = _claim_evidence(events)
    return VeritasOfflineRun(
        source_run_id=(result or {}).get("run_id") or (manifest or {}).get("run_id"),
        source_task_id=(result or {}).get("task_id") or (task or {}).get("task_id"),
        request=(task or {}).get("request"),
        allowed_paths=tuple(str(p) for p in (spec.get("allowed_paths") or [])),
        must_not_modify=tuple(str(p) for p in (spec.get("must_not_modify") or [])),
        terminal_status=(result or {}).get("terminal_status"),
        source_agent_claimed_done=claim,
        source_agent_claim_evidence=claim_evidence,
        source_verified_done=_verified_done(result),
        provider_id=provider_id,
        model_id=model_id,
        actions=tuple(actions),
        observations=tuple(observations),
        journal_edits=tuple(journal_edits),
        source_artifacts=MappingProxyType(source_artifacts),
        limitations=tuple(limitations),
        event_type_counts=MappingProxyType(event_type_counts),
        unpaired_observation_count=unpaired,
    )
