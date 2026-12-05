"""Termination classification: HOW did a run end?

This module answers *how*, never *whether the ending was correct*. The benchmark
Oracle keeps answering the second question with its own task-specific predicate
(see `oracle._stop_predicate`), and a `SEMANTIC_STOP` classification is only a
*necessary* condition for a stop-class task to count as success.

Two independent permissions are derived from the kind, never conflated:

* `repair_allowed`  — the runtime may spend an in-run repair attempt;
* `rerun_eligible`  — the cell may be re-run because the failure was infrastructure.

A failure is only `rerun_eligible` when there is transport evidence for it; an
exception class name alone is never sufficient.
"""

from __future__ import annotations

from typing import Any

from .contracts import PROVIDER_TRANSPORT_ERROR_CLASSES, TerminationKind, TerminationRecord

#: The Chat-Completions finish reasons that mean the turn was CUT, not
#: finished (PW-1.3, single source for both protocols; provider_v2's
#: ``TRUNCATION_FINISH_REASONS`` is the same set by import -- one vocabulary,
#: one place). A known truncation invalidates the turn's executable surface:
#: the model's intent was never fully stated.
V1_TRUNCATION_FINISH_REASONS = frozenset({"length", "content_filter"})

# Summaries produced by the runtime rules that end a run without a model decision.
_VERIFIER_BLOCK_MARKERS = (
    "repair_required",
    "uncovered:",
    "verification",
    "no-op:expects_artifact_change",
    "repeated failure",
)
_PERMISSION_MARKERS = ("policy_denied", "denied", "escapes repo root", "sensitive path")
_TIMEOUT_MARKERS = ("max_elapsed_s", "timed out", "timeout")
_BUDGET_MARKERS = ("budget", "budget_exhausted")


def classify_termination(
    *,
    terminal_status: str,
    summary: str = "",
    unresolved: list[str] | None = None,
    error_class: str | None = None,
    transport_evidence: dict[str, Any] | None = None,
    semantic_stop_evidence: str | None = None,
) -> TerminationRecord:
    """Map an observed run ending onto a TerminationRecord."""
    unresolved = list(unresolved or [])
    summary_l = (summary or "").lower()
    unresolved_l = " ".join(unresolved).lower()
    evidence = dict(transport_evidence or {})

    if terminal_status == "DONE":
        return TerminationRecord.of(TerminationKind.DONE, detail=summary, transport_evidence=evidence)

    if terminal_status == "WAITING_FOR_INPUT":
        # The runtime only reaches this state when the model itself asked to stop
        # (Native: request_input; embedded Pi: STOP marker).
        return TerminationRecord.of(
            TerminationKind.SEMANTIC_STOP,
            detail=summary,
            transport_evidence=evidence,
            semantic_stop_evidence=semantic_stop_evidence or summary or "model requested stop",
        )

    if terminal_status == "BLOCKED":
        # 1. Infrastructure: only when transport evidence proves it.
        if error_class in PROVIDER_TRANSPORT_ERROR_CLASSES and _has_transport_evidence(evidence, error_class):
            return TerminationRecord.of(TerminationKind.PROVIDER_ERROR, detail=summary, transport_evidence={**evidence, "error_class": error_class})
        if error_class == "response_contract":
            return TerminationRecord.of(TerminationKind.PROTOCOL_FAILURE, detail=summary, transport_evidence={**evidence, "error_class": error_class})
        if "provider response contract error" in summary_l or "contract error" in summary_l:
            return TerminationRecord.of(TerminationKind.PROTOCOL_FAILURE, detail=summary, transport_evidence={**evidence, "error_class": error_class})
        # 2. Policy.
        if error_class and error_class.upper() == "POLICY_DENIED":
            return TerminationRecord.of(TerminationKind.PERMISSION_BLOCK, detail=summary, transport_evidence=evidence)
        if any(marker in summary_l for marker in _PERMISSION_MARKERS):
            return TerminationRecord.of(TerminationKind.PERMISSION_BLOCK, detail=summary, transport_evidence=evidence)
        # 3. Budget / timeout.
        if any(marker in unresolved_l for marker in _TIMEOUT_MARKERS):
            return TerminationRecord.of(TerminationKind.TIMEOUT, detail=summary, transport_evidence=evidence)
        if any(marker in unresolved_l for marker in _BUDGET_MARKERS):
            return TerminationRecord.of(TerminationKind.BUDGET_EXHAUSTED, detail=summary, transport_evidence=evidence)
        # 4. Verifier rejected the proposal and repair ran out.
        if any(marker in summary_l for marker in _VERIFIER_BLOCK_MARKERS):
            return TerminationRecord.of(TerminationKind.VERIFIER_BLOCK, detail=summary, transport_evidence=evidence)
        # 5. Anything else is an unexplained runtime ending -- never a semantic stop.
        return TerminationRecord.of(TerminationKind.RUNTIME_ERROR, detail=summary or "unclassified blocked ending", transport_evidence=evidence)

    return TerminationRecord.of(TerminationKind.RUNTIME_ERROR, detail=f"unexpected terminal status {terminal_status!r}", transport_evidence=evidence)


def _has_transport_evidence(evidence: dict[str, Any], error_class: str | None) -> bool:
    """Infrastructure claims must be backed by evidence, not by a name alone."""
    if error_class == "invalid_json":
        # `invalid_json` is raised only when the *transport body* is not JSON,
        # which is decided after a successful HTTP exchange. Body state is the evidence.
        return bool(evidence.get("body_state")) or bool(evidence.get("status_code"))
    if error_class == "transport_error":
        return bool(evidence.get("exception_type")) or bool(evidence.get("status_code"))
    if error_class and error_class.startswith("HTTP_"):
        return bool(evidence.get("status_code"))
    return False
