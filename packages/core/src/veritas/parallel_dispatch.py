"""WP19 (OPT20): the per-call parallel dispatcher, default-off.

The execution primitive behind ADR-0069's "execute in parallel, settle in
order", as its own module so the load-bearing runner pipeline is untouched:

- **Eligibility is the gate's job.** Callers pass a batch that
  ``veritas.parallel_gate`` already admitted (pure-read, concurrent-safe,
  disjoint NORMALIZED scopes, non-empty scopes). This module re-checks
  nothing about authority — it never becomes a second admission path.

- **Typed per-call outcomes, never a raised exception.** Each call yields one
  :class:`TypedCallOutcome`: EXECUTED (with the call's value), FAILED (with a
  stable error class), CANCELLED_BEFORE, or CANCELLED_DURING. A failure in
  call k is data for the serial settlement layer, never a crash that hides
  results 0..k-1.

- **Submission-order backfill.** Results come back indexed by submission
  position regardless of completion order — the settlement layer replays the
  UNCHANGED serial pipeline over them.

- **Single-threaded authority/store.** Only the OS execution segments run
  concurrently. Nothing here touches the store, the event stream, or the
  budget: the caller settles each outcome serially, exactly as before.

- **Cancellation.** A cancel check consulted (a) once before the batch —
  every call becomes CANCELLED_BEFORE and NOTHING executes; (b) around each
  call inside its worker — calls not yet started become CANCELLED_DURING.
  In-flight calls are never abandoned: their outcomes are collected.

- **No shared mutable state.** Each call closes over its own inputs; outcomes
  are independent objects. The ToolRuntime's serial internals are therefore
  NOT shared across workers by this module — whether a given runtime object
  is safe for concurrent ``call()`` is the runtime's own contract, which is
  exactly why the runner seam behind this dispatcher stays default-off until
  the crash-point interleaving (C6-C9) review lands.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .parallel_gate import MAX_WORKERS_CEILING

__all__ = [
    "TypedCallOutcome",
    "TypedOutcomeStatus",
    "dispatch_parallel",
    "worker_limit",
]


class TypedOutcomeStatus(str, Enum):
    """The closed per-call outcome vocabulary (WP19)."""

    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    CANCELLED_BEFORE = "CANCELLED_BEFORE"
    CANCELLED_DURING = "CANCELLED_DURING"


@dataclass(frozen=True)
class TypedCallOutcome:
    """One call's terminal fact, ready for the serial settlement layer."""

    plan_id: str
    status: TypedOutcomeStatus
    value: Any = None
    error_class: str = ""
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "status": self.status.value,
            "value": self.value,
            "error_class": self.error_class,
            "detail": self.detail,
        }


def worker_limit(max_workers: int) -> int:
    """Clamp to ``[1, MAX_WORKERS_CEILING]`` — the same ceiling as the gate."""
    return max(1, min(max_workers, MAX_WORKERS_CEILING))


def dispatch_parallel(
    calls: list[tuple[str, Callable[[], Any]]],
    *,
    max_workers: int,
    cancel_check: Callable[[], bool] | None = None,
) -> list[TypedCallOutcome]:
    """Run gated pure-read callables concurrently; return typed outcomes in
    submission order.

    A single-call batch is refused by the GATE upstream; here a one-element
    list simply runs and returns. Zero-element lists return empty.
    """
    if not calls:
        return []
    if cancel_check is not None and cancel_check():
        # 门前取消: nothing executes, every call is typed CANCELLED_BEFORE.
        return [
            TypedCallOutcome(plan_id=plan_id, status=TypedOutcomeStatus.CANCELLED_BEFORE)
            for plan_id, _ in calls
        ]

    def run_one(plan_id: str, call: Callable[[], Any]) -> TypedCallOutcome:
        if cancel_check is not None and cancel_check():
            return TypedCallOutcome(plan_id=plan_id, status=TypedOutcomeStatus.CANCELLED_DURING)
        try:
            return TypedCallOutcome(plan_id=plan_id, status=TypedOutcomeStatus.EXECUTED, value=call())
        except Exception as exc:  # noqa: BLE001 — a worker failure is typed data, never a crash
            return TypedCallOutcome(
                plan_id=plan_id,
                status=TypedOutcomeStatus.FAILED,
                error_class=type(exc).__name__,
                detail=str(exc)[:512],
            )

    with ThreadPoolExecutor(max_workers=worker_limit(max_workers)) as pool:
        futures = [pool.submit(run_one, plan_id, call) for plan_id, call in calls]
        # Submission-order backfill: index i holds call i's outcome.
        return [future.result() for future in futures]
