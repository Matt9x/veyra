"""Read-only parallel gate (UPG11.1, ADR-0069).

The Core pipeline is deliberately serial (ADR-0024/0029: strictly serial
settlement, writes never parallel) because determinism of authorization,
events, budgets and effect settlement is load-bearing. This module adds the
ONE piece of parallelism that touches none of that: when a turn carries
several PURE-READ calls that each declare themselves concurrent-safe and
declare disjoint resource scopes, their OS execution segments may overlap.
Authorization, event ordering, budget accounting and settlement stay exactly
as serial as before -- the results are collected in submission order and fed
through the unchanged per-call pipeline.

Opt-in by default-off configuration; a closed default-off keeps every
existing run byte-identical. The Codex reference implementation gates the
same way with an ``Arc<RwLock<()>>`` (read-locked calls share, write-locked
calls exclude); the Python equivalent here is stricter for V1: a batch is
either fully parallel-eligible or fully serial, and only the six pure-read
tools are even eligible.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

__all__ = [
    "MAX_WORKERS_CEILING",
    "PARALLEL_READ_ONLY_TOOLS",
    "ParallelGateConfig",
    "gather_in_submission_order",
    "normalize_scope_entry",
    "parallel_gate",
    "worker_limit",
]

#: V1 eligible tools: pure reads with no side effect and no subprocess spawn.
#: ``delegate_subagent`` is effect-read too, but it forks a session -- it must
#: never join a parallel batch.
PARALLEL_READ_ONLY_TOOLS = frozenset(
    {"list_files", "read_file", "search", "list_tree", "git_status", "git_diff"}
)

#: Hard ceiling regardless of configuration (UPG9-11 design §UPG11.1).
MAX_WORKERS_CEILING = 4


def normalize_scope_entry(entry: str) -> str:
    """WP18: the ONE resource-identity normalization, mirrored verbatim in the
    Runtime (``zonghe_runtime.runtime.parallel_scope``) so the same input gives
    the same decision on both stacks.

    Windows semantics: case-insensitive, both separators are the same
    separator, ``.`` segments vanish, ``..`` collapses against the previous
    segment, and a trailing separator is removed.
    """
    text = str(entry).replace("\\", "/").strip().lower()
    segments: list[str] = []
    for segment in text.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments and segments[-1] != "..":
                segments.pop()
            else:
                segments.append("..")
            continue
        segments.append(segment)
    return "/".join(segments)


@dataclass(frozen=True)
class ParallelGateConfig:
    """Off by default; nothing in the product turns it on yet."""

    enabled: bool = False
    max_workers: int = MAX_WORKERS_CEILING


def worker_limit(config: ParallelGateConfig) -> int:
    """Effective worker count, clamped to ``[1, MAX_WORKERS_CEILING]``."""
    return max(1, min(config.max_workers, MAX_WORKERS_CEILING))


def _scopes_disjoint(scopes: list[set[str]]) -> bool:
    """Pairwise disjointness, path-prefix aware, on NORMALIZED entries (WP18).

    Entries are compared through :func:`normalize_scope_entry`, so Windows
    case differences ("SRC/" vs "src/"), separator differences ("src\\" vs
    "src/"), "." and ".." segments, and trailing separators that denote the
    SAME resource conflict instead of slipping past the gate.

    An EMPTY scope is the conservative case: a call that cannot name its
    resources cannot prove disjointness, so the caller must keep the batch
    serial (``parallel_gate`` enforces that before reaching here). No
    resource-identity string is ever treated as a security credential --
    normalization makes comparisons honest; the gate still only ever admits
    tools the trusted tables already grade pure-read.
    """
    for i in range(len(scopes)):
        for j in range(i + 1, len(scopes)):
            for left in scopes[i]:
                for right in scopes[j]:
                    norm_left = normalize_scope_entry(left)
                    norm_right = normalize_scope_entry(right)
                    if right.startswith(left) or left.startswith(right):
                        return False
                    if norm_right.startswith(norm_left) or norm_left.startswith(norm_right):
                        return False
    return True


def parallel_gate(
    plans: Sequence[Any], config: ParallelGateConfig | None = None
) -> tuple[list[Any], list[Any]]:
    """Split an ordered batch into (parallel-eligible prefix, serial rest).

    Pure function: no IO, no clock, no mutation of the inputs. The batch goes
    through ONLY when every call is eligible AND every declared scope is
    pairwise disjoint; otherwise the whole batch stays serial. A single call
    is never a batch.
    """
    cfg = config or ParallelGateConfig()
    batch = list(plans)
    if not cfg.enabled or len(batch) < 2:
        return [], batch
    for plan in batch:
        if getattr(plan, "tool", "") not in PARALLEL_READ_ONLY_TOOLS:
            return [], batch
        if not getattr(plan, "concurrent_safe", False):
            return [], batch
        if getattr(plan, "effect_class", "") != "read":
            return [], batch
    scopes = [set(getattr(plan, "resource_scope", None) or ()) for plan in batch]
    # WP18: an empty (or missing) scope is the CONSERVATIVE case -- a call
    # that cannot name its resources stays serial. The previous reading ("an
    # absent claim is not a hidden overlap") admitted exactly the calls whose
    # resources nobody had derived; unification with the Runtime requires the
    # stricter rule.
    if any(not scope for scope in scopes):
        return [], batch
    if not _scopes_disjoint(scopes):
        return [], batch
    return batch, []


def gather_in_submission_order(
    calls: Sequence[Callable[[], Any]], *, max_workers: int
) -> list[Any]:
    """Run callables concurrently, return results in submission order.

    The execution primitive behind ADR-0069's "execute in parallel, settle in
    order": callers submit one callable per eligible plan, get the results
    back indexed by submission position, and then run the UNCHANGED serial
    settlement over them. Exceptions propagate after the pool shuts down, in
    submission order, so a failure in call k never hides results 0..k-1.
    """
    if not calls:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, MAX_WORKERS_CEILING))) as pool:
        futures = [pool.submit(call) for call in calls]
        return [future.result() for future in futures]
