"""Session tree: fork and rewind as CANDIDATE runs (PW-5.1 / SESSION_TREE).

Default OFF (the flag registry's ``SESSION_TREE``). With the flag unset
nothing imports this module's planning path.

The invariants this module exists to keep:

- **A fork is a candidate run, never a second DONE authority.** Forking
  materialises a NEW run id and a lineage row; the verifier of the new run
  is the only thing that can ever mark IT done. The parent is untouched.
- **External effects are never rolled back.** A rewind re-materialises
  CONTEXT from an earlier anchor; it does not pretend a settled write,
  command or job never happened. The plan therefore carries the parent's
  settled-effect facts verbatim, and the new run's store starts from those
  facts rather than from a fiction.
- **Anchors are events the parent actually produced.** The store refuses an
  unknown anchor (PW-5.1's record_lineage), so a plan cannot cite an event
  that never existed.
- **Deterministic plan.** Given the same parent, anchor and kind, the plan
  is byte-identical -- no clock, no randomness, no ambient state.

What a fork plan is NOT: it is not an execution. It produces the run id,
the lineage row's fields, and the carried-effect set; starting the new run
(and its own authority/verifier) is the caller's normal path.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

__all__ = [
    "FORK_KINDS",
    "ForkPlan",
    "build_fork_plan",
    "fork_run_id",
]

#: The two kinds a session tree may record. ``fork`` branches from a
#: checkpoint to try a different path; ``rewind`` re-materialises context
#: from an earlier anchor. Both keep external effects.
FORK_KINDS = frozenset({"fork", "rewind"})


@dataclass(frozen=True)
class ForkPlan:
    """The deterministic plan for one fork/rewind."""

    run_id: str
    parent_run_id: str
    fork_event_id: str
    fork_kind: str
    carried_effects: tuple[dict, ...]

    def as_lineage(self) -> dict:
        return {
            "run_id": self.run_id,
            "parent_run_id": self.parent_run_id,
            "fork_event_id": self.fork_event_id,
            "fork_kind": self.fork_kind,
        }


def fork_run_id(parent_run_id: str, fork_event_id: str, fork_kind: str, *, attempt: int = 0) -> str:
    """A deterministic child run id.

    Derived from the parent, the anchor and the attempt counter -- so the
    same plan always names the same child, and a genuine retry (attempt 1,
    2, ...) gets its own id instead of colliding with the first fork.
    """
    digest = hashlib.sha256(
        f"{parent_run_id}\x00{fork_event_id}\x00{fork_kind}\x00{attempt}".encode("utf-8")
    ).hexdigest()[:16]
    return f"fork-{digest}"


def build_fork_plan(
    parent_run_id: str,
    fork_event_id: str,
    fork_kind: str,
    *,
    settled_effects: tuple[dict, ...] | list[dict] = (),
    attempt: int = 0,
) -> ForkPlan:
    """The plan for a fork/rewind of ``parent_run_id`` at ``fork_event_id``.

    ``settled_effects`` are the parent's already-settled effect facts (writes,
    commands, jobs). They are carried VERBATIM into the new run's context: a
    rewind cannot un-write a file, so the plan states what really happened
    instead of pretending it did not.
    """
    if fork_kind not in FORK_KINDS:
        raise ValueError(f"unknown fork kind {fork_kind!r}; expected one of {sorted(FORK_KINDS)}")
    if not parent_run_id or not fork_event_id:
        raise ValueError("a fork needs a parent run and an anchor event")
    if type(attempt) is not int or attempt < 0:
        raise ValueError("attempt must be a non-negative integer")
    effects = tuple(
        json.loads(json.dumps(effect, sort_keys=True, ensure_ascii=False))
        for effect in settled_effects
    )
    return ForkPlan(
        run_id=fork_run_id(parent_run_id, fork_event_id, fork_kind, attempt=attempt),
        parent_run_id=parent_run_id,
        fork_event_id=fork_event_id,
        fork_kind=fork_kind,
        carried_effects=effects,
    )
