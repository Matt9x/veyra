"""YOLO import freeze: a permissive run's reachable set is frozen at start (PW-6.2).

Hermes' ``approval.py:44`` semantics, adapted to this product:

- A run started under the permissive posture (``approval_policy="never"`` --
  the operator pre-declared that no asking happens) freezes the set of tools
  reachable AT START. Anything that becomes available mid-run (a registry
  growth, an extension enable, a widened profile) is NOT reachable inside
  that run.
- The freeze can only SHRINK reach; it never adds a tool. It also never
  survives into a new run: a new run refreezes from the posture it starts
  under.
- The asking posture (``approval_policy="ask"``, the default) is not frozen
  -- it already routes every escalation through a human, which is the
  stronger control.

This module is a SET, not a gate: the caller consults ``allows`` before
reaching a tool, and the refusal belongs to the caller's own decision point.
Nothing here grants authority.
"""
from __future__ import annotations

from collections.abc import Iterable

__all__ = ["YoloFrozenSet", "freeze_for_run"]

#: The posture that activates the freeze.
PERMISSIVE_POSTURE = "never"


class YoloFrozenSet:
    """The tools a permissive run may reach, frozen at its start."""

    def __init__(self, tools: Iterable[str], *, active: bool):
        self.frozen_tools = frozenset(str(tool) for tool in tools)
        self.active = bool(active)

    def allows(self, tool: str) -> bool:
        """Whether this run may reach ``tool``.

        Inactive (the asking posture): the caller's own authority decides --
        this set imposes nothing. Active: only the frozen members are
        reachable, and a tool added after the freeze is refused.
        """
        if not self.active:
            return True
        return str(tool) in self.frozen_tools


def freeze_for_run(*, tools: Iterable[str], approval_policy: str) -> YoloFrozenSet:
    """Freeze the reachable set when the run starts under the permissive posture."""
    return YoloFrozenSet(tools, active=str(approval_policy) == PERMISSIVE_POSTURE)
