"""MC4 usage aggregation -- known/unknown accounting that never fabricates a total.

## The rule

Never sum UNKNOWN as zero. Usage values ``100``, ``unknown``, ``50`` aggregate to::

    known_sum = 150
    unknown_samples = 1

and NOT to ``total = 150`` as if the set were complete. An aggregate carrying unknown samples is labelled
incomplete explicitly, so a reader can never mistake a partial sum for a total.

This mirrors the MC0 rule that an absent provider field and a reported zero are DIFFERENT facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .events import UNKNOWN, USAGE_SLOTS

__all__ = ["KnownUnknownSum", "UsageAggregate", "aggregate_usage", "is_known_slot"]


def is_known_slot(value: Any) -> bool:
    """A slot is known iff it is a real integer (bools are NOT token counts)."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class KnownUnknownSum:
    """A sum that stays honest about what it does not know.

    ``complete`` is True only when every contributing sample was known. ``as_dict`` always reports the
    completeness flag alongside the sum, so an incomplete aggregate cannot be read as a total.
    """

    known_sum: int = 0
    unknown_samples: int = 0
    known_samples: int = 0

    def add(self, value: Any) -> None:
        if is_known_slot(value):
            self.known_sum += int(value)
            self.known_samples += 1
        else:
            self.unknown_samples += 1

    @property
    def complete(self) -> bool:
        return self.unknown_samples == 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "known_sum": self.known_sum,
            "unknown_samples": self.unknown_samples,
            "known_samples": self.known_samples,
            "complete": self.complete,
            "incomplete": not self.complete,
        }


@dataclass
class UsageAggregate:
    """Per-slot known/unknown sums over a set of provider computations.

    Deliberately has NO ``total_tokens``: totals across slots are NOT assumed consistent across providers,
    and synthesizing one is forbidden.
    """

    slots: dict[str, KnownUnknownSum] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for slot in USAGE_SLOTS:
            self.slots.setdefault(slot, KnownUnknownSum())

    def add_usage(self, usage: Mapping[str, Any]) -> None:
        for slot in USAGE_SLOTS:
            self.slots[slot].add(usage.get(slot, UNKNOWN))

    @property
    def complete(self) -> bool:
        return all(s.complete for s in self.slots.values())

    def as_dict(self) -> dict[str, Any]:
        return {
            "slots": {slot: self.slots[slot].as_dict() for slot in USAGE_SLOTS},
            "complete": self.complete,
            "note": "a slot with unknown_samples > 0 is INCOMPLETE; its known_sum is not a total",
        }


def aggregate_usage(usages: Iterable[Mapping[str, Any]]) -> UsageAggregate:
    """Aggregate normalized provider usages, preserving unknownness per slot."""
    agg = UsageAggregate()
    for usage in usages:
        agg.add_usage(usage)
    return agg
