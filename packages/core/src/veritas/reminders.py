"""System-reminder channel and escaping (UPG9.4, ADR-0067).

Two jobs, one module, so the contract cannot drift between them:

1. **Escaping.** Every piece of model-visible content that did not come from
   the harness itself (tool output, user messages, memory, skills material,
   MCP results, TaskSpec request text) is untrusted input. If it contains the
   literal ASCII reminder tag, it MUST arrive escaped, or the model can be
   made to read attacker-written text as a harness reminder. Claude Code
   shipped exactly this escape as a real patch -- the injection is a known
   attack path, not a theoretical one. The escape is a no-op for content
   without the literal, so existing byte-exact context fixtures are
   unaffected.

2. **The channel.** A reminder is a NON-AUTHORITATIVE machine fact wrapped in
   the reminder tag: a budget watermark, verification-demand receipts, steer
   notices. The boundary this module enforces (and ADR-0067 records):

   - a reminder can NEVER carry an authority verdict, change permissions, or
     synthesize an acceptance -- it only re-surfaces facts Core/budget
     machinery already recorded;
   - the payload must be FLAT MACHINE FACTS (scalar values). Model-authored
     text, nested structures, and prose are refused at construction;
   - the kind set is CLOSED. A new kind is a contract change (edit the enum,
     update the closed-set guard), not a call-site string.

   The compiler's Z4 zone remains the compile-cycle machine-fact channel;
   this module serves the inter-turn injections that happen outside a compile
   (steer acknowledgements, budget threshold crossings, demand receipts).
   The two channels do not mix: Z4 keeps its ⟦Z4:current-turn⟧ envelope.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Mapping

__all__ = [
    "REMINDER_CLOSE_TAG",
    "REMINDER_OPEN_TAG",
    "Reminder",
    "ReminderError",
    "ReminderKind",
    "escape_model_content",
    "render",
]

REMINDER_OPEN_TAG = "<system-reminder>"
REMINDER_CLOSE_TAG = "</system-reminder>"

# The exact ASCII literals that would parse as a reminder tag if left intact.
# The close literal does NOT contain the open literal ("</s..." vs "<s..."),
# so the two replaces are independent.
_OPEN_LITERAL = "<system-reminder"
_CLOSE_LITERAL = "</system-reminder"
_OPEN_FULL = "<system-reminder>"
_CLOSE_FULL = "</system-reminder>"
# Fullwidth angle quotes: visually unambiguous, never re-parsed as the ASCII
# tag by anything that matches the literals above.
_OPEN_ESCAPED = "‹system-reminder›"
_CLOSE_ESCAPED = "‹/system-reminder›"


class ReminderError(ValueError):
    """A reminder was built from something that is not a flat machine fact."""


def escape_model_content(text: str) -> str:
    """Neutralize literal reminder tags in untrusted, model-visible content.

    Full tags are replaced first so their closing ``>`` is consumed with them;
    bare partial literals are then replaced on their own. Idempotent and a
    strict no-op unless the ASCII literal is present, so byte-exact fixtures
    and unchanged content pass through untouched.
    """
    if _OPEN_LITERAL not in text and _CLOSE_LITERAL not in text:
        return text
    return (
        text.replace(_CLOSE_FULL, _CLOSE_ESCAPED)
        .replace(_CLOSE_LITERAL, _CLOSE_ESCAPED)
        .replace(_OPEN_FULL, _OPEN_ESCAPED)
        .replace(_OPEN_LITERAL, _OPEN_ESCAPED)
    )


class ReminderKind(StrEnum):
    """The closed vocabulary of inter-turn machine reminders."""

    BUDGET_WARNING = "BUDGET_WARNING"
    VERIFICATION_DEMAND = "VERIFICATION_DEMAND"
    STEER_NOTICE = "STEER_NOTICE"


_SCALAR_TYPES = (str, int, float, bool)


@dataclass(frozen=True)
class Reminder:
    """One non-authoritative machine fact, ready to render into the wire."""

    kind: ReminderKind
    payload: Mapping[str, Any]
    produced_at_turn: int

    def __post_init__(self) -> None:
        if not isinstance(self.payload, Mapping):
            raise ReminderError("reminder payload must be a mapping of flat machine facts")
        for key, value in self.payload.items():
            if not isinstance(key, str):
                raise ReminderError(f"reminder payload keys must be strings, got {type(key).__name__}")
            if not isinstance(value, _SCALAR_TYPES):
                raise ReminderError(
                    f"reminder payload values must be scalars (machine facts), "
                    f"got {type(value).__name__} for key {key!r}"
                )


def render(reminder: Reminder) -> str:
    """Render one reminder as the tagged, deterministic wire string."""
    body = json.dumps(
        {
            "kind": reminder.kind.value,
            "turn": reminder.produced_at_turn,
            "payload": {key: reminder.payload[key] for key in sorted(reminder.payload)},
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return f"{REMINDER_OPEN_TAG}{body}{REMINDER_CLOSE_TAG}"
