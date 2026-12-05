"""Consecutive-denial breaker (PW-6.2, Hermes approval.py:44 semantics).

A model that keeps asking for ONE refused request burns the run on a wall it
cannot move. Three consecutive refusals with the SAME signature escalate to
a human instead.

Deliberate boundaries:

- **It counts DENIALS, not tool calls.** PW-3.4b split the execution budget
  from the security audit precisely so these can move independently; the
  breaker reads the denial ledger.
- **It resets on an ALLOWED call.** Only a repetition is a wall; a run that
  makes progress between refusals is not stuck.
- **A trip is cleared by a human, not by the model.** Once tripped the
  breaker stays tripped for the run; a model call cannot un-trip it (that
  would make the escalation advisory).
- **It grants nothing.** The breaker only stops a repetition; authority
  remains with ``authorize``.
"""
from __future__ import annotations

__all__ = [
    "DENIAL_BREAKER_THRESHOLD",
    "DENIAL_BREAKER_CLASS",
    "ConsecutiveDenialBreaker",
]

#: Three consecutive identical refusals escalate. (Hermes' value; the same
#: "one retry is often a legitimate re-read" reasoning as the doom loop.)
DENIAL_BREAKER_THRESHOLD = 3

#: The error class a tripped breaker's refusal carries.
DENIAL_BREAKER_CLASS = "CONSECUTIVE_DENIAL_BREAKER"


class ConsecutiveDenialBreaker:
    """Per-run streak of identical refusals."""

    def __init__(self, threshold: int = DENIAL_BREAKER_THRESHOLD):
        if threshold < 2:
            raise ValueError("a denial breaker threshold below 2 would trip on a single refusal")
        self.threshold = threshold
        self.signature: str | None = None
        self.streak = 0
        self.tripped = False

    def record_denial(self, signature: str) -> bool:
        """Count one refusal; True when the breaker is (or just became) tripped."""
        if self.tripped:
            return True
        if signature == self.signature:
            self.streak += 1
        else:
            self.signature = signature
            self.streak = 1
        if self.streak >= self.threshold:
            self.tripped = True
        return self.tripped

    def record_allow(self) -> None:
        """An allowed call ends the repetition (but never clears a trip)."""
        self.signature = None
        self.streak = 0
