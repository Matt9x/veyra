"""WP12 (OPT14): the single retry policy -- classification, waits, deadlines.

One module owns the four facts every retry path needs, so the two execution
stacks cannot grow divergent backoff behaviours:

1. **Classification is pure.** A status is retryable exactly when the existing
   Core rule says so (429, or any 5xx); 401/403 are credential rejections and
   are NEVER retried. The transport caller refuses ambiguous send/read outcomes
   with UNKNOWN usage rather than transparently replaying them; malformed
   payloads are not retryable.

2. **``Retry-After`` is honoured in BOTH legal forms.** Delta-seconds and the
   RFC 7231 HTTP-date. An unparseable value is treated as ABSENT (never as
   zero -- a zero would silently skip the bounded backoff), and the value is
   never trusted to be negative.

3. **Waits are cancellable and deadline-bounded.** A caller can hand in a
   cancel event and a wall-clock deadline; the wait returns early on cancel
   (raising a typed, non-retryable error) and refuses to sleep past the
   deadline.

4. **One attempt ledger.** The ledger records what was attempted and what was
   waited, so a caller can answer "how many tries, how long" without stacking
   counters in several layers.

This module measures and waits. It never performs IO and never retries by
itself -- the caller's loop stays exactly as wide as it was.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any, Callable

__all__ = [
    "MAX_BACKOFF_S",
    "RetryLedger",
    "backoff_delay",
    "cancellable_wait",
    "is_retryable_status",
    "parse_retry_after",
]

#: The backoff ceiling, carried over from the existing Core constant.
MAX_BACKOFF_S = 60.0

#: The backoff base for attempt N (0-based), matching the existing 5s doubling.
_BACKOFF_BASE_S = 5.0


def is_retryable_status(status_code: int | None) -> bool:
    """The Core classification, unchanged: 429 or any 5xx. 401/403 never retry."""
    if status_code is None:
        return False
    return status_code == 429 or 500 <= status_code < 600


def parse_retry_after(value: Any, *, now: float | None = None) -> float | None:
    """Both legal ``Retry-After`` forms, or None when the value is unusable.

    Delta-seconds and RFC 7231 HTTP-date are read; anything else (empty,
    garbage, a float when an int was required) is ABSENT, not zero. An
    HTTP-date in the past yields 0 (retry now); a negative delta is clamped
    to 0 rather than trusted.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return max(0.0, float(text))
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if moment is None:
        return None
    try:
        moment_epoch = moment.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    reference = time.time() if now is None else now
    return max(0.0, moment_epoch - reference)


def backoff_delay(
    attempt: int,
    *,
    retry_after: float | None = None,
    base_s: float = _BACKOFF_BASE_S,
    max_backoff_s: float = MAX_BACKOFF_S,
) -> float:
    """Exponential backoff, raised to the Retry-After floor, both capped.

    Same arithmetic as the pre-WP12 Core loop: ``min(MAX, max(5*2^attempt,
    retry_after))`` -- extracted here so the runtime's future backoff cannot
    invent different exponents.
    """
    if attempt < 0:
        raise ValueError("attempt must not be negative")
    return min(max_backoff_s, max(base_s * (2**attempt), retry_after or 0.0))


def cancellable_wait(
    delay: float,
    *,
    deadline: float | None = None,
    cancel_event: Any = None,
    sleep: Callable[[float], None] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> None:
    """Sleep up to ``delay`` seconds, honouring cancel and deadline.

    - Cancelled (event set before or during the wait): raise
      :class:`RetryCancelled` -- the caller's loop converts it per its own
      error contract.
    - A deadline in the past, or a delay reaching past it: raise
      :class:`RetryDeadlineExceeded`. The deadline is a WALL-CLOCK budget the
      caller computed with :func:`time.monotonic`-comparable values.

    The sleep/monotonic defaults resolve at CALL time (module-level lookup),
    so tests can patch the clock without reaching into bound defaults.
    """
    if sleep is None:
        sleep = time.sleep
    if monotonic is None:
        monotonic = time.monotonic
    if delay < 0:
        delay = 0.0
    if cancel_event is not None and cancel_event.is_set():
        raise RetryCancelled()
    if deadline is not None and monotonic() + delay > deadline:
        raise RetryDeadlineExceeded()
    if cancel_event is None:
        sleep(delay)
        return
    # Poll in bounded slices so a set event interrupts within ~one slice.
    slice_s = 0.1 if delay > 0.1 else delay
    waited = 0.0
    while waited < delay:
        if cancel_event.is_set():
            raise RetryCancelled()
        step = min(slice_s, delay - waited)
        if deadline is not None and monotonic() + step > deadline:
            raise RetryDeadlineExceeded()
        sleep(step)
        waited += step


class RetryCancelled(Exception):
    """The wait was cancelled before it finished. Never a reason to retry."""


class RetryDeadlineExceeded(Exception):
    """The caller's total deadline passed before the wait could finish."""


@dataclass
class RetryLedger:
    """One run's attempt history: what happened, what was waited."""

    attempts: list[dict[str, Any]] = field(default_factory=list)

    def record(self, *, attempt: int, outcome: str, delay_s: float | None = None) -> None:
        self.attempts.append(
            {"attempt": attempt, "outcome": outcome, "delay_s": delay_s}
        )

    def __len__(self) -> int:
        return len(self.attempts)

    def as_dict(self) -> dict[str, Any]:
        return {"attempts": list(self.attempts), "count": len(self.attempts)}
