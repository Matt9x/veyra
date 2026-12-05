"""MC4 cache-entry age -- DIAGNOSTIC ONLY.

Age is never authority, never validity, and never automatic staleness. MC2 has no TTL. An age observation
cannot invalidate an entry, cannot change a lookup outcome, and cannot influence a cache decision.

Clock skew is reported explicitly rather than clamped: if the observation time precedes the entry
created_at, the result is CLOCK_SKEW so a clock rollback cannot masquerade as a newborn entry.
"""

from __future__ import annotations

from datetime import datetime, timezone

__all__ = ["CLOCK_SKEW", "compute_entry_age_seconds", "parse_utc"]

#: The explicit clock-skew marker. Never a number, never zero.
CLOCK_SKEW = "CLOCK_SKEW"


def parse_utc(text):
    """Parse an ISO-8601 UTC timestamp. Returns None if unparseable -- never a fabricated time."""
    if not isinstance(text, str) or not text:
        return None
    candidate = text.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def compute_entry_age_seconds(created_at, observed_at):
    """Seconds between entry creation and observation, or CLOCK_SKEW, or None when unknowable.

    A negative delta is NEVER clamped to zero: clamping would make a rolled-back clock look like a brand
    new entry, which is exactly the failure this function exists to prevent.
    """
    created = parse_utc(created_at)
    observed = parse_utc(observed_at) if isinstance(observed_at, str) else observed_at
    if observed is not None and not isinstance(observed, datetime):
        return None
    if observed is not None and observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    if created is None or observed is None:
        return None
    delta = (observed - created).total_seconds()
    if delta < 0:
        return CLOCK_SKEW
    return delta
