"""WP05 (OPT08/OPT09): the Core-side result-semantics adjudication.

This module IS the Core semantics decision the work package requires before
any Runtime-side "known" classification may exist. Three closed rules:

1. **The outcome vocabulary is closed.** A pure-read result is exactly one of:
   KNOWN_NEGATIVE (the authorized read answered "no such file" / "not a
   regular file"), REFUSED_NOT_STARTED (an authority gate stopped the call
   before any side effect), PARTIAL_CAPTURE (some, not all, of the output was
   captured), UNKNOWN (everything else -- never silently collapsed into a
   success or into a known negative).

2. **A known negative is EARNED, not assumed.** It may only be attached when
   ALL of these hold: the tool is a pure read, the call was authorized (in
   scope -- a refused call answers nothing about the world), and no side
   effect occurred. ``not_found`` is a RESULT, never a SUCCESS, and never a
   widening of permission: the follow-up CREATE proposal must still go
   through normal authority.

3. **A refused scope leaks no existence.** The narrow hint projects ONLY the
   current authority (which paths/operations are allowed). It never says
   whether the refused target exists -- a refused probe must not become an
   existence oracle.
"""

from __future__ import annotations

from enum import StrEnum

__all__ = [
    "KNOWN_NEGATIVE_CASES",
    "ResultSemantics",
    "can_classify_known_negative",
    "narrow_scope_hint",
]


class ResultSemantics(StrEnum):
    """The closed outcome vocabulary for settlement results (WP05)."""

    KNOWN_NEGATIVE = "KNOWN_NEGATIVE"
    REFUSED_NOT_STARTED = "REFUSED_NOT_STARTED"
    PARTIAL_CAPTURE = "PARTIAL_CAPTURE"
    UNKNOWN = "UNKNOWN"


#: The closed set of cases a KNOWN_NEGATIVE may name. Anything else stays
#: UNKNOWN -- coarse "capture incomplete" buckets are exactly the defect this
#: contract removes.
KNOWN_NEGATIVE_CASES = frozenset({"not_found", "not_a_file"})


def can_classify_known_negative(
    *,
    case: str,
    effect_class: str,
    authorized: bool,
    side_effect_occurred: bool,
) -> ResultSemantics:
    """The adjudication: only an authorized, side-effect-free PURE READ may
    return a known negative; every other combination keeps its honest class."""
    if case in KNOWN_NEGATIVE_CASES and effect_class == "PURE_READ" and authorized and not side_effect_occurred:
        return ResultSemantics.KNOWN_NEGATIVE
    if not authorized and not side_effect_occurred:
        return ResultSemantics.REFUSED_NOT_STARTED
    if side_effect_occurred:
        return ResultSemantics.UNKNOWN
    return ResultSemantics.UNKNOWN


def narrow_scope_hint(
    *,
    allowed_paths: tuple[str, ...],
    must_not_modify: tuple[str, ...],
) -> dict:
    """Project the CURRENT authority as a narrow hint for a refused proposal.

    Only what the TaskSpec already grants rides in the hint: the allowed
    paths and the must-not-modify set. It never names the refused target's
    existence, never suggests paths outside the authority, and never widens
    scope -- a single-file task's hint is that single file, so a CREATE
    proposal for it stays inside the granted range.
    """
    return {
        "allowed_paths": sorted(set(allowed_paths)),
        "must_not_modify": sorted(set(must_not_modify)),
        "note": "propose an action inside allowed_paths; the refused resource's existence is not reported",
    }
