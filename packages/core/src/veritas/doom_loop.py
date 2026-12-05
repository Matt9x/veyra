"""Doom-loop detection (UPG9.2): pure judgement over admitted-call identity.

A doom loop is the model re-issuing the SAME request while the harness keeps
paying for it. The budget caps total spend (`max_tool_calls`) but nothing
detects repetition; MiMo's harness demonstrated the fix: after N identical
calls, stop and ask a human instead of burning the remaining budget.

Design constraints (UPG9-11 design §UPG9.2):

- **Pure functions**: no IO, no clock, no runner state. The caller owns where
  history comes from; this module only judges it.
- **Identity is the persisted digest**: the caller passes ``(tool,
  args_digest)`` pairs -- for the Core runner that is the ALREADY-persisted
  ``ToolSettlement.args_digest`` (``_args_digest``, domain-separated
  ``veritas.tool-args.v1``), so a resumed run rebuilds the same history from
  the store and judges identically. Raw arguments are never needed here,
  which keeps the ARGS_DIGEST_CONFIDENTIALITY rule intact.
- **Consecutive, not cumulative**: "read -> patch -> read the same file" is a
  legitimate loop the task may need; only a run of back-to-back identical
  calls is the churn this exists to stop.
- **Advisory, not authority**: the text-repetition advisory is a typed
  observation only. It never denies, never retries, never settles anything.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

__all__ = [
    "ADVISORY_GRAM",
    "ADVISORY_MIN_CHARS",
    "ADVISORY_RATIO_THRESHOLD",
    "ADVISORY_WINDOW",
    "DOOM_LOOP_DEFAULT_THRESHOLD",
    "DOOM_LOOP_ASK_CLASS",
    "consecutive_repeats",
    "should_ask",
    "text_repeat_advisory",
]

#: The MiMo-measured default: on the 3rd consecutive identical call, stop and
#: ask. The 2nd identical call is still served -- one retry is often a model
#: re-reading after its own edit.
DOOM_LOOP_DEFAULT_THRESHOLD = 3

#: The denial error_class a triggered doom-loop check carries. Deliberately
#: its own class: it is a repetition verdict, not an authority refusal and not
#: the G7 actionability gate.
DOOM_LOOP_ASK_CLASS = "DOOM_LOOP_ASK_REQUIRED"

ADVISORY_GRAM = 8
ADVISORY_WINDOW = 6
ADVISORY_RATIO_THRESHOLD = 0.8

#: PW-6.4: a text shorter than this never fires the advisory. A two-character
#: exchange repeated is a conversation, not a loop -- the false-positive guard
#: the plan requires ("n-gram 仅作 advisory，不自动熔断，防误伤").
ADVISORY_MIN_CHARS = 8

_WHITESPACE = re.compile(r"\s+")


def consecutive_repeats(
    history: Sequence[tuple[str, str]], tool: str, args_digest: str
) -> int:
    """Count trailing consecutive ``(tool, args_digest)`` matches in history.

    ``history`` is the ordered sequence of ADMITTED calls (oldest first) as
    ``(tool, args_digest)`` pairs. Only the trailing run counts: an identical
    call earlier in the run that was since interrupted by a different action
    is not a doom loop.
    """
    count = 0
    for past_tool, past_digest in reversed(history):
        if past_tool == tool and past_digest == args_digest:
            count += 1
        else:
            break
    return count


def should_ask(
    history: Sequence[tuple[str, str]],
    tool: str,
    args_digest: str,
    *,
    threshold: int = DOOM_LOOP_DEFAULT_THRESHOLD,
) -> bool:
    """Would executing this call be the threshold-th consecutive identical one?

    The caller invokes this BEFORE dispatching an admitted call; the call
    about to execute would be the ``(consecutive_repeats(...) + 1)``-th
    identical call, so the ask fires when the trailing run already holds
    ``threshold - 1`` matches.
    """
    if threshold < 2:
        raise ValueError("doom-loop threshold must be >= 2 (a single call is never a loop)")
    return consecutive_repeats(history, tool, args_digest) >= threshold - 1


def _grams(text: str, gram: int) -> set[str]:
    collapsed = _WHITESPACE.sub(" ", text).strip().lower()
    if len(collapsed) < gram:
        return {collapsed} if collapsed else set()
    return {collapsed[i : i + gram] for i in range(len(collapsed) - gram + 1)}


def text_repeat_advisory(
    texts: Sequence[str],
    *,
    gram: int = ADVISORY_GRAM,
    window: int = ADVISORY_WINDOW,
    ratio_threshold: float = ADVISORY_RATIO_THRESHOLD,
) -> str | None:
    """Advisory summary when consecutive assistant texts are near-identical.

    Compares the character-gram sets of each adjacent pair among the last
    ``window`` texts; a Jaccard similarity at or above ``ratio_threshold`` is
    the repetition signal. The return value is a STABLE SUMMARY (similarity
    rounded, how far back the pair sits) -- never the text itself, so the
    typed event stays loggable. ``None`` means nothing worth reporting: too
    few texts, or no pair crossed the threshold.
    """
    recent = [text for text in texts[-window:] if text]
    if len(recent) < 2:
        return None
    # PW-6.4: short texts are never a repetition signal. The guard applies to
    # the PAIR under comparison, not to the window: one long text next to a
    # short one cannot produce a false positive either.
    if any(len(candidate.strip()) < ADVISORY_MIN_CHARS for candidate in recent[-2:]):
        return None
    best_ratio = 0.0
    best_distance = 0
    for distance in range(1, len(recent)):
        ratio = jaccard(_grams(recent[-1 - distance], gram), _grams(recent[-1], gram))
        if ratio > best_ratio:
            best_ratio = ratio
            best_distance = distance
    if best_ratio < ratio_threshold:
        return None
    summary = f"{gram}GRAM_REPEAT(similarity={best_ratio:.2f},turns_back={best_distance})"
    # Round-trip through a short digest so identical inputs give identical
    # summaries and the event stays comparable across runs.
    return f"{summary}#{hashlib.sha256(summary.encode('utf-8')).hexdigest()[:12]}"


def jaccard(left: set[str], right: set[str]) -> float:
    """Jaccard similarity of two gram sets; 0.0 when both are empty."""
    if not left and not right:
        return 0.0
    union = left | right
    if not union:
        return 0.0
    return len(left & right) / len(union)
