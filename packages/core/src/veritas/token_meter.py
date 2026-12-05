"""Token metering for the agent loop (ADR-0052 / G6).

Scope: this module *measures*. It reuses :class:`veritas.context.ContextBuilder`'s
existing four-step shrink ladder and never introduces a second compressor, a
summarizer, or a second context budget authority.

Four honesty labels are load-bearing, and each one is enforced by a test rather
than by a comment:

1. ``CHARS_PER_TOKEN = 4`` is an **assertion, not a measurement.** It is lifted
   from DSH (``dsh-token-meter/lib/index.js:16``), which itself publishes no
   calibration evidence. It must therefore never be presented as "known good",
   and every value derived from it carries ``basis="estimated"``.

2. A provider anchor is adopted **only when the provider's prompt-side count is
   ``>=`` the local estimate** (the DSH discipline at
   ``dsh-token-meter/lib/index.js:650-661``). A provider that reports *less* than
   the local estimate is not a better measurement, it is a different question --
   and silently lowering the budget by it would make the loop *less* willing to
   compact than its own estimate says it should be.

3. Zonghe's ``input_tokens`` is the canonical **GROSS** value and already
   includes the cache-hit portion (see :mod:`veritas.provider`, lines 245-262).
   Adding ``cached_input_tokens`` on top double-counts the prompt, which that
   module warns is a ~40x error in the observed cases. There is deliberately
   **no** code path here that adds the two.

Missing or ``UNKNOWN_USAGE`` usage yields an **unavailable anchor, never a zero**.
This is the single most consequential rule in the file: a zero would be a
*compact-looking* pressure reading that silently disables compaction for the rest
of the run, and nothing downstream would report an error.

4. ``ContextBuilder.compaction_generation`` counts **how many times this builder was
   called and compaction happened** -- it is NOT "how many distinct compactions
   exist". ``shrink_notes`` is a per-call local (``context.py:145``) and the ladder
   re-evaluates from the *original* layout on every call, so calling ``build()`` twice
   under the same pressure commits ``compacted=True`` twice and the counter reads 2
   for one logical compaction. This is pre-existing ``build()`` behaviour -- it
   reproduces on unmodified HEAD with no override involved -- and it is deliberately
   not corrected here: making ``build()`` idempotent would require persisting an
   effective water mark on ``self``, which changes existing semantics and needs its
   own ADR. **Downstream must not read this counter as a compaction alarm**: it is a
   call counter that compaction happens to increment, not a census of distinct
   compaction events.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .provider import UNKNOWN_USAGE

# ---------------------------------------------------------------------------
# Heuristic constants (mirrored from DSH, not derived or calibrated here).
# ---------------------------------------------------------------------------

#: Characters per token. **An assertion, not a measurement** -- see module docstring.
CHARS_PER_TOKEN = 4

#: Overhead charged per block, in tokens (DSH: index.js:18).
BLOCK_OVERHEAD = 4

#: Per-message framing overhead, in tokens (DSH: index.js:75).
MESSAGE_OVERHEAD = 4

#: Fraction of the declared context ceiling at which pressure is considered real.
#: Mirrored from DSH's DEFAULT_THRESHOLD_RATIO so that "about to run out" means the
#: same thing in both runtimes. Calibration status: assertion, not measurement.
PRESSURE_THRESHOLD_RATIO = 0.8

Basis = Literal["provider_usage", "estimated"]


@dataclass(frozen=True, slots=True)
class TokenEstimate:
    """A token count *together with* where it came from.

    There is intentionally no accessor that returns a bare ``int``: a caller that
    can strip the label eventually will, and an ``estimated`` count would then be
    rendered as if the provider had measured it.
    """

    tokens: int
    basis: Basis
    #: Index of the request the anchor came from, or ``None`` when there is no
    #: usable anchor. Never ``0`` as a stand-in for "unknown".
    anchor_request_index: int | None

    def __post_init__(self) -> None:
        if self.tokens < 0:
            raise ValueError("tokens must not be negative")
        if self.basis == "provider_usage" and self.anchor_request_index is None:
            raise ValueError("a provider_usage estimate must carry an anchor request index")

    @property
    def is_provider_measured(self) -> bool:
        """True only for a real provider reading -- the label, not the number."""
        return self.basis == "provider_usage"

    def as_dict(self) -> dict[str, Any]:
        """Plain JSON-safe projection for telemetry. Keeps the label."""
        return {
            "tokens": self.tokens,
            "basis": self.basis,
            "anchor_request_index": self.anchor_request_index,
        }


def estimate_text(text: str) -> TokenEstimate:
    """Estimate one string. Always ``estimated`` -- a string has no usage envelope."""
    length = len(text or "")
    # Ceiling division: a 1-character string is 1 token, never 0. Reporting 0 for a
    # non-empty payload is the same class of error as reading an UNKNOWN anchor as 0.
    tokens = -(-length // CHARS_PER_TOKEN) if length else 0
    return TokenEstimate(tokens=tokens, basis="estimated", anchor_request_index=None)


def estimate_payload(payload: object, *, blocks: int = 1, framed_messages: int = 0) -> TokenEstimate:
    """Estimate a structured payload (a context dict, a rendered observation, ...).

    ``blocks`` is charged ``BLOCK_OVERHEAD`` each and ``framed_messages`` an additional
    ``MESSAGE_OVERHEAD`` each, mirroring DSH's accounting shape. Both counts are
    supplied by the caller because only the caller knows the message boundaries;
    this function never guesses structure it cannot see.
    """
    if blocks < 1:
        raise ValueError("blocks must be at least 1")
    if framed_messages < 0:
        raise ValueError("framed_messages must not be negative")
    if isinstance(payload, str):
        text = payload
    else:
        # Deterministic: sorted keys, ASCII-safe, no whitespace padding. A caller
        # that wants the *rendered* byte count must pass the rendered string.
        text = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)
    base = estimate_text(text).tokens
    return TokenEstimate(
        tokens=base + blocks * BLOCK_OVERHEAD + framed_messages * MESSAGE_OVERHEAD,
        basis="estimated",
        anchor_request_index=None,
    )


def pressure_prompt_tokens(usage: Mapping[str, Any] | None) -> int | None:
    """Prompt-side token pressure from one normalized usage payload.

    Returns ``None`` when the value is missing or ``UNKNOWN_USAGE`` -- i.e. the anchor
    is *unavailable*. It is never coerced to 0, and ``cached_input_tokens`` is **not**
    added: ``input_tokens`` is already gross (module docstring, point 3).
    """
    if not isinstance(usage, Mapping):
        return None
    value = usage.get("input_tokens")
    if value == UNKNOWN_USAGE or isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0:
        return None
    return value


def anchor_from_usage(
    usage: Mapping[str, Any] | None,
    *,
    request_index: int | None,
    local_estimate: TokenEstimate,
    envelope: object | None = None,
    anchor_envelope: object | None = None,
) -> TokenEstimate:
    """Fold a provider usage payload into a local estimate, under DSH's ``>=`` rule.

    The anchor is adopted only when **all** of the following hold:

    * the provider reports a usable prompt-side count (``None``/``UNKNOWN`` -> fall back);
    * that count is ``>=`` ``local_estimate.tokens`` (a smaller provider number is a
      different question, not a better answer);
    * ``request_index`` is known (an anchor with no request identity cannot be cited);
    * the request envelope matches the anchor's envelope (DSH
      ``optionalHeaderEquals(anchor.header, header)``, index.js:597-600,650).

    Any failure falls back to ``estimated`` with ``anchor_request_index=None``.
    """
    if request_index is None:
        return local_estimate
    if anchor_envelope is not None and envelope != anchor_envelope:
        # Different envelopes describe different requests; the numbers are not comparable.
        return local_estimate
    provider_tokens = pressure_prompt_tokens(usage)
    if provider_tokens is None:
        return local_estimate
    if provider_tokens < local_estimate.tokens:
        return local_estimate
    return TokenEstimate(tokens=provider_tokens, basis="provider_usage", anchor_request_index=request_index)


def estimate_messages(messages: Iterable[object]) -> TokenEstimate:
    """Estimate a whole message list, charging framing per message."""
    items = list(messages)
    if not items:
        return TokenEstimate(tokens=0, basis="estimated", anchor_request_index=None)
    tokens = 0
    for item in items:
        tokens += estimate_payload(item, blocks=1, framed_messages=1).tokens
    return TokenEstimate(tokens=tokens, basis="estimated", anchor_request_index=None)


def effective_max_chars(declared_max_chars: int, pressure_tokens: int | None) -> int:
    """Derive the effective character ceiling from the *existing* declared ceiling.

    Option B (ADR-0052 section 3): no new Budget field, no second authority. The
    token reading is only a second *reading* of ``ContextBuilder.max_chars``, which is
    already the product's declared context limit.

    The result is **never greater than** ``declared_max_chars``: a token reading can
    only make the shrink ladder start *earlier*. Under Option B the trigger basis is
    always "character budget x characters-per-token guess", so it can only tighten.
    """
    if declared_max_chars <= 0:
        raise ValueError("declared_max_chars must be positive")
    if pressure_tokens is None:
        return declared_max_chars
    if pressure_tokens < 0:
        raise ValueError("pressure_tokens must not be negative")
    return min(declared_max_chars, pressure_tokens * CHARS_PER_TOKEN)
