"""WP04 (OPT07): the model window admitted against the COMPLETE wire.

What this module owns:

1. **The capability source is declared, never inferred.** A deployment that
   knows its model's context window states it in the provider config
   (``context_window_tokens``); the fact carries its source. No capability
   table of model names lives in code -- a name-derived table would be an
   untruthful authority the day a provider changed a quota.

2. **One estimator, one identity.** ``ESTIMATOR_ID`` names the bytes/4
   heuristic (mirrored from Core's ``token_meter.CHARS_PER_TOKEN = 4``, which
   is itself an uncalibrated assertion). Every number derived from it is
   labeled ``estimated``; the provider's own reported usage remains the only
   ``measured`` reading and is never mixed into the admission decision.

3. **The check runs on the COMPLETE wire, before HTTP.** System, schema,
   history and context are all inside the encoded request body when the
   check runs, so no section can be "forgotten" by the estimate. The output
   reserve (``max_output_tokens``) is charged on top: a window that cannot
   hold the answer is already exceeded before the request is sent.

4. **Fail closed, never trim.** When the estimate exceeds a declared window,
   the request is refused (``MODEL_WINDOW_EXCEEDED``). The check never
   shrinks constraints, drops TaskAuthority text, or silently lowers the
   reserve to make the request pass.

5. **Unknown is explicit.** A deployment that declares no window produces a
   verdict with ``source="unknown"``: the request passes (nothing is known
   to be wrong) but the verdict records that no admission decision was
   possible. Unknown is never rendered as zero and never as a measured
   pass.
"""

from __future__ import annotations

from dataclasses import dataclass

#: The estimator identity. bytes/4 is the same uncalibrated assertion as Core's
#: CHARS_PER_TOKEN=4 (UTF-8 bytes are the wire's true unit; chars/4 assumes
#: ASCII). Any change here is a contract change: bump the version suffix.
ESTIMATOR_ID = "bytes_per_4_v1_uncalibrated"

#: The declared-window source label.
SOURCE_DECLARED = "declared_config"
SOURCE_UNKNOWN = "unknown"

#: Bytes per estimated token, by the identity above.
BYTES_PER_TOKEN = 4


@dataclass(frozen=True)
class ModelWindow:
    """One deployment-declared window, or the explicit absence of one."""

    context_window_tokens: int | None
    output_reserve_tokens: int
    #: ``SOURCE_DECLARED`` or ``SOURCE_UNKNOWN`` -- where the window fact came from.
    source: str = SOURCE_DECLARED

    def __post_init__(self) -> None:
        if self.context_window_tokens is not None and (
            type(self.context_window_tokens) is not int or self.context_window_tokens < 256
        ):
            raise ValueError("a declared window must be an integer >= 256 tokens")
        if type(self.output_reserve_tokens) is not int or self.output_reserve_tokens < 1:
            raise ValueError("the output reserve must be a positive integer count of tokens")
        if self.source not in (SOURCE_DECLARED, SOURCE_UNKNOWN):
            raise ValueError("unknown window source")

    @classmethod
    def unknown(cls, output_reserve_tokens: int) -> ModelWindow:
        return cls(context_window_tokens=None, output_reserve_tokens=output_reserve_tokens, source=SOURCE_UNKNOWN)


@dataclass(frozen=True)
class WindowVerdict:
    """The admission decision with its full cost breakdown, per WP04's验收:
    chars/bytes, estimated and measured stay separate."""

    estimator_id: str
    wire_bytes: int
    estimated_input_tokens: int
    output_reserve_tokens: int
    total_estimated_tokens: int
    context_window_tokens: int | None
    source: str
    admitted: bool

    @property
    def known(self) -> bool:
        return self.source == SOURCE_DECLARED

    def as_dict(self) -> dict:
        return {
            "estimator_id": self.estimator_id,
            "wire_bytes": self.wire_bytes,
            "estimated_input_tokens": self.estimated_input_tokens,
            "output_reserve_tokens": self.output_reserve_tokens,
            "total_estimated_tokens": self.total_estimated_tokens,
            "context_window_tokens": self.context_window_tokens,
            "source": self.source,
            "admitted": self.admitted,
        }


def estimate_wire_tokens(wire_bytes: int) -> int:
    """Ceiling-division bytes/4. A non-empty wire is at least 1 token; never 0."""
    if wire_bytes < 0:
        raise ValueError("wire_bytes must not be negative")
    return -(-wire_bytes // BYTES_PER_TOKEN) if wire_bytes else 0


def check_wire_window(wire_bytes: int, window: ModelWindow, *, image_uri_bytes=0, image_tokens=0) -> WindowVerdict:
    """Admit one COMPLETE encoded request against the declared window.

    ``admitted=False`` means: refuse before HTTP. The refusal never trims.
    """
    if type(wire_bytes) is not int or wire_bytes < 0:
        raise ValueError("wire_bytes must be a non-negative integer")
    if not 0 <= image_uri_bytes <= wire_bytes or image_tokens < 0:
        raise ValueError("invalid image window accounting")
    estimated_input = estimate_wire_tokens(wire_bytes - image_uri_bytes) + image_tokens
    total = estimated_input + window.output_reserve_tokens
    if window.context_window_tokens is None:
        # Unknown capability: explicitly not an admission decision. The wire
        # goes out, but the verdict says so -- never a fake zero, never a
        # fake pass.
        return WindowVerdict(
            estimator_id=ESTIMATOR_ID, wire_bytes=wire_bytes, estimated_input_tokens=estimated_input,
            output_reserve_tokens=window.output_reserve_tokens, total_estimated_tokens=total,
            context_window_tokens=None, source=window.source, admitted=True,
        )
    return WindowVerdict(
        estimator_id=ESTIMATOR_ID, wire_bytes=wire_bytes, estimated_input_tokens=estimated_input,
        output_reserve_tokens=window.output_reserve_tokens, total_estimated_tokens=total,
        context_window_tokens=window.context_window_tokens, source=window.source,
        admitted=total <= window.context_window_tokens,
    )


def declared_reservation_covers(*, window_tokens: int | None, output_tokens: int,
                                dispatch_tokens: int, task_tokens: int) -> bool:
    """A declared total context capacity, independent of the wire estimate."""
    return (window_tokens is not None and 0 < output_tokens < window_tokens <= task_tokens
            and dispatch_tokens >= window_tokens)
