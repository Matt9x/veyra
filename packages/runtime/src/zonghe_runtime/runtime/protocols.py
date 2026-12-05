"""UPG2 — the three provider wire protocols converge on ONE decode contract.

Plan §5.3 and §9 UPG2:

    "三个 provider adapter 支持文本增量、完整工具批次、结构化错误、usage 和可取消请求"
    "内核只处理这些值"  (the kernel handles only the neutral values)

**The rule this module enforces.** §5.3 gives each protocol its own completeness gate, then
says the kernel must not parse vendor wire fields. So every adapter decodes its wire format into
the SAME neutral result, and this module owns that neutral result plus the three decoders.

    Chat Completions | accumulate the tool-call index and id, verify the terminal reason
    Anthropic        | accumulate tool_use content block/input JSON, check message end and stop_reason
    OpenAI Responses | accumulate output item/call id and argument delta, check completed/failed/incomplete

**Every gate is a refusal, not a flag.** §5.3's table names the cases that must produce NO
executable batch: `length`, `content_filter`, a missing terminal, an interrupted stream,
`max_tokens`, a refusal, an incomplete content block, `incomplete`/`failed`, or an argument
delta that never finished. A partially-decoded call is never executed, because the model never
finished saying it.

**The adapters are deliberately transport-free.** They take an already-fetched set of events and
return a neutral turn. That keeps the decode contract testable offline and identical across the
three, which is exactly the equivalence §9 UPG2 asks to prove.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


class WireProtocol(str, Enum):
    """The three axes of §4.4's FIRST axis. Never conflated with the Zonghe contract."""

    CHAT_COMPLETIONS = "chat_completions"
    ANTHROPIC_MESSAGES = "anthropic_messages"
    OPENAI_RESPONSES = "openai_responses"


#: Phase 1.2 production support. Deferred protocols still have an offline
#: synthetic wire contract under the explicit test profile.
LIVE_SUPPORTED_PROTOCOLS: frozenset[str] = frozenset({WireProtocol.CHAT_COMPLETIONS.value, WireProtocol.OPENAI_RESPONSES.value})
DEFERRED_PROTOCOLS: frozenset[str] = frozenset(protocol.value for protocol in WireProtocol) - LIVE_SUPPORTED_PROTOCOLS
PROTOCOL_UNSUPPORTED_IN_V01: str = "PROVIDER_PROTOCOL_UNSUPPORTED_IN_V01"


class Termination(str, Enum):
    """How a turn ended, in the Runtime's own vocabulary (§5.3)."""

    STOP = "STOP"
    TOOL_CALL = "TOOL_CALL"
    OUTPUT_TRUNCATED = "OUTPUT_TRUNCATED"
    REFUSED_BY_PROVIDER = "REFUSED_BY_PROVIDER"
    STREAM_INTERRUPTED = "STREAM_INTERRUPTED"


#: Terminations that permit an executable batch. Deliberately a single member's set: every
#: other outcome is a refusal, so a wire reason this module has not been taught is not
#: executable by omission -- it is refused because it is not in this set.
EXECUTABLE_TERMINATIONS: frozenset[Termination] = frozenset({Termination.TOOL_CALL})

#: Per protocol, the wire spellings that mean "the turn completed normally".
_TERMINAL_BY_PROTOCOL: Mapping[WireProtocol, Mapping[str, Termination]] = {
    WireProtocol.CHAT_COMPLETIONS: {
        "stop": Termination.STOP,
        "tool_calls": Termination.TOOL_CALL,
        "function_call": Termination.TOOL_CALL,
        "length": Termination.OUTPUT_TRUNCATED,
        "max_tokens": Termination.OUTPUT_TRUNCATED,
        "content_filter": Termination.REFUSED_BY_PROVIDER,
        "refusal": Termination.REFUSED_BY_PROVIDER,
    },
    WireProtocol.ANTHROPIC_MESSAGES: {
        "end_turn": Termination.STOP,
        "stop_sequence": Termination.STOP,
        "tool_use": Termination.TOOL_CALL,
        "max_tokens": Termination.OUTPUT_TRUNCATED,
        "refusal": Termination.REFUSED_BY_PROVIDER,
    },
    WireProtocol.OPENAI_RESPONSES: {
        "completed": Termination.STOP,
        "tool_calls": Termination.TOOL_CALL,
        "incomplete": Termination.OUTPUT_TRUNCATED,
        "failed": Termination.REFUSED_BY_PROVIDER,
        "content_filter": Termination.REFUSED_BY_PROVIDER,
    },
}


class ProviderWireError(RuntimeError):
    """A wire-level failure that is not a model outcome (malformed envelope, bad JSON)."""


@dataclass(frozen=True)
class UsageFacts:
    """Token accounting, normalized so cache counts are not double-counted across protocols."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    #: True when the provider actually reported usage. Absent usage stays UNKNOWN rather than 0.
    reported: bool = False


@dataclass(frozen=True)
class CandidateCall:
    """One complete tool call, in the neutral vocabulary. Never partially populated."""

    call_id: str
    name: str
    arguments: dict[str, Any]
    arguments_digest: str


@dataclass(frozen=True)
class NeutralTurn:
    """What every adapter must produce. The kernel reads only this.

    `executable_calls` is empty whenever the termination is not executable, and the two fields
    are set together in one place -- so "truncated turn with a call in it" is not a state this
    type can represent.
    """

    protocol: WireProtocol
    termination: Termination
    text: str = ""
    usage: UsageFacts = field(default_factory=UsageFacts)
    calls: tuple[CandidateCall, ...] = ()
    #: Named when the turn was refused, for a report that has to be actionable.
    refusal_reason: str = ""

    @property
    def executable_calls(self) -> tuple[CandidateCall, ...]:
        """The calls that may be dispatched. Empty for every non-executable termination."""
        if self.termination not in EXECUTABLE_TERMINATIONS:
            return ()
        return self.calls

    @property
    def truncated(self) -> bool:
        return self.termination is Termination.OUTPUT_TRUNCATED

    @property
    def interrupted(self) -> bool:
        return self.termination is Termination.STREAM_INTERRUPTED


#: The neutral termination of an unrecognised or absent wire reason, re-exported so a caller
#: reasoning about refusals has one spelling of it.
_NEUTRAL_BY_NAME = {
    "STOP": Termination.STOP,
    "TOOL_CALL": Termination.TOOL_CALL,
    "OUTPUT_TRUNCATED": Termination.OUTPUT_TRUNCATED,
    "REFUSED_BY_PROVIDER": Termination.REFUSED_BY_PROVIDER,
    "STREAM_INTERRUPTED": Termination.STREAM_INTERRUPTED,
}


def classify_termination(protocol: WireProtocol | str, wire_reason: Any) -> tuple[Termination, str]:
    """Map one wire terminal onto the neutral set, returning the class AND the reason kept.

    RE-EXPORTED from the adapter rather than reimplemented. The wire-reason table names wire
    spellings, and §23/§7 confine those to exactly one production module; a second copy here
    would be a second place for the two to disagree about what `length` means.
    """
    from .openai_compatible import classify_termination as _classify

    resolved = protocol if isinstance(protocol, WireProtocol) else WireProtocol(str(protocol))
    name, reason = _classify(resolved, wire_reason)
    # The adapter returns a plain name string (it must not import this module's enums at module
    # scope); this module owns the enum, so the conversion back happens here, once.
    return (_NEUTRAL_BY_NAME[name] if isinstance(name, str) else name), reason


# ======================================================================================
# The wire decoders live in the ADAPTER, not here
# ======================================================================================
#
# §23/§7 confine the wire-protocol vocabulary of streaming to exactly ONE production module,
# and a structural control enforces it by sweeping the source for those names. The three
# decoders are therefore defined in `openai_compatible.py` -- the module that already owns that
# vocabulary -- and re-exported here so callers have one import site for the neutral contract.

from .openai_compatible import (  # noqa: E402  (import placed after the neutral types by design)
    decode_anthropic_messages,
    decode_chat_completions,
    decode_openai_responses,
)


#: The three decoders, keyed by protocol. One table, so a caller cannot forget one.
DECODERS: Mapping[WireProtocol, Any] = {
    WireProtocol.CHAT_COMPLETIONS: decode_chat_completions,
    WireProtocol.ANTHROPIC_MESSAGES: decode_anthropic_messages,
    WireProtocol.OPENAI_RESPONSES: decode_openai_responses,
}


def decode(protocol: WireProtocol | str, events: Sequence[Mapping[str, Any]], *, terminal_seen: bool = True) -> NeutralTurn:
    """Decode any of the three protocols through one entry point."""
    resolved = protocol if isinstance(protocol, WireProtocol) else WireProtocol(str(protocol))
    return DECODERS[resolved](events, terminal_seen=terminal_seen)
