"""Provider Protocol v2 adapter: ordered multi-call turns over presentation-only deltas.

Governance: ADR-0024 (ACCEPTED), ``docs/adr/0024-provider-protocol-v2.md``.
v1 (``provider.py``) is frozen for all of Wave 5; this module lands beside it as
the second stack and never mutates v1 behavior. The only shared surface is the
error base class (``ProviderError``), so WP-16 can wire one termination path for
both stacks: fatal v2 violations carry ``error_class="response_contract"`` and
map onto the existing PROTOCOL_FAILURE semantics unchanged.

The wire model is an ordered stream of *deltas* (chunk fragments). Deltas are
PRESENTATION FACTS ONLY (upgrade plan §5.1 hard rule): they are transported and
displayed, never executed. Exactly one gate stands between a delta and any
execution path -- complete assembly + v0.1 schema validation -- and it runs
exactly once per turn, in :func:`assemble_turn`. Partial arguments can never
reach an execution path because no execution path reads deltas.

Public API
----------
    ProviderTurnV2            the assembled turn (StrictModel; WP-14 moves the
                              DTOs into contracts.py mechanically)
    ProviderDeltaV2           one presentation-only stream chunk
    ProposedCallV2            one complete, schema-validated proposed tool call
    RefusedCallV2             one authoritatively refused call (typed reason,
                              never silently dropped, never executable)
    CallRefusalReason         the per-call refusal taxonomy
    ProviderDeltaKind         text | tool_call
    TurnOutcome               ASSEMBLED | DEGRADED_INCOMPLETE | TRUNCATED_OUTPUT
    ProviderProtocolV2Error   fatal protocol violation (errors, never warnings)
    assemble_turn(...)        deltas -> ProviderTurnV2
    ProviderTurnV2.from_payload(request_id, payload)
                              complete Chat-Completions-style envelope -> ProviderTurnV2
    text_delta(...) / tool_call_delta(...)
                              delta constructors for fixtures and transports

Assembly semantics (exact)
--------------------------
Ordering.
    Every delta carries ``sequence`` (its stream position, >= 0).
    ``assemble_turn`` sorts by ``sequence`` (stable sort) before doing any
    semantic work, so the turn is a pure function of the delta SET: the same
    deltas delivered in any list order produce equal turns. Deltas without a
    meaningful stream position cannot be assembled deterministically and are
    rejected.

Deduplication.
    A chunk's identity is ``(kind, sequence, canonical payload JSON)``. An exact
    repeat of an already-seen identity (a replayed chunk) is dropped, and ONE
    ``DUPLICATE_CHUNK(kind=...,seq=...)`` warning is recorded per duplicated
    position -- semantic assembly therefore happens EXACTLY ONCE no matter how
    often a chunk is replayed. The same position carrying DIFFERENT content is
    an ambiguous stream: that is fatal (``ProviderProtocolV2Error``); the
    adapter refuses to pick a winner. ``turn.deltas`` is the deduplicated,
    sequence-ordered presentation record.

Text channel.
    TEXT deltas concatenate their ``payload["text"]`` in sequence order,
    verbatim, into ``assembled_message`` ("" when the turn carries no text).
    A TEXT payload must be exactly ``{"text": "<str>"}``; anything else is
    fatal (stream corruption, not a per-call problem).

Tool-call channel.
    TOOL_CALL deltas group by ``payload["index"]`` (required, int >= 0; a
    missing/invalid index is fatal because fragments could not be attributed to
    a call). Allowed payload keys: ``index``, ``id``, ``name``,
    ``arguments_fragment``; unknown keys are fatal -- they may carry content
    this protocol does not understand, and silently ignoring them would be a
    silent drop. Within a group, ``arguments_fragment`` strings concatenate in
    sequence order; ``id``/``name`` come from the chunks that carry them (an
    explicit ``None``/"" value means "absent"). A group whose fragments
    disagree about the name is refused (NAME_CONFLICT).

    When the turn is complete (finish_reason present -- see Degraded below),
    each candidate call must pass the v0.1 tool-call shape
    (``PROPOSED_CALL_SCHEMA_VERSION``): a non-empty string name and arguments
    that parse to a JSON object (providers must send ``{}`` for zero-arg calls;
    an empty string is NOT an object). Failure is a per-call REFUSAL: the call
    is recorded in ``refused_calls[]`` with a typed ``CallRefusalReason`` and
    never appears in ``proposed_calls[]`` -- refused authoritatively, never
    silently dropped, never partially exposed as executable. Validated calls
    keep the model-given order (ascending index) in ``proposed_calls[]``.
    Refusals are per-call on purpose: one malformed call must not erase the
    well-formed calls around it (ADR-0024 point 4 settles calls one by one),
    while the refusal record keeps the malformed call fully visible.

    Two assembled calls sharing one call id are one action seen twice:
    identical content is deduplicated with a ``DUPLICATE_TOOL_CALL(id=...)``
    warning; differing content under one identity is fatal (no winner is
    picked). Dedup applies only among proposed calls; a refused call carries no
    executable identity to collide with.

Degraded turns (missing finish / disconnect).
    ``finish_reason=None`` (or "") means the turn never completed. A provider
    that forgot to finish and a transport that cut the stream are
    indistinguishable at this layer, and both yield the same outcome:
    ``outcome=DEGRADED_INCOMPLETE``, ``proposed_calls=[]``, and NO semantic
    refusals (an argument stream truncated by a disconnect must not be
    mislabeled as an illegal call). The deltas stay on the turn,
    presentation-only; a ``MISSING_FINISH`` warning is recorded. Shape
    refusals seeded by :meth:`ProviderTurnV2.from_payload` (recognition facts
    that do not depend on completeness) are still carried. A degraded turn can
    never produce executable calls, and therefore never a DONE (the verifier
    remains the only DONE authority).

Truncated turns (known limit, finish present).
    A finish reason in ``TRUNCATION_FINISH_REASONS`` (Chat-Completions:
    ``length``/``content_filter``) yields ``outcome=TRUNCATED_OUTPUT``,
    ``proposed_calls=[]``, and every assembled call refused as
    ``BATCH_TRUNCATED`` in wire order -- refused authoritatively, never
    silently dropped, never executable. Unlike a degraded turn, the fact of
    truncation is known, so the calls are classified rather than left
    unattributed; the known partial text remains presentation-only. A
    truncated turn never carries a decision envelope and never reaches DONE
    (the verifier remains the only DONE authority). Runtime adapters map
    their own wire vocabularies (Anthropic ``max_tokens``/``refusal``;
    Responses ``incomplete``) onto the same outcome.

Envelope path.
    :meth:`ProviderTurnV2.from_payload` accepts a complete
    Chat-Completions-style response body (the controlled envelope of ADR-0024
    point 8; fixtures and non-streaming providers). ``choices[0].message.content``
    (string or part list, v1 idiom) becomes one TEXT delta; each
    ``message.tool_calls[i]`` entry either maps to one TOOL_CALL delta
    (recognized shape: object entry, object ``function``, string ``name``,
    string-or-object ``arguments``) or is refused as ``UNKNOWN_SHAPE`` with the
    wire index. Recognition happens here; semantic validation still happens
    exactly once in the shared assembly core. Unknown ENVELOPE fields are
    tolerated (transport metadata is not action-bearing); unknown keys INSIDE a
    tool_calls entry are not (they would be silently dropping call content).
    An envelope with no usable ``choices[0].message`` is fatal.

Warnings.
    ``protocol_warnings[]`` carries only NON-FATAL protocol facts, as strings
    with a stable code prefix: ``DUPLICATE_CHUNK``, ``DUPLICATE_TOOL_CALL``,
    ``MISSING_FINISH``. Fatal violations raise ``ProviderProtocolV2Error``
    instead -- they are never downgraded to warnings.

Decisions ADR-0024 left open, made here and documented for the record:
    (a) refusals are per-call records (``refused_calls[]``) rather than a
    whole-turn failure -- the ADR's refuse/degrade/present trio needs a carrier;
    (b) the degraded outcome is a field (``outcome``) plus a warning, not an
    exception -- a disconnected turn is evidence, not a crash;
    (c) ``usage`` is transported verbatim; v2 does not normalize or price it;
    (d) a conflicting duplicate (same position, different content) and two
    different calls under one call id are fatal, matching "fatal violations are
    errors, not warnings".
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import ValidationError

# WP-14 (ADR-0026 decision 1): the v2 DTOs are defined verbatim in
# veritas.contracts; this module re-exports them under the same top-level
# names and keeps the assembly/behavior half of the protocol.
from .contracts import (
    PROTOCOL_VERSION_V2,
    CallRefusalReason,
    ProposedCallV2,
    ProviderDeltaKind,
    ProviderDeltaV2,
    ProviderTurnV2,
    RefusedCallV2,
    TurnOutcome,
)
from .protocol import (
    _OUTCOME_CONFLICT,
    is_accepted,
    normalize_decision,
)
from .provider import ProviderError
from .termination import V1_TRUNCATION_FINISH_REASONS

__all__ = [
    "PROTOCOL_VERSION_V2",
    "PROPOSED_CALL_SCHEMA_VERSION",
    "WARNING_DUPLICATE_CHUNK",
    "WARNING_DUPLICATE_TOOL_CALL",
    "WARNING_MISSING_FINISH",
    "WARNING_TRUNCATED_FINISH",
    "TRUNCATION_FINISH_REASONS",
    "CallRefusalReason",
    "ProviderDeltaKind",
    "ProviderDeltaV2",
    "ProviderProtocolV2Error",
    "ProposedCallV2",
    "ProviderTurnV2",
    "RefusedCallV2",
    "TurnOutcome",
    "assemble_turn",
    "text_delta",
    "tool_call_delta",
]

# PROTOCOL_VERSION_V2 moved to veritas.contracts (WP-14, ADR-0026 decision 1);
# the import above re-exports it under the same name.

# The tool-call shape proposed_calls are validated against: non-empty string
# name + arguments that parse to a JSON object. Tool EXISTENCE is not checked
# here -- admission stays the exclusive decision of ToolRuntime.authorize.
PROPOSED_CALL_SCHEMA_VERSION = "v0.1"

# Non-fatal protocol facts only. Fatal violations raise; they are never warnings.
WARNING_DUPLICATE_CHUNK = "DUPLICATE_CHUNK"
WARNING_DUPLICATE_TOOL_CALL = "DUPLICATE_TOOL_CALL"
WARNING_MISSING_FINISH = "MISSING_FINISH"
WARNING_TRUNCATED_FINISH = "TRUNCATED_FINISH"

# UPG9.1 (ADR-0066): finish reasons that mean the output was cut off by a
# limit, in the Chat-Completions vocabulary this module speaks. A truncated
# turn is a KNOWN truncation (unlike a missing finish): the streamed argument
# JSON may have been cut into a seemingly-valid form, so no call from such a
# turn is ever executable -- each assembled call is refused BATCH_TRUNCATED.
# The Runtime adapters map their own wire vocabularies onto this set
# (Anthropic: max_tokens/refusal; Responses: incomplete) and the mappings are
# pinned in the contract fixtures.
TRUNCATION_FINISH_REASONS = V1_TRUNCATION_FINISH_REASONS  # PW-1.3: one vocabulary, one place

# Bounded refusal detail: enough to audit the refusal, never the whole payload.
_DETAIL_CAP = 160


class ProviderProtocolV2Error(ProviderError):
    """A fatal Provider-Protocol-v2 violation.

    Errors, never warnings (ADR-0024 points 3 and 7). ``error_class`` matches
    v1's response-contract failures so the existing termination mapping
    (PROTOCOL_FAILURE) applies unchanged when WP-16 wires v2 in.
    """

    def __init__(self, message: str):
        super().__init__(message, error_class="response_contract", retryable=False)


# ProviderDeltaKind / TurnOutcome / ProviderDeltaV2 / ProposedCallV2 /
# CallRefusalReason / RefusedCallV2 / ProviderTurnV2 moved to veritas.contracts
# (WP-14, ADR-0026 decision 1); the import above re-exports them under the same
# names, so every consumer and test keeps working unmodified.


# ---- envelope path ----------------------------------------------------------
# Verbatim body of ``ProviderTurnV2.from_payload`` (WP-14, ADR-0026): the DTO
# class moved to veritas.contracts, which gains no module-level veritas imports
# (stdlib + pydantic only), so the classmethod delegates here lazily and the
# implementation stays beside the assembly core it drives.


def _from_payload(cls, request_id: str, response_payload: Mapping[str, Any]) -> "ProviderTurnV2":
    """Assemble a turn from one complete response envelope.

    The controlled-envelope path of ADR-0024 point 8: fixtures and
    non-streaming providers speak this shape. Content becomes one TEXT
    delta; each ``tool_calls[i]`` entry becomes one TOOL_CALL delta or a
    shape refusal. Semantic validation happens exactly once, in the shared
    assembly core -- this method only recognizes shapes.

    ADR-0046 (owner-accepted 2026-10-08) adds the SECOND accepted shape: a turn
    that proposes NO tool calls may instead carry ONE authoritative decision
    envelope in its content, which is how the three non-tool-call kinds travel.
    The classification reuses ``protocol.normalize_decision`` verbatim -- this
    is the single interpreter, not a second parser, and the four-kind contract
    is unchanged. Both shapes present is not ambiguous: the CALLS win and the
    envelope is recorded as ignored (see ``_carried_decision``).
    """
    if not isinstance(response_payload, Mapping):
        raise ProviderProtocolV2Error("provider v2 envelope must be a JSON object")
    container = response_payload.get("data", response_payload)  # v1 enveloping idiom
    if not isinstance(container, Mapping):
        raise ProviderProtocolV2Error("provider v2 envelope data must be a JSON object")
    choices = container.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ProviderProtocolV2Error("provider v2 envelope carries no choices")
    choice = choices[0]
    if not isinstance(choice, Mapping):
        raise ProviderProtocolV2Error("provider v2 choice must be a JSON object")
    message = choice.get("message")
    if not isinstance(message, Mapping):
        raise ProviderProtocolV2Error("provider v2 envelope carries no assistant message")

    finish_reason = choice.get("finish_reason")
    finish = finish_reason if isinstance(finish_reason, str) and finish_reason else None
    usage = container.get("usage")
    usage = dict(usage) if isinstance(usage, Mapping) else {}

    deltas: list[ProviderDeltaV2] = []
    shape_refusals: list[RefusedCallV2] = []
    sequence = 0
    text = _envelope_message_text(message.get("content"))
    if text:
        deltas.append(text_delta(sequence, text))
        sequence += 1
    tool_calls = message.get("tool_calls")
    has_calls = isinstance(tool_calls, list) and bool(tool_calls)
    if tool_calls is not None:
        if not isinstance(tool_calls, list):
            raise ProviderProtocolV2Error("message.tool_calls must be a list when present")
        for index, entry in enumerate(tool_calls):
            recognized = _recognize_envelope_tool_call(index, entry)
            if isinstance(recognized, RefusedCallV2):
                shape_refusals.append(recognized)
                continue
            deltas.append(
                ProviderDeltaV2(kind=ProviderDeltaKind.TOOL_CALL, sequence=sequence, payload=recognized)
            )
            sequence += 1
    carried, decision_note = _carried_decision(text, has_calls)
    if decision_note is not None:
        # An envelope was PRESENT and NOT executed. It rides in refused_calls[]
        # because that list is exactly "visible, typed, never executable"; the
        # index points just past the real calls so it cannot be mistaken for a
        # call the model actually sent. A turn with no envelope at all adds
        # nothing here -- a refusal record that names no envelope would be a
        # fabricated fact, and the negative controls assert the exact list.
        shape_refusals.append(
            RefusedCallV2(
                index=len(tool_calls) if isinstance(tool_calls, list) else 0,
                reason=CallRefusalReason.UNKNOWN_SHAPE,
                detail=decision_note,
            )
        )
    return _assemble(
        request_id,
        deltas,
        finish,
        usage,
        shape_refusals=shape_refusals,
        carried_decision=carried,
    )


def _carried_decision(text: str | None, has_calls: bool) -> tuple[dict[str, Any] | None, str | None]:
    """ADR-0046: the turn's single decision envelope, if it carries one.

    Returns ``(payload, ignored_note)``. At most ONE decision per turn is ever
    carried, and a turn that proposes tool calls never carries one -- the calls
    win and the envelope is only reported. That preserves ADR-0024's "one
    envelope, one decision": the multi-call machinery stays exclusively about
    tool calls (ADR-0046 rule 1).

    ``ignored_note`` is non-None ONLY when an envelope was actually present and
    did not win. "Nothing to report" and "present but ignored" are different
    facts and must stay distinguishable, or every call-bearing turn without an
    envelope would manufacture a refusal.

    ``normalize_decision`` keeps its existing meanings:
      * ACCEPT / ACCEPT_DUPLICATE -> carried; the envelope IS the turn.
      * CONFLICT                  -> fatal, exactly as in v1. Two genuinely
        divergent actions must never be resolved by guessing.
      * NO_ENVELOPE               -> NOT an error here. A v2 turn with plain
        prose and no calls is the pre-existing
        PROVIDER_TURN_NO_EXECUTABLE_DECISION path; ADR-0046 adds a carrier and
        must not reclassify ordinary prose as a protocol violation.
    """
    if not text:
        # Nothing in content: no envelope, and `has_calls` cannot matter.
        return None, None

    result = normalize_decision(text)

    if has_calls:
        # The calls are the turn. The envelope, if the bytes really contained
        # one, is reported and never executed -- calls win (ADR-0046 rule 1).
        if result.payload is None:
            return None, None
        if is_accepted(result):
            return None, "duplicate representation of the authoritative tool call; calls won, the envelope was not executed"
        return None, f"envelope ignored because the turn proposed tool calls ({result.outcome}: {result.detail})"

    if is_accepted(result):
        return result.payload, None
    if result.outcome == _OUTCOME_CONFLICT:
        raise ProviderProtocolV2Error(
            "provider v2 turn carries an envelope followed by content representing a "
            f"DIFFERENT action ({result.detail}); no winner is picked, so nothing is executed"
        )
    return None, None


# ---- delta constructors -----------------------------------------------------


def text_delta(sequence: int, text: str) -> ProviderDeltaV2:
    """A TEXT chunk: payload is exactly {"text": fragment}."""
    return ProviderDeltaV2(kind=ProviderDeltaKind.TEXT, sequence=sequence, payload={"text": text})


def tool_call_delta(
    sequence: int,
    index: int,
    *,
    call_id: str | None = None,
    name: str | None = None,
    arguments_fragment: str = "",
) -> ProviderDeltaV2:
    """A TOOL_CALL chunk for the call at ``index``.

    ``arguments_fragment`` is one piece of the call's JSON arguments; an empty
    string contributes nothing and is omitted from the payload.
    """
    payload: dict[str, Any] = {"index": index}
    if call_id is not None:
        payload["id"] = call_id
    if name is not None:
        payload["name"] = name
    if arguments_fragment:
        payload["arguments_fragment"] = arguments_fragment
    return ProviderDeltaV2(kind=ProviderDeltaKind.TOOL_CALL, sequence=sequence, payload=payload)


# ---- assembly ---------------------------------------------------------------


def assemble_turn(
    request_id: str,
    deltas: Iterable[ProviderDeltaV2 | Mapping[str, Any]],
    *,
    finish_reason: str | None = None,
    usage: Mapping[str, Any] | None = None,
) -> ProviderTurnV2:
    """Assemble one :class:`ProviderTurnV2` from presentation-only deltas.

    The ONLY gate between streamed fragments and any executable surface: runs
    once per turn, after which the turn either carries schema-validated
    ``proposed_calls[]`` (finish present) or is explicitly degraded (finish
    missing). See the module docstring for the exact semantics.
    """
    return _assemble(
        request_id,
        deltas,
        finish_reason,
        usage if usage is not None else {},
        shape_refusals=(),
    )


_TOOL_DELTA_KEYS = frozenset({"index", "id", "name", "arguments_fragment"})


class _CallGroup:
    """Fragments accumulating for one tool-call index."""

    __slots__ = ("index", "ids", "names", "fragments", "defect")

    def __init__(self, index: int):
        self.index = index
        self.ids: list[str] = []
        self.names: list[str] = []
        self.fragments: list[str] = []
        self.defect: tuple[CallRefusalReason, str] | None = None

    def poison(self, reason: CallRefusalReason, detail: str) -> None:
        # First defect wins; the rest of the fragments still concatenate so the
        # refusal detail can be computed from the same stream.
        if self.defect is None:
            self.defect = (reason, detail)


def _assemble(
    request_id: str,
    deltas: Iterable[ProviderDeltaV2 | Mapping[str, Any]],
    finish_reason: str | None,
    usage: Mapping[str, Any] | None,
    *,
    shape_refusals: Iterable[RefusedCallV2],
    carried_decision: dict[str, Any] | None = None,
) -> ProviderTurnV2:
    if not isinstance(request_id, str):
        raise ProviderProtocolV2Error("request_id must be a string")
    if usage is not None and not isinstance(usage, Mapping):
        raise ProviderProtocolV2Error("usage must be a JSON object when present")
    if finish_reason is not None and not isinstance(finish_reason, str):
        raise ProviderProtocolV2Error("finish_reason must be a string when present")

    ordered = _normalize_deltas(deltas)
    kept, chunk_warnings = _dedupe(ordered)
    assembled_message = _assemble_text(kept)
    warnings = list(chunk_warnings)

    finish = finish_reason if finish_reason else None
    if finish is None:
        # Degraded: nothing executable is exposed, and no semantic refusals are
        # computed -- a stream truncated by a disconnect must not be mislabeled
        # as illegal calls. Shape refusals (recognition facts) still surface.
        #
        # ADR-0046: a degraded turn therefore never carries a decision either --
        # `carried_decision` is dropped to None by construction (it is not passed
        # through), so an incomplete turn cannot reach a proposal. ADR-0024 point
        # 3 requires a disconnected response to produce no executable surface at
        # all; the caller already saw the envelope (it rode in as the note on
        # refused_calls), so this is a visibility question, not a silent drop.
        del carried_decision
        shape_refusals = sorted(shape_refusals, key=lambda refusal: refusal.index)
        return ProviderTurnV2(
            request_id=request_id,
            deltas=kept,
            assembled_message=assembled_message,
            proposed_calls=[],
            refused_calls=list(shape_refusals),
            carried_decision=None,
            finish_reason=None,
            usage=dict(usage or {}),
            protocol_warnings=warnings + [WARNING_MISSING_FINISH],
            outcome=TurnOutcome.DEGRADED_INCOMPLETE,
        )

    if finish in TRUNCATION_FINISH_REASONS:
        # Known truncation (UPG9.1 / ADR-0066): the finish reason says the
        # output was cut off by a limit. Streamed argument JSON can be cut
        # into a seemingly-valid form, so NO call from this turn is
        # executable. The calls are not silently dropped: each assembled call
        # becomes an authoritative BATCH_TRUNCATED refusal in wire order,
        # beside any shape refusals. The known partial text stays on the turn
        # for presentation, and a truncated turn never carries a decision
        # envelope -- a completion proposed by a cut-off turn is not trusted.
        proposed, refused = _resolve_calls(kept)
        truncated_refusals = [
            RefusedCallV2(
                index=call.index,
                call_id=call.call_id,
                name=call.name,
                reason=CallRefusalReason.BATCH_TRUNCATED,
                detail=(
                    "turn ended in a known truncation (finish_reason="
                    f"{finish!r}); the streamed arguments may be incomplete"
                ),
            )
            for call in proposed
        ]
        merged_refusals = sorted(
            truncated_refusals + list(refused) + list(shape_refusals),
            key=lambda refusal: refusal.index,
        )
        del carried_decision
        return ProviderTurnV2(
            request_id=request_id,
            deltas=kept,
            assembled_message=assembled_message,
            proposed_calls=[],
            refused_calls=merged_refusals,
            carried_decision=None,
            finish_reason=finish,
            usage=dict(usage or {}),
            protocol_warnings=warnings + [WARNING_TRUNCATED_FINISH],
            outcome=TurnOutcome.TRUNCATED_OUTPUT,
        )

    proposed, refused = _resolve_calls(kept)
    refused.extend(shape_refusals)
    refused.sort(key=lambda refusal: refusal.index)  # stable: wire order within an index
    proposed, id_warnings = _dedupe_by_call_id(proposed)
    warnings.extend(id_warnings)
    if proposed and carried_decision is not None:
        # Unreachable by construction (the carrier is only ever computed for a
        # call-less turn), asserted rather than resolved: silently dropping one
        # of two authoritative actions is the exact failure this protocol
        # refuses to make.
        raise ProviderProtocolV2Error(
            "a v2 turn cannot carry both proposed calls and a decision envelope"
        )
    return ProviderTurnV2(
        request_id=request_id,
        deltas=kept,
        assembled_message=assembled_message,
        proposed_calls=proposed,
        refused_calls=refused,
        carried_decision=carried_decision,
        finish_reason=finish,
        usage=dict(usage or {}),
        protocol_warnings=warnings,
        outcome=TurnOutcome.ASSEMBLED,
    )


def _normalize_deltas(deltas: Iterable[ProviderDeltaV2 | Mapping[str, Any]]) -> list[ProviderDeltaV2]:
    """Validate the input and impose the deterministic sequence order."""
    if deltas is None:
        raise ProviderProtocolV2Error("deltas must be an iterable of ProviderDeltaV2")
    normalized: list[ProviderDeltaV2] = []
    for position, delta in enumerate(deltas):
        if isinstance(delta, ProviderDeltaV2):
            normalized.append(delta)
            continue
        if isinstance(delta, Mapping):
            try:
                normalized.append(ProviderDeltaV2.model_validate(dict(delta)))
            except ValidationError:
                raise ProviderProtocolV2Error(
                    f"delta at position {position} is not a valid ProviderDeltaV2 payload"
                ) from None
            continue
        raise ProviderProtocolV2Error(
            f"delta at position {position} is neither a ProviderDeltaV2 nor a mapping"
        )
    normalized.sort(key=lambda delta: delta.sequence)  # stable
    return normalized


def _canonical_payload(payload: Mapping[str, Any]) -> str:
    try:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except TypeError:
        return repr(payload)  # out-of-protocol payload values; deterministic enough to compare


def _dedupe(ordered: list[ProviderDeltaV2]) -> tuple[list[ProviderDeltaV2], list[str]]:
    """Drop exact chunk replays; refuse ambiguous streams.

    An exact repeat of (kind, sequence, payload) is a replayed chunk: dropped,
    warned. The same (kind, sequence) with different content has no
    deterministic reading: fatal, no winner is picked.
    """
    kept: list[ProviderDeltaV2] = []
    seen: set[tuple[ProviderDeltaKind, int, str]] = set()
    first_by_position: dict[tuple[ProviderDeltaKind, int], str] = {}
    duplicated_positions: set[tuple[ProviderDeltaKind, int]] = set()
    for delta in ordered:
        position = (delta.kind, delta.sequence)
        canonical = _canonical_payload(delta.payload)
        previous = first_by_position.get(position)
        if previous is not None and previous != canonical:
            raise ProviderProtocolV2Error(
                f"conflicting deltas at sequence {delta.sequence} for kind {delta.kind.value}: "
                "the same stream position cannot carry two different chunks"
            )
        key = (delta.kind, delta.sequence, canonical)
        if key in seen:
            duplicated_positions.add(position)
            continue
        seen.add(key)
        if previous is None:
            first_by_position[position] = canonical
        kept.append(delta)
    warnings = [
        f"{WARNING_DUPLICATE_CHUNK}(kind={kind.value},seq={sequence})"
        for kind, sequence in sorted(duplicated_positions, key=lambda item: (item[1], item[0].value))
    ]
    return kept, warnings


def _assemble_text(kept: list[ProviderDeltaV2]) -> str:
    parts: list[str] = []
    for delta in kept:
        if delta.kind is not ProviderDeltaKind.TEXT:
            continue
        payload = delta.payload
        if set(payload) != {"text"} or not isinstance(payload.get("text"), str):
            raise ProviderProtocolV2Error(
                f"TEXT delta at sequence {delta.sequence} must carry exactly one string 'text' field"
            )
        parts.append(payload["text"])
    return "".join(parts)


def _resolve_calls(kept: list[ProviderDeltaV2]) -> tuple[list[ProposedCallV2], list[RefusedCallV2]]:
    """Group TOOL_CALL deltas and apply the v0.1 tool-call shape per call."""
    groups: dict[int, _CallGroup] = {}
    for delta in kept:
        if delta.kind is not ProviderDeltaKind.TOOL_CALL:
            continue
        payload = delta.payload
        unknown = set(payload) - _TOOL_DELTA_KEYS
        if unknown:
            raise ProviderProtocolV2Error(
                f"TOOL_CALL delta at sequence {delta.sequence} carries unknown keys {sorted(unknown)}"
            )
        index = payload.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise ProviderProtocolV2Error(
                f"TOOL_CALL delta at sequence {delta.sequence} needs a non-negative integer 'index'"
            )
        group = groups.setdefault(index, _CallGroup(index))
        if "id" in payload:
            value = payload["id"]
            if isinstance(value, str) and value:
                group.ids.append(value)
            elif value is not None and value != "":
                group.poison(CallRefusalReason.UNKNOWN_SHAPE, "call id must be a string when present")
        if "name" in payload:
            value = payload["name"]
            if isinstance(value, str) and value:
                group.names.append(value)
            elif value is not None and value != "":
                group.poison(CallRefusalReason.NAME_INVALID, "tool name must be a string when present")
        if "arguments_fragment" in payload:
            value = payload["arguments_fragment"]
            if isinstance(value, str):
                group.fragments.append(value)
            elif value is not None:
                group.poison(CallRefusalReason.UNKNOWN_SHAPE, "arguments_fragment must be a string")

    proposed: list[ProposedCallV2] = []
    refused: list[RefusedCallV2] = []
    for index in sorted(groups):
        group = groups[index]
        if group.defect is not None:
            reason, detail = group.defect
            refused.append(_refusal(group, reason, detail))
            continue
        call_id = group.ids[0] if group.ids else None
        if len(set(group.ids)) > 1:
            refused.append(_refusal(group, CallRefusalReason.UNKNOWN_SHAPE, "fragments disagree about the call id"))
            continue
        if not group.names:
            refused.append(_refusal(group, CallRefusalReason.NAME_INVALID, "no tool name was streamed for this call"))
            continue
        if len(set(group.names)) > 1:
            refused.append(
                _refusal(group, CallRefusalReason.NAME_CONFLICT, "fragments disagree about the tool name")
            )
            continue
        name = group.names[0]
        raw_arguments = "".join(group.fragments)
        if not raw_arguments:
            refused.append(
                _refusal(group, CallRefusalReason.ARGUMENTS_NOT_JSON, "no arguments were streamed for this call")
            )
            continue
        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            refused.append(
                _refusal(
                    group,
                    CallRefusalReason.ARGUMENTS_NOT_JSON,
                    f"arguments do not parse as JSON ({exc}); raw prefix: {raw_arguments[:80]!r}",
                )
            )
            continue
        if not isinstance(parsed, dict):
            refused.append(
                _refusal(
                    group,
                    CallRefusalReason.ARGUMENTS_NOT_OBJECT,
                    f"arguments must be a JSON object, got {type(parsed).__name__}",
                )
            )
            continue
        proposed.append(ProposedCallV2(index=index, call_id=call_id, name=name, arguments=parsed))
    return proposed, refused


def _refusal(group: _CallGroup, reason: CallRefusalReason, detail: str) -> RefusedCallV2:
    return RefusedCallV2(
        index=group.index,
        call_id=group.ids[0] if group.ids else None,
        name=group.names[0] if group.names else None,
        reason=reason,
        detail=detail[:_DETAIL_CAP],
    )


def _dedupe_by_call_id(
    proposed: list[ProposedCallV2],
) -> tuple[list[ProposedCallV2], list[str]]:
    """One call id is one action: identical replays dedupe, conflicts are fatal."""
    by_id: dict[str, ProposedCallV2] = {}
    kept: list[ProposedCallV2] = []
    warnings: list[str] = []
    for call in proposed:  # ascending index: model-given order
        if call.call_id is None:
            kept.append(call)
            continue
        first = by_id.get(call.call_id)
        if first is None:
            by_id[call.call_id] = call
            kept.append(call)
            continue
        if first.name == call.name and first.arguments == call.arguments:
            warnings.append(f"{WARNING_DUPLICATE_TOOL_CALL}(id={call.call_id})")
            continue
        raise ProviderProtocolV2Error(
            f"two proposed calls share call id {call.call_id!r} with different content; "
            "the adapter refuses to pick a winner"
        )
    return kept, warnings


# ---- envelope recognition ---------------------------------------------------


def _envelope_message_text(content: Any) -> str | None:
    """The assistant's textual turn from the envelope, v1 idiom, or None."""
    if content is None:
        return None
    if isinstance(content, str):
        return content or None
    if isinstance(content, list):
        joined = "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
        return joined or None
    raise ProviderProtocolV2Error("message content must be text, a part list, or null")


def _recognize_envelope_tool_call(index: int, entry: Any) -> dict[str, Any] | RefusedCallV2:
    """Recognize one wire tool_calls entry, or refuse it with its wire index.

    Recognition only: the returned payload is exactly what the wire said, in
    the delta schema. Semantic validation happens once, in the assembly core.
    """
    if not isinstance(entry, Mapping):
        return RefusedCallV2(index=index, reason=CallRefusalReason.UNKNOWN_SHAPE, detail="tool_calls entry is not an object")
    unknown = set(entry) - {"id", "type", "function"}
    if unknown:
        return RefusedCallV2(
            index=index,
            call_id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail=f"tool_calls entry carries unknown keys {sorted(unknown)}",
        )
    call_type = entry.get("type")
    if call_type is not None and call_type != "function":
        return RefusedCallV2(
            index=index,
            call_id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail=f"unsupported tool call type {call_type!r}",
        )
    function = entry.get("function")
    if not isinstance(function, Mapping):
        return RefusedCallV2(
            index=index,
            call_id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail="tool_calls entry carries no function object",
        )
    unknown_function_keys = set(function) - {"name", "arguments"}
    if unknown_function_keys:
        return RefusedCallV2(
            index=index,
            call_id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail=f"function object carries unknown keys {sorted(unknown_function_keys)}",
        )
    name = function.get("name")
    if not isinstance(name, str):
        return RefusedCallV2(
            index=index,
            call_id=entry.get("id") if isinstance(entry.get("id"), str) else None,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail="function.name must be a string",
        )
    call_id = entry.get("id")
    if call_id is not None and not isinstance(call_id, str):
        return RefusedCallV2(index=index, reason=CallRefusalReason.UNKNOWN_SHAPE, detail="call id must be a string")
    arguments = function.get("arguments")
    if isinstance(arguments, str):
        fragment = arguments
    elif isinstance(arguments, Mapping):
        # Some providers deliver parsed arguments; round-trip them losslessly
        # through the fragment channel so there is one assembly path.
        fragment = json.dumps(dict(arguments), ensure_ascii=False)
    elif arguments is None:
        fragment = ""
    else:
        return RefusedCallV2(
            index=index,
            call_id=call_id,
            name=name,
            reason=CallRefusalReason.UNKNOWN_SHAPE,
            detail="function.arguments must be a JSON string or object",
        )
    payload: dict[str, Any] = {"index": index, "name": name}
    if call_id:
        payload["id"] = call_id
    if fragment:
        payload["arguments_fragment"] = fragment
    return payload
