"""R1.1 — the Execution Log: append-only, non-authoritative, tamper-evident.

Implements `04-RUNTIME-STATE-AND-EVENTS.md` §3 (taxonomy), §4 (ordering/identity) and the
R0.5 amendment §7 (the log's two obligations).

Three properties, each of which is a control:

1. **Non-authoritative** (R0 §6). No terminal state is derivable from the log. There is no
   event kind named `Verified`, `Passed`, `Completed` or `Succeeded` — and `RuntimeEventKind`
   is a closed enum, so adding one is a visible version bump rather than a quiet append.
2. **Append-only.** No mutation or deletion API exists. The `entries` tuple is read-only and
   each entry is frozen.
3. **Tamper-evident** (R0.5 §7.1). Every entry carries a chained digest over
   `(previous_digest, seq, payload_digest, authority_epoch)`. A broken chain is detectable
   without trusting the writer.

**What tamper-evidence is not.** A valid chain proves *"this sequence was written by one
process in one order"*. It never proves *"what it says is true"*. That distinction is why the
log can be tamper-evident and still non-authoritative — and it is why the corruption control
(`test_log_corruption.py`) asserts something specific: **corrupting the log must not change
Core's verdict**, but it *must* be detectable.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Iterator

from ..abi import ABIEnvelope, FinishVerdict, MessageClass, RuntimeEventKind


class Actor(str, Enum):
    """Who originated an entry (`04-…` §3). Closed."""

    RUNTIME = "runtime"
    SCHEDULER = "scheduler"
    MODEL = "model"
    TOOL = "tool"
    HUMAN = "human"
    CORE = "core"


class LogIntegrityError(Exception):
    """Raised on a broken chain, a sequence gap, or a mutated entry.

    Deliberately loud. `04-…` §7.1: a corrupt log must fail rather than feed a plausible
    frontier, because a plausible-but-wrong frontier is indistinguishable from a correct one
    to everything downstream.
    """

    def __init__(self, reason: str, seq: int | None = None) -> None:
        self.reason = reason
        self.seq = seq
        super().__init__(f"{reason}" + (f" at seq={seq}" if seq is not None else ""))


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class CoreQuote:
    """A Core-sourced value stored **as a quote with its revision**, never as a bare value.

    `04-…` §7.2 / pattern P29. The `authority_epoch` is part of the quote because a quote
    without the revision it was made under cannot be distinguished from a stale one.
    """

    value: str
    authority_epoch: int
    core_build: str
    content_digest: str

    @classmethod
    def of(cls, value: str, *, authority_epoch: int, core_build: str) -> "CoreQuote":
        return cls(
            value=value,
            authority_epoch=authority_epoch,
            core_build=core_build,
            content_digest=_digest(value),
        )


@dataclass(frozen=True)
class TerminationFact:
    """OV02 infrastructure facts, never a task/Core verdict.

    model_reply_available refers to a completed ModelTurnResult from this failed
    next_turn call. Previously emitted partial presentation text is a separate
    historical observation and is neither erased nor fabricated here.
    """

    reason: str = "MODEL_REQUEST_FAILED_OR_UNKNOWN"
    state: str = "UNKNOWN"
    failure_kind: str | None = None
    status_code: int | None = None
    model_reply_available: bool = False

    def __post_init__(self):
        if (self.reason != "MODEL_REQUEST_FAILED_OR_UNKNOWN" or self.state != "UNKNOWN"
                or self.model_reply_available is not False
                or (self.failure_kind is not None and (type(self.failure_kind) is not str
                    or not self.failure_kind or len(self.failure_kind) > 128))
                or (self.status_code is not None and (type(self.status_code) is not int
                    or not 100 <= self.status_code <= 599))):
            raise ValueError("INVALID_TERMINATION_FACT")

    def to_payload(self):
        return dict(reason=self.reason, state=self.state, failure_kind=self.failure_kind,
            status_code=self.status_code, model_reply_available=self.model_reply_available)

    @classmethod
    def from_payload(cls, payload):
        if type(payload) is not dict:
            raise ValueError("INVALID_TERMINATION_FACT")
        return cls(**payload)


@dataclass(frozen=True)
class CoreSettlementFact:
    """A typed quote of one settlement and its actual observation/usage sources.

    The enclosing attempt/log supplies run identity. Core locators are internal
    source material; they are not renderer paths or file-action capabilities.
    """

    origin: str
    invocation_id: str
    tool_id: str
    core_action: str
    effect_class: str
    observation_outcome: str | None
    observation_known: bool
    affected_paths: tuple[str, ...] = ()
    core_settlement_state: str | None = None
    core_outcome: str | None = None
    core_epoch: int | None = None
    core_invocation_id: str | None = None
    core_locators: tuple[str, ...] = ()
    usage_outcome_certainty: str | None = None
    usage_reservation_id: str | None = None
    refusal_code: str | None = None

    def __post_init__(self):
        required = (self.invocation_id, self.tool_id, self.core_action, self.effect_class)
        optional = (self.observation_outcome, self.core_settlement_state, self.core_outcome,
                    self.core_invocation_id, self.usage_reservation_id, self.refusal_code)
        if (self.origin not in {"TASK_EXECUTION", "INSPECTOR", "HOST_VERIFICATION", "UNKNOWN"}
                or any(type(value) is not str or not value or len(value) > 4096 for value in required)
                or any(value is not None and (type(value) is not str or len(value) > 4096)
                       for value in optional)
                or type(self.observation_known) is not bool
                or self.usage_outcome_certainty not in {None, "known", "unknown"}
                or (self.core_epoch is not None and (type(self.core_epoch) is not int or self.core_epoch < 0))
                or any(type(values) is not tuple or len(values) > 2048
                    or any(type(value) is not str or not value or len(value) > 32768 for value in values)
                    for values in (self.affected_paths, self.core_locators))):
            raise ValueError("INVALID_CORE_SETTLEMENT_FACT")

    def to_payload(self):
        return dict(origin=self.origin, invocation_id=self.invocation_id, tool_id=self.tool_id,
            core_action=self.core_action, effect_class=self.effect_class,
            observation_outcome=self.observation_outcome, observation_known=self.observation_known,
            affected_paths=list(self.affected_paths), core_settlement_state=self.core_settlement_state,
            core_outcome=self.core_outcome, core_epoch=self.core_epoch,
            core_invocation_id=self.core_invocation_id, core_locators=list(self.core_locators),
            usage_outcome_certainty=self.usage_outcome_certainty,
            usage_reservation_id=self.usage_reservation_id, refusal_code=self.refusal_code)

    @classmethod
    def from_payload(cls, payload):
        if (type(payload) is not dict or type(payload.get("affected_paths")) is not list
                or type(payload.get("core_locators")) is not list):
            raise ValueError("INVALID_CORE_SETTLEMENT_FACT")
        return cls(**dict(payload, affected_paths=tuple(payload["affected_paths"]),
                          core_locators=tuple(payload["core_locators"])))


@dataclass(frozen=True)
class AttemptRef:
    """A typed reference to one action attempt, carried **on the entry that recorded it**.

    **Why this exists rather than a parser.** R5 needs to answer, after a process death, "which
    attempts reached STARTED and never settled?" and "what was that attempt's effect class?" The
    answers were already in the entries — as English, inside `detail` strings like
    `STARTED run:att-1 tool=journal-append effect_class=NON_IDEMPOTENT_COMMAND binding=abc123`.
    §18 forbids manufacturing a durable recovery signal from prose, and it is right to: a recovery
    branch that parses a log sentence is a recovery branch that breaks the day somebody edits the
    sentence, and it breaks *silently*, on the one code path where being wrong costs an effect.

    So the identity travels as fields. It is part of `payload_for_digest`, which means the chain
    covers it: §14's "verify attempt identity on restart" becomes a property of the same digest that
    already catches an edited entry, rather than a second check nobody remembers to write.

    The values are `str` rather than the enums they mirror, for one reason: `log.py` is the Log
    primitive and does not import the effect vocabulary. The mirror lives in `effect_class.py` and
    the *reader* (`durability.attempt_records`) is where a value is turned back into a typed class —
    a boundary that keeps the primitive free of the taxonomy it records.
    """

    attempt_id: str
    invocation_id: str
    tool_id: str
    effect_class: str
    args_digest: str
    #: The lifecycle point this entry recorded: `STARTED`, `SETTLED_KNOWN`, `SETTLED_UNKNOWN`,
    #: `DENIED`, `REFUSED`. One word from the lifecycle vocabulary — never a verdict.
    phase: str
    #: The attempt's ordinal within the run. Carried as a **number** rather than recovered from the
    #: id's spelling, so §60's "derive the next sequence from durable attempts" does not depend on
    #: the id format staying `run:att-N` forever.
    attempt_number: int = 0
    #: **R9 C2-R2A (settlement durability).** The digest of the result payload the attempt
    #: produced, and the adapter's own effect receipt — recorded on the SETTLED entry so a
    #: process that dies after the effect but before Core acknowledged the settlement still
    #: possesses, durably, everything a re-issued settlement needs. Both are additive and
    #: optional: a historical row without them reads back as empty strings, and only the
    #: SETTLED entries carry them.
    payload_digest: str = ""
    effect_receipt: str = ""
    #: OV02 additive source quote. Omitted from historical payloads when absent;
    #: this preserves every pre-OV02 payload/chain digest and the existing schema.
    core_settlement: CoreSettlementFact | None = None

    def __post_init__(self):
        fact = self.core_settlement
        if fact is not None and (not isinstance(fact, CoreSettlementFact)
                or fact.invocation_id != self.invocation_id or fact.tool_id != self.tool_id
                or fact.effect_class != self.effect_class
                or fact.core_invocation_id not in (None, self.invocation_id)):
            raise ValueError("CORE_SETTLEMENT_SOURCE_BINDING_MISMATCH")

    def to_payload(self) -> dict[str, object]:
        result = {
            "attempt_id": self.attempt_id,
            "invocation_id": self.invocation_id,
            "tool_id": self.tool_id,
            "effect_class": self.effect_class,
            "args_digest": self.args_digest,
            "phase": self.phase,
            "attempt_number": self.attempt_number,
            "payload_digest": self.payload_digest,
            "effect_receipt": self.effect_receipt,
        }
        if self.core_settlement is not None:
            result["core_settlement"] = self.core_settlement.to_payload()
        return result

    @classmethod
    def from_payload(cls, payload: dict[str, object]) -> "AttemptRef":
        return cls(
            attempt_id=str(payload["attempt_id"]),
            invocation_id=str(payload["invocation_id"]),
            tool_id=str(payload["tool_id"]),
            effect_class=str(payload["effect_class"]),
            args_digest=str(payload["args_digest"]),
            phase=str(payload["phase"]),
            attempt_number=int(payload.get("attempt_number", 0)),  # type: ignore[arg-type]
            payload_digest=str(payload.get("payload_digest", "")),
            effect_receipt=str(payload.get("effect_receipt", "")),
            core_settlement=(CoreSettlementFact.from_payload(payload["core_settlement"])
                if "core_settlement" in payload else None),
        )


def core_settlement_ref(dispatch, *, invocation_id, core_action, answer, usage,
                        origin, epoch):
    """Copy actual typed boundary values without changing attempt lifecycle state."""
    from ..abi import ABIRefusal
    attempt = dispatch.attempt
    observation = dispatch.observation
    refused = isinstance(answer, ABIRefusal)
    fact = CoreSettlementFact(origin=origin, invocation_id=invocation_id,
        tool_id=attempt.proposal.tool_id, core_action=core_action,
        effect_class=attempt.effect_class.value,
        observation_outcome=observation.verdict.value if observation is not None else None,
        observation_known=dispatch.known,
        affected_paths=tuple(observation.affected_paths) if observation is not None else (),
        core_settlement_state=None if refused or answer is None else answer.settlement_state,
        core_outcome=None if refused or answer is None else answer.outcome,
        core_epoch=None if refused or answer is None else answer.decided_under_authority_epoch,
        core_invocation_id=None if refused or answer is None else answer.invocation_id,
        core_locators=() if refused or answer is None else tuple(answer.locators),
        usage_outcome_certainty=usage.outcome_certainty if usage is not None else None,
        usage_reservation_id=usage.reservation_id if usage is not None else None,
        refusal_code=answer.reason.value if refused else None)
    return AttemptRef(attempt_id=attempt.attempt_id, invocation_id=invocation_id,
        tool_id=attempt.proposal.tool_id, effect_class=attempt.effect_class.value,
        args_digest=attempt.proposal.args_digest, phase=attempt.state.value,
        attempt_number=attempt.attempt_number,
        payload_digest=observation.payload_digest if observation is not None else "",
        effect_receipt=observation.effect_receipt if observation is not None else "",
        core_settlement=fact)


def model_termination_facts(log):
    """Read known typed failure events, never infer causes from prose or model text."""
    result = []
    for linked in getattr(log, "committed_entries", log.entries):
        try:
            payload = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if type(payload) is dict and payload.get("event") == "MODEL_V2_FAILED":
            if "termination" in payload:
                try:
                    fact = TerminationFact.from_payload(payload["termination"])
                except (TypeError, ValueError):
                    raise LogIntegrityError("invalid typed termination fact", seq=linked.entry.seq) from None
            elif payload.get("reason") == "MODEL_REQUEST_FAILED_OR_UNKNOWN":
                # Historical generic cause remains unknown; no post-hoc provider
                # diagnosis and no mutation of the original entry are permitted.
                fact = TerminationFact()
            else:
                continue
            result.append((linked.entry.seq, fact))
    return tuple(result)


@dataclass(frozen=True)
class LogEntry:
    """One append-only entry. Frozen, and every field is required.

    Note what is absent: no field can hold a verdict, a completion, or an admitted-evidence
    claim. `core_quote` holds Core's own words *as a quote*, which is exactly the point — the
    Runtime records what Core said, under the revision it said it.
    """

    seq: int
    wall_time: float
    actor: Actor
    kind: RuntimeEventKind
    authority_epoch: int
    detail: str = ""
    #: Core's own words, quoted. Never a Runtime conclusion.
    core_quote: CoreQuote | None = None
    #: Reference to a Core-side event id. Referenced, never minted.
    core_event_id: str | None = None
    #: R5 — the typed attempt this entry recorded, when it recorded one (§15/§16). `None` for entries
    #: that are not about an attempt, which is most of them.
    attempt: AttemptRef | None = None

    def __post_init__(self):
        fact = self.attempt.core_settlement if self.attempt is not None else None
        if fact is not None and fact.core_epoch is not None and fact.core_epoch != self.authority_epoch:
            raise LogIntegrityError("typed Core settlement epoch mismatch", seq=self.seq)

    def payload_for_digest(self) -> str:
        """The canonical bytes the chain hashes. Deterministic, sorted, no floats-by-repr."""
        return json.dumps(
            {
                "seq": self.seq,
                "actor": self.actor.value,
                "kind": self.kind.value,
                "authority_epoch": self.authority_epoch,
                "detail": self.detail,
                "core_event_id": self.core_event_id,
                "core_quote": (
                    None
                    if self.core_quote is None
                    else {
                        "value": self.core_quote.value,
                        "authority_epoch": self.core_quote.authority_epoch,
                        "core_build": self.core_quote.core_build,
                        "content_digest": self.core_quote.content_digest,
                    }
                ),
                "attempt": None if self.attempt is None else self.attempt.to_payload(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    @property
    def payload_digest(self) -> str:
        return _digest(self.payload_for_digest())


@dataclass(frozen=True)
class ChainedEntry:
    """A `LogEntry` plus its chain bindings."""

    entry: LogEntry
    previous_digest: str
    chain_digest: str

    @staticmethod
    def compute_chain_digest(previous_digest: str, entry: LogEntry) -> str:
        """`04-…` §7.1: hash `(previous_digest, seq, payload_digest, authority_epoch)`."""
        return _digest(
            f"{previous_digest}|{entry.seq}|{entry.payload_digest}|{entry.authority_epoch}"
        )


#: The digest of "no previous entry". A well-known constant so the genesis link is checkable.
GENESIS_DIGEST = "0" * 32


class ExecutionLog:
    """The append-only run log. Grows by `append` only; there is no `update`, no `delete`.

    Deliberately *not* a database, *not* a state machine, and *not* queryable for a conclusion.
    It answers "what did we try?" (`04-…` §6) and refuses to answer anything else.
    """

    def __init__(self, *, run_id: str, start_wall_time: float) -> None:
        self.run_id = run_id
        self._entries: list[ChainedEntry] = []
        self._start = start_wall_time
        self._closed = False

    # -- append -------------------------------------------------------------------------

    def append(
        self,
        *,
        actor: Actor,
        kind: RuntimeEventKind,
        authority_epoch: int,
        wall_time: float,
        detail: str = "",
        core_quote: CoreQuote | None = None,
        core_event_id: str | None = None,
        attempt: AttemptRef | None = None,
    ) -> ChainedEntry:
        if self._closed:
            raise LogIntegrityError("the log is closed; no further appends", seq=self.next_seq)
        entry = LogEntry(
            seq=self.next_seq,
            wall_time=wall_time,
            actor=actor,
            kind=kind,
            authority_epoch=authority_epoch,
            detail=detail,
            core_quote=core_quote,
            core_event_id=core_event_id,
            attempt=attempt,
        )
        previous = self._entries[-1].chain_digest if self._entries else GENESIS_DIGEST
        chained = ChainedEntry(
            entry=entry,
            previous_digest=previous,
            chain_digest=ChainedEntry.compute_chain_digest(previous, entry),
        )
        self._entries.append(chained)
        return chained

    def append_envelope(self, env: ABIEnvelope, *, actor: Actor, wall_time: float) -> ChainedEntry:
        """Record an ABI envelope as a `FACT`-class observation of the boundary itself.

        `12-ZR-ABI.md` §6 (observable): every envelope is a `FACT`-class event on the
        non-authoritative log. The envelope's `authority_epoch` is copied into the entry so the
        log alone can reconstruct which authority epoch each message was composed under
        (`ABI-NC8`).
        """
        kind = {
            MessageClass.PROPOSAL: RuntimeEventKind.FINISH_PROPOSED,
            MessageClass.REQUEST: RuntimeEventKind.ACTION_PROPOSED,
            MessageClass.QUERY: RuntimeEventKind.SCHEDULER_CHOICE,
        }.get(env.message_class, RuntimeEventKind.MODEL_TURN)
        return self.append(
            actor=actor,
            kind=kind,
            authority_epoch=env.authority_epoch,
            wall_time=wall_time,
            detail=f"{env.message_class.value} {env.message_id}",
        )

    def close(self) -> None:
        """Seal the log. Sealing is not completion — it records that appends stopped."""
        self._closed = True

    # -- read ---------------------------------------------------------------------------

    @property
    def next_seq(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> tuple[ChainedEntry, ...]:
        return tuple(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[ChainedEntry]:
        return iter(self._entries)

    def verify_chain(self) -> None:
        """Walk the chain and raise on the first break.

        Checks three things, each independently:
          - `previous_digest` links correctly to the prior `chain_digest`;
          - `seq` is gapless and monotonic (a gap is a lost write, not a skip — §4);
          - `chain_digest` recomputes from the current payload (catches an edited entry).
        """
        previous = GENESIS_DIGEST
        for i, chained in enumerate(self._entries):
            e = chained.entry
            if e.seq != i:
                raise LogIntegrityError(
                    f"sequence gap or reorder: expected seq={i}, found {e.seq}", seq=e.seq
                )
            if chained.previous_digest != previous:
                raise LogIntegrityError(
                    f"broken chain: previous_digest={chained.previous_digest[:8]} != "
                    f"prior chain_digest={previous[:8]}",
                    seq=e.seq,
                )
            recomputed = ChainedEntry.compute_chain_digest(previous, e)
            if recomputed != chained.chain_digest:
                raise LogIntegrityError(
                    f"entry mutated: chain_digest does not recompute "
                    f"({chained.chain_digest[:8]} != {recomputed[:8]})",
                    seq=e.seq,
                )
            previous = chained.chain_digest

    # -- the deliberate absences --------------------------------------------------------

    def completion_claim(self) -> None:
        """There is no completion in this log, and asking for one is a programming error.

        This method exists as an **executable absence**. `04-…` §6: "no terminal state is
        derivable from the log". Rather than rely on reviewers noticing a missing method, the
        API provides one that raises — so a caller who reaches for the log to answer "are we
        done?" gets a named refusal rather than an accidental `None`.
        """
        raise LogIntegrityError(
            "the Execution Log cannot answer completion. Completion is Core's: it is set by "
            "state.finish() after phase==VERIFYING and verification_status==PASS. The Runtime "
            "may only propose_finish and quote Core's decision (04-RUNTIME-STATE-AND-EVENTS 6)."
        )

    def kinds_present(self) -> frozenset[RuntimeEventKind]:
        return frozenset(c.entry.kind for c in self._entries)


def recompute_metrics(log: ExecutionLog) -> dict[str, int]:
    """`Metrics(log)` — a pure function of the log, with no store of its own.

    `04-…` §8: deleting a metrics store and recomputing from the log must give identical
    numbers. This function is the definition; `OB-NC1` is the control.

    Note the counts are all *facts about the run*, never scores about the task. There is no
    `progress`, no `completion_percentage` — those would be a second verdict.
    """
    counts: dict[str, int] = {}
    for chained in log:
        key = chained.entry.kind.value.lower()
        counts[key] = counts.get(key, 0) + 1
    counts["total"] = len(log)
    return counts


def duplicate_work(log: ExecutionLog) -> int:
    """Count repeated `(kind, detail)` pairs — the *only* progress-adjacent metric that survives.

    `R1-IMPLEMENTATION-ROADMAP-DRAFT.md` R3 amendment: `duplicate_work` counts repeated
    work, which is a fact about the log, not a score about the task. It is how **churn** is
    detected without a deficit counter.
    """
    seen: set[tuple[str, str]] = set()
    dupes = 0
    for chained in log:
        key = (chained.entry.kind.value, chained.entry.detail)
        if key in seen:
            dupes += 1
        else:
            seen.add(key)
    return dupes


class MetricOrigin(str, Enum):
    """Three-valued origin (D10 R0.5). `VACUOUS` is not `0` and not `NO_DATA`."""

    MEASURED = "MEASURED"
    VACUOUS = "VACUOUS"
    NO_DATA = "NO_DATA"


@dataclass(frozen=True)
class Metric:
    """A measurement with its origin and its `n` (I17/I18, Core invariant).

    A ratio over an empty denominator is `VACUOUS`, carrying `n=0`. It is never rendered as
    `1.0` or `0` — that would be a number the system did not measure.
    """

    name: str
    value: float | None
    origin: MetricOrigin
    n: int
    definition: str

    @classmethod
    def ratio(cls, name: str, *, numerator: int, denominator: int, definition: str) -> "Metric":
        if denominator == 0:
            return cls(name=name, value=None, origin=MetricOrigin.VACUOUS, n=0, definition=definition)
        return cls(
            name=name,
            value=numerator / denominator,
            origin=MetricOrigin.MEASURED,
            n=denominator,
            definition=definition,
        )

    def render(self) -> str:
        if self.origin is MetricOrigin.VACUOUS:
            return f"{self.name}=VACUOUS(n=0)"
        if self.origin is MetricOrigin.NO_DATA:
            return f"{self.name}=NO_DATA"
        return f"{self.name}={self.value:.4f}(n={self.n})"


# ======================================================================================
# R3 §41 — the proof-state metrics. Still `f(log)`, still counts, never scores.
# ======================================================================================
#
# The owner's §41 names eight facts worth measuring about R3's feedback path, and forbids
# "verification score / confidence percentage / completion probability". Both halves are honoured
# here in the only way that can be checked: **every metric is a count over log entries**, and the
# vocabulary is inspected for score-shaped words by
# `tests/contract/test_r3_proof_state_metrics.py::test_no_r3_metric_is_a_score`.
#
# Two facts needed new log surface to be measurable at all, and both are recorded as new
# *kinds* rather than as a side store, because §9 of `10-OBSERVABILITY-AND-METRICS.md` is
# absolute: `Metrics = f(log)`. A counter incremented in the loop would be stored state wearing a
# metric's name, and `OB-NC1` (recompute and compare) could not be run against it.

PROOF_STATE_METRIC_NAMES: tuple[str, ...] = (
    "proof_state_reads",
    "frontier_reclassifications",
    "verification_actions",
    "repair_cycles",
    "finish_proposals",
    "core_refusals",
    "authority_refreshes",
    "churn_events",
)

#: What each metric counts. The definitions are part of the metric: a number whose definition is
#: unstated is a number nobody can argue with.
PROOF_STATE_METRIC_DEFINITIONS: dict[str, str] = {
    "proof_state_reads": (
        "times the Runtime re-derived the Frontier from Core's proof-state projection"
    ),
    "frontier_reclassifications": (
        "proof-state reads whose Core-origin signature differs from the previous read's"
    ),
    "verification_actions": (
        "actions whose declared purpose is verification. NO_DATA: no verification-purpose axis "
        "exists in the Runtime, and R3 does not add one — §16/§17 keep purpose separate from "
        "effect class and permission class, and §37 routes a verification action through the same "
        "Broker as any other. Without such an axis the instrument does not exist."
    ),
    "repair_cycles": "REPAIR steps the Scheduler chose",
    "finish_proposals": "finish proposals the Runtime sent to Core",
    "core_refusals": "Core answers to a finish proposal whose verdict is not ACCEPTED",
    "authority_refreshes": (
        "log entries composed under an authority_epoch different from the entry before them"
    ),
    "churn_events": (
        "repeated (kind, detail) entries — the existing `duplicate_work` measurement, named here "
        "rather than re-measured (§20: churn reaches the mechanism that already exists)"
    ),
}


def proof_state_detail(
    *, turn: int, epoch: int, kinds: Iterable[str], unavailable: Iterable[str]
) -> str:
    """The canonical detail a `PROOF_STATE_READ` entry carries.

    Canonical because a metric has to read it back (`f(log)` means the log is the source). It
    records what Core said *in the Runtime's own words*: the Core-origin term kinds present, and
    which projections Core could not answer.

    It carries no verdict. A kind name is not a pass or a failure, and `unavailable` is not
    `failed` — which is why the two are separate fields rather than one status column.
    """
    return (
        f"proof_state turn={turn} epoch={epoch} "
        f"kinds={','.join(sorted(kinds)) or '-'} "
        f"unavailable={','.join(sorted(unavailable)) or '-'}"
    )


def proof_state_signature(detail: str) -> str:
    """Recover the `kinds`/`unavailable` signature from a `PROOF_STATE_READ` detail."""
    fields: dict[str, str] = {}
    for token in detail.split():
        key, sep, value = token.partition("=")
        if sep and key in ("kinds", "unavailable"):
            fields[key] = value
    return f"kinds={fields.get('kinds', '-')} unavailable={fields.get('unavailable', '-')}"


def _step_from_choice(detail: str) -> str | None:
    """The step a `SCHEDULER_CHOICE` entry names, or `None` when the entry is not canonical.

    Canonical means "written by the loop in the form `step=<KIND> because …`". An entry written
    by anything else is not counted rather than guessed at, because a metric that guesses is a
    metric that can be wrong silently.
    """
    head = detail.split(" ", 1)[0]
    return head.removeprefix("step=") if head.startswith("step=") else None


def proof_state_metrics(log: ExecutionLog) -> dict[str, Metric]:
    """R3 §41 — the eight feedback-path facts. A pure function of the log; OB-NC1 applies.

    **Why an empty log is `VACUOUS` and not `0`.** Every count here is taken over the entries of
    one log. With no entries the measurement's precondition was never met, and publishing `0`
    would claim "the Runtime never read Core's proof state" about a run that left no evidence
    either way (§8 / Core's `VACUOUS_PASS`).

    **Why `verification_actions` is `NO_DATA` rather than absent.** §41 names it, so it is
    reported — and it is reported as the one thing it truthfully is: a measurement nobody has the
    instrument for. `0` would be false (B3 verifies repeatedly); omitting it would hide the gap.
    """
    entries = tuple(chained.entry for chained in log)
    n = len(entries)

    if n == 0:
        return {
            name: Metric(
                name=name,
                value=None,
                origin=(
                    MetricOrigin.NO_DATA
                    if name == "verification_actions"
                    else MetricOrigin.VACUOUS
                ),
                n=0,
                definition=PROOF_STATE_METRIC_DEFINITIONS[name],
            )
            for name in PROOF_STATE_METRIC_NAMES
        }

    reads = 0
    reclassifications = 0
    repair_cycles = 0
    finish_proposals = 0
    core_refusals = 0
    authority_refreshes = 0
    previous_signature: str | None = None
    previous_epoch: int | None = None

    for entry in entries:
        if entry.kind is RuntimeEventKind.PROOF_STATE_READ:
            reads += 1
            signature = proof_state_signature(entry.detail)
            if previous_signature is not None and signature != previous_signature:
                reclassifications += 1
            previous_signature = signature
        elif entry.kind is RuntimeEventKind.SCHEDULER_CHOICE:
            if _step_from_choice(entry.detail) == "REPAIR":
                repair_cycles += 1
        elif entry.kind is RuntimeEventKind.FINISH_PROPOSED:
            finish_proposals += 1
        elif entry.kind is RuntimeEventKind.CORE_FINISH_DECISION:
            verdict = entry.core_quote.value if entry.core_quote is not None else None
            if verdict is not None and verdict != FinishVerdict.ACCEPTED.value:
                core_refusals += 1

        if previous_epoch is not None and entry.authority_epoch != previous_epoch:
            authority_refreshes += 1
        previous_epoch = entry.authority_epoch

    counts = {
        "proof_state_reads": reads,
        "frontier_reclassifications": reclassifications,
        "repair_cycles": repair_cycles,
        "finish_proposals": finish_proposals,
        "core_refusals": core_refusals,
        "authority_refreshes": authority_refreshes,
        "churn_events": duplicate_work(log),
    }
    return {
        name: (
            Metric(
                name=name,
                value=None,
                origin=MetricOrigin.NO_DATA,
                n=0,
                definition=PROOF_STATE_METRIC_DEFINITIONS[name],
            )
            if name == "verification_actions"
            else Metric(
                name=name,
                value=float(counts[name]),
                origin=MetricOrigin.MEASURED,
                n=n,
                definition=PROOF_STATE_METRIC_DEFINITIONS[name],
            )
        )
        for name in PROOF_STATE_METRIC_NAMES
    }
