"""Message admission: one idempotency decision per write request (WP-06a).

The gap this closes
-------------------
Every write into the Core used to be "call the function and hope". Nothing tied a
retry to the request it was retrying, so a client that resent after a timeout could
start a second run for one intention -- and the run record would look like two
intentions, because nothing recorded that they were the same one.

The source contract (v2 interface, section 4.4) states the rule this module
implements:

    All write requests carry a ``client_message_id`` or an ``idempotency_key``.
    The same key with the same content returns the ORIGINAL receipt.
    The same key with different content is an ``IDEMPOTENCY_CONFLICT`` and produces
    no new event.

One generalisation, and why it is the honest one
------------------------------------------------
"Same key, different content" is checked against ``(content_hash, kind)``, not
content alone. A key identifies a REQUEST, and a request is what it asks for plus
what it says: the same text sent once as steering and once as an answer is two
requests, and treating it as a replay would let a resume be laundered into an answer
by reusing its key. That single rule is what makes answer/resume/steer exclusivity a
property of the admission record rather than a check somebody has to remember.

What is persisted, and what is not
----------------------------------
The content itself is never stored -- only its SHA-256. The messages table in the
source design carries a content hash for exactly this reason, and a conflicted
request may target anything, so the conflict record must not become the first place
its text is written down.

Pure logic
----------
No store, no IO, no clock of its own (the clock is injectable). WP-06c wires this
into the Core; WP-03a's ``MESSAGE_ADMITTED`` payload is what a caller emits from the
decision, and this module builds that payload by construction so the two cannot drift
apart quietly.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from pydantic import ConfigDict, StrictInt, StrictStr

from .contracts import StrictModel
from .events import MessageAdmittedPayload

ADMISSION_SCHEMA_VERSION = "v1"


class MessageKind(str, Enum):
    """The write-request kinds admission discriminates.

    Derived from the source contract rather than invented: its exclusivity rule names
    ``answer`` against ``resume`` and ``steer``, and the remaining case is the plain
    user message. A fifth kind is a SCHEMA change -- it must be added here with the
    schema version, because a kind this module cannot name is a kind it cannot keep
    exclusive.
    """

    USER_MESSAGE = "user_message"
    ANSWER = "answer"
    STEER = "steer"
    RESUME = "resume"


class AdmissionStatus(str, Enum):
    """How a call was decided. NOT a field of the receipt -- see the docstring below."""

    ADMITTED = "ADMITTED"
    REPLAYED = "REPLAYED"


class AdmissionError(RuntimeError):
    """Base for refusal. Carries the versioned code the caller reports."""

    code = "ADMISSION_ERROR"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class IdempotencyConflict(AdmissionError):
    """One key, two different requests, no new event."""

    code = "IDEMPOTENCY_CONFLICT"


class InvalidRequest(AdmissionError):
    """A write request without a usable identity is not a request."""

    code = "INVALID_REQUEST"


class MessageReceipt(StrictModel):
    """The durable proof that a request was admitted.

    The source contract requires every mutating API to return a persisted receipt,
    because "the function did not raise" is not evidence of anything. Versioned so a
    reader can tell which shape it is holding.

    Deliberately absent: any field that changes between the first call and a replay.
    The replay must return the ORIGINAL receipt field for field, so "was this a
    replay?" cannot live here -- it lives in the admission record, which is where the
    question is actually being asked.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: StrictStr = ADMISSION_SCHEMA_VERSION
    receipt_id: StrictStr
    message_id: StrictStr
    session_id: StrictStr
    client_message_id: StrictStr
    kind: MessageKind
    content_hash: StrictStr
    admitted_at: StrictStr


class AdmissionRecord(StrictModel):
    """One decision about one key: the receipt, plus how THIS call was decided."""

    model_config = ConfigDict(extra="forbid")

    sequence: StrictInt
    session_id: StrictStr
    client_message_id: StrictStr
    kind: MessageKind
    decision: AdmissionStatus
    receipt: MessageReceipt
    decided_at: StrictStr


class ConflictRecord(StrictModel):
    """One refused request. The content is represented by its hash, never stored."""

    model_config = ConfigDict(extra="forbid")

    session_id: StrictStr
    client_message_id: StrictStr
    requested_kind: MessageKind
    requested_content_hash: StrictStr
    admitted_kind: MessageKind
    admitted_content_hash: StrictStr
    detected_at: StrictStr


def content_hash(content: str) -> str:
    """SHA-256 of the content. Domain-separated so it cannot be confused with any
    other digest this product computes over user-supplied text."""
    return hashlib.sha256(b"veritas.message-content.v1\x00" + str(content).encode("utf-8")).hexdigest()


def _key(session_id: str, client_message_id: str) -> tuple[str, str]:
    return (str(session_id), str(client_message_id))


class AdmissionLog:
    """The idempotency table. In-memory in this package; WP-06c persists it.

    One record per (session, key). A repeat returns the stored receipt; a different
    request under the same key refuses with a conflict and leaves the table exactly as
    it was -- which is the "no new event" half of the contract, expressed as state
    rather than as a promise about what a caller will do next.
    """

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        # A WALL clock by default, because `admitted_at` is a timestamp a human reads
        # back. `lease.py` uses monotonic for TTL arithmetic, where only differences
        # matter and a wall-clock jump would be a bug; here the opposite is true.
        # Injectable so a test can pin the value, not so the product can be time-free.
        self._clock = clock or time.time
        self._records: list[AdmissionRecord] = []
        self._by_key: dict[tuple[str, str], AdmissionRecord] = {}
        self._conflicts: list[ConflictRecord] = []

    # -- reads -----------------------------------------------------------------

    def records(self) -> list[AdmissionRecord]:
        """Every decision, oldest first. A replay appears as its own record."""
        return list(self._records)

    def admissions(self) -> list[MessageReceipt]:
        """Every DISTINCT admission, oldest first. A replay adds nothing here."""
        return [record.receipt for record in self._records if record.decision is AdmissionStatus.ADMITTED]

    def conflicts(self) -> list[ConflictRecord]:
        return list(self._conflicts)

    def kind_for(self, session_id: str, client_message_id: str) -> MessageKind | None:
        """What this key was admitted AS, or None if it was never admitted.

        The exclusivity question -- "is this request an answer, or a resume wearing an
        answer's clothes?" -- is answered here, from the record, not from what the
        caller says about itself.
        """
        record = self._by_key.get(_key(session_id, client_message_id))
        return record.kind if record is not None else None

    def receipt_for(self, session_id: str, client_message_id: str) -> MessageReceipt | None:
        record = self._by_key.get(_key(session_id, client_message_id))
        return record.receipt if record is not None else None

    # -- the decision ----------------------------------------------------------

    def admit(
        self,
        session_id: str,
        client_message_id: str,
        content: str,
        kind: MessageKind | str,
    ) -> MessageReceipt:
        """Admit one write request, or refuse it. Returns the durable receipt."""
        session_id = str(session_id).strip()
        client_message_id = str(client_message_id).strip()
        if not session_id:
            raise InvalidRequest("a write request needs a session_id")
        if not client_message_id:
            raise InvalidRequest(
                "a write request needs a client_message_id (or idempotency_key): "
                "without one, a retry cannot be told apart from a second intention"
            )
        if not isinstance(content, str) or content == "":
            raise InvalidRequest("a write request needs non-empty content")
        try:
            resolved_kind = kind if isinstance(kind, MessageKind) else MessageKind(str(kind).strip().lower())
        except ValueError as error:
            raise InvalidRequest(f"{kind!r} is not an admission kind") from error

        digest = content_hash(content)
        found = self._by_key.get(_key(session_id, client_message_id))
        if found is not None:
            if found.kind is resolved_kind and found.receipt.content_hash == digest:
                # The original receipt, field for field -- not a copy with a fresh
                # timestamp, because then a client could not use it as the same proof.
                self._records.append(
                    AdmissionRecord(
                        sequence=len(self._records) + 1,
                        session_id=session_id,
                        client_message_id=client_message_id,
                        kind=resolved_kind,
                        decision=AdmissionStatus.REPLAYED,
                        receipt=found.receipt,
                        decided_at=self._now(),
                    )
                )
                return found.receipt
            self._conflicts.append(
                ConflictRecord(
                    session_id=session_id,
                    client_message_id=client_message_id,
                    requested_kind=resolved_kind,
                    requested_content_hash=digest,
                    admitted_kind=found.kind,
                    admitted_content_hash=found.receipt.content_hash,
                    detected_at=self._now(),
                )
            )
            raise IdempotencyConflict(
                f"{client_message_id!r} was already admitted for session {session_id!r} as "
                f"{found.kind.value} with a different request; one key is one request",
                code="IDEMPOTENCY_CONFLICT",
            )

        receipt = MessageReceipt(
            receipt_id=f"receipt-{len(self._records) + 1}",
            message_id=f"msg-{content_hash(session_id + chr(0) + client_message_id)[:32]}",
            session_id=session_id,
            client_message_id=client_message_id,
            kind=resolved_kind,
            content_hash=digest,
            admitted_at=self._now(),
        )
        record = AdmissionRecord(
            sequence=len(self._records) + 1,
            session_id=session_id,
            client_message_id=client_message_id,
            kind=resolved_kind,
            decision=AdmissionStatus.ADMITTED,
            receipt=receipt,
            decided_at=receipt.admitted_at,
        )
        self._records.append(record)
        self._by_key[_key(session_id, client_message_id)] = record
        return receipt

    # -- what a caller emits ---------------------------------------------------

    def event_payload(self, record: AdmissionRecord) -> dict[str, Any]:
        """The ``MESSAGE_ADMITTED`` payload for one decision.

        Built through WP-03a's frozen model rather than as a hand-written dict, so a
        field renamed on either side is a construction error here instead of a
        payload that validates against nothing. ``idempotent_replay`` is the reason
        the frozen model has that field at all: a replay is worth recording as a
        replay, which is a different statement from admitting a second message.
        """
        payload = MessageAdmittedPayload(
            message_id=record.receipt.message_id,
            admission_key=record.client_message_id,
            idempotent_replay=record.decision is AdmissionStatus.REPLAYED,
        )
        return payload.model_dump(mode="json")

    def _now(self) -> str:
        return datetime.fromtimestamp(self._clock(), timezone.utc).isoformat(timespec="milliseconds")
