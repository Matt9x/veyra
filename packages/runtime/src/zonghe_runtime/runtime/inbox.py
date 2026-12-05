"""UPG2 — the durable inbox: persist first, acknowledge second.

Plan §9 UPG2 bullet 1 and §6.1:

    "inbox 先持久化再 ack；相同 request_id/相同内容重复提交只产生一次处理，内容不同则拒绝。"
    "durable inbox 提供 steer/follow-up/question answer/control，先落盘后 ack"

**Why the order is the whole point.** An inbox that acknowledges before it persists loses the
message in the window between the two, and the user has been told it arrived. So `submit`
writes the record first and only returns a receipt once it is durable; a caller that never
receives a receipt must assume the message may or may not have landed, which is exactly the
input to the idempotent retry below.

**Four kinds, because they are four different user actions (§4.2).** The plan is explicit that
these must not be conflated:

  * `ANSWER` — fills a gap in an existing goal; resumes the SAME task and does not grant new
    authority.
  * `STEER` — a durable run-time addition, applied at the next safe boundary.
  * `FOLLOW_UP` — a new requirement; the current turn ends first, and a new task follows.
  * `CONTROL` — pause / cancel / resume / fork. Changes execution state, not goals.

A single "message" type would make a goal change indistinguishable from a clarification, and
§4.3's decision table turns on exactly that distinction.

**Idempotency is content-aware, not key-only.** The same `request_id` with the same content is
one processing; the same `request_id` with DIFFERENT content is refused rather than silently
overwriting. A key-only check would let a retry rewrite what the user originally said.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import replace
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class InboxKind(str, Enum):
    """The four user actions. See the module docstring for why they are separate."""

    ANSWER = "answer"
    STEER = "steer"
    FOLLOW_UP = "follow_up"
    CONTROL = "control"


class ControlVerb(str, Enum):
    """The control verbs a `CONTROL` message may carry (plan §4.2)."""

    PAUSE = "pause"
    CANCEL = "cancel"
    RESUME = "resume"
    FORK = "fork"


class InboxRefusal(str, Enum):
    """Why a submission was refused. Closed, so a refusal is actionable."""

    CONTENT_CONFLICT = "CONTENT_CONFLICT"
    UNKNOWN_KIND = "UNKNOWN_KIND"
    INVALID_CONTROL_VERB = "INVALID_CONTROL_VERB"
    MISSING_QUESTION_ID = "MISSING_QUESTION_ID"
    EMPTY_CONTENT = "EMPTY_CONTENT"
    INPUT_TOO_LARGE = "INPUT_TOO_LARGE"
    INVALID_REQUEST_ID = "INVALID_REQUEST_ID"


class InboxState(str, Enum):
    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    APPLIED = "APPLIED"


def valid_request_id(value: Any) -> bool:
    if type(value) is not str or not value or value != value.strip():
        return False
    try:
        return len(value.encode("utf-8")) <= 256
    except UnicodeError:
        return False


def inbox_attachments_valid(value):
    from ..desktop.contracts import attachment_metadata_valid

    return (type(value) is list and 1 <= len(value) <= 4
            and all(attachment_metadata_valid(row) for row in value)
            and len({row["attachmentId"] for row in value}) == len(value)
            and sum(row["byteSize"] for row in value) <= 1 << 20)


def content_digest(content: Any) -> str:
    """A stable digest of a message body, so idempotency is about what was said."""
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@dataclass
class InboxMessage:
    """One durable submission. `seq` is the durable order, assigned at persistence."""

    request_id: str
    kind: InboxKind
    content: str
    payload: dict[str, Any] = field(default_factory=dict)
    seq: int = 0
    state: InboxState = InboxState.PENDING
    #: True when this record was returned for an idempotent replay rather than written.
    replay: bool = False

    def digest(self) -> str:
        return content_digest({"kind": self.kind.value, "content": self.content, "payload": self.payload})


@dataclass
class InboxReceipt:
    """What a submitter gets back. A receipt means the record is DURABLE."""

    request_id: str
    seq: int
    kind: InboxKind
    replay: bool = False


class Inbox:
    """A durable, ordered, idempotent inbox for one session.

    The persistence callback is injected rather than assumed: this class owns the ORDER
    (persist, then acknowledge) and the IDEMPOTENCY rule, and deliberately does not own how a
    particular storage writes. That keeps the rule testable without a database, while the
    production caller supplies a writer that cannot return before the record is durable.
    """

    def __init__(self, persist: "callable | None" = None) -> None:
        self._messages: dict[str, InboxMessage] = {}
        self._order: list[str] = []
        self._next_seq = 1
        self._persist = persist
        self._lock = threading.RLock()

    def submit(self, **kwargs):
        with self._lock:
            return self._submit(**kwargs)

    def _transition(self, message, state):
        candidate = replace(message, state=state)
        if self._persist is not None:
            self._persist(candidate)
        message.state = state

    # -- submission ---------------------------------------------------------------------

    def _submit(
        self,
        *,
        request_id: str,
        kind: InboxKind | str,
        content: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[InboxReceipt | None, InboxRefusal | None]:
        """Persist then acknowledge. Returns (receipt, refusal) with exactly one set."""
        if not valid_request_id(request_id):
            return None, InboxRefusal.INVALID_REQUEST_ID
        try:
            resolved_kind = kind if isinstance(kind, InboxKind) else InboxKind(str(kind))
        except ValueError:
            return None, InboxRefusal.UNKNOWN_KIND
        if not str(content).strip():
            return None, InboxRefusal.EMPTY_CONTENT
        body = dict(payload or {})
        if "attachments" in body and (resolved_kind is not InboxKind.STEER or not inbox_attachments_valid(body["attachments"])):
            return None, InboxRefusal.INPUT_TOO_LARGE
        if len(str(request_id).encode("utf-8")) > 256 or len(str(content).encode("utf-8")) > 65536 or len(json.dumps(body).encode("utf-8")) > 16384:
            return None, InboxRefusal.INPUT_TOO_LARGE
        if resolved_kind is InboxKind.CONTROL:
            verb = str(body.get("verb") or "")
            if verb not in {item.value for item in ControlVerb}:
                return None, InboxRefusal.INVALID_CONTROL_VERB
        if resolved_kind is InboxKind.ANSWER and not str(body.get("question_id") or "").strip():
            # §4.3: an answer is associated with the question it answers. Without that link a
            # later reader cannot tell which gap it filled.
            return None, InboxRefusal.MISSING_QUESTION_ID

        candidate = InboxMessage(request_id=str(request_id), kind=resolved_kind, content=str(content), payload=body)

        existing = self._messages.get(candidate.request_id)
        if existing is not None:
            if existing.digest() == candidate.digest():
                # Same id, same content: ONE processing. The original receipt is returned so a
                # retrying caller converges on the same durable fact.
                return InboxReceipt(
                    request_id=existing.request_id, seq=existing.seq, kind=existing.kind, replay=True
                ), None
            return None, InboxRefusal.CONTENT_CONFLICT

        candidate.seq = self._next_seq
        if self._persist is not None:
            # Persist BEFORE the caller learns anything. If this raises, the caller gets no
            # receipt and must retry -- which the idempotency rule then resolves.
            self._persist(candidate)
        self._next_seq += 1
        self._messages[candidate.request_id] = candidate
        self._order.append(candidate.request_id)
        return InboxReceipt(
            request_id=candidate.request_id, seq=candidate.seq, kind=candidate.kind, replay=False
        ), None

    # -- reads ---------------------------------------------------------------------------

    def pending(self) -> list[InboxMessage]:
        """Every message not yet applied, in durable order. The loop drains this."""
        return [self._messages[rid] for rid in self._order if self._messages[rid].state is not InboxState.APPLIED]

    def get(self, request_id: str) -> InboxMessage | None:
        return self._messages.get(str(request_id))

    def messages(self) -> list[InboxMessage]:
        return [self._messages[rid] for rid in self._order]

    def claim_next(self):
        with self._lock:
            return self._claim_next()

    def mark_applied(self, request_id):
        with self._lock:
            return self._mark_applied(request_id)

    def _claim_next(self) -> InboxMessage | None:
        """Take the oldest pending message. Claiming is not applying."""
        for request_id in self._order:
            message = self._messages[request_id]
            if message.state is InboxState.PENDING:
                self._transition(message, InboxState.CLAIMED)
                return message
        return None

    def _mark_applied(self, request_id: str) -> bool:
        message = self._messages.get(str(request_id))
        if message is None or message.state is InboxState.APPLIED:
            return False
        self._transition(message, InboxState.APPLIED)
        return True

    def restore(self, messages: Iterable[InboxMessage]) -> None:
        """Rebuild from durable records after a restart.

        A message that was persisted but never acknowledged is indistinguishable from one the
        caller is about to retry, and that is the correct reading: it is pending either way.
        Nothing here re-applies an effect -- `CLAIMED` is intentionally NOT reset, because a
        claim may already have produced a side effect whose outcome is unknown (§6.1:
        "恢复不重发已有未知副作用").
        """
        restored = list(messages)
        self._messages = {}
        self._order = []
        for message in sorted(restored, key=lambda item: item.seq):
            self._messages[message.request_id] = message
            self._order.append(message.request_id)
        self._next_seq = (max((m.seq for m in restored), default=0)) + 1


class EventCursor:
    """A `(stream_id, seq)` position, and gap detection (§6.1).

    §6.1 requires the display projection to use a `(stream_id, seq)` cursor with de-duplication
    and gap detection, and warns that "流式展示不是独立真相" — a presentation delta may be lost,
    while a published settled fact must be rebuildable from durable records.
    """

    def __init__(self, stream_id: str, seq: int = 0) -> None:
        self.stream_id = str(stream_id)
        self.seq = int(seq)


class EventReplay:
    """Deduplicates and gap-checks a stream of `(stream_id, seq)` deliveries.

    Deliberately small: its whole job is to answer "have I seen this, and did I miss one?" so
    that neither question is answered by a caller's memory.
    """

    def __init__(self) -> None:
        self._last: dict[str, int] = {}
        self._gaps: list[tuple[str, int, int]] = []

    def accept(self, stream_id: str, seq: int) -> bool:
        """Whether this delivery is new. Duplicates return False and change nothing.

        An UNSEEN stream is treated as starting at 0, so a first delivery at seq > 1 is a
        gap. The alternative -- treating the first delivery as a baseline -- makes a stream
        whose opening events never arrived look complete, which is the one thing a gap
        detector exists to prevent.
        """
        stream = str(stream_id)
        # An unseen stream starts at 0, so its first delivery is compared against 0 rather
        # than accepted as a baseline. Treating the first delivery as the baseline would make
        # a stream whose opening events never arrived look complete -- the exact failure a
        # gap detector exists to prevent.
        previous = self._last.get(stream, 0)
        if seq <= previous:
            # A duplicate (seq == previous) or a stale out-of-order delivery. Inert either way.
            return False
        if seq > previous + 1:
            # A gap is a LOST write, not a skip: the caller must rebuild, not continue.
            self._gaps.append((stream, previous + 1, seq - 1))
        self._last[stream] = seq
        return True

    def resume_from(self, cursor: "EventCursor") -> None:
        """Seed a stream position from a DURABLE cursor, without calling it a delivery.

        This is deliberately not `accept(stream, cursor.seq)`: accepting a sequence means "I
        have this event", and a cursor means "everything through here is already projected".
        Routing a resume through `accept` would report the already-projected range as a gap,
        which is how a normal restart ends up looking like data loss.
        """
        self._last[str(cursor.stream_id)] = int(cursor.seq)

    @property
    def gaps(self) -> list[tuple[str, int, int]]:
        return list(self._gaps)

    def position(self, stream_id: str) -> int:
        return self._last.get(str(stream_id), 0)
