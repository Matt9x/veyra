"""UPG2 -- the durable sink: an inbox message recorded in the session OWN durable log.

Plan section 6.1:

    "inbox persists before it acknowledges"
    "Runtime Log and Core Store keep DIFFERENT authorities, not one log a guest can write"

**Why this is its own module rather than a lambda at the call site.** The session service needs a
durable sink, and the only durable thing a session owns is its chained log. Writing the message
into that log is what makes "persisted before acknowledged" mean something: the record is in the
same tamper-evident chain as everything else the run did, so a message cannot be claimed as
delivered without appearing in the sequence.

**The sink does not swallow failures.** If the append raises, the sink must let it propagate --
the inbox then returns no receipt and the caller retries. Catching here would recreate exactly
the acknowledge-before-persist window the order exists to close.
"""

from __future__ import annotations

import json
from typing import Any

from .inbox import InboxMessage


#: The log event kind inbox records carry, as a NOTE in the durable chain rather than a new
#: enum member. `RuntimeEventKind` is CLOSED (19 members, §60 counts them), and adding an
#: `INBOX_MESSAGE` member would change the log contract to satisfy one caller. The record goes
#: under `OBSERVATION_RECORDED` -- a human message IS an observation the run received -- and the
#: distinguishing detail lives in the payload where a reader can filter for it.
INBOX_EVENT_KIND = "INBOX_MESSAGE"


def make_log_sink(log: Any, *, wall_time: float, authority_epoch: int = 0):
    """Build a sink that records each inbox message in the session durable log.

    Returns a callable suitable for `SessionService(durable_sink=...)`. The callable raises on
    failure, which is what makes the persist-before-acknowledge order observable from the
    outside: a failed append produces no receipt.

    The payload is JSON with sorted keys, so the same message records the same bytes and the
    chain digest is reproducible.
    """
    def sink(message: InboxMessage) -> None:
        from .log import RuntimeEventKind  # imported here to keep the module import-light

        payload = {
            "event": INBOX_EVENT_KIND,
            "version": 1,
            "state": message.state.value,
            "content": message.content,
            "payload": message.payload,
            "request_id": message.request_id,
            "kind": message.kind.value,
            "seq": message.seq,
            "content_digest": message.digest(),
        }
        kind = _resolve_kind(RuntimeEventKind)
        log.append(
            actor=_resolve_actor(),
            kind=kind,
            authority_epoch=int(authority_epoch),
            wall_time=float(wall_time),
            detail=json.dumps(payload, sort_keys=True),
        )

    return sink


def _resolve_kind(event_kind_enum: Any):
    """The log event kind used for inbox records.

    `OBSERVATION_RECORDED` deliberately: the log vocabulary is CLOSED, and the run received the
    message as an observation. Inventing a member would make this caller's convenience a change
    to the durable contract every other reader depends on.
    """
    member = getattr(event_kind_enum, "OBSERVATION_RECORDED", None)
    if member is None:
        raise RuntimeError("the log vocabulary no longer has OBSERVATION_RECORDED")
    return member


def _resolve_actor():
    """The actor credited with an inbox record. A user message is not the Runtime.

    Resolved by name from the log vocabulary so the value is the real enum member rather than a
    string the log would refuse.
    """
    from .log import Actor

    # HUMAN, not RUNTIME: an inbox message comes from a person. Crediting the Runtime would
    # misattribute a user action to the system, and the actor field is read by attribution
    # controls.
    member = getattr(Actor, "HUMAN", None)
    if member is None:
        raise RuntimeError("the log vocabulary no longer has a HUMAN actor")
    return member


def restore_log_messages(log):
    """Read the latest complete state; legacy digest-only records cannot be replayed."""
    from .inbox import InboxMessage, InboxKind, InboxState, inbox_attachments_valid
    latest = {}
    for linked in log.entries:
        try:
            body = json.loads(linked.entry.detail)
        except (ValueError, TypeError):
            continue
        if not isinstance(body, dict) or body.get("event") != INBOX_EVENT_KIND:
            continue
        message = InboxMessage(request_id=body["request_id"], kind=InboxKind(body["kind"]),
                               content=body["content"], payload=body["payload"],
                               seq=body["seq"], state=InboxState(body["state"]))
        if ("attachments" in message.payload and not inbox_attachments_valid(message.payload["attachments"])
                or message.digest() != body["content_digest"]):
            raise RuntimeError("inbox content digest mismatch")
        latest[message.request_id] = message
    return list(latest.values())


class DurableInboxFile:
    """Separate bounded Runtime state. Only its owning session may write this path."""
    MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, path):
        from pathlib import Path
        self.path = Path(path)
        self.records = {}
        if self.path.exists():
            if self.path.stat().st_size > self.MAX_BYTES:
                raise RuntimeError("inbox exceeds retention bound")
            try:
                body = json.loads(self.path.read_text(encoding="utf-8"))
                if set(body) != {"version", "records"} or type(body["version"]) is not int or body["version"] != 1 or not isinstance(body["records"], list):
                    raise ValueError("unknown inbox schema")
                from .inbox import InboxMessage, InboxKind, InboxState, inbox_attachments_valid, valid_request_id
                seen_seq = set()
                for record in body["records"]:
                    if set(record) != {"request_id", "kind", "seq", "state", "content", "payload", "digest"}:
                        raise ValueError("incomplete inbox record")
                    message = InboxMessage(request_id=record["request_id"], kind=InboxKind(record["kind"]),
                                           seq=record["seq"], state=InboxState(record["state"]),
                                           content=record["content"], payload=record["payload"])
                    if not valid_request_id(message.request_id) or type(message.seq) is not int or message.seq < 1 or message.seq in seen_seq or message.request_id in self.records:
                        raise ValueError("duplicate or invalid inbox identity")
                    if not isinstance(message.content, str) or not isinstance(message.payload, dict) or message.digest() != record["digest"]:
                        raise ValueError("inbox digest mismatch")
                    if "attachments" in message.payload and not inbox_attachments_valid(message.payload["attachments"]):
                        raise ValueError("invalid attachment metadata")
                    seen_seq.add(message.seq)
                    self.records[message.request_id] = record
            except (ValueError, TypeError, KeyError, UnicodeError) as exc:
                raise RuntimeError("corrupt inbox; recovery refused") from exc

    def messages(self):
        from .inbox import InboxMessage, InboxKind, InboxState
        return [InboxMessage(request_id=r["request_id"],kind=InboxKind(r["kind"]),seq=r["seq"],
                             state=InboxState(r["state"]),content=r["content"],payload=r["payload"])
                for r in self.records.values()]

    def __call__(self, message):
        import os
        import tempfile
        record = {"request_id": message.request_id,"kind":message.kind.value,"seq":message.seq,
                  "state":message.state.value,"content":message.content,"payload":message.payload,"digest":message.digest()}
        candidate = dict(self.records)
        candidate[message.request_id] = record
        encoded = json.dumps({"version":1,"records":list(candidate.values())}, sort_keys=True, ensure_ascii=False).encode("utf-8")
        if len(encoded) > self.MAX_BYTES:
            raise RuntimeError("inbox retention bound reached")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix="inbox-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd,"wb") as output:
                output.write(encoded); output.flush(); os.fsync(output.fileno())
            os.replace(temporary,self.path)
            self.records = candidate
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
