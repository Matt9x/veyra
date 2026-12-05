"""UPG2/UPG8 -- the session service: the ONE place a submitted message becomes work.

Plan section 4.1 and section 9 UPG2:

    "Runtime session service handles conversation/task/run/turn uniformly; a durable inbox
     provides steer/follow-up/question-answer/control, persisted BEFORE it is acknowledged."

**Why this module exists.** UPG2 built the inbox and UPG7 built the entrypoint fence; both were
correct in isolation and referenced by nothing. A contract no production path reads is a
contract that cannot be violated OR relied upon. This service is the join.

**Persist before acknowledge is enforced by construction.** The service hands the inbox its own
`persist` callable, so the inbox cannot acknowledge a message it has not recorded: it has no
other way to record one.

**A safe boundary is not a polling loop.** Draining happens BETWEEN loop iterations, never
during one: the caller decides when a boundary is, and nothing here interrupts a tool call.

**An answer is not a permission.** Section 4.2: an answer fills a gap in the existing goal,
resumes the SAME task and grants nothing. No method here returns a grant.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable, Mapping

from .inbox import Inbox, InboxKind, InboxMessage, InboxState


class ApplyOutcome(str, Enum):
    """What the service did with one drained message."""

    APPLIED = "APPLIED"
    DEFERRED = "DEFERRED"
    REFUSED = "REFUSED"


class ServiceRefusal(str, Enum):
    """Why the service refused something. Closed, so a caller can render a repair."""

    NO_SESSION = "NO_SESSION"
    SESSION_NOT_OPEN = "SESSION_NOT_OPEN"
    UNKNOWN_KIND = "UNKNOWN_KIND"
    GOAL_CHANGE_REQUIRES_ADMISSION = "GOAL_CHANGE_REQUIRES_ADMISSION"
    CONTROL_NOT_APPLICABLE = "CONTROL_NOT_APPLICABLE"


@dataclass
class AppliedMessage:
    """One drained message and its disposition. request_id links back to the receipt."""

    request_id: str
    kind: InboxKind
    outcome: ApplyOutcome
    detail: str = ""


@dataclass
class SessionService:
    """Owns one session inbox and applies its messages at safe boundaries.

    `durable_sink` is how a message becomes durable. The service passes it to the inbox, so
    persist-before-acknowledge is a property of the wiring rather than a promise in prose:
    there is no path that returns a receipt without the sink having run.
    """

    session: Any = None
    durable_sink: Callable[[InboxMessage], None] | None = None
    inbox: Inbox = field(default_factory=Inbox)
    on_apply: Callable[[AppliedMessage], None] | None = None
    applied: list = field(default_factory=list)
    pending_admission: bool = False

    def __post_init__(self) -> None:
        # Wire the sink in so the inbox persists THROUGH it. Without this the inbox would use
        # its own no-op default and a receipt could exist for a message nothing recorded.
        if self.durable_sink is not None:
            self.inbox._persist = self.durable_sink

    # -- acceptance ---------------------------------------------------------------------

    def submit(self, *, request_id: str, kind, content: str, payload: Mapping[str, Any] | None = None):
        """Admit one message. Refuses when there is no session to apply it to.

        The refusal is returned BEFORE the inbox records anything, so a message the service
        can never apply is not durably queued as though it could be.
        """
        if self.session is None:
            return None, ServiceRefusal.NO_SESSION
        if getattr(self.session, "_closed", False):
            return None, ServiceRefusal.SESSION_NOT_OPEN
        receipt, refusal = self.inbox.submit(request_id=request_id, kind=kind, content=content, payload=dict(payload or {}))
        if receipt is not None and not receipt.replay and str(kind.value if isinstance(kind, InboxKind) else kind) == "control" and (payload or {}).get("verb") == "cancel":
            cancel = getattr(self.session, "signal_cancel", None)
            if callable(cancel):
                cancel()
        return receipt, refusal

    # -- the safe boundary --------------------------------------------------------------

    def drain_once(self) -> AppliedMessage | None:
        """Apply at most ONE pending message. Called BETWEEN iterations, never during."""
        message = self.inbox.claim_next()
        if message is None:
            return None
        applied = self._apply(message)
        if applied.outcome is ApplyOutcome.APPLIED:
            self.inbox.mark_applied(message.request_id)
        self.applied.append(applied)
        if self.on_apply is not None:
            self.on_apply(applied)
        return applied

    def drain_all(self) -> list:
        """Drain every pending message at this boundary, in durable order."""
        results = []
        while True:
            applied = self.drain_once()
            if applied is None:
                break
            results.append(applied)
        return results

    def _apply(self, message: InboxMessage) -> AppliedMessage:
        """Decide one message disposition.

        A FOLLOW_UP that changes the goal is DEFERRED rather than applied: section 4.3 makes a
        goal change a new admission, and applying it here would bypass that. The service sets
        `pending_admission` so the caller cannot miss it.
        """
        if message.kind in (InboxKind.ANSWER, InboxKind.STEER, InboxKind.CONTROL):
            apply = getattr(self.session, "apply_inbox_message", None)
            if not callable(apply):
                return AppliedMessage(message.request_id, message.kind, ApplyOutcome.REFUSED,
                                      "session has no message consumer")
            return apply(message)
        if message.kind is InboxKind.FOLLOW_UP:
            # A new requirement: the current turn ends first, then a new task follows.
            self.pending_admission = True
            return AppliedMessage(
                message.request_id, message.kind, ApplyOutcome.DEFERRED,
                "a follow-up is a new task; it needs its own admission rather than an in-place edit"
            )
        return AppliedMessage(message.request_id, message.kind, ApplyOutcome.REFUSED, "unknown kind")

    # -- facts --------------------------------------------------------------------------

    def pending_count(self) -> int:
        return len([m for m in self.inbox.messages() if m.state is InboxState.PENDING])

    def restore(self, messages: Iterable[InboxMessage]) -> None:
        """Rebuild the inbox after a restart. Claimed messages stay claimed.

        Section 6.1: recovery does not re-send an unknown side effect, so a message whose apply
        may already have landed is NOT re-offered. The inbox enforces it; the service does not
        override it.
        """
        self.inbox.restore(messages)

    def as_facts(self) -> dict:
        return {
            "pending": self.pending_count(),
            "applied": len([m for m in self.applied if m.outcome is ApplyOutcome.APPLIED]),
            "deferred": len([m for m in self.applied if m.outcome is ApplyOutcome.DEFERRED]),
            "refused": len([m for m in self.applied if m.outcome is ApplyOutcome.REFUSED]),
            "pending_admission": self.pending_admission,
        }
