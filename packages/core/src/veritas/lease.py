"""Run lease: one writer per run, with proof that the writer is alive (WP-05a).

What was missing
----------------
``longtask.py``'s ``LongTaskState`` records what a task is doing and nothing about who
is doing it. Without an owner, a heartbeart and an expiry, two processes can resume the
same task and both believe they are the only one -- and a resume after a crash is
exactly when that happens, because the previous process left no way to tell "gone" from
"slow". Every later guarantee about not duplicating a side effect rests on this: the
segment that performs effects must hold the lease.

The rules
---------
* one live lease per run: a second owner is refused with the ``STALE_LEASE`` code,
  which says "your view of who holds this is out of date", not "try again later";
* a heartbeat is the only evidence of life, and only the holder may send one;
* a heartbeat that stops for longer than ``heartbeat_timeout_s`` moves the lease to
  ``LOST`` and yields the ``RUN_LEASE_LOST`` event;
* a lost lease is not immediately takeable. It must also be **expired**, so that a
  process that was merely descheduled cannot be evicted by a fast newcomer. Loss is
  how the system notices; expiry is when it may act. Conflating them is how a
  single-writer guarantee turns into a two-writer race.

Time is injected
----------------
``clock`` is a callable returning seconds, and tests pass a fake one. A lease whose
behaviour can only be observed by waiting is a lease whose expiry logic is never
tested at the boundary -- which is the only place it matters.
"""

from __future__ import annotations

import time
from enum import Enum
from typing import Callable

from pydantic import ConfigDict, StrictFloat, StrictInt, StrictStr

from .contracts import StrictModel

# Event names the holder of this state must emit. They are the typed vocabulary's own
# strings (WP-03a), spelled here so this module does not have to import the contract.
EVENT_LEASE_ACQUIRED = "RUN_LEASE_ACQUIRED"
EVENT_LEASE_RELEASED = "RUN_LEASE_RELEASED"
EVENT_LEASE_LOST = "RUN_LEASE_LOST"

# The semantic error code a refused writer receives.
CODE_STALE_LEASE = "STALE_LEASE"
CODE_ACQUIRED = "ACQUIRED"
CODE_HOLDER_UNCHANGED = "HOLDER_UNCHANGED"
CODE_RELEASED = "RELEASED"
CODE_HEARTBEAT = "HEARTBEAT"
CODE_LOST = "RUN_LEASE_LOST"


class LeaseState(str, Enum):
    HELD = "HELD"
    RELEASED = "RELEASED"
    LOST = "LOST"
    EXPIRED = "EXPIRED"


class StaleLease(RuntimeError):
    """A writer was refused because a live lease is held by someone else.

    Carries the holder and the expiry so the caller can report *why* rather than
    retrying blindly -- the failure mode this class exists to prevent is a second
    process deciding that a refusal means "not yet running".
    """

    code = CODE_STALE_LEASE

    def __init__(self, run_id: str, holder: str, expires_at: float) -> None:
        super().__init__(
            f"STALE_LEASE: run {run_id!r} is held by {holder!r} until {expires_at:.3f}; "
            "a second writer may not start a segment"
        )
        self.run_id = run_id
        self.holder = holder
        self.expires_at = expires_at


# A lease reserves its run until it *expires*. Losing the heartbeat does not release
# it: a holder that has gone quiet may still be alive (descheduled, paused, mid-syscall),
# so loss is a report and expiry is the permission to take over. Conflating the two is
# how a single-writer guarantee becomes a two-writer race.
RESERVING_STATES = (LeaseState.HELD, LeaseState.LOST)


class RunLease(StrictModel):
    """The lease itself. Persisted by WP-03b, consumed by WP-08b's segment model."""

    model_config = ConfigDict(extra="forbid")

    lease_id: StrictStr
    run_id: StrictStr
    owner: StrictStr
    generation: StrictInt
    acquired_at: StrictFloat
    heartbeat_at: StrictFloat
    expires_at: StrictFloat
    ttl_s: StrictFloat
    heartbeat_timeout_s: StrictFloat
    state: LeaseState = LeaseState.HELD

    def is_expired_at(self, now: float) -> bool:
        return now >= self.expires_at

    def is_heartbeat_stale_at(self, now: float) -> bool:
        return (now - self.heartbeat_at) >= self.heartbeat_timeout_s

    def reserves_at(self, now: float) -> bool:
        """True while this lease forbids another writer from starting a segment."""
        return self.state in RESERVING_STATES and not self.is_expired_at(now)

    def is_working_at(self, now: float) -> bool:
        """True only while the holder is both entitled and evidently alive."""
        return self.state is LeaseState.HELD and not self.is_expired_at(now) and not self.is_heartbeat_stale_at(now)


class LeaseDecision(StrictModel):
    """What happened, and which event it obliges the caller to emit."""

    model_config = ConfigDict(extra="forbid")

    code: StrictStr
    run_id: StrictStr
    lease: RunLease | None = None
    event_kind: StrictStr | None = None
    reason: StrictStr = ""


class LeaseManager:
    """In-memory lease bookkeeping. Persistence is WP-03b's job.

    One manager per process is the intent; correctness across processes comes from the
    store's single writer (WP-03b), not from this object being special.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl_s: float = 120.0,
        heartbeat_timeout_s: float = 30.0,
    ) -> None:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        if heartbeat_timeout_s <= 0:
            raise ValueError("heartbeat_timeout_s must be positive")
        if heartbeat_timeout_s > ttl_s:
            raise ValueError(
                "heartbeat_timeout_s must not exceed ttl_s: otherwise a lease expires "
                "before a missed heartbeat can be noticed, and the loss is never reported"
            )
        self._clock = clock
        self._ttl_s = float(ttl_s)
        self._heartbeat_timeout_s = float(heartbeat_timeout_s)
        self._leases: dict[str, RunLease] = {}
        self._generations: dict[str, int] = {}

    # -- queries --------------------------------------------------------------

    def now(self) -> float:
        return float(self._clock())

    def current(self, run_id: str) -> RunLease | None:
        return self._leases.get(run_id)

    def holder(self, run_id: str) -> str | None:
        """The owner that is *working*, which is not the same as the owner that reserves.

        After a loss nobody is working -- reporting the lost owner as the holder is the
        kind of comfortable answer that makes an operator look in the wrong place.
        """
        lease = self._leases.get(run_id)
        if lease is None or not lease.is_working_at(self.now()):
            return None
        return lease.owner

    def reserver(self, run_id: str) -> str | None:
        """The owner whose lease still forbids a takeover, live or lost."""
        lease = self._leases.get(run_id)
        if lease is None or not lease.reserves_at(self.now()):
            return None
        return lease.owner

    # -- transitions ----------------------------------------------------------

    def acquire(self, run_id: str, owner: str, *, ttl_s: float | None = None) -> LeaseDecision:
        """Take the lease, or be refused.

        Re-acquiring as the holder is idempotent: a resume that repeats itself must not
        invalidate its own lease. Anyone else is refused while the lease still reserves
        the run -- including after the holder has gone quiet, and until it expires.
        Detecting the loss is :meth:`check`'s job; permitting the takeover is expiry's.

        ``ttl_s`` (**RH0-A**) lets ONE acquisition choose its own time-to-live instead of
        taking the manager's configured value. It exists because `ZR-ABI/0.4` signs a
        `ttl_seconds` field on `lease`, and a signed field that silently does nothing is
        a contract defect rather than a harmless omission.

        Three properties keep this additive rather than a semantic change:

        * ``ttl_s=None`` (the default) reproduces the previous behaviour exactly -- the
          manager's ``self._ttl_s`` governs, unchanged;
        * the requested value is validated against the SAME invariant the constructor
          enforces (``heartbeat_timeout_s <= ttl_s``), so a lease can never be created
          that would expire before a missed heartbeat is noticed;
        * the chosen TTL is stored **on the lease**, and :meth:`heartbeat` refreshes from
          the lease's own value, so the acquisition's choice survives the whole lifetime
          rather than being silently reverted by the next heartbeat.
        """
        effective_ttl = self._ttl_s if ttl_s is None else float(ttl_s)
        if effective_ttl <= 0:
            raise ValueError("ttl_s must be positive")
        if self._heartbeat_timeout_s > effective_ttl:
            raise ValueError(
                "heartbeat_timeout_s must not exceed ttl_s: otherwise a lease expires "
                "before a missed heartbeat can be noticed, and the loss is never reported"
            )

        now = self.now()
        existing = self._leases.get(run_id)
        if existing is not None:
            if existing.owner == owner and existing.state is LeaseState.HELD and not existing.is_expired_at(now):
                return LeaseDecision(
                    code=CODE_HOLDER_UNCHANGED,
                    run_id=run_id,
                    lease=existing,
                    reason="the same owner already holds a live lease",
                )
            if existing.reserves_at(now):
                raise StaleLease(run_id, existing.owner, existing.expires_at)

        generation = self._generations.get(run_id, 0) + 1
        self._generations[run_id] = generation
        lease = RunLease(
            lease_id=f"lease-{run_id}-{generation}",
            run_id=run_id,
            owner=owner,
            generation=generation,
            acquired_at=now,
            heartbeat_at=now,
            expires_at=now + effective_ttl,
            ttl_s=effective_ttl,
            heartbeat_timeout_s=self._heartbeat_timeout_s,
        )
        self._leases[run_id] = lease
        return LeaseDecision(code=CODE_ACQUIRED, run_id=run_id, lease=lease, event_kind=EVENT_LEASE_ACQUIRED)

    def heartbeat(self, run_id: str, owner: str) -> LeaseDecision:
        """Only the holder may prove it is alive.

        The refresh uses the **lease's own** ``ttl_s`` (**RH0-A**), not the manager's:
        an acquisition that chose a TTL must keep it for the whole lifetime. Refreshing
        from the manager here would silently revert the choice at the first heartbeat,
        which is the same class of defect as dropping the field at the door.
        """
        now = self.now()
        lease = self._leases.get(run_id)
        if lease is None or lease.state is not LeaseState.HELD:
            raise StaleLease(run_id, lease.owner if lease else "<none>", lease.expires_at if lease else now)
        if lease.owner != owner:
            raise StaleLease(run_id, lease.owner, lease.expires_at)
        if lease.is_expired_at(now):
            self._mark_lost(lease, now)
            raise StaleLease(run_id, lease.owner, lease.expires_at)
        lease.heartbeat_at = now
        lease.expires_at = now + lease.ttl_s
        return LeaseDecision(code=CODE_HEARTBEAT, run_id=run_id, lease=lease, reason="heartbeat recorded")

    def release(self, run_id: str, owner: str) -> LeaseDecision:
        """Give the lease up. Only the holder may, and doing it twice is not an error."""
        lease = self._leases.get(run_id)
        if lease is None:
            raise StaleLease(run_id, "<none>", self.now())
        if lease.owner != owner:
            raise StaleLease(run_id, lease.owner, lease.expires_at)
        if lease.state is LeaseState.RELEASED:
            return LeaseDecision(code=CODE_RELEASED, run_id=run_id, lease=lease, reason="already released")
        lease.state = LeaseState.RELEASED
        return LeaseDecision(code=CODE_RELEASED, run_id=run_id, lease=lease, event_kind=EVENT_LEASE_RELEASED)

    def check(self, run_id: str) -> LeaseDecision:
        """Has the holder gone quiet? Reported as loss, never as takeover."""
        now = self.now()
        lease = self._leases.get(run_id)
        if lease is None:
            return LeaseDecision(code=CODE_STALE_LEASE, run_id=run_id, reason="no lease recorded for this run")
        if lease.state is not LeaseState.HELD:
            return LeaseDecision(code=lease.state.value, run_id=run_id, lease=lease, reason="not held")
        if lease.is_heartbeat_stale_at(now):
            return self._mark_lost(lease, now)
        return LeaseDecision(code=CODE_HEARTBEAT, run_id=run_id, lease=lease, reason="holder is alive")

    def _mark_lost(self, lease: RunLease, now: float) -> LeaseDecision:
        lease.state = LeaseState.LOST
        return LeaseDecision(
            code=CODE_LOST,
            run_id=lease.run_id,
            lease=lease,
            event_kind=EVENT_LEASE_LOST,
            reason=f"no heartbeat for {now - lease.heartbeat_at:.3f}s (timeout {lease.heartbeat_timeout_s:.3f}s)",
        )
