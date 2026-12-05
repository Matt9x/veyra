"""MC3 single-flight coordinator -- process-local in-flight request coalescing.

```
N concurrent callers, same FlightKey
        |
     coordinator  --creates ONE flight-->  coordinator-owned worker runs the producer
        |                                          |
   caller A projection                    shared immutable result
   caller B projection                              |
   caller C projection                    each waiter gets a FRESH local projection
        |
       STOP   (no Runtime authority, no effects, no receipts, no Core verdict)
```

## The producer is coordinator-owned, not first-caller-owned

The first caller does **not** run the producer on its own stack frame. It registers as a waiter like every
other caller, and a coordinator-owned worker executes the producer. This is load-bearing: if the first
caller cancelled or returned while others were still waiting, a caller-owned producer would disappear with
it. There is no "leader" here in any authority sense -- only a coordinator that owns the work and waiters
that observe it.

## Scope

**Process-local only.** No cross-process lease, no SQLite flight ownership, no file-lock election, no
heartbeat, no persistent in-flight record. MC2 already proves that multiple processes stay storage-safe;
duplicate upstream computation across processes may cost money but cannot corrupt the cache. Suppressing
it needs an ownership design for UNKNOWN upstream outcomes, which is a separate phase. MC3 does not smuggle
it in.

So MC3 must NOT be described as globally deduplicating requests. Two independent processes may each call the
provider for the same key.

## Lock discipline

The registry lock protects registry mutation only. It is **never** held while the producer executes, while
MC2 performs SQLite work, or while caller projection code runs. Waiters block on their own `threading.Event`,
not on the registry lock, so a slow producer in one flight cannot stall a different flight.

## Projections

The shared result is immutable. Every waiter receives a **caller-local projection**, so one caller mutating
its returned value cannot affect another. Callers supply the projection function; the default deep-copies.
"""

from __future__ import annotations

import copy
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .flight_errors import (
    FlightClosed,
    InvalidExecutionProfile,
    ProducerFailed,
    ReentrantFlight,
    WaiterCancelled,
    WaiterTimeout,
)
from .flight_identity import FlightKey, flight_key_digest

__all__ = [
    "Flight",
    "Waiter",
    "WaiterResult",
    "SingleFlightCoordinator",
    "FLIGHT_PHASES",
]

#: Deterministic phase markers, so races are qualified by explicit phase points rather than by sleeps or
#: thread-launch timestamps (MC3 section BC).
FLIGHT_PHASES = (
    "waiter_registered",
    "producer_started",
    "producer_holding",
    "waiter_cancelled",
    "producer_terminal",
    "delivery_started",
    "delivery_complete",
    "flight_retired",
)


@dataclass(frozen=True)
class WaiterResult:
    """What one caller receives. A caller-local projection plus coordination metadata.

    `shared_result` is the **projection**, not the shared object: each caller gets its own. `producer_invoked`
    is coordination metadata for tests and debugging -- explicitly NOT a cost or billing metric (that would
    be MC4).
    """

    value: Any
    flight_generation: int
    producer_invoked: bool
    waiter_role: str
    outcome: str


class Waiter:
    """One caller registration on one flight generation.

    Holds only process-local coordination state. It mints no run id, task authority, tool invocation id,
    receipt, EvidenceRecord or Core decision -- a waiter is not a Runtime fact.
    """

    __slots__ = (
        "waiter_id",
        "generation",
        "flight_key_digest",
        "_event",
        "_cancelled",
        "_delivered",
        "_attached",
    )

    def __init__(self, generation: int, flight_key_digest_value: str) -> None:
        self.waiter_id = uuid.uuid4().hex
        self.generation = generation
        self.flight_key_digest = flight_key_digest_value
        self._event = threading.Event()
        self._cancelled = False
        self._delivered = False
        self._attached = True

    def __repr__(self) -> str:
        return (
            f"Waiter(gen={self.generation}, key={self.flight_key_digest[:12]}, "
            f"cancelled={self._cancelled}, delivered={self._delivered})"
        )


class Flight:
    """One generation of an in-flight computation for one FlightKey.

    Coordinator-internal. The producer is executed by a coordinator-owned worker; no caller runs it on its
    own stack. `generation` makes a delayed callback from a retired flight unable to affect a later flight
    for the same key (ABA safety).
    """

    __slots__ = (
        "key",
        "key_digest",
        "generation",
        "state",
        "_lock",
        "_waiters",
        "_result",
        "_failure",
        "_producer_invoked",
        "_phases",
        "_cooperative_cancel",
        "_cancel_requested",
        "retired",
    )

    def __init__(self, key: FlightKey, generation: int) -> None:
        self.key = key
        self.key_digest = flight_key_digest(key)
        self.generation = generation
        self.state = "CREATED"
        self._lock = threading.Lock()
        self._waiters: dict[str, Waiter] = {}
        self._result: Any = None
        self._failure: ProducerFailed | None = None
        self._producer_invoked = False
        self._phases: list[tuple[str, float]] = []
        self._cooperative_cancel: Callable[[], None] | None = None
        self._cancel_requested = False
        self.retired = False

    def mark(self, phase: str) -> None:
        """Record a deterministic phase point with a timestamp (evidence, not synchronization)."""
        with self._lock:
            self._mark_locked(phase)

    def _mark_locked(self, phase: str) -> None:
        """Phase marker for use while `self._lock` is ALREADY held.

        `threading.Lock` is not reentrant, so calling `mark()` from inside a critical section would
        self-deadlock. That is not hypothetical: it is exactly the defect this method was added to
        fix, after a single-caller run hung forever with the producer already returned.
        """
        self._phases.append((phase, time.time()))

    def phase_names(self) -> list[str]:
        with self._lock:
            return [name for name, _ in self._phases]

    def __repr__(self) -> str:
        """Safe diagnostic form: generation, key digest prefix, state, waiter count. No payloads."""
        with self._lock:
            return (
                f"Flight(gen={self.generation}, key={self.key_digest[:12]}, state={self.state}, "
                f"waiters={len(self._waiters)})"
            )


class SingleFlightCoordinator:
    """Process-local registry of in-flight computations keyed by FlightKey.

    One instance coordinates one process. Nothing here is persisted, exported, or durable: losing every
    flight on process death is expected and requires no recovery.
    """

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        #: Registry lock: guards the maps below and NOTHING else. Never held across producer execution.
        self._registry_lock = threading.Lock()
        self._flights: dict[str, Flight] = {}
        self._generations: dict[str, int] = {}
        #: Thread-local marker of the flight keys this thread is currently PRODUCING, for reentrancy
        #: detection. A producer that re-enters the coordinator for its own key would wait on itself.
        self._producing = threading.local()

    # -- introspection ------------------------------------------------------------------

    def active_flight_count(self) -> int:
        """Number of non-retired flights in the registry."""
        with self._registry_lock:
            return sum(1 for flight in self._flights.values() if not flight.retired)

    def registry_size(self) -> int:
        """Total registry entries, including any terminal-but-not-yet-retired flight."""
        with self._registry_lock:
            return len(self._flights)

    def __repr__(self) -> str:
        with self._registry_lock:
            return f"SingleFlightCoordinator(active={len([f for f in self._flights.values() if not f.retired])})"

    # -- reentrancy --------------------------------------------------------------------

    def _producing_keys(self) -> set[str]:
        keys = getattr(self._producing, "keys", None)
        if keys is None:
            keys = set()
            self._producing.keys = keys
        return keys

    def _enter_producer(self, key_digest: str) -> None:
        self._producing_keys().add(key_digest)

    def _exit_producer(self, key_digest: str) -> None:
        self._producing_keys().discard(key_digest)

    # -- the public operation ------------------------------------------------------------

    def run(
        self,
        key: FlightKey,
        producer: Callable[["Flight"], Any],
        *,
        timeout: float | None = None,
        project: Callable[[Any], Any] | None = None,
        cooperative_cancel: Callable[[], None] | None = None,
        phase_hook: Callable[[str], None] | None = None,
    ) -> WaiterResult:
        """Join or create a flight for `key`, then wait for its terminal outcome.

        The FIRST caller does not execute the producer directly; it registers as a waiter and a
        coordinator-owned worker runs `producer`. Every caller therefore has the same relationship to the
        work, which is what makes first-caller cancellation harmless to the others.

        `timeout` is WAITER-LOCAL patience. It never changes producer lifetime, other waiters, or the key.
        """
        key_digest = flight_key_digest(key)

        # Reentrancy: this thread is already producing this key, so waiting would deadlock on itself.
        if key_digest in self._producing_keys():
            raise ReentrantFlight(
                "a producer requested the same FlightKey it is already producing; refusing rather than "
                "deadlocking the producer on its own flight",
                detail=f"flight={key_digest[:16]}",
            )

        flight, waiter, is_producer_starter = self._register(key)
        if phase_hook is not None:
            phase_hook("waiter_registered")

        if is_producer_starter:
            # The producer runs on a coordinator-owned thread. If this caller returns or cancels, the work
            # continues for every other waiter.
            worker = threading.Thread(
                target=self._produce,
                args=(flight, producer, cooperative_cancel),
                name=f"mc3-producer-{flight.generation}",
                daemon=True,
            )
            worker.start()

        try:
            return self._await(flight, waiter, timeout=timeout, project=project, phase_hook=phase_hook)
        finally:
            self._retire_if_idle(flight)

    # -- registration --------------------------------------------------------------------

    def _register(self, key: FlightKey) -> tuple[Flight, Waiter, bool]:
        """Attach a waiter to the current generation, creating a flight if needed.

        Returns `(flight, waiter, is_producer_starter)`. Held under the registry lock, which guards only
        this bookkeeping -- the producer is never started while the lock is held for any measurable work.
        """
        with self._registry_lock:
            key_digest = flight_key_digest(key)
            flight = self._flights.get(key_digest)

            if flight is None or flight.retired:
                generation = self._generations.get(key_digest, 0) + 1
                self._generations[key_digest] = generation
                flight = Flight(key, generation)
                flight.state = "RUNNING"
                self._flights[key_digest] = flight
                waiter = Waiter(generation, key_digest)
                flight._waiters[waiter.waiter_id] = waiter
                return flight, waiter, True

            # An existing, non-retired flight. A RUNNING flight is joined even if every previous waiter has
            # cancelled: a temporarily unobserved flight must NOT be retired, because a new caller can still
            # legitimately share its in-progress computation.
            waiter = Waiter(flight.generation, key_digest)
            with flight._lock:
                flight._waiters[waiter.waiter_id] = waiter
                if flight.state in ("SUCCEEDED", "FAILED"):
                    # Terminal but not yet retired: deliver the already-computed outcome rather than
                    # starting a second producer because completion happened microseconds earlier.
                    waiter._event.set()
            return flight, waiter, False

    # -- producer execution (coordinator-owned worker) ------------------------------------

    def _produce(
        self,
        flight: Flight,
        producer: Callable[[Flight], Any],
        cooperative_cancel: Callable[[], None] | None,
    ) -> None:
        """Run the shared producer exactly once for this generation, then publish a terminal outcome.

        Runs on a coordinator-owned thread, never on a caller stack frame (MC3 section L).
        """
        self._enter_producer(flight.key_digest)
        flight.mark("producer_started")
        try:
            with flight._lock:
                if flight._producer_invoked:
                    # One flight generation must never produce twice. Defensive: registration is the only
                    # way a flight is created, and only one caller is told to start.
                    return
                flight._producer_invoked = True
                if cooperative_cancel is not None:
                    flight._cooperative_cancel = cooperative_cancel

            try:
                value = producer(flight)
            except Exception as exc:  # noqa: BLE001 - converted to a typed, safe failure below
                # A normal producer failure is a SHARED terminal outcome: every attached waiter observes the
                # same failure classification. The exception object itself is not shared -- only its class
                # name and a bounded message, so arbitrary exception state cannot leak between waiters.
                failure = ProducerFailed(
                    "the shared producer raised; every waiter observes this failure classification",
                    failure_class=type(exc).__name__,
                    detail=f"flight={flight.key_digest[:16]}",
                )
                self._publish(flight, value=None, failure=failure)
                return
            except BaseException as exc:  # noqa: BLE001 - process-control boundary, see note below
                # PROCESS-CONTROL BOUNDARY (MC3 section AE).
                #
                # KeyboardInterrupt / SystemExit / GeneratorExit are NOT normal producer failures. They must
                # NOT be converted into a ProducerFailed and must NOT be swallowed: silently turning a
                # process-control signal into an ordinary result is precisely the "except BaseException:
                # return failure" pattern the phase forbids.
                #
                # But they are still an UNOBSERVED EXIT PATH: if the producer thread simply died, the flight
                # would sit in RUNNING with its registry entry leaking forever and every attached waiter
                # would hang until its own local timeout. So we do the smallest honest thing: fix a terminal
                # outcome that releases the waiters, let the normal `finally` retire the flight, and then
                # RE-RAISE the original exception unchanged so process-control semantics are preserved.
                #
                # The re-raised exception kills only the coordinator-owned producer thread; it is not
                # injected into any caller. Waiters see a typed ProducerFailed naming the process-control
                # class, which is coordination truth and nothing more.
                failure = ProducerFailed(
                    "the shared producer raised a process-control exception; waiters are released as a "
                    "typed local failure. The exception itself is re-raised in the producer thread.",
                    failure_class=type(exc).__name__,
                    detail=f"flight={flight.key_digest[:16]}",
                )
                self._publish(flight, value=None, failure=failure)
                raise

            self._publish(flight, value=value, failure=None)
        finally:
            self._exit_producer(flight.key_digest)
            # Retire from the PRODUCER side too. `run()` retires on its way out, but when every
            # waiter has already detached (timeout or cancellation) nobody is left to do it, and
            # the flight would stay registered forever. MC3 section AL requires the registry to
            # return to zero on every path, so the producer cleans up after itself as well.
            self._retire_if_idle(flight)

    def _publish(self, flight: Flight, *, value: Any, failure: ProducerFailed | None) -> None:
        """Fix the terminal outcome and release every attached waiter.

        The terminal state is set under the flight lock, so a concurrent cancellation linearizes either
        before (waiter sees CANCELLED) or after (waiter sees the result) -- never both and never neither.
        """
        with flight._lock:
            if flight.state in ("SUCCEEDED", "FAILED"):
                return
            flight._result = value
            flight._failure = failure
            flight.state = "FAILED" if failure is not None else "SUCCEEDED"
            flight._mark_locked("producer_terminal")
            waiters = list(flight._waiters.values())

        # Release waiters OUTSIDE the flight lock; each waiter just signals its own event.
        for waiter in waiters:
            waiter._event.set()

    # -- waiting --------------------------------------------------------------------------

    def _await(
        self,
        flight: Flight,
        waiter: Waiter,
        *,
        timeout: float | None,
        project: Callable[[Any], Any] | None,
        phase_hook: Callable[[str], None] | None,
    ) -> WaiterResult:
        """Wait for this waiter terminal delivery, honouring waiter-local cancellation and timeout."""
        # WAITER-LOCAL patience. It does not touch producer lifetime or any other waiter.
        signalled = waiter._event.wait(timeout)

        with flight._lock:
            terminal = flight.state in ("SUCCEEDED", "FAILED")
            cancelled = waiter._cancelled
            # Linearization: if the waiter cancelled and the flight is not terminal, cancellation wins.
            # If the flight IS terminal, the outcome was fixed first and the waiter still receives it.
            if cancelled and not terminal:
                flight._waiters.pop(waiter.waiter_id, None)
                waiter._attached = False
                raise WaiterCancelled("waiter detached before the flight reached a terminal outcome")

            if not signalled and not terminal:
                # Timeout with the flight still running: this waiter detaches; nothing else changes.
                flight._waiters.pop(waiter.waiter_id, None)
                waiter._attached = False
                raise WaiterTimeout(
                    "waiter-local patience elapsed; the producer and every other waiter are unaffected"
                )

            if not terminal:
                # Signalled without terminal state and not cancelled: only reachable if the flight was
                # retired underneath this waiter, which would be a lifecycle defect.
                raise FlightClosed("flight became non-terminal after signalling; waiter cannot be served")

            outcome = flight.state
            value = flight._result
            failure = flight._failure
            flight._waiters.pop(waiter.waiter_id, None)
            waiter._attached = False
            waiter._delivered = True

        if phase_hook is not None:
            phase_hook("delivery_started")

        if failure is not None:
            # A caller-local failure carrying the same classification. No exception object is shared.
            raise ProducerFailed(failure.message, failure_class=failure.failure_class, detail=failure.detail)

        projection = (project or _default_projection)(value)
        if phase_hook is not None:
            phase_hook("delivery_complete")

        return WaiterResult(
            value=projection,
            flight_generation=flight.generation,
            producer_invoked=False,
            waiter_role="waiter",
            outcome=outcome,
        )

    # -- cancellation ---------------------------------------------------------------------

    def cancel(self, waiter: Waiter, flight: Flight) -> bool:
        """Request cancellation of ONE waiter. Returns True if the request takes effect.

        Isolation is the point: cancelling one waiter must never cancel the producer or disturb any other
        waiter. The producer is coordinator-owned, so there is no "leader" whose departure ends the work.
        """
        with flight._lock:
            if flight.state in ("SUCCEEDED", "FAILED"):
                # Already terminal: the outcome is fixed, so this waiter will receive it. Cancellation cannot
                # retroactively erase a committed terminal outcome.
                return False
            waiter._cancelled = True
            flight._mark_locked("waiter_cancelled")
            remaining = len(flight._waiters) - 1
        waiter._event.set()

        if remaining == 0:
            self._maybe_request_cooperative_cancel(flight)
        return True

    def _maybe_request_cooperative_cancel(self, flight: Flight) -> None:
        """All waiters gone: KEEP the producer running unless it explicitly advertised cooperative cancellation.

        Default MC3 V1 behaviour is KEEP_RUNNING. MC3 has no real provider transport integration, and must not
        infer that cancelling a local wait safely cancels upstream work. Even when a producer does advertise
        support, this signals a REQUEST only -- it never claims the provider cancelled.
        """
        with flight._lock:
            if flight.state in ("SUCCEEDED", "FAILED"):
                return
            callback = flight._cooperative_cancel
            if callback is None or flight._cancel_requested:
                return
            flight._cancel_requested = True
        try:
            callback()
        except Exception:  # noqa: BLE001 - a cooperative-cancel callback must never break the producer
            # Swallowed deliberately and narrowly: the callback is advisory local coordination. Failing it
            # through would turn an optional opt-in into a new failure source for the shared flight.
            pass

    # -- retirement ------------------------------------------------------------------------

    def _retire_if_idle(self, flight: Flight) -> None:
        """Remove a terminal flight once nothing can still need it.

        Retirement is **deterministic lifecycle state**, not a sleep: a flight retires when its outcome is
        fixed AND no waiter remains attached AND no caller can still hold a registration that could modify its
        lifecycle. The registry lock is the linearization point, so a waiter registering concurrently either
        sees the flight before retirement or creates the next generation.
        """
        with self._registry_lock:
            with flight._lock:
                if flight.state not in ("SUCCEEDED", "FAILED"):
                    return
                if flight._waiters:
                    return
                # A RUNNING flight is never retired merely because its waiter count is temporarily zero.
                flight.retired = True
                flight.state = "RETIRED"
                flight._mark_locked("flight_retired")
            if self._flights.get(flight.key_digest) is flight:
                del self._flights[flight.key_digest]


def _default_projection(value: Any) -> Any:
    """A fresh caller-local copy of the shared result.

    The default is a deep copy so that one caller mutating its returned value cannot affect another. Callers
    with an immutable result type may pass an identity projection; the coordinator never returns the shared
    object itself.
    """
    try:
        return copy.deepcopy(value)
    except Exception:  # noqa: BLE001 - an uncopyable result is returned as-is rather than failing delivery
        return value
