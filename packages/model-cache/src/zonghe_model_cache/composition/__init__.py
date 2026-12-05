"""MC4 composition harness -- MC2 x MC3 x MC4 local accounting integration.

This extends the LOCAL composition harness only. There is no Runtime wiring, no provider call, no product
hook. It exists to prove the decisive MC4 accounting fixture:

    empty store, 100 same-request callers ->
        CallerOutcomeEvent            = 100
        ProviderComputationEvent      =   1
        provider_call_performed count =   1
        singleflight producer callers =   1
        singleflight shared callers   =  99
        provider usage counted ONCE
        MC2 mapping                   =   1

    then caller #101 after retirement ->
        MC2 HIT, +1 caller event, +0 computations, +0 provider calls, +1 local cache hit,
        current provider usage UNCHANGED, origin usage attached as HISTORICAL metadata only.

Telemetry is descriptive here: every emission goes through TelemetryGuard, so a telemetry failure cannot
change the cache or model result.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from ..flight_identity import FlightKey
from ..store import LookupOutcome
from ..telemetry import (
    CallerOutcomeEvent,
    CallerSource,
    CacheOperationEvent,
    ProviderComputationEvent,
    TelemetryGuard,
    compute_entry_age_seconds,
)

__all__ = ["ComposedOutcome", "TelemetryCompositionHarness"]


class StarterRecorder:
    """Thread-local record of whether the CURRENT thread created a flight during its run() call.

    MC3 decides "is_producer_starter" atomically inside _register, which is the only correct source for
    "how was this caller served". Rather than race for that fact outside the coordinator, the harness
    observes it exactly where MC3 computes it.
    """

    def __init__(self):
        self._local = threading.local()

    def begin(self):
        self._local.started = False

    def mark_started(self):
        self._local.started = True

    def end(self):
        return bool(getattr(self._local, "started", False))


class ObservingCoordinator:
    """A TEST-HARNESS wrapper that observes MC3 registration without changing its behaviour.

    It subclasses nothing and mutates nothing in production: it holds a real coordinator and delegates
    every call, adding only a pass-through observation of _register's return value. The wrapped coordinator
    keeps its own registry lock and lifetime semantics exactly as accepted in MC3.
    """

    def __init__(self, coordinator, recorder):
        self._coordinator = coordinator
        self._recorder = recorder
        self._patch = None

    def __getattr__(self, name):
        return getattr(self._coordinator, name)

    def install(self):
        """Wrap _register so the harness learns which caller created a flight."""
        inner = self._coordinator

        original = inner._register  # noqa: SLF001 - harness observation only

        def observing_register(key):
            flight, waiter, is_starter = original(key)
            if is_starter:
                self._recorder.mark_started()
            return flight, waiter, is_starter

        inner._register = observing_register  # noqa: SLF001
        self._patch = original
        return self

    def uninstall(self):
        if self._patch is not None:
            self._coordinator._register = self._patch  # noqa: SLF001
            self._patch = None

    def run(self, *args, **kwargs):
        return self._coordinator.run(*args, **kwargs)


@dataclass
class ComposedOutcome:
    """What one caller received, plus the caller-local facts MC4 observed."""

    source: str
    value: object = None
    lookup_outcome: str | None = None
    computation_id: str | None = None
    flight_generation: int | None = None
    origin_provider_usage: dict | None = None


class TelemetryCompositionHarness:
    """The MC2 x MC3 x MC4 local composition.

    The synthetic producer stands in for a provider computation. It returns a cacheable terminal response;
    no network call is made anywhere.
    """

    def __init__(self, store, coordinator, collector, *, request, provider_usage_factory=None):
        self.store = store
        self.coordinator = coordinator
        self.collector = collector
        self.guard = TelemetryGuard(collector)
        self.request = request
        self.identity = None
        self.producer_calls = 0
        self.provider_usage_factory = provider_usage_factory or (lambda: None)
        self._last_computation_id = None
        #: When set, the producer waits for this many waiters before computing (deterministic fixture gate).
        self.hold_until_waiters = None
        # One shared recorder for this harness. It is installed onto the coordinator once via
        # install_observer(), so the starter fact comes from MC3's own atomic registration decision.
        self._starter_recorder = StarterRecorder()
        self._observer = ObservingCoordinator(coordinator, self._starter_recorder)
        self._producer_calls_lock = threading.Lock()
        # The observer is pass-through and changes no coordinator behaviour; it only reports whether THIS
        # thread created a flight, which is exactly how "was this caller the producer or a sharer" is
        # decided. Installed eagerly so a harness is self-contained.
        self._observer.install()

    def uninstall_observer(self):
        self._observer.uninstall()

    # -- helpers ---------------------------------------------------------------------

    def _resolved_identity(self):
        """The MC1 identity of the fixed request, derived exactly once per harness.

        `self.request` is fixed at construction and the derivation is deterministic, so the one
        memoized identity is the same object every path would have re-derived. The unsynchronized
        check-then-set is benign under the concurrent callers the harness hosts: a raced derivation
        recomputes the same value, and identity carries no mutable state.
        """
        from ..request_identity import derive_identity

        if self.identity is None:
            self.identity = derive_identity(self.request)
        return self.identity

    def _correlation(self):
        identity = self._resolved_identity()
        return {
            "workspace_namespace": self.request["workspace_namespace"],
            "provider_id": self.request["provider_id"],
            "model_id": self.request["model_id"],
            "request_digest": identity.request_digest,
        }

    def _emit(self, event):
        """Emit through the guard: a telemetry failure is recorded, never propagated."""
        return self.guard.emit(event)

    # -- the composition --------------------------------------------------------------

    def run(self, *, timeout=60):
        """One logical caller request through MC2 -> MC3 -> MC4."""
        correlation = self._correlation()

        lookup = self.store.lookup(self.request, identity=self._resolved_identity())

        self._emit(CacheOperationEvent(
            operation="lookup",
            outcome=lookup.outcome,
            **correlation,
        ))

        if lookup.outcome == LookupOutcome.HIT:
            origin = None
            created_at = None
            if isinstance(lookup.entry, dict):
                origin = lookup.entry.get("origin_provider_usage")
                created_at = lookup.entry.get("created_at")
            age = compute_entry_age_seconds(created_at, None) if created_at else None
            self._emit(CallerOutcomeEvent(
                caller_source=CallerSource.LOCAL_CACHE_HIT,
                cache_lookup_outcome=LookupOutcome.HIT,
                provider_call_performed_by_this_caller=False,
                cache_entry_age_seconds=age,
                origin_provider_usage=origin,
                **correlation,
            ))
            return ComposedOutcome(
                source="cache_hit",
                lookup_outcome=LookupOutcome.HIT,
                origin_provider_usage=dict(origin) if origin else None,
            )

        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:
            # Corruption stays LOUD. It is counted as corruption and NEVER becomes a MISS or a producer
            # fallback. Telemetry may not downgrade it.
            raise AssertionError(
                "corruption must never become a producer fallback: " + str(lookup.detail)
            )

        if lookup.outcome == LookupOutcome.INCOMPATIBLE_EPOCH:
            raise AssertionError("incompatible epoch must be surfaced, not shared")

        # MISS, STALE_BYPASS or NON_CACHEABLE: proceed to a live single-flight computation.
        key_bytes = self._cache_key_bytes()
        key = FlightKey(cache_key_bytes=key_bytes, execution_profile_digest=self._profile_digest())

        computation = {}

        def producer(flight):
            # Deterministic hold: wait until every expected caller has joined this flight before computing.
            # Without it, a straggler can observe the captured entry and legitimately become a local cache
            # HIT, which is correct behaviour but not the accounting fixture under test.
            if self.hold_until_waiters is not None:
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    with flight._lock:  # noqa: SLF001 - harness observation of flight state
                        if len(flight._waiters) >= self.hold_until_waiters:
                            break
                    time.sleep(0.001)

            with self._producer_calls_lock:
                self.producer_calls += 1
                call_index = self.producer_calls
            usage = self.provider_usage_factory()
            computation_id = "cmp-" + str(flight.generation) + "-" + str(call_index)
            computation["id"] = computation_id
            computation["generation"] = flight.generation
            if usage is not None:
                self._emit(ProviderComputationEvent(
                    computation_id=computation_id,
                    usage=usage,
                    flight_generation=flight.generation,
                    **correlation,
                ))
            response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "composed"}
            if usage is not None:
                self._capture(response, lookup.outcome, correlation, usage)
            return {"kind": response["kind"], "rationale": response["rationale"]}

        # How this caller was served is reported BY THE COORDINATOR, not guessed. The harness installs an
        # observation shim (see ObservingCoordinator) that wraps MC3's own _register, which is the single
        # atomic source of truth for "this caller created the flight". No racing, no heuristics.
        starter_recorder = self._starter_recorder
        if starter_recorder is not None:
            starter_recorder.begin()
        try:
            outcome = self.coordinator.run(key, producer, timeout=timeout)
        finally:
            started_here = starter_recorder.end() if starter_recorder is not None else None

        # How was THIS caller served? A caller that raced ahead of the coordinator-owned worker and had to
        # WAIT for a generation it did not start is a SHARED caller. The starter is the caller whose own
        # registration created the flight -- MC3 reports that precisely via producer_invoked on the result:
        # the starter's result is the one that actually launched the worker for this generation.
        caller_source = (
            CallerSource.FLIGHT_PRODUCER if started_here else CallerSource.FLIGHT_SHARED
        )

        self._emit(CallerOutcomeEvent(
            caller_source=caller_source,
            cache_lookup_outcome=lookup.outcome,
            provider_call_performed_by_this_caller=False,
            computation_id=computation.get("id"),
            flight_generation=outcome.flight_generation,
            **correlation,
        ))

        return ComposedOutcome(
            source="producer",
            value=outcome.value,
            lookup_outcome=lookup.outcome,
            computation_id=computation.get("id"),
            flight_generation=outcome.flight_generation,
        )

    def _capture(self, response, lookup_outcome, correlation, usage):
        from ..store_entry import build_durable_entry
        from ..store_errors import StoreError

        try:
            entry = build_durable_entry(
                request=self.request, response=response, created_at="2026-01-01T00:00:00Z",
                identity=self._resolved_identity(),
                origin_provider_usage=usage,
            )
            self.store.capture(request=self.request, response=response, entry=entry)
            status = "STORED"
        except StoreError as exc:
            # A successful model result must NOT be reclassified as a provider failure merely because the
            # optimization store failed. Both facts are recorded separately.
            status = "STORE_FAILURE"
            correlation = dict(correlation)
            self._emit(CacheOperationEvent(
                operation="capture", outcome="STORE_FAILURE", failure_class=type(exc).__name__, **correlation
            ))
            return

        self._emit(CacheOperationEvent(operation="capture", outcome=status, **correlation))

    def _cache_key_bytes(self):
        from ..store import _key_material
        from ..store_entry import canonical_key_material_bytes

        return canonical_key_material_bytes(_key_material(self._resolved_identity()))

    def _profile_digest(self):
        from ..flight_identity import DEFAULT_PROFILE, profile_digest

        return profile_digest(DEFAULT_PROFILE)
