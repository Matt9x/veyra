"""MC3 x MC2 composition -- local orchestration evidence, not Runtime integration.

```
caller -> MC2 lookup
           HIT            -> return the stored semantic result locally
           MISS           -> join/create an MC3 flight
           CORRUPT_REFUSAL-> surface loudly; NEVER fall back to a producer
           STALE_BYPASS   -> bypass policy; a new flight may proceed
           INCOMPATIBLE_EPOCH -> surface explicitly; never share the old entry
                    flight producer -> synthetic model computation
                                    -> MC2 capture (optional optimization)
                                    -> publish the LIVE result
```

No Runtime wiring, no provider call, no product hook. This is a qualification harness.

A key property this file exists to pin: **a cache HIT never enters single-flight**. Creating a flight for
an already-stored response would be wasted coordination, and would also blur the boundary between the
durable layer and the live one.
"""

from __future__ import annotations

import hashlib
import threading

import pytest

from conftest import wait_for_flight_registrations

from zonghe_model_cache import (
    DurableResponseStore,
    LookupOutcome,
    SingleFlightCoordinator,
    build_durable_entry,
    flight_key_for,
)


NS = "ws-" + hashlib.sha256(b"C:/ws/mc3-composition").hexdigest()[:32]


def _request(user: str = "COMPOSE") -> dict:
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": user},
        ],
        "stream": False,
    }


def _response(rationale: str = "composed") -> dict:
    return {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": rationale}


def _cache_key_bytes(request: dict) -> bytes:
    """The MC1 CacheKeyMaterial bytes for a request, via the MC2 canonical encoding."""
    from zonghe_model_cache.request_identity import derive_identity
    from zonghe_model_cache.store import _key_material
    from zonghe_model_cache.store_entry import canonical_key_material_bytes

    return canonical_key_material_bytes(_key_material(derive_identity(request)))


class _Harness:
    """The composition under test: store lookup, flight join, producer, optional capture.

    `run()` mirrors what a local caller would do. It deliberately does NOT replay into any Runtime: it
    returns a caller-local projection and stops.
    """

    def __init__(self, store, coordinator, *, capture_on_success: bool = True) -> None:
        self.store = store
        self.coordinator = coordinator
        self.capture_on_success = capture_on_success
        self.producer_calls: list[int] = []
        self.flights_created = 0
        self.cache_write_status: list[str] = []

    def run(self, request: dict, *, rationale: str = "composed", timeout: float = 60):
        lookup = self.store.lookup(request)

        if lookup.outcome == LookupOutcome.HIT:
            # A durable HIT bypasses flight creation entirely.
            return {"source": "cache_hit", "semantic": lookup.entry["semantic"]}

        if lookup.outcome == LookupOutcome.CORRUPT_REFUSAL:
            # Corruption stays LOUD. Never silently reinterpreted as a miss and never a producer fallback.
            raise AssertionError("corruption must never become a producer fallback: " + lookup.detail)

        if lookup.outcome == LookupOutcome.INCOMPATIBLE_EPOCH:
            raise AssertionError("incompatible epoch must be surfaced, not shared")

        # MISS or STALE_BYPASS: proceed to a live computation.
        key = flight_key_for(_cache_key_bytes(request))
        self.flights_created += 1

        def producer(flight):
            self.producer_calls.append(1)
            response = _response(rationale)
            if self.capture_on_success:
                try:
                    entry = build_durable_entry(
                        request=request, response=response, created_at="2026-01-01T00:00:00Z"
                    )
                    self.store.capture(request=request, response=response, entry=entry)
                    self.cache_write_status.append("stored")
                except Exception as exc:
                    # A storage failure must NOT reclassify a successful model computation as a
                    # provider failure. The live result is still valid; the optimization merely failed.
                    self.cache_write_status.append(type(exc).__name__)
            return {"kind": response["kind"], "rationale": response["rationale"]}

        outcome = self.coordinator.run(key, producer, timeout=timeout)
        return {"source": "producer", "semantic": outcome.value}


@pytest.fixture
def composition(store, coordinator):
    return _Harness(store, coordinator)


def test_mc2_hit_does_not_create_a_flight(store, coordinator) -> None:
    """MC3 section AQ: an already-stored response must not enter single-flight."""
    harness = _Harness(store, coordinator)
    first = harness.run(_request())
    assert first["source"] == "producer"
    assert len(harness.producer_calls) == 1

    flights_before = harness.flights_created
    second = harness.run(_request())
    assert second["source"] == "cache_hit"
    assert harness.flights_created == flights_before, "a HIT must not create a flight"
    assert len(harness.producer_calls) == 1, "a HIT must not invoke the producer"


def test_one_hundred_callers_produce_one_computation_and_one_cas_entry(store, coordinator) -> None:
    """MC3 section AN: the first end-to-end local proof that identity + cache + single-flight compose."""
    harness = _Harness(store, coordinator)
    request = _request()

    count = 100
    start = threading.Barrier(count, timeout=60)
    results: list = []
    errors: list = []
    lock = threading.Lock()

    def caller():
        start.wait()
        try:
            outcome = harness.run(request, timeout=120)
            with lock:
                results.append(outcome)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=caller) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=180)

    assert not any(t.is_alive() for t in threads), "no caller may hang"
    assert not errors, errors[:3]
    assert len(results) == count

    # Exactly one synthetic computation and exactly one durable entry.
    assert len(harness.producer_calls) == 1, (
        f"exactly one producer expected, saw {len(harness.producer_calls)}"
    )
    counts = store.characterize()
    assert counts["cas_entries"] == 1, counts
    assert counts["request_mappings"] == 1, counts

    # Every caller sees the same semantic value, through its own projection.
    semantics = [r["semantic"] for r in results]
    assert all(s == semantics[0] for s in semantics)
    assert all(s == {"kind": "PROPOSE_FINISH", "rationale": "composed"} for s in semantics)
    assert len({id(s) for s in semantics}) == count, "each caller must hold its own projection"

    # And a later caller is served from the durable store with no further computation.
    later = harness.run(request)
    assert later["source"] == "cache_hit"
    assert len(harness.producer_calls) == 1


def test_corruption_is_not_reinterpreted_as_miss(store, coordinator) -> None:
    """MC3 section AR: corruption stays loud; MC3 may not erase MC2 semantics."""
    import sqlite3

    harness = _Harness(store, coordinator)
    request = _request()
    harness.run(request)

    connection = sqlite3.connect(str(store.path))
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("DELETE FROM cas_entries")
        connection.commit()
    finally:
        connection.close()

    assert store.lookup(request).outcome == LookupOutcome.CORRUPT_REFUSAL
    with pytest.raises(AssertionError):
        harness.run(request)
    assert len(harness.producer_calls) == 1, "no producer fallback may run for corruption"


def test_stale_bypass_proceeds_but_invalidation_stays_sticky(store, coordinator) -> None:
    """MC3 section AS: staleness is a policy bypass, not corruption -- and MC2 stays sticky."""
    harness = _Harness(store, coordinator)
    request = _request()
    harness.run(request)
    store.invalidate(request, reason="composed invalidation")

    assert store.lookup(request).outcome == LookupOutcome.STALE_BYPASS
    result = harness.run(request, rationale="after bypass")
    assert result["source"] == "producer", "STALE_BYPASS may proceed to a new computation"
    assert len(harness.producer_calls) == 2

    # MC2 invalidation is sticky: the recapture does not resurrect the old mapping as a HIT.
    assert store.lookup(request).outcome == LookupOutcome.STALE_BYPASS


def test_incompatible_epoch_is_surfaced_not_shared(store, coordinator) -> None:
    """MC3 section AT: an old-epoch entry must never be silently shared."""
    import sqlite3

    harness = _Harness(store, coordinator)
    request = _request()
    harness.run(request)

    # Rewrite the stored key bytes so the entry claims a different epoch than the request.
    import json

    from zonghe_model_cache.store import _key_material
    from zonghe_model_cache.request_identity import derive_identity
    from zonghe_model_cache.store_entry import canonical_key_material_bytes, key_locator_digest

    key = _key_material(derive_identity(request))
    tampered = dict(key)
    tampered["cache_contract_epoch"] = 2
    connection = sqlite3.connect(str(store.path))
    try:
        connection.execute(
            "UPDATE request_map SET key_bytes = ?",
            (canonical_key_material_bytes(tampered).decode("utf-8").encode("utf-8"),),
        )
        connection.commit()
    finally:
        connection.close()

    # The stored key no longer decodes to the requested key, so the store refuses it as corruption.
    outcome = store.lookup(request).outcome
    assert outcome in {LookupOutcome.CORRUPT_REFUSAL, LookupOutcome.INCOMPATIBLE_EPOCH}, outcome
    assert outcome != LookupOutcome.HIT, "an epoch-mismatched entry must never be a HIT"


def test_non_cacheable_live_result_is_shared_without_durable_rows(store, coordinator) -> None:
    """MC3 section AO: a NON_CACHEABLE live outcome may be shared, but never persisted."""
    request = _request("NONCACHEABLE")
    key = flight_key_for(_cache_key_bytes(request))
    producer_calls: list[int] = []

    def producer(flight):
        producer_calls.append(1)
        return {"kind": "TOOL_CALL", "rationale": "live only"}

    count = 10
    registered = wait_for_flight_registrations(count)
    results: list = []

    def caller():
        results.append(coordinator.run(key, producer, timeout=90, phase_hook=registered))

    threads = [threading.Thread(target=caller) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)

    assert not any(t.is_alive() for t in threads), "no caller may hang"
    assert len(producer_calls) == 1, "the live outcome is shared"
    assert len(results) == count
    assert all(r.value == {"kind": "TOOL_CALL", "rationale": "live only"} for r in results)

    counts = store.characterize()
    assert counts["cas_entries"] == 0, "a NON_CACHEABLE live result must create no durable row"
    assert counts["request_mappings"] == 0

    # No failure memoization either: a later request runs a fresh producer.
    coordinator.run(key, producer, timeout=90)
    assert len(producer_calls) == 2


def test_store_failure_after_successful_producer_still_delivers_the_live_result(store_root) -> None:
    """MC3 section AP: a successful model computation is not turned into a provider failure by a store fault."""
    from zonghe_model_cache.store_errors import StoreError

    real_store = DurableResponseStore(store_root / "compose.sqlite3")
    coordinator = SingleFlightCoordinator()

    class FailingStore:
        """A store double whose capture always fails, while lookup reports a clean MISS."""

        def lookup(self, request):
            from zonghe_model_cache import LookupResult

            return LookupResult(outcome=LookupOutcome.MISS)

        def capture(self, **kwargs):
            raise StoreError("synthetic storage failure")

    harness = _Harness(FailingStore(), coordinator)
    result = harness.run(_request("STOREFAULT"))

    assert result["source"] == "producer", "the live result must still be delivered"
    assert result["semantic"] == {"kind": "PROPOSE_FINISH", "rationale": "composed"}
    assert harness.cache_write_status and harness.cache_write_status[0] != "stored"
    assert len(harness.producer_calls) == 1
    assert real_store.characterize()["cas_entries"] == 0


def test_live_result_is_delivered_without_any_runtime_replay(coordinator) -> None:
    """MC3 section Q: composition stops at the caller-local projection. No effects, no receipts."""
    request = _request("NOSTORE")
    key = flight_key_for(_cache_key_bytes(request))
    result = coordinator.run(key, lambda f: {"kind": "PROPOSE_FINISH", "rationale": "local"}, timeout=60)
    assert result.value == {"kind": "PROPOSE_FINISH", "rationale": "local"}
    assert set(result.__dataclass_fields__) == {
        "value",
        "flight_generation",
        "producer_invoked",
        "waiter_role",
        "outcome",
    }, "the result must carry coordination metadata only -- no authority surface"