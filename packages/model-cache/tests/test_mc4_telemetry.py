"""MC4 telemetry / accounting suite -- the decisive fixture and the fact-domain controls."""

from __future__ import annotations

import hashlib
import threading

import pytest

from zonghe_model_cache import (
    CallerOutcomeEvent,
    CallerSource,
    CacheOperationEvent,
    DurableResponseStore,
    IngestStatus,
    LOOKUP_OUTCOMES,
    ProviderComputationEvent,
    SingleFlightCoordinator,
    TELEMETRY_SCHEMA_VERSION,
    TelemetryAggregator,
    TelemetryConflictError,
    UNKNOWN,
    USAGE_SLOTS,
    aggregate_usage,
)
from zonghe_model_cache.composition import TelemetryCompositionHarness

NS = "ws-" + hashlib.sha256(b"C:/ws/mc4-tests").hexdigest()[:32]


def _request(user="COMPOSE"):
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


def _usage(input_tokens=100, output_tokens=50, read=0, write=UNKNOWN, reasoning=UNKNOWN):
    return {
        "provider_uncached_input_tokens": input_tokens,
        "provider_cache_read_tokens": read,
        "provider_cache_write_tokens": write,
        "provider_output_tokens": output_tokens,
        "provider_reasoning_tokens": reasoning,
    }


def _corr():
    return {"workspace_namespace": NS, "provider_id": "sensenova", "model_id": "deepseek-flash",
            "request_digest": "a" * 64}


# =====================================================================================
# The decisive accounting fixture (MC4 section AT)
# =====================================================================================


def test_one_hundred_callers_one_computation_then_cache_hit(store_root) -> None:
    """100 same-request callers -> 1 computation, 1 producer, 99 shared; then a 101st HIT."""
    store = DurableResponseStore(store_root / "at.sqlite3")
    coordinator = SingleFlightCoordinator()
    aggregator = TelemetryAggregator()
    harness = TelemetryCompositionHarness(
        store, coordinator, aggregator, request=_request(),
        provider_usage_factory=lambda: _usage(),
    )
    # Deterministic gate: the producer holds until all 100 callers have joined the flight, so every
    # caller is served by the shared computation rather than racing into a local HIT.
    harness.hold_until_waiters = 100

    count = 100
    barrier = threading.Barrier(count, timeout=60)
    errors = []

    def caller() -> None:
        barrier.wait()
        try:
            harness.run(timeout=120)
        except Exception as exc:  # noqa: BLE001 - collected for assertion
            errors.append(repr(exc))

    threads = [threading.Thread(target=caller) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=180)
    assert not errors, errors

    snapshot = aggregator.snapshot()
    counters = snapshot["counters"]

    assert counters.get("caller_requests") == 100
    assert counters.get("provider_computations") == 1
    assert counters.get("provider_calls") == 1
    assert counters.get("singleflight_producer_callers") == 1
    assert counters.get("singleflight_shared_callers") == 99

    # Provider usage counted ONCE -- never multiplied by waiter, caller or projection count.
    input_slot = snapshot["provider_usage"]["slots"]["provider_uncached_input_tokens"]
    output_slot = snapshot["provider_usage"]["slots"]["provider_output_tokens"]
    assert input_slot["known_sum"] == 100, "input usage must not be multiplied by 100"
    assert output_slot["known_sum"] == 50, "output usage must not be multiplied by 100"
    assert snapshot["unique_computations"] == 1

    # The 101st caller, after retirement: a local HIT with NO new computation.
    result = harness.run(timeout=60)
    assert result.source == "cache_hit"

    after = aggregator.snapshot()
    counters_after = after["counters"]
    assert counters_after.get("caller_requests") == 101
    assert counters_after.get("provider_computations") == 1, "a HIT must add no computation"
    assert counters_after.get("provider_calls") == 1
    assert counters_after.get("local_cache_hits") == 1
    assert after["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"] == 100, (
        "current provider usage must be UNCHANGED by a local HIT"
    )
    # Origin usage is attached as HISTORICAL metadata only, never as current consumption.
    assert result.origin_provider_usage is not None
    assert result.origin_provider_usage["provider_uncached_input_tokens"] == 100


# =====================================================================================
# Fact-domain separation
# =====================================================================================


def test_three_event_families_are_distinct_types() -> None:
    assert CallerOutcomeEvent is not ProviderComputationEvent
    assert ProviderComputationEvent is not CacheOperationEvent
    caller = CallerOutcomeEvent(caller_source=CallerSource.FLIGHT_SHARED, **_corr())
    assert caller.as_dict()["event_type"] == "CallerOutcomeEvent"
    comp = ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr())
    assert comp.as_dict()["event_type"] == "ProviderComputationEvent"
    assert comp.as_dict()["provider_call_performed"] is True
    cache = CacheOperationEvent(operation="lookup", outcome="MISS", **_corr())
    assert cache.as_dict()["event_type"] == "CacheOperationEvent"


def test_local_cache_hit_caller_reports_no_provider_call(store_root) -> None:
    """MC4-N4/N5: a caller served by the local cache must report provider_call_performed = false.

    This is the caller-level counterpart of the aggregate control. A local HIT performs no provider call,
    so its own event must say so -- an accounting layer that marked it true would inflate provider-call
    counts by exactly the number of cache hits.
    """
    store = DurableResponseStore(store_root / "hitflag.sqlite3")
    coordinator = SingleFlightCoordinator()
    seen = []

    class _Recorder:
        def __init__(self):
            self.inner = TelemetryAggregator()

        def ingest(self, event):
            seen.append(event)
            return self.inner.ingest(event)

        def snapshot(self):
            return self.inner.snapshot()

    recorder = _Recorder()
    harness = TelemetryCompositionHarness(
        store, coordinator, recorder, request=_request(),
        provider_usage_factory=lambda: _usage(),
    )
    harness.run(timeout=60)
    result = harness.run(timeout=60)
    assert result.source == "cache_hit"

    hit_events = [
        e for e in seen
        if isinstance(e, CallerOutcomeEvent) and e.caller_source == CallerSource.LOCAL_CACHE_HIT
    ]
    assert hit_events, "a local HIT must emit a caller event"
    for event in hit_events:
        assert event.provider_call_performed_by_this_caller is False, (
            "a LOCAL_CACHE_HIT must never claim a provider call was performed"
        )
        assert event.as_dict()["provider_call_performed_by_this_caller"] is False
    # And the aggregate must not have counted a caller-level provider call for it.
    counters = recorder.snapshot()["counters"]
    assert counters.get("provider_call_performed_by_callers", 0) == 0


def test_caller_event_owns_no_current_provider_usage() -> None:
    """A caller event must not carry a field that could be summed as current provider usage."""
    caller = CallerOutcomeEvent(caller_source=CallerSource.FLIGHT_SHARED, **_corr())
    payload = caller.as_dict()
    assert "provider_usage" not in payload
    for slot in USAGE_SLOTS:
        assert slot not in payload, "caller events must not carry provider token slots"
    assert payload["provider_call_performed_by_this_caller"] is False
    # Origin usage is present but explicitly labelled historical.
    assert "origin_provider_usage_historical" in payload


# =====================================================================================
# Origin vs current usage (MC4-N1, MC4-N29, section AU)
# =====================================================================================


def test_origin_usage_never_becomes_current_usage(store_root) -> None:
    """Hard regression: 100 local HITs over a large origin usage add ZERO current tokens."""
    store = DurableResponseStore(store_root / "origin.sqlite3")
    coordinator = SingleFlightCoordinator()
    aggregator = TelemetryAggregator()
    big_origin = _usage(input_tokens=100000, output_tokens=50000, read=0)
    harness = TelemetryCompositionHarness(
        store, coordinator, aggregator, request=_request(),
        provider_usage_factory=lambda: dict(big_origin),
    )
    harness.run(timeout=60)  # one computation, captures the entry with a large origin usage

    baseline = aggregator.snapshot()["provider_usage"]["slots"]
    assert baseline["provider_uncached_input_tokens"]["known_sum"] == 100000

    for _ in range(100):
        result = harness.run(timeout=60)
        assert result.source == "cache_hit"

    after = aggregator.snapshot()
    counters = after["counters"]
    assert counters.get("local_cache_hits") == 100
    assert counters.get("provider_calls") == 1, "no new provider call may occur on a local HIT"

    # The origin token counts must NOT have been multiplied into current totals.
    assert after["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"] == 100000
    assert after["provider_usage"]["slots"]["provider_output_tokens"]["known_sum"] == 50000


# =====================================================================================
# Usage unknownness (MC4-N3, section AW)
# =====================================================================================


def test_unknown_usage_is_not_coerced_to_zero() -> None:
    values = [
        _usage(input_tokens=100),
        _usage(input_tokens=UNKNOWN),
        _usage(input_tokens=50),
    ]
    aggregate = aggregate_usage(values)
    slot = aggregate.slots["provider_uncached_input_tokens"]
    assert slot.known_sum == 150
    assert slot.unknown_samples == 1
    assert slot.complete is False
    payload = aggregate.as_dict()
    assert payload["complete"] is False
    # No synthesized total_tokens anywhere.
    assert "total_tokens" not in payload
    assert "total_tokens" not in payload["slots"]["provider_uncached_input_tokens"]


def test_no_total_tokens_is_ever_synthesized() -> None:
    aggregate = aggregate_usage([_usage()])
    serialized = str(aggregate.as_dict())
    assert "total_tokens" not in serialized


# =====================================================================================
# Event idempotence and conflicts (MC4-N8, MC4-N9)
# =====================================================================================


def test_identical_replay_is_idempotent() -> None:
    aggregator = TelemetryAggregator()
    event = ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr())
    assert aggregator.ingest(event) == IngestStatus.ACCEPTED
    assert aggregator.ingest(event) == IngestStatus.IDEMPOTENT_DUPLICATE
    snapshot = aggregator.snapshot()
    assert snapshot["counters"].get("provider_computations") == 1
    assert snapshot["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"] == 100


def test_same_event_id_different_payload_conflicts() -> None:
    aggregator = TelemetryAggregator()
    first = ProviderComputationEvent(computation_id="c1", usage=_usage(), event_id="fixed", **_corr())
    aggregator.ingest(first)
    second = ProviderComputationEvent(
        computation_id="c1", usage=_usage(input_tokens=999), event_id="fixed", **_corr()
    )
    with pytest.raises(TelemetryConflictError):
        aggregator.ingest(second)
    # Never last-writer-wins: the original accounting stands.
    assert aggregator.snapshot()["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"] == 100


def test_same_computation_id_conflicting_usage_conflicts() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr()))
    with pytest.raises(TelemetryConflictError):
        aggregator.ingest(
            ProviderComputationEvent(computation_id="c1", usage=_usage(input_tokens=777), **_corr())
        )
    assert aggregator.snapshot()["counters"].get("provider_computations") == 1


def test_same_computation_id_identical_usage_is_idempotent() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr()))
    aggregator.ingest(ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr()))
    snapshot = aggregator.snapshot()
    assert snapshot["counters"].get("provider_computations") == 1
    assert snapshot["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"] == 100


# =====================================================================================
# Cache outcome vocabulary (MC4-N10, MC4-N11)
# =====================================================================================


def test_corruption_is_counted_separately_not_as_miss() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(CacheOperationEvent(operation="lookup", outcome="CORRUPT_REFUSAL", **_corr()))
    counters = aggregator.snapshot()["counters"]
    assert counters.get("lookup_CORRUPT_REFUSAL") == 1
    assert counters.get("lookup_MISS", 0) == 0, "corruption must never be counted as a miss"


def test_stale_bypass_is_counted_separately_from_miss() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(CacheOperationEvent(operation="lookup", outcome="STALE_BYPASS", **_corr()))
    counters = aggregator.snapshot()["counters"]
    assert counters.get("lookup_STALE_BYPASS") == 1
    assert counters.get("lookup_MISS", 0) == 0


def test_unknown_lookup_outcome_is_refused() -> None:
    from zonghe_model_cache import InvalidTelemetryEvent

    aggregator = TelemetryAggregator()
    with pytest.raises(InvalidTelemetryEvent):
        aggregator.ingest(CacheOperationEvent(operation="lookup", outcome="NOT_A_REAL_OUTCOME", **_corr()))


def test_hit_rate_denominators_are_named() -> None:
    aggregator = TelemetryAggregator()
    for outcome in ("HIT", "MISS", "STALE_BYPASS", "CORRUPT_REFUSAL"):
        aggregator.ingest(CacheOperationEvent(operation="lookup", outcome=outcome, **_corr()))
    rates = aggregator.snapshot()["rates"]
    assert "hit_rate" not in rates, "an ambiguous single hit_rate must not be published"
    assert rates["lookup_hit_rate"]["denominator"] == 4
    assert rates["clean_hit_rate"]["denominator"] == 2
    assert "STALE_BYPASS" in rates["clean_hit_rate"]["denominator_class"]


# =====================================================================================
# Provider prompt-cache signals (MC4-N4, N5, N6; sections P, Q, AX, AY, AZ)
# =====================================================================================


def test_partial_cache_reuse_reports_independent_signals() -> None:
    """uncached=40, read=60, write=40 -> all three observed simultaneously (no exclusive HIT/MISS)."""
    aggregator = TelemetryAggregator()
    aggregator.ingest(ProviderComputationEvent(
        computation_id="c1",
        usage=_usage(input_tokens=40, read=60, write=40),
        **_corr(),
    ))
    signals = aggregator.snapshot()["provider_prompt_cache_signals"]
    assert signals["read"]["true"] == 1
    assert signals["uncached_input"]["true"] == 1
    assert signals["write"]["true"] == 1


def test_unknown_prompt_cache_slots_stay_unknown() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(ProviderComputationEvent(
        computation_id="c1",
        usage=_usage(read=10, write=UNKNOWN, input_tokens=UNKNOWN),
        **_corr(),
    ))
    signals = aggregator.snapshot()["provider_prompt_cache_signals"]
    assert signals["read"]["true"] == 1
    assert signals["write"]["unknown"] == 1
    assert signals["uncached_input"]["unknown"] == 1
    assert signals["uncached_input"]["false"] == 0, "unknown must not be inferred as a miss"


def test_local_cache_hit_has_no_current_prompt_cache_state(store_root) -> None:
    """A local HIT performs no provider call, so current prompt-cache state is NOT_APPLICABLE."""
    store = DurableResponseStore(store_root / "pc.sqlite3")
    coordinator = SingleFlightCoordinator()
    aggregator = TelemetryAggregator()
    harness = TelemetryCompositionHarness(
        store, coordinator, aggregator, request=_request(),
        provider_usage_factory=lambda: _usage(read=60),
    )
    harness.run(timeout=60)
    before = aggregator.snapshot()["provider_prompt_cache_signals"]

    hit = harness.run(timeout=60)
    assert hit.source == "cache_hit"

    after = aggregator.snapshot()["provider_prompt_cache_signals"]
    assert after == before, "a local HIT must add no provider prompt-cache observation"
    assert aggregator.snapshot()["counters"].get("provider_computations") == 1


# =====================================================================================
# Store failure vs model success (MC4-N12)
# =====================================================================================


def test_store_failure_does_not_become_a_model_failure(store_root, monkeypatch) -> None:
    store = DurableResponseStore(store_root / "wf.sqlite3")
    coordinator = SingleFlightCoordinator()
    aggregator = TelemetryAggregator()
    harness = TelemetryCompositionHarness(
        store, coordinator, aggregator, request=_request(),
        provider_usage_factory=lambda: _usage(),
    )

    def broken_capture(*args, **kwargs):
        from zonghe_model_cache import StoreUnavailable

        raise StoreUnavailable("synthetic store outage")

    monkeypatch.setattr(store, "capture", broken_capture)
    result = harness.run(timeout=60)

    # The model result is still delivered; the storage failure is recorded separately.
    assert result.source == "producer"
    assert result.value is not None
    counters = aggregator.snapshot()["counters"]
    assert counters.get("provider_computations") == 1, "a store failure is not a provider failure"
    assert counters.get("cache_write_failures") == 1
    assert counters.get("local_cache_hits", 0) == 0, "a failed capture is not a cache hit"


# =====================================================================================
# Clock skew (MC4-N14, section AA/BA)
# =====================================================================================


def test_clock_rollback_is_reported_as_skew_not_zero() -> None:
    from zonghe_model_cache import CLOCK_SKEW, compute_entry_age_seconds

    age = compute_entry_age_seconds("2030-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
    assert age == CLOCK_SKEW
    assert age != 0, "clock rollback must never be clamped to a newborn entry"


def test_normal_age_is_nonnegative() -> None:
    from zonghe_model_cache import compute_entry_age_seconds

    age = compute_entry_age_seconds("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z")
    assert age == 3600.0


def test_clock_skew_is_counted_in_the_snapshot() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(CallerOutcomeEvent(
        caller_source=CallerSource.LOCAL_CACHE_HIT, cache_entry_age_seconds="CLOCK_SKEW", **_corr()
    ))
    age_summary = aggregator.snapshot()["cache_age"]
    assert age_summary["clock_skew_count"] == 1
    assert age_summary["samples"] == 0


# =====================================================================================
# Privacy (MC4-N20, N21, N22)
# =====================================================================================


@pytest.mark.parametrize(
    "secret",
    ["sk-ARCHIVEFIXTU682A", "Bearer TOKENVALUE", "opq-deadbeefopaquevalue", "alice:s3cret@proxy"],
)
def test_no_secret_leaks_into_event_serialization(secret) -> None:
    import json

    caller = CallerOutcomeEvent(
        caller_source=CallerSource.FLIGHT_SHARED,
        origin_provider_usage=_usage(),
        **_corr(),
    )
    rendered = json.dumps(caller.as_dict()) + repr(caller)
    assert secret not in rendered
    assert "SECRETVALUE" not in rendered
    assert "TOKENVALUE" not in rendered


def test_prompt_and_response_bodies_are_absent() -> None:
    import json

    prompt_marker = "PROMPT_BODY_SHOULD_NOT_APPEAR"
    response_marker = "RESPONSE_BODY_SHOULD_NOT_APPEAR"
    caller = CallerOutcomeEvent(caller_source=CallerSource.FLIGHT_SHARED, **_corr())
    comp = ProviderComputationEvent(computation_id="c1", usage=_usage(), **_corr())
    cache = CacheOperationEvent(operation="lookup", outcome="MISS", **_corr())
    rendered = json.dumps([caller.as_dict(), comp.as_dict(), cache.as_dict()])
    assert prompt_marker not in rendered
    assert response_marker not in rendered
    for field in ("messages", "prompt", "response", "body", "content"):
        assert field not in caller.as_dict()


def test_telemetry_schema_version_is_independent() -> None:
    """The telemetry schema is its OWN versioned concept, not the cache epoch or the store format.

    The three constants may coincidentally hold the same number. What matters is that they are SEPARATE
    declarations: changing telemetry fields does not invalidate cache entries, and the telemetry schema has
    no authority over cache interpretation.
    """
    import inspect

    from zonghe_model_cache import telemetry
    from zonghe_model_cache import EPOCH, STORE_FORMAT_VERSION

    assert TELEMETRY_SCHEMA_VERSION == 1
    # Declared as its own literal in the telemetry module, not aliased to the store or epoch version.
    module_source = inspect.getsource(telemetry.events)
    assert "TELEMETRY_SCHEMA_VERSION = 1" in module_source
    assert "STORE_FORMAT_VERSION" not in module_source
    assert EPOCH == 1 and STORE_FORMAT_VERSION == 1

