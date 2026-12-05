"""MC4 independent accounting verification.

The decisive fixture is re-run, its raw events are exported, and an INDEPENDENT verifier recomputes the
accounting vector without importing the production aggregator. Disagreement is a RED.
"""

from __future__ import annotations

import hashlib
import threading

import pytest

from reference.telemetry_verifier import recompute, verify_against_snapshot

from zonghe_model_cache import (
    DurableResponseStore,
    SingleFlightCoordinator,
    TelemetryAggregator,
    UNKNOWN,
)
from zonghe_model_cache.composition import TelemetryCompositionHarness

NS = "ws-" + hashlib.sha256(b"C:/ws/mc4-independent").hexdigest()[:32]


def _request():
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "INDEPENDENT"},
        ],
        "stream": False,
    }


def _usage():
    return {
        "provider_uncached_input_tokens": 40,
        "provider_cache_read_tokens": 60,
        "provider_cache_write_tokens": 40,
        "provider_output_tokens": 50,
        "provider_reasoning_tokens": UNKNOWN,
    }


class _RecordingCollector:
    """A collector that records serialized events, so the verifier sees exactly what production saw."""

    def __init__(self):
        self.events = []
        self._lock = threading.Lock()
        self._inner = TelemetryAggregator()

    def ingest(self, event):
        with self._lock:
            self.events.append(event.as_dict())
        return self._inner.ingest(event)

    def snapshot(self):
        return self._inner.snapshot()


@pytest.fixture
def independent_run(store_root):
    def build(count=100):
        store = DurableResponseStore(store_root / ("ind" + str(count) + ".sqlite3"))
        collector = _RecordingCollector()
        harness = TelemetryCompositionHarness(
            store, SingleFlightCoordinator(), collector, request=_request(),
            provider_usage_factory=_usage,
        )
        harness.hold_until_waiters = count
        barrier = threading.Barrier(count, timeout=60)
        errors = []

        def caller():
            barrier.wait()
            try:
                harness.run(timeout=120)
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

        threads = [threading.Thread(target=caller) for _ in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=180)
        assert not errors, errors
        return harness, collector

    return build


def test_independent_verifier_agrees_with_production(independent_run) -> None:
    harness, collector = independent_run(100)
    snapshot = collector.snapshot()
    report = verify_against_snapshot(collector.events, snapshot)
    assert report["ok"], report["mismatches"]

    mine = report["independent"]
    assert mine["caller_requests"] == 100
    assert mine["provider_computations"] == 1
    assert mine["provider_calls"] == 1
    assert mine["singleflight_producer_callers"] == 1
    assert mine["singleflight_shared_callers"] == 99
    assert mine["usage"]["provider_uncached_input_tokens"]["known_sum"] == 40
    assert mine["usage"]["provider_output_tokens"]["known_sum"] == 50
    assert mine["usage"]["provider_reasoning_tokens"]["unknown_samples"] == 1


def test_independent_verifier_tracks_the_101st_cache_hit(independent_run) -> None:
    harness, collector = independent_run(100)
    before = collector.snapshot()
    before_usage = before["provider_usage"]["slots"]["provider_uncached_input_tokens"]["known_sum"]

    result = harness.run(timeout=60)
    assert result.source == "cache_hit"

    after = collector.snapshot()
    report = verify_against_snapshot(collector.events, after)
    assert report["ok"], report["mismatches"]

    mine = report["independent"]
    assert mine["caller_requests"] == 101
    assert mine["provider_computations"] == 1, "a cache HIT must not add a computation"
    assert mine["local_cache_hits"] == 1
    assert mine["usage"]["provider_uncached_input_tokens"]["known_sum"] == before_usage
    # Origin usage is attached historically and is NOT current consumption.
    assert mine["origin_usage_attached"] >= 1


def test_independent_verifier_reds_on_a_planted_accounting_error(independent_run) -> None:
    """The verifier must be able to disagree. A planted tampered snapshot is detected."""
    harness, collector = independent_run(20)
    snapshot = collector.snapshot()

    tampered = dict(snapshot)
    counters = dict(snapshot["counters"])
    counters["provider_computations"] = 99  # planted accounting error
    tampered["counters"] = counters

    report = verify_against_snapshot(collector.events, tampered)
    assert report["ok"] is False, "the verifier must RED on a tampered aggregate"
    fields = {m["field"] for m in report["mismatches"]}
    assert "provider_computations" in fields


def test_independent_verifier_rejects_a_double_counted_computation(independent_run) -> None:
    harness, collector = independent_run(10)
    computation = next(e for e in collector.events if e["event_type"] == "ProviderComputationEvent")
    with pytest.raises(AssertionError):
        recompute(collector.events + [computation])
