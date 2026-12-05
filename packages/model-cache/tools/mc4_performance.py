"""MC4 performance characterization.

Measures ONLY: event construction, event ingestion, snapshot aggregation, and 100-caller composition
overhead. **No performance gate.** No optimization that weakens accounting truth.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (  # noqa: E402
    CallerOutcomeEvent,
    CallerSource,
    DurableResponseStore,
    ProviderComputationEvent,
    SingleFlightCoordinator,
    TelemetryAggregator,
    UNKNOWN,
)
from zonghe_model_cache.composition import TelemetryCompositionHarness  # noqa: E402

NS = "ws-" + hashlib.sha256(b"C:/ws/mc4-perf").hexdigest()[:32]


def _corr():
    return {"workspace_namespace": NS, "provider_id": "p", "model_id": "m", "request_digest": "a" * 64}


def _usage():
    return {"provider_uncached_input_tokens": 100, "provider_cache_read_tokens": 0,
            "provider_cache_write_tokens": UNKNOWN, "provider_output_tokens": 50,
            "provider_reasoning_tokens": UNKNOWN}


def _time(fn, iterations):
    samples = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    samples.sort()
    return {"iterations": iterations, "median_ms": round(statistics.median(samples), 5),
            "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 5), "max_ms": round(samples[-1], 5)}


def measure_construction(iterations=2000):
    def build():
        CallerOutcomeEvent(caller_source=CallerSource.FLIGHT_SHARED, **_corr())
    return _time(build, iterations)


def measure_ingestion(iterations=2000):
    aggregator = TelemetryAggregator()
    counter = {"n": 0}

    def ingest():
        counter["n"] += 1
        aggregator.ingest(CallerOutcomeEvent(
            caller_source=CallerSource.FLIGHT_SHARED, event_id="e" + str(counter["n"]), **_corr()
        ))
    return _time(ingest, iterations)


def measure_snapshot(events=1000, iterations=200):
    aggregator = TelemetryAggregator()
    for i in range(events):
        aggregator.ingest(ProviderComputationEvent(
            computation_id="c" + str(i), usage=_usage(), event_id="e" + str(i), **_corr()
        ))
    return _time(aggregator.snapshot, iterations)


def measure_composition_100(trials=5):
    durations = []
    for _ in range(trials):
        tmp = Path(tempfile.mkdtemp())
        store = DurableResponseStore(tmp / "p.sqlite3")
        aggregator = TelemetryAggregator()
        request = {
            "cache_contract_epoch": 1, "workspace_namespace": NS, "provider_id": "p", "model_id": "m",
            "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}],
            "stream": False,
        }
        harness = TelemetryCompositionHarness(
            store, SingleFlightCoordinator(), aggregator, request=request,
            provider_usage_factory=_usage,
        )
        harness.hold_until_waiters = 100
        barrier = threading.Barrier(100, timeout=60)

        def caller():
            barrier.wait()
            harness.run(timeout=120)

        start = time.perf_counter()
        threads = [threading.Thread(target=caller) for _ in range(100)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=180)
        durations.append((time.perf_counter() - start) * 1000.0)
    durations.sort()
    return {"trials": trials, "median_ms": round(statistics.median(durations), 3),
            "max_ms": round(durations[-1], 3), "callers": 100}


def main():
    report = {
        "artifact": "MC4-PERFORMANCE-CHARACTERIZATION",
        "phase": "MC4",
        "purpose": "Characterization only. No performance gate; no optimization that weakens accounting truth.",
        "measurements": {
            "event_construction": measure_construction(),
            "event_ingestion": measure_ingestion(),
            "snapshot_aggregation_1000_events": measure_snapshot(),
            "composition_100_callers": measure_composition_100(),
        },
    }
    out = REPO_ROOT / "outputs" / "MC4-PERFORMANCE-CHARACTERIZATION.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["measurements"], indent=2))
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
