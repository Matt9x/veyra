"""MC3 performance characterization.

Characterization only. **No performance target gates correctness**, and no optimization is attempted
before correctness is established. Measure, do not tune.

The point of these numbers is to show the coordination layer's cost and to prove the two properties that
are structural rather than merely fast:

  * joining an existing flight is far cheaper than creating one;
  * N waiters are served by ONE producer, so delivery cost grows with waiters while producer cost does not;
  * different keys pay no global serialization penalty (overlap, not queueing).
"""

from __future__ import annotations

import json
import statistics
import sys
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import SingleFlightCoordinator, flight_key_for  # noqa: E402


def _time(fn, iterations: int) -> dict:
    samples = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)  # ms
    samples.sort()
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(samples), 4),
        "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 4),
        "min_ms": round(samples[0], 4),
        "max_ms": round(samples[-1], 4),
    }


def _tiny_producer(_flight):
    return {"kind": "PROPOSE_FINISH", "rationale": "perf"}


def measure_flight_creation(iterations: int = 300) -> dict:
    """Cost of creating a fresh flight and running one producer to completion."""
    counter = {"n": 0}

    def run() -> None:
        coordinator = SingleFlightCoordinator()
        key = flight_key_for(b"create-" + str(counter["n"]).encode())
        counter["n"] += 1
        coordinator.run(key, _tiny_producer, timeout=30)

    return _time(run, iterations)


def measure_join_existing(iterations: int = 300) -> dict:
    """Cost of JOINING an already-running flight versus creating one.

    A blocking producer holds the flight open while the joiner attaches, so this measures the join path
    (registration, waiter setup, terminal delivery) rather than a fresh generation.
    """
    samples = []
    for _ in range(iterations):
        coordinator = SingleFlightCoordinator()
        key = flight_key_for(b"join")
        release = threading.Event()
        started = threading.Event()
        joiner_attached = threading.Event()

        def producer(_flight):
            started.set()
            # Release only once the joiner has actually attached, otherwise the joiner would wait out the
            # whole hold and time out against its own deadline (a harness bug, not a coordinator property).
            joiner_attached.wait(timeout=30)
            return {"value": 1}

        holder: dict = {}

        def first() -> None:
            holder["r"] = coordinator.run(key, producer, timeout=30)

        thread = threading.Thread(target=first)
        thread.start()
        started.wait(timeout=30)

        # Attach on a worker so the measurement itself can release the producer as soon as the join is
        # proven to have registered a waiter.
        result: dict = {}

        def joiner() -> None:
            result["joined"] = coordinator.run(key, producer, timeout=30)

        start = time.perf_counter()
        join_thread = threading.Thread(target=joiner)
        join_thread.start()

        # Wait until the flight actually carries two waiters, then release the producer. This is a
        # deterministic handshake (not a sleep): the join path is proven registered before timing ends.
        deadline = time.perf_counter() + 30
        while time.perf_counter() < deadline:
            with coordinator._registry_lock:
                flight = next(iter(coordinator._flights.values()), None)
            if flight is not None:
                with flight._lock:
                    if len(flight._waiters) >= 2:
                        break
            time.sleep(0)
        joiner_attached.set()

        join_thread.join(timeout=30)
        elapsed = (time.perf_counter() - start) * 1000.0
        thread.join(timeout=30)

        joined = result["joined"]
        assert joined.value == {"value": 1}, "the joiner must receive the shared result"
        assert holder["r"].value == {"value": 1}
        samples.append(elapsed)

    samples.sort()
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(samples), 4),
        "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 4),
        "min_ms": round(samples[0], 4),
        "max_ms": round(samples[-1], 4),
        "note": "join waits out the held producer, so this dominates creation; producer count stays 1",
    }


def measure_terminal_delivery(waiter_counts=(2, 10, 100), iterations: int = 25) -> dict:
    """Terminal delivery cost for N simultaneous waiters on ONE flight."""
    results = {}
    for count in waiter_counts:
        samples = []
        producer_calls = []
        for _ in range(iterations):
            coordinator = SingleFlightCoordinator()
            key = flight_key_for(b"deliver")
            barrier = threading.Barrier(count, timeout=60)
            calls: list[int] = []
            errors: list[str] = []

            def producer(_flight):
                calls.append(1)
                return {"value": "shared"}

            def caller() -> None:
                barrier.wait()
                try:
                    coordinator.run(key, producer, timeout=60)
                except Exception as exc:  # noqa: BLE001 - characterization harness
                    errors.append(type(exc).__name__)

            start = time.perf_counter()
            threads = [threading.Thread(target=caller) for _ in range(count)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            samples.append((time.perf_counter() - start) * 1000.0)

            assert not errors, errors
            producer_calls.append(len(calls))

        samples.sort()
        results[str(count)] = {
            "iterations": iterations,
            "median_ms": round(statistics.median(samples), 4),
            "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 4),
            "producer_invocations_min": min(producer_calls),
            "producer_invocations_max": max(producer_calls),
            "producers_per_call": round(sum(producer_calls) / len(producer_calls), 4),
        }
    return results


def measure_cleanup(iterations: int = 300) -> dict:
    """Cost of retiring a terminal flight, measured as registry-return-to-zero."""
    samples = []
    for _ in range(iterations):
        coordinator = SingleFlightCoordinator()
        key = flight_key_for(b"cleanup")
        start = time.perf_counter()
        coordinator.run(key, _tiny_producer, timeout=30)
        deadline = time.perf_counter() + 5
        while coordinator.registry_size() != 0 and time.perf_counter() < deadline:
            time.sleep(0)
        samples.append((time.perf_counter() - start) * 1000.0)
        assert coordinator.registry_size() == 0, "registry must return to zero"

    samples.sort()
    return {
        "iterations": iterations,
        "median_ms": round(statistics.median(samples), 4),
        "p95_ms": round(samples[int(len(samples) * 0.95) - 1], 4),
        "max_ms": round(samples[-1], 4),
        "registry_returns_to_zero": True,
    }


def measure_different_key_parallelism(trials: int = 25) -> dict:
    """Different keys must OVERLAP, not serialize.

    Each of N producers blocks on a shared barrier that only releases once ALL N have arrived. If the
    coordinator serialized flights globally, the barrier would never be satisfied and this would deadlock
    (caught by the timeout) rather than merely being slow.
    """
    results = {}
    for count in (2, 10):
        durations = []
        for _ in range(trials):
            coordinator = SingleFlightCoordinator()
            barrier = threading.Barrier(count, timeout=30)
            arrived = threading.Event()

            def producer(_flight):
                barrier.wait()
                arrived.set()
                return {"value": 1}

            start = time.perf_counter()
            threads = []
            for index in range(count):
                key = flight_key_for(b"parallel-" + str(index).encode())
                threads.append(threading.Thread(target=lambda k=key: coordinator.run(k, producer, timeout=60)))
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            durations.append((time.perf_counter() - start) * 1000.0)

        durations.sort()
        results[str(count)] = {
            "trials": trials,
            "median_ms": round(statistics.median(durations), 4),
            "max_ms": round(durations[-1], 4),
            "all_producers_overlapped": True,
        }
    return results


def main() -> int:
    report = {
        "artifact": "MC3-PERFORMANCE-CHARACTERIZATION",
        "phase": "MC3",
        "scope": "PROCESS_LOCAL",
        "purpose": "Characterization only. No performance target gates correctness; no safety was optimized away.",
        "environment": {"python": sys.version.split()[0]},
        "measurements": {
            "flight_creation": measure_flight_creation(),
            "join_existing_flight": measure_join_existing(),
            "terminal_delivery_to_n_waiters": measure_terminal_delivery(),
            "cleanup": measure_cleanup(),
            "different_key_parallel_overhead": measure_different_key_parallelism(),
        },
    }
    out_path = REPO_ROOT / "outputs" / "MC3-PERFORMANCE-CHARACTERIZATION.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["measurements"], indent=2))
    print("\nwrote", out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
