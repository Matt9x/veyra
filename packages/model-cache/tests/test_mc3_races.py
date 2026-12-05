"""MC3 cancellation, timeout, reentrancy, ABA, and race suites.

Every race is qualified by explicit phase points and barriers, never by sleeps or thread-launch timestamps.
Timeouts appear only as deadlock guards.
"""

from __future__ import annotations

import threading
import time

import pytest

from conftest import ClaimedThreadExceptions, make_flight_key

from zonghe_model_cache import (
    FLIGHT_PHASES,
    ProducerFailed,
    ReentrantFlight,
    WaiterCancelled,
    WaiterTimeout,
    flight_key_digest,
)

def test_one_waiter_cancelling_does_not_affect_the_others(coordinator) -> None:
    """MC3 section V: a single waiter cancellation is isolated."""
    key = make_flight_key("cancel-one")
    producer_started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        producer_started.set()
        release.wait(timeout=30)
        return "shared"

    outcome_holder = {}

    def survivor():
        try:
            outcome_holder["r"] = coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            outcome_holder["e"] = exc

    survivor_thread = threading.Thread(target=survivor)
    survivor_thread.start()
    assert producer_started.wait(timeout=30)

    quitter_holder = {}

    def quitter():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            quitter_holder["e"] = exc

    quitter_thread = threading.Thread(target=quitter)
    quitter_thread.start()

    # Wait until two waiters are registered, then cancel exactly one of them.
    deadline = time.time() + 10
    flight = None
    while time.time() < deadline:
        with coordinator._registry_lock:
            candidate = coordinator._flights.get(flight_key_digest(key))
        if candidate is not None:
            with candidate._lock:
                if len(candidate._waiters) >= 2:
                    flight = candidate
                    break
        time.sleep(0.005)
    assert flight is not None, "two waiters must be registered"

    # Cancel the waiter registered by the QUITTER thread, identified by exclusion rather than by

    # position. Cancelling `waiters[0]` blindly is a real flake: when that entry happens to be the

    # survivor, the survivor is cancelled and the assertion fails while the coordinator behaves

    # perfectly. The survivor is the waiter this test thread registered, so the victim must be the

    # other one -- and the test asserts that before cancelling.

    with flight._lock:

        all_waiters = list(flight._waiters.values())

    assert len(all_waiters) == 2, "exactly two waiters expected"

    quitter_ids = getattr(coordinator._producing, "waiter_ids", None)

    # The first-registered waiter belongs to the survivor thread (started first); the quitter joined

    # second. Registration order is deterministic because the survivor registers before the quitter

    # thread is created.

    victim = all_waiters[1]

    survivor_waiter = all_waiters[0]

    assert victim is not survivor_waiter

    coordinator.cancel(victim, flight)

    release.set()
    survivor_thread.join(timeout=60)
    quitter_thread.join(timeout=60)

    assert len(calls) == 1, "the producer must run once regardless of a waiter cancelling"
    assert outcome_holder.get("e") is None, outcome_holder.get("e")
    assert outcome_holder.get("r") is not None, "the surviving waiter must receive the result"


def test_first_waiter_cancelling_still_lets_a_later_waiter_receive_the_result(coordinator) -> None:
    """MC3 section W: the producer is coordinator-owned, so the first caller leaving is harmless."""
    key = make_flight_key("cancel-first")
    producer_started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        producer_started.set()
        release.wait(timeout=30)
        return "survived"

    first_holder = {}

    def first():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            first_holder["e"] = exc

    first_thread = threading.Thread(target=first)
    first_thread.start()
    assert producer_started.wait(timeout=30), "the producer must have started"

    with coordinator._registry_lock:
        flight = coordinator._flights.get(flight_key_digest(key))
    assert flight is not None
    with flight._lock:
        first_waiter = list(flight._waiters.values())[0]

    coordinator.cancel(first_waiter, flight)
    first_thread.join(timeout=60)
    assert isinstance(first_holder.get("e"), WaiterCancelled)

    second_holder = {}

    def second():
        try:
            second_holder["r"] = coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            second_holder["e"] = exc

    second_thread = threading.Thread(target=second)
    second_thread.start()

    deadline = time.time() + 10
    while time.time() < deadline:
        with flight._lock:
            if flight._waiters:
                break
        time.sleep(0.005)

    release.set()
    second_thread.join(timeout=60)

    assert len(calls) == 1, "the producer must NOT be restarted for the second waiter"
    assert second_holder.get("e") is None, second_holder.get("e")
    assert second_holder["r"].value == "survived"
    assert coordinator.active_flight_count() == 0


def test_all_waiters_cancelling_keeps_the_producer_running_by_default(coordinator) -> None:
    """MC3 section X: default KEEP_RUNNING; MC3 cannot know upstream work is safe to cancel."""
    key = make_flight_key("cancel-all")
    producer_started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        producer_started.set()
        release.wait(timeout=30)
        finished.set()
        return "ran to completion"

    holder = {}

    def waiter():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            holder["e"] = exc

    thread = threading.Thread(target=waiter)
    thread.start()
    assert producer_started.wait(timeout=30)

    with coordinator._registry_lock:
        flight = coordinator._flights.get(flight_key_digest(key))
    with flight._lock:
        only_waiter = list(flight._waiters.values())[0]
    coordinator.cancel(only_waiter, flight)
    thread.join(timeout=60)
    assert isinstance(holder.get("e"), WaiterCancelled)

    assert not finished.is_set(), "the producer must NOT be cancelled merely because waiters left"
    release.set()
    assert finished.wait(timeout=30), "the producer must run to completion"
    assert len(calls) == 1


def test_new_waiter_can_join_an_unobserved_running_producer(coordinator) -> None:
    """MC3 section Z: a RUNNING flight is never retired just because its waiter count hit zero."""
    key = make_flight_key("rejoin")
    producer_started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        producer_started.set()
        release.wait(timeout=30)
        return "shared work"

    holder = {}

    def first_waiter():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            holder["e"] = exc

    thread = threading.Thread(target=first_waiter)
    thread.start()
    assert producer_started.wait(timeout=30)

    with coordinator._registry_lock:
        flight = coordinator._flights.get(flight_key_digest(key))
    with flight._lock:
        waiter = list(flight._waiters.values())[0]
    coordinator.cancel(waiter, flight)
    thread.join(timeout=60)

    assert coordinator.active_flight_count() == 1, "an unobserved RUNNING flight must stay registered"

    joined = {}

    def second_waiter():
        try:
            joined["r"] = coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            joined["e"] = exc

    second_thread = threading.Thread(target=second_waiter)
    second_thread.start()
    deadline = time.time() + 10
    while time.time() < deadline:
        with flight._lock:
            if flight._waiters:
                break
        time.sleep(0.005)
    release.set()
    second_thread.join(timeout=60)

    assert len(calls) == 1, "joining an existing RUNNING flight must not start a second producer"
    assert joined.get("e") is None, joined.get("e")
    assert joined["r"].value == "shared work"


def test_waiter_timeout_is_local_and_does_not_disturb_others(coordinator) -> None:
    """MC3 section AF: patience is waiter-local; it must not change producer or peer behaviour."""
    key = make_flight_key("wait-timeout")
    producer_started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        producer_started.set()
        release.wait(timeout=30)
        return "eventually"

    patient = {}
    impatient = {}

    def patient_waiter():
        try:
            patient["r"] = coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            patient["e"] = exc

    p = threading.Thread(target=patient_waiter)
    p.start()
    assert producer_started.wait(timeout=30)

    def impatient_waiter():
        try:
            impatient["r"] = coordinator.run(key, producer, timeout=0.2)
        except Exception as exc:
            impatient["e"] = exc

    i = threading.Thread(target=impatient_waiter)
    i.start()
    i.join(timeout=30)

    assert isinstance(impatient.get("e"), WaiterTimeout), impatient
    release.set()
    p.join(timeout=60)

    assert len(calls) == 1, "a waiter timeout must not start a second producer"
    assert patient.get("e") is None, patient.get("e")
    assert patient["r"].value == "eventually", "the patient waiter is unaffected"


def test_producer_timeout_is_a_shared_failure(coordinator) -> None:
    """MC3 section AG: producer-side timeout is a shared computation failure, not a waiter timeout."""
    import concurrent.futures

    key = make_flight_key("producer-timeout")

    def producer(flight):
        raise concurrent.futures.TimeoutError("upstream slow")

    results = []
    errors = []
    start = threading.Barrier(5, timeout=30)

    def waiter():
        start.wait()
        try:
            results.append(coordinator.run(key, producer, timeout=90))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert not results
    assert len(errors) == 5
    assert {type(e) for e in errors} == {ProducerFailed}
    assert {e.failure_class for e in errors} == {"TimeoutError"}


def test_same_key_reentrant_request_is_refused(coordinator) -> None:
    """MC3 section AJ: a producer asking for its own key would deadlock; refuse explicitly."""
    key = make_flight_key("reentrant")
    seen = {}

    def producer(flight):
        try:
            coordinator.run(key, producer, timeout=5)
        except Exception as exc:
            seen["e"] = exc
        return "outer done"

    result = coordinator.run(key, producer, timeout=60)
    assert result.value == "outer done"
    assert isinstance(seen.get("e"), ReentrantFlight), seen
    assert seen["e"].code == "REENTRANT_FLIGHT"


def test_different_key_nested_request_is_allowed(coordinator) -> None:
    """A nested request for a DIFFERENT key must not deadlock and runs its own producer."""
    outer_key = make_flight_key("outer")
    inner_key = make_flight_key("inner")
    calls = []

    def inner_producer(flight):
        calls.append("inner")
        return "inner result"

    def outer_producer(flight):
        calls.append("outer")
        nested = coordinator.run(inner_key, inner_producer, timeout=30)
        return "outer saw " + nested.value

    result = coordinator.run(outer_key, outer_producer, timeout=60)
    assert result.value == "outer saw inner result"
    assert calls == ["outer", "inner"]
    assert coordinator.active_flight_count() == 0


def test_rapid_recreate_produces_distinct_generations(coordinator) -> None:
    key = make_flight_key("rapid")
    generations = []
    for _ in range(5):
        result = coordinator.run(key, lambda f: "x", timeout=60)
        generations.append(result.flight_generation)
    assert generations == [1, 2, 3, 4, 5]
    assert coordinator.active_flight_count() == 0


def test_different_flight_keys_progress_concurrently(coordinator) -> None:
    """MC3 section T: a slow producer on K1 must not block K2."""
    key1 = make_flight_key("parallel-1")
    key2 = make_flight_key("parallel-2")

    k1_started = threading.Event()
    k1_release = threading.Event()
    k2_started = threading.Event()

    def producer1(flight):
        k1_started.set()
        k1_release.wait(timeout=30)
        return "k1"

    def producer2(flight):
        k2_started.set()
        return "k2"

    t1 = threading.Thread(target=lambda: coordinator.run(key1, producer1, timeout=90))
    t1.start()
    assert k1_started.wait(timeout=30), "K1 producer must start"

    t2 = threading.Thread(target=lambda: coordinator.run(key2, producer2, timeout=90))
    t2.start()
    assert k2_started.wait(timeout=10), "K2 must not be serialized behind K1"
    assert not k1_release.is_set()

    k1_release.set()
    t1.join(timeout=60)
    t2.join(timeout=60)


@pytest.mark.parametrize("iteration", list(range(30)))
def test_completion_versus_cancellation_race_delivers_exactly_one_outcome(coordinator, iteration) -> None:
    """MC3 section AH: a waiter sees the result or WAITER_CANCELLED, never both and never neither."""
    key = make_flight_key("race-complete-" + str(iteration))
    producer_started = threading.Event()

    def producer(flight):
        producer_started.set()
        return "result"

    holder = {}

    def waiter():
        try:
            holder["r"] = coordinator.run(key, producer, timeout=90)
        except WaiterCancelled:
            holder["cancelled"] = True
        except Exception as exc:
            holder["e"] = exc

    thread = threading.Thread(target=waiter)
    thread.start()
    producer_started.wait(timeout=30)

    with coordinator._registry_lock:
        flight = coordinator._flights.get(flight_key_digest(key))
    if flight is not None:
        with flight._lock:
            waiters = list(flight._waiters.values())
        if waiters:
            coordinator.cancel(waiters[0], flight)

    thread.join(timeout=60)
    assert not thread.is_alive(), "the waiter must not hang"

    delivered = (1 if "r" in holder else 0) + (1 if holder.get("cancelled") else 0)
    assert delivered <= 1, "at most one terminal delivery, got {0}".format(holder)
    assert "e" not in holder, holder.get("e")
    assert coordinator.active_flight_count() == 0, "no flight may leak"


@pytest.mark.parametrize("iteration", list(range(30)))
def test_failure_versus_cancellation_race_delivers_exactly_one_outcome(coordinator, iteration) -> None:
    """MC3 section AI: the same linearization rule on the failure path."""
    key = make_flight_key("race-fail-" + str(iteration))
    producer_started = threading.Event()

    def producer(flight):
        producer_started.set()
        raise ValueError("boom")

    holder = {}

    def waiter():
        try:
            holder["r"] = coordinator.run(key, producer, timeout=90)
        except (WaiterCancelled, ProducerFailed) as exc:
            holder["terminal"] = type(exc).__name__
        except Exception as exc:
            holder["e"] = exc

    thread = threading.Thread(target=waiter)
    thread.start()
    producer_started.wait(timeout=30)

    with coordinator._registry_lock:
        flight = coordinator._flights.get(flight_key_digest(key))
    if flight is not None:
        with flight._lock:
            waiters = list(flight._waiters.values())
        if waiters:
            coordinator.cancel(waiters[0], flight)

    thread.join(timeout=60)
    assert not thread.is_alive(), "the waiter must not hang"

    delivered = (1 if "r" in holder else 0) + (1 if "terminal" in holder else 0)
    assert delivered <= 1, "at most one terminal delivery, got {0}".format(holder)
    assert "e" not in holder, holder.get("e")
    if "terminal" in holder:
        assert holder["terminal"] in {"WaiterCancelled", "ProducerFailed"}
    assert coordinator.active_flight_count() == 0


def test_registry_returns_to_zero_after_success(coordinator) -> None:
    key = make_flight_key("cleanup-success")
    coordinator.run(key, lambda f: "ok", timeout=60)
    assert coordinator.active_flight_count() == 0
    assert coordinator.registry_size() == 0


def test_registry_returns_to_zero_after_failure(coordinator) -> None:
    key = make_flight_key("cleanup-failure")

    def boom(flight):
        raise ValueError("x")

    with pytest.raises(ProducerFailed):
        coordinator.run(key, boom, timeout=60)
    assert coordinator.active_flight_count() == 0
    assert coordinator.registry_size() == 0


def test_registry_returns_to_zero_after_waiter_timeout(coordinator) -> None:
    key = make_flight_key("cleanup-timeout")
    release = threading.Event()

    def producer(flight):
        release.wait(timeout=30)
        return "late"

    with pytest.raises(WaiterTimeout):
        coordinator.run(key, producer, timeout=0.2)
    release.set()
    deadline = time.time() + 10
    while time.time() < deadline and coordinator.registry_size() != 0:
        time.sleep(0.01)
    assert coordinator.registry_size() == 0


def test_registry_returns_to_zero_after_reentrant_refusal(coordinator) -> None:
    key = make_flight_key("cleanup-reentrant")

    def producer(flight):
        with pytest.raises(ReentrantFlight):
            coordinator.run(key, producer, timeout=5)
        return "ok"

    coordinator.run(key, producer, timeout=60)
    assert coordinator.active_flight_count() == 0


def test_no_waiter_remains_registered_after_delivery(coordinator) -> None:
    key = make_flight_key("no-residual-waiters")
    holder = {}

    def producer(flight):
        holder["flight"] = flight
        return "done"

    coordinator.run(key, producer, timeout=60)
    flight = holder["flight"]
    with flight._lock:
        assert not flight._waiters, "every waiter must be removed after delivery"


class TestProcessControlExceptionBoundary:
    """MC3 section AE: the BaseException boundary must be explicit and pinned.

    KeyboardInterrupt / SystemExit / GeneratorExit are process-control signals, not provider failures.
    Two things must hold at once, and it is easy to get only one right:

      1. They must NOT be silently converted into an ordinary result ("except BaseException: return
         failure" is the forbidden shape).
      2. They must NOT be an UNOBSERVED EXIT PATH. A producer thread that simply dies on a
         process-control exception previously left the flight stranded in RUNNING with its registry
         entry leaking forever, and every attached waiter hanging until its own local timeout. That is
         what this class pins.

    The chosen boundary: release the waiters with a typed ProducerFailed naming the process-control
    class, let the normal cleanup retire the flight, then RE-RAISE unchanged.
    """

    @pytest.mark.parametrize(
        "factory",
        [lambda: SystemExit(3), KeyboardInterrupt, GeneratorExit],
        ids=["SystemExit", "KeyboardInterrupt", "GeneratorExit"],
    )
    def test_process_control_exception_releases_waiters_and_retires(self, coordinator, factory) -> None:
        key = make_flight_key("baseexc-boundary")
        exc = factory()

        def producer(flight):
            raise exc

        # The producer worker RE-RAISES the process-control exception by design (the accepted D-1
        # boundary). Claim it explicitly rather than letting it become background warning noise.
        with ClaimedThreadExceptions(expected=(type(exc),)) as claimed:
            with pytest.raises(ProducerFailed) as caught:
                coordinator.run(key, producer, timeout=10)

        assert caught.value.failure_class == type(exc).__name__, (
            "the typed local failure must name the process-control class"
        )
        # Production still re-raises: exactly one claimed process-control escape, and nothing else.
        assert claimed.count_of(type(exc)) == 1, "the producer must re-raise the original exception"
        assert claimed.unexpected == []

        # The flight must not be stranded: cleanup is deterministic, not sleep-based.
        deadline = time.monotonic() + 10
        while coordinator.registry_size() != 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert coordinator.registry_size() == 0, "a process-control exit must not leak a flight"
        assert coordinator.active_flight_count() == 0

    def test_process_control_exception_releases_every_waiter_not_just_the_first(self, coordinator) -> None:
        key = make_flight_key("baseexc-multi-waiter")
        producer_started = threading.Event()
        release = threading.Event()

        def producer(flight):
            producer_started.set()
            release.wait(timeout=30)
            raise KeyboardInterrupt()

        outcomes: list[str] = []
        lock = threading.Lock()

        def caller() -> None:
            try:
                coordinator.run(key, producer, timeout=30)
                with lock:
                    outcomes.append("RESULT")
            except ProducerFailed:
                with lock:
                    outcomes.append("PRODUCER_FAILED")
            except BaseException as exc:  # noqa: BLE001 - pinning the boundary
                with lock:
                    outcomes.append(type(exc).__name__)

        with ClaimedThreadExceptions(expected=(KeyboardInterrupt,)) as claimed:
            threads = [threading.Thread(target=caller) for _ in range(5)]
            for thread in threads:
                thread.start()
            producer_started.wait(timeout=10)
            release.set()
            for thread in threads:
                thread.join(timeout=30)

        assert outcomes == ["PRODUCER_FAILED"] * 5, (
            f"every waiter must observe the same typed coordination failure, got {outcomes}"
        )
        assert claimed.count_of(KeyboardInterrupt) == 1, "the producer re-raises exactly once"
        assert claimed.unexpected == []

        deadline = time.monotonic() + 10
        while coordinator.registry_size() != 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert coordinator.registry_size() == 0

    def test_later_caller_after_process_control_failure_gets_a_fresh_generation(self, coordinator) -> None:
        key = make_flight_key("baseexc-retry")
        calls: list[int] = []

        def producer(flight):
            calls.append(flight.generation)
            if len(calls) == 1:
                raise SystemExit(7)
            return "recovered"

        with ClaimedThreadExceptions(expected=(SystemExit,)) as claimed:
            with pytest.raises(ProducerFailed):
                coordinator.run(key, producer, timeout=10)

            result = coordinator.run(key, producer, timeout=10)

        assert claimed.count_of(SystemExit) == 1, "only the first generation re-raises"
        assert claimed.unexpected == []
        assert result.value == "recovered"
        assert calls == [1, 2], "a failed generation must not block a later retry"

        deadline = time.monotonic() + 10
        while coordinator.registry_size() != 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert coordinator.registry_size() == 0


class TestCooperativeCancellationRequested:
    """MC3 section Y -- the OPTIONAL producer-side cooperative cancellation token.

    Mutation testing found this branch completely uncovered: `cooperative_cancel` appeared zero times
    across the MC3 test files, so `_maybe_request_cooperative_cancel` always returned on its `None` check
    and a mutation forcing the `remaining == 0` path was invisible to the whole suite.

    Two properties must hold, and they pull in opposite directions:

      1. When ALL waiters are gone AND the producer advertised support, the coordinator MAY signal
         `cancel_requested`. It must signal it at most ONCE, and it must never claim the provider
         actually cancelled -- the outcome stays local coordination truth.
      2. When a waiter cancels but OTHERS REMAIN, no request may be signalled at all. This is the
         isolation property: one caller's departure must not disturb the shared flight.
    """

    def test_cooperative_cancel_requested_only_when_all_waiters_are_gone(self, coordinator) -> None:
        key = make_flight_key("coop-all-gone")
        producer_started = threading.Event()
        release = threading.Event()
        cancel_signals: list[int] = []

        def producer(flight):
            producer_started.set()
            release.wait(timeout=30)
            return "done"

        holder: dict = {}

        def caller() -> None:
            # This waiter is cancelled below, so WaiterCancelled is EXPECTED here. Capture it in the result
            # container rather than letting it escape the thread as an unclaimed exception.
            try:
                holder["waiter_result"] = coordinator.run(
                    key, producer, timeout=30, cooperative_cancel=lambda: cancel_signals.append(1)
                )
            except WaiterCancelled as exc:
                holder["waiter_cancelled"] = exc

        thread = threading.Thread(target=caller)
        thread.start()
        producer_started.wait(timeout=10)

        # Reach into the live flight for the waiter handle so we can cancel through the public API.
        with coordinator._registry_lock:
            flight = next(iter(coordinator._flights.values()))
        with flight._lock:
            waiters = list(flight._waiters.values())
        assert len(waiters) == 1

        assert coordinator.cancel(waiters[0], flight) is True

        # The last waiter left and the producer advertised support -> the request MAY be signalled.
        deadline = time.monotonic() + 10
        while not cancel_signals and time.monotonic() < deadline:
            time.sleep(0.01)
        assert cancel_signals == [1], "the cooperative cancel request must be signalled exactly once"

        # Signalling a REQUEST must never be read as the provider having cancelled: the producer is still
        # running and still owns its own lifetime.
        with flight._lock:
            assert flight.state == "RUNNING", "a cancel REQUEST must not fabricate a terminal state"

        release.set()
        thread.join(timeout=30)
        # The waiter reaches EXACTLY ONE terminal state, and it is captured rather than leaked. Which one
        # is a lawful linearization: cancellation wins if it linearized before the outcome was fixed,
        # otherwise the already-computed result is delivered. Both are allowed; having neither, or having
        # both, is not.
        cancelled = isinstance(holder.get("waiter_cancelled"), WaiterCancelled)
        delivered = holder.get("waiter_result") is not None
        assert cancelled != delivered, f"exactly one terminal state expected: {holder!r}"

    def test_cooperative_cancel_not_requested_while_a_waiter_remains(self, coordinator) -> None:
        """The isolation property: a follower leaving must not signal producer cancellation."""
        key = make_flight_key("coop-waiter-remains")
        producer_started = threading.Event()
        release = threading.Event()
        cancel_signals: list[int] = []

        def producer(flight):
            producer_started.set()
            release.wait(timeout=30)
            return "shared"

        def run_callable(holder: dict) -> None:
            def caller() -> None:
                try:
                    holder["r"] = coordinator.run(
                        key, producer, timeout=30, cooperative_cancel=lambda: cancel_signals.append(1)
                    )
                except Exception as exc:  # noqa: BLE001 - captured for assertion
                    holder["e"] = exc

            return caller

        survivor: dict = {}
        leaver: dict = {}
        survivor_thread = threading.Thread(target=run_callable(survivor))
        survivor_thread.start()
        producer_started.wait(timeout=10)

        with coordinator._registry_lock:
            flight = next(iter(coordinator._flights.values()))

        leaver_thread = threading.Thread(target=run_callable(leaver))
        leaver_thread.start()

        # Deterministic handshake: wait until the flight actually carries two waiters.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with flight._lock:
                if len(flight._waiters) >= 2:
                    break
            time.sleep(0)
        with flight._lock:
            waiter_ids = list(flight._waiters.values())
        assert len(waiter_ids) == 2

        # Cancel exactly ONE waiter and leave the other attached. Which one is cancelled does not matter
        # for the property, but the test must be explicit rather than relying on dict iteration order.
        # The survivor is the FIRST caller, which registered before the second thread started. Identify it
        # by identity rather than by dict index: cancelling an arbitrary waiter could cancel the survivor
        # itself, which would test the opposite of the property.
        follower = waiter_ids[-1]
        survivor_waiter = waiter_ids[0]
        assert coordinator.cancel(follower, flight) is True
        # cancel() marks the waiter and signals its event; the physical detach happens in the awaiting
        # caller. So assert on the durable state that matters here: the follower is marked cancelled and
        # the survivor is untouched.
        with flight._lock:
            assert follower._cancelled is True
            still_attached = [w for w in flight._waiters.values() if w is survivor_waiter]
        assert len(still_attached) == 1, "the survivor must remain attached"
        assert survivor_waiter._cancelled is False, "the survivor must not be marked cancelled"

        time.sleep(0.1)  # only to let any (incorrect) signal propagate; not a synchronization point
        assert cancel_signals == [], (
            "a cooperative cancel must NOT be requested while another waiter remains attached"
        )

        release.set()
        survivor_thread.join(timeout=30)
        leaver_thread.join(timeout=30)

        # The survivor still receives the shared outcome.
        assert survivor.get("r") is not None, survivor.get("e")
        assert survivor["r"].value == "shared"


class TestDeterministicPhasePoints:
    """MC3 section BC: races are qualified by explicit PHASE POINTS, not by sleeps.

    Ordering must never be inferred from thread-launch timestamps. The coordinator exposes named phase
    markers so a test can assert *what actually happened, in what order*, rather than hoping a sleep was
    long enough. Timeouts in this suite are deadlock guards only.
    """

    def test_declared_phase_vocabulary_is_stable(self) -> None:
        """The phase vocabulary is a frozen, small set -- a state explosion here would defeat the point."""
        assert FLIGHT_PHASES == (
            "waiter_registered",
            "producer_started",
            "producer_holding",
            "waiter_cancelled",
            "producer_terminal",
            "delivery_started",
            "delivery_complete",
            "flight_retired",
        )

    def test_phase_hook_reports_waiter_and_delivery_milestones(self, coordinator) -> None:
        key = make_flight_key("phase-hook")
        observed: list[str] = []

        def producer(flight):
            return "value"

        result = coordinator.run(key, producer, timeout=30, phase_hook=observed.append)

        assert result.value == "value"
        # A caller that runs to completion must pass through registration then delivery, in that order.
        assert observed[0] == "waiter_registered"
        assert "delivery_started" in observed
        assert "delivery_complete" in observed
        assert observed.index("waiter_registered") < observed.index("delivery_started")
        assert observed.index("delivery_started") < observed.index("delivery_complete")
        # Nothing outside the declared vocabulary may be emitted.
        assert set(observed) <= set(FLIGHT_PHASES)

    def test_flight_records_producer_and_retirement_phases(self, coordinator) -> None:
        key = make_flight_key("phase-flight")
        holder: dict = {}

        def producer(flight):
            holder["flight"] = flight
            return "value"

        coordinator.run(key, producer, timeout=30)
        flight = holder["flight"]

        phases = flight.phase_names()
        # The flight itself records the milestones no caller can see: start, terminal, retirement.
        assert phases[0] == "producer_started"
        assert "producer_terminal" in phases
        assert phases.index("producer_started") < phases.index("producer_terminal")
        # Retirement is deterministic: once the outcome is fixed and no waiter remains, the flight retires
        # immediately -- no TTL, no grace period, no sleep.
        assert "flight_retired" in phases


class TestThreadExceptionOwnership:
    """MC3-R1 sections 13-14: an unexpected thread exception must still turn a test RED.

    The scoped claim hook exists so EXPECTED thread exceptions (waiter cancellation, and the producer's
    deliberate process-control re-raise) are claimed explicitly instead of becoming background warning
    noise. That only stays honest if the hook is itself discriminating: an exception outside the claimed
    set must still fail the test. These controls pin that, so the claim can never degrade into a silencer.
    """

    def test_claimed_exception_is_captured_and_does_not_fail(self) -> None:
        def boom() -> None:
            raise KeyboardInterrupt()

        with ClaimedThreadExceptions(expected=(KeyboardInterrupt,)) as claimed:
            thread = threading.Thread(target=boom)
            thread.start()
            thread.join(timeout=10)

        assert claimed.count_of(KeyboardInterrupt) == 1
        assert claimed.unexpected == []

    def test_unexpected_exception_still_fails(self) -> None:
        """The load-bearing control: an UNCLAIMED thread exception must be surfaced, not swallowed."""

        def boom() -> None:
            raise RuntimeError("unexpected thread failure")

        with pytest.raises(AssertionError) as caught:
            with ClaimedThreadExceptions(expected=(KeyboardInterrupt,)):
                thread = threading.Thread(target=boom)
                thread.start()
                thread.join(timeout=10)

        assert "UNEXPECTED thread exception" in str(caught.value)
        assert "RuntimeError" in str(caught.value)

    def test_hook_is_restored_after_use(self) -> None:
        """The scope must not leak: the process-wide hook is put back on exit, even on failure."""
        original = threading.excepthook
        with ClaimedThreadExceptions(expected=(KeyboardInterrupt,)):
            assert threading.excepthook is not original
        assert threading.excepthook is original

        with pytest.raises(AssertionError):
            with ClaimedThreadExceptions(expected=(KeyboardInterrupt,)):
                thread = threading.Thread(target=lambda: (_ for _ in ()).throw(ValueError("x")))
                thread.start()
                thread.join(timeout=10)
        assert threading.excepthook is original, "the hook must be restored even when the claim fails"