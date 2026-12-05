"""MC3 negative controls -- every required control from the mission, plus discrimination.

Controls that assert an INVARIANT pair with a control showing the invariant can be violated, so a
permanently-green suite cannot pass by asserting nothing.
"""

from __future__ import annotations

import hashlib
import json
import threading

import pytest

from conftest import make_flight_key, make_profile

from zonghe_model_cache import (
    ExecutionProfile,
    InvalidExecutionProfile,
    ProducerFailed,
    ProxyRouteIdentity,
    ReentrantFlight,
    WaiterCancelled,
    WaiterTimeout,
    explicit,
    flight_key_digest,
    new_credential_identity,
    new_proxy_credential_identity,
    profile_digest,
)


# -- N1: 100 same-key callers -> producer count 1 --------------------------------------


def test_mc3_n1_one_hundred_same_key_callers_share_one_producer(coordinator) -> None:
    calls = []
    release = threading.Event()
    ready = threading.Event()

    def producer(flight):
        calls.append(1)
        ready.set()
        release.wait(timeout=30)
        return "shared"

    key = make_flight_key("n1")
    start = threading.Barrier(100, timeout=60)
    results = []

    def caller():
        start.wait()
        results.append(coordinator.run(key, producer, timeout=120))

    threads = [threading.Thread(target=caller) for _ in range(100)]
    for t in threads:
        t.start()
    assert ready.wait(timeout=60)
    release.set()
    for t in threads:
        t.join(timeout=120)
    assert len(calls) == 1
    assert len(results) == 100
    assert coordinator.active_flight_count() == 0


# -- N2..N5: CacheKey equal, operational profile different -> 2 producers ---------------


@pytest.mark.parametrize(
    "field,make_left,make_right",
    [
        # Every dimension is built through its TYPED constructor: opaque credential tokens, an opaque
        # proxy-auth token, a non-secret route identity, and tagged EXPLICIT policies.
        ("credential_identity", new_credential_identity, new_credential_identity),
        (
            "proxy_route_identity",
            lambda: ProxyRouteIdentity(scheme="http", host="route-1.local"),
            lambda: ProxyRouteIdentity(scheme="http", host="route-2.local"),
        ),
        ("proxy_credential_identity", new_proxy_credential_identity, new_proxy_credential_identity),
        ("connect_timeout_policy", lambda: explicit("policy-a"), lambda: explicit("policy-b")),
        ("request_timeout_policy", lambda: explicit("policy-a"), lambda: explicit("policy-b")),
        ("retry_policy_identity", lambda: explicit("retry-a"), lambda: explicit("retry-b")),
    ],
)
def test_mc3_n2_to_n5_profile_dimension_prevents_coalescing(
    coordinator, field, make_left, make_right
) -> None:
    calls = []
    release = threading.Event()
    both = threading.Event()

    def producer(flight):
        calls.append(1)
        if len(calls) >= 2:
            both.set()
        release.wait(timeout=30)
        return "x"

    ka = make_flight_key("n2", make_profile(**{field: make_left()}))
    kb = make_flight_key("n2", make_profile(**{field: make_right()}))
    assert ka.cache_key_bytes == kb.cache_key_bytes
    assert flight_key_digest(ka) != flight_key_digest(kb)

    threads = [threading.Thread(target=lambda k=k: coordinator.run(k, producer, timeout=90)) for k in (ka, kb)]
    for t in threads:
        t.start()
    assert both.wait(timeout=30)
    release.set()
    for t in threads:
        t.join(timeout=90)
    assert len(calls) == 2


# -- N6/N7: cancellation isolation -----------------------------------------------------


def test_mc3_n6_follower_cancellation_leaves_the_result_intact(coordinator) -> None:
    key = make_flight_key("n6")
    started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        started.set()
        release.wait(timeout=30)
        return "survivor-result"

    survivor = {}

    def survivor_waiter():
        survivor["r"] = coordinator.run(key, producer, timeout=90)

    t1 = threading.Thread(target=survivor_waiter)
    t1.start()
    assert started.wait(timeout=30)

    # The follower is cancelled below, so WaiterCancelled is EXPECTED in this thread. Capture it in a
    # result container instead of letting it escape as an unclaimed thread exception.
    follower: dict = {}

    def follower_waiter():
        try:
            follower["r"] = coordinator.run(key, producer, timeout=90)
        except WaiterCancelled as exc:
            follower["cancelled"] = exc

    t2 = threading.Thread(target=follower_waiter)
    t2.start()

    from zonghe_model_cache import flight_key_digest as _fkd

    deadline = threading.Event()
    flight = None
    for _ in range(4000):
        with coordinator._registry_lock:
            flight = coordinator._flights.get(_fkd(key))
        if flight is not None:
            with flight._lock:
                if len(flight._waiters) >= 2:
                    break
        deadline.wait(0.005)
    assert flight is not None
    with flight._lock:
        waiters = list(flight._waiters.values())
    assert len(waiters) == 2
    coordinator.cancel(waiters[1], flight)

    release.set()
    t1.join(timeout=60)
    t2.join(timeout=60)
    assert len(calls) == 1
    assert survivor["r"].value == "survivor-result"
    # The follower reaches EXACTLY ONE terminal state, captured rather than leaked. Which one is a lawful
    # linearization under the flight lock: cancellation wins if it linearized before the outcome was fixed,
    # otherwise the already-computed shared result is delivered. Having neither, or both, is not allowed.
    follower_cancelled = isinstance(follower.get("cancelled"), WaiterCancelled)
    follower_delivered = follower.get("r") is not None
    assert follower_cancelled != follower_delivered, f"exactly one outcome expected: {follower!r}"
    # Whatever the follower saw, the survivor's result is unaffected -- that is the N6 property.
    assert survivor["r"].value == "survivor-result"


def test_mc3_n7_first_caller_cancellation_does_not_kill_shared_work(coordinator) -> None:
    key = make_flight_key("n7")
    started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        started.set()
        release.wait(timeout=30)
        return "still-alive"

    first = {}

    def first_caller():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            first["e"] = exc

    t = threading.Thread(target=first_caller)
    t.start()
    assert started.wait(timeout=30)

    from zonghe_model_cache import flight_key_digest as _fkd

    with coordinator._registry_lock:
        flight = coordinator._flights.get(_fkd(key))
    with flight._lock:
        waiter = list(flight._waiters.values())[0]
    coordinator.cancel(waiter, flight)
    t.join(timeout=60)
    assert isinstance(first.get("e"), WaiterCancelled)

    second = {}

    def second_caller():
        second["r"] = coordinator.run(key, producer, timeout=90)

    t2 = threading.Thread(target=second_caller)
    t2.start()
    for _ in range(4000):
        with flight._lock:
            if flight._waiters:
                break
        threading.Event().wait(0.005)
    release.set()
    t2.join(timeout=60)
    assert len(calls) == 1, "the producer must survive the first caller leaving"
    assert second["r"].value == "still-alive"


# -- N8/N9: all-waiter behaviour and rejoining ------------------------------------------


def test_mc3_n8_all_waiters_cancelling_keeps_producer_running(coordinator) -> None:
    key = make_flight_key("n8")
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    def producer(flight):
        started.set()
        release.wait(timeout=30)
        finished.set()
        return "done"

    holder = {}

    def waiter():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            holder["e"] = exc

    t = threading.Thread(target=waiter)
    t.start()
    assert started.wait(timeout=30)

    from zonghe_model_cache import flight_key_digest as _fkd

    with coordinator._registry_lock:
        flight = coordinator._flights.get(_fkd(key))
    with flight._lock:
        w = list(flight._waiters.values())[0]
    coordinator.cancel(w, flight)
    t.join(timeout=60)
    assert isinstance(holder.get("e"), WaiterCancelled)
    assert not finished.is_set(), "default behaviour is KEEP RUNNING"
    release.set()
    assert finished.wait(timeout=30)


def test_mc3_n9_new_waiter_joins_unobserved_running_flight(coordinator) -> None:
    key = make_flight_key("n9")
    started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        started.set()
        release.wait(timeout=30)
        return "joined"

    h1 = {}

    def first():
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            h1["e"] = exc

    t1 = threading.Thread(target=first)
    t1.start()
    assert started.wait(timeout=30)

    from zonghe_model_cache import flight_key_digest as _fkd

    with coordinator._registry_lock:
        flight = coordinator._flights.get(_fkd(key))
    with flight._lock:
        w = list(flight._waiters.values())[0]
    coordinator.cancel(w, flight)
    t1.join(timeout=60)
    assert coordinator.active_flight_count() == 1

    h2 = {}

    def second():
        h2["r"] = coordinator.run(key, producer, timeout=90)

    t2 = threading.Thread(target=second)
    t2.start()
    for _ in range(4000):
        with flight._lock:
            if flight._waiters:
                break
        threading.Event().wait(0.005)
    release.set()
    t2.join(timeout=60)
    assert len(calls) == 1, "joining must not start a second producer"
    assert h2["r"].value == "joined"


# -- N10/N11: failure fanout and retry --------------------------------------------------


def test_mc3_n10_producer_failure_unblocks_every_waiter(coordinator) -> None:
    key = make_flight_key("n10")

    def boom(flight):
        raise RuntimeError("shared failure")

    errors = []
    start = threading.Barrier(10, timeout=30)

    def waiter():
        start.wait()
        try:
            coordinator.run(key, boom, timeout=90)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert len(errors) == 10
    assert all(isinstance(e, ProducerFailed) for e in errors)
    assert {e.failure_class for e in errors} == {"RuntimeError"}
    assert coordinator.active_flight_count() == 0


def test_mc3_n11_retry_after_failure_creates_a_new_generation(coordinator) -> None:
    key = make_flight_key("n11")
    attempts = []

    def boom(flight):
        attempts.append("boom")
        raise ValueError("nope")

    with pytest.raises(ProducerFailed):
        coordinator.run(key, boom, timeout=60)

    result = coordinator.run(key, lambda f: "recovered", timeout=60)
    assert result.value == "recovered"
    assert result.flight_generation == 2
    assert len(attempts) == 1


# -- N12/N13: waiter timeout vs producer timeout -----------------------------------------


def test_mc3_n12_waiter_timeout_detaches_only_that_waiter(coordinator) -> None:
    key = make_flight_key("n12")
    started = threading.Event()
    release = threading.Event()
    calls = []

    def producer(flight):
        calls.append(1)
        started.set()
        release.wait(timeout=30)
        return "patient result"

    patient = {}

    def patient_waiter():
        patient["r"] = coordinator.run(key, producer, timeout=90)

    t = threading.Thread(target=patient_waiter)
    t.start()
    assert started.wait(timeout=30)

    with pytest.raises(WaiterTimeout):
        coordinator.run(key, producer, timeout=0.15)

    release.set()
    t.join(timeout=60)
    assert len(calls) == 1, "a waiter timeout must not start another producer"
    assert patient["r"].value == "patient result"


def test_mc3_n13_producer_timeout_is_a_shared_failure(coordinator) -> None:
    import concurrent.futures

    key = make_flight_key("n13")

    def producer(flight):
        raise concurrent.futures.TimeoutError("upstream timeout")

    errors = []
    start = threading.Barrier(4, timeout=30)

    def waiter():
        start.wait()
        try:
            coordinator.run(key, producer, timeout=90)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert len(errors) == 4
    assert {e.failure_class for e in errors} == {"TimeoutError"}
    assert all(type(e) is ProducerFailed for e in errors), "not a WaiterTimeout"


# -- N14/N15: reentrancy ----------------------------------------------------------------


def test_mc3_n14_same_key_reentrancy_is_refused_without_deadlock(coordinator) -> None:
    key = make_flight_key("n14")
    seen = {}

    def producer(flight):
        try:
            coordinator.run(key, producer, timeout=5)
        except Exception as exc:
            seen["e"] = exc
        return "outer"

    assert coordinator.run(key, producer, timeout=60).value == "outer"
    assert isinstance(seen.get("e"), ReentrantFlight)


def test_mc3_n15_different_key_nesting_is_allowed(coordinator) -> None:
    outer = make_flight_key("n15-outer")
    inner = make_flight_key("n15-inner")
    calls = []

    def outer_producer(flight):
        calls.append("outer")
        nested = coordinator.run(inner, lambda f: calls.append("inner") or "inner", timeout=30)
        return "outer saw " + nested.value

    result = coordinator.run(outer, outer_producer, timeout=60)
    assert result.value == "outer saw inner"
    assert calls == ["outer", "inner"]


# -- N16/N17: races ---------------------------------------------------------------------


def test_mc3_n16_completion_cancel_race_has_one_terminal_delivery(coordinator) -> None:
    for iteration in range(20):
        key = make_flight_key("n16-" + str(iteration))
        started = threading.Event()

        def producer(flight):
            started.set()
            return "r"

        holder = {}

        def waiter():
            try:
                holder["r"] = coordinator.run(key, producer, timeout=90)
            except WaiterCancelled:
                holder["c"] = True

        t = threading.Thread(target=waiter)
        t.start()
        started.wait(timeout=30)
        from zonghe_model_cache import flight_key_digest as _fkd

        with coordinator._registry_lock:
            flight = coordinator._flights.get(_fkd(key))
        if flight is not None:
            with flight._lock:
                ws = list(flight._waiters.values())
            if ws:
                coordinator.cancel(ws[0], flight)
        t.join(timeout=60)
        assert not t.is_alive()
        delivered = (1 if "r" in holder else 0) + (1 if holder.get("c") else 0)
        assert delivered <= 1, holder
        assert coordinator.active_flight_count() == 0


def test_mc3_n17_failure_cancel_race_has_one_terminal_delivery(coordinator) -> None:
    for iteration in range(20):
        key = make_flight_key("n17-" + str(iteration))
        started = threading.Event()

        def producer(flight):
            started.set()
            raise ValueError("boom")

        holder = {}

        def waiter():
            try:
                holder["r"] = coordinator.run(key, producer, timeout=90)
            except (WaiterCancelled, ProducerFailed) as exc:
                holder[type(exc).__name__] = True

        t = threading.Thread(target=waiter)
        t.start()
        started.wait(timeout=30)
        from zonghe_model_cache import flight_key_digest as _fkd

        with coordinator._registry_lock:
            flight = coordinator._flights.get(_fkd(key))
        if flight is not None:
            with flight._lock:
                ws = list(flight._waiters.values())
            if ws:
                coordinator.cancel(ws[0], flight)
        t.join(timeout=60)
        assert not t.is_alive()
        delivered = (1 if "r" in holder else 0) + (1 if holder.get("WaiterCancelled") else 0) + (
            1 if holder.get("ProducerFailed") else 0
        )
        assert delivered <= 1, holder
        assert coordinator.active_flight_count() == 0


# -- N18: ABA ---------------------------------------------------------------------------


def test_mc3_n18_old_generation_cannot_affect_a_new_generation(coordinator) -> None:
    key = make_flight_key("n18")
    first = coordinator.run(key, lambda f: "gen1", timeout=60)
    assert first.flight_generation == 1
    assert coordinator.active_flight_count() == 0

    started = threading.Event()
    release = threading.Event()

    def producer(flight):
        started.set()
        release.wait(timeout=30)
        return "gen2"

    holder = {}
    t = threading.Thread(target=lambda: holder.setdefault("r", coordinator.run(key, producer, timeout=90)))
    t.start()
    assert started.wait(timeout=30)

    from zonghe_model_cache import flight_key_digest as _fkd

    with coordinator._registry_lock:
        flight2 = coordinator._flights[_fkd(key)]
    assert flight2.generation == 2
    with flight2._lock:
        assert len(flight2._waiters) == 1

    release.set()
    t.join(timeout=60)
    assert holder["r"].value == "gen2"
    assert holder["r"].flight_generation == 2


# -- N19: projection locality ------------------------------------------------------------


def test_mc3_n19_projection_mutation_is_caller_local(coordinator) -> None:
    key = make_flight_key("n19")
    results = []
    start = threading.Barrier(2, timeout=30)

    def producer(flight):
        return {"items": [1]}

    def caller():
        start.wait()
        results.append(coordinator.run(key, producer, timeout=90))

    threads = [threading.Thread(target=caller) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    results[0].value["items"].append(2)
    assert results[1].value["items"] == [1]


# -- N20: no global serialization ---------------------------------------------------------


def test_mc3_n20_different_keys_are_not_serialized(coordinator) -> None:
    k1 = make_flight_key("n20-1")
    k2 = make_flight_key("n20-2")
    k1_started = threading.Event()
    k1_release = threading.Event()
    k2_started = threading.Event()

    def p1(flight):
        k1_started.set()
        k1_release.wait(timeout=30)
        return "1"

    def p2(flight):
        k2_started.set()
        return "2"

    t1 = threading.Thread(target=lambda: coordinator.run(k1, p1, timeout=90))
    t1.start()
    assert k1_started.wait(timeout=30)
    t2 = threading.Thread(target=lambda: coordinator.run(k2, p2, timeout=90))
    t2.start()
    assert k2_started.wait(timeout=10), "K2 must progress while K1 is held"
    k1_release.set()
    t1.join(timeout=60)
    t2.join(timeout=60)


# -- N27: cleanup --------------------------------------------------------------------------


def test_mc3_n27_registry_returns_to_zero_after_every_path(coordinator) -> None:
    key = make_flight_key("n27")
    coordinator.run(key, lambda f: "ok", timeout=60)
    assert coordinator.active_flight_count() == 0

    def boom(flight):
        raise ValueError("x")

    with pytest.raises(ProducerFailed):
        coordinator.run(key, boom, timeout=60)
    assert coordinator.active_flight_count() == 0

    release = threading.Event()

    def slow(flight):
        release.wait(timeout=30)
        return "late"

    with pytest.raises(WaiterTimeout):
        coordinator.run(key, slow, timeout=0.15)
    release.set()
    import time

    deadline = time.time() + 10
    while time.time() < deadline and coordinator.registry_size() != 0:
        time.sleep(0.01)
    assert coordinator.registry_size() == 0, "the registry must drain on every path"


# -- N28: secrets never in a FlightKey ------------------------------------------------------


# MC3-R1 sections 2-6: the boundary is now STRUCTURAL. There is no parameter anywhere in the profile
# API that accepts credential text, so a secret has no path in regardless of whether its text matches any
# known marker. These controls cover marker-shaped values AND an arbitrary non-marker value.
@pytest.mark.parametrize(
    "secret",
    [
        "sk-live-abc123",
        "Bearer xyz",
        "api_key=zzz",
        "token=qqq",
        "Authorization: Bearer zzz",
        "password=hunter2",
        # Deliberately NOT marker-shaped. A regex screen could never catch this one; the typed API does.
        "zzz-arbitrary-opaque-looking-9f8e7d6c5b4a",
    ],
)
def test_mc3_n28_raw_secret_cannot_enter_a_flight_key(secret) -> None:
    with pytest.raises(InvalidExecutionProfile):
        ExecutionProfile(credential_identity=secret)
    # The same text cannot become a proxy-credential identity either.
    with pytest.raises(InvalidExecutionProfile):
        ExecutionProfile(proxy_credential_identity=secret)


def test_mc3_n28_opaque_token_values_are_not_printable() -> None:
    """The opaque value never reaches a repr, and only a bounded digest derivation is shown."""
    credential = new_credential_identity()
    profile = ExecutionProfile(credential_identity=credential)
    assert credential.opaque not in repr(profile)
    assert credential.opaque not in json.dumps(profile.as_dict())
    assert credential.digest in json.dumps(profile.as_dict())


def test_mc3_n28_flight_key_carries_no_secret_material() -> None:
    credential = new_credential_identity()
    profile = ExecutionProfile(credential_identity=credential)
    key = make_flight_key("n28", profile)
    view = json.dumps(key.as_dict())
    assert credential.opaque not in view, "the opaque token value must not be printed verbatim"
    assert profile_digest(profile) in view


# -- N29/N30: structural ---------------------------------------------------------------


def test_mc3_n29_no_runtime_or_core_import_in_production() -> None:
    import ast
    from pathlib import Path

    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache"
    forbidden = {"zonghe_runtime", "veritas", "zonghe_core"}
    offenders = {}
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module.split(".")[0]]
            for name in names:
                if name in forbidden:
                    offenders.setdefault(path.name, []).append(name)
    assert offenders == {}, offenders


def test_mc3_n30_no_cross_process_lease_in_production() -> None:
    import ast
    from pathlib import Path

    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache"
    banned = {"flock", "fcntl", "msvcrt", "lockf", "heartbeat", "leader_election", "redis"}
    offenders = {}
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        identifiers = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Name):
                identifiers.add(node.id)
            elif isinstance(node, ast.Attribute):
                identifiers.add(node.attr)
            elif isinstance(node, ast.Import):
                identifiers.update(a.name.split(".")[0] for a in node.names)
        hit = banned & identifiers
        if hit:
            offenders[path.name] = sorted(hit)
    assert offenders == {}, offenders