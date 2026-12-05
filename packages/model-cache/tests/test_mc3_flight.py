"""MC3 core suite -- one producer, profile distinction, projections, and failure fanout.

Deterministic: synchronization uses threading.Event barriers, never sleeps. Timeouts appear only as
deadlock guards, never as the mechanism that establishes ordering.
"""

from __future__ import annotations

import threading

import pytest

from conftest import make_flight_key, make_profile

from zonghe_model_cache import (
    DEFAULT_PROFILE,
    CredentialIdentityToken,
    ExecutionProfile,
    InvalidExecutionProfile,
    ProducerFailed,
    ProxyCredentialIdentityToken,
    ProxyRouteIdentity,
    canonical_profile_bytes,
    explicit,
    flight_key_digest,
    new_credential_identity,
    new_proxy_credential_identity,
    profile_digest,
)


def _explicit_value_for(field: str):
    """A typed EXPLICIT value for each profile dimension, for the R1-B unspecified controls.

    Credential dimensions must be opaque tokens (never text); the route is a non-secret route identity;
    policy dimensions are tagged EXPLICIT values.
    """
    factories = {
        "credential_identity": new_credential_identity,
        "proxy_route_identity": lambda: ProxyRouteIdentity(scheme="http", host="proxy.local", port=8080),
        "proxy_credential_identity": new_proxy_credential_identity,
        "connect_timeout_policy": lambda: explicit("connect-30s"),
        "request_timeout_policy": lambda: explicit("read-120s"),
        "retry_policy_identity": lambda: explicit("retry-v1"),
    }
    return factories[field]()


def _run_concurrently(coordinator, key, producer, count, *, timeout=90, project=None):
    """Start count waiters together and collect results and errors.

    A starting barrier ensures every waiter is registered before the producer can complete, which is what
    makes an exactly-one-producer assertion meaningful rather than a scheduling accident.
    """
    start = threading.Barrier(count, timeout=30)
    results: list = []
    errors: list = []
    lock = threading.Lock()

    def waiter():
        start.wait()
        try:
            outcome = coordinator.run(key, producer, timeout=timeout, project=project)
            with lock:
                results.append(outcome)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=90)
    assert not any(t.is_alive() for t in threads), "every waiter must terminate"
    return results, errors


def test_two_waiters_invoke_exactly_one_producer(coordinator) -> None:
    calls: list[int] = []
    release = threading.Event()
    ready = threading.Event()

    def producer(flight):
        calls.append(1)
        ready.set()
        release.wait(timeout=30)
        return {"value": "shared"}

    key = make_flight_key("scale-2")
    collected = []
    errors = []
    start = threading.Barrier(2, timeout=30)

    def waiter():
        start.wait()
        try:
            collected.append(coordinator.run(key, producer, timeout=90))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(2)]
    for thread in threads:
        thread.start()
    assert ready.wait(timeout=30), "the producer must actually start"
    release.set()
    for thread in threads:
        thread.join(timeout=90)
    assert not errors, errors
    assert len(calls) == 1, "exactly one producer expected, saw {0}".format(len(calls))
    assert len(collected) == 2
    assert coordinator.active_flight_count() == 0


def test_ten_waiters_invoke_exactly_one_producer(coordinator) -> None:
    calls = []
    release = threading.Event()
    ready = threading.Event()

    def producer(flight):
        calls.append(1)
        ready.set()
        release.wait(timeout=30)
        return {"value": "shared"}

    key = make_flight_key("scale-10")
    collected = []
    errors = []
    start = threading.Barrier(10, timeout=30)

    def waiter():
        start.wait()
        try:
            collected.append(coordinator.run(key, producer, timeout=90))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(10)]
    for thread in threads:
        thread.start()
    assert ready.wait(timeout=30)
    release.set()
    for thread in threads:
        thread.join(timeout=90)
    assert not errors, errors
    assert len(calls) == 1, "exactly one producer expected, saw {0}".format(len(calls))
    assert len(collected) == 10


def test_one_hundred_waiters_invoke_exactly_one_producer(coordinator) -> None:
    """MC3 section S requires testing beyond N=2; 100 is the scale the mission names."""
    calls = []
    release = threading.Event()
    ready = threading.Event()

    def producer(flight):
        calls.append(1)
        ready.set()
        release.wait(timeout=30)
        return {"value": "shared"}

    key = make_flight_key("scale-100")
    collected = []
    errors = []
    start = threading.Barrier(100, timeout=60)

    def waiter():
        start.wait()
        try:
            collected.append(coordinator.run(key, producer, timeout=120))
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=waiter) for _ in range(100)]
    for thread in threads:
        thread.start()
    assert ready.wait(timeout=60)
    release.set()
    for thread in threads:
        thread.join(timeout=120)
    assert not any(t.is_alive() for t in threads), "no waiter may hang"
    assert not errors, errors
    assert len(calls) == 1, "exactly one producer expected, saw {0}".format(len(calls))
    assert len(collected) == 100
    assert all(r.value == {"value": "shared"} for r in collected)
    assert coordinator.active_flight_count() == 0


@pytest.mark.parametrize(
    "field,make_left,make_right",
    [
        # Each dimension is built through its TYPED constructor. Credential and proxy-credential
        # dimensions are opaque tokens; policy dimensions are tagged EXPLICIT values; the route is a
        # non-secret ProxyRouteIdentity.
        ("credential_identity", new_credential_identity, new_credential_identity),
        (
            "proxy_route_identity",
            lambda: ProxyRouteIdentity(scheme="http", host="route-a.local"),
            lambda: ProxyRouteIdentity(scheme="http", host="route-b.local"),
        ),
        (
            "proxy_credential_identity",
            new_proxy_credential_identity,
            new_proxy_credential_identity,
        ),
        ("connect_timeout_policy", lambda: explicit("fast"), lambda: explicit("slow")),
        ("request_timeout_policy", lambda: explicit("short"), lambda: explicit("long")),
        ("retry_policy_identity", lambda: explicit("retry-1"), lambda: explicit("retry-2")),
    ],
)
def test_same_cache_key_with_different_profile_field_does_not_coalesce(
    coordinator, field, make_left, make_right
) -> None:
    """MC3 section U: each operational dimension independently prevents sharing."""
    calls = []
    release = threading.Event()
    both_started = threading.Event()

    def producer(flight):
        calls.append(1)
        if len(calls) >= 2:
            both_started.set()
        release.wait(timeout=30)
        return "x"

    key_left = make_flight_key("same", make_profile(**{field: make_left()}))
    key_right = make_flight_key("same", make_profile(**{field: make_right()}))
    assert key_left.cache_key_bytes == key_right.cache_key_bytes, "the cache key half must be identical"
    assert flight_key_digest(key_left) != flight_key_digest(key_right)

    threads = [
        threading.Thread(target=lambda k=k: coordinator.run(k, producer, timeout=90))
        for k in (key_left, key_right)
    ]
    for thread in threads:
        thread.start()
    assert both_started.wait(timeout=30), "both producers must run when " + field + " differs"
    release.set()
    for thread in threads:
        thread.join(timeout=90)
    assert len(calls) == 2, "differing " + field + " must not coalesce; saw {0}".format(len(calls))


def test_identical_profile_coalesces(coordinator) -> None:
    calls = []
    release = threading.Event()
    ready = threading.Event()

    def producer(flight):
        calls.append(1)
        ready.set()
        release.wait(timeout=30)
        return "x"

    # The SAME opaque token and the SAME explicit policies: eligible to coalesce.
    shared_credential = new_credential_identity()
    key_left = make_flight_key(
        "same", make_profile(credential_identity=shared_credential, retry_policy_identity=explicit("r1"))
    )
    key_right = make_flight_key(
        "same", make_profile(credential_identity=shared_credential, retry_policy_identity=explicit("r1"))
    )
    assert flight_key_digest(key_left) == flight_key_digest(key_right)

    threads = [
        threading.Thread(target=lambda k=k: coordinator.run(k, producer, timeout=90))
        for k in (key_left, key_right)
    ]
    for thread in threads:
        thread.start()
    assert ready.wait(timeout=30)
    release.set()
    for thread in threads:
        thread.join(timeout=90)
    assert len(calls) == 1


@pytest.mark.parametrize(
    "field",
    [
        "credential_identity",
        "proxy_route_identity",
        "proxy_credential_identity",
        "connect_timeout_policy",
        "request_timeout_policy",
        "retry_policy_identity",
    ],
)
def test_unspecified_field_differs_from_specified_field(field) -> None:
    """MC3-R1 section 7: UNSPECIFIED is a distinct state, NOT an assumed default.

    For every applicable dimension, leaving a field UNSPECIFIED and stating an EXPLICIT policy must produce
    different execution-profile digests. MC3 has no frozen, measured provider-default mapping, so it refuses
    to treat "not stated" as "the default".
    """
    explicit_value = _explicit_value_for(field)
    unspecified = make_flight_key("same", ExecutionProfile())
    specified = make_flight_key("same", make_profile(**{field: explicit_value}))
    assert flight_key_digest(unspecified) != flight_key_digest(specified), (
        "UNSPECIFIED must not collapse into an explicit policy for " + field
    )


def test_unspecified_differs_from_explicit_policy_named_default_v1() -> None:
    """The load-bearing R1-B control: a policy literally called "default-v1" is still NOT UNSPECIFIED."""
    for field in ("connect_timeout_policy", "request_timeout_policy", "retry_policy_identity"):
        unspecified = make_flight_key("same", ExecutionProfile())
        named_default = make_flight_key("same", make_profile(**{field: explicit("default-v1")}))
        assert flight_key_digest(unspecified) != flight_key_digest(named_default), (
            "an explicit policy named default-v1 must not equal UNSPECIFIED for " + field
        )


def test_unspecified_is_stable_and_hashes_consistently() -> None:
    """UNSPECIFIED encodes deterministically, so identity is reproducible across constructions."""
    assert profile_digest(DEFAULT_PROFILE) == profile_digest(ExecutionProfile())
    assert profile_digest(DEFAULT_PROFILE) == profile_digest(DEFAULT_PROFILE)
    assert canonical_profile_bytes(DEFAULT_PROFILE) == canonical_profile_bytes(ExecutionProfile())


@pytest.mark.parametrize(
    "value",
    [
        "sk-ARCHIVEFIXTU6265",
        "Bearer abcdef",
        "Authorization: Bearer xyz",
        "api_key=abcdef",
        "token=abcdef",
        "secret=abcdef",
        "password=hunter2",
        # An arbitrary secret-ish string with NO known marker text. This is the control that matters:
        # a marker screen could never catch it, but the typed API refuses it anyway.
        "zzz-not-a-known-marker-9f8e7d6c5b4a",
    ],
)
def test_raw_text_cannot_become_a_credential_identity(value) -> None:
    """MC3-R1 section 2/6: secret isolation is STRUCTURAL, not regex-based.

    There is no parameter anywhere that accepts credential text, so a raw string -- marker-shaped or not --
    has no path into a credential identity. The refusal must also never echo the value.
    """
    with pytest.raises(InvalidExecutionProfile) as excinfo:
        ExecutionProfile(credential_identity=value)
    assert excinfo.value.code == "INVALID_EXECUTION_PROFILE"
    assert value not in excinfo.value.message, "the refusal must not echo the supplied text"


def test_proxy_userinfo_never_retained_and_fails_closed() -> None:
    """MC3-R1 section 4: a proxy URL carrying userinfo encodes a SEPARATE credential dimension.

    MC3 does not merely strip the userinfo and forget it -- that would silently let two callers with
    different proxy credentials share a flight. A raw URL is not an accepted route identity at all, so this
    fails closed, and the secret never appears in identity material or diagnostics.
    """
    raw_url = "http://fixture:invalid@example.invalid:8080"
    with pytest.raises(InvalidExecutionProfile) as excinfo:
        ExecutionProfile(proxy_route_identity=raw_url)
    assert excinfo.value.code == "INVALID_EXECUTION_PROFILE"
    rendered = repr(excinfo.value) + str(excinfo.value.as_dict())
    assert "invalid" not in rendered, "the refusal must not retain the proxy password"
    assert "fixture" not in rendered, "the refusal must not retain the proxy username"
    assert raw_url not in rendered, "the refusal must not echo the raw proxy URL"

    # A route identity is representable only as non-secret routing facts.
    route = ProxyRouteIdentity(scheme="http", host="proxy.internal", port=8080)
    assert repr(route) == "ProxyRouteIdentity(scheme='http', host='proxy.internal', port=8080)"
    assert "invalid" not in repr(route)


def test_proxy_route_with_userinfo_is_refused() -> None:
    """A route identity must not be able to smuggle userinfo through the host field."""
    with pytest.raises(InvalidExecutionProfile):
        ProxyRouteIdentity(scheme="http", host="alice:archive-contact@example.invalid")


def test_profile_repr_contains_no_secret() -> None:
    """Diagnostics carry opaque digests and non-secret names only."""
    credential = new_credential_identity()
    profile = ExecutionProfile(
        credential_identity=credential,
        proxy_route_identity=ProxyRouteIdentity(scheme="http", host="proxy", port=8080),
        retry_policy_identity=explicit("r1"),
    )
    text = repr(profile)
    # The opaque value itself must not be printable; only a bounded digest derivation is shown.
    assert credential.opaque not in text, "the opaque token value must not be printable"
    assert credential.digest[:16] in text
    assert "r1" in text
    for banned in ("secret", "Bearer", "prompt", "sk-"):
        assert banned not in text


def test_non_token_profile_field_is_refused() -> None:
    """A non-token value cannot occupy a credential dimension."""
    for bad in (123, "slot-a", None.__class__, b"bytes", {"opaque": "x"}):
        with pytest.raises(InvalidExecutionProfile):
            ExecutionProfile(credential_identity=bad)


def test_opaque_token_cannot_be_built_from_raw_text() -> None:
    """MC3-R1 section 2: the token type itself refuses caller-supplied text."""
    for bad in ("sk-abcdef", "plain-looking-string", ""):
        with pytest.raises(InvalidExecutionProfile):
            CredentialIdentityToken(opaque=bad)
        with pytest.raises(InvalidExecutionProfile):
            ProxyCredentialIdentityToken(opaque=bad)


def test_bare_string_policy_field_is_refused() -> None:
    """A policy dimension must be tagged EXPLICIT or left UNSPECIFIED -- never a bare string."""
    with pytest.raises(InvalidExecutionProfile):
        ExecutionProfile(connect_timeout_policy="fast")


def test_new_credential_identity_takes_no_arguments() -> None:
    """The blessed factory accepts no argument, so there is no parameter for secret material to enter."""
    import inspect

    assert list(inspect.signature(new_credential_identity).parameters) == []
    assert list(inspect.signature(new_proxy_credential_identity).parameters) == []


def test_two_minted_tokens_are_distinct_and_opaque() -> None:
    """Minted tokens are opaque and independent; none of them derives from caller input."""
    first = new_credential_identity()
    second = new_credential_identity()
    assert first != second
    assert first.opaque != second.opaque
    assert first.digest != second.digest
    assert first.opaque.startswith("opq-")


def test_flight_key_repr_exposes_no_key_material() -> None:
    key = make_flight_key("repr")
    text = repr(key)
    assert key.cache_key_bytes.hex() not in text, "raw key bytes must not be printable"
    assert "cache_key=" in text


def test_callers_receive_independent_projections(coordinator) -> None:
    """MC3 section P: caller A mutating its projection must not affect caller B."""
    key = make_flight_key("projection")
    results, errors = _run_concurrently(coordinator, key, lambda f: {"items": [1, 2, 3]}, 3)
    assert not errors
    assert len(results) == 3
    assert results[0].value is not results[1].value, "the shared object must never be returned directly"
    results[0].value["items"].append(999)
    assert results[1].value["items"] == [1, 2, 3]
    assert results[2].value["items"] == [1, 2, 3]


def test_custom_projection_runs_per_caller(coordinator) -> None:
    key = make_flight_key("custom-projection")
    results, errors = _run_concurrently(
        coordinator, key, lambda f: {"raw": [1, 2]}, 4, project=lambda v: {"count": len(v["raw"])}
    )
    assert not errors
    assert all(r.value == {"count": 2} for r in results)


def test_producer_failure_fans_out_to_every_waiter(coordinator) -> None:
    """MC3 section AC: one failure classification for all waiters, and never success for some."""
    def boom(flight):
        raise ValueError("synthetic producer failure")

    key = make_flight_key("failure")
    results, errors = _run_concurrently(coordinator, key, boom, 10)
    assert not results, "no waiter may see success when the producer failed"
    assert len(errors) == 10
    assert all(isinstance(e, ProducerFailed) for e in errors)
    assert {e.failure_class for e in errors} == {"ValueError"}
    assert coordinator.active_flight_count() == 0


def test_unexpected_exception_does_not_strand_waiters(coordinator) -> None:
    """MC3 section AD: any producer exception is converted at the coordinator boundary."""
    class ExoticError(RuntimeError):
        pass

    def boom(flight):
        raise ExoticError("exotic")

    key = make_flight_key("exotic")
    results, errors = _run_concurrently(coordinator, key, boom, 5)
    assert len(errors) == 5
    assert {e.failure_class for e in errors} == {"ExoticError"}
    assert coordinator.active_flight_count() == 0


def test_failure_does_not_share_the_exception_object(coordinator) -> None:
    """Arbitrary exception objects must not become shared mutable state."""
    original = ValueError("original")

    def boom(flight):
        raise original

    key = make_flight_key("no-share")
    _, errors = _run_concurrently(coordinator, key, boom, 3)
    assert all(e is not original for e in errors)
    assert all(isinstance(e, ProducerFailed) for e in errors)


def test_later_caller_after_failed_flight_starts_a_new_generation(coordinator) -> None:
    """MC3 section AC: a failure is NOT memoized; a later request may retry."""
    key = make_flight_key("retry")
    calls = []

    def failing(flight):
        calls.append(1)
        raise ValueError("first attempt")

    with pytest.raises(ProducerFailed):
        coordinator.run(key, failing, timeout=60)
    assert coordinator.active_flight_count() == 0

    def succeeding(flight):
        calls.append(1)
        return "second attempt"

    result = coordinator.run(key, succeeding, timeout=60)
    assert result.value == "second attempt"
    assert len(calls) == 2
    assert result.flight_generation == 2, "the retry must be a NEW generation"