"""MC4 advanced controls -- concurrency, isolation, pricing, and structural fences."""

from __future__ import annotations

import threading

import pytest

from zonghe_model_cache import (
    CallerOutcomeEvent,
    CallerSource,
    CostCompleteness,
    PricingProfile,
    ProviderComputationEvent,
    ReasoningBilling,
    TelemetryAggregator,
    TelemetryConflictError,
    TelemetryGuard,
    TelemetryWriteStatus,
    UNKNOWN,
    cost_of_usage,
)

NS = "ws-" + "a" * 32


def _corr(n=0):
    return {"workspace_namespace": NS, "provider_id": "p", "model_id": "m",
            "request_digest": str(n).zfill(64)}


def _usage(**over):
    base = {"provider_uncached_input_tokens": 100, "provider_cache_read_tokens": 0,
            "provider_cache_write_tokens": UNKNOWN, "provider_output_tokens": 50,
            "provider_reasoning_tokens": UNKNOWN}
    base.update(over)
    return base


# =====================================================================================
# Thread safety and deterministic concurrent ingestion (MC4-N26, section BG)
# =====================================================================================


def _ingest_serially() -> dict:
    aggregator = TelemetryAggregator()
    for i in range(200):
        aggregator.ingest(CallerOutcomeEvent(
            caller_source=CallerSource.FLIGHT_SHARED if i % 2 else CallerSource.LOCAL_CACHE_HIT,
            **_corr(i),
        ))
    for i in range(50):
        aggregator.ingest(ProviderComputationEvent(computation_id="c" + str(i), usage=_usage(), **_corr(i)))
    return aggregator.snapshot()


def _ingest_concurrently() -> dict:
    aggregator = TelemetryAggregator()
    barrier = threading.Barrier(200, timeout=60)
    errors = []

    def caller(i):
        barrier.wait()
        try:
            aggregator.ingest(CallerOutcomeEvent(
                caller_source=CallerSource.FLIGHT_SHARED if i % 2 else CallerSource.LOCAL_CACHE_HIT,
                **_corr(i),
            ))
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=caller, args=(i,)) for i in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors
    for i in range(50):
        aggregator.ingest(ProviderComputationEvent(computation_id="c" + str(i), usage=_usage(), **_corr(i)))
    return aggregator.snapshot()


def test_concurrent_ingestion_equals_serial_ingestion() -> None:
    serial = _ingest_serially()
    concurrent = _ingest_concurrently()
    assert serial["counters"] == concurrent["counters"]
    assert serial["provider_usage"] == concurrent["provider_usage"]
    assert serial["unique_computations"] == concurrent["unique_computations"] == 50
    assert concurrent["counters"].get("caller_requests") == 200


def test_no_events_are_lost_under_concurrency() -> None:
    aggregator = TelemetryAggregator()
    count = 300
    barrier = threading.Barrier(count, timeout=60)

    def caller(i):
        barrier.wait()
        aggregator.ingest(CallerOutcomeEvent(caller_source=CallerSource.FLIGHT_SHARED, **_corr(i)))

    threads = [threading.Thread(target=caller, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert aggregator.snapshot()["counters"].get("caller_requests") == count


# =====================================================================================
# Telemetry failure isolation (MC4-N13, sections AI, AJ)
# =====================================================================================


class _ExplodingCollector:
    def ingest(self, event):
        raise RuntimeError("synthetic telemetry outage")


def test_telemetry_failure_is_contained() -> None:
    guard = TelemetryGuard(_ExplodingCollector())
    status = guard.emit(CallerOutcomeEvent(caller_source=CallerSource.LOCAL_CACHE_HIT, **_corr()))
    assert status == TelemetryWriteStatus.TELEMETRY_WRITE_FAILED
    assert guard.write_statuses == [TelemetryWriteStatus.TELEMETRY_WRITE_FAILED]


def test_guard_returns_the_observed_result_unchanged() -> None:
    guard = TelemetryGuard(_ExplodingCollector())
    sentinel = {"model": "result"}
    assert guard.observe(lambda: sentinel) is sentinel


def test_telemetry_failure_does_not_change_the_model_result(store_root) -> None:
    """A collector that always raises must not alter cache or model outcomes."""
    from zonghe_model_cache import DurableResponseStore, SingleFlightCoordinator
    from zonghe_model_cache.composition import TelemetryCompositionHarness

    store = DurableResponseStore(store_root / "iso.sqlite3")
    request = {
        "cache_contract_epoch": 1, "workspace_namespace": NS, "provider_id": "p", "model_id": "m",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "SYNTHETIC"},
        ],
        "stream": False,
    }
    harness = TelemetryCompositionHarness(
        store, SingleFlightCoordinator(), _ExplodingCollector(), request=request,
        provider_usage_factory=lambda: _usage(),
    )
    first = harness.run(timeout=60)
    assert first.source == "producer", "a telemetry outage must not change how a caller is served"
    assert first.value is not None
    second = harness.run(timeout=60)
    assert second.source == "cache_hit", "the cache must still work with telemetry broken"
    assert all(s == TelemetryWriteStatus.TELEMETRY_WRITE_FAILED for s in harness.guard.write_statuses)


def test_telemetry_conflict_is_not_cache_corruption() -> None:
    aggregator = TelemetryAggregator()
    aggregator.ingest(ProviderComputationEvent(computation_id="c1", usage=_usage(), event_id="e1", **_corr()))
    with pytest.raises(TelemetryConflictError) as caught:
        aggregator.ingest(
            ProviderComputationEvent(computation_id="c1", usage=_usage(), event_id="e1", **_corr(1))
        )
    assert caught.value.code == "TELEMETRY_CONFLICT"
    # Distinct from the MC2 corruption vocabulary.
    assert caught.value.code != "CORRUPT_REFUSAL"
    assert "CORRUPT_REFUSAL" not in str(caught.value)


# =====================================================================================
# Pricing (MC4-N16, N17, N18, N19; sections V, W, X, Y, BC, BD)
# =====================================================================================


def _profile(**over):
    base = dict(
        profile_id="synthetic-v1",
        provider_id="p",
        model_id="m",
        currency="XTS",
        effective_label="2026-test",
        rates_micro_per_million={
            "provider_uncached_input_tokens": 1_000_000,
            "provider_output_tokens": 2_000_000,
        },
        reasoning_billing=ReasoningBilling.INCLUDED_IN_OUTPUT,
    )
    base.update(over)
    return PricingProfile(**base)


def test_exact_integer_cost() -> None:
    result = cost_of_usage(_usage(), _profile())
    # 100 tokens * 1_000_000 micro per 1M = 100 micro; 50 * 2_000_000 per 1M = 100 micro
    assert result.completeness == CostCompleteness.COMPLETE
    assert result.known_cost_micro == 200


def test_unknown_billed_slot_makes_cost_partial() -> None:
    result = cost_of_usage(_usage(provider_uncached_input_tokens=UNKNOWN), _profile())
    assert result.completeness == CostCompleteness.PARTIAL
    assert result.unknown_component_count >= 1


def test_unknown_billing_relationship_prevents_complete_cost() -> None:
    result = cost_of_usage(_usage(), _profile(reasoning_billing=ReasoningBilling.UNKNOWN))
    assert result.completeness == CostCompleteness.PARTIAL
    assert "UNKNOWN" in result.reason


def test_separate_reasoning_billing_adds_when_known() -> None:
    profile = _profile(
        reasoning_billing=ReasoningBilling.SEPARATE,
        rates_micro_per_million={
            "provider_uncached_input_tokens": 1_000_000,
            "provider_output_tokens": 2_000_000,
            "provider_reasoning_tokens": 3_000_000,
        },
    )
    result = cost_of_usage(_usage(provider_reasoning_tokens=10), profile)
    assert result.completeness == CostCompleteness.COMPLETE
    assert result.known_cost_micro == 200 + 30


def test_no_counterfactual_cost_saved_field() -> None:
    payload = cost_of_usage(_usage(), _profile()).as_dict()
    assert "cost_saved" not in payload
    assert payload["counterfactual_cost_saved"] is None


def test_local_hit_actual_cost_is_exactly_zero() -> None:
    result = cost_of_usage(_usage(), _profile(), provider_call_performed=False)
    assert result.known_cost_micro == 0
    assert result.completeness == CostCompleteness.COMPLETE


def test_pricing_profile_identity_is_explicit() -> None:
    profile = _profile()
    assert profile.profile_id == "synthetic-v1"
    assert profile.currency == "XTS"
    # Profiles in different currencies are never merged into one total: identity carries both.
    other = _profile(profile_id="synthetic-v2", currency="YTS")
    assert (profile.profile_id, profile.currency) != (other.profile_id, other.currency)


def test_invalid_pricing_profile_is_refused() -> None:
    with pytest.raises(ValueError):
        _profile(currency="")
    with pytest.raises(ValueError):
        _profile(rates_micro_per_million={"provider_output_tokens": 1.5})
    with pytest.raises(ValueError):
        _profile(reasoning_billing="MADE_UP")


def test_no_float_in_accounting() -> None:
    result = cost_of_usage(_usage(), _profile())
    assert isinstance(result.known_cost_micro, int)
    assert not isinstance(result.known_cost_micro, bool)


# =====================================================================================
# Structural fences (section AP, BO)
# =====================================================================================


def test_telemetry_modules_import_no_authority_or_network() -> None:
    import ast
    from pathlib import Path

    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache" / "telemetry"
    forbidden = {
        "zonghe_runtime", "veritas", "zonghe_core", "socket", "http", "urllib",
        "requests", "httpx", "aiohttp", "sqlite3", "subprocess",
    }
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


def test_telemetry_cannot_mint_authority_vocabulary() -> None:
    import re
    from pathlib import Path

    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache" / "telemetry"
    banned = re.compile(r"EvidenceRecord|authorize|grant|decide_done|CORE_VERDICT|mint_receipt")
    offenders = {}
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        code = re.sub(r'"""[\s\S]*?"""', "", text)
        code = re.sub(r"#[^\n]*", "", code)
        if banned.search(code):
            offenders[path.name] = banned.findall(code)[:3]
    assert offenders == {}, offenders


def test_telemetry_does_not_touch_cache_or_flight_state() -> None:
    import re
    from pathlib import Path

    package = Path(__file__).resolve().parents[1] / "src" / "zonghe_model_cache" / "telemetry"
    banned = re.compile(r"\.capture\(|\.lookup\(|_retire_if_idle|_registry_lock|cancel\(")
    offenders = {}
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        code = re.sub(r'"""[\s\S]*?"""', "", text)
        code = re.sub(r"#[^\n]*", "", code)
        if banned.search(code):
            offenders[path.name] = banned.findall(code)[:3]
    assert offenders == {}, offenders


def test_no_persistent_telemetry_sink_by_default() -> None:
    import zonghe_model_cache as z

    assert z.PERSISTENT_TELEMETRY_SINK is False
    assert z.MC4_SCOPE == "PROCESS_LOCAL_OBSERVABILITY"


def test_destroying_the_collector_changes_no_cache_truth(store_root) -> None:
    """Telemetry is not durable truth: dropping it must not alter the store."""
    import gc

    from zonghe_model_cache import DurableResponseStore, LookupOutcome, SingleFlightCoordinator
    from zonghe_model_cache.composition import TelemetryCompositionHarness

    store = DurableResponseStore(store_root / "loss.sqlite3")
    request = {
        "cache_contract_epoch": 1, "workspace_namespace": NS, "provider_id": "p", "model_id": "m",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "SYNTHETIC"},
        ],
        "stream": False,
    }
    aggregator = TelemetryAggregator()
    harness = TelemetryCompositionHarness(
        store, SingleFlightCoordinator(), aggregator, request=request,
        provider_usage_factory=lambda: _usage(),
    )
    harness.run(timeout=60)
    assert store.lookup(request).outcome == LookupOutcome.HIT

    del aggregator
    gc.collect()

    assert store.lookup(request).outcome == LookupOutcome.HIT, (
        "destroying the observability layer must not change cache truth"
    )
