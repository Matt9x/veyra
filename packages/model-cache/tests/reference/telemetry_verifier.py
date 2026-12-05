"""MC4 independent accounting verifier.

This verifier recomputes an aggregate snapshot from RAW event dicts WITHOUT importing the production
aggregator. It exists so the accounting truth does not rest on the same code that produced it.

It is deliberately naive: it walks the events, rebuilds the counts, and compares. If it disagrees with
the production snapshot, one of them is wrong and the phase is not ready.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

USAGE_SLOTS = (
    "provider_uncached_input_tokens",
    "provider_cache_read_tokens",
    "provider_cache_write_tokens",
    "provider_output_tokens",
    "provider_reasoning_tokens",
)


def _known(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _observe(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    if _known(value):
        return "true" if value > 0 else "false"
    return "unknown"


def recompute(events: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Recompute the MC4 accounting vector from raw serialized events.

    Deliberately independent: no production import, no shared helper. Every rule is restated here so a
    bug in the production aggregator cannot hide behind shared code.
    """
    caller_requests = 0
    local_cache_hits = 0
    producer_callers = 0
    shared_callers = 0
    lookup = {}
    computations: dict[str, dict[str, Any]] = {}
    usage_sums = {slot: {"known_sum": 0, "unknown_samples": 0, "known_samples": 0} for slot in USAGE_SLOTS}
    prompt = {"read": {"true": 0, "false": 0, "unknown": 0},
              "uncached_input": {"true": 0, "false": 0, "unknown": 0},
              "write": {"true": 0, "false": 0, "unknown": 0}}
    origin_seen = 0
    current_usage_total = 0

    for event in events:
        kind = event.get("event_type")
        if kind == "CallerOutcomeEvent":
            caller_requests += 1
            source = event.get("caller_source")
            if source == "LOCAL_CACHE_HIT":
                local_cache_hits += 1
                # The invariant: a local HIT must never carry current provider usage.
                if _known(event.get("provider_call_performed_by_this_caller")) and event[
                    "provider_call_performed_by_this_caller"
                ]:
                    raise AssertionError("a local cache HIT claimed a current provider call")
            elif source == "FLIGHT_PRODUCER":
                producer_callers += 1
            elif source == "FLIGHT_SHARED":
                shared_callers += 1
            outcome = event.get("cache_lookup_outcome")
            if outcome is not None:
                lookup[outcome] = lookup.get(outcome, 0) + 1
            if event.get("origin_provider_usage_historical") is not None:
                origin_seen += 1
        elif kind == "ProviderComputationEvent":
            cid = event["computation_id"]
            if cid in computations:
                raise AssertionError("a computation_id contributed twice: " + str(cid))
            computations[cid] = event.get("provider_usage", {})
            for slot in USAGE_SLOTS:
                value = event.get("provider_usage", {}).get(slot, "unknown")
                if _known(value):
                    usage_sums[slot]["known_sum"] += value
                    usage_sums[slot]["known_samples"] += 1
                    current_usage_total += value
                else:
                    usage_sums[slot]["unknown_samples"] += 1
            signals = event.get("provider_prompt_cache", {})
            for name in ("read", "uncached_input", "write"):
                value = signals.get(name, "unknown")
                if value is True:
                    prompt[name]["true"] += 1
                elif value is False:
                    prompt[name]["false"] += 1
                else:
                    prompt[name]["unknown"] += 1
        elif kind == "CacheOperationEvent":
            if event.get("operation") == "lookup":
                outcome = event.get("outcome")
                lookup[outcome] = lookup.get(outcome, 0) + 1

    return {
        "caller_requests": caller_requests,
        "local_cache_hits": local_cache_hits,
        "singleflight_producer_callers": producer_callers,
        "singleflight_shared_callers": shared_callers,
        "provider_computations": len(computations),
        "provider_calls": len(computations),
        "lookup": lookup,
        "usage": usage_sums,
        "prompt_cache": prompt,
        "origin_usage_attached": origin_seen,
        "current_usage_total": current_usage_total,
    }


def verify_against_snapshot(events, snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Compare the independent recomputation against the production snapshot.

    Returns a report with an explicit ``ok`` flag and the list of mismatches, so a caller can assert.
    """
    mine = recompute(events)
    counters = snapshot.get("counters", {})
    problems = []

    def check(name, expected, actual):
        if expected != actual:
            problems.append({"field": name, "independent": expected, "production": actual})

    check("caller_requests", mine["caller_requests"], counters.get("caller_requests", 0))
    check("local_cache_hits", mine["local_cache_hits"], counters.get("local_cache_hits", 0))
    check("singleflight_producer_callers", mine["singleflight_producer_callers"],
          counters.get("singleflight_producer_callers", 0))
    check("singleflight_shared_callers", mine["singleflight_shared_callers"],
          counters.get("singleflight_shared_callers", 0))
    check("provider_computations", mine["provider_computations"], counters.get("provider_computations", 0))
    check("provider_calls", mine["provider_calls"], counters.get("provider_calls", 0))

    production_usage = snapshot.get("provider_usage", {}).get("slots", {})
    for slot in USAGE_SLOTS:
        prod = production_usage.get(slot, {})
        check("usage." + slot + ".known_sum", mine["usage"][slot]["known_sum"], prod.get("known_sum", 0))
        check("usage." + slot + ".unknown_samples", mine["usage"][slot]["unknown_samples"],
              prod.get("unknown_samples", 0))

    production_prompt = snapshot.get("provider_prompt_cache_signals", {})
    for name in ("read", "uncached_input", "write"):
        for bucket in ("true", "false", "unknown"):
            check("prompt_cache." + name + "." + bucket, mine["prompt_cache"][name][bucket],
                  production_prompt.get(name, {}).get(bucket, 0))

    return {"ok": not problems, "mismatches": problems, "independent": mine}
