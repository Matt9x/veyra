"""MC4 aggregator -- deterministic, thread-safe accounting over the three fact domains.

## Idempotence and conflict

Every event carries an event_id. The aggregator applies:

    same event_id + byte-identical event -> IDEMPOTENT_DUPLICATE (no double count)
    same event_id + different event     -> TELEMETRY_CONFLICT   (loud, never last-writer-wins)

Two events claiming the SAME computation_id must not both contribute provider usage: identical data is
idempotent, conflicting data is TELEMETRY_CONFLICT. The aggregator never "picks the latest".

## Thread safety and lock discipline

Ingestion is thread-safe. The lock protects ONLY the accounting dicts and is never held across an MC3
producer computation, an MC2 SQLite operation, or caller projection code. Observability must not
serialize model-cache operation.

## Not authority

Nothing here can change a cache result, a flight, a model result, or authority. It only counts facts it
was told.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Any

from .events import (
    UNKNOWN,
    CallerOutcomeEvent,
    CallerSource,
    CacheOperationEvent,
    ProviderComputationEvent,
    USAGE_SLOTS,
)
from .usage import UsageAggregate

__all__ = ["TelemetryAggregator", "IngestStatus", "TelemetryConflictError", "InvalidTelemetryEvent"]


class InvalidTelemetryEvent(Exception):
    """The event is malformed. A TELEMETRY failure -- never an MC2 corruption or MC3 waiter error."""

    code = "INVALID_TELEMETRY_EVENT"


class TelemetryConflictError(Exception):
    """Two different payloads claimed one id. Concerns the OBSERVABILITY STREAM only.

    This is explicitly NOT MC2 CORRUPT_REFUSAL, NOT cache corruption, NOT a model failure, and NOT a Core
    failure. The vocabularies stay separate.
    """

    code = "TELEMETRY_CONFLICT"


class IngestStatus:
    """Outcome of one ingest call."""

    ACCEPTED = "ACCEPTED"
    IDEMPOTENT_DUPLICATE = "IDEMPOTENT_DUPLICATE"
    CONFLICT = "CONFLICT"


#: MC2 lookup vocabulary, preserved verbatim. Corruption is NEVER rewritten to MISS.
LOOKUP_OUTCOMES = ("HIT", "MISS", "STALE_BYPASS", "CORRUPT_REFUSAL", "INCOMPATIBLE_EPOCH", "NON_CACHEABLE")
#: MC2 capture vocabulary.
CAPTURE_OUTCOMES = ("STORED", "IDEMPOTENT_SAME", "KEY_CONFLICT", "CACHEABILITY_REFUSED", "STORE_FAILURE")


@dataclass
class _Counters:
    data: dict = field(default_factory=dict)

    def inc(self, name, by=1):
        self.data[name] = self.data.get(name, 0) + by

    def get(self, name):
        return self.data.get(name, 0)


class TelemetryAggregator:
    """Deterministic aggregation of caller / computation / cache-store facts.

    One instance counts one process-local observability stream. It is NOT durable truth: destroying it
    loses only observability history and changes no cache, flight, Runtime, or Core state.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._seen_events = {}
        self._computations = {}
        self._computation_usage = {}
        self._conflicts = []
        self._counters = _Counters()
        self._usage = UsageAggregate()
        self._prompt_cache_counts = {
            "read": {"true": 0, "false": 0, "unknown": 0},
            "uncached_input": {"true": 0, "false": 0, "unknown": 0},
            "write": {"true": 0, "false": 0, "unknown": 0},
        }
        self._ages = []
        self._clock_skew = 0
        self._age_unknown = 0

    # -- helpers ---------------------------------------------------------------------

    @staticmethod
    def _canonical(event):
        """A stable, body-free fingerprint of an event payload. No secrets are involved."""
        return json.dumps(event.as_dict(), sort_keys=True, separators=(",", ":"), default=str)

    @staticmethod
    def _slot_key(value):
        if value is True:
            return "true"
        if value is False:
            return "false"
        return "unknown"

    # -- ingestion -------------------------------------------------------------------

    def ingest(self, event):
        """Ingest one event. Returns an IngestStatus constant. Raises on conflict.

        The lock is held ONLY for the accounting update below -- never across model-cache work.
        """
        if not isinstance(event, (CallerOutcomeEvent, ProviderComputationEvent, CacheOperationEvent)):
            raise InvalidTelemetryEvent("unrecognized telemetry event: " + type(event).__name__)

        payload = self._canonical(event)

        with self._lock:
            prior = self._seen_events.get(event.event_id)
            if prior is not None:
                if prior == payload:
                    return IngestStatus.IDEMPOTENT_DUPLICATE
                self._conflicts.append({
                    "kind": "EVENT_ID",
                    "event_id": event.event_id,
                    "detail": "same event_id, different payload; never resolved by last-writer-wins",
                })
                raise TelemetryConflictError(
                    "event_id " + event.event_id + " was already ingested with a DIFFERENT payload"
                )
            self._seen_events[event.event_id] = payload
            self._apply_locked(event)
        return IngestStatus.ACCEPTED

    def _apply_locked(self, event):
        if isinstance(event, CallerOutcomeEvent):
            self._apply_caller(event)
        elif isinstance(event, ProviderComputationEvent):
            self._apply_computation(event)
        else:
            self._apply_cache(event)

    def _apply_caller(self, event):
        self._counters.inc("caller_requests")
        self._counters.inc("caller_source_" + event.caller_source)

        if event.caller_source == CallerSource.LOCAL_CACHE_HIT:
            self._counters.inc("local_cache_hits")
            # A local HIT performs NO provider call. This zero is logically KNOWN, not assumed.
            self._counters.inc("provider_call_avoided_by_local_cache")
        elif event.caller_source == CallerSource.FLIGHT_PRODUCER:
            self._counters.inc("singleflight_producer_callers")
        elif event.caller_source == CallerSource.FLIGHT_SHARED:
            self._counters.inc("singleflight_shared_callers")

        if event.provider_call_performed_by_this_caller:
            self._counters.inc("provider_call_performed_by_callers")

        outcome = event.cache_lookup_outcome
        if outcome is not None:
            if outcome not in LOOKUP_OUTCOMES:
                raise InvalidTelemetryEvent("unknown cache lookup outcome: " + str(outcome))
            self._counters.inc("lookup_" + outcome)

        status = event.cache_write_status
        if status is not None:
            self._counters.inc("cache_write_" + status)

        self._record_age(event.cache_entry_age_seconds)

    def _apply_computation(self, event):
        canonical_usage = json.dumps(
            {slot: event.usage.get(slot, UNKNOWN) for slot in USAGE_SLOTS},
            sort_keys=True, separators=(",", ":"), default=str,
        )
        prior = self._computations.get(event.computation_id)
        if prior is not None:
            if prior == canonical_usage:
                self._counters.inc("provider_computation_idempotent_replays")
                return
            self._conflicts.append({
                "kind": "COMPUTATION_ID",
                "computation_id": event.computation_id,
                "detail": "same computation_id with CONFLICTING usage; refusing to pick a winner",
            })
            raise TelemetryConflictError(
                "computation_id " + event.computation_id + " reported CONFLICTING usage"
            )

        self._computations[event.computation_id] = canonical_usage
        self._computation_usage[event.computation_id] = {
            slot: event.usage.get(slot, UNKNOWN) for slot in USAGE_SLOTS
        }
        self._counters.inc("provider_computations")
        self._counters.inc("provider_calls")

        # Provider usage is counted EXACTLY ONCE, here, on the unique computation event.
        self._usage.add_usage(event.usage)

        observation = event.prompt_cache
        pairs = (("read", observation.read), ("uncached_input", observation.uncached_input), ("write", observation.write))
        for name, value in pairs:
            self._prompt_cache_counts[name][self._slot_key(value)] += 1

    def _apply_cache(self, event):
        if event.operation == "lookup":
            if event.outcome not in LOOKUP_OUTCOMES:
                raise InvalidTelemetryEvent("unknown lookup outcome: " + str(event.outcome))
            self._counters.inc("lookup_" + event.outcome)
            self._record_age(event.cache_entry_age_seconds)
        elif event.operation == "capture":
            if event.outcome not in CAPTURE_OUTCOMES:
                raise InvalidTelemetryEvent("unknown capture outcome: " + str(event.outcome))
            self._counters.inc("capture_" + event.outcome)
            if event.outcome == "STORE_FAILURE":
                self._counters.inc("cache_write_failures")
        elif event.operation == "invalidation":
            self._counters.inc("invalidations")
        else:
            raise InvalidTelemetryEvent("unknown cache operation: " + str(event.operation))

    def _record_age(self, age):
        if isinstance(age, bool):
            self._age_unknown += 1
        elif isinstance(age, (int, float)):
            if age < 0:
                self._clock_skew += 1
            else:
                self._ages.append(float(age))
        elif age == "CLOCK_SKEW":
            self._clock_skew += 1
        elif age is not None:
            self._age_unknown += 1

    # -- snapshot --------------------------------------------------------------------

    def snapshot(self):
        """A deterministic aggregate snapshot. Counts and sums only -- never a body or a secret.

        Deliberately exposes NO composite "cache effectiveness score": a transparent vector of facts is
        preferred over one magic number.
        """
        with self._lock:
            ages = sorted(self._ages)
            age_summary = {}
            if ages:
                age_summary = {
                    "samples": len(ages),
                    "min_seconds": ages[0],
                    "max_seconds": ages[-1],
                    "median_seconds": ages[len(ages) // 2],
                }
            else:
                age_summary = {"samples": 0}
            age_summary["clock_skew_count"] = self._clock_skew
            age_summary["unknown_age_count"] = self._age_unknown

            counters = dict(sorted(self._counters.data.items()))
            hits = counters.get("lookup_HIT", 0)
            misses = counters.get("lookup_MISS", 0)
            eligible = sum(counters.get("lookup_" + o, 0) for o in LOOKUP_OUTCOMES)

            return {
                "artifact": "MC4-TELEMETRY-SNAPSHOT",
                "telemetry_schema_version": 1,
                "counters": counters,
                "rates": {
                    # Denominators are NAMED. No ambiguous single "hit_rate".
                    "lookup_hit_rate": {
                        "numerator": hits,
                        "denominator": eligible,
                        "denominator_class": "all eligible local-cache lookups",
                        "value": (hits / eligible) if eligible else None,
                    },
                    "clean_hit_rate": {
                        "numerator": hits,
                        "denominator": hits + misses,
                        "denominator_class": "HIT + MISS; STALE_BYPASS, CORRUPT_REFUSAL and INCOMPATIBLE_EPOCH are excluded and reported separately",
                        "value": (hits / (hits + misses)) if (hits + misses) else None,
                    },
                },
                "provider_usage": self._usage.as_dict(),
                "provider_prompt_cache_signals": {k: dict(sorted(v.items())) for k, v in sorted(self._prompt_cache_counts.items())},
                "cache_age": age_summary,
                "unique_computations": len(self._computations),
                "telemetry_conflicts": list(self._conflicts),
                "unknown_exit_paths": 0,
            }
