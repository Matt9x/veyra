"""MC4 telemetry events -- three SEPARATE fact domains.

## Why the separation is load-bearing

100 same-key callers under MC3 produce:

    caller events                = 100
    actual provider computations =   1

If provider usage were attached independently to all 100 caller events and then summed, usage would be
100x wrong. So MC4 keeps three fact domains strictly apart:

1. CallerOutcomeEvent          -- "How was THIS caller served?"
2. ProviderComputationEvent    -- "Did one ACTUAL provider/model computation occur?"
3. CacheOperationEvent         -- "What happened to lookup/capture/invalidation?"

Provider usage is OWNED BY THE UNIQUE COMPUTATION EVENT. Waiters may REFERENCE a computation id; they
must never duplicate its provider usage as current consumption.

## Usage and the origin/current distinction

Providers report usage with unknownness preserved: each frozen slot is an int >= 0 or the literal
string "unknown". A missing provider field is NEVER zero.

A durable cache entry carries origin_provider_usage -- the HISTORICAL cost of the call that created it.
On a later local HIT, provider_call_performed is false and the CURRENT provider usage is exactly zero
BECAUSE NO CALL HAPPENED (a logically known zero, not an assumed one). Origin numbers may be shown as
historical metadata and must NEVER be added to current totals.

## No authority

Nothing here is authority. Telemetry is descriptive only. CACHE HIT != DONE != EVIDENCE != OBSERVATION
!= RECEIPT != AUTHORIZATION != CORE VERDICT.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping

__all__ = [
    "TELEMETRY_SCHEMA_VERSION",
    "USAGE_SLOTS",
    "UNKNOWN",
    "CallerSource",
    "PromptCacheObservation",
    "CallerOutcomeEvent",
    "ProviderComputationEvent",
    "CacheOperationEvent",
]

#: Independent telemetry schema revision. This is NOT the CacheContractEpoch and NOT the store format
#: version: changing telemetry fields does not invalidate cache entries, and the telemetry schema has no
#: authority over cache interpretation.
TELEMETRY_SCHEMA_VERSION = 1

#: The frozen MC0 normalized provider usage slots. MC4 consumes these; it does not decode vendor payloads.
USAGE_SLOTS = (
    "provider_uncached_input_tokens",
    "provider_cache_read_tokens",
    "provider_cache_write_tokens",
    "provider_output_tokens",
    "provider_reasoning_tokens",
)

#: The single representation of provider unknownness (MC0 R1-D). Never zero, never omitted.
UNKNOWN = "unknown"


class CallerSource:
    """Small, closed vocabulary for how a caller was served.

    DIRECT_COMPUTATION is RESERVED and currently UNREACHABLE in the MC1-MC3 composition: there is no path
    that performs a provider computation outside a single-flight producer. It is kept reserved rather than
    removed, and no code fabricates it.
    """

    LOCAL_CACHE_HIT = "LOCAL_CACHE_HIT"
    FLIGHT_PRODUCER = "FLIGHT_PRODUCER"
    FLIGHT_SHARED = "FLIGHT_SHARED"
    DIRECT_COMPUTATION = "DIRECT_COMPUTATION"  # reserved; not reachable in MC1-MC3

    ALL = (LOCAL_CACHE_HIT, FLIGHT_PRODUCER, FLIGHT_SHARED, DIRECT_COMPUTATION)
    #: Sources MC1-MC3 can actually produce today.
    REACHABLE = (LOCAL_CACHE_HIT, FLIGHT_PRODUCER, FLIGHT_SHARED)


@dataclass(frozen=True)
class PromptCacheObservation:
    """Independent provider prompt-cache observations for ONE real provider call.

    Provider prompt caching is NOT an exclusive hit/miss state. A single call may simultaneously serve
    tokens from cache, take new uncached input, and write to the cache. Each observation is therefore
    independent and tri-state: True / False / "unknown".

    Derived from the frozen normalized slots by one rule:

        known token count > 0  -> True
        known token count == 0 -> False
        "unknown"              -> "unknown"

    This is deliberately NOT a local cache fact: provider prompt-cache activity happens during a REAL
    provider call, so it can never describe a LOCAL_CACHE_HIT execution.
    """

    read: Any = UNKNOWN
    uncached_input: Any = UNKNOWN
    write: Any = UNKNOWN

    @staticmethod
    def _observe(value: Any) -> Any:
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value > 0
        return UNKNOWN

    @classmethod
    def from_usage(cls, usage: Mapping[str, Any]) -> "PromptCacheObservation":
        return cls(
            read=cls._observe(usage.get("provider_cache_read_tokens", UNKNOWN)),
            uncached_input=cls._observe(usage.get("provider_uncached_input_tokens", UNKNOWN)),
            write=cls._observe(usage.get("provider_cache_write_tokens", UNKNOWN)),
        )

    def as_dict(self) -> dict[str, Any]:
        return {"read": self.read, "uncached_input": self.uncached_input, "write": self.write}


def _new_event_id() -> str:
    """A safe, opaque correlation id. Never derived from secrets, prompts, or response text."""
    return "evt-" + uuid.uuid4().hex


@dataclass(frozen=True)
class CallerOutcomeEvent:
    """How ONE logical caller request was served. Exactly one per logical caller request.

    This event does NOT own provider usage. On a shared or cache-served path it carries no current
    provider consumption at all; provider usage belongs to the unique ProviderComputationEvent.
    """

    workspace_namespace: str
    provider_id: str
    model_id: str
    request_digest: str
    caller_source: str
    cache_lookup_outcome: str | None = None
    provider_call_performed_by_this_caller: bool = False
    computation_id: str | None = None
    flight_generation: int | None = None
    cache_entry_age_seconds: float | str | None = None
    cache_write_status: str | None = None
    origin_provider_usage: Mapping[str, Any] | None = None
    event_id: str = field(default_factory=_new_event_id)
    telemetry_schema_version: int = TELEMETRY_SCHEMA_VERSION

    def as_dict(self) -> dict[str, Any]:
        """A body-free, secret-free serialization.

        There is deliberately NO field that could carry prompt text, a response body, a raw path, or a
        credential value. origin_provider_usage is HISTORICAL metadata and is explicitly labelled.
        """
        return {
            "telemetry_schema_version": self.telemetry_schema_version,
            "event_id": self.event_id,
            "event_type": "CallerOutcomeEvent",
            "workspace_namespace": self.workspace_namespace,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "request_digest": self.request_digest,
            "caller_source": self.caller_source,
            "cache_lookup_outcome": self.cache_lookup_outcome,
            "provider_call_performed_by_this_caller": self.provider_call_performed_by_this_caller,
            "computation_id": self.computation_id,
            "flight_generation": self.flight_generation,
            "cache_entry_age_seconds": self.cache_entry_age_seconds,
            "cache_write_status": self.cache_write_status,
            "origin_provider_usage_historical": (
                dict(self.origin_provider_usage) if self.origin_provider_usage is not None else None
            ),
        }


@dataclass(frozen=True)
class ProviderComputationEvent:
    """Exactly ONE event per ACTUAL provider/model computation. It OWNS the provider usage.

    One MC3 Flight generation that executes one computation produces exactly one of these, regardless of
    how many callers shared it. Waiters reference computation_id; they do not clone this event.
    """

    computation_id: str
    workspace_namespace: str
    provider_id: str
    model_id: str
    request_digest: str
    usage: Mapping[str, Any]
    flight_generation: int | None = None
    producer_outcome_class: str = "SUCCEEDED"
    provider_latency_ms: float | None = None
    event_id: str = field(default_factory=_new_event_id)
    telemetry_schema_version: int = TELEMETRY_SCHEMA_VERSION

    @property
    def provider_call_performed(self) -> bool:
        return True

    @property
    def prompt_cache(self) -> PromptCacheObservation:
        return PromptCacheObservation.from_usage(self.usage)

    def as_dict(self) -> dict[str, Any]:
        return {
            "telemetry_schema_version": self.telemetry_schema_version,
            "event_id": self.event_id,
            "event_type": "ProviderComputationEvent",
            "computation_id": self.computation_id,
            "workspace_namespace": self.workspace_namespace,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "request_digest": self.request_digest,
            "provider_call_performed": True,
            "flight_generation": self.flight_generation,
            "producer_outcome_class": self.producer_outcome_class,
            "provider_latency_ms": self.provider_latency_ms,
            "provider_usage": {slot: self.usage.get(slot, UNKNOWN) for slot in USAGE_SLOTS},
            "provider_prompt_cache": self.prompt_cache.as_dict(),
        }


@dataclass(frozen=True)
class CacheOperationEvent:
    """What happened to a cache-store operation. Preserves the MC2 vocabulary exactly.

    CORRUPT_REFUSAL is never rewritten to MISS, and STALE_BYPASS is never merged into MISS.
    """

    operation: str
    outcome: str
    workspace_namespace: str
    provider_id: str
    model_id: str
    request_digest: str
    cache_entry_age_seconds: float | str | None = None
    failure_class: str | None = None
    event_id: str = field(default_factory=_new_event_id)
    telemetry_schema_version: int = TELEMETRY_SCHEMA_VERSION

    def as_dict(self) -> dict[str, Any]:
        return {
            "telemetry_schema_version": self.telemetry_schema_version,
            "event_id": self.event_id,
            "event_type": "CacheOperationEvent",
            "operation": self.operation,
            "outcome": self.outcome,
            "workspace_namespace": self.workspace_namespace,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "request_digest": self.request_digest,
            "cache_entry_age_seconds": self.cache_entry_age_seconds,
            "failure_class": self.failure_class,
        }
