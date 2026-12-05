"""MC4 telemetry / accounting -- OBSERVABILITY ONLY.

This package answers, without inventing anything:

1. What happened to THIS caller?
2. How many ACTUAL provider computations occurred?
3. How much provider usage was actually reported?
4. Was provider-side prompt-cache activity observed?
5. Was the caller served by local durable cache, a fresh single-flight producer, or another caller
   shared single-flight computation?
6. How old was a local cache entry when used?
7. How effective are local cache + single-flight, WITHOUT inventing provider behaviour, token counts,
   prices, or authority?

## Three separate fact domains

CallerOutcomeEvent / ProviderComputationEvent / CacheOperationEvent are never collapsed. Provider usage is
owned by the UNIQUE computation event: 100 same-key callers produce 100 caller events and 1 computation
event, and summing per-caller usage would be 100x wrong.

## Permanent invariants

    TELEMETRY FAILURE != MODEL FAILURE
    CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT
    SEMANTIC_CACHE = OUT_OF_SCOPE

MC4 is observability only: it never alters the outcome it observes, and nothing here is authority.
"""

from __future__ import annotations

from .aggregator import (
    CAPTURE_OUTCOMES,
    LOOKUP_OUTCOMES,
    IngestStatus,
    InvalidTelemetryEvent,
    TelemetryAggregator,
    TelemetryConflictError,
)
from .cache_age import CLOCK_SKEW, compute_entry_age_seconds, parse_utc
from .events import (
    TELEMETRY_SCHEMA_VERSION,
    UNKNOWN,
    USAGE_SLOTS,
    CallerOutcomeEvent,
    CallerSource,
    CacheOperationEvent,
    PromptCacheObservation,
    ProviderComputationEvent,
)
from .pricing import (
    CostCompleteness,
    CostResult,
    PricingProfile,
    ReasoningBilling,
    cost_of_usage,
)
from .safety import TelemetryGuard, TelemetryWriteStatus
from .usage import KnownUnknownSum, UsageAggregate, aggregate_usage, is_known_slot

__all__ = [
    "TELEMETRY_SCHEMA_VERSION",
    "USAGE_SLOTS",
    "UNKNOWN",
    "CallerSource",
    "PromptCacheObservation",
    "CallerOutcomeEvent",
    "ProviderComputationEvent",
    "CacheOperationEvent",
    "TelemetryAggregator",
    "IngestStatus",
    "TelemetryConflictError",
    "InvalidTelemetryEvent",
    "LOOKUP_OUTCOMES",
    "CAPTURE_OUTCOMES",
    "KnownUnknownSum",
    "UsageAggregate",
    "aggregate_usage",
    "is_known_slot",
    "CLOCK_SKEW",
    "compute_entry_age_seconds",
    "parse_utc",
    "ReasoningBilling",
    "CostCompleteness",
    "PricingProfile",
    "CostResult",
    "cost_of_usage",
    "TelemetryGuard",
    "TelemetryWriteStatus",
]
