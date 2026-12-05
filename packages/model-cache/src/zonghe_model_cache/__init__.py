"""Zonghe Model Cache -- MC1 exact request identity.

Scope of this package, in one line:

    request body  ->  CanonicalModelRequest  ->  RequestIdentity / CacheKeyMaterial  ->  STOP

Implemented here: strict validation against the frozen `zonghe-model-request/1` schema,
`zonghe-canonical-json/1` serialization, `request_digest`, workspace namespace derivation,
`CacheKeyMaterial` construction, and the narrow bridge + compatibility guard for the pinned
Runtime request boundary.

**Not** implemented here, deliberately, and not stubbed either: response persistence, response
capture, response digest storage, cache lookup against a store, CAS, SQLite, eviction, TTL policy,
single-flight, provider prompt-cache accounting, cache-hit replay into the Runtime, and the
telemetry pipeline. Those are MC2+ work behind a separate authorization. This package contains
no `CacheStore`, no `ResponseStore`, no `put_response`, no `get_response`, no `lookup_response`,
no `evict`, no `singleflight`, and no `lease` -- there is no HIT and no MISS, because there is no
lookup.

Authority invariant, permanent: a computed identity is **identity/lookup correlation only**.
CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT.
Nothing in this package may be read as any of those, and no failure here implies Core authority.
"""

from __future__ import annotations

from .canonical_json import PROFILE, canonical_json_bytes, canonical_json_text
from .contracts import EPOCH, EPOCH_IDENTITY, KEY_SCHEMA_ID, REQUEST_SCHEMA_ID
from .errors import (
    CanonicalSerializationError,
    IncompatibleContractEpoch,
    InvalidCanonicalRequest,
    InvalidWorkspaceNamespaceInput,
    RequestIdentityError,
    RuntimeContractDrift,
    UnsupportedModelVisibleField,
)
from .request_identity import (
    DIGEST_DOMAIN,
    CacheKeyMaterial,
    RequestIdentity,
    build_key_material,
    canonical_request_bytes,
    decode_canonical_request,
    derive_identity,
    request_digest,
    validate_request,
)
from .flight import FLIGHT_PHASES, Flight, SingleFlightCoordinator, Waiter, WaiterResult
from .flight_errors import (
    FlightClosed,
    FlightError,
    InvalidExecutionProfile,
    ProducerFailed,
    ReentrantFlight,
    WaiterCancelled,
    WaiterTimeout,
)
from .flight_identity import (
    DEFAULT_PROFILE,
    EXECUTION_PROFILE_DOMAIN,
    FLIGHT_KEY_DOMAIN,
    CredentialIdentityToken,
    ExecutionProfile,
    FlightKey,
    PolicyField,
    ProxyCredentialIdentityToken,
    ProxyRouteIdentity,
    UNSPECIFIED,
    explicit,
    flight_key_digest,
    flight_key_for,
    canonical_profile_bytes,
    new_credential_identity,
    new_proxy_credential_identity,
    profile_digest,
)
from .store import DurableResponseStore, LookupOutcome, LookupResult, StoreResult
from .store_entry import (
    CACHEABLE_KINDS,
    ENTRY_DIGEST_DOMAIN,
    KEY_LOCATOR_DOMAIN,
    RESPONSE_DIGEST_DOMAIN,
    STORE_FORMAT_VERSION,
    build_durable_entry,
    canonical_entry_bytes,
    canonical_key_material_bytes,
    canonical_response_semantic_bytes,
    entry_digest,
    key_locator_digest,
    response_digest,
    unknown_usage,
    validate_durable_entry,
)
from .store_location import (
    QUALIFICATION_FORBIDDEN_ROOTS,
    location_allows,
    validate_store_location,
)
from .store_errors import (
    CacheabilityRefused,
    EntryDigestMismatch,
    EntryInvalid,
    KeyConflict,
    StoreCorruption,
    StoreError,
    StoreFormatIncompatible,
    StoreLocationRefused,
    StoreUnavailable,
)
from .runtime_bridge import (
    assert_runtime_body_compatible,
    canonical_request_from_runtime_body,
    runtime_body_field_report,
)
from .telemetry import (
    CAPTURE_OUTCOMES,
    CLOCK_SKEW,
    LOOKUP_OUTCOMES,
    TELEMETRY_SCHEMA_VERSION,
    UNKNOWN,
    USAGE_SLOTS,
    CallerOutcomeEvent,
    CallerSource,
    CacheOperationEvent,
    CostCompleteness,
    CostResult,
    IngestStatus,
    InvalidTelemetryEvent,
    KnownUnknownSum,
    PricingProfile,
    PromptCacheObservation,
    ProviderComputationEvent,
    ReasoningBilling,
    TelemetryAggregator,
    TelemetryConflictError,
    TelemetryGuard,
    TelemetryWriteStatus,
    UsageAggregate,
    aggregate_usage,
    compute_entry_age_seconds,
    cost_of_usage,
    is_known_slot,
)
from .workspace_namespace import (
    NAMESPACE_HEX_CHARS,
    NAMESPACE_PATTERN,
    canonical_workspace_identity_bytes,
    canonical_workspace_path,
    is_valid_namespace,
    workspace_namespace,
)

__all__ = [
    "PROFILE",
    "canonical_json_bytes",
    "canonical_json_text",
    "EPOCH",
    "EPOCH_IDENTITY",
    "REQUEST_SCHEMA_ID",
    "KEY_SCHEMA_ID",
    "DIGEST_DOMAIN",
    "NAMESPACE_HEX_CHARS",
    "NAMESPACE_PATTERN",
    "RequestIdentity",
    "CacheKeyMaterial",
    "validate_request",
    "canonical_request_bytes",
    "request_digest",
    "derive_identity",
    "build_key_material",
    "decode_canonical_request",
    "workspace_namespace",
    "canonical_workspace_path",
    "canonical_workspace_identity_bytes",
    "is_valid_namespace",
    "RequestIdentityError",
    "InvalidCanonicalRequest",
    "IncompatibleContractEpoch",
    "UnsupportedModelVisibleField",
    "InvalidWorkspaceNamespaceInput",
    "CanonicalSerializationError",
    "RuntimeContractDrift",
    "assert_runtime_body_compatible",
    "canonical_request_from_runtime_body",
    "runtime_body_field_report",
    "DurableResponseStore",
    "LookupOutcome",
    "LookupResult",
    "StoreResult",
    "STORE_FORMAT_VERSION",
    "CACHEABLE_KINDS",
    "ENTRY_DIGEST_DOMAIN",
    "RESPONSE_DIGEST_DOMAIN",
    "KEY_LOCATOR_DOMAIN",
    "build_durable_entry",
    "validate_durable_entry",
    "canonical_entry_bytes",
    "canonical_key_material_bytes",
    "canonical_response_semantic_bytes",
    "unknown_usage",
    "entry_digest",
    "response_digest",
    "key_locator_digest",
    "StoreError",
    "StoreUnavailable",
    "StoreFormatIncompatible",
    "StoreCorruption",
    "EntryInvalid",
    "EntryDigestMismatch",
    "KeyConflict",
    "CacheabilityRefused",
    "StoreLocationRefused",
    "validate_store_location",
    "location_allows",
    "QUALIFICATION_FORBIDDEN_ROOTS",
    "SingleFlightCoordinator",
    "Flight",
    "Waiter",
    "WaiterResult",
    "FLIGHT_PHASES",
    "ExecutionProfile",
    "FlightKey",
    "flight_key_for",
    "flight_key_digest",
    "profile_digest",
    "DEFAULT_PROFILE",
    "CredentialIdentityToken",
    "ProxyCredentialIdentityToken",
    "ProxyRouteIdentity",
    "new_credential_identity",
    "new_proxy_credential_identity",
    "PolicyField",
    "UNSPECIFIED",
    "explicit",
    "canonical_profile_bytes",
    "EXECUTION_PROFILE_DOMAIN",
    "FLIGHT_KEY_DOMAIN",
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
    "ReasoningBilling",
    "CostCompleteness",
    "PricingProfile",
    "CostResult",
    "cost_of_usage",
    "TelemetryGuard",
    "TelemetryWriteStatus",
    "FlightError",
    "InvalidExecutionProfile",
    "ReentrantFlight",
    "FlightClosed",
    "WaiterCancelled",
    "WaiterTimeout",
    "ProducerFailed",
]

#: MC4 is observability only. It never alters the outcome it observes.
MC4_SCOPE = "PROCESS_LOCAL_OBSERVABILITY"
#: No persistent telemetry sink is introduced by MC4; persistence/export is a separate product decision.
PERSISTENT_TELEMETRY_SINK = False
#: Permanent architecture ruling, restated so it travels with the code.
SEMANTIC_CACHE = "OUT_OF_SCOPE"
