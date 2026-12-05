"""Durable cache entry construction -- the pure MC2 builder.

A durable entry is built from an **already-validated** MC1 request identity plus a normalized
`CanonicalModelResponse`. The builder is pure: it performs no I/O, opens no database, and consults
no store. Given the same inputs and the same `created_at`, it produces byte-identical output.

Frozen contracts implemented here:

* `contracts/DURABLE-CACHE-ENTRY-v1.json` -- the stored shape;
* `contracts/CANONICAL-MODEL-RESPONSE-v1.json` -- the response shape;
* `contracts/CACHEABILITY-MATRIX-v1.json` -- what may be stored at all.

**Digests are never trusted from a caller.** `request_digest` is recomputed through MC1,
`response_digest` is recomputed over the canonical semantic payload, and `entry_digest` is recomputed
over the canonical entry bytes. A caller-supplied digest is at most a cross-check; a mismatch is a
typed refusal rather than a hint to prefer one over the other.

**Layer separation is preserved exactly.** `response_digest` covers the *semantic payload only*
(`kind`, `rationale`) -- never usage, never the origin provider request id, never cache provenance,
never `created_at`. Those live on the entry and therefore move the *storage* digest instead. That
asymmetry is the frozen MC0 P/V split, and it is asserted in both directions.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Any, Mapping

from . import contracts as _mc1_contracts
from .canonical_json import canonical_json_bytes
from .errors import RequestIdentityError
from .request_identity import DIGEST_DOMAIN, RequestIdentity, derive_identity
from .store_errors import CacheabilityRefused, EntryDigestMismatch, EntryInvalid

__all__ = [
    "STORE_FORMAT_VERSION",
    "ENTRY_DIGEST_DOMAIN",
    "RESPONSE_DIGEST_DOMAIN",
    "KEY_LOCATOR_DOMAIN",
    "CACHEABLE_KINDS",
    "UNKNOWN",
    "USAGE_SLOTS",
    "canonical_response_semantic_bytes",
    "response_digest",
    "canonical_entry_bytes",
    "entry_digest",
    "entry_digest_of_bytes",
    "key_locator_digest",
    "canonical_key_material_bytes",
    "unknown_usage",
    "build_durable_entry",
    "validate_durable_entry",
]

#: Physical storage representation revision. NOT the semantic CacheContractEpoch (MC2 section H).
STORE_FORMAT_VERSION = 1

#: Digest domains. Each is a distinct ASCII prefix followed by one NUL separator byte.
ENTRY_DIGEST_DOMAIN = "zonghe.cache-entry/v1"
RESPONSE_DIGEST_DOMAIN = "zonghe.model-response/v1"
KEY_LOCATOR_DOMAIN = "zonghe.cache-key-index/v1"

#: The ONLY response kinds that may be durably stored under the frozen V1 matrix.
CACHEABLE_KINDS = ("PROPOSE_FINISH", "REQUEST_INPUT")

#: The single representation of absent provider accounting data (R1-D). Never a manufactured zero.
UNKNOWN = "unknown"

#: The five frozen usage slots, in frozen order.
USAGE_SLOTS = (
    "provider_uncached_input_tokens",
    "provider_cache_read_tokens",
    "provider_cache_write_tokens",
    "provider_output_tokens",
    "provider_reasoning_tokens",
)


def _digest(domain: str, payload: bytes) -> str:
    """`SHA256(ASCII(domain) || 0x00 || payload)` as lowercase hex. Full 256 bits."""
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + payload).hexdigest()


@lru_cache(maxsize=None)
def _frozen_validator(contract_filename: str):
    """A Draft 2020-12 validator over one frozen contract artifact, compiled once per process.

    The frozen contracts are immutable (MC0 is FROZEN), so a validator compiled from one is
    immutable too; rebuilding it on every capture/lookup would pay the metaschema compile each
    call. Keyed by artifact file name so the schema text is always read through the frozen loader
    and never restated here. The validator is used concurrently from multiple threads:
    `iter_errors` mutates nothing, and `lru_cache` safely arbitrates the one-time construction.
    """
    from jsonschema import Draft202012Validator  # noqa: PLC0415

    return Draft202012Validator(_mc1_contracts.load_contract_json(contract_filename))


def _entry_validator():
    return _frozen_validator("DURABLE-CACHE-ENTRY-v1.json")


def _response_validator():
    return _frozen_validator("CANONICAL-MODEL-RESPONSE-v1.json")


def _first_error_message(validator, document: Mapping[str, Any], label: str) -> str:
    """A privacy-safe description of the first schema failure.

    Reports the failing keyword and path. Deliberately does not interpolate the offending value: a
    refused entry may contain provider output text, and a refusal message is not the place for it.
    """
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    if not errors:
        return ""
    first = errors[0]
    keyword = getattr(first, "validator", None) or getattr(first, "keyword", "invalid")
    path = "".join(f"/{p}" for p in first.absolute_path) or "/"
    return f"{label}: {keyword} violation at {path}"


def canonical_response_semantic_bytes(response: Mapping[str, Any]) -> bytes:
    """Canonical bytes of the SEMANTIC payload only -- `kind` and `rationale`.

    Everything else on a normalized response is deliberately outside the semantic digest: usage is
    accounting, the provider request id is provenance, and cache provenance describes *how the
    cache got the bytes* rather than what the model said.
    """
    semantic = {"kind": response["kind"], "rationale": response["rationale"]}
    return canonical_json_bytes(semantic)


def response_digest(response: Mapping[str, Any]) -> str:
    """Recompute `SHA256("zonghe.model-response/v1" || 0x00 || canonical semantic bytes)`."""
    return _digest(RESPONSE_DIGEST_DOMAIN, canonical_response_semantic_bytes(response))


def canonical_entry_bytes(entry: Mapping[str, Any]) -> bytes:
    """Canonical bytes of a complete durable entry, under `zonghe-canonical-json/1`.

    One canonicalizer, shared with MC1 -- MC2 does not add a second JSON implementation.
    """
    return canonical_json_bytes(entry)


def entry_digest(entry: Mapping[str, Any]) -> str:
    """Storage-integrity identity: `SHA256("zonghe.cache-entry/v1" || 0x00 || canonical entry bytes)`

    This is content addressing for the CAS layer. It is **storage integrity identity only** -- not
    request identity, not response semantic identity, not authority, not evidence.
    """
    return _digest(ENTRY_DIGEST_DOMAIN, canonical_entry_bytes(entry))


def entry_digest_of_bytes(canonical: bytes) -> str:
    """`entry_digest` over bytes that are ALREADY in canonical form.

    `entry_digest` serializes an entry document first. This variant hashes exactly the bytes it is
    given -- at capture, the canonical bytes about to be stored; at lookup, the stored `entry_bytes`
    themselves -- so the storage digest is computed once and verified against the exact stored
    bytes, with no re-serialization and no possibility of a non-canonical stored blob canonicalizing
    its way past the integrity check.
    """
    return _digest(ENTRY_DIGEST_DOMAIN, canonical)


def canonical_key_material_bytes(key: Mapping[str, Any]) -> bytes:
    """Canonical bytes of the frozen five-field `CacheKeyMaterial`."""
    return canonical_json_bytes(
        {
            "cache_contract_epoch": key["cache_contract_epoch"],
            "workspace_namespace": key["workspace_namespace"],
            "provider_id": key["provider_id"],
            "model_id": key["model_id"],
            "request_digest": key["request_digest"],
        }
    )


def key_locator_digest(key: Mapping[str, Any]) -> str:
    """Storage index key: `SHA256("zonghe.cache-key-index/v1" || 0x00 || canonical key bytes)`."""
    return _digest(KEY_LOCATOR_DOMAIN, canonical_key_material_bytes(key))


def unknown_usage() -> dict[str, Any]:
    """The frozen five-slot unknown usage object (R1-D).

    Unknownness has exactly ONE representation. A provider that reported nothing is stored as five
    literal "unknown" strings -- never zeros, and never by omitting the object.
    """
    return {slot: UNKNOWN for slot in USAGE_SLOTS}


def validate_durable_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly validate a durable entry against the frozen stored contract.

    Note the schema itself already makes `TOOL_CALL` unrepresentable: `semantic.kind` is an enum of
    the two cacheable kinds. That is a mechanical refusal, not a prose promise.
    """
    validator = _entry_validator()
    problem = _first_error_message(validator, entry, "durable entry")
    if problem:
        raise EntryInvalid(problem)
    return dict(entry)


def build_durable_entry(
    *,
    request: Mapping[str, Any],
    response: Mapping[str, Any],
    created_at: str,
    identity: RequestIdentity | None = None,
    origin_provider_usage: Mapping[str, Any] | None = None,
    origin_provider_request_id: str | None = None,
    runtime_head_at_capture: str | None = None,
    expected_request_digest: str | None = None,
    expected_response_digest: str | None = None,
) -> dict[str, Any]:
    """Build a `DurableCacheEntry` from a validated request and a normalized response.

    The request identity is derived **through MC1** (not accepted), so the epoch, namespace, provider,
    model and request digest are all bound to the same validated request the caller passed.

    `expected_*` parameters exist so a caller may *cross-check* a digest it believes it knows. They
    can only cause a refusal; they can never substitute for recomputation (MC2 section P).
    """
    # 1. Identity through MC1 -- the only source of request identity.
    if identity is None:
        identity = derive_identity(request)
    canonical_request = identity.canonical_request

    # 2. Response shape against the frozen response contract.
    response_validator = _response_validator()
    problem = _first_error_message(response_validator, response, "canonical response")
    if problem:
        raise EntryInvalid(problem)

    # 3. Cacheability. The matrix is enforced mechanically, and "the caller says it is cacheable" is
    #    never authority.
    kind = response["kind"]
    if kind not in CACHEABLE_KINDS:
        raise CacheabilityRefused(
            f"response kind {kind!r} is NON_CACHEABLE under the frozen V1 matrix "
            f"(cacheable kinds: {CACHEABLE_KINDS})",
            detail=f"kind={kind}",
        )

    # 4. Recompute the semantic response digest independently.
    computed_response_digest = response_digest(response)
    if expected_response_digest is not None and expected_response_digest != computed_response_digest:
        raise EntryDigestMismatch(
            "caller-supplied response_digest does not match the independently recomputed digest",
            detail=f"supplied={expected_response_digest[:16]} computed={computed_response_digest[:16]}",
        )

    # 5. Cross-check any caller-supplied request digest against MC1 truth.
    if expected_request_digest is not None and expected_request_digest != identity.request_digest:
        raise EntryDigestMismatch(
            "caller-supplied request_digest does not match the MC1-derived digest",
            detail=f"supplied={expected_request_digest[:16]} derived={identity.request_digest[:16]}",
        )

    # 6. Usage: explicit unknowns, never manufactured zeros.
    usage = dict(origin_provider_usage) if origin_provider_usage is not None else unknown_usage()

    entry: dict[str, Any] = {
        "cache_contract_epoch": canonical_request["cache_contract_epoch"],
        "created_at": created_at,
        "workspace_namespace": canonical_request["workspace_namespace"],
        "provider_id": canonical_request["provider_id"],
        "model_id": canonical_request["model_id"],
        "request_digest": identity.request_digest,
        "cacheability_disposition": "CACHEABLE",
        "terminal": True,
        "semantic": {"kind": kind, "rationale": response["rationale"]},
        "response_digest": computed_response_digest,
        "origin_provider_usage": usage,
    }
    if origin_provider_request_id is not None:
        entry["origin_provider_request_id"] = origin_provider_request_id

    provenance: dict[str, Any] = {"origin": "provider_call_capture"}
    if runtime_head_at_capture is not None:
        provenance["runtime_head_at_capture"] = runtime_head_at_capture
    entry["cache_provenance"] = provenance

    return validate_durable_entry(entry)
