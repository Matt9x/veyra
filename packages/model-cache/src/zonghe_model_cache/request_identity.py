"""MC1 -- EXACT REQUEST IDENTITY.

The pipeline implemented here, and nothing beyond it:

    request body  ->  CanonicalModelRequest  ->  RequestIdentity / CacheKeyMaterial  ->  STOP

There is deliberately no cache lookup, no store, no CAS, no single-flight, no telemetry pipeline,
and no provider call anywhere in this package. A HIT does not exist in MC1. The identity computed
here is **identity/lookup correlation only** -- never authority, permission, evidence, receipt,
observation, authorization, or a Core verdict.

Frozen pieces implemented by this module:

* strict Draft 2020-12 validation against `contracts/CANONICAL-MODEL-REQUEST-v1.json`;
* `zonghe-canonical-json/1` serialization (delegated to the single serializer);
* `request_digest = SHA256("zonghe.model-request/v1" || 0x00 || canonical_request_bytes)`;
* `CacheKeyMaterial` construction with exactly the five frozen fields.

What is deliberately **not** hashed or keyed, per `CACHE-KEY-MATERIAL-v1.json`:
timeouts, proxy, credentials, retry/backoff, attempt index, local request id, provider request id,
usage, diagnostics, HTTP headers, Runtime HEAD. `Runtime HEAD` in particular is *not* identity:
the same request at a different Runtime commit must digest identically.

Model semantics are never auto-filled. `temperature`, `top_p`, `seed`, `stop`, `max_tokens`,
`response_format`, reasoning configuration, `parallel_tool_calls`, attachments and provider
defaults are absent by contract and are never injected as guessed defaults. Their appearance in a
Runtime body is a `CACHE_EPOCH_BUMP_REQUIRED` event, reported -- never silently dropped.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Mapping, Sequence

from . import contracts
from .canonical_json import canonical_json_bytes
from .errors import (
    IncompatibleContractEpoch,
    InvalidCanonicalRequest,
    RequestIdentityError,
    UnsupportedModelVisibleField,
)

__all__ = [
    "DIGEST_DOMAIN",
    "DIGEST_DOMAIN_BYTES",
    "REVIEW_BANNER",
    "RequestIdentity",
    "CacheKeyMaterial",
    "validate_request",
    "canonical_request_bytes",
    "request_digest",
    "derive_identity",
    "build_key_material",
    "decode_canonical_request",
]

#: The frozen domain-separation string. Changing it is a new contract epoch, not a patch.
DIGEST_DOMAIN = "zonghe.model-request/v1"
#: ASCII bytes of the domain string, then the frozen single NUL separator byte.
DIGEST_DOMAIN_BYTES = DIGEST_DOMAIN.encode("ascii")
DOMAIN_SEPARATOR = b"\x00"

#: The review banner every event outside the frozen vocabulary must carry.
#: MC1 reports it; MC1 does not decide the epoch.
REVIEW_BANNER = "CACHE_EPOCH_REVIEW_REQUIRED"


@dataclass(frozen=True)
class RequestIdentity:
    """The identity of one exact canonical model request.

    Carries the canonical structured request, the canonical bytes, and the digest. It is a
    *description of a request*, not a claim about any provider, response, or outcome.
    """

    canonical_request: dict[str, Any]
    canonical_bytes: bytes
    request_digest: str

    @property
    def canonical_text(self) -> str:
        """Canonical bytes decoded as UTF-8 (for fixtures and round-trip checks)."""
        return self.canonical_bytes.decode("utf-8")

    def as_dict(self) -> dict[str, Any]:
        """A JSON-ready summary. Contains no authority field of any kind."""
        return {
            "canonical_request": self.canonical_request,
            "canonical_bytes_utf8": self.canonical_text,
            "request_digest": self.request_digest,
        }


@dataclass(frozen=True)
class CacheKeyMaterial:
    """The frozen five-field lookup key (`zonghe-model-cache-key/1`).

    Exactly these five fields. No transport field, no credential, no request id, no diagnostic,
    no usage, no timestamp, no Runtime commit SHA.
    """

    cache_contract_epoch: int
    workspace_namespace: str
    provider_id: str
    model_id: str
    request_digest: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "cache_contract_epoch": self.cache_contract_epoch,
            "workspace_namespace": self.workspace_namespace,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "request_digest": self.request_digest,
        }


@lru_cache(maxsize=1)
def _validator():
    """A Draft 2020-12 validator for the frozen request schema, compiled once per process.

    The frozen contract is immutable (MC0 is FROZEN), so the validator built from it is immutable
    too; rebuilding it on every validation would pay the metaschema compile each call. The compiled
    validator is used concurrently from multiple threads: `iter_errors` mutates nothing, and
    `lru_cache` safely arbitrates the one-time construction.

    Imported lazily so that importing this package does not hard-require `jsonschema`; the
    dependency is declared in `pyproject.toml` and checked at the point of validation.
    """
    from jsonschema import Draft202012Validator  # noqa: PLC0415

    return Draft202012Validator(contracts.canonical_request_schema())


def _json_document_guard(candidate: Any) -> None:
    """Refuse any value that is not a strict JSON **document**, before the schema sees it.

    This guard exists because the frozen Draft 2020-12 schema is a JSON *schema*: it describes what
    a JSON document may contain, and JSON Schema semantics are therefore exactly right for JSON and
    subtly permissive for Python objects. Two measured consequences of that gap, both of which the
    frozen schema alone cannot catch (verified against `jsonschema` 4.26.0):

    1. **`1.0` satisfies `{"type": "integer", "const": 1}`.** JSON Schema compares numbers by
       mathematical value, so a Python float `1.0` passes the `integer` branch of
       `$defs.toolValue`. The frozen R1-G ruling is that non-integer numbers are *schema*-rejected;
       in Python that is not true of an integral float, so MC1 must reject it here instead.
    2. **Non-string object keys are invisible.** `{"type": "object", "additionalProperties": ...}`
       constrains values, not key types, so `{1: "a"}` validates cleanly. Such a value is not a
       JSON document at all: `json.dumps` would silently *coerce* the key to `"1"`, which is
       precisely how a fail-open would hide here.

    The earlier version of this guard probed with `json.dumps`, and that is exactly why it failed
    open: `json.dumps` coerces non-string keys rather than raising, so the probe never fired. The
    explicit walk below does not delegate that judgement to a coercing library.

    Scope: this enforces *JSON well-formedness and the frozen numeric domain*. It is deliberately
    not a second field checker -- the frozen schema remains the sole authority on request shape.
    """
    _walk_document(candidate, "$")


def _walk_document(value: Any, path: str) -> None:
    """Recursively assert `value` is a strict JSON document in the frozen numeric domain."""
    if value is None or isinstance(value, str):
        return
    if isinstance(value, bool):
        return  # checked before int: bool is an int subclass, and JSON booleans are not numbers
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise InvalidCanonicalRequest(
            "non-integer number is outside the frozen V1 numeric domain (R1-G)",
            field_path=path,
        )
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise InvalidCanonicalRequest(
                    f"object key of type {type(key).__name__} is not a JSON string",
                    field_path=path,
                )
            _walk_document(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        # A tuple is not a JSON type. `canonical_json` accepts one for convenience, but a request
        # is a JSON document, so the Python-only container is refused at the boundary.
        if isinstance(value, tuple):
            raise InvalidCanonicalRequest(
                "tuple is not a JSON array; use a list", field_path=path
            )
        for index, item in enumerate(value):
            _walk_document(item, f"{path}[{index}]")
        return
    raise InvalidCanonicalRequest(
        f"value of type {type(value).__name__} is not representable in a JSON document",
        field_path=path,
    )


def validate_request(candidate: Any) -> dict[str, Any]:
    """Strictly validate a candidate `zonghe-model-request/1`; return it unchanged on success.

    Every refusal below is a **typed, fail-closed** refusal. There are no fail-open defaults and
    no silently repaired fields.

    Refusal order is chosen so the most informative failure wins:

    1. epoch -- a cross-epoch document is refused as `INCOMPATIBLE_CONTRACT_EPOCH` even if it is
       otherwise well-formed, because reinterpreting it under epoch 1 is precisely what the
       epoch rule forbids;
    2. an explicitly contract-absent field -- refused as `UNSUPPORTED_MODEL_VISIBLE_FIELD`, which
       says "epoch review required" rather than the generic "unknown key";
    3. everything else -- refused as `INVALID_CANONICAL_REQUEST` by the frozen schema.
    """
    if not isinstance(candidate, Mapping):
        raise InvalidCanonicalRequest(
            f"canonical request must be an object, got {type(candidate).__name__}", field_path="$"
        )
    document = dict(candidate)

    # 0. Contract-absent model-visible fields are named FIRST, before the generic JSON-shape guard.
    #    A field the frozen contract explicitly declares absent carries a precise, pre-classified
    #    meaning (`CACHE_EPOCH_REVIEW_REQUIRED`), and reporting that is more useful than reporting
    #    an incidental type problem in the same value. `temperature: 0.7` should say "this field is
    #    absent by contract", not "this number is not an integer".
    absent = contracts.absent_field_in(document)
    if absent:
        raise UnsupportedModelVisibleField(
            f"field {absent!r} is absent by contract in V1; {REVIEW_BANNER}",
            field_path=f"/{absent}",
        )

    # 0b. Strict JSON-document well-formedness and the frozen numeric domain. Runs before the
    #     schema because JSON Schema is right about JSON and permissive about Python objects.
    _json_document_guard(document)

    # 1. Epoch. `const 1` per R1-H; a different integer is a different contract.
    #
    # The epoch guard is not redundant with the schema, and that is a measured fact rather than a
    # precaution: under JSON Schema semantics `1.0 == 1`, so `{"type": "integer", "const": 1}`
    # ACCEPTS a Python float `1.0` (verified against jsonschema 4.26.0). The frozen schema is
    # therefore (correctly) describing a JSON document, while this library must also refuse a
    # non-integer *Python* value that JSON would not have produced. The check below is what makes
    # "the epoch is the integer 1" true of this implementation rather than merely of the schema.
    if "cache_contract_epoch" in document:
        epoch = document["cache_contract_epoch"]
        if isinstance(epoch, int) and not isinstance(epoch, bool):
            if epoch != contracts.EPOCH:
                raise IncompatibleContractEpoch(
                    f"cache_contract_epoch {epoch} is not interpretable under "
                    f"{contracts.EPOCH_IDENTITY}",
                    field_path="/cache_contract_epoch",
                )
        elif isinstance(epoch, float) and epoch == contracts.EPOCH:
            # Only reachable through the schema's numeric-equality hole described above.
            raise InvalidCanonicalRequest(
                "cache_contract_epoch must be an integer, not a float",
                field_path="/cache_contract_epoch",
            )

    # 2. The frozen schema is the authority -- not a hand-written field checker.
    validator = _validator()
    try:
        errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    except RecursionError as exc:
        # A deeply nested document exhausts the validator stack before any schema keyword can
        # refuse it. The frozen tool value domain is recursive with no depth bound, so this is
        # reachable, and an untyped RecursionError is not an acceptable failure here: a caller
        # must see the same typed refusal vocabulary as any other invalid input. Note this is a
        # refusal, not a limit the contract states -- MC1 does not get to add one.
        raise InvalidCanonicalRequest(
            "request nesting is too deep for the frozen schema to validate "
            "(no recursion-depth bound is defined by the contract)",
            field_path="$",
        ) from exc
    if errors:
        first = errors[0]
        path = contracts.field_path_of(first)
        # Message text is built from the failing keyword and path only: the validator's own
        # message can quote the offending value, and refusal output must never carry prompt bytes.
        # An unknown key and a contract-absent key share one schema keyword, but they are not the
        # same event and must not share a failure code. A field the frozen contract *names* as
        # absent is a specific, pre-classified epoch question (temperature appearing is the
        # example the contract itself gives); an unlisted unknown key is an ordinary strict-
        # decoding refusal. Step 2 caught the named list at top level, so reaching here with
        # additionalProperties means an unknown key at some nesting depth -- reported through the
        # generic code unless it is itself a named absent field.
        if contracts.failing_keyword(first) in {"additionalProperties", "unevaluatedProperties"}:
            # additionalProperties reports at the PARENT object; the offending key names are in
            # the error. Name the field precisely so callers and operators see the same path
            # whether the key was at top level (step 2) or nested.
            extra = sorted(str(k) for k in (getattr(first, "validator_value", None) is not None) * [] or [])
            extras = sorted(
                str(k)
                for k in (
                    set(first.instance.keys()) - set(getattr(first, "schema", {}).get("properties", {}))
                    if isinstance(getattr(first, "instance", None), dict)
                    else set()
                )
            )
            leaf = extras[0] if extras else path.rsplit("/", 1)[-1]
            if path == "/" and extras:
                path = "/" + extras[0]
            if leaf in contracts.ABSENT_BY_CONTRACT_FIELDS:
                raise UnsupportedModelVisibleField(
                    f"field {leaf!r} is absent by contract in V1; {REVIEW_BANNER}",
                    field_path=path,
                )
            raise InvalidCanonicalRequest(
                f"unknown field at {path} is not representable in {contracts.REQUEST_SCHEMA_ID}",
                field_path=path,
            )
        raise InvalidCanonicalRequest(
            f"request fails the frozen {contracts.REQUEST_SCHEMA_ID} schema: "
            f"{contracts.describe_error(first)}",
            field_path=path,
        )
    return document


def canonical_request_bytes(candidate: Any) -> bytes:
    """Validate, then serialize to canonical UTF-8 bytes under `zonghe-canonical-json/1`."""
    document = validate_request(candidate)
    return canonical_json_bytes(document)


def request_digest(candidate: Any) -> str:
    """`SHA256("zonghe.model-request/v1" || 0x00 || canonical_request_bytes)`, lowercase hex.

    Full 256-bit digest, 64 lowercase hex characters. No truncation, no HMAC, no secret key, and
    no Runtime HEAD -- the commit is nowhere in the input.
    """
    return hashlib.sha256(
        DIGEST_DOMAIN_BYTES + DOMAIN_SEPARATOR + canonical_request_bytes(candidate)
    ).hexdigest()


def derive_identity(candidate: Any) -> RequestIdentity:
    """Validate once and produce the full identity record.

    Validates a single time and threads the canonical document through, so the bytes and the
    digest are guaranteed to describe the same validated object. There is no second validation
    path a caller could skip.
    """
    document = validate_request(candidate)
    payload = canonical_json_bytes(document)
    digest = hashlib.sha256(DIGEST_DOMAIN_BYTES + DOMAIN_SEPARATOR + payload).hexdigest()
    return RequestIdentity(
        canonical_request=document, canonical_bytes=payload, request_digest=digest
    )


def build_key_material(identity: RequestIdentity) -> CacheKeyMaterial:
    """Build the frozen five-field key from an identity.

    The namespace and the epoch come from the *canonical request*, never from a caller argument:
    a caller who could pass a different namespace than the one inside the digested request would
    create a key that does not describe the request it claims to.
    """
    request = identity.canonical_request
    return CacheKeyMaterial(
        cache_contract_epoch=request["cache_contract_epoch"],
        workspace_namespace=request["workspace_namespace"],
        provider_id=request["provider_id"],
        model_id=request["model_id"],
        request_digest=identity.request_digest,
    )


def decode_canonical_request(payload: bytes | str) -> dict[str, Any]:
    """Strictly decode canonical bytes/text back into a request object.

    This is the round-trip direction. It parses with a duplicate-key-refusing hook, so a
    hand-edited document containing duplicate keys is refused rather than silently collapsed --
    the frozen contract states duplicate keys are impossible after a strict structured parse,
    and this is the parse that makes that true on the way back in.
    """
    if isinstance(payload, bytes):
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidCanonicalRequest(
                "canonical payload is not valid UTF-8", field_path="$"
            ) from exc
    elif isinstance(payload, str):
        text = payload
    else:
        raise InvalidCanonicalRequest(
            f"canonical payload must be bytes or str, got {type(payload).__name__}", field_path="$"
        )

    def _no_duplicates(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for key, value in pairs:
            if key in seen:
                raise InvalidCanonicalRequest(
                    f"duplicate object key {key!r} in canonical payload", field_path="$"
                )
            seen[key] = value
        return seen

    try:
        document = json.loads(text, object_pairs_hook=_no_duplicates)
    except RequestIdentityError:
        raise
    except (TypeError, ValueError) as exc:
        raise InvalidCanonicalRequest(
            f"canonical payload is not valid JSON: {type(exc).__name__}", field_path="$"
        ) from exc
    return validate_request(document)
