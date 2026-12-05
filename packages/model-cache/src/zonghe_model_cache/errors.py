"""Typed local failures for MC1 exact request identity.

MC1's failure vocabulary is deliberately small. Every failure here is **local**: it reports that
this library could not construct or accept an identity input. None of them carries, implies, or
grants Zonghe Core authority, and none may ever be read as DONE / EVIDENCE / OBSERVATION /
RECEIPT / AUTHORIZATION / CORE VERDICT.

The frozen MC0 contract's *contract-level* names appear where the contract already named a
condition (`INCOMPATIBLE_EPOCH` at lookup, `CORRUPT_REFUSAL` at store). MC1 implements the
request-identity layer only, so it exposes the construction-side members of that vocabulary.
"""

from __future__ import annotations


class RequestIdentityError(Exception):
    """Base class for every MC1 local identity failure.

    Not authority. Not a Core verdict. A refusal is a value, never a silent fallback.
    """

    #: Stable machine-readable discriminator.
    code: str = "REQUEST_IDENTITY_ERROR"

    def __init__(self, message: str, *, field_path: str = "") -> None:
        super().__init__(message)
        self.message = message
        #: Path of the offending *field*, never the offending *content*.
        #: Privacy: failure text carries a path and a code, never prompt bytes.
        self.field_path = field_path

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message, "field_path": self.field_path}


class InvalidCanonicalRequest(RequestIdentityError):
    """The candidate object is not a valid `zonghe-model-request/1`.

    Raised for unknown fields, missing fields, wrong cardinality, wrong roles, malformed
    tools, non-integer numerics in the tool value domain, or any other schema refusal.
    """

    code = "INVALID_CANONICAL_REQUEST"


class IncompatibleContractEpoch(RequestIdentityError):
    """The object declares a `cache_contract_epoch` this artifact cannot interpret.

    Epoch 1 is `const 1` (R1-H). A future epoch gets a future contract artifact; it must
    never be silently reinterpreted under this one.
    """

    code = "INCOMPATIBLE_CONTRACT_EPOCH"


class UnsupportedModelVisibleField(RequestIdentityError):
    """A field outside the frozen V1 model-visible vocabulary appeared.

    The frozen contract lists these under `x-zonghe-absent-by-contract`. Appearance is a
    `CACHE_EPOCH_BUMP_REQUIRED` event: refuse, never drop, never guess a default.
    """

    code = "UNSUPPORTED_MODEL_VISIBLE_FIELD"


class InvalidWorkspaceNamespaceInput(RequestIdentityError):
    """A workspace root could not be canonicalized to a namespace, or a namespace is malformed."""

    code = "INVALID_WORKSPACE_NAMESPACE_INPUT"


class CanonicalSerializationError(RequestIdentityError):
    """The value cannot be represented under `zonghe-canonical-json/1`.

    Reached only if a value outside the frozen numeric domain survives validation -- a
    non-integer number, or a Python type with no JSON meaning. Never fail-open.
    """

    code = "CANONICAL_SERIALIZATION_ERROR"


class RuntimeContractDrift(RequestIdentityError):
    """A measured Runtime request body carries a model-visible field outside the frozen set.

    The guard reports this instead of dropping the field, because dropping it would produce
    an identity that is silently blind to a real model-visible difference.
    """

    code = "RUNTIME_CONTRACT_DRIFT"
