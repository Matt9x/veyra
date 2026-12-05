"""The ZR-ABI envelope: typed, closed, versioned, fail-closed.

Implements `12-ZR-ABI.md` §3. Three things here are load-bearing and each is a control:

1. **No `dict[str, Any]`.** Every field is closed; `extra="forbid"`. A body that needs an
   untyped bag is evidence the ABI is wrong, and the answer is a version, not a bag.
   (`ABI-NC9`.)
2. **`authority_epoch` is in the envelope, not the body.** A message composed under one
   authority revision and adjudicated under another is a TOCTOU attack; it is refused on
   *staleness before the body is parsed*. (`ABI-NC10`.)
3. **Direction is structural.** `DECISION` and `RECEIPT` may not originate Runtime-side. A
   Runtime-origin `DECISION` is a *protocol violation*, not a validation error, and the
   difference is that a violation is recorded as one. (`ABI-NC3`.)
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

# --------------------------------------------------------------------------------------
# Versions. These are pinned literals, not defaults: a mismatch is a refusal, never a
# fallback. `ABI-NC2` covers the "one patch level off" case.
# --------------------------------------------------------------------------------------

ABI_VERSION: str = "ZR-ABI/0.2"

#: The version of the **pinned contract schema** this build was compiled against. Per
#: `R0.5-ABI-2` the Runtime generates, versions and pins this itself; R1 does not depend on
#: a Core code change. Core drift must fail the Runtime build / contract test.
CONTRACT_SCHEMA: str = "zonghe-core-contract/1c1ac70"


Opaque = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:\-]+$")]


class MessageClass(str, Enum):
    """The six classes (`12-ZR-ABI.md` §2). Closed: adding one is a version bump."""

    QUERY = "QUERY"
    PROPOSAL = "PROPOSAL"
    REQUEST = "REQUEST"
    FACT = "FACT"
    DECISION = "DECISION"
    RECEIPT = "RECEIPT"


#: Classes the Runtime may originate. Everything else is Core-origin by construction.
RUNTIME_ORIGIN_CLASSES: frozenset[MessageClass] = frozenset(
    {MessageClass.QUERY, MessageClass.PROPOSAL, MessageClass.REQUEST, MessageClass.FACT}
)

#: Classes only Core may originate.
CORE_ONLY_CLASSES: frozenset[MessageClass] = frozenset(
    {MessageClass.DECISION, MessageClass.RECEIPT}
)


class ABIRefusalReason(str, Enum):
    """Machine-readable refusals. Never a free-form string, never an exception message.

    `12-ZR-ABI.md` §7 requires a *typed* reason naming the offending path, so the reason
    lives in the protocol rather than in the exception log.
    """

    UNKNOWN_HYPERCALL = "UNKNOWN_HYPERCALL"
    VERSION_MISMATCH = "VERSION_MISMATCH"
    SCHEMA_MISMATCH = "SCHEMA_MISMATCH"
    CORE_BUILD_MISMATCH = "CORE_BUILD_MISMATCH"
    AUTHORITY_STALE = "AUTHORITY_STALE"
    AUTHORITY_CLASS_VIOLATION = "AUTHORITY_CLASS_VIOLATION"
    NON_PORTABLE_BODY = "NON_PORTABLE_BODY"
    UNTYPED_BODY = "UNTYPED_BODY"
    MALFORMED_FRAME = "MALFORMED_FRAME"
    FORBIDDEN_AUTHORITY_FIELD = "FORBIDDEN_AUTHORITY_FIELD"
    # R9 C2-R2B: the settlement seam's typed refusals, surfaced verbatim on the ZR-ABI/0.4
    # wire (Core's export pins them). A settlement refusal is a Core ANSWER about one
    # invocation — never a transport condition and never an empty success.
    UNKNOWN_INVOCATION = "UNKNOWN_INVOCATION"
    SETTLEMENT_CONFLICT = "SETTLEMENT_CONFLICT"
    SETTLEMENT_UNAUTHORIZED = "SETTLEMENT_UNAUTHORIZED"
    UNKNOWN = "UNKNOWN"


class ABIError(Exception):
    """Raised only where a refusal cannot be returned as a value (e.g. construction time)."""

    def __init__(self, reason: ABIRefusalReason, detail: str, path: str = "") -> None:
        self.reason = reason
        self.detail = detail
        self.path = path
        super().__init__(f"{reason.value}: {detail}" + (f" (at {path})" if path else ""))


class ABIRefusal(BaseModel):
    """A refusal is a *value* on the wire, not an exception across it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: ABIRefusalReason
    detail: str
    path: str = ""


class ABIEnvelope(BaseModel):
    """The typed envelope. Every field closed; unknown fields refused.

    Note what is *absent*: there is no field for a verdict, no field for completion, no
    field for evidence content. The envelope can carry a **proposal** and a **reference**;
    it structurally cannot carry a decision the Runtime made.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    abi_version: Literal["ZR-ABI/0.2"] = ABI_VERSION
    message_class: MessageClass

    #: Replay key, not a nonce (`12-ZR-ABI.md` §8.3). Same id ⇒ must be idempotent.
    message_id: Opaque

    #: Links a DECISION to the PROPOSAL it answers.
    correlation_id: Opaque | None = None

    run_id: Opaque

    #: The EffectiveAuthority revision this envelope was composed under. Checked **before**
    #: the body is parsed. `-1` is not permitted: an unknown epoch is not a valid epoch.
    authority_epoch: Annotated[int, Field(ge=0)]

    #: The pinned contract schema version.
    contract_schema: Literal["zonghe-core-contract/1c1ac70"] = CONTRACT_SCHEMA

    #: Present on DECISION/RECEIPT; asserted on REQUEST.
    core_build: str | None = None

    @model_validator(mode="after")
    def _core_build_required_on_core_origin(self) -> "ABIEnvelope":
        if self.message_class in CORE_ONLY_CLASSES and self.core_build is None:
            raise ABIError(
                ABIRefusalReason.MALFORMED_FRAME,
                "core-origin messages must carry core_build",
                path="core_build",
            )
        return self


def refuse_class_origin(message_class: MessageClass, *, origin_is_runtime: bool) -> ABIRefusal | None:
    """The direction check. Runtime may not originate DECISION or RECEIPT.

    Returns a refusal to be *recorded as a protocol violation*, or `None` if legal.

    `ABI-NC3`: the refusal reason is `AUTHORITY_CLASS_VIOLATION`, which is distinct from
    every validation reason — so a violation is distinguishable from a malformed message
    in the log, not merely in a human's reading of it.
    """
    if origin_is_runtime and message_class in CORE_ONLY_CLASSES:
        return ABIRefusal(
            reason=ABIRefusalReason.AUTHORITY_CLASS_VIOLATION,
            detail=(
                f"{message_class.value} is Core-origin by construction; a Runtime-origin "
                f"{message_class.value} is a protocol violation, not a malformed message"
            ),
            path="message_class",
        )
    return None


def check_authority_epoch(*, envelope_epoch: int, current_epoch: int) -> ABIRefusal | None:
    """Staleness is a **pre-parse** refusal (`12-ZR-ABI.md` §8.4).

    Called with the envelope already constructed (the epoch is an envelope field, so it is
    readable without touching the body). Returns a refusal if the epoch is older than the
    receiver's current revision.

    `ABI-NC10`: an epoch older than current refuses on staleness *even when the body is
    otherwise perfectly valid*.
    """
    if envelope_epoch < current_epoch:
        return ABIRefusal(
            reason=ABIRefusalReason.AUTHORITY_STALE,
            detail=(
                f"envelope composed under authority_epoch={envelope_epoch}, current={current_epoch}; "
                "refused before body parse"
            ),
            path="authority_epoch",
        )
    return None


def check_versions(*, abi_version: str, contract_schema: str, core_build: str | None = None,
                   expected_core_build: str | None = None) -> ABIRefusal | None:
    """Fail-closed versioning. A mismatch refuses; it never degrades.

    `ABI-NC2`: a mismatch of one patch level refuses and reports all three versions, so the
    operator can see *which* version drifted rather than learning that "something" did.
    """
    if abi_version != ABI_VERSION:
        return ABIRefusal(
            reason=ABIRefusalReason.VERSION_MISMATCH,
            detail=f"abi_version={abi_version!r}, expected {ABI_VERSION!r}",
            path="abi_version",
        )
    if contract_schema != CONTRACT_SCHEMA:
        return ABIRefusal(
            reason=ABIRefusalReason.SCHEMA_MISMATCH,
            detail=f"contract_schema={contract_schema!r}, expected {CONTRACT_SCHEMA!r}",
            path="contract_schema",
        )
    if expected_core_build is not None and core_build != expected_core_build:
        return ABIRefusal(
            reason=ABIRefusalReason.CORE_BUILD_MISMATCH,
            detail=f"core_build={core_build!r}, expected {expected_core_build!r}",
            path="core_build",
        )
    return None
