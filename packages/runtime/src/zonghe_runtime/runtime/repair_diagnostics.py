"""G01 C2 Task 4: the Runtime side of the dedicated failed-check diagnostic page.

The mirror of Core's ``native_repair_diagnostics`` strict DTOs (DESIGN §4):
field-for-field, same validators, including the I1 value-identity booleans
strict Pydantic alone does not give (``0`` would normalize into
``Literal[False]`` and ``1`` into ``Literal[True]``), so a persisted JSON
payload and a wire payload parse through the same DTOs with the same refusals.

The mirror pins the CURRENT real Core export digest: the Core dispatch surface
added the two Host operations without touching MODELS (the C2 Core slice kept
SCHEMA_DIGEST at ``b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756``
deliberately, so the Task-1 Core pin test passes unchanged), therefore the
export-schema regeneration is deferred and this module pins the digest the
running Core actually answers with. An old or mismatched digest refuses;
nothing falls back.

What this module does NOT do: no permission decision (Core alone admits), no
page projection (Core alone projects), no read of the original source (Core
sends the one public page), no durable truth (the adapter's attempt/invocation
bindings are an in-memory carry only — Core's durable row is the only truth).
"""
import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, StrictBool, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from .real_core_client_v05 import (BudgetReservationResult, CoreContractViolation,
                                   CoreV05Refused, ResourceBounds, SCHEMA_DIGEST, Typed)
from .tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, Visibility
from .tools import ToolOutcome

#: The model-facing tool id, identical on both sides: Core authorizes and
#: settles ``read_repair_diagnostic`` and Runtime never renames it.
REPAIR_DIAGNOSTIC_TOOL_ID = "read_repair_diagnostic"

#: The current real Core export digest this mirror pins (see module docstring).
REPAIR_DIAGNOSTIC_SCHEMA_PIN = SCHEMA_DIGEST

#: Model wire limits, mirrored from Core's Task-1 module (DESIGN §8).
WIRE_CHARACTER_LIMIT = 2048
MAX_PAGE_RAW_BYTES = 1024

#: The declared dispatch cap: the diagnostic page tool never asks for more than
#: this, and never more than the trusted cumulative tool bounds (DESIGN §8).
DIAGNOSTIC_MAX_OUTPUT_BYTES = 8192
DIAGNOSTIC_MAX_TIMEOUT_S = 5


def require_schema_digest(value):
    """Refuse an old or mismatched export digest; no fallback pin exists."""
    if type(value) is not str or value != REPAIR_DIAGNOSTIC_SCHEMA_PIN:
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_SCHEMA_DIGEST_MISMATCH")
    return value


def _require_version_one(value):
    if type(value) is not int or value != 1:
        raise ValueError("REPAIR_DIAGNOSTIC_VERSION_REQUIRED")
    return value


def _require_literal_true(value):
    if value is not True:  # `type(value) is True` is always false; bool is one class.
        raise ValueError("REPAIR_DIAGNOSTIC_LITERAL_TRUE_REQUIRED")
    return value


def _require_literal_false(value):
    if value is not False:
        raise ValueError("REPAIR_DIAGNOSTIC_LITERAL_FALSE_REQUIRED")
    return value


def _require_identifier(value):
    if type(value) is not str or not value or value.strip() != value:
        raise ValueError("REPAIR_DIAGNOSTIC_IDENTITY_INVALID")
    return value


def _require_canonical_utc(value):
    """The original Core expiry grammar, mirrored locally: 20 chars, Z form."""
    if type(value) is not str or len(value) != 20 or not value.endswith("Z"):
        raise ValueError("INVALID_EXPIRY")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError("INVALID_EXPIRY") from exc
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("INVALID_EXPIRY")
    return value


V1 = Annotated[Literal[1], BeforeValidator(_require_version_one)]
Id512 = Annotated[StrictStr, Field(min_length=1, max_length=512), BeforeValidator(_require_identifier)]
Hex64 = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
Hex32 = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{32}$")]
HostCapability = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$", repr=False)]
CanonicalUtc = Annotated[StrictStr, BeforeValidator(_require_canonical_utc)]
LiteralTrue = Annotated[Literal[True], BeforeValidator(_require_literal_true)]
LiteralFalse = Annotated[Literal[False], BeforeValidator(_require_literal_false)]


def canonical_wire(value):
    """The one wire serialization: sorted keys, tight separators, exact Unicode."""
    return json.dumps(value.model_dump(mode="json"), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def decode_page_content(page):
    """Decode the page body back to the original raw fragment bytes."""
    if page.encoding == "utf-8":
        return page.content.encode("utf-8")
    return base64.b64decode(page.content.encode("ascii"), validate=True)


class RepairDiagnosticArgsV1(Typed):
    evidence_id: Id512
    stream: Literal["stdout", "stderr"]
    offset: StrictInt = Field(ge=0)
    limit: StrictInt = Field(default=1024, ge=1, le=1024)


class RepairDiagnosticPageV1(Typed):
    version: V1
    evidence_id: Id512
    stream: Literal["stdout", "stderr"]
    offset: StrictInt = Field(ge=0)
    next_offset: StrictInt = Field(ge=0)
    more: StrictBool
    capture_complete: LiteralTrue
    source_sha256: Hex64
    page_sha256: Hex64
    encoding: Literal["utf-8", "base64"]
    content: StrictStr

    @model_validator(mode="after")
    def cross_fact(self):
        if self.next_offset < self.offset:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_NEXT_OFFSET_CONFLICT")
        raw = decode_page_content(self)
        if len(raw) != self.next_offset - self.offset:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_LENGTH_CONFLICT")
        if hashlib.sha256(raw).hexdigest() != self.page_sha256:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_DIGEST_CONFLICT")
        if self.encoding == "base64" and base64.b64encode(
                base64.b64decode(self.content.encode("ascii"), validate=True)).decode("ascii") != self.content:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_BASE64_NON_CANONICAL")
        return self


class RepairDiagnosticPrepareV1(Typed):
    """The prepare request: Core's Bound fields plus the Task-2 request body."""
    run_id: StrictStr
    holder: StrictStr
    owner_epoch: StrictInt
    version: V1
    invocation_id: Id512
    actual_args: RepairDiagnosticArgsV1
    bounds: ResourceBounds
    expires_at: CanonicalUtc | None = None
    host_capability: HostCapability


class RepairDiagnosticReceiptReadV1(Typed):
    """Strict request for the Core read-only SETTLED_KNOWN receipt query."""
    run_id: StrictStr
    holder: StrictStr
    owner_epoch: StrictInt
    version: V1
    invocation_id: Id512
    host_capability: HostCapability


class RepairDiagnosticIssueV1(Typed):
    run_id: StrictStr
    holder: StrictStr
    owner_epoch: StrictInt
    version: V1
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64
    host_capability: HostCapability


def repair_reservation(value) -> BudgetReservationResult:
    """The existing Runtime typed reservation mirror plus the Core invariants:
    the class is the original tool_call and parent/child stay unset."""
    reservation = value if isinstance(value, BudgetReservationResult) \
        else BudgetReservationResult.model_validate(value)
    if reservation.action_class != "tool_call":
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_RESERVATION_CONFLICT")
    if reservation.parent_reservation_id is not None or reservation.child_session_id is not None:
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_RESERVATION_CONFLICT")
    return reservation


class RepairDiagnosticUsageV1(Typed):
    reservation_id: Id512
    actual: ResourceBounds
    outcome_certainty: Literal["known"]
    released: LiteralFalse
    overrun: LiteralFalse
    measured_wall_seconds: StrictInt = Field(ge=0)
    usage_source: dict[StrictStr, StrictStr]


class _DiagnosticWireSeal(Typed):
    """The exact sealed wire carried by the issued response and settled receipt."""

    wire_payload: StrictStr
    wire_output_bytes: StrictInt = Field(ge=1)
    wire_output_digest: Hex64
    raw_bytes: StrictInt = Field(ge=0, le=MAX_PAGE_RAW_BYTES)

    @model_validator(mode="after")
    def sealed_wire(self):
        if len(self.wire_payload) > WIRE_CHARACTER_LIMIT:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_WIRE_TOO_LONG")
        encoded = self.wire_payload.encode("utf-8")
        if len(encoded) != self.wire_output_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_WIRE_BYTES_CONFLICT")
        if hashlib.sha256(encoded).hexdigest() != self.wire_output_digest:
            raise ValueError("REPAIR_DIAGNOSTIC_WIRE_DIGEST_CONFLICT")
        try:
            page = strict_page_from_wire(self.wire_payload)
            fragment = len(decode_page_content(page))
        except (CoreV05Refused, CoreContractViolation) as exc:
            raise ValueError(str(exc)) from None
        except ValidationError as exc:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_INVALID") from exc
        if fragment != self.raw_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_PAGE_LENGTH_CONFLICT")
        return self


class RepairDiagnosticSettledReceiptV1(_DiagnosticWireSeal):
    version: V1
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64
    usage: RepairDiagnosticUsageV1

    @model_validator(mode="after")
    def usage_floor(self):
        if self.usage.actual.output_bytes < self.wire_output_bytes:
            raise ValueError("REPAIR_DIAGNOSTIC_USAGE_FLOOR_CONFLICT")
        return self


class RepairDiagnosticIssuedV1(_DiagnosticWireSeal):
    version: V1
    state: Literal["ISSUED"]
    invocation_id: Id512
    reservation_id: Id512
    diagnostic_page_identity_digest: Hex64


class RepairDiagnosticPreparedV1(Typed):
    version: V1
    state: Literal["PREPARED", "SETTLED_KNOWN"]
    invocation_id: Id512
    reservation: BudgetReservationResult
    actual_args: RepairDiagnosticArgsV1
    args_digest: Hex32
    binding_digest: Hex32
    admitted_policy_digest: Hex64
    current_policy_digest: Hex64
    policy_binding_digest: Hex64
    source_digest: Hex64
    current_snapshot_digest: Hex64
    cycle_digest: Hex64
    diagnostic_page_identity_digest: Hex64
    settled_receipt: RepairDiagnosticSettledReceiptV1 | None

    @field_validator("reservation", mode="before")
    @classmethod
    def original_reservation(cls, value):
        return repair_reservation(value)

    @model_validator(mode="after")
    def state_receipt_pairing(self):
        if (self.state == "PREPARED") != (self.settled_receipt is None):
            raise ValueError("REPAIR_DIAGNOSTIC_PREPARED_RECEIPT_CONFLICT")
        return self


def strict_page_from_wire(payload):
    """Strict parse of the one canonical wire form; any other spelling refuses."""
    if type(payload) is not str:
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_PAGE_NOT_CANONICAL")
    try:
        page = RepairDiagnosticPageV1.model_validate_json(payload)
    except ValidationError as exc:
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_PAGE_INVALID") from exc
    if canonical_wire(page) != payload:
        raise CoreContractViolation("REPAIR_DIAGNOSTIC_PAGE_NOT_CANONICAL")
    return page


def normalize_repair_diagnostic_args(value) -> dict:
    """Strict schema validation, then the one canonical execution body.

    ``limit=1024`` fills in when omitted, so omitted and explicit 1024 are the
    same complete execution identity. No id is trimmed, no number coerced, no
    extra field accepted: the strict DTO refuses them before anything reaches
    the Broker's identity or Core's authorization.
    """
    return RepairDiagnosticArgsV1.model_validate(value).model_dump(mode="json")


def repair_diagnostic_descriptor(*, enabled: bool = False) -> ToolDescriptor:
    """The single trusted declaration for the model-facing diagnostic tool.

    ``enabled=False`` (the default) keeps the tool out of the wire entirely:
    ``configured=False`` makes ``callable_now`` False, and nothing offers it.
    Only the session's own qualified composition (DESIGN §9) passes
    ``enabled=True``; enabling is wiring, never a permission grant — Core still
    authorizes every prepare, authorize, issue and settle.
    """
    return ToolDescriptor(
        tool_id=REPAIR_DIAGNOSTIC_TOOL_ID,
        schema_version=1,
        effect_class=ToolEffectClass.PURE_READ,
        arguments=(
            ArgumentSpec("evidence_id", "string", True,
                "The evidence id of the current final failed check of THIS run, exactly as feedback named it."),
            ArgumentSpec("stream", "string", True, "Which captured checker stream to page: stdout or stderr."),
            ArgumentSpec("offset", "integer", True, "Nonnegative raw byte offset of the page; start at 0."),
            ArgumentSpec("limit", "integer", False,
                "Raw fragment bytes 1..1024 (default 1024); the delivered page may be smaller to fit the wire."),
        ),
        capabilities=("read",),
        timeout_s=DIAGNOSTIC_MAX_TIMEOUT_S,
        max_output_bytes=DIAGNOSTIC_MAX_OUTPUT_BYTES,
        concurrent_safe=False,
        resources=("diagnostic:{evidence_id}",),
        visibility=Visibility.VISIBLE if enabled else Visibility.HIDDEN,
        source="runtime_repair_diagnostics",
        configured=enabled,
        unavailable_reason="" if enabled else "repair diagnostics are not enabled for this deployment",
    )


class RepairDiagnosticAdapter:
    """Carry the one Core-issued public page through the original dispatch path.

    ``prepare_dispatch`` binds the current attempt to the invocation and the
    typed prepared receipt Core's prepare returned — in-memory only, never a
    durable truth (Core's durable row is the only one). ``invoke`` goes through
    the Core client's ``host_issue_repair_diagnostic_v1`` and nothing else: it
    never calls ``read_artifact`` and never reads any path, because Core already
    projected the only public page and the adapter merely carries it.
    """

    def __init__(self, core, *, trusted_bounds=None):
        self.core = core
        self._trusted_bounds = trusted_bounds
        self.bindings = {}
        self.prepared = {}
        self.invocations = []
        #: The one C2 prepare marker the Broker's budget block routes on.
        self.is_repair_diagnostic = True

    def dispatch_budget_bounds(self, args):
        """The declared diagnostic bounds, capped by the trusted tool bounds.

        Never a budget enlargement: requests/tokens stay 0, tool_calls stays 1,
        and the output/time caps are the smaller of this tool's declaration and
        the session's cumulative tool bounds (DESIGN §8).
        """
        trusted = self._trusted_bounds
        output = min(DIAGNOSTIC_MAX_OUTPUT_BYTES, trusted.output_bytes) if trusted is not None \
            else DIAGNOSTIC_MAX_OUTPUT_BYTES
        seconds = min(DIAGNOSTIC_MAX_TIMEOUT_S, trusted.wall_seconds) if trusted is not None \
            else DIAGNOSTIC_MAX_TIMEOUT_S
        if output < 1 or seconds < 1:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_BOUNDS_TOO_TIGHT")
        return ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=output, wall_seconds=seconds)

    def prepare_dispatch(self, *, attempt, invocation_id, authority_epoch, core, log=None):
        """Bind attempt_id -> invocation/typed prepared receipt (in-memory only).

        Core's durable prepare already ran (the Broker's C2 branch replaced the
        generic reserve); this binding is the local搬运 of its typed receipt.
        """
        prepared = getattr(core, "repair_prepared_receipt", lambda _invocation: None)(invocation_id)
        if prepared is None or prepared.invocation_id != invocation_id:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_PREPARED_MISSING")
        if prepared.actual_args.model_dump(mode="json") != dict(attempt.proposal.call.args):
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_ARGS_CONFLICT")
        if prepared.args_digest != attempt.proposal.args_digest:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_IDENTITY_CONFLICT")
        self.bindings[attempt.attempt_id] = invocation_id
        self.prepared[invocation_id] = prepared

    def invoke(self, invocation):
        """The first and only body: one Core issue, strictly re-verified."""
        self.invocations.append(invocation.attempt_id)
        invocation_id = self.bindings.get(invocation.attempt_id)
        if invocation_id is None:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_PREPARE_REQUIRED")
        prepared = self.prepared[invocation_id]
        if invocation.args_digest != prepared.args_digest:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_IDENTITY_CONFLICT")
        issued = self.core.host_issue_repair_diagnostic_v1(
            invocation_id=invocation_id, reservation_id=prepared.reservation.reservation_id,
            diagnostic_page_identity_digest=prepared.diagnostic_page_identity_digest)
        if issued.reservation_id != prepared.reservation.reservation_id \
                or issued.diagnostic_page_identity_digest != prepared.diagnostic_page_identity_digest:
            raise CoreV05Refused("REPAIR_DIAGNOSTIC_IDENTITY_CONFLICT")
        return ToolOutcome(invocation.attempt_id, issued.wire_payload, issued.wire_output_digest,
                           effect_receipt="native_repair_diagnostic:" + invocation_id,
                           affected_paths=(), capture_complete=True,
                           output_bytes=issued.wire_output_bytes, output_digest=issued.wire_output_digest)


# --------------------------------------------------------------------------------------
# G01 C2 Task 5: the one unique durable model result and its bounded replay.
# --------------------------------------------------------------------------------------


def diagnostic_result_fact(*, invocation_id, receipt, normalized_args):
    """The complete content identity of one real (batch,call) C2 result.

    The key is Runtime's ``(batch_id, call_id)`` at the call site; this value
    binds that key to the original invocation, page identity, canonical args,
    exact wire and original bounds. No body, credential or raw source is stored
    in the cursor: the bounded wire itself is the one model-visible result.
    """
    if type(invocation_id) is not str or not invocation_id:
        raise CoreV05Refused("REPAIR_DIAGNOSTIC_IDENTITY_CONFLICT")
    if not isinstance(receipt, RepairDiagnosticSettledReceiptV1):
        raise CoreV05Refused("REPAIR_DIAGNOSTIC_RECEIPT_REQUIRED")
    from .tool_args import args_digest_of
    canonical = normalize_repair_diagnostic_args(normalized_args)
    strict_page_from_wire(receipt.wire_payload)
    return dict(
        kind="REPAIR_DIAGNOSTIC_V2_RESULT",
        fact_version=1,
        invocation_id=invocation_id,
        diagnostic_page_identity_digest=receipt.diagnostic_page_identity_digest,
        args_digest=args_digest_of(canonical),
        wire_digest=receipt.wire_output_digest,
        wire_bytes=receipt.wire_output_bytes,
        content=receipt.wire_payload,
        bounds=receipt.usage.actual.model_dump(mode="json"),
    )


def unique_diagnostic_result(existing, fact):
    """Return the one unique result content or a named CONFLICT stop.

    ``existing`` is a sequence of durable ``MODEL_V2_TOOL_RESULT`` records for
    one exact (batch_id, call_id). A fake ordinary TOOL_RESULT, a duplicate, a
    different wire and a foreign identity all stop with ``...CONFLICT``.
    """
    matches = [item for item in existing
               if isinstance(item, dict) and (item.get("kind") == "REPAIR_DIAGNOSTIC_V2_RESULT"
                                              or item.get("diagnostic_page_identity_digest") is not None)]
    if len(existing) > 1 or (existing and not matches):
        return "DIAGNOSTIC_RESULT_CONFLICT"
    if not matches:
        return dict(fact)
    # Durable log records carry the event envelope and the (batch,call) key.
    # Compare only the bound result identity, not those envelope fields.
    identity_keys = set(fact) - {"content"}
    existing_fact = {key: matches[0].get(key) for key in identity_keys}
    if existing_fact != {key: fact[key] for key in identity_keys} \
            or matches[0].get("content") != fact["content"]:
        return "DIAGNOSTIC_RESULT_CONFLICT"
    return matches[0]
