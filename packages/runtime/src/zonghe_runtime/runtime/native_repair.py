"""G01 Task 3 slice A: frozen model-repair identity, continuation facts and the
pure early-gate surface.

Strict local DTOs, canonical byte helpers and endpoint canonicalization only:
no network, no persistence, no Core client dependency and no feedback state
machine. Every digest is computed over canonical UTF-8 bytes (sort_keys,
compact separators, ``ensure_ascii=False``, ``allow_nan=False``); two values are
never compared with Python's loose dict equality, only by their canonical bytes.
"""
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator

#: Anchored lowercase Hex64 (DESIGN §3).
HEX64_PATTERN = re.compile(r"^[a-f0-9]{64}$")

CONTINUATION_CONTRACTS = ("chat_public_history_v1", "native_private_continuation_v1")
REQUIREMENTS = ("NONE", "PRIVATE_REQUIRED", "UNKNOWN")
RECOGNITIONS = ("COMPLETE", "UNRECOGNIZED", "INCOMPLETE")
PRIVATE_KINDS = ("ANTHROPIC_SIGNED_THINKING", "ANTHROPIC_REDACTED_THINKING", "RESPONSES_ENCRYPTED_ITEM")
#: Finite requirement-reason vocabulary; facts may only carry these literals.
REASON_CODES = ("CONTRACT_COMPLETE", "PRIVATE_PRESENT", "UNSUPPORTED_PUBLIC_CONTRACT",
                "UNRECOGNIZED_SHAPE", "INCOMPLETE_PARSE", "CAPTURE_INCONSISTENT")

#: The one fixed wire route per protocol; part of the deployment identity.
PROTOCOL_ROUTES = {"chat_completions": "/chat/completions",
                   "anthropic_messages": "/messages",
                   "openai_responses": "/responses"}

PROTOCOLS = frozenset(PROTOCOL_ROUTES)


class ModelRepairValueError(ValueError):
    """A named local refusal raised by the pure helpers (never a network fact)."""


def canonical_bytes(value) -> bytes:
    """The one canonical byte serialization (DESIGN §3)."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def sha256_canonical(value) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def canonical_equal(left, right) -> bool:
    """Compare by canonical bytes; never by Python's loose dict equality."""
    try:
        return canonical_bytes(left) == canonical_bytes(right)
    except (TypeError, ValueError):
        return False


def strict_canonical_value(raw: bytes):
    """Strict parse of canonical material: duplicate keys and nonfinite numbers refused."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ModelRepairValueError("canonical material must be bytes")
    text = bytes(raw).decode("utf-8")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ModelRepairValueError("duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise ModelRepairValueError("nonfinite JSON number")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def canonical_endpoint(base_url: str, protocol: str) -> str:
    """Canonicalize the EFFECTIVE endpoint for one protocol (DESIGN §4).

    Existing rstrip('/')/no-path '/v1' rule, then the protocol's fixed route;
    lowercase scheme, IDNA-lowercase host, effective port (http 80 / https 443
    dropped), path kept verbatim (case, escaping and internal slashes never
    merge). userinfo/query/fragment are refused. IPv6 literals normalize to the
    standard compressed form via ``urlsplit().hostname``.
    """
    if protocol not in PROTOCOL_ROUTES:
        raise ModelRepairValueError("MODEL_PROTOCOL_UNKNOWN")
    if type(base_url) is not str or not base_url.strip():
        raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED")
    base = base_url.rstrip("/")
    if not urlsplit(base).path:
        base += "/v1"
    endpoint = base + PROTOCOL_ROUTES[protocol]
    parts = urlsplit(endpoint)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED")
    host = parts.hostname
    if not host:
        raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED")
    if ":" in host:
        host = ipaddress.IPv6Address(host).compressed.lower()
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED") from exc
    netloc = "[" + host + "]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    try:
        port = parts.port
    except ValueError as exc:
        # A syntactically invalid port is the same named refusal as any other
        # unusable endpoint, never a bare ValueError.
        raise ModelRepairValueError("MODEL_ENDPOINT_UNSUPPORTED") from exc
    if port is not None and port != default_port:
        netloc += ":" + str(port)
    return scheme + "://" + netloc + (parts.path or "/")


def endpoint_digest_of(base_url: str, protocol: str) -> str:
    """Only the digest of the canonical endpoint is ever stored."""
    return hashlib.sha256(canonical_endpoint(base_url, protocol).encode("utf-8")).hexdigest()


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ModelRunBindingV1(_StrictModel):
    """The new Runtime association to the current Core session (not a Core NativeBinding)."""

    version: int = Field(default=1, ge=1, le=1)
    run_id: StrictStr = Field(min_length=1)
    task_id: StrictStr = Field(min_length=1)
    workspace_id: StrictStr = Field(min_length=1)
    holder: StrictStr = Field(min_length=1)
    owner_epoch: StrictInt = Field(ge=1)
    authority_revision: StrictInt = Field(ge=1)
    engine_generation: StrictInt = Field(ge=1)
    authority_projection_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


class HostModelDeclarationV1(_StrictModel):
    """The Host's non-secret deployment declaration; carries no credential material."""

    version: int = Field(default=1, ge=1, le=1)
    source: str = Field(default="HOST_DECLARED", pattern=r"^HOST_DECLARED$")
    provider_id: StrictStr = Field(min_length=1)
    model: StrictStr = Field(min_length=1)
    original_protocol: str = Field(pattern=r"^(chat_completions|anthropic_messages|openai_responses)$")
    endpoint_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    adapter_contract_version: int = Field(default=2, ge=2, le=2)
    codec_version: int = Field(default=1, ge=1, le=1)
    continuation_contract: str = Field(pattern=r"^(chat_public_history_v1|native_private_continuation_v1)$")
    reasoning_capability: dict[StrictStr, StrictStr]
    streaming: StrictBool

    @model_validator(mode="after")
    def contract_matches_protocol(self):
        if self.continuation_contract == "chat_public_history_v1" and self.original_protocol != "chat_completions":
            raise ValueError("chat public-history contract applies to chat_completions only")
        if self.continuation_contract == "native_private_continuation_v1" and self.original_protocol == "chat_completions":
            raise ValueError("private continuation contract does not apply to chat_completions")
        return self


class RepairRunIdentityV1(_StrictModel):
    """The per-run identity: deployment fingerprint plus the binding it rode with."""

    version: int = Field(default=1, ge=1, le=1)
    binding: ModelRunBindingV1
    declaration: HostModelDeclarationV1
    deployment_fingerprint: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    model_identity_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


class ModelContinuationFactV1(_StrictModel):
    """What the actual decoder parse proved about one turn's continuation need."""

    version: int = Field(default=1, ge=1, le=1)
    requirement: str = Field(pattern=r"^(NONE|PRIVATE_REQUIRED|UNKNOWN)$")
    contract: str | None = Field(default=None,
                                 pattern=r"^(chat_public_history_v1|native_private_continuation_v1)$")
    recognition: str = Field(pattern=r"^(COMPLETE|UNRECOGNIZED|INCOMPLETE)$")
    reason: str
    private_kinds: list[str] = Field(default_factory=list)
    complete_parser: StrictBool
    public_actions_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def closed_vocabulary(self):
        if self.reason not in REASON_CODES:
            raise ValueError("requirement reason outside the finite vocabulary")
        if any(kind not in PRIVATE_KINDS for kind in self.private_kinds):
            raise ValueError("private kind outside the finite vocabulary")
        if len(set(self.private_kinds)) != len(self.private_kinds):
            raise ValueError("private kinds must be unique")
        if self.private_kinds != sorted(self.private_kinds):
            raise ValueError("private kinds must be ordered (DESIGN §3 唯一有序)")
        if self.requirement == "NONE" and not (
                self.recognition == "COMPLETE" and self.complete_parser is True
                and self.private_kinds == [] and self.contract == "chat_public_history_v1"):
            raise ValueError("NONE requires the recognized complete chat public-history contract")
        if self.requirement == "PRIVATE_REQUIRED" and not (
                self.recognition == "COMPLETE" and self.complete_parser is True
                and len(self.private_kinds) > 0):
            raise ValueError("PRIVATE_REQUIRED requires a recognized complete parse with private kinds")
        if self.requirement == "PRIVATE_REQUIRED" and self.contract != "native_private_continuation_v1":
            raise ValueError("PRIVATE_REQUIRED requires the private continuation contract")
        return self


class ModelTurnRecoveryV1(_StrictModel):
    """Provider-neutral recovery metadata bound to one ModelTurnResult."""

    version: int = Field(default=1, ge=1, le=1)
    model_identity_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    original_protocol: str = Field(pattern=r"^(chat_completions|anthropic_messages|openai_responses)$")
    continuation: ModelContinuationFactV1
    preceding_control_result_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class FeedbackModelBindingV1(_StrictModel):
    """The association a Task 4 feedback record must carry; pure validation only."""

    version: int = Field(default=1, ge=1, le=1)
    feedback_id: StrictStr = Field(min_length=1)
    run_id: StrictStr = Field(min_length=1)
    model_identity_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    original_protocol: str = Field(pattern=r"^(chat_completions|anthropic_messages|openai_responses)$")


class HostRepairScopeV1(_StrictModel):
    """Limited typed scope facts read from the already-accepted Host object.

    Never a Core NativeBinding and never re-read from profile/env/credentials:
    the client composes it from what it parsed and the handshake bound.
    """

    version: int = Field(default=1, ge=1, le=1)
    policy_version: StrictInt | None = None
    policy_mode: StrictStr | None = None
    workspace_id: StrictStr = Field(min_length=1)
    task_id: StrictStr = Field(min_length=1)
    holder: StrictStr = Field(min_length=1)
    owner_epoch: StrictInt = Field(ge=1)
    authority_revision: StrictInt = Field(ge=1)
    engine_generation: StrictInt = Field(ge=1)
    capabilities: tuple[StrictStr, ...] = ()
    verification_phase_version: StrictInt | None = None


def build_repair_run_identity(*, binding: ModelRunBindingV1,
                              declaration: HostModelDeclarationV1) -> RepairRunIdentityV1:
    """deployment_fingerprint = sha256(canonical declaration);
    model_identity_digest = sha256(canonical {binding, deployment_fingerprint})."""
    binding = ModelRunBindingV1.model_validate(binding)
    declaration = HostModelDeclarationV1.model_validate(declaration)
    fingerprint = sha256_canonical(declaration.model_dump(mode="json"))
    digest = sha256_canonical({"binding": binding.model_dump(mode="json"),
                               "deployment_fingerprint": fingerprint})
    return RepairRunIdentityV1(binding=binding, declaration=declaration,
                               deployment_fingerprint=fingerprint, model_identity_digest=digest)


def validate_feedback_binding(value) -> FeedbackModelBindingV1:
    """Pure helper: validate one feedback association. No state, no CONSUMED claim."""
    return FeedbackModelBindingV1.model_validate(value)


def feedback_binding_digest(value) -> str:
    return sha256_canonical(validate_feedback_binding(value).model_dump(mode="json"))


def actions_public_digest(actions) -> str:
    """Digest over the complete public DTO of the original validated actions."""
    canonical = [{"call_id": action.call_id, "tool_id": action.tool_id, "arguments": action.arguments,
                  "arguments_digest": action.arguments_digest, "schema_binding": action.schema_binding,
                  "category": action.category} for action in actions]
    return sha256_canonical(canonical)


def declaration_spec_mismatch(declaration: HostModelDeclarationV1, *, protocol: str, provider_id: str,
                              model: str, base_url: str, streaming: bool,
                              reasoning_capability: dict) -> str | None:
    """Pure re-check of the current adapter facts against the Host declaration.

    Returns a named stop code, or None when the deployment still matches.
    """
    if declaration.original_protocol != protocol:
        return "MODEL_PROTOCOL_CHANGED"
    if declaration.endpoint_digest != endpoint_digest_of(base_url, protocol):
        return "MODEL_DEPLOYMENT_CHANGED"
    if declaration.provider_id != provider_id or declaration.model != model:
        return "MODEL_DEPLOYMENT_CHANGED"
    if declaration.streaming != streaming:
        return "MODEL_DEPLOYMENT_CHANGED"
    if not canonical_equal(declaration.reasoning_capability, dict(reasoning_capability or {})):
        return "MODEL_DEPLOYMENT_CHANGED"
    return None


#: Named stops the slice-A gate may produce (DESIGN §4 mapping).
STOP_CODES = ("MODEL_DEPLOYMENT_UNKNOWN", "MODEL_PROTOCOL_CHANGED", "MODEL_DEPLOYMENT_CHANGED",
              "MODEL_RUN_BINDING_CHANGED", "MODEL_IDENTITY_CONFLICT", "MODEL_CONTINUATION_UNKNOWN",
              "PRIVATE_CONTINUATION_UNAVAILABLE")

# ======================================================================================
# G01 Task 3 slice B (DESIGN §3/§6): the real finish closure DTOs.
#
# The complete Core NativeFinishResult rides as the validated eight-field JSON
# value it arrived as; nothing here re-derives, summarizes or replaces it. The
# caps are stop thresholds, not proven bounds: an over-limit legal result stops
# the run's repair recovery permanently and is never truncated or split.
# ======================================================================================

CONTROL_TRANSPORT_POLICY = "EXACT_CORE_RESULT_V1"
#: Complete canonical result, UTF-8 bytes (DESIGN §6).
RESULT_BYTE_LIMIT = 65536
#: Full durable event detail, UTF-8 bytes (DESIGN §6).
CONTROL_EVENT_BYTE_LIMIT = 98304

#: The only Core decision that latches a typed stop across restarts; every
#: other missing-result fact (transport, unparseable, oversized) stays a
#: lost-result UNKNOWN on recovery (B7).
LATCHED_FINISH_STOP = "FINISH_CORE_REFUSED"

FINISH_STOP_CODES = ("FINISH_CORE_REFUSED", "FINISH_CORE_TRANSPORT_UNKNOWN", "CONTROL_RESULT_LIMIT",
                     "FINISH_CONTROL_RESULT_UNKNOWN", "FINISH_CONTROL_RESULT_UNVERIFIABLE",
                     "FINISH_CONTROL_CONFLICT", "FINISH_BATCH_NOT_EXCLUSIVE",
                     "CONTROL_RESULT_INPUT_LIMIT", "CONTROL_RESULT_WINDOW_LIMIT")

_RESULT_FIELDS = frozenset({"verdict", "reason", "decided_under_authority_epoch", "evidence_snapshot_hash",
                            "residual_deficit", "acceptance_kind", "criteria", "obligations"})


def _require_complete_result(result) -> dict:
    """The result value must be exactly the complete eight-field Core object."""
    if not isinstance(result, dict) or frozenset(result) != _RESULT_FIELDS:
        raise ModelRepairValueError("control result must carry the complete eight-field Core result")
    return result


class NativeFinishIntentV1(_StrictModel):
    """The durable fact that this run is about to ask Core for one finish decision.

    batch_id is the original real turn_id of the complete batch whose only
    action is the exclusive runtime_control finish call; the digests are taken
    from that batch and action, never reconstructed.
    """

    version: int = Field(default=1, ge=1, le=1)
    run_binding_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    model_identity_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    batch_document_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    batch_id: StrictStr = Field(min_length=1)
    call_id: StrictStr = Field(min_length=1)
    arguments_digest: StrictStr = Field(min_length=1)
    schema_binding: StrictStr = Field(min_length=1)
    finish_refs_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    finish_id: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


class ModelV2ControlResultV1(_StrictModel):
    """The durable Core answer for the original finish call (DESIGN §3).

    result_digest and control_result_id are canonical-byte digests of the value
    itself; a DTO whose digests do not recompute is a conflict, never a result.
    """

    version: int = Field(default=1, ge=1, le=1)
    finish_id: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    batch_id: StrictStr = Field(min_length=1)
    call_id: StrictStr = Field(min_length=1)
    run_binding_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    model_identity_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    result: dict
    result_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    control_result_id: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def digests_recompute(self):
        _require_complete_result(self.result)
        if self.result_digest != sha256_canonical(self.result):
            raise ValueError("result digest does not recompute")
        expected = sha256_canonical({"finish_id": self.finish_id, "result_digest": self.result_digest})
        if self.control_result_id != expected:
            raise ValueError("control_result_id does not recompute")
        return self


class CompleteControlHistoryV1(_StrictModel):
    """The in-memory wire history entry derived from one committed control result.

    Canonical content is derived purely from the result (DESIGN §6): no free
    text, no boolean exemption. It never carries its own copy of the body
    anywhere else and is never persisted a second time.
    """

    version: int = Field(default=1, ge=1, le=1)
    control_result_id: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    batch_id: StrictStr = Field(min_length=1)
    call_id: StrictStr = Field(min_length=1)
    result_digest: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    result: dict
    transport_policy: str = Field(default=CONTROL_TRANSPORT_POLICY,
                                  pattern=r"^EXACT_CORE_RESULT_V1$")

    @model_validator(mode="after")
    def derives_from_result(self):
        _require_complete_result(self.result)
        if self.result_digest != sha256_canonical(self.result):
            raise ValueError("history digest does not recompute")
        return self


def finish_refs_digest_of(finish_refs) -> str:
    """Digest over the exact Core-origin locator pairs placed on the proposal."""
    return sha256_canonical([[str(criterion), str(locator)] for criterion, locator in (finish_refs or ())])


def finish_id_of(*, run_id: str, batch_id: str, call_id: str, model_identity_digest: str,
                 arguments_digest: str, schema_binding: str, finish_refs_digest: str) -> str:
    """Stable finish id derived canonically from the run, the original call and refs."""
    return sha256_canonical({"run_id": str(run_id), "batch_id": str(batch_id), "call_id": str(call_id),
                             "model_identity_digest": str(model_identity_digest),
                             "arguments_digest": str(arguments_digest),
                             "schema_binding": str(schema_binding),
                             "finish_refs_digest": str(finish_refs_digest)})


def build_finish_intent(*, run_id: str, run_binding_digest: str, model_identity_digest: str,
                        batch_document_digest: str, batch_id: str, action,
                        finish_refs_digest: str) -> NativeFinishIntentV1:
    """Build the durable intent from the real batch's own action digests."""
    call_id = str(action.call_id)
    return NativeFinishIntentV1(
        run_binding_digest=str(run_binding_digest), model_identity_digest=str(model_identity_digest),
        batch_document_digest=str(batch_document_digest), batch_id=str(batch_id), call_id=call_id,
        arguments_digest=str(action.arguments_digest), schema_binding=str(action.schema_binding),
        finish_refs_digest=str(finish_refs_digest),
        finish_id=finish_id_of(run_id=run_id, batch_id=str(batch_id), call_id=call_id,
                               model_identity_digest=str(model_identity_digest),
                               arguments_digest=str(action.arguments_digest),
                               schema_binding=str(action.schema_binding),
                               finish_refs_digest=str(finish_refs_digest)))


def build_control_result(intent: NativeFinishIntentV1, result: dict) -> ModelV2ControlResultV1:
    """Bind one complete Core result to the intent it answers."""
    result = _require_complete_result(result)
    digest = sha256_canonical(result)
    return ModelV2ControlResultV1(finish_id=intent.finish_id, batch_id=intent.batch_id,
                                  call_id=intent.call_id, run_binding_digest=intent.run_binding_digest,
                                  model_identity_digest=intent.model_identity_digest, result=result,
                                  result_digest=digest,
                                  control_result_id=sha256_canonical({"finish_id": intent.finish_id,
                                                                      "result_digest": digest}))


def complete_control_history(control: ModelV2ControlResultV1) -> CompleteControlHistoryV1:
    """Project one committed control result into its wire-history DTO."""
    return CompleteControlHistoryV1(control_result_id=control.control_result_id, batch_id=control.batch_id,
                                    call_id=control.call_id, result_digest=control.result_digest,
                                    result=control.result)


def result_canonical_bytes(result: dict) -> bytes:
    """The exact bytes the model sees for one result and the caps measure."""
    return canonical_bytes(_require_complete_result(result))


def control_event_detail_bytes(detail: dict) -> bytes:
    """The exact UTF-8 bytes the durable event writer serializes for `detail`."""
    return json.dumps(detail, sort_keys=True, ensure_ascii=False).encode("utf-8")


def finish_action_of(batch_result) -> object | None:
    """The exclusive finish control action of a complete ACTIONS batch, else None."""
    from .model_turns import TurnTermination
    if batch_result.termination is not TurnTermination.ACTIONS or len(batch_result.actions) != 1:
        return None
    action = batch_result.actions[0]
    if action.category != "runtime_control" or action.tool_id != "propose_finish":
        return None
    return action


def finish_intent_matches_batch(intent: NativeFinishIntentV1, *, action, batch_document_digest: str) -> bool:
    """Strict association: the intent names exactly this batch, action and document."""
    return (intent.call_id == str(action.call_id)
            and intent.arguments_digest == str(action.arguments_digest)
            and intent.schema_binding == str(action.schema_binding)
            and intent.batch_document_digest == str(batch_document_digest))


@dataclass(frozen=True)
class NativeRepairScope:
    """Same-session injection carrier: the Host-confirmed policy decision.

    Not a persisted DTO. The loop re-reads fresh binding facts through the
    client's own accessor on every gate pass; this object only carries the
    policy decision that was cross-confirmed once for this session.
    """

    policy_mode: str
    policy_version: int


def confirm_repair_scope(facts: HostRepairScopeV1) -> NativeRepairScope | None:
    """Confirm the enabled source: accepted Host policy v1 coding non-phase with
    read/write capabilities, no verification phase, and a real native v2 adapter.
    Returns None when the run does not qualify (the old path stays untouched)."""
    if facts.policy_version != 1 or facts.policy_mode != "model_coding_nonphase":
        return None
    if facts.verification_phase_version is not None:
        return None
    if not {"read", "write"}.issubset(set(facts.capabilities)):
        return None
    return NativeRepairScope(policy_mode=facts.policy_mode, policy_version=facts.policy_version)
