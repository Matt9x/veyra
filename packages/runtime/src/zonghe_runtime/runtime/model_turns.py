"""Provider-neutral model contract v2 and its single trusted control schema source."""
from dataclasses import dataclass, field, asdict
from enum import Enum
import hashlib
import json
from .native_repair import ModelRepairValueError, ModelTurnRecoveryV1
from .tool_contracts import ToolDescriptor, ArgumentSpec, ToolEffectClass, ToolManifest

class TurnTermination(str, Enum):
    ACTIONS = "ACTIONS"
    RESPONSE_ENDED = "RESPONSE_ENDED"
    INCOMPLETE = "INCOMPLETE"
    REFUSED = "REFUSED"
    # WP03 (OPT06): a KNOWN output-limit stop (wire said why: length/max_tokens/
    # incomplete/content_filter). Same zero-execution treatment as INCOMPLETE --
    # no action of an in-complete turn is ever executable -- but the fact of
    # truncation is classified instead of masked as model_unknown. Matches Core
    # provider_v2 TurnOutcome.TRUNCATED_OUTPUT / TRUNCATION_FINISH_REASONS.
    TRUNCATED_OUTPUT = "TRUNCATED_OUTPUT"

# WP03: the per-protocol classification table -- one wire reason, one neutral
# class. The ORIGINAL wire reason always travels alongside in
# ModelTurnResult.reason; the neutral class is what consumers and the UI key on.
# Core alignment: content_filter counts as a known truncation there
# (TRUNCATION_FINISH_REASONS = {length, content_filter}), so it does here too.
TRUNCATION_WIRE_REASONS = {
    "chat_completions": frozenset({"length", "content_filter"}),
    "anthropic_messages": frozenset({"max_tokens"}),
    "openai_responses": frozenset({"incomplete", "max_output_tokens", "content_filter"}),
}
REFUSAL_WIRE_REASONS = {
    "chat_completions": frozenset({"refusal"}),
    "anthropic_messages": frozenset({"refusal"}),
    "openai_responses": frozenset({"failed", "refusal"}),
}

def classify_incomplete_termination(protocol, reason, *, message_refusal=False):
    """Map one non-normal wire stop onto the provider-neutral class.

    A wire reason this table does not know stays INCOMPLETE: unknown is
    unknown, never silently promoted to a known class. ``message_refusal``
    carries the Chat-Completions ``message.refusal`` field, which is a
    refusal even when finish_reason says otherwise.
    """
    reason = str(reason or "MISSING_TERMINAL")
    if message_refusal or reason in REFUSAL_WIRE_REASONS.get(protocol, frozenset()):
        return TurnTermination.REFUSED
    if reason in TRUNCATION_WIRE_REASONS.get(protocol, frozenset()):
        return TurnTermination.TRUNCATED_OUTPUT
    return TurnTermination.INCOMPLETE

@dataclass(frozen=True)
class ModelUsage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    cached_input_tokens: int | None = None
    source: str = "UNKNOWN"
    reasoning_tokens: int | None = None

@dataclass(frozen=True)
class ModelAction:
    call_id: str
    tool_id: str
    arguments: dict
    arguments_digest: str
    schema_binding: str
    category: str = "tool"

@dataclass(frozen=True)
class ModelTurnResult:
    turn_id: str
    protocol: str
    termination: TurnTermination
    public_text: str = ""
    actions: tuple[ModelAction, ...] = ()
    usage: ModelUsage = field(default_factory=ModelUsage)
    reason: str = ""
    omissions: tuple[dict, ...] = ()
    # G01 slice A: optional typed recovery metadata. Absent on every pre-slice
    # record; restore of an old document yields None, which is never a NONE fact.
    recovery: ModelTurnRecoveryV1 | None = None
    private_continuation_required: bool = False

    def document(self):
        value = asdict(self)
        value["termination"] = self.termination.value
        if self.usage.reasoning_tokens is None:
            value["usage"].pop("reasoning_tokens")
        if not self.private_continuation_required:
            value.pop("private_continuation_required")
        if self.recovery is None:
            # The old-path document stays byte-identical: no key at all.
            value.pop("recovery", None)
        else:
            value["recovery"] = self.recovery.model_dump(mode="json")
        return value

    @classmethod
    def restore(cls, value):
        recovery_value = value.get("recovery")
        if recovery_value is None:
            recovery = None
        else:
            try:
                recovery = ModelTurnRecoveryV1.model_validate(recovery_value)
            except Exception as exc:
                # A committed document whose recovery payload no longer restores is
                # a named refusal, never a bare pydantic error (P3 nit: the replay
                # path turns this into the same class of stop as a malformed action).
                raise ModelRepairValueError("MODEL_RECOVERY_DOCUMENT_INVALID") from exc
        private_required = value.get("private_continuation_required", False)
        if type(private_required) is not bool or (private_required and value.get("protocol") != "openai_responses"):
            raise ModelRepairValueError("MODEL_RECOVERY_DOCUMENT_INVALID")
        return cls(turn_id=value["turn_id"], protocol=value["protocol"],
                   termination=TurnTermination(value["termination"]), public_text=value["public_text"],
                   actions=tuple(ModelAction(**a) for a in value["actions"]),
                   usage=ModelUsage(**value["usage"]), reason=value["reason"], omissions=tuple(value.get("omissions",())),
                   recovery=recovery, private_continuation_required=private_required)

# Controls are reviewed descriptors, not a second vendor-specific list of tools.
CONTROL_DESCRIPTORS = (
    ToolDescriptor(tool_id="request_input", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(ArgumentSpec("question", "string", True,
            "Use only when the operator must decide: a necessary authorization, external information "
            "not readable through the workspace, or the declared verification check. Do not ask "
            "before ordinary reads/edits inside the granted scope. Exclusive turn."),),
        source="runtime_control", max_output_bytes=4096),
    ToolDescriptor(tool_id="propose_finish", schema_version=1, effect_class=ToolEffectClass.UNKNOWN,
        arguments=(ArgumentSpec("rationale", "string", False, "Propose Core verification; never a completion verdict."),),
        source="runtime_control", max_output_bytes=4096),
)
CONTROL_IDS = frozenset(d.tool_id for d in CONTROL_DESCRIPTORS)

def arguments_digest(arguments):
    from .tool_args import args_digest_of
    return args_digest_of(arguments)

def descriptor_binding(descriptor, registration=None):
    value = asdict(descriptor)
    if registration is not None:
        value["registration"] = {"effect": registration.effect_class.value,
                                 "permission": registration.permission_class.value}
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()
