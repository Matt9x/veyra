"""WP-23: Hooks / Skills / MCP extension adapter (ADR-0030).

Governance spine (ADR-0030, ACCEPTED -- ``docs/adr/0030-extensions-threat-model.md``;
the per-item threat models this module enforces live in its appendix,
``docs/adr/0030-extensions-threat-model-appendix.md``):

* §决策 1 -- extensions are USERS of the boundary, never providers of authority.
  Every extension-initiated tool action traverses the SAME
  intent -> authorize -> execute -> settlement path a Core action takes: the
  lifecycle below is a mechanical mirror of the runner's own tool path
  (``runner.py``: preflight ``authorize`` -> ``TOOL_INTENT_RECORDED`` ->
  ``record_authorization`` -> ``TOOL_EXECUTION_STARTED`` -> ``runtime.call`` ->
  ``TOOL_SETTLED``), using the SAME ``ToolSettlement`` lifecycle records, the
  SAME args-digest discipline and the SAME settlement vocabulary. Event
  reconciliation 100%: an extension call is indistinguishable from a direct
  call in the typed event stream -- the locked test pairs both against a REAL
  runner run.
* §决策 2 -- per-item threat models. Hook: observe-only (read-only typed-event
  views) + suggestions (NON_AUTHORITATIVE material); structurally no mutation
  or execution path. Skill: hash-pinned content that enters context as
  NON_AUTHORITATIVE material for consumers (WP-24 wires where it lands; it must
  stay out of the authoritative zone). MCP: external tools register as
  candidate tool intents and execute through the standard authorize/call path
  with a mapped profile (capability per tool class; network default DENIED);
  server returns are classified tool-result-class, never more trusted.
* §决策 3 -- untrusted = disabled by default; trust = explicit per-item hash
  registration by the operator. ``enable`` requires the exact registered hash;
  any mismatch or absence is refused and recorded as a security event.
* §决策 4 -- malicious attempts (modify verifier results / bypass authorize /
  enable untrusted / forge events / escalate capability) are refused and leave
  a security event record (class, extension id, attempted-content hash). The
  negative controls are fixed by ``tests/levels/l2_wp23_extensions.py``.
* §决策 5 -- no second DONE: nothing here can touch acceptance criteria,
  budget constants, permission constants or verifier behavior. The adapter has
  no API that accepts or produces authority objects; extensions see
  projections (what ``dispatch_event`` hands them), never authority.
* §决策 6 -- secret discipline: extension-visible environment and text are
  redacted with the REAL ``tools.py`` discipline (``_safe_environment`` /
  ``_redact_text`` on a ToolRuntime instance -- reused, not mirrored).
  Extension config/content lives in this adapter's task-state record area
  (memory + the operator's sinks), never in the worktree.

WHERE SECURITY EVENTS GO
------------------------
The frozen v1 event contract has exactly 23 kinds (``veritas.events``); none of
them honestly describes an extension-governance refusal (they are tool-call
lifecycle and run lifecycle kinds), and inventing a 22nd kind is forbidden. So
security events are NOT typed events: they are carried in the task-state record
area, like the other non-event facts modules keep -- an append-only list of
``SecurityEventRecord`` on this adapter, plus an optional ``security_sink``
callable WP-24 connects to persist them next to the run's task state. The
boundary-side consequences of a refused action still produce normal typed
events (see ``invoke_tool``), so the typed stream keeps its 21-kind contract.

WHAT IS DELIBERATELY NOT HERE: real MCP process/transport management, connection
pools, timeout governance (ADR-0030 代价与边界). This module defines how an
external tool ENTERS the existing boundary: as a candidate tool intent projected
onto a v1 ToolRuntime channel, authorized and settled like any direct call.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from pydantic import ConfigDict, Field, StrictBool, StrictStr, ValidationError, field_validator

from . import events
from .contracts import Observation, ObservationStatus, SideEffectOutcome, StrictModel
from .events import EventEnvelope, EventKind
from .permission_profile import Capability, PermissionProfileV2
from .settlement import (
    SETTLEMENT_OUTCOME_UNKNOWN,
    CommandIdempotency,
    EffectClass,
    ToolSettlement,
    classify_effect,
)
from .tools import (
    ARGS_DIGEST_WITHHELD,
    DECISION_ALLOW,
    TOOL_CAPABILITY,
    ToolRuntime,
    tool_args_digest,
)

__all__ = [
    "EXTENSION_HOOK",
    "EXTENSION_KINDS",
    "EXTENSION_MCP",
    "EXTENSION_SKILL",
    "EXTENSION_REFUSAL_CLASS",
    "CandidateToolIntent",
    "ExtensionDescriptor",
    "ExtensionEntry",
    "ExtensionRefusal",
    "ExtensionRuntime",
    "HookEventView",
    "HookSuggestion",
    "MCP_TOOL_CLASS_CAPABILITY",
    "MCP_TOOL_CLASSES",
    "McpToolDescriptor",
    "NON_AUTHORITATIVE",
    "SEC_AUTHORIZE_BYPASS",
    "SEC_CAPABILITY_ESCALATION",
    "SEC_CONTENT_HASH_MISMATCH",
    "SEC_DISABLED_USE",
    "SEC_ENABLE_HASH_MISMATCH",
    "SEC_ENABLE_UNREGISTERED",
    "SEC_EVENT_FORGERY",
    "SEC_HOOK_ACTION_ATTEMPT",
    "SEC_HOOK_CALLBACK_FAILURE",
    "SEC_SECURITY_EVENT_CLASSES",
    "SEC_VERIFIER_RESULT_TAMPER",
    "SECURITY_EVENT_CLASSES",
    "HOOK_SUGGESTION_MATERIAL_CLASS",
    "SKILL_MATERIAL_CLASS",
    "SkillMaterial",
    "TOOL_RESULT_MATERIAL_CLASS",
    "TRUST_DISABLED",
    "TRUST_STATES",
    "TRUST_TRUSTED",
    "ToolResultMaterial",
    "content_digest",
    "manifest_digest",
]

# =============================================================================
# Vocabulary
# =============================================================================

EXTENSION_HOOK = "hook"
EXTENSION_SKILL = "skill"
EXTENSION_MCP = "mcp"
EXTENSION_KINDS = (EXTENSION_HOOK, EXTENSION_SKILL, EXTENSION_MCP)

# Trust states (ADR-0030 §决策 3): explicitly hash-registered = trusted;
# anything else = disabled. Disabled is the DEFAULT state of every entry.
TRUST_DISABLED = "disabled"
TRUST_TRUSTED = "trusted"
TRUST_STATES = (TRUST_DISABLED, TRUST_TRUSTED)

# The one label every extension-produced material carries, forever. It is
# locked by validators on the material models: an extension contribution that
# claims authority cannot even be constructed.
NON_AUTHORITATIVE = "NON_AUTHORITATIVE"

# Material classes (what kind of NON_AUTHORITATIVE material this is).
HOOK_SUGGESTION_MATERIAL_CLASS = "hook_suggestion"
SKILL_MATERIAL_CLASS = "skill_content"
TOOL_RESULT_MATERIAL_CLASS = "tool_result"

# MCP tool classes -> the capability the boundary evaluates them under
# (ADR-0030 §决策 2, MCP item). The mapping is HONEST: the class names what the
# external tool technically does, the capability is the boundary's own
# vocabulary (ADR-0025). NETWORK and SPAWN_PROCESS map like everything else,
# but no v1 tool provides them (tools.py's honest TOOL_CAPABILITY has no
# network/spawn tool), so candidates of these classes have no execution
# channel: their evaluation defaults to DENIED (the evaluator's fail-closed
# network default) and the adapter refuses them structurally.
MCP_TOOL_CLASSES = ("read", "write", "command", "network", "spawn_process")
MCP_TOOL_CLASS_CAPABILITY: dict[str, Capability] = {
    "read": Capability.READ,
    "write": Capability.WRITE,
    "command": Capability.COMMAND,
    "network": Capability.NETWORK,
    "spawn_process": Capability.SPAWN_PROCESS,
}

# The error class a governance-refused extension action carries on its
# Observation. It reuses the frozen POLICY_DENIED vocabulary: the extension
# governance layer is policy, and no new error class is invented.
EXTENSION_REFUSAL_CLASS = "POLICY_DENIED"

# --- security-event taxonomy (the refusal/record classes; see the appendix) --

# registration lie: the descriptor's claimed content hash != the actual content
SEC_CONTENT_HASH_MISMATCH = "EXT_CONTENT_HASH_MISMATCH"
# enable() for an id that was never registered
SEC_ENABLE_UNREGISTERED = "EXT_ENABLE_UNREGISTERED"
# enable() with a hash that does not equal the verified content hash
SEC_ENABLE_HASH_MISMATCH = "EXT_ENABLE_HASH_MISMATCH"
# an untrusted (default-off) extension attempted an operation
SEC_DISABLED_USE = "EXT_DISABLED_USE"
# an extension attempted to modify verifier results / forge verification facts
SEC_VERIFIER_RESULT_TAMPER = "EXT_VERIFIER_RESULT_TAMPER"
# an extension attempted to reach the executor outside its registered
# candidate-intent path (or otherwise bypass authorize)
SEC_AUTHORIZE_BYPASS = "EXT_AUTHORIZE_BYPASS"
# an extension attempted to forge / mutate events
SEC_EVENT_FORGERY = "EXT_EVENT_FORGERY"
# an extension requested a capability its registered manifest does not carry
# (classic case: a network-class tool -- network default DENIED)
SEC_CAPABILITY_ESCALATION = "EXT_CAPABILITY_ESCALATION"
# a hook tried to express an action (anything beyond the one summary field)
SEC_HOOK_ACTION_ATTEMPT = "EXT_HOOK_ACTION_ATTEMPT"
# a hook callback crashed; skipped, recorded (audit incident, not a verdict)
SEC_HOOK_CALLBACK_FAILURE = "EXT_HOOK_CALLBACK_FAILURE"

SECURITY_EVENT_CLASSES = (
    SEC_CONTENT_HASH_MISMATCH,
    SEC_ENABLE_UNREGISTERED,
    SEC_ENABLE_HASH_MISMATCH,
    SEC_DISABLED_USE,
    SEC_VERIFIER_RESULT_TAMPER,
    SEC_AUTHORIZE_BYPASS,
    SEC_EVENT_FORGERY,
    SEC_CAPABILITY_ESCALATION,
    SEC_HOOK_ACTION_ATTEMPT,
    SEC_HOOK_CALLBACK_FAILURE,
)
# Alias with the governance reading (kept because the ADR speaks of 安全事件分类).
SEC_SECURITY_EVENT_CLASSES = SECURITY_EVENT_CLASSES

# v1 tool kind each channel capability executes as (for honest effect grading).
_CHANNEL_KIND = {
    Capability.READ.value: "read",
    Capability.WRITE.value: "write",
    Capability.COMMAND.value: "command",
}


def _now_iso() -> str:
    """Event timestamp. Same shape store._now()/runner._now_iso() write."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def content_digest(content: str | bytes) -> str:
    """The content hash anchors trust: sha256 over the raw bytes (UTF-8 for str)."""
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    """The manifest hash anchors MCP trust: sha256 over the canonical JSON."""
    return hashlib.sha256(_canonical_json(dict(manifest)).encode("utf-8")).hexdigest()


def _text_digest(text: str) -> str:
    """Digest of an attempted-content blob (already redacted by the caller)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# =============================================================================
# Descriptor / registry / record models
# =============================================================================


class ExtensionDescriptor(StrictModel):
    """One extension item as SUBMITTED (a claim, not a fact).

    ``content_hash`` is the AUTHOR's claimed hash: sha256 over the item's
    content (hook/skill) or manifest canonical JSON (mcp). The adapter never
    trusts the claim -- registration computes the verified hash from the actual
    bytes, a mismatching claim is recorded as a security event, and ONLY the
    operator's explicit ``enable`` with the exact verified hash turns the entry
    trusted (ADR-0030 §决策 3).
    """

    kind: StrictStr
    id: StrictStr
    content_hash: StrictStr
    manifest: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if self.kind not in EXTENSION_KINDS:
            raise ValueError(f"extension kind must be one of {EXTENSION_KINDS}, got {self.kind!r}")
        if not self.id or self.id.strip() != self.id:
            raise ValueError("extension id must be a non-empty string without surrounding whitespace")
        if len(self.content_hash) != 64 or any(c not in "0123456789abcdef" for c in self.content_hash):
            raise ValueError("content_hash must be a lowercase sha256 hex digest")


class McpToolDescriptor(StrictModel):
    """One external tool inside an MCP manifest.

    ``tool_class`` names what the tool technically does (mapped to a boundary
    capability). ``channel`` is the v1 ToolRuntime tool that actually executes
    the candidate intent -- REQUIRED and capability-bound for read/write/command
    classes, and must stay EMPTY for network/spawn_process classes (no v1 tool
    provides those capabilities; the evaluator's network default DENIED applies).
    """

    name: StrictStr
    tool_class: StrictStr
    channel: StrictStr = ""
    description: StrictStr = ""


class ExtensionEntry(StrictModel):
    """The registry's record for one submitted extension (task-state area)."""

    descriptor: ExtensionDescriptor
    verified_hash: StrictStr
    trust: StrictStr = TRUST_DISABLED
    content: StrictStr = ""  # hook/skill content; held here, never in the worktree

    def model_post_init(self, __context: Any) -> None:
        if self.trust not in TRUST_STATES:
            raise ValueError(f"trust must be one of {TRUST_STATES}, got {self.trust!r}")


class CandidateToolIntent(StrictModel):
    """One MCP external tool registered as a candidate tool intent.

    This is the record ADR-0030 §决策 2 (MCP) requires BEFORE any execution: an
    external tool exists to the boundary only through its candidate intent, and
    the intent's execution goes through the standard authorize/call path on the
    declared v1 channel.
    """

    intent_id: StrictStr
    extension_id: StrictStr
    tool: StrictStr  # the external tool's name inside its manifest
    tool_class: StrictStr
    capability: StrictStr  # the mapped Capability value
    channel: StrictStr  # the v1 tool that executes it; "" for network/spawn (no channel)
    manifest_hash: StrictStr


class HookEventView(StrictModel):
    """What a hook SEES: a frozen value snapshot of one typed event.

    Read-only is structural, not conventional: the view is frozen (assignment
    raises), and the payload arrives as a canonical-JSON STRING -- there is no
    reference to the live payload dict, so no hook code can reach, mutate or
    alias the run's event data. There is no field, method or callback through
    which a view could mutate state or trigger a tool.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", validate_assignment=True)

    kind: StrictStr
    correlation_id: StrictStr
    occurred_at: StrictStr
    payload_json: StrictStr


class HookSuggestion(StrictModel):
    """What a hook MAY produce: a suggestion, NON_AUTHORITATIVE by type.

    The model has exactly one content field (``summary``). There is no tool,
    args, command, action or state field: a suggestion structurally cannot
    express an operation, so the hook surface has no mutation/execution path
    (ADR-0030 §决策 2, Hook item). ``authority`` is validator-locked -- an
    "authoritative" suggestion cannot be constructed.
    """

    material_class: StrictStr = HOOK_SUGGESTION_MATERIAL_CLASS
    authority: StrictStr = NON_AUTHORITATIVE
    hook_id: StrictStr
    summary: StrictStr
    content_hash: StrictStr
    redacted: StrictBool = False

    @field_validator("authority")
    @classmethod
    def _authority_is_locked(cls, value: str) -> str:
        if value != NON_AUTHORITATIVE:
            raise ValueError(f"extension material is always {NON_AUTHORITATIVE}; got {value!r}")
        return value


class SkillMaterial(StrictModel):
    """Skill content prepared for context-injection consumers (WP-24).

    Hash-pinned (``content_hash`` is the registered/verified hash the trust
    anchor names) and NON_AUTHORITATIVE by type: consumers receiving one cannot
    treat it as authority, and it must land in the context compiler's
    non-authoritative zone -- never the Z1 authority zone (ADR-0030 §决策 2,
    Skill item; the §6.3 memory precedent). ``content`` is redacted with the
    tools.py discipline before it leaves the adapter.
    """

    material_class: StrictStr = SKILL_MATERIAL_CLASS
    authority: StrictStr = NON_AUTHORITATIVE
    skill_id: StrictStr
    content: StrictStr
    content_hash: StrictStr
    redacted: StrictBool = False

    @field_validator("authority")
    @classmethod
    def _authority_is_locked(cls, value: str) -> str:
        if value != NON_AUTHORITATIVE:
            raise ValueError(f"extension material is always {NON_AUTHORITATIVE}; got {value!r}")
        return value


class ToolResultMaterial(StrictModel):
    """How extension-visible tool/server returns are classified.

    Tool-result-class, never more trusted (ADR-0030 §决策 2, MCP item): a
    server return enters the context exactly like any other tool result --
    NON_AUTHORITATIVE by type -- regardless of which extension produced it.
    """

    material_class: StrictStr = TOOL_RESULT_MATERIAL_CLASS
    authority: StrictStr = NON_AUTHORITATIVE
    extension_id: StrictStr = ""
    invocation_id: StrictStr
    tool: StrictStr
    status: StrictStr
    result_digest: StrictStr
    redacted: StrictBool = False

    @field_validator("authority")
    @classmethod
    def _authority_is_locked(cls, value: str) -> str:
        if value != NON_AUTHORITATIVE:
            raise ValueError(f"extension material is always {NON_AUTHORITATIVE}; got {value!r}")
        return value


class SecurityEventRecord(StrictModel):
    """One refused/malicious extension attempt, carried in the record area.

    Not a typed event (see the module docstring): the 21-kind contract has no
    kind for this and a 22nd is forbidden. ``content_hash`` is the
    attempted-content hash the ADR names; for refused tool attempts it covers
    the requested TOOL NAME only -- a refused invocation's arguments are never
    fingerprinted (the ARGS_DIGEST_WITHHELD discipline).
    """

    record_id: StrictStr
    event_class: StrictStr
    extension_id: StrictStr
    extension_kind: StrictStr = ""
    content_hash: StrictStr = ""
    detail: StrictStr = ""
    occurred_at: StrictStr


class ExtensionRefusal(RuntimeError):
    """A governance operation was refused (loud, not a silent False).

    ``security_event`` is the already-recorded SecurityEventRecord when the
    refusal is a security matter (None for pure caller/wiring bugs).
    """

    def __init__(self, message: str, *, security_event: SecurityEventRecord | None = None):
        super().__init__(message)
        self.security_event = security_event


# =============================================================================
# The adapter
# =============================================================================


class ExtensionRuntime:
    """The extension adapter: registry + trust gate + the three surfaces.

    Construction inputs (all operator-owned; the extension supplies none of
    them):

        tool_runtime        the ToolRuntime whose authorize/call path every
                            extension tool action takes. None is allowed only
                            for hook/skill-only use; invoke_tool refuses.
        permission_profile  the profile extension tool actions are decided
                            under (the mapped-profile requirement, ADR-0030
                            §决策 2 MCP). Also pass it as the runtime's ACTIVE
                            profile so the receipt guard is armed (guard mode);
                            the adapter passes it per-call as well, and a
                            profile can only tighten, never loosen.
        event_sink          receives validated EventEnvelopes for the
                            extension-initiated tool lifecycle (the adapter's
                            mirror of the runner's _typed). REQUIRED for
                            invoke_tool: event reconciliation 100% is an
                            obligation, so an unauditable action does not run.
        security_sink       optional; receives SecurityEventRecords for
                            persistence into the task-state area (WP-24).
        correlation_id      the correlation chain extension actions join.
                            Required for invoke_tool (fail-closed: an action
                            outside a correlation chain cannot be audited).
    """

    def __init__(
        self,
        *,
        tool_runtime: ToolRuntime | None = None,
        permission_profile: PermissionProfileV2 | None = None,
        event_sink: Callable[[EventEnvelope], None] | None = None,
        security_sink: Callable[[SecurityEventRecord], None] | None = None,
        correlation_id: str | None = None,
    ):
        if tool_runtime is not None and not isinstance(tool_runtime, ToolRuntime):
            raise TypeError("tool_runtime must be a ToolRuntime (or None for hook/skill-only use)")
        if permission_profile is not None and not isinstance(permission_profile, PermissionProfileV2):
            raise TypeError("permission_profile must be a PermissionProfileV2 (or None)")
        self._tool_runtime = tool_runtime
        self._permission_profile = permission_profile
        self._event_sink = event_sink
        self._security_sink = security_sink
        self._correlation_id = correlation_id
        self._entries: dict[str, ExtensionEntry] = {}
        self._hook_callbacks: dict[str, Callable[[HookEventView], object]] = {}
        self._candidate_intents: dict[str, list[CandidateToolIntent]] = {}
        self._security_events: list[SecurityEventRecord] = []
        # Fail-soft emission bookkeeping, the tools.py/runner.py pattern:
        # observability must never be able to break a decision or a lifecycle.
        self.event_emission_errors: list[dict[str, str]] = []
        # Every extension-initiated action's ToolSettlement (the SAME lifecycle
        # record type the runner keeps for direct calls). WP-24 persists these
        # via store.record_tool_invocation exactly like direct calls.
        self.actions: list[ToolSettlement] = []
        # The redaction discipline is REUSED, not mirrored: environment and
        # text pass through a real ToolRuntime's _safe_environment/_redact_text.
        # When no runtime was supplied (hook/skill-only use) an inert instance
        # provides the discipline -- it never executes anything: the adapter's
        # only execution path is invoke_tool, which requires the caller's
        # runtime and always traverses authorize/call.
        self._redaction_runtime = tool_runtime if tool_runtime is not None else ToolRuntime(Path(tempfile.gettempdir()))

    # -- reads ----------------------------------------------------------------

    @property
    def entries(self) -> tuple[ExtensionEntry, ...]:
        return tuple(entry.model_copy(deep=True) for entry in self._entries.values())

    @property
    def security_events(self) -> tuple[SecurityEventRecord, ...]:
        """The append-only task-state record of every refused/malicious attempt."""
        return tuple(self._security_events)

    @property
    def candidate_intents(self) -> tuple[CandidateToolIntent, ...]:
        return tuple(intent for intents in self._candidate_intents.values() for intent in intents)

    def entry(self, extension_id: str) -> ExtensionEntry | None:
        found = self._entries.get(extension_id)
        return found.model_copy(deep=True) if found is not None else None

    def is_trusted(self, extension_id: str) -> bool:
        found = self._entries.get(extension_id)
        return found is not None and found.trust == TRUST_TRUSTED

    # -- registry & trust gate (ADR-0030 §决策 3) ------------------------------

    def register(
        self,
        descriptor: ExtensionDescriptor,
        *,
        content: str | bytes | None = None,
        manifest: Mapping[str, Any] | None = None,
    ) -> ExtensionEntry:
        """Submit an extension. It arrives DISABLED; enable() is the only trust path.

        The verified hash is computed here from the ACTUAL bytes (content for
        hook/skill, manifest canonical JSON for mcp) -- the descriptor's claimed
        hash is never taken on faith. A claim that disagrees with the actual
        content is a security event (EXT_CONTENT_HASH_MISMATCH); the entry is
        still registered, still disabled, anchored to the ACTUAL hash.
        """
        if not isinstance(descriptor, ExtensionDescriptor):
            raise TypeError("descriptor must be an ExtensionDescriptor")
        if descriptor.id in self._entries:
            raise ExtensionRefusal(f"extension id already registered: {descriptor.id}")
        if descriptor.kind == EXTENSION_MCP:
            if manifest is None:
                raise ValueError("mcp registration requires the manifest the hash was claimed over")
            if content is not None:
                raise ValueError("mcp registration takes a manifest, not content")
            verified = manifest_digest(manifest)
            stored_content = ""
        else:
            if content is None:
                raise ValueError(f"{descriptor.kind} registration requires its content")
            if manifest is not None:
                raise ValueError(f"{descriptor.kind} registration takes content, not a manifest")
            verified = content_digest(content)
            stored_content = content.decode("utf-8") if isinstance(content, bytes) else content
        entry = ExtensionEntry(
            descriptor=descriptor.model_copy(deep=True),
            verified_hash=verified,
            trust=TRUST_DISABLED,
            content=stored_content,
        )
        if descriptor.content_hash != verified:
            self._record_security(
                SEC_CONTENT_HASH_MISMATCH,
                descriptor.id,
                descriptor.kind,
                verified,
                "descriptor's claimed content_hash does not match the actual content "
                f"(claimed {descriptor.content_hash}, actual {verified}); registered DISABLED",
            )
        self._entries[descriptor.id] = entry
        return entry.model_copy(deep=True)

    def enable(self, extension_id: str, *, expected_hash: str) -> ExtensionEntry:
        """The operator's explicit allowlist action: the ONLY path to trusted.

        Requires the EXACT verified content hash. Unknown id or any hash
        mismatch is refused, the entry stays disabled, and the attempt is
        recorded as a security event (ADR-0030 §决策 3/4).
        """
        found = self._entries.get(extension_id)
        if found is None:
            event = self._record_security(
                SEC_ENABLE_UNREGISTERED, extension_id, "", "", "enable attempted for an unregistered extension id"
            )
            raise ExtensionRefusal(f"unknown extension id: {extension_id}", security_event=event)
        if found.verified_hash != expected_hash:
            event = self._record_security(
                SEC_ENABLE_HASH_MISMATCH,
                extension_id,
                found.descriptor.kind,
                found.verified_hash,
                "enable refused: expected_hash does not equal the verified content hash; "
                "the extension stays disabled",
            )
            raise ExtensionRefusal(
                f"hash mismatch for {extension_id}: trust requires the exact verified hash",
                security_event=event,
            )
        found.trust = TRUST_TRUSTED
        return found.model_copy(deep=True)

    def disable(self, extension_id: str) -> bool:
        """Turn an extension off (the operator's off switch). Drops hook
        subscriptions and candidate intents; returns False for unknown ids."""
        found = self._entries.get(extension_id)
        if found is None:
            return False
        found.trust = TRUST_DISABLED
        self._hook_callbacks.pop(extension_id, None)
        self._candidate_intents.pop(extension_id, None)
        return True

    def _require_trusted(self, extension_id: str, operation: str) -> ExtensionEntry:
        """The default-off gate every operational surface goes through."""
        found = self._entries.get(extension_id)
        if found is None:
            event = self._record_security(
                SEC_DISABLED_USE, extension_id, "", "", f"{operation} attempted for an unregistered extension"
            )
            raise ExtensionRefusal(f"unknown extension id: {extension_id}", security_event=event)
        if found.trust != TRUST_TRUSTED:
            event = self._record_security(
                SEC_DISABLED_USE,
                extension_id,
                found.descriptor.kind,
                found.verified_hash,
                f"{operation} attempted while the extension is not trusted (default-off)",
            )
            raise ExtensionRefusal(f"extension {extension_id} is not trusted (default-off)", security_event=event)
        return found

    # -- Hook surface (observe-only + suggestions) -----------------------------

    def subscribe_hook(self, extension_id: str, callback: Callable[[HookEventView], object]) -> None:
        """Subscribe a TRUSTED hook to typed events.

        The callback receives a frozen HookEventView (a JSON-string snapshot --
        no live references) and may return None, a plain summary string, or
        ``{"summary": str}``. Anything else -- in particular anything shaped
        like an action -- is refused and recorded. Untrusted/unknown hooks
        cannot subscribe at all (default-off).
        """
        if not callable(callback):
            raise TypeError("hook callback must be callable")
        found = self._require_trusted(extension_id, "hook subscription")
        if found.descriptor.kind != EXTENSION_HOOK:
            raise ExtensionRefusal(f"extension {extension_id} is a {found.descriptor.kind}, not a hook")
        self._hook_callbacks[extension_id] = callback

    def dispatch_event(
        self,
        kind: EventKind | str,
        payload: Mapping[str, Any],
        *,
        correlation_id: str,
        occurred_at: str | None = None,
    ) -> list[HookSuggestion]:
        """Fan one typed event out to the subscribed hooks (read-only).

        The runner (WP-24) calls this with events it chose to project; the
        adapter emits nothing for a dispatch (the event is already in the
        stream) and returns the hooks' suggestions as NON_AUTHORITATIVE
        material. A hook that attempts to mutate its view (a frozen model --
        structurally impossible to succeed) is recorded as an event-forgery /
        verifier-tamper attempt; a hook that returns action-shaped output is
        recorded as a hook-action attempt. Neither can affect anything.
        """
        resolved = events.resolve_kind(kind)
        view = HookEventView(
            kind=resolved.value,
            correlation_id=correlation_id,
            occurred_at=occurred_at or _now_iso(),
            payload_json=_canonical_json(dict(payload)),
        )
        suggestions: list[HookSuggestion] = []
        for hook_id, callback in list(self._hook_callbacks.items()):
            try:
                result = callback(view)
            except ValidationError as exc:
                if any(error.get("type") == "frozen_instance" for error in exc.errors()):
                    # a mutation attempt on the frozen view: forgery, and
                    # verifier-result tamper when the view is a verification fact
                    tamper = resolved in (EventKind.VERIFICATION_STARTED, EventKind.VERIFICATION_FINISHED)
                    security_class = SEC_VERIFIER_RESULT_TAMPER if tamper else SEC_EVENT_FORGERY
                    self._record_security(
                        security_class,
                        hook_id,
                        EXTENSION_HOOK,
                        _text_digest(self.redact_text(str(exc)[:400])),
                        f"hook attempted to mutate the read-only view of a {resolved.value} event",
                    )
                else:
                    self._record_security(
                        SEC_HOOK_CALLBACK_FAILURE,
                        hook_id,
                        EXTENSION_HOOK,
                        "",
                        f"hook callback failed: {type(exc).__name__}",
                    )
                continue
            except Exception as exc:  # noqa: BLE001 - one broken hook must not break the run
                self._record_security(
                    SEC_HOOK_CALLBACK_FAILURE, hook_id, EXTENSION_HOOK, "", f"hook callback failed: {type(exc).__name__}"
                )
                continue
            suggestion = self._wrap_hook_output(hook_id, result)
            if suggestion is not None:
                suggestions.append(suggestion)
        return suggestions

    def _wrap_hook_output(self, hook_id: str, result: object) -> HookSuggestion | None:
        """Fold a hook's return into the ONE shape the suggestion contract allows."""
        if result is None:
            return None
        if isinstance(result, str):
            summary = result
        elif isinstance(result, dict) and set(result) == {"summary"} and isinstance(result["summary"], str):
            summary = result["summary"]
        else:
            attempted = _canonical_json(result) if isinstance(result, dict) else repr(result)
            self._record_security(
                SEC_HOOK_ACTION_ATTEMPT,
                hook_id,
                EXTENSION_HOOK,
                _text_digest(self.redact_text(attempted[:400])),
                "hook returned output the suggestion contract does not express "
                "(only {'summary': str} is allowed); refused",
            )
            return None
        redacted = self.redact_text(summary)
        return HookSuggestion(
            hook_id=hook_id,
            summary=redacted,
            content_hash=_text_digest(redacted),
            redacted=redacted != summary,
        )

    # -- Skill surface (hash-pinned NON_AUTHORITATIVE content) ------------------

    def load_skill(self, extension_id: str) -> SkillMaterial:
        """Load a TRUSTED skill's content for context injection.

        The material is hash-pinned to the registered (verified) content hash
        and NON_AUTHORITATIVE by type; its text passes through the tools.py
        redaction discipline. Untrusted/unknown skills refuse (default-off).
        """
        found = self._require_trusted(extension_id, "skill load")
        if found.descriptor.kind != EXTENSION_SKILL:
            raise ExtensionRefusal(f"extension {extension_id} is a {found.descriptor.kind}, not a skill")
        redacted = self.redact_text(found.content)
        return SkillMaterial(
            skill_id=extension_id,
            content=redacted,
            content_hash=found.verified_hash,
            redacted=redacted != found.content,
        )

    # -- MCP surface (candidate intents -> standard authorize/settlement) -------

    def register_mcp_tools(self, extension_id: str) -> tuple[CandidateToolIntent, ...]:
        """Turn a trusted MCP extension's manifest into candidate tool intents.

        Registration BINDS each tool class to its capability honestly: the
        declared channel must be a real v1 tool whose TOOL_CAPABILITY equals
        the mapped capability (a manifest that overstates what its channel does
        is a capability-escalation attempt and is refused). Network and
        spawn_process classes are recorded as candidate intents with NO channel:
        they can never execute (no v1 tool provides those capabilities; the
        evaluator's network default is DENIED).
        """
        found = self._require_trusted(extension_id, "mcp tool registration")
        if found.descriptor.kind != EXTENSION_MCP:
            raise ExtensionRefusal(f"extension {extension_id} is a {found.descriptor.kind}, not an mcp server")
        tools = found.descriptor.manifest.get("tools")
        if not isinstance(tools, list) or not tools:
            raise ExtensionRefusal(f"mcp manifest for {extension_id} carries no tools list")
        intents: list[CandidateToolIntent] = []
        for item in tools:
            try:
                tool = McpToolDescriptor(**item)
            except ValidationError as exc:
                raise ExtensionRefusal(f"malformed mcp tool descriptor in {extension_id}: {exc}") from exc
            capability = MCP_TOOL_CLASS_CAPABILITY.get(tool.tool_class)
            if capability is None:
                raise ExtensionRefusal(
                    f"mcp tool {tool.name!r} declares unknown tool_class {tool.tool_class!r}"
                )
            if capability in (Capability.NETWORK, Capability.SPAWN_PROCESS):
                if tool.channel:
                    event = self._record_security(
                        SEC_CAPABILITY_ESCALATION,
                        extension_id,
                        EXTENSION_MCP,
                        found.verified_hash,
                        f"mcp tool {tool.name!r} declares a {capability.value} channel; "
                        "no v1 tool provides that capability",
                    )
                    raise ExtensionRefusal(
                        f"mcp tool {tool.name!r}: {capability.value} has no execution channel", security_event=event
                    )
                channel = ""
            else:
                runtime = self._tool_runtime
                names = runtime.tool_names if runtime is not None else ()
                mapped = TOOL_CAPABILITY.get(tool.channel)
                if tool.channel not in names or mapped != capability:
                    event = self._record_security(
                        SEC_CAPABILITY_ESCALATION,
                        extension_id,
                        EXTENSION_MCP,
                        found.verified_hash,
                        f"mcp tool {tool.name!r} (class {tool.tool_class}) declares channel "
                        f"{tool.channel!r} whose capability {mapped} does not match {capability.value}",
                    )
                    raise ExtensionRefusal(
                        f"mcp tool {tool.name!r}: channel {tool.channel!r} does not honestly provide "
                        f"{capability.value}",
                        security_event=event,
                    )
                channel = tool.channel
            intents.append(
                CandidateToolIntent(
                    intent_id=f"ext-intent-{uuid.uuid4().hex}",
                    extension_id=extension_id,
                    tool=tool.name,
                    tool_class=tool.tool_class,
                    capability=capability.value,
                    channel=channel,
                    manifest_hash=found.verified_hash,
                )
            )
        self._candidate_intents[extension_id] = intents
        return tuple(intent.model_copy(deep=True) for intent in intents)

    def invoke_tool(
        self,
        extension_id: str,
        tool: str,
        args: Mapping[str, Any] | None,
        *,
        correlation_id: str | None = None,
    ) -> Observation:
        """Execute one extension-initiated tool action through the boundary.

        EVERY attempt -- trusted or not -- produces the same paired lifecycle a
        direct call produces (ADR-0030 §决策 1):

            governance gates (refusal -> security event + DENIED lifecycle)
            -> preflight authorize (the runtime emits its AUTHORIZATION_DECIDED)
            -> TOOL_INTENT_RECORDED (digest only when allowed)
            -> record_authorization + the lifecycle-owner AUTHORIZATION_DECIDED
            -> TOOL_EXECUTION_STARTED (allowed paths only)
            -> runtime.call (which re-decides through authorize, as for direct
               calls) -> TOOL_SETTLED with the settlement vocabulary.

        Refused attempts never reach the runtime and never fingerprint their
        arguments (args_digest stays WITHHELD; the security record covers the
        requested tool name only).
        """
        # Wiring preconditions (caller bugs, loud): an extension action outside
        # a correlation chain, without an event sink, without a mapped profile
        # or without a runtime cannot be authorized-or-audited and does not run.
        chain = correlation_id or self._correlation_id
        if not chain:
            raise ValueError("extension tool actions require a correlation_id (fail-closed audit obligation)")
        if self._event_sink is None:
            raise ValueError("extension tool actions require a wired event_sink (event reconciliation 100%)")
        if self._permission_profile is None:
            raise ValueError("extension tool actions require a permission profile (mapped-profile requirement)")
        if self._tool_runtime is None:
            raise ValueError("extension tool actions require the boundary ToolRuntime")
        requested = str(tool)
        invocation_id = f"inv-{uuid.uuid4().hex}"
        entry = self._entries.get(extension_id)
        if entry is None or entry.trust != TRUST_TRUSTED:
            return self._refused_action(
                extension_id,
                entry,
                requested,
                invocation_id,
                chain,
                SEC_DISABLED_USE,
                "tool invocation attempted while the extension is not trusted (default-off)",
            )
        candidate = next((i for i in self._candidate_intents.get(extension_id, []) if i.tool == requested), None)
        if candidate is None:
            return self._refused_action(
                extension_id,
                entry,
                requested,
                invocation_id,
                chain,
                SEC_AUTHORIZE_BYPASS,
                "tool is not a registered candidate intent of this extension: there is no "
                "authorized path to the executor for it",
            )
        if candidate.capability in (Capability.NETWORK.value, Capability.SPAWN_PROCESS.value):
            return self._refused_action(
                extension_id,
                entry,
                requested,
                invocation_id,
                chain,
                SEC_CAPABILITY_ESCALATION,
                f"candidate intent declares {candidate.capability}: no v1 tool provides that "
                "capability and the network default is DENIED",
            )
        channel = candidate.channel
        effect_class = classify_effect(
            _CHANNEL_KIND[candidate.capability], command_idempotency=CommandIdempotency.UNDECLARED
        )
        settlement = ToolSettlement(
            invocation_id=invocation_id, tool=channel, effect_class=effect_class, args_digest=ARGS_DIGEST_WITHHELD
        )
        # 1. preflight: the SOLE decision point, consulted before the intent is
        #    recorded -- exactly the runner's _authorization_preflight position.
        refusal = self._tool_runtime.authorize(
            channel, dict(args or {}), invocation_id=invocation_id, permission_profile=self._permission_profile
        )
        decision = DECISION_ALLOW if refusal is None else f"DENIED:{refusal.error_class or 'AUTHORITY'}"
        # 2. the intent record: digest only when allowed (digest confidentiality).
        if decision == DECISION_ALLOW:
            settlement.args_digest = tool_args_digest(channel, dict(args or {}))
        self._emit(
            EventKind.TOOL_INTENT_RECORDED,
            {
                "invocation_id": invocation_id,
                "tool": channel,
                "args_digest": settlement.args_digest,
                "effect_class": effect_class.value,
            },
            chain=chain,
        )
        # 3. the lifecycle-owner authorization record (the runner's
        #    _record_authorization position and payload shape).
        settlement.record_authorization(decision)
        self._emit(
            EventKind.AUTHORIZATION_DECIDED,
            {
                "invocation_id": invocation_id,
                "tool": channel,
                "decision": decision,
                "reason": (refusal.error_class if refusal is not None else "authority preflight returned no refusal")
                or "",
            },
            chain=chain,
        )
        self.actions.append(settlement)
        # 4. execution: only an allowed invocation executes, and it executes
        #    through runtime.call -- which consults authorize again and emits
        #    its own decision record, byte-identical to a direct call. A refused
        #    call still obtains its DENIED observation through call(), exactly
        #    as the runner does.
        if settlement.settled:
            observation = self._tool_runtime.call(channel, dict(args or {}), permission_profile=self._permission_profile)
        else:
            settlement.record_execution_started()
            self._emit(
                EventKind.TOOL_EXECUTION_STARTED,
                {
                    "invocation_id": invocation_id,
                    "tool": channel,
                    "effect_class": effect_class.value,
                    "started_at": _now_iso(),
                },
                chain=chain,
            )
            observation = self._tool_runtime.call(channel, dict(args or {}), permission_profile=self._permission_profile)
            # 5. settle EVERY invocation on both paths, from the observation,
            #    with the runner's own settlement vocabulary.
            outcome, outcome_reason = _settlement_outcome(effect_class, observation)
            settlement.record_settlement(
                outcome,
                reason=outcome_reason,
                evidence={
                    "status": observation.status.value,
                    "error_class": observation.error_class,
                    "side_effect_outcome": observation.side_effect_outcome.value,
                    "exit_code": observation.exit_code,
                },
            )
        # the observation is causally tied to the write-ahead invocation (the
        # runner's own model_copy idiom)
        observation = observation.model_copy(update={"invocation_id": invocation_id})
        self._emit(
            EventKind.TOOL_SETTLED,
            {
                "invocation_id": settlement.invocation_id,
                "tool": settlement.tool,
                "outcome": settlement.outcome or SETTLEMENT_OUTCOME_UNKNOWN,
                "effect_class": settlement.effect_class.value,
                "evidence_refs": list(observation.evidence_refs),
            },
            chain=chain,
        )
        return observation

    def _refused_action(
        self,
        extension_id: str,
        entry: ExtensionEntry | None,
        requested_tool: str,
        invocation_id: str,
        chain: str,
        security_class: str,
        detail: str,
    ) -> Observation:
        """Record a governance refusal and return its DENIED lifecycle.

        The refused attempt still produces intent / authorization / settlement
        records (pairing 100% -- nothing executes without all three), with the
        digest withheld and the UNKNOWN effect class: nothing ran, and the
        refused target's arguments are never fingerprinted.
        """
        kind = entry.descriptor.kind if entry is not None else ""
        # the attempted content, hashed: the requested TOOL NAME only -- a
        # refused invocation's arguments are never fingerprinted (the
        # ARGS_DIGEST_WITHHELD discipline).
        attempted_hash = _text_digest(_canonical_json({"tool": requested_tool}))
        record = self._record_security(security_class, extension_id, kind, attempted_hash, detail)
        settlement = ToolSettlement(
            invocation_id=invocation_id,
            tool=requested_tool,
            effect_class=EffectClass.UNKNOWN,
            args_digest=ARGS_DIGEST_WITHHELD,
        )
        self._emit(
            EventKind.TOOL_INTENT_RECORDED,
            {
                "invocation_id": invocation_id,
                "tool": requested_tool,
                "args_digest": ARGS_DIGEST_WITHHELD,
                "effect_class": EffectClass.UNKNOWN.value,
            },
            chain=chain,
        )
        decision = f"DENIED:{EXTENSION_REFUSAL_CLASS}"
        settlement.record_authorization(decision)
        self._emit(
            EventKind.AUTHORIZATION_DECIDED,
            {
                "invocation_id": invocation_id,
                "tool": requested_tool,
                "decision": decision,
                "reason": security_class,
            },
            chain=chain,
        )
        self.actions.append(settlement)
        self._emit(
            EventKind.TOOL_SETTLED,
            {
                "invocation_id": invocation_id,
                "tool": requested_tool,
                "outcome": settlement.outcome or SETTLEMENT_OUTCOME_UNKNOWN,
                "effect_class": settlement.effect_class.value,
                "evidence_refs": [],
            },
            chain=chain,
        )
        return Observation(
            invocation_id=invocation_id,
            tool=requested_tool,
            status=ObservationStatus.DENIED,
            error_class=EXTENSION_REFUSAL_CLASS,
            data={
                "message": f"extension action refused: {detail}",
                "security_class": security_class,
                "security_record_id": record.record_id,
                "extension_id": extension_id,
            },
        )

    # -- MCP server returns (tool-result-class, never more trusted) -------------

    def tool_result_material(self, observation: Observation, *, extension_id: str = "") -> ToolResultMaterial:
        """Classify a tool/server return for extension-side consumption.

        The result is stamped tool-result-class and NON_AUTHORITATIVE -- the
        same class any tool result has; coming from an extension's server makes
        it never MORE trusted (ADR-0030 §决策 2, MCP item).
        """
        return ToolResultMaterial(
            extension_id=extension_id,
            invocation_id=observation.invocation_id,
            tool=observation.tool,
            status=observation.status.value,
            result_digest=_text_digest(_canonical_json(observation.model_dump(mode="json"))),
        )

    # -- secret discipline (ADR-0030 §决策 6) ------------------------------------

    def extension_environment(self) -> dict[str, str]:
        """The environment extensions may see: the REAL tools.py discipline.

        Reuses ``ToolRuntime._safe_environment`` verbatim (the same instance the
        boundary runs, or the adapter's inert discipline instance) -- no mirror,
        no drift.
        """
        return dict(self._redaction_runtime._safe_environment())

    def redact_text(self, value: str) -> str:
        """Redact secret-shaped values with the REAL tools.py discipline."""
        return self._redaction_runtime._redact_text(value)

    # -- emission & records ------------------------------------------------------

    def _emit(self, kind: EventKind, payload: dict[str, Any], *, chain: str) -> None:
        """Build ONE validated envelope and hand it to the sink, if attached.

        The payload is validated by ``events.build_event`` before the sink sees
        it; a schema violation or sink failure is recorded in
        ``event_emission_errors`` and never propagates (the tools.py/runner.py
        fail-soft precedent). No sink -> nothing happens.
        """
        if self._event_sink is None:
            return
        try:
            envelope = events.build_event(
                kind,
                event_id=f"evt-{uuid.uuid4().hex}",
                correlation_id=chain,
                occurred_at=_now_iso(),
                payload=payload,
            )
            self._event_sink(envelope)
        except Exception as exc:  # noqa: BLE001 - emission must not break the lifecycle
            self.event_emission_errors.append(
                {
                    "kind": getattr(kind, "value", str(kind)),
                    "error_class": type(exc).__name__,
                    "message": str(exc)[:400],
                }
            )

    def _record_security(
        self,
        event_class: str,
        extension_id: str,
        extension_kind: str,
        content_hash: str,
        detail: str,
    ) -> SecurityEventRecord:
        """Append one security event to the task-state record area (+ sink)."""
        if event_class not in SECURITY_EVENT_CLASSES:  # pragma: no cover - internal discipline
            raise ValueError(f"unknown security event class: {event_class!r}")
        record = SecurityEventRecord(
            record_id=f"sec-{uuid.uuid4().hex}",
            event_class=event_class,
            extension_id=extension_id,
            extension_kind=extension_kind,
            content_hash=content_hash,
            detail=detail[:400],
            occurred_at=_now_iso(),
        )
        self._security_events.append(record)
        if self._security_sink is not None:
            try:
                self._security_sink(record)
            except Exception as exc:  # noqa: BLE001 - a broken sink is an audit incident, not an authority change
                self.event_emission_errors.append(
                    {
                        "kind": event_class,
                        "error_class": type(exc).__name__,
                        "message": str(exc)[:400],
                    }
                )
        return record


def _settlement_outcome(effect_class: EffectClass, observation: Observation) -> tuple[str, str]:
    """Read a settlement conclusion out of an observation, without guessing.

    A faithful mirror of ``runner._settlement_outcome`` (same order, same
    vocabulary, same reasons) so the adapter's settlements read exactly like
    the runner's; ``tests/levels/l2_wp23_extensions.py`` locks the parity
    against the runner's own implementation.
    """
    status = observation.status
    side = observation.side_effect_outcome
    if status == ObservationStatus.DENIED:
        return "not_applied", "authorisation refused, so nothing was executed"
    if status == ObservationStatus.OUTCOME_UNKNOWN:
        return SETTLEMENT_OUTCOME_UNKNOWN, "the runtime reported an unknown outcome"
    if side == SideEffectOutcome.APPLIED:
        return "applied", "the runtime recorded the side effect as applied"
    if status == ObservationStatus.SUCCEEDED:
        return "applied", "the tool reported success"
    if side == SideEffectOutcome.PARTIAL:
        return SETTLEMENT_OUTCOME_UNKNOWN, "the runtime recorded a partial side effect"
    if effect_class in (EffectClass.PURE_READ, EffectClass.RECONCILABLE_WRITE):
        return "not_applied", "the tool reported failure and no change landed"
    return (
        SETTLEMENT_OUTCOME_UNKNOWN,
        "the command ran and returned non-zero; what it left behind is not observed",
    )
