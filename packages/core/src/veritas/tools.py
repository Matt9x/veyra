from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from . import (
    events,
    process_tree,
    run_code_sdk,  # the child-side bootstrap source (F6 increment 2)
)
from .contracts import Observation, ObservationStatus, SideEffectOutcome, StrictModel
from .events import EventKind
from .jobs import JobRegistry, JobsRefused
from .net import NetLimits, NetworkRefused
from .net import fetch as net_fetch
from .permission_profile import (
    AuthorizationDecision,
    AuthorizationOutcome,
    Capability,
    PermissionProfileV2,
    evaluate,
)
from .settlement import file_locator
from .subprocess_cancellable import run_bounded_cancellable
from .subprocess_util import run_bounded


@dataclass(frozen=True)
class ToolDefinition:
    """One trusted tool's declared identity. The SOURCE for authority and recovery.

    `effect_class` and `command_idempotency` are declared HERE, by the trusted
    installation, and are the single source the Dispatcher, the settlement layer
    and recovery read. Before UPG0 the classification was re-derived at each call
    site from a hardcoded literal list, which is how `run_code`, `job_*`,
    `web_*`, `delete_path` and `move_path` all ended up graded `read` ->
    `PURE_READ` -> `retry_safe`, i.e. a destructive effect handed the one policy
    that permits automatic replay.

    `command_idempotency` is meaningful only for `command`-class tools. It is
    UNDECLARED by default because guessing that a command is safe to repeat is the
    defect, not the fix: UNDECLARED resolves to UNKNOWN and escalates to a human.
    A tool declares IDEMPOTENT only when repeating it is genuinely free of effect.
    """

    name: str
    effect_class: str
    version: str = "v0.1"
    #: Only consulted for command-class tools; `None` means "not a command, or not declared".
    command_idempotency: str | None = None


# =============================================================================
# WP-15: ToolBoundary v2 wiring (ADR-0025 Permission Profile v2)
#
# Governance (ADR-0025, ACCEPTED):
#
#   * §决策 3 — `ToolRuntime.authorize` remains the SOLE decision point. The
#     profile is an INPUT to authorize, never a second authorization path.
#     Everything below (evaluation, approval bindings, receipts, events) lives
#     inside the authorize decision point; there is no code path outside it
#     that can make an execution executable (the receipt guard makes that
#     structural, not just conventional, when a profile is active).
#   * §决策 4 — model-supplied risk data never reaches a decision: the wiring
#     has no model_risk parameter at all, and `evaluate` provably ignores it.
#   * §决策 5 — approval binding topology: task/spec/workspace/policy/tool/
#     args_digest (+ profile binding_hash + expiry); any change invalidates;
#     `revalidate` fails closed.
#   * §决策 6 — v1 booleans (`allow_writes` / `allow_commands`) keep their
#     frozen semantics; the profile is a parallel new input that can only
#     TIGHTEN, never loosen, a legacy outcome (one-way tightening).
#
# What is deliberately NOT here: execution / settlement events. Those stay
# runner-owned (WP-16). tools.py emits only authorization-side events:
# AUTHORIZATION_DECIDED, APPROVAL_REQUESTED, APPROVAL_RESOLVED.
# =============================================================================

# args digest: the runner's exact idiom (`runner._args_digest`), so a digest
# computed here equals the one the runner records for the same invocation.
# Domain-separated (`veritas.tool-args.v1`) per runner.py's PC-03 discipline.
_ARGS_DIGEST_DOMAIN = b"veritas.tool-args.v1\x00"
# A refusal's audit record carries NO args digest: a deterministic digest is an
# equality oracle, and for an invocation the boundary refuses it must never
# become the first fingerprint of the refused target (runner.py's declared
# ARGS_DIGEST_CONFIDENTIALITY discipline, mirrored here).
ARGS_DIGEST_WITHHELD = ""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def tool_args_digest(tool: str, args: dict[str, Any] | None) -> str:
    """Canonical digest of one tool invocation's arguments.

    Mirrors `runner._args_digest` byte-for-byte (same domain separator, same
    canonical JSON), so the approval binding anchored on this digest is the
    SAME equality oracle the runner records for the invocation.
    """
    return hashlib.sha256(
        _ARGS_DIGEST_DOMAIN + f"{tool}\x00{_canonical_json(args or {})}".encode("utf-8")
    ).hexdigest()


# Decision vocabulary for AUTHORIZATION_DECIDED records: the runner's own
# settlement vocabulary ("ALLOW", or "DENIED:<error_class>"), so WP-16 can
# pipe these records into the same audit without re-deriving anything.
DECISION_ALLOW = "ALLOW"
SOURCE_LEGACY = "legacy"
SOURCE_PROFILE_V2 = "profile_v2"

# Error class for a profile PROMPT that no valid approval binding satisfies:
# the invocation is denied, but the denial names what would resolve it.
ERROR_CLASS_APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
# Error class for a handler reached without an authorization receipt (v2
# guard): an authority refusal, not an execution failure.
ERROR_CLASS_AUTHORITY_REQUIRED = "AUTHORITY_REQUIRED"

DEFAULT_APPROVAL_TTL_S = 300

# Strictness ranking used to combine multiple profile inputs (and mirroring the
# evaluator's own strictest-match rule): lower wins. DENIED is the evaluator's
# fail-closed network default; FORBIDDEN is an explicit rule.
_OUTCOME_RANK = {
    AuthorizationOutcome.FORBIDDEN: 0,
    AuthorizationOutcome.DENIED: 1,
    AuthorizationOutcome.PROMPT: 2,
    AuthorizationOutcome.ALLOW: 3,
}

class ToolPolicy:
    """ADR-0047: one tool's DECLARED execution policy.

    This is a FACT DECLARATION, not an authorization. ``ToolRuntime.authorize``
    remains the sole decision point (ADR-0025 §决策 3); nothing here may be read
    in order to bypass it. ``needs_approval = False`` therefore never means
    "permitted" -- only that this tool needs no extra human-review step beyond
    whatever ``authorize`` already decides.

    Field semantics, mirroring the convergent choice of the reference harnesses
    (DSH ``defineTool`` carries timeoutMs/parallel-safe; ZCode descriptors carry
    needsApproval/riskLevel/timeoutMs/maxOutputBytes/concurrentSafe):

        capability        the technical boundary (ADR-0025 §决策 1)
        timeout_s         cooperative ceiling for ONE invocation
        max_output_bytes  ceiling for ONE invocation's output
        concurrent_safe   may this call overlap another?
        needs_approval    should this be put to a human first?
        risk_level        low/medium/high, for presentation and audit
    """

    __slots__ = ("capability", "timeout_s", "max_output_bytes", "concurrent_safe", "needs_approval", "risk_level")

    def __init__(
        self,
        capability: Capability,
        *,
        timeout_s: int,
        max_output_bytes: int,
        concurrent_safe: bool,
        needs_approval: bool,
        risk_level: str,
    ) -> None:
        self.capability = capability
        self.timeout_s = timeout_s
        self.max_output_bytes = max_output_bytes
        self.concurrent_safe = concurrent_safe
        self.needs_approval = needs_approval
        self.risk_level = risk_level


# ADR-0047: THE single policy table. Every per-tool execution fact lives here;
# `TOOL_CAPABILITY` below is DERIVED from it, so a tool cannot gain a capability
# without a policy row, and a policy row cannot drift from the handler table.
#
# Two honesty notes, both required by ADR-0047 §代价与边界:
#   * `timeout_s` / `max_output_bytes` are DECLARED here but NOT yet enforced on
#     the execution path -- enforcement is G3's job (cooperative cancellation),
#     which needs its own ADR. Declaring is not enforcing.
#   * `needs_approval` is INERT today: the product has no interactive approval
#     loop yet (that is the H2 gap). The column exists so H2 can wire it without
#     re-declaring facts, but reading it changes no behaviour right now.
TOOL_POLICY: dict[str, ToolPolicy] = {
    "list_files": ToolPolicy(
        Capability.READ,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "read_file": ToolPolicy(
        Capability.READ,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "search": ToolPolicy(
        Capability.READ,
        timeout_s=60,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "list_tree": ToolPolicy(
        Capability.READ,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "git_status": ToolPolicy(
        Capability.READ,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "git_diff": ToolPolicy(
        Capability.READ,
        timeout_s=60,
        max_output_bytes=2_097_152,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "apply_patch": ToolPolicy(
        Capability.WRITE,
        timeout_s=60,
        max_output_bytes=65_536,
        # ADR-0024 §4: writes are never parallel.
        concurrent_safe=False,
        needs_approval=True,
        risk_level="high",
    ),
    # PHASE A: removal and relocation. `delete_path` is additionally refused for
    # a directory unless the caller says `recursive`, so the destructive case
    # cannot be reached by accident.
    "delete_path": ToolPolicy(
        Capability.WRITE,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="high",
    ),
    "move_path": ToolPolicy(
        Capability.WRITE,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="medium",
    ),
    "run_command": ToolPolicy(
        Capability.COMMAND,
        timeout_s=300,
        max_output_bytes=262_144,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="high",
    ),
    # F6 (ADR-0059): model-written Python, executed in an isolated subprocess with
    # NO workspace context and NO tool callbacks (increment 1: a computation
    # channel, not yet DSH's full tool-SDK orchestration). Same authority class
    # as run_command: COMMAND capability, the same authorize decision point.
    "run_code": ToolPolicy(
        Capability.COMMAND,
        timeout_s=120,
        max_output_bytes=262_144,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="high",
    ),
    "run_tests": ToolPolicy(
        Capability.COMMAND,
        timeout_s=300,
        max_output_bytes=262_144,
        concurrent_safe=False,
        needs_approval=False,
        risk_level="medium",
    ),
    # ADR-0048: the read-only delegation that subagent.py ALREADY implements,
    # finally reachable by the model. Capability is READ because the delegated
    # profile is FORCED pure-read (ADR-0029 §决策 2) -- the API accepts no
    # profile or capability argument at all. Needs approval because it mints a
    # child agent, and it is not concurrent-safe: delegation opens a run segment.
    "delegate_subagent": ToolPolicy(
        Capability.READ,
        timeout_s=300,
        max_output_bytes=65_536,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="medium",
    ),
    # ADR-0049: outbound network. NETWORK is the first capability whose legacy
    # gate did not exist, so the gate was added with these tools rather than
    # after them. Default is refusal in BOTH modes: no NETWORK rule under a v2
    # profile (REASON_NETWORK_DEFAULT_DENIED) and allow_network=False in legacy.
    "web_fetch": ToolPolicy(
        Capability.NETWORK,
        timeout_s=30,
        max_output_bytes=262_144,
        concurrent_safe=True,
        needs_approval=True,
        risk_level="medium",
    ),
    "web_search": ToolPolicy(
        Capability.NETWORK,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=True,
        risk_level="medium",
    ),
    # ADR-0050: background jobs. COMMAND capability, so all four ride the SAME
    # authorize decision point as `run_command` -- job_kill included, because
    # killing a process is a command-class act, not a separate authority.
    "job_start": ToolPolicy(
        Capability.COMMAND,
        timeout_s=60,
        max_output_bytes=65_536,
        concurrent_safe=False,
        needs_approval=True,
        risk_level="high",
    ),
    "job_list": ToolPolicy(
        Capability.COMMAND,
        timeout_s=10,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "job_output": ToolPolicy(
        Capability.COMMAND,
        timeout_s=10,
        max_output_bytes=262_144,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
    "job_kill": ToolPolicy(
        Capability.COMMAND,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=False,
        needs_approval=False,
        risk_level="medium",
    ),
    # ADR-0051: load a TRUSTED skill's content as NON_AUTHORITATIVE material.
    # READ capability: it reads registry content and injects nothing authoritative.
    # Discovery registers skills DISABLED; only an operator `enable` makes one
    # loadable, so this tool can never be the thing that grants trust.
    "skill": ToolPolicy(
        Capability.READ,
        timeout_s=30,
        max_output_bytes=65_536,
        concurrent_safe=True,
        needs_approval=False,
        risk_level="low",
    ),
}


# Tool -> profile capability (ADR-0025 §决策 1), mapped HONESTLY: what each v1
# tool technically does. No v1 tool performs bare network access or process
# spawning as its declared effect, so nothing maps to NETWORK or SPAWN_PROCESS;
# a profile that wants to govern network access does it through command rules
# plus the evaluator's fail-closed NETWORK default (DENIED with no rule).
#
# ADR-0047: DERIVED from TOOL_POLICY, not written by hand. The values are
# identical to the pre-ADR-0047 literal table (asserted by test, so a refactor
# cannot quietly move a tool's capability); what changed is that there is now
# exactly ONE place to edit, and a tool without a policy row has no capability.
TOOL_CAPABILITY: dict[str, Capability] = {
    name: policy.capability for name, policy in TOOL_POLICY.items()
}


class ApprovalBinding(StrictModel):
    """One recorded approval, bound to the full topology (ADR-0012; ADR-0025 §决策 5).

    task / spec_digest / workspace / policy / tool / args_digest are the frozen
    binding topology; `binding_hash` pins the profile the approval was granted
    under (any profile change -> different hash -> this approval is dead);
    `expiry` is the validity deadline. Revalidation fails closed on ANY of:
    a different args digest, a different profile binding_hash, an expired
    binding, or a supplied context field that no longer matches.

    PW-1.7 option B (EXACT_APPROVAL_CONT): ``allowed_repeats`` bounds how many
    times this binding may satisfy the authorize() PROMPT branch. The default
    (1) keeps the frozen semantics -- a binding satisfies repeatedly until it
    expires; only an explicit N>1 makes the Nth satisfying pass consume it.
    """

    approval_id: str
    tool: str
    args_digest: str
    binding_hash: str
    task: str | None = None
    spec_digest: str | None = None
    workspace: str | None = None
    policy: str | None = None
    created_at: float
    expiry: float
    allowed_repeats: int = 1

    def is_expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expiry


class ToolEventRecord(StrictModel):
    """What the ToolRuntime event sink receives: one structured audit record.

    `payload` is validated against the veritas.events v1 schema for `kind`
    (validated BEFORE emission, so the sink never sees a payload the durable
    protocol would reject). The remaining fields are the audit context the v1
    payload models cannot honestly carry:

        source          "legacy" (a legacy authority gate was decisive) or
                        "profile_v2" (the profile evaluation was decisive, or
                        legacy passed and the profile was consulted)
        args_digest     canonical digest of the args; WITHHELD ("") on DENIED
                        decisions (never the first fingerprint of a refused
                        target), present on ALLOW and on APPROVAL_REQUESTED
                        (the operator approves exactly this digest)
        binding_hash    the active profile's binding_hash in v2 mode
        matched_rule_id / evaluator_outcome / evaluator_reason
                        present only when the profile was actually consulted
        approval_id / approval_required
                        approval-flow linkage
    """

    kind: EventKind
    payload: dict[str, Any]
    source: str
    args_digest: str = ARGS_DIGEST_WITHHELD
    binding_hash: str | None = None
    matched_rule_id: str | None = None
    evaluator_outcome: str | None = None
    evaluator_reason: str | None = None
    approval_id: str | None = None
    approval_required: bool = False


@dataclass(frozen=True)
class _PendingApproval:
    """Internal: a PROMPT awaiting an operator resolution (approve/deny)."""

    approval_id: str
    invocation_id: str
    tool: str
    args_digest: str
    binding_hash: str
    policy_version: str


@dataclass(frozen=True)
class _Decision:
    """Internal: the full authorize decision, one instance per decision point hit."""

    refusal: Observation | None
    decision: str
    source: str
    args_digest: str
    binding_hash: str | None = None
    matched_rule_id: str | None = None
    evaluator_outcome: str | None = None
    evaluator_reason: str | None = None
    approval_id: str | None = None
    approval_required: bool = False


APPLY_PATCH_OPERATION_CONTRACT = {
    "create": {
        "required": ("op", "path", "content"),
        "optional": ("text", "new_content", "new_lines"),
        "ignored": ("expected_hash", "old_lines", "new_path"),
        "semantics": "path must not exist; parent directories are created; content is written as UTF-8",
        "failures": "existing path or invalid content -> FAILED/PATCH_CONFLICT; storage -> OUTCOME_UNKNOWN/STORAGE_ERROR",
    },
    "update": {
        "required": ("op", "path", "expected_hash", "old_lines", "new_lines"),
        "optional": ("old_string", "new_string"),
        "ignored": ("content", "new_content", "text", "new_path"),
        "semantics": "path must exist; expected_hash must match; old_lines must match exactly once before replacement",
        "failures": "stale hash -> DENIED/STALE_BASELINE; missing path or bad context -> FAILED/PATCH_CONFLICT; storage -> OUTCOME_UNKNOWN/STORAGE_ERROR",
    },
    "delete": {
        "required": ("op", "path", "expected_hash"),
        "optional": (),
        "ignored": ("content", "old_lines", "new_lines", "new_path"),
        "semantics": "path must exist and its expected_hash must match before unlinking",
        "failures": "missing path or stale hash -> FAILED/PATCH_CONFLICT; storage -> OUTCOME_UNKNOWN/STORAGE_ERROR",
    },
    "rename": {
        "required": ("op", "path", "expected_hash", "new_path"),
        "optional": (),
        "ignored": ("content", "old_lines", "new_lines"),
        "semantics": "path must exist, new_path must stay confined and not exist, and the source hash must match",
        "failures": "missing path, stale hash, or existing destination -> FAILED/PATCH_CONFLICT; storage -> OUTCOME_UNKNOWN/STORAGE_ERROR",
    },
}

# Compatibility input spellings already normalized by ToolRuntime. They are
# intentionally not part of the canonical actor vocabulary rendered below.
APPLY_PATCH_OPERATION_ALIASES = {"replace": "update", "edit": "update"}


def render_apply_patch_contract() -> str:
    """Render the actor-facing contract from the runtime-owned operation map."""
    lines = [
        "apply_patch change contract (derived from ToolRuntime):",
        "- Every change requires `op` and `path`; all paths are relative to and confined within the repo root.",
        "- Canonical `op` values: " + ", ".join(f"`{operation}`" for operation in APPLY_PATCH_OPERATION_CONTRACT) + ".",
    ]
    for operation, contract in APPLY_PATCH_OPERATION_CONTRACT.items():
        required = ", ".join(f"`{field}`" for field in contract["required"])
        optional = ", ".join(f"`{field}`" for field in contract["optional"]) or "none"
        ignored = ", ".join(f"`{field}`" for field in contract["ignored"]) or "none"
        lines.append(
            f"- `{operation}`: required {required}; optional {optional}; ignored {ignored}; "
            f"{contract['semantics']}. Failure classes: {contract['failures']}."
        )
    return "\n".join(lines)


def tool_limits(budget) -> dict[str, int]:
    """Project the per-run budget onto the tool output and command ceilings."""
    return {
        "max_output_chars": budget.max_output_chars,
        "max_read_lines": budget.max_read_lines,
        "max_read_bytes": budget.max_read_bytes,
        "max_search_matches": budget.max_search_matches,
        "max_command_output_bytes": budget.max_command_output_bytes,
        "max_diff_output_bytes": budget.max_diff_output_bytes,
        "max_command_timeout_s": budget.max_command_timeout_s,
    }


# Tools whose handlers ignore the caller's arguments entirely: there is no path
# authority to preflight for them. Deriving authority from an ignored argument
# would be NEW policy rather than parity with the legacy behaviour.
_NO_ARGUMENT_AUTHORITY = frozenset({"git_status", "git_diff"})


# WP21: directories the search walker never descends into. Kept as a literal
# here (not imported from repomap) so the search tool has no dependency on the
# context-engine module; the value sets agree on the directories that matter
# and tests pin the overlap.
SEARCH_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".workbuddy", ".venv", "venv", "__pycache__",
    "node_modules", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", ".idea", ".vscode",
})


class ToolRuntime:
    """Small, serial, repo-bounded runtime for the V0.1 tools."""

    _definitions = (
        ToolDefinition("list_files", "read"),
        ToolDefinition("read_file", "read"),
        ToolDefinition("search", "read"),
        ToolDefinition("list_tree", "read"),
        ToolDefinition("apply_patch", "write"),
        ToolDefinition("delete_path", "write"),
        ToolDefinition("move_path", "write"),
        # Command-class tools declare their idempotency here. UNDECLARED (the
        # default) is the honest answer for a command whose repeatability nobody
        # has established: it resolves to UNKNOWN and escalates to a human rather
        # than being retried behind the operator's back.
        ToolDefinition("run_command", "command"),
        ToolDefinition("run_code", "command"),
        ToolDefinition("git_status", "read"),
        ToolDefinition("git_diff", "read"),
        ToolDefinition("run_tests", "command"),
        # ADR-0048: read-only delegation, now model-reachable.
        ToolDefinition("delegate_subagent", "read"),
        # ADR-0049: outbound network, default-denied in both authorization modes.
        # A repeated GET is free of local effect, so it is IDEMPOTENT -- but it is
        # still NETWORK-class, and the network default stays DENY.
        ToolDefinition("web_fetch", "network", command_idempotency="idempotent"),
        ToolDefinition("web_search", "network", command_idempotency="idempotent"),
        # ADR-0050: background jobs, COMMAND-class and bounded by a registry.
        # Starting or killing a job has a durable side effect: NOT idempotent.
        ToolDefinition("job_start", "command", command_idempotency="non_idempotent"),
        ToolDefinition("job_kill", "command", command_idempotency="non_idempotent"),
        # Enumerating jobs and reading their output are observational: repeating
        # them changes nothing. Declaring this is what stops a read-only call from
        # being escalated to a human as an UNKNOWN command.
        ToolDefinition("job_list", "command", command_idempotency="idempotent"),
        ToolDefinition("job_output", "command", command_idempotency="idempotent"),
        # ADR-0051: read a trusted skill's material (NON_AUTHORITATIVE by type).
        ToolDefinition("skill", "read"),
    )
    _aliases = {"list_directory": "list_files", "search_files": "search"}
    MAX_RUN_CODE_TIMEOUT_S = 600  # F6/ADR-0059: the hard ceiling DSH's run_code also caps at

    @classmethod
    def declared_definition(cls, tool: str) -> ToolDefinition | None:
        """The trusted declaration for a tool name, following compatibility aliases."""
        name = cls._aliases.get(str(tool), str(tool))
        for definition in cls._definitions:
            if definition.name == name:
                return definition
        return None

    @classmethod
    def declared_effect_class(cls, tool: str) -> str:
        """THE effect class for a tool, from its trusted declaration.

        One derivation, so the Dispatcher, the settlement layer and recovery cannot
        disagree about whether a call may be replayed. An unknown tool is graded
        `"unknown"` rather than `"read"`: this used to fall through to `read`
        (the one class whose recovery policy is RETRY_SAFE), which meant a tool the
        runtime had never heard of was the tool most likely to be replayed.
        """
        definition = cls.declared_definition(tool)
        if definition is None:
            return "unknown"
        return definition.effect_class

    @classmethod
    def declared_idempotency(cls, tool: str):
        """The declared `CommandIdempotency` for a tool, or UNDECLARED."""
        from .settlement import CommandIdempotency

        definition = cls.declared_definition(tool)
        if definition is None or definition.command_idempotency is None:
            return CommandIdempotency.UNDECLARED
        return CommandIdempotency(definition.command_idempotency)

    def __init__(
        self,
        repo_root: Path,
        *,
        max_output_chars: int = 20_000,
        allow_writes: bool = True,
        allow_commands: bool = False,
        # ADR-0049: outbound network access, closed by default like allow_commands.
        # No tool used Capability.NETWORK before ADR-0049, so the default cannot
        # change any existing tool's behaviour -- it only governs the new ones.
        allow_network: bool = False,
        max_read_lines: int = 400,
        max_read_bytes: int = 65_536,
        max_search_matches: int = 200,
        # WP21: optional cancel check, consulted between scanned files. None
        # means the scan cannot be cancelled (the historical behaviour).
        search_cancel_check: Callable[[], bool] | None = None,
        max_command_output_bytes: int = 262_144,
        max_diff_output_bytes: int = 2_097_152,
        max_command_timeout_s: int = 300,
        permission_profile: PermissionProfileV2 | None = None,
        event_sink: Callable[[ToolEventRecord], None] | None = None,
        # ADR-0048: the bridge to AgentRunner.delegate. Injected rather than
        # imported, because a handler cannot reach the runner (and importing it
        # here would invert the dependency). The bridge -- not the model -- owns
        # the subagent provider and the budget slice.
        #
        # Signature: (brief: dict) -> dict   (the DelegationFact shape)
        # None is the safe default: the tool then exists but every call is
        # refused POLICY_DENIED, so an unconfigured runtime can never mint a
        # child agent with an implicit provider.
        delegation_bridge: Callable[[dict], dict] | None = None,
        # ADR-0051: how a trusted skill's material is fetched. Injected, like the
        # delegation bridge, because the handler cannot reach the extension
        # registry. `extensions.ExtensionRegistry.load_skill` is the intended
        # callable: it refuses untrusted content and returns NON_AUTHORITATIVE
        # material. None -> the tool reports UNAVAILABLE rather than inventing one.
        skill_loader: Callable[[str], Any] | None = None,
        # ADR-0051: the registry discovery registers into and reports trust from.
        # Injected for the same reason: the handler must not import extensions.py.
        # Discovery only ever calls `register` (which stores entries DISABLED);
        # `enable` is an operator action and is not reachable from a tool.
        extension_registry: Any = None,
        # H2 (ADR-0058): the operator's approval policy, decided BEFORE dispatch.
        #   "ask"   (default) -- a PROMPT verdict creates a pending approval and
        #             refuses with APPROVAL_REQUIRED; the operator may approve it.
        #   "never" -- the operator has pre-declared that no asking happens: a
        #             PROMPT verdict is denied outright, with NO pending approval
        #             and no APPROVAL_REQUESTED event. The refusal names what
        #             was refused and that asking is off, never a promise of later.
        approval_policy: str = "ask",
        # G3 increment 2 (ADR-0055): a mid-flight cancellation probe for the
        # COMMAND tools. None (default) keeps run_command/run_code on the frozen
        # run_bounded path; a callable is polled while a child runs and True
        # kills the tree -- the tool then reports OUTCOME_UNKNOWN/CANCELLED,
        # because a killed child may have already landed its effect.
        cancel_predicate: Callable[[], bool] | None = None,
        # PW-1.2 (ARTIFACT_READBACK): asked when a tool's output is CLIPPED,
        # as ``resolver(invocation_id) -> artifact id | None``. A vouched id
        # turns the truncation notice into the paginated-readback protocol
        # (the model can recover the full text through Core's per-page
        # authorization); None, an exception, or an absent resolver keep the
        # frozen "full text unavailable" notice byte for byte. Core itself
        # owns no artifact records -- the layer that constructs this runtime
        # (the Runtime app) injects the resolver; nothing injects one, no
        # pointer is ever promised.
        artifact_pointer_resolver: Callable[[str], str | None] | None = None,
        # PW-4.1 (TOOL_ENFORCE, kill-switch default OFF): when set, the per-tool
        # policy row's timeout_s / max_output_bytes / needs_approval actually
        # decide. The runner resolves the flag and sets it after construction;
        # an unset attribute behaves exactly as before (getattr default False).
        tool_enforce: bool = False,
    ):
        self.repo_root = repo_root.resolve()
        self.max_output_chars = max_output_chars
        self.allow_writes = allow_writes
        self.allow_commands = allow_commands
        self.allow_network = allow_network
        # run-local read-economy receipts: (path, hash, range) -> invocation_id
        self._read_receipts: dict[tuple[str, str, int, int], str] = {}
        self.max_read_lines = max_read_lines
        self.max_read_bytes = max_read_bytes
        self.max_search_matches = max_search_matches
        self._search_cancelled = search_cancel_check
        self.max_command_output_bytes = max_command_output_bytes
        self.max_diff_output_bytes = max_diff_output_bytes
        self.max_command_timeout_s = max_command_timeout_s
        self._artifact_pointer_resolver = artifact_pointer_resolver
        self.tool_enforce = bool(tool_enforce)
        self._handlers: dict[str, Callable[[str, dict[str, Any]], Observation]] = {
            "list_files": self._list_files,
            "read_file": self._read_file,
            "search": self._search,
            "list_tree": self._list_tree,
            "apply_patch": self._apply_patch,
            "delete_path": self._delete_path,
            "move_path": self._move_path,
            "run_command": self._run_command,
            "run_code": self._run_code,
            "git_status": self._git_status,
            "git_diff": self._git_diff,
            "run_tests": self._run_tests,
            "delegate_subagent": self._delegate_subagent,
            "web_fetch": self._web_fetch,
            "web_search": self._web_search,
            "job_start": self._job_start,
            "job_list": self._job_list,
            "job_output": self._job_output,
            "job_kill": self._job_kill,
            "skill": self._skill,
        }
        # --- WP-15 v2 state (ADR-0025). Both default to None: a runtime built
        # without them is a LEGACY runtime, byte-identical to the pre-WP-15 one.
        #
        # permission_profile (runtime-active profile):
        #   * the default profile input for every authorize/call decision;
        #   * ARMS THE RECEIPT GUARD: while active, a private handler executes
        #     only under a receipt issued by the authorize path for that exact
        #     invocation (bypassing authorize/call is refused, fail-closed).
        # event_sink: optional callable receiving ToolEventRecord instances
        #   (durable-protocol hookup; WP-16 connects the runner's sink). None
        #   means no events. Emission failures are recorded in
        #   `event_emission_errors`, never fatal: observability must not be
        #   able to break the decision point (runner's own emission precedent).
        if permission_profile is not None and not isinstance(permission_profile, PermissionProfileV2):
            raise TypeError(
                "permission_profile must be a PermissionProfileV2 (or None for legacy mode); "
                f"got {type(permission_profile).__name__}"
            )
        self._active_profile = permission_profile
        self._event_sink = event_sink
        self._delegation_bridge = delegation_bridge
        self._skill_loader = skill_loader
        self._extension_registry = extension_registry
        self.event_emission_errors: list[dict[str, str]] = []
        # authorization receipts: invocation_id -> tool, issued by call() only
        # after authorize() returned "no refusal", consumed by the handler guard.
        self._receipts: dict[str, str] = {}
        # approval flow: PROMPT -> pending approval -> approve()/deny() -> binding
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._approval_bindings: list[ApprovalBinding] = []
        # PW-1.7 option B: consumed-pass counters for bounded bindings, keyed
        # by approval_id. In-memory on purpose: it dies with the runtime, the
        # same place the bindings themselves live, so a crash always fails in
        # the direction of asking again, never of silently allowing.
        self._binding_consumed: dict[str, int] = {}
        if approval_policy not in ("ask", "never"):
            raise ValueError(f"approval_policy must be 'ask' or 'never', got {approval_policy!r}")
        self.approval_policy = approval_policy
        self.cancel_predicate = cancel_predicate

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(definition.name for definition in self._definitions)

    def authorize(
        self,
        name: str,
        args: dict[str, Any],
        *,
        invocation_id: str | None = None,
        permission_profile: PermissionProfileV2 | None = None,
        resource: str | None = None,
    ) -> Observation | None:
        """Side-effect-free authority preflight -- still the SOLE decision point.

        Contract, frozen:

            Observation
                a ToolRuntime AUTHORITY refusal that legacy semantics would
                reach for THIS exact invocation.
            None
                no ToolRuntime authority refusal is exposed by preflight.

        ``None`` does NOT mean "this invocation is valid", and it does NOT mean
        "this invocation will execute successfully". Argument validation,
        preconditions and ordinary execution failures all still run inside the
        handler and can fail AFTER preflight returns ``None``: an absent file,
        an empty grep, a failing test, a non-zero exit, a patch context
        mismatch, a stale baseline, an existing rename destination.

        This is an AUTHORITY preflight, not a dry-run engine, and not "will this
        tool succeed?".

        Nothing here executes a handler: no workspace mutation, no subprocess.
        In legacy mode there is no counter and no journal. In v2 mode (a
        permission profile in play) authorize additionally emits audit events
        and does approval-bookkeeping -- documented below; those are audit
        side effects of the SAME decision point, and the decision itself never
        moves.

        Scope is exactly the authority ToolRuntime already owns: unknown tool,
        allow_writes, allow_commands, workspace path confinement, and the
        sensitive-target denial the read and patch handlers already applied.
        TaskSpec-level scope (allowed_paths / must_not_modify) is NOT ToolRuntime
        authority and is deliberately not invented here.

        PARITY, not hardening. Preflight must not decide anything legacy
        execution would never have reached, and must not let an authority
        refusal jump ahead of an EARLIER validation failure. ``call()`` consults
        this method before dispatch, so getting that order wrong changes what
        ``call()`` visibly returns. ``_authority_prologue`` reproduces each
        handler's historical ordering for exactly that reason.

        V2 EXTENSION (WP-15, ADR-0025) -- optional keyword-only parameters,
        both defaulting to None so the legacy signature and behavior are
        byte-identical when they are absent:

            permission_profile: PermissionProfileV2 | None = None
                The profile INPUT for this decision (ADR-0025 §决策 3: the
                profile is an input to authorize, never a second path).
                Defaults to the runtime-active profile (constructor param);
                when BOTH are present they combine under the same
                strictest-match rule, so a per-call profile can tighten the
                runtime-active one, never loosen it.
                The relevant capability is derived honestly from the tool via
                TOOL_CAPABILITY (read tools -> READ, apply_patch -> WRITE,
                run_command/run_tests -> COMMAND), then evaluated with the
                pure evaluator and COMBINED with the legacy gates under strict
                ONE-WAY TIGHTENING: every legacy refusal stays exactly as it
                was; a profile FORBIDDEN/DENIED adds a POLICY_DENIED refusal;
                a profile PROMPT proceeds ONLY with a valid, revalidated
                approval binding and is otherwise denied with the
                APPROVAL_REQUIRED error class; a profile ALLOW can never
                upgrade a legacy refusal (it is evaluated only AFTER every
                legacy gate has passed). The deciding profile's binding_hash
                and the matched rule id ride on the AUTHORIZATION_DECIDED
                record.
            resource: str | None = None
                The resource string the evaluator matches against
                (workspace root / path / "host[:port]" as documented by
                `resource_matches_scope`). Passed through verbatim; when None,
                only wildcard-scope rules match (fail-closed).

        Note there is deliberately NO model_risk parameter anywhere on this
        boundary (ADR-0025 §决策 4): model risk data never enters the decision.
        """
        name = self._aliases.get(name, name)
        invocation_id = invocation_id or f"authz-{uuid.uuid4().hex}"
        # The profile INPUT for this decision: the runtime-active profile by
        # default. A per-call profile is an ADDITIONAL input, combined under
        # the same strictest-match rule the evaluator uses -- a per-call
        # profile can tighten the runtime-active one, never loosen it
        # (one-way tightening holds between profile inputs too).
        profiles: list[PermissionProfileV2] = []
        if self._active_profile is not None:
            profiles.append(self._active_profile)
        if permission_profile is not None and permission_profile is not self._active_profile:
            profiles.append(permission_profile)
        # Legacy gates first, VERBATIM: every legacy refusal keeps its exact
        # shape and precedence in v2 mode too (one-way tightening, §决策 6).
        refusal = self._legacy_preflight_refusal(name, args, invocation_id)
        if not profiles:
            # LEGACY MODE: no profile in play. No evaluation, no events, no
            # approval bookkeeping -- byte-identical to the pre-WP-15 runtime.
            return refusal

        # --- v2 mode: the profile is consulted INSIDE the decision point ----
        args_digest = tool_args_digest(name, args)
        if refusal is not None:
            # A legacy authority gate was decisive; the profile can only have
            # made this stricter, never looser. Record the decision and keep
            # the refusal untouched.
            self._emit_event(
                EventKind.AUTHORIZATION_DECIDED,
                {
                    "invocation_id": invocation_id,
                    "tool": name,
                    "decision": f"DENIED:{refusal.error_class or 'AUTHORITY'}",
                    "reason": refusal.error_class or "legacy_authority",
                },
                source=SOURCE_LEGACY,
                binding_hash=profiles[0].binding_hash,
            )
            return refusal

        decision = self._combined_profile_decision(name, resource, profiles)
        if decision is None:  # unreachable: every handled tool maps to a capability
            return self._observation(invocation_id, name, ObservationStatus.DENIED, error_class="POLICY_DENIED")
        if decision.outcome is AuthorizationOutcome.ALLOW and self._policy_requires_approval(name):
            # PW-4.1 (TOOL_ENFORCE): the policy row's needs_approval escalates
            # an otherwise-allowed call into the SAME approval flow the PROMPT
            # branch owns -- this is still authorize() deciding, and the row
            # can only TIGHTEN (a denied/forbidden verdict never reaches here).
            decision = AuthorizationDecision(
                outcome=AuthorizationOutcome.PROMPT,
                capability=decision.capability,
                reason="policy_needs_approval",
                matched_rule_id=decision.matched_rule_id,
                binding_hash=decision.binding_hash,
            )
        if decision.outcome is AuthorizationOutcome.ALLOW:
            self._emit_event(
                EventKind.AUTHORIZATION_DECIDED,
                {
                    "invocation_id": invocation_id,
                    "tool": name,
                    "decision": DECISION_ALLOW,
                    "reason": decision.reason,
                },
                source=SOURCE_PROFILE_V2,
                args_digest=args_digest,
                binding_hash=decision.binding_hash,
                matched_rule_id=decision.matched_rule_id,
                evaluator_outcome=decision.outcome.value,
                evaluator_reason=decision.reason,
            )
            return None
        if decision.outcome in (AuthorizationOutcome.FORBIDDEN, AuthorizationOutcome.DENIED):
            refusal = self._observation(
                invocation_id,
                name,
                ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={
                    "message": f"denied by permission profile: {decision.capability.value} is "
                    f"{decision.outcome.value} ({decision.reason})",
                    "profile_reason": decision.reason,
                    "matched_rule_id": decision.matched_rule_id,
                    "binding_hash": decision.binding_hash,
                },
            )
            self._emit_event(
                EventKind.AUTHORIZATION_DECIDED,
                {
                    "invocation_id": invocation_id,
                    "tool": name,
                    "decision": f"DENIED:{refusal.error_class}",
                    "reason": decision.reason,
                },
                source=SOURCE_PROFILE_V2,
                args_digest=ARGS_DIGEST_WITHHELD,
                binding_hash=decision.binding_hash,
                matched_rule_id=decision.matched_rule_id,
                evaluator_outcome=decision.outcome.value,
                evaluator_reason=decision.reason,
            )
            return refusal

        # PROMPT (an explicit prompt rule, or UNKNOWN defaulting to prompt):
        # proceed only with a valid, revalidated approval binding; everything
        # else is denied with the approval-required class. This is still the
        # authorize decision point deciding -- the binding is an input to it.
        binding = self._satisfying_binding(name, args_digest, decision.binding_hash)
        if binding is not None:
            self._emit_event(
                EventKind.AUTHORIZATION_DECIDED,
                {
                    "invocation_id": invocation_id,
                    "tool": name,
                    "decision": DECISION_ALLOW,
                    "reason": decision.reason,
                },
                source=SOURCE_PROFILE_V2,
                args_digest=args_digest,
                binding_hash=decision.binding_hash,
                matched_rule_id=decision.matched_rule_id,
                evaluator_outcome=decision.outcome.value,
                evaluator_reason=decision.reason,
                approval_id=binding.approval_id,
            )
            return None
        # H2 (ADR-0058): the approval policy is decided BEFORE dispatch. With
        # "never" there is no ask and no pending approval at all -- creating one
        # would promise a resolution that the operator has pre-declared will
        # never come. The refusal still names the capability that was refused.
        if self.approval_policy == "never":
            return self._observation(
                invocation_id,
                name,
                ObservationStatus.DENIED,
                error_class=ERROR_CLASS_APPROVAL_REQUIRED,
                data={
                    "message": "permission profile requires approval for this capability, and the approval policy is 'never'",
                    "profile_reason": decision.reason,
                    "approval_policy": "never",
                    "binding_hash": decision.binding_hash,
                },
            )
        pending = _PendingApproval(
            approval_id=f"appr-{uuid.uuid4().hex}",
            invocation_id=invocation_id,
            tool=name,
            args_digest=args_digest,
            binding_hash=decision.binding_hash,
            policy_version=self._profile_version_for_hash(profiles, decision.binding_hash),
        )
        self._pending_approvals[pending.approval_id] = pending
        refusal = self._observation(
            invocation_id,
            name,
            ObservationStatus.DENIED,
            error_class=ERROR_CLASS_APPROVAL_REQUIRED,
            data={
                "message": "permission profile requires approval for this capability",
                "profile_reason": decision.reason,
                "approval_id": pending.approval_id,
                "binding_hash": decision.binding_hash,
            },
        )
        self._emit_event(
            EventKind.AUTHORIZATION_DECIDED,
            {
                "invocation_id": invocation_id,
                "tool": name,
                "decision": f"DENIED:{ERROR_CLASS_APPROVAL_REQUIRED}",
                "reason": decision.reason,
            },
            source=SOURCE_PROFILE_V2,
            args_digest=ARGS_DIGEST_WITHHELD,
            binding_hash=decision.binding_hash,
            matched_rule_id=decision.matched_rule_id,
            evaluator_outcome=decision.outcome.value,
            evaluator_reason=decision.reason,
            approval_id=pending.approval_id,
            approval_required=True,
        )
        self._emit_event(
            EventKind.APPROVAL_REQUESTED,
            {
                "approval_id": pending.approval_id,
                "invocation_id": invocation_id,
                "tool": name,
            },
            source=SOURCE_PROFILE_V2,
            # the approval REQUEST is where the digest belongs: the operator
            # approves exactly this (tool, args_digest, binding_hash) tuple.
            args_digest=pending.args_digest,
            binding_hash=decision.binding_hash,
            approval_id=pending.approval_id,
            approval_required=True,
        )
        return refusal

    def _legacy_preflight_refusal(self, name: str, args: dict[str, Any], invocation_id: str) -> Observation | None:
        """The pre-WP-15 authorize body, verbatim: the frozen legacy gates.

        Unknown tool, allow_writes, allow_commands, then the per-tool authority
        prologue (path confinement + sensitive targets, in each handler's
        historical order). Returns the legacy refusal, or None.
        """
        if name not in self._handlers:
            return self._observation(invocation_id, name, ObservationStatus.DENIED, error_class="INVALID_ARGUMENT")
        # PHASE A: this was `name == "apply_patch"`. Writing the gate as a single
        # tool name means every WRITE tool added later silently escapes
        # `allow_writes` -- measured while adding `delete_path`: with
        # allow_writes=False it DELETED a file, while `apply_patch` was correctly
        # refused. Deriving the gate from the capability table keeps the original
        # semantics for `apply_patch` (WRITE, allow_writes) and makes a new WRITE
        # tool covered by construction rather than by remembering this line.
        if TOOL_CAPABILITY.get(name) is Capability.WRITE and not self.allow_writes:
            return self._observation(invocation_id, name, ObservationStatus.DENIED, error_class="POLICY_DENIED")
        if TOOL_CAPABILITY.get(name) is Capability.COMMAND and not self.allow_commands:
            return self._observation(invocation_id, name, ObservationStatus.DENIED, error_class="POLICY_DENIED")
        # ADR-0049: the NETWORK gate, added BEFORE any network tool existed.
        #
        # The hazard this closes is the Phase A defect in a new form. Phase A's
        # bug was a write gate hardcoded to ONE tool name (`apply_patch`), which
        # let `delete_path` escape `allow_writes`. The generalised version is a
        # gate that only covers SOME capabilities: WRITE and COMMAND had gates
        # here, NETWORK had none -- so the first network tool (ADR-0049) would
        # have executed in legacy mode with no `allow_*` check at all.
        #
        # The fix follows the same principle that fixed the Phase A bug: derive
        # the gate from the capability table, so a new NETWORK tool is covered
        # by construction rather than by someone remembering this line.
        #
        # `allow_network` defaults to False, matching allow_commands: a new
        # capability is closed until a caller opens it. For every tool that
        # predates ADR-0049 this branch is unreachable (no v1 tool declared
        # NETWORK -- ADR-0025 §决策 1), so legacy semantics are unchanged.
        if TOOL_CAPABILITY.get(name) is Capability.NETWORK and not self.allow_network:
            return self._observation(invocation_id, name, ObservationStatus.DENIED, error_class="POLICY_DENIED")
        try:
            self._authority_prologue(name, args)
        except PermissionError as exc:
            # _resolve_path (or the sensitive-target rule) refused
            return self._observation(
                invocation_id,
                name,
                ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={"message": str(exc)},
            )
        except (KeyError, TypeError, ValueError):
            # EARLIER argument validation: not authority. The handler will
            # produce the very same failure, so expose no refusal here.
            return None
        return None

    # --- pure argument validators -----------------------------------------
    # The SAME helpers run in the preflight and in the real handler. That is
    # the point: preflight needs to know whether an earlier handler validation
    # would fail, and the only way to know that without drifting is to call the
    # one implementation.

    def _run_code(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """F6 (ADR-0059 / ADR-0064): run model-written Python in an isolated subprocess.

        Increment 1 (ADR-0059): a COMPUTATION channel. The subprocess runs with
        ``-I`` (isolated: no user site, no env-driven imports), a NEUTRAL temp cwd,
        and the same stripped secret environment ``run_command`` uses.

        Increment 2 (ADR-0064): the child also gets a tool-call SDK. The channel
        rides the child's own stdin/stdout rather than a pair of raw OS handles --
        on Windows a non-std handle does not survive ``close_fds=True`` (measured:
        an inheritable ``os.pipe`` end arrives as EBADF in the child), and
        ``close_fds=False`` would leak unrelated handles into the child. Every
        protocol line carries a sentinel prefix, so the model's own ``print()``
        output and the SDK traffic share stdout without colliding; the parent
        routes on the sentinel and returns non-protocol lines as model output.

        The parent owns every decision: a callback runs through ``self.call``
        (the same authorize decision point as a direct call) and only for
        READ-capability tools. Every callback is recorded in the observation's
        ``tool_callbacks`` list, refusals included.
        """
        guard = self._execution_guard(invocation_id, "run_code")
        if guard is not None:
            return guard
        code = args.get("code")
        if not isinstance(code, str) or not code.strip():
            raise ValueError("code is required and must be non-empty text")
        timeout_s = self._effective_timeout(
            "run_code", min(int(args.get("timeout_s", 120)), self.max_command_timeout_s, self.MAX_RUN_CODE_TIMEOUT_S)
        )
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        started = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="veritas-run-code-") as workspace:
            script = Path(workspace) / "snippet.py"
            script.write_text(code, encoding="utf-8")
            # The wrapper imports the SDK, hands it the protocol wires
            # (activate), runs the model code, and relays any trailing partial
            # output line before the child exits -- otherwise a final print()
            # without a newline would be lost.
            bootstrap = "\n".join([
                "import sys as _sys",
                # The package's PARENT directory belongs on sys.path: the child
                # imports veritas.run_code_sdk, and inserting the package
                # directory itself only ever worked by accident, through the
                # editable install pointing at a path this checkout no longer
                # occupies. Isolated (-I) children have no fallback.
                "_sys.path.insert(0, r'" + str(Path(__file__).resolve().parents[1]) + "')",
                "import veritas.run_code_sdk as _sdk",
                "_sdk.activate()",
                "try:",
                "    with open(r'" + str(script) + "', encoding='utf-8') as _f:",
                "        exec(compile(_f.read(), str(_f.name), 'exec'), {'__name__': '__main__', 'tools': _sdk})",
                "finally:",
                "    _sdk.relay_pending_output()",
                "",
            ])
            wrapper = Path(workspace) / "wrapper.py"
            wrapper.write_text(bootstrap, encoding="utf-8")
            child_env = self._safe_environment()
            # F6 process-tree ownership (plan UPG0 / §5.2 / A11).  A bare
            # Popen + process.kill() reclaims ONE pid: an arbitrary snippet can
            # spawn a grandchild that outlives the call.  run_code is the same
            # COMMAND boundary run_command already draws, so it goes through the
            # same mechanism: create the Job Object FIRST, start the child
            # CREATE_SUSPENDED, assign it, and only then resume -- no instruction
            # of the snippet can ever run outside the job.  Isolation failure is
            # refused, never degraded to an unisolated run ("失败不降级为全权限").
            try:
                process, isolated_job = self._spawn_run_code_child(
                    [sys.executable, "-I", str(wrapper)],
                    cwd=str(workspace),
                    env=child_env,
                )
            except (process_tree.ProcessTreeIsolationError, process_tree.IsolationPolicyError) as exc:
                return self._observation(
                    invocation_id,
                    "run_code",
                    ObservationStatus.DENIED,
                    error_class="POLICY_DENIED",
                    data={
                        "message": (
                            "code execution refused: process-tree isolation is required but "
                            f"could not be established ({exc})"
                        ),
                        "hint": (
                            "Isolation is a policy boundary, not a per-call option. Only set "
                            f"{process_tree.ISOLATION_ENV_VAR}=off if you accept running model-written "
                            "code with no process-tree confinement."
                        ),
                    },
                    duration_ms=int((time.perf_counter() - started) * 1000),
                )
            except OSError as exc:
                return self._observation(
                    invocation_id, "run_code", ObservationStatus.FAILED,
                    error_class="ENVIRONMENT_MISSING",
                    data={"message": f"cannot spawn the code subprocess: {exc}"},
                )
            started = time.perf_counter()
            import queue as _queue
            import threading as _threading

            frames: _queue.Queue = _queue.Queue()
            model_output: list[str] = []

            def _pump_stdout() -> None:
                """Split child stdout into protocol frames and model output."""
                stream = process.stdout
                if stream is None:
                    return
                try:
                    for line in stream:
                        if line.startswith(run_code_sdk.FRAME):
                            frames.put(line[len(run_code_sdk.FRAME):].strip())
                        else:
                            model_output.append(line)
                except Exception:  # noqa: BLE001 - a lost stream is reported as empty
                    return

            child_stderr: list[str] = []

            def _pump_stderr() -> None:
                """Drained on its own thread so it cannot pollute the channel."""
                stream = process.stderr
                if stream is None:
                    return
                try:
                    for line in stream:
                        child_stderr.append(line)
                except Exception:  # noqa: BLE001 - a lost stream is reported as empty
                    return

            readers = [
                _threading.Thread(target=_pump_stdout, daemon=True),
            ]
            for reader in readers:
                reader.start()
            stderr_reader = _threading.Thread(target=_pump_stderr, daemon=True)
            stderr_reader.start()
            callbacks: list[dict] = []
            killed = False
            deadline = time.monotonic() + timeout_s
            # main service loop: serve callback requests while the child runs
            while process.poll() is None:
                try:
                    line = frames.get(timeout=0.2)
                except _queue.Empty:
                    line = None
                if line is not None:
                    try:
                        request = json.loads(line)
                    except Exception:  # noqa: BLE001
                        self._write_child_frame(process, {"error": "malformed request"})
                        continue
                    if "out" in request:
                        # model output relayed by the child SDK: stdout stays a
                        # model-visible stream without the model holding the wire
                        model_output.append(str(request["out"]))
                        continue
                    name = str(request.get("call") or "")
                    call_args = dict(request.get("arguments") or {})
                    if name not in self._handlers or TOOL_CAPABILITY.get(name) != Capability.READ:
                        response = {"error": f"tool {name!r} is not callable from run_code (read-only only)"}
                        callbacks.append({"tool": name, "refused": True})
                    else:
                        observation = self.call(name, call_args)
                        if observation.status == ObservationStatus.SUCCEEDED:
                            response = {"result": observation.data}
                        else:
                            response = {"error": observation.error_class or observation.status.value}
                        callbacks.append({"tool": name, "args": call_args, "status": observation.status.value})
                    if not self._write_child_frame(process, response):
                        killed = True
                        break
                if time.monotonic() >= deadline:
                    killed = True
                    break
                if self.cancel_predicate is not None:
                    try:
                        if self.cancel_predicate():
                            killed = True
                            break
                    except Exception:  # noqa: BLE001
                        pass
            # Reclamation: a killed call must take the WHOLE tree with it.  With
            # an owned job, TerminateJobObject kills the snippet AND every
            # process it started -- grandchildren included, and regardless of
            # whether they inherited a pipe.  Without a job (isolation policy
            # off) the legacy single-pid kill is the only mechanism available.
            self._reclaim_run_code_tree(process, isolated_job, killed=killed)
            try:
                process.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
            try:
                out, err = process.communicate(timeout=5)
                if out:
                    model_output.append(out)
                if err:
                    child_stderr.append(err)
            except Exception:  # noqa: BLE001
                pass
            for reader in readers:
                reader.join(timeout=2)
            stderr_reader.join(timeout=2)
            # Closing the last handle to a KILL_ON_JOB_CLOSE job terminates
            # whatever joined it later; the close is unconditional so the handle
            # cannot leak on the success path either.
            if isolated_job is not None:
                isolated_job.close()
                isolated_job = None
            stdout = "".join(model_output)
            stderr = "".join(child_stderr)
            timed_out = killed and time.monotonic() >= deadline
            cancelled = killed and not timed_out
            returncode = process.returncode if process.returncode is not None else -1
        if timed_out:
            return self._observation(
                invocation_id,
                "run_code",
                ObservationStatus.OUTCOME_UNKNOWN,
                error_class="TIMEOUT",
                data={"message": "code execution timed out; whether it finished its computation is unknown", "tool_callbacks": callbacks},
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        if cancelled:
            return self._observation(
                invocation_id,
                "run_code",
                ObservationStatus.OUTCOME_UNKNOWN,
                error_class="CANCELLED",
                side_effect_outcome=SideEffectOutcome.UNKNOWN,
                data={"message": "code execution was cancelled while running; whether it finished is unknown", "tool_callbacks": callbacks},
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        stdout, stdout_truncated, stdout_kept, stdout_total = self._limit_output(stdout, invocation_id=invocation_id)
        stderr, stderr_truncated, stderr_kept, stderr_total = self._limit_output(stderr, invocation_id=invocation_id)
        output_truncated = stdout_truncated or stderr_truncated
        status = ObservationStatus.SUCCEEDED if returncode == 0 else ObservationStatus.FAILED
        data = {
            "stdout": stdout,
            "stderr": stderr,
            "returncode": returncode,
            "truncated": output_truncated,
            "tool_callbacks": callbacks,
        }
        if output_truncated:
            data["output_truncation"] = self._truncation_meta(
                True, stdout_kept + stderr_kept, stdout_total + stderr_total,
                artifact_id=self._artifact_pointer_for(invocation_id),
            )
        return self._observation(
            invocation_id,
            "run_code",
            status,
            data=data,
            exit_code=returncode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=output_truncated,
        )

    @staticmethod
    def _spawn_run_code_child(
        argv: list[str], *, cwd: str, env: dict[str, str]
    ) -> tuple[Any, Any]:
        """Start the run_code child inside an owned Job Object.

        Returns (process, job); job is None only when the isolation policy
        explicitly says this platform must not isolate
        (VERITAS_COMMAND_ISOLATION=off).  The suspend -> assign -> resume
        ordering is the load-bearing part: the child is created
        CREATE_SUSPENDED, assigned to the job, and resumed only afterwards, so
        a snippet cannot start a grandchild before it belongs to the tree.
        Any failure kills the (still suspended) child and re-raises -- callers
        must not continue with an unisolated run.
        """
        isolate = process_tree.isolation_required()
        job = process_tree.create_job_object() if isolate else None
        popen_kwargs: dict[str, Any] = {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "close_fds": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
            "bufsize": 1,
        }
        if job is not None:
            popen_kwargs["creationflags"] = process_tree.CREATE_SUSPENDED
        try:
            process = subprocess.Popen(argv, **popen_kwargs)
        except BaseException:
            if job is not None:
                job.close()
            raise
        if job is not None:
            try:
                job.assign(process.pid)
                process_tree.resume_process(process.pid)
            except BaseException:
                process.kill()
                try:
                    process.wait(timeout=5)
                except Exception:  # noqa: BLE001 - the raise below is the real signal
                    pass
                job.close()
                raise
        return process, job

    @staticmethod
    def _reclaim_run_code_tree(process: Any, job: Any, *, killed: bool) -> None:
        """Terminate the run_code process TREE on timeout/cancel/abort.

        With an owned job this is TerminateJobObject: every descendant dies,
        not just the direct child.  The job is terminated on the normal path
        too -- a snippet that returns while a detached grandchild it started
        is still running must not leak it (the "backgrounded child outlives
        its parent" case).
        """
        if job is not None:
            try:
                job.terminate()
            except process_tree.ProcessTreeIsolationError:
                if killed and process.poll() is None:
                    process.kill()
            return
        if killed and process.poll() is None:
            process.kill()

    @staticmethod
    def _write_child_frame(process: Any, payload: dict) -> bool:
        """One response frame to the child. False when the channel is gone."""
        stream = process.stdin
        if stream is None:
            return False
        try:
            stream.write(json.dumps(payload, separators=(",", ":")) + "\n")
            stream.flush()
            return True
        except (OSError, ValueError):
            return False
    @staticmethod
    def _validate_command_argv(argv: Any) -> None:
        if not isinstance(argv, list) or not argv or not all(isinstance(value, str) and value for value in argv):
            raise ValueError("argv must be a non-empty list of strings")

    @staticmethod
    def _validate_search_query(query: Any) -> None:
        if not isinstance(query, str) or not query:
            raise ValueError("query is required")

    @staticmethod
    def _validate_run_tests_commands(commands: Any) -> None:
        if not isinstance(commands, list) or not commands:
            raise ValueError("run_tests requires commands")

    @staticmethod
    def _validate_test_command(command: Any) -> None:
        """Per-command shape check. Legacy ran this INSIDE the loop, interleaved
        with execution, so it is kept separate from the pre-loop check above
        rather than hoisted (hoisting would turn a partial run into no run)."""
        if not isinstance(command, list):
            raise ValueError("each test command must be argv")

    @staticmethod
    def _patch_change_header(change: dict[str, Any]) -> tuple[str, str]:
        """A patch change's ``op`` and ``path``.

        Legacy ``_apply_patch`` read this header BEFORE it resolved any path,
        so a change missing ``op`` or ``path`` failed as INVALID_ARGUMENT and
        never reached path confinement or the sensitive-target rule.
        """
        return change["op"], change["path"]

    def _authority_prologue(self, name: str, args: dict[str, Any]) -> None:
        """Walk the LEGACY handler prologue and raise its authority refusal.

        Ordering is the whole point. ``call()`` consults ``authorize()`` before
        it dispatches, so a refusal raised here PRE-EMPTS whatever the handler
        would have done -- including an earlier argument-validation failure.
        This walk therefore reproduces each handler's historical order exactly:

            PermissionError                -> AUTHORITY refusal
                                              (DENIED / POLICY_DENIED)
            KeyError / TypeError / ValueError
                                           -> EARLIER argument validation, which
                                              the handler surfaces itself, so
                                              preflight exposes no refusal

        Path confinement and sensitive-path denial are NOT one policy. Which
        targets get the sensitive check, and whether it runs before or after
        argument validation, is per-tool -- and is mirrored per-tool below.

        Pre-dispatch authority (unknown tool, allow_writes, allow_commands) is
        NOT here: legacy ``call()`` checked those before dispatching, so they
        keep their precedence in ``authorize()`` above.
        """
        if name in _NO_ARGUMENT_AUTHORITY:
            # these handlers read no arguments at all, so there is no path
            # authority to preflight; deriving one from an ignored argument
            # would be NEW policy, not parity
            return
        if name == "apply_patch":
            changes = args.get("changes")
            if not isinstance(changes, list) or not changes:
                raise ValueError("changes must be a non-empty list")
            # legacy normalised EVERY change before resolving any path
            normalized_changes = [self._normalize_change(change) for change in changes]
            for change in normalized_changes:
                # legacy read op+path, then resolved the path, then sensitive-
                # checked the SOURCE only. A rename destination is resolved for
                # confinement but was never sensitive-checked.
                _, raw_path = self._patch_change_header(change)
                _, relative = self._resolve_path(raw_path)
                if self._is_sensitive_path(relative):
                    raise PermissionError(f"sensitive path denied: {relative}")
                new_path = change.get("new_path")
                if new_path:
                    self._resolve_path(new_path)
            return
        if name == "read_file":
            _, relative = self._resolve_path(args["path"])
            if self._is_sensitive_path(relative):
                raise PermissionError(f"sensitive path denied: {relative}")
            return
        if name == "list_files":
            self._resolve_path(args.get("path", "."))
            return
        if name == "list_tree":
            # same authority as list_files: confine the root, nothing else
            self._resolve_path(args.get("path", "."))
            return
        if name == "delete_path":
            # ONE path, confinement + sensitive check, in that order -- matching
            # the read_file precedence this prologue mirrors per-tool.
            _, relative = self._resolve_path(args["path"])
            if self._is_sensitive_path(relative):
                raise PermissionError(f"sensitive path denied: {relative}")
            return
        if name == "move_path":
            # BOTH endpoints are authority-relevant: a destination is how a rename
            # would otherwise walk out of the workspace.
            _, source_relative = self._resolve_path(args["path"])
            if self._is_sensitive_path(source_relative):
                raise PermissionError(f"sensitive path denied: {source_relative}")
            _, destination_relative = self._resolve_path(args["new_path"])
            if self._is_sensitive_path(destination_relative):
                raise PermissionError(f"sensitive path denied: {destination_relative}")
            return
        if name == "search":
            # legacy validated the query BEFORE it resolved the path
            self._validate_search_query(args.get("query"))
            self._resolve_path(args.get("path", "."))
            return
        if name == "run_tests":
            # legacy validated the command list, then reached cwd only through
            # the first _run_command -- which validates that argv first
            commands = args.get("commands")
            self._validate_run_tests_commands(commands)
            self._validate_test_command(commands[0])
            self._validate_command_argv(commands[0])
            self._resolve_path(args.get("cwd", "."))
            return
        if name == "run_command":
            # legacy validated argv BEFORE it resolved cwd
            self._validate_command_argv(args.get("argv"))
            self._resolve_path(args.get("cwd", "."))
            return
        # any other argument-free tool: no path authority to preflight
        return

    def call(
        self,
        name: str,
        args: dict[str, Any],
        *,
        permission_profile: PermissionProfileV2 | None = None,
        resource: str | None = None,
    ) -> Observation:
        invocation_id = f"inv-{uuid.uuid4().hex}"
        name = self._aliases.get(name, name)
        # SINGLE AUTHORITY OWNER: every refusal ToolRuntime owns is decided by
        # authorize(); call() consults it rather than repeating the rules.
        # The optional profile/resource parameters are pass-through inputs to
        # that same decision point (WP-15); they add no second path.
        refusal = self.authorize(
            name,
            args,
            invocation_id=invocation_id,
            permission_profile=permission_profile,
            resource=resource,
        )
        if refusal is not None:
            return refusal
        # v2 receipt guard: in guard mode (runtime-active profile) the handler
        # below executes only under this authorize-issued receipt. Legacy mode
        # issues nothing and guards nothing.
        if self._active_profile is not None:
            self._receipts[invocation_id] = name
        try:
            return self._handlers[name](invocation_id, args)
        except PermissionError as exc:
            return self._observation(
                invocation_id,
                name,
                ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={"message": str(exc)},
            )
        except (KeyError, TypeError, ValueError) as exc:
            return self._observation(
                invocation_id,
                name,
                ObservationStatus.FAILED,
                error_class="INVALID_ARGUMENT",
                data={"message": str(exc)},
            )
        except OSError as exc:
            return self._observation(
                invocation_id,
                name,
                ObservationStatus.FAILED,
                error_class="ENVIRONMENT_MISSING",
                data={"message": str(exc)},
            )
        finally:
            if self._active_profile is not None:
                self._receipts.pop(invocation_id, None)

    # =====================================================================
    # WP-15 v2 surface (ADR-0025): profile preview, approval bindings,
    # revalidation, receipt guard, event emission.
    # =====================================================================

    def profile_decision(
        self,
        capability: Capability | str,
        resource: str | None = None,
        *,
        permission_profile: PermissionProfileV2 | None = None,
        model_risk: object = None,
    ) -> AuthorizationDecision | None:
        """Pure PREVIEW of what the profile says about a capability/resource.

        NOT an authorization and NOT a decision point (ADR-0025 §决策 3): the
        result of this method can never make an invocation executable -- the
        receipt guard only honors receipts issued inside authorize()/call().
        It exists for audit/UX presentation and for the runner to render a
        prompt, using the same single implementation authorize() itself uses.

        Returns None when no profile is in play (legacy mode). `model_risk` is
        forwarded for evaluate() call-site compatibility and is provably
        ignored there (ADR-0025 §决策 4); this boundary never supplies it.
        """
        profile = permission_profile if permission_profile is not None else self._active_profile
        if profile is None:
            return None
        return evaluate(profile, capability, resource, model_risk=model_risk)

    def _profile_decision_for_tool(
        self, name: str, resource: str | None, profile: PermissionProfileV2
    ) -> AuthorizationDecision | None:
        """The profile's verdict for one tool invocation, via the one evaluator."""
        capability = TOOL_CAPABILITY.get(name)
        if capability is None:
            # Unreachable for handled tools (unknown tools are refused by the
            # legacy gate first); kept fail-closed rather than guessed.
            return None
        return self.profile_decision(capability, resource, permission_profile=profile)

    def _combined_profile_decision(
        self,
        name: str,
        resource: str | None,
        profiles: list[PermissionProfileV2],
    ) -> AuthorizationDecision | None:
        """Strictest of the profile inputs (FORBIDDEN > DENIED > PROMPT > ALLOW).

        One-way tightening between inputs: when a per-call profile accompanies
        the runtime-active one, whichever verdict is stricter decides, and a
        tie keeps the runtime-active profile's verdict (so the operator's own
        policy provides the provenance). The winning decision carries its own
        binding_hash, which is what an approval must bind.
        """
        decisions = [d for d in (self._profile_decision_for_tool(name, resource, p) for p in profiles) if d is not None]
        if not decisions:
            return None
        best = decisions[0]
        for candidate in decisions[1:]:
            if _OUTCOME_RANK[candidate.outcome] < _OUTCOME_RANK[best.outcome]:
                best = candidate
        return best

    @staticmethod
    def _profile_version_for_hash(profiles: list[PermissionProfileV2], binding_hash: str) -> str:
        """The policy_version of the profile whose binding_hash decided."""
        for profile in profiles:
            if profile.binding_hash == binding_hash:
                return profile.policy_version
        return ""

    # --- approval flow (topology per ADR-0012 / ADR-0025 §决策 5) ----------

    def approve(
        self,
        approval_id: str,
        *,
        resolved_by: str,
        ttl_s: int = DEFAULT_APPROVAL_TTL_S,
        task: str | None = None,
        spec_digest: str | None = None,
        workspace: str | None = None,
        policy: str | None = None,
        allowed_repeats: int = 1,
    ) -> ApprovalBinding | None:
        """Resolve a pending approval by APPROVING it: record the binding.

        The binding pins tool + args_digest + profile binding_hash from the
        pending PROMPT (so the operator approves exactly what was prompted),
        plus the task/spec/workspace/policy topology supplied here (workspace
        defaults to this runtime's repo root, policy to the profile's
        policy_version). Returns the binding, or None when the approval id is
        unknown -- an unknown id is never silently treated as approved.
        """
        pending = self._pending_approvals.pop(approval_id, None)
        if pending is None:
            return None
        repeats = int(allowed_repeats)
        if repeats < 1:
            raise ValueError("allowed_repeats must be >= 1 (0 would approve nothing)")
        binding = ApprovalBinding(
            approval_id=pending.approval_id,
            tool=pending.tool,
            args_digest=pending.args_digest,
            binding_hash=pending.binding_hash,
            task=task,
            spec_digest=spec_digest,
            workspace=workspace if workspace is not None else str(self.repo_root),
            policy=policy if policy is not None else pending.policy_version,
            created_at=time.time(),
            expiry=time.time() + max(0.0, float(ttl_s)),
            allowed_repeats=repeats,
        )
        self._approval_bindings.append(binding)
        self._emit_event(
            EventKind.APPROVAL_RESOLVED,
            {
                "approval_id": binding.approval_id,
                "resolution": "approved",
                "resolved_by": resolved_by,
                "allowed_repeats": repeats,
            },
            source=SOURCE_PROFILE_V2,
            args_digest=binding.args_digest,
            binding_hash=binding.binding_hash,
            approval_id=binding.approval_id,
        )
        return binding

    def deny(self, approval_id: str, *, resolved_by: str) -> bool:
        """Resolve a pending approval by REFUSING it. True when it existed."""
        pending = self._pending_approvals.pop(approval_id, None)
        if pending is None:
            return False
        self._emit_event(
            EventKind.APPROVAL_RESOLVED,
            {
                "approval_id": approval_id,
                "resolution": "denied",
                "resolved_by": resolved_by,
            },
            source=SOURCE_PROFILE_V2,
            args_digest=pending.args_digest,
            binding_hash=pending.binding_hash,
            approval_id=approval_id,
        )
        return True

    def revalidate(
        self,
        approval_id: str,
        *,
        tool: str,
        args_digest: str,
        binding_hash: str,
        task: str | None = None,
        spec_digest: str | None = None,
        workspace: str | None = None,
        policy: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Revalidate a recorded binding -- FAILS CLOSED (ADR-0025 §决策 5).

        False (never an error, never a default-yes) unless ALL of: the binding
        exists; the tool matches; the args digest matches exactly; the profile
        binding_hash matches exactly; the binding is unexpired at `now`; and
        every OPTIONAL context field supplied here (task / spec_digest /
        workspace / policy) equals what was bound at approve() time -- "any
        change invalidates". An expired binding is removed and reported as an
        APPROVAL_RESOLVED(expired) event.
        """
        for binding in self._approval_bindings:
            if binding.approval_id != approval_id:
                continue
            return self._binding_holds(
                binding,
                tool=tool,
                args_digest=args_digest,
                binding_hash=binding_hash,
                task=task,
                spec_digest=spec_digest,
                workspace=workspace,
                policy=policy,
                now=now,
            )
        return False

    def _binding_holds(
        self,
        binding: ApprovalBinding,
        *,
        tool: str,
        args_digest: str,
        binding_hash: str,
        task: str | None = None,
        spec_digest: str | None = None,
        workspace: str | None = None,
        policy: str | None = None,
        now: float | None = None,
    ) -> bool:
        """The fail-closed revalidation predicate shared by revalidate() and
        the PROMPT path inside authorize()."""
        if binding.tool != tool:
            return False
        if binding.args_digest != args_digest:
            return False
        if binding.binding_hash != binding_hash:
            return False
        if task is not None and binding.task != task:
            return False
        if spec_digest is not None and binding.spec_digest != spec_digest:
            return False
        if workspace is not None and binding.workspace != workspace:
            return False
        if policy is not None and binding.policy != policy:
            return False
        if binding.is_expired(now):
            # expired: dead binding, removed once, reported once.
            try:
                self._approval_bindings.remove(binding)
            except ValueError:  # pragma: no cover - concurrent removal
                pass
            self._emit_event(
                EventKind.APPROVAL_RESOLVED,
                {
                    "approval_id": binding.approval_id,
                    "resolution": "expired",
                    "resolved_by": "revalidate",
                },
                source=SOURCE_PROFILE_V2,
                args_digest=binding.args_digest,
                binding_hash=binding.binding_hash,
                approval_id=binding.approval_id,
            )
            return False
        return True

    def _satisfying_binding(
        self, tool: str, args_digest: str, binding_hash: str
    ) -> ApprovalBinding | None:
        """A recorded binding that revalidates for THIS invocation, if any.

        Called only from inside authorize()'s PROMPT branch: this is the
        revalidation step of the decision point, not a separate path. The
        binding must pin exactly the deciding profile's binding_hash.

        PW-1.7 option B: this is the ONLY consumption point. A binding with
        ``allowed_repeats == 1`` keeps the frozen semantics (repeatable until
        expiry); a binding with ``allowed_repeats > 1`` records one satisfying
        pass per authorize() hit, and the Nth pass exhausts it -- the dead
        binding is removed (reported once via APPROVAL_RESOLVED(exhausted)),
        so the next identical call asks again. Consumption state is in-memory:
        a crash loses the count and the binding satisfies again, which asks
        the operator once more (fail-closed direction -- lost state can never
        turn a refusal into an execution).
        """
        for binding in list(self._approval_bindings):
            if not self._binding_holds(
                binding,
                tool=tool,
                args_digest=args_digest,
                binding_hash=binding_hash,
            ):
                continue
            if binding.allowed_repeats > 1:
                # Bounded binding (PW-1.7 option B): the audit record keeps the
                # granted count; the consumed count lives on the runtime, so a
                # crash that loses this in-memory state loses the BINDING with
                # it (the operator is asked once more -- never fewer asks).
                # The pass that reaches the bound exhausts the binding: the
                # identical call is allowed exactly ``allowed_repeats`` times,
                # then asks again.
                consumed = self._binding_consumed.get(binding.approval_id, 0) + 1
                self._binding_consumed[binding.approval_id] = consumed
                if consumed >= binding.allowed_repeats:
                    try:
                        self._approval_bindings.remove(binding)
                    except ValueError:  # pragma: no cover - concurrent removal
                        pass
                    self._binding_consumed.pop(binding.approval_id, None)
                    self._emit_event(
                        EventKind.APPROVAL_RESOLVED,
                        {
                            "approval_id": binding.approval_id,
                            "resolution": "exhausted",
                            "resolved_by": "authorize",
                            "allowed_repeats": binding.allowed_repeats,
                        },
                        source=SOURCE_PROFILE_V2,
                        args_digest=binding.args_digest,
                        binding_hash=binding.binding_hash,
                        approval_id=binding.approval_id,
                    )
            return binding
        return None

    # --- receipt guard (v2 mode only) --------------------------------------

    def _execution_guard(self, invocation_id: str, tool: str) -> Observation | None:
        """REFUSE any handler execution without an authorize-issued receipt.

        Active ONLY when the runtime was constructed with a permission profile
        (guard mode). In legacy mode this returns None unconditionally, so
        existing behavior -- including direct handler calls from existing
        callers -- is untouched. This is what makes "authorize is the sole
        decision point" structural rather than conventional: without a receipt
        there is no execution, so no caller can route around authorize().
        """
        if self._active_profile is None:
            return None
        if self._receipts.get(invocation_id) == tool:
            return None
        return self._observation(
            invocation_id,
            tool,
            ObservationStatus.DENIED,
            error_class=ERROR_CLASS_AUTHORITY_REQUIRED,
            data={
                "message": (
                    "no authorization receipt for this invocation: handlers execute only "
                    "through authorize()/call() (ADR-0025 decision 3)"
                )
            },
        )

    def _issue_delegation_receipt(self, invocation_id: str, tool: str) -> None:
        """Record an INTERNAL delegation receipt (run_tests -> run_command).

        The sub-invocation is part of ONE authorized invocation (the parent's
        args were authorized as a whole and the sub-call only projects them),
        so no new authority is decided here.
        """
        if self._active_profile is None:
            return
        self._receipts[invocation_id] = tool

    def _discard_receipt(self, invocation_id: str) -> None:
        if self._active_profile is None:
            return
        self._receipts.pop(invocation_id, None)

    # --- event emission -----------------------------------------------------

    def _emit_event(
        self,
        kind: EventKind,
        payload: dict[str, Any],
        *,
        source: str,
        args_digest: str = ARGS_DIGEST_WITHHELD,
        binding_hash: str | None = None,
        matched_rule_id: str | None = None,
        evaluator_outcome: str | None = None,
        evaluator_reason: str | None = None,
        approval_id: str | None = None,
        approval_required: bool = False,
    ) -> None:
        """Hand ONE validated record to the sink, if one is attached.

        The payload is validated against the veritas.events v1 schema BEFORE
        emission; a schema violation or a sink failure is recorded in
        `event_emission_errors` and never propagates: observability must not
        be able to break the decision point. No sink -> nothing happens at all.
        """
        if self._event_sink is None:
            return
        try:
            validated = events.validate_payload(kind, payload)
            record = ToolEventRecord(
                kind=kind,
                payload=validated.model_dump(mode="json"),
                source=source,
                args_digest=args_digest,
                binding_hash=binding_hash,
                matched_rule_id=matched_rule_id,
                evaluator_outcome=evaluator_outcome,
                evaluator_reason=evaluator_reason,
                approval_id=approval_id,
                approval_required=approval_required,
            )
        except Exception as exc:  # noqa: BLE001 - emission must not break the decision
            self.event_emission_errors.append(
                {
                    "kind": getattr(kind, "value", str(kind)),
                    "error_class": type(exc).__name__,
                    "message": str(exc)[:400],
                }
            )
            return
        try:
            self._event_sink(record)
        except Exception as exc:  # noqa: BLE001 - a broken sink is an audit incident, not an authority change
            self.event_emission_errors.append(
                {
                    "kind": getattr(kind, "value", str(kind)),
                    "error_class": type(exc).__name__,
                    "message": str(exc)[:400],
                }
            )

    def _observation(
        self,
        invocation_id: str,
        tool: str,
        status: ObservationStatus,
        *,
        error_class: str | None = None,
        data: dict[str, Any] | None = None,
        exit_code: int | None = None,
        duration_ms: int = 0,
        evidence_refs: list[str] | None = None,
        truncated: bool = False,
        side_effect_outcome: SideEffectOutcome = SideEffectOutcome.NONE,
        affected_files: list[str] | None = None,
    ) -> Observation:
        return Observation(
            invocation_id=invocation_id,
            tool=tool,
            status=status,
            error_class=error_class,
            data=data or {},
            exit_code=exit_code,
            duration_ms=max(0, duration_ms),
            evidence_refs=evidence_refs or [],
            truncated=truncated,
            side_effect_outcome=side_effect_outcome,
            affected_files=affected_files or [],
        )

    def _resolve_path(self, raw_path: str) -> tuple[Path, str]:
        if not isinstance(raw_path, str) or not raw_path:
            raise ValueError("path is required")
        candidate = Path(raw_path)
        if candidate.is_absolute():
            raise PermissionError("absolute paths are not allowed")
        resolved = (self.repo_root / candidate).resolve(strict=False)
        try:
            relative = resolved.relative_to(self.repo_root)
        except ValueError as exc:
            raise PermissionError("path escapes repo root") from exc
        return resolved, relative.as_posix() or "."

    def _read_text(self, path: Path) -> tuple[str, str]:
        raw = path.read_bytes()
        return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()

    def _iter_files(self, root: Path):
        if root.is_file():
            yield root
            return
        for path in sorted(root.rglob("*")):
            if ".git" in path.parts:
                continue
            if path.is_file():
                yield path

    def _list_files(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "list_files")
        if guard is not None:
            return guard
        started = time.perf_counter()
        root, relative_root = self._resolve_path(args.get("path", "."))
        if not root.exists():
            return self._observation(invocation_id, "list_files", ObservationStatus.FAILED, error_class="NOT_FOUND")
        max_depth = int(args.get("max_depth", 3))
        max_entries = int(args.get("max_entries", 500))
        if max_depth < 0 or max_entries <= 0:
            raise ValueError("invalid list limits")
        entries: list[dict[str, str]] = []
        for path in self._iter_files(root):
            relative = path.relative_to(self.repo_root)
            depth = len(relative.parts) - (0 if root.is_dir() else 1)
            if depth > max_depth:
                continue
            entries.append({"path": relative.as_posix(), "type": "file"})
            if len(entries) >= max_entries:
                break
        truncated = len(entries) >= max_entries
        return self._observation(
            invocation_id,
            "list_files",
            ObservationStatus.SUCCEEDED,
            data={"root": relative_root, "entries": entries, "truncated": truncated},
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=truncated,
        )

    # =====================================================================
    # PHASE A tools: list_tree / delete_path / move_path.
    #
    # Each follows the SAME shape as the tool above it: the execution guard is
    # consulted first, every path goes through `_resolve_path` (which is what
    # confines a call to the repo root and raises on an escape), sensitive paths
    # are refused by the same predicate `read_file`/`apply_patch` already use, and
    # the returned Observation carries no new fields. None of these introduces an
    # authorization path: `authorize()` decides and `call()` dispatches, exactly
    # as for the eight tools that shipped before them.
    # =====================================================================

    def _list_tree(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """A bounded DIRECTORY SHAPE report: per-directory file counts.

        Why this exists next to `list_files`: an agent orienting in an unfamiliar
        repository otherwise has to issue one listing per directory and hold every
        result in context. Measured on the committed dogfood runs, repeated reads
        (8-132 per run) are the single largest source of wasted turns, and the
        first progress typically happens only after ~8-24 tool calls of pure
        orientation. This reports the tree in ONE call, capped, and says when it
        was capped.
        """
        guard = self._execution_guard(invocation_id, "list_tree")
        if guard is not None:
            return guard
        started = time.perf_counter()
        root, relative_root = self._resolve_path(args.get("path", "."))
        if not root.exists():
            return self._observation(invocation_id, "list_tree", ObservationStatus.FAILED, error_class="NOT_FOUND")
        max_depth = int(args.get("max_depth", 3))
        max_dirs = int(args.get("max_dirs", 200))
        if max_depth < 0 or max_dirs <= 0:
            raise ValueError("invalid list_tree limits")
        directories: dict[str, int] = {}
        total_files = 0
        truncated = False
        for path in self._iter_files(root):
            relative = path.relative_to(self.repo_root)
            depth = len(relative.parts) - (0 if root.is_dir() else 1)
            if depth > max_depth:
                truncated = True
                continue
            parent = relative.parent.as_posix()
            if parent not in directories and len(directories) >= max_dirs:
                truncated = True
                continue
            directories[parent] = directories.get(parent, 0) + 1
            total_files += 1
        return self._observation(
            invocation_id,
            "list_tree",
            ObservationStatus.SUCCEEDED,
            data={
                "root": relative_root,
                "directories": [{"path": name, "files": count} for name, count in sorted(directories.items())],
                "total_files": total_files,
                "truncated": truncated,
            },
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=truncated,
        )

    def _delete_path(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """Remove ONE file, or a directory only when `recursive` is stated.

        The non-recursive default is the whole safety design: the destructive case
        cannot be reached by a call that merely names a directory path. The
        confinement and sensitive-path checks are the same ones `apply_patch`
        already applies, so a delete can never reach outside the repo root or
        touch a credential-shaped path.
        """
        guard = self._execution_guard(invocation_id, "delete_path")
        if guard is not None:
            return guard
        started = time.perf_counter()
        target, relative = self._resolve_path(args["path"])
        if self._is_sensitive_path(relative):
            raise PermissionError(f"sensitive path denied: {relative}")
        if not target.exists():
            return self._observation(invocation_id, "delete_path", ObservationStatus.FAILED, error_class="NOT_FOUND")
        recursive = bool(args.get("recursive", False))
        if target.is_dir():
            if not recursive:
                return self._observation(
                    invocation_id,
                    "delete_path",
                    ObservationStatus.DENIED,
                    error_class="RECURSIVE_REQUIRED",
                    data={"message": f"{relative} is a directory; pass recursive=true to remove it"},
                )
            removals = sorted(p.relative_to(self.repo_root).as_posix() for p in target.rglob("*") if p.is_file())
            shutil.rmtree(target)
        else:
            removals = [relative]
            target.unlink()
        return self._observation(
            invocation_id,
            "delete_path",
            ObservationStatus.SUCCEEDED,
            data={"path": relative, "removed": removals, "recursive": recursive},
            affected_files=removals,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    def _move_path(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """Relocate one file or directory inside the workspace.

        Both endpoints are resolved (so a rename cannot be used to escape the repo
        root) and both are sensitive-checked -- unlike `apply_patch`, whose
        historical ordering checked only the source of a rename. An existing
        destination is refused rather than silently overwritten, so a move cannot
        destroy work that the caller did not name.
        """
        guard = self._execution_guard(invocation_id, "move_path")
        if guard is not None:
            return guard
        started = time.perf_counter()
        source, source_relative = self._resolve_path(args["path"])
        destination, destination_relative = self._resolve_path(args["new_path"])
        for relative in (source_relative, destination_relative):
            if self._is_sensitive_path(relative):
                raise PermissionError(f"sensitive path denied: {relative}")
        if not source.exists():
            return self._observation(invocation_id, "move_path", ObservationStatus.FAILED, error_class="NOT_FOUND")
        if destination.exists():
            return self._observation(
                invocation_id,
                "move_path",
                ObservationStatus.DENIED,
                error_class="DESTINATION_EXISTS",
                data={"message": f"{destination_relative} already exists; refusing to overwrite it"},
            )
        destination.parent.mkdir(parents=True, exist_ok=True)
        moved = (
            sorted(p.relative_to(self.repo_root).as_posix() for p in source.rglob("*") if p.is_file())
            if source.is_dir()
            else [source_relative]
        )
        shutil.move(str(source), str(destination))
        return self._observation(
            invocation_id,
            "move_path",
            ObservationStatus.SUCCEEDED,
            data={"from": source_relative, "to": destination_relative, "moved": moved},
            affected_files=moved,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    def _read_file(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "read_file")
        if guard is not None:
            return guard
        started = time.perf_counter()
        path, relative = self._resolve_path(args["path"])
        if self._is_sensitive_path(relative):
            return self._observation(invocation_id, "read_file", ObservationStatus.DENIED, error_class="POLICY_DENIED")
        if not path.is_file():
            return self._observation(invocation_id, "read_file", ObservationStatus.FAILED, error_class="NOT_FOUND")
        text, content_hash = self._read_text(path)
        start_line = int(args.get("start_line", 1))
        max_lines = min(int(args.get("max_lines", 200)), self.max_read_lines)
        end_line = args.get("end_line")
        if start_line < 1 or max_lines <= 0:
            raise ValueError("invalid line range")
        lines = text.splitlines()
        stop = int(end_line) if end_line is not None else start_line + max_lines - 1
        if stop < start_line:
            raise ValueError("end_line precedes start_line")
        # Run-local read economy (beta R1, 2026-09-11): re-reading an UNCHANGED
        # range returns a compact receipt instead of the full text. Real models
        # re-read dozens of files while thinking; without this the conversation
        # zone explodes, compaction collapses it, and the model loses the one
        # failed-test payload it needs to act. The evidence ref stays identical,
        # so completion evidence is unaffected. The cache lives on the per-run
        # runtime only -- no cross-run state, no authority change.
        range_key = (relative, content_hash, start_line, min(stop, len(lines)))
        previous = self._read_receipts.get(range_key)
        if previous is not None:
            return self._observation(
                invocation_id,
                "read_file",
                ObservationStatus.SUCCEEDED,
                data={
                    "path": relative,
                    "unchanged_since": previous,
                    "content_hash": content_hash,
                    "start_line": start_line,
                    "end_line": min(stop, len(lines)),
                    "note": "file unchanged since your last read of this range; the earlier observation still holds",
                },
                duration_ms=int((time.perf_counter() - started) * 1000),
                evidence_refs=[f"file:{relative}#{content_hash}:{start_line}-{min(stop, len(lines))}"],
            )
        self._read_receipts[range_key] = invocation_id
        selected = lines[start_line - 1 : stop]
        truncated = stop < len(lines)
        selected_line_count = len(selected)
        selected, byte_truncated = self._limit_lines_by_bytes(selected)
        truncated = truncated or byte_truncated or max_lines < int(args.get("max_lines", 200))
        numbered = "\n".join(f"{index}: {self._redact_text(line)}" for index, line in enumerate(selected, start=start_line))
        data = {
            "path": relative,
            "text": numbered,
            "content_hash": content_hash,
            "start_line": start_line,
            "end_line": min(stop, len(lines)),
        }
        if byte_truncated:
            # UPG9.3: line-unit truncation facts when the byte budget clipped
            # the range (the read marker is the line numbering itself; the
            # machine facts live here).
            data["output_truncation"] = self._truncation_meta(
                True, len(selected), selected_line_count, unit="lines"
            )
        return self._observation(
            invocation_id,
            "read_file",
            ObservationStatus.SUCCEEDED,
            data=data,
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=truncated,
            evidence_refs=[f"file:{relative}#{content_hash}:{start_line}-{min(stop, len(lines))}"],
        )

    # WP21 (OPT22): search-side scan bounds. The old search walked the WHOLE
    # tree materialized+sorted, then read and hashed every file COMPLETELY
    # before the sensitive-path check -- unbounded work whose cost grows with
    # the repository, not with the query. The bounds below are instance
    # clamps: a scan touches at most this many files and at most this many
    # bytes per file (an oversized file is SKIPPED and counted, never
    # partially hashed -- a partial hash would be a fake identity).
    MAX_SEARCH_SCAN_FILES = 20_000
    MAX_SEARCH_FILE_BYTES = 1_048_576
    MAX_SEARCH_SCAN_DIRS = 20_000
    MAX_SEARCH_SCAN_ENTRIES = 40_000
    MAX_SEARCH_DEPTH = 64

    def _search_path_allowed(self, path: Path) -> bool:
        """Reject links and recheck the real repository boundary before a read."""
        try:
            relative = path.relative_to(self.repo_root)
            current = self.repo_root
            for part in relative.parts:
                if part in SEARCH_EXCLUDED_DIRS or self._is_sensitive_path(part):
                    return False
                current = current / part
                if current.is_symlink() or current.is_junction():
                    return False
            path.resolve(strict=True).relative_to(self.repo_root)
        except (OSError, RuntimeError, ValueError):
            return False
        return True

    def _iter_search_files(self, root: Path, stats: dict[str, int]) -> Iterable[Path]:
        """Bounded, prefiltered file walk for the search tool (WP21).

        - Excluded/sensitive DIRECTORY names are skipped DURING the walk
          (never descended), and sensitive file names are skipped BEFORE any
          read -- the pre-WP21 code fully read+hashed sensitive files and
          then discarded them, which both leaked work and widened the scan.
        - Yields at most ``MAX_SEARCH_SCAN_FILES`` files; the walk itself is
          lazy (per-directory ``os.scandir``, each directory's entries
          sorted), so a huge tree costs what the caps allow, not what the
          tree contains.
        - Order: per-directory sorted depth-first. For corpora without
          prefix-edge names (a file name that sorts between a directory name
          and its children) this equals the old global-sorted order; match
          identity is (path, line) either way.
        - ``stats`` accumulates the machine facts the observation reports.
        """
        if not self._search_path_allowed(root):
            stats["skipped_unsafe"] += 1
            return
        if root.is_file():
            if self._search_cancelled is not None and self._search_cancelled():
                stats["cancelled"] = 1
                return
            if stats["files_scanned"] >= self.MAX_SEARCH_SCAN_FILES:
                stats["scan_truncated"] = 1
                return
            stats["files_scanned"] += 1
            yield root
            return
        stack = [root]
        visited: set[tuple[int, int]] = set()
        while stack:
            if self._search_cancelled is not None and self._search_cancelled():
                stats["cancelled"] = 1
                return
            directory = stack.pop()
            if not self._search_path_allowed(directory):
                stats["skipped_unsafe"] += 1
                continue
            if stats["dirs_scanned"] >= self.MAX_SEARCH_SCAN_DIRS:
                stats["scan_truncated"] = 1
                return
            if len(directory.relative_to(root).parts) > self.MAX_SEARCH_DEPTH:
                stats["scan_truncated"] = 1
                continue
            try:
                state = directory.stat()
                identity = (state.st_dev, state.st_ino)
                if identity in visited:
                    stats["skipped_unsafe"] += 1
                    continue
                visited.add(identity)
                stats["dirs_scanned"] += 1
                children: list[Path] = []
                for child in directory.iterdir():
                    if self._search_cancelled is not None and self._search_cancelled():
                        stats["cancelled"] = 1
                        return
                    if stats["entries_scanned"] >= self.MAX_SEARCH_SCAN_ENTRIES:
                        # Do not publish an arbitrary filesystem-order prefix as
                        # a complete, deterministically sorted directory scan.
                        stats["scan_truncated"] = 1
                        return
                    stats["entries_scanned"] += 1
                    children.append(child)
                children.sort(key=lambda p: p.name)
            except OSError:
                continue
            dirs: list[Path] = []
            for child in children:
                if self._search_cancelled is not None and self._search_cancelled():
                    stats["cancelled"] = 1
                    return
                if child.name in SEARCH_EXCLUDED_DIRS or self._is_sensitive_path(child.name):
                    stats["skipped_sensitive"] += 1
                    continue
                if not self._search_path_allowed(child):
                    stats["skipped_unsafe"] += 1
                    continue
                if child.is_dir():
                    dirs.append(child)
                    continue
                if not child.is_file():
                    stats["skipped_unsafe"] += 1
                    continue
                if stats["files_scanned"] >= self.MAX_SEARCH_SCAN_FILES:
                    stats["scan_truncated"] = 1
                    return
                stats["files_scanned"] += 1
                yield child
            stack.extend(reversed(dirs))

    def _search(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "search")
        if guard is not None:
            return guard
        started = time.perf_counter()
        query = args.get("query")
        self._validate_search_query(query)
        root, _ = self._resolve_path(args.get("path", "."))
        mode = args.get("mode", "literal")
        max_matches = min(int(args.get("max_matches", 100)), self.max_search_matches)
        if mode not in ("literal", "regex") or max_matches <= 0:
            raise ValueError("invalid search options")
        pattern = re.compile(query) if mode == "regex" else None
        matches: list[dict[str, Any]] = []
        stats = {"files_scanned": 0, "bytes_read": 0, "skipped_sensitive": 0,
                 "skipped_unsafe": 0, "dirs_scanned": 0, "entries_scanned": 0,
                 "skipped_oversized": 0, "cancelled": 0, "scan_truncated": 0}
        for path in self._iter_search_files(root, stats):
            if not self._search_path_allowed(path):
                stats["skipped_unsafe"] += 1
                continue
            try:
                size = path.stat().st_size
                if size > self.MAX_SEARCH_FILE_BYTES:
                    stats["skipped_oversized"] += 1
                    continue
                text, content_hash = self._read_text(path)
            except (UnicodeDecodeError, OSError):
                continue
            stats["bytes_read"] += size
            relative = path.relative_to(self.repo_root).as_posix()
            for line_number, line in enumerate(text.splitlines(), start=1):
                found = bool(pattern.search(line)) if pattern else query in line
                if found:
                    matches.append({"path": relative, "line": line_number, "text": self._redact_text(line), "content_hash": content_hash})
                    if len(matches) >= max_matches:
                        break
            if len(matches) >= max_matches:
                break
        truncated = len(matches) >= max_matches or bool(stats["scan_truncated"] or stats["cancelled"])
        return self._observation(
            invocation_id,
            "search",
            ObservationStatus.SUCCEEDED,
            # WP21: the scan facts ride with the result -- what was scanned,
            # what was skipped and why, so "no matches" is distinguishable
            # from "the scan was bounded before it got there".
            data={"matches": matches, "truncated": truncated, "search_stats": stats},
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=truncated,
            evidence_refs=[f"search:{query}"],
        )

    def _apply_patch(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "apply_patch")
        if guard is not None:
            return guard
        started = time.perf_counter()
        changes = args.get("changes")
        if not isinstance(changes, list) or not changes:
            raise ValueError("changes must be a non-empty list")
        changes = [self._normalize_change(change) for change in changes]
        prepared: list[tuple[str, str, Path, bytes | None, bytes]] = []
        affected: list[str] = []
        try:
            for change in changes:
                op, raw_path = self._patch_change_header(change)
                path, relative = self._resolve_path(raw_path)
                if self._is_sensitive_path(relative):
                    raise PermissionError(f"sensitive path denied: {relative}")
                before = path.read_bytes() if path.exists() else None
                if op == "create":
                    if before is not None:
                        raise ValueError(f"path already exists: {relative}")
                    content = change.get("content")
                    if content is None:
                        # real models reach for other natural field names; accept
                        # the common aliases instead of failing them blind (a
                        # repeated PATCH_CONFLICT here blocks the whole task)
                        for alias in ("text", "new_content", "new_lines"):
                            if change.get(alias) is not None:
                                content = change[alias]
                                break
                    if isinstance(content, list):
                        content = "\n".join(str(line) for line in content)
                    if not isinstance(content, str):
                        sent = ", ".join(sorted(str(key) for key in change))
                        raise ValueError(
                            f"create requires a 'content' string (op=create, path={relative}); keys you sent: {sent}"
                        )
                    after = content.encode("utf-8")
                elif op == "update":
                    if before is None:
                        raise ValueError(f"path does not exist: {relative}")
                    expected_hash = change.get("expected_hash")
                    actual_hash = hashlib.sha256(before).hexdigest()
                    if expected_hash != actual_hash:
                        return self._observation(
                            invocation_id,
                            "apply_patch",
                            ObservationStatus.DENIED,
                            error_class="STALE_BASELINE",
                            data={"path": relative, "expected_hash": expected_hash, "actual_hash": actual_hash},
                            duration_ms=int((time.perf_counter() - started) * 1000),
                        )
                    old_lines = change.get("old_lines")
                    new_lines = change.get("new_lines")
                    if not isinstance(old_lines, list) or not isinstance(new_lines, list):
                        raise ValueError("update requires old_lines and new_lines")
                    after = self._replace_lines(before, old_lines, new_lines)
                elif op == "delete":
                    if before is None:
                        raise ValueError(f"path does not exist: {relative}")
                    if change.get("expected_hash") != hashlib.sha256(before).hexdigest():
                        raise ValueError(f"stale delete: {relative}")
                    after = b""
                elif op == "rename":
                    if before is None:
                        raise ValueError(f"path does not exist: {relative}")
                    if change.get("expected_hash") != hashlib.sha256(before).hexdigest():
                        raise ValueError(f"stale rename: {relative}")
                    destination, destination_relative = self._resolve_path(change["new_path"])
                    if destination.exists():
                        raise ValueError(f"rename destination exists: {destination_relative}")
                    prepared.append((op, relative, path, before, before))
                    affected.extend([relative, destination_relative])
                    continue
                else:
                    raise ValueError(f"unsupported patch operation: {op}")
                prepared.append((op, relative, path, before, after))
                affected.append(relative)
        except PermissionError as exc:
            return self._observation(invocation_id, "apply_patch", ObservationStatus.DENIED, error_class="POLICY_DENIED", data={"message": str(exc)})
        except ValueError as exc:
            return self._observation(invocation_id, "apply_patch", ObservationStatus.FAILED, error_class="PATCH_CONFLICT", data={"message": str(exc)})

        results: list[dict[str, Any]] = []
        try:
            for op, relative, path, before, after in prepared:
                if op == "create":
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(after)
                elif op == "update":
                    path.write_bytes(after)
                elif op == "delete":
                    path.unlink()
                elif op == "rename":
                    destination, destination_relative = self._resolve_path(next(c["new_path"] for c in changes if c["path"] == relative and c["op"] == "rename"))
                    path.rename(destination)
                    results.append({"path": relative, "new_path": destination_relative, "before_hash": hashlib.sha256(before or b"").hexdigest()})
                    continue
                results.append({"path": relative, "before_hash": hashlib.sha256(before or b"").hexdigest() if before is not None else None, "after_hash": hashlib.sha256(after).hexdigest()})
        except OSError as exc:
            return self._observation(
                invocation_id,
                "apply_patch",
                ObservationStatus.OUTCOME_UNKNOWN,
                error_class="STORAGE_ERROR",
                data={"message": str(exc), "prepared": results},
                duration_ms=int((time.perf_counter() - started) * 1000),
                side_effect_outcome=SideEffectOutcome.PARTIAL if results else SideEffectOutcome.UNKNOWN,
                affected_files=affected,
            )
        # Post-patch state evidence: one file ref per affected path carrying the
        # NEW content hash, so evidence binding reflects the claimed artifact
        # instead of a pre-patch read. File refs precede the patch ref so a
        # "file:<path>" request binds the hashed locator, not the patch one.
        # The grammar is `settlement.file_locator` (R9 C2-R2A): the same owner the
        # external settlement seam emits through, so an internally patched file and
        # an externally settled write spell their locators identically.
        evidence: list[str] = [
            file_locator(item["path"], item["after_hash"])
            for item in results
            if item.get("after_hash")
        ]
        evidence.extend(f"patch:{relative}" for relative in affected)
        return self._observation(
            invocation_id,
            "apply_patch",
            ObservationStatus.SUCCEEDED,
            data={"changes": results},
            duration_ms=int((time.perf_counter() - started) * 1000),
            side_effect_outcome=SideEffectOutcome.APPLIED,
            affected_files=affected,
            evidence_refs=evidence,
        )

    @staticmethod
    def _replace_lines(before: bytes, old_lines: list[str], new_lines: list[str]) -> bytes:
        text = before.decode("utf-8")
        newline = "\r\n" if "\r\n" in text else "\n"
        trailing = text.endswith(("\n", "\r"))
        lines = text.splitlines()
        old = [str(line) for line in old_lines]
        positions = [index for index in range(len(lines) - len(old) + 1) if lines[index : index + len(old)] == old]
        if len(positions) != 1:
            raise ValueError("patch context must match exactly once")
        index = positions[0]
        replaced = lines[:index] + [str(line) for line in new_lines] + lines[index + len(old) :]
        output = newline.join(replaced)
        return (output + newline if trailing else output).encode("utf-8")

    @staticmethod
    def _normalize_change(change: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(change)
        if normalized.get("op") in APPLY_PATCH_OPERATION_ALIASES:
            normalized["op"] = APPLY_PATCH_OPERATION_ALIASES[normalized["op"]]
        if "old_string" in normalized and "old_lines" not in normalized:
            normalized["old_lines"] = str(normalized.pop("old_string")).splitlines()
        if "new_string" in normalized and "new_lines" not in normalized:
            normalized["new_lines"] = str(normalized.pop("new_string")).splitlines()
        for key in ("old_lines", "new_lines"):
            if isinstance(normalized.get(key), list):
                expanded: list[str] = []
                for line in normalized[key]:
                    parts = str(line).splitlines()
                    if not parts:
                        parts = [""]
                    expanded.extend(re.sub(r"^\s*\d+:\s?", "", part) for part in parts)
                normalized[key] = expanded
        return normalized

    def _run_command(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "run_command")
        if guard is not None:
            return guard
        argv = args.get("argv")
        self._validate_command_argv(argv)
        # Tool-UX fix (G campaign, 2026-09-11): a bare `python` argv[0] on
        # Windows resolves through the App Paths registry, which can point at
        # an interpreter without the project's dependencies (pytest/pydantic)
        # regardless of PATH. Route bare python names to the interpreter that
        # is actually running Veritas -- the exact environment that is known
        # to satisfy the project. Explicit absolute paths are untouched.
        import sys as _sys

        if argv[0] in {"python", "python3", "py"}:
            argv = [_sys.executable, *argv[1:]]
        cwd, relative_cwd = self._resolve_path(args.get("cwd", "."))
        if not cwd.is_dir():
            return self._observation(invocation_id, "run_command", ObservationStatus.FAILED, error_class="NOT_FOUND")
        timeout_s = self._effective_timeout(
            "run_command", min(int(args.get("timeout_s", 60)), self.max_command_timeout_s)
        )
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        started = time.perf_counter()
        try:
            if self.cancel_predicate is not None:
                # G3 increment 2 (ADR-0055): the operator's cancellation is polled
                # while the child runs; a kill mid-flight reports UNKNOWN, not a
                # verdict the run cannot honestly make.
                completed = run_bounded_cancellable(
                    argv,
                    cancel_predicate=self.cancel_predicate,
                    cwd=str(cwd),
                    timeout_s=timeout_s,
                    env=self._safe_environment(),
                    stdin_devnull=True,
                    isolate=process_tree.isolation_required(),
                )
            else:
                completed = run_bounded(
                    argv,
                    cwd=str(cwd),
                    timeout_s=timeout_s,
                    env=self._safe_environment(),
                    stdin_devnull=True,
                    # P1 wiring: this is the agent-driven command boundary. Whether a
                    # child MUST be confined to a job object is policy
                    # (`VERITAS_COMMAND_ISOLATION`), not a per-call choice, so it is
                    # resolved here and never passed in from the model.
                    isolate=process_tree.isolation_required(),
                )
        except (process_tree.ProcessTreeIsolationError, process_tree.IsolationPolicyError) as exc:
            # The policy says this child must be in a job object and that could
            # not be established. `run_bounded` creates the job BEFORE `Popen`,
            # so no child ran at all: refuse, and never fall back to running the
            # command unisolated ("失败不降级为全权限"). A DENIED command leaves
            # no fresh verification evidence, so the task cannot silently finish
            # on an unconfined execution either.
            return self._observation(
                invocation_id,
                "run_command",
                ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={
                    "argv": argv,
                    "cwd": relative_cwd,
                    "message": (
                        "command execution refused: process-tree isolation is required but "
                        f"could not be established ({exc})"
                    ),
                    "hint": (
                        "Isolation is a policy boundary, not a per-command option. Only set "
                        f"{process_tree.ISOLATION_ENV_VAR}=off if you accept running commands with "
                        "no process-tree confinement."
                    ),
                },
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        if getattr(completed, "cancelled", False):
            # the operator ended it mid-flight; whether the effect landed is unknown
            return self._observation(
                invocation_id,
                "run_command",
                ObservationStatus.OUTCOME_UNKNOWN,
                error_class="CANCELLED",
                side_effect_outcome=SideEffectOutcome.UNKNOWN,
                data={"message": "command was cancelled while running; whether its effect landed is unknown"},
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        if completed.timed_out:
            timeout_stdout, timeout_stdout_truncated, timeout_stdout_kept, timeout_stdout_total = self._limit_output(
                self._redact_text(completed.stdout), self._effective_output_bytes("run_command"), invocation_id=invocation_id
            )
            timeout_stderr, timeout_stderr_truncated, timeout_stderr_kept, timeout_stderr_total = self._limit_output(
                self._redact_text(completed.stderr), self._effective_output_bytes("run_command"), invocation_id=invocation_id
            )
            timeout_truncated = timeout_stdout_truncated or timeout_stderr_truncated
            timeout_data = {
                "argv": argv,
                "cwd": relative_cwd,
                "stdout": timeout_stdout,
                "stderr": timeout_stderr,
                # Tool-UX hardening: an unknown outcome with no guidance caused
                # a real beta run to die here (G6-TaskA-att1). State the applied
                # timeout and the escape hatch explicitly.
                "timeout_s": timeout_s,
                "hint": (
                    f"This command exceeded timeout_s={timeout_s}s and produced no exit code, so its outcome is "
                    f"unknown. If the command legitimately needs longer, retry with a larger timeout_s "
                    f"(up to {self.max_command_timeout_s}s). Re-running it with the same timeout will time out again."
                ),
            }
            if timeout_truncated:
                timeout_data["output_truncation"] = self._truncation_meta(
                    True,
                    timeout_stdout_kept + timeout_stderr_kept,
                    timeout_stdout_total + timeout_stderr_total,
                    artifact_id=self._artifact_pointer_for(invocation_id),
                )
            return self._observation(
                invocation_id,
                "run_command",
                ObservationStatus.OUTCOME_UNKNOWN,
                error_class="TIMEOUT",
                data=timeout_data,
                duration_ms=int((time.perf_counter() - started) * 1000),
                side_effect_outcome=SideEffectOutcome.UNKNOWN,
            )
        stdout, stdout_truncated, stdout_kept, stdout_total = self._limit_output(
            self._redact_text(completed.stdout), self._effective_output_bytes("run_command"), invocation_id=invocation_id
        )
        stderr, stderr_truncated, stderr_kept, stderr_total = self._limit_output(
            self._redact_text(completed.stderr), self._effective_output_bytes("run_command"), invocation_id=invocation_id
        )
        output_truncated = stdout_truncated or stderr_truncated
        success = completed.returncode == 0
        data = {
            "argv": argv,
            "cwd": relative_cwd,
            "stdout": stdout,
            "stderr": stderr,
        }
        if output_truncated:
            data["output_truncation"] = self._truncation_meta(
                True, stdout_kept + stderr_kept, stdout_total + stderr_total,
                artifact_id=self._artifact_pointer_for(invocation_id),
            )
        return self._observation(
            invocation_id,
            "run_command",
            ObservationStatus.SUCCEEDED if success else ObservationStatus.FAILED,
            error_class=None if success else "PROCESS_FAILED",
            data=data,
            exit_code=completed.returncode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=output_truncated,
            side_effect_outcome=SideEffectOutcome.UNKNOWN,
        )

    def _git_status(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "git_status")
        if guard is not None:
            return guard
        return self._git_command(invocation_id, "git_status", ["status", "--short", "--branch"])

    def _git_diff(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "git_diff")
        if guard is not None:
            return guard
        command = ["diff", "--no-ext-diff", "--binary"]
        return self._git_command(invocation_id, "git_diff", command)

    def _git_command(self, invocation_id: str, tool: str, git_args: list[str]) -> Observation:
        started = time.perf_counter()
        environment = self._safe_environment()
        # Scope git to the workspace: without this, a workspace that is merely a
        # sub-directory of an outer repository would report the outer repo's tree.
        environment["GIT_CEILING_DIRECTORIES"] = str(self.repo_root.parent)
        completed = run_bounded(
            ["git", *git_args],
            cwd=str(self.repo_root),
            timeout_s=30,
            env=environment,
            stdin_devnull=True,
        )
        if completed.timed_out or completed.returncode in (127, 128):
            return self._observation(invocation_id, tool, ObservationStatus.FAILED, error_class="ENVIRONMENT_MISSING", data={"message": completed.stderr[:500] or "git unavailable"})
        stdout, stdout_truncated, stdout_kept, stdout_total = self._limit_output(
            self._redact_text(completed.stdout), self.max_diff_output_bytes, invocation_id=invocation_id
        )
        stderr, stderr_truncated, stderr_kept, stderr_total = self._limit_output(
            self._redact_text(completed.stderr), self.max_diff_output_bytes, invocation_id=invocation_id
        )
        output_truncated = stdout_truncated or stderr_truncated
        status = ObservationStatus.SUCCEEDED if completed.returncode == 0 else ObservationStatus.FAILED
        data = {"stdout": stdout, "stderr": stderr}
        if output_truncated:
            data["output_truncation"] = self._truncation_meta(
                True, stdout_kept + stderr_kept, stdout_total + stderr_total,
                artifact_id=self._artifact_pointer_for(invocation_id),
            )
        return self._observation(
            invocation_id,
            tool,
            status,
            error_class=None if status == ObservationStatus.SUCCEEDED else "PROCESS_FAILED",
            data=data,
            exit_code=completed.returncode,
            duration_ms=int((time.perf_counter() - started) * 1000),
            truncated=output_truncated,
        )

    def _run_tests(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "run_tests")
        if guard is not None:
            return guard
        commands = args.get("commands")
        self._validate_run_tests_commands(commands)
        results = []
        all_passed = True
        for command in commands:
            self._validate_test_command(command)
            # test suites legitimately take minutes on a cold checkout; the
            # default gives them room up to the same cap run_command allows
            # Each per-command run is an INTERNAL delegation inside this one
            # authorized invocation (the commands were authorized as a whole),
            # so it carries a delegation receipt rather than deciding anything.
            sub_invocation_id = f"{invocation_id}-test-{len(results)}"
            self._issue_delegation_receipt(sub_invocation_id, "run_command")
            try:
                observation = self._run_command(
                    sub_invocation_id,
                    {"argv": command, "cwd": args.get("cwd", "."), "timeout_s": args.get("timeout_s", 300)},
                )
            finally:
                self._discard_receipt(sub_invocation_id)
            results.append({"argv": command, "status": observation.status, "exit_code": observation.exit_code, "data": observation.data, "error_class": observation.error_class})
            all_passed = all_passed and observation.status == ObservationStatus.SUCCEEDED
        return self._observation(
            invocation_id,
            "run_tests",
            ObservationStatus.SUCCEEDED if all_passed else ObservationStatus.FAILED,
            error_class=None if all_passed else "TEST_FAILED",
            data={"results": results},
            side_effect_outcome=SideEffectOutcome.UNKNOWN,
        )

    def _delegate_subagent(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """ADR-0048: hand ONE read-only work unit to a subagent.

        The model supplies ONLY the brief. Everything that would be a privilege
        is supplied by the injected bridge, which the runner owns:

            subagent provider  from a factory configured before the run
            budget slice       derived, never the parent budget
            profile            constructed by subagent.forced_read_only_profile()

        `DelegationRequest` is `extra="forbid"`, so a brief carrying `profile`
        or `capability` is refused before any record exists.

        The result is CANDIDATE EVIDENCE (ADR-0029 §决策 3): a DelegationFact
        with a hash-locked result and a DELEGATION_ status. Nothing here writes
        an observation, a verification input, a criterion or a terminal state.
        """
        guard = self._execution_guard(invocation_id, "delegate_subagent")
        if guard is not None:
            return guard

        if self._delegation_bridge is None:
            # Unavailable, NOT unsafe: an unconfigured runtime must never mint a
            # child agent with an implicit provider or an implicit budget.
            return self._observation(
                invocation_id,
                "delegate_subagent",
                ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={"message": "delegation is not configured for this run (no delegation bridge)"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )

        brief = args.get("brief")
        if not isinstance(brief, dict):
            return self._observation(
                invocation_id,
                "delegate_subagent",
                ObservationStatus.FAILED,
                error_class="INVALID_ARGUMENTS",
                data={"message": "delegate_subagent requires a 'brief' object"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        # A brief that tries to name its own authority is refused up front --
        # the same words DelegationRequest would reject, caught here so the
        # refusal is attributable to the tool call rather than to a deep API.
        for forbidden in ("profile", "capability", "permissions", "parent_budget"):
            if forbidden in brief:
                return self._observation(
                    invocation_id,
                    "delegate_subagent",
                    ObservationStatus.DENIED,
                    error_class="POLICY_DENIED",
                    data={"message": f"a delegation brief must not carry {forbidden!r}"},
                    side_effect_outcome=SideEffectOutcome.NONE,
                )

        try:
            fact = self._delegation_bridge(brief)
        except Exception as exc:  # noqa: BLE001 - a refusal is a result, not a crash
            return self._observation(
                invocation_id,
                "delegate_subagent",
                ObservationStatus.FAILED,
                error_class="DELEGATION_REFUSED",
                data={"message": f"{type(exc).__name__}: {exc}"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )

        return self._observation(
            invocation_id,
            "delegate_subagent",
            ObservationStatus.SUCCEEDED,
            error_class=None,
            data={"delegation": fact},
            # The subagent ran under a FORCED pure-read profile, so this
            # invocation's own side effect is NONE. Whatever it produced is
            # candidate evidence carried in the fact, not a settled effect.
            side_effect_outcome=SideEffectOutcome.NONE,
        )

    def _web_fetch(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """ADR-0049: fetch one URL under the outbound discipline.

        Reaching here means authorize() already allowed it -- which, by default,
        it does not: no NETWORK rule means DENIED under a v2 profile, and
        allow_network defaults to False in legacy mode. So this handler is only
        reachable when someone deliberately opened outbound access.
        """
        guard = self._execution_guard(invocation_id, "web_fetch")
        if guard is not None:
            return guard

        url = args.get("url")
        if not isinstance(url, str) or not url:
            return self._observation(
                invocation_id, "web_fetch", ObservationStatus.FAILED,
                error_class="INVALID_ARGUMENTS",
                data={"message": "web_fetch requires a 'url' string"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        try:
            result = net_fetch(
                url,
                limits=self._net_limits(),
                get=self._net_transport,
                redact=self._redact_text,
                # The SSRF check and the connection must use the same resolution;
                # an injected resolver keeps a test or a host resolver from
                # changing the answer between the two.
                resolver=getattr(self, "net_resolver", None),
            )
        except NetworkRefused as exc:
            return self._observation(
                invocation_id, "web_fetch", ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={"message": str(exc)},
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        return self._observation(
            invocation_id, "web_fetch", ObservationStatus.SUCCEEDED,
            error_class=None, data=result,
            side_effect_outcome=SideEffectOutcome.NONE,
        )

    def _web_search(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """ADR-0049: search the web.

        Declared but NOT wired to a provider: shipping a search tool requires
        choosing (and paying for, and rate-limiting) a backend, which is an
        owner decision -- ADR-0038's external-provider posture. Refusing with a
        clear reason is honest; returning fabricated "results" would not be.
        """
        guard = self._execution_guard(invocation_id, "web_search")
        if guard is not None:
            return guard
        return self._observation(
            invocation_id, "web_search", ObservationStatus.FAILED,
            error_class="UNAVAILABLE",
            data={
                "message": (
                    "web_search is declared but has no configured backend; "
                    "choose one under ADR-0038 before enabling it"
                ),
                "query": args.get("query"),
            },
            side_effect_outcome=SideEffectOutcome.NONE,
        )

    def _jobs(self) -> "JobRegistry":
        """The run's job registry, created on first use.

        One registry per ToolRuntime, so a job is owned by exactly one run and
        `shutdown()` can reach every job that run started.
        """
        registry = getattr(self, "_job_registry", None)
        if registry is None:
            registry = JobRegistry()
            self._job_registry = registry
        return registry

    def _job_observation(self, invocation_id: str, tool: str, status, error_class, data) -> Observation:
        """Every job tool settles with side_effect_outcome=UNKNOWN.

        ADR-0050 §决策 1: an effect that cannot be decided is a FIRST-CLASS
        result. Starting a job returns before it has done anything observable,
        and killing one does not prove it did nothing -- so neither may claim
        APPLIED, and neither may claim NONE. UNKNOWN is the honest verdict, and
        the product already has the vocabulary for it.
        """
        return self._observation(
            invocation_id, tool, status, error_class=error_class, data=data,
            side_effect_outcome=SideEffectOutcome.UNKNOWN,
        )

    def _job_start(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "job_start")
        if guard is not None:
            return guard
        argv = args.get("argv")
        if isinstance(argv, str):
            argv = [argv]
        try:
            record = self._jobs().start(argv, cwd=args.get("cwd"))
        except JobsRefused as exc:
            return self._job_observation(
                invocation_id, "job_start", ObservationStatus.DENIED,
                "POLICY_DENIED", {"message": str(exc)},
            )
        except (KeyError, TypeError, ValueError) as exc:
            return self._job_observation(
                invocation_id, "job_start", ObservationStatus.FAILED,
                "INVALID_ARGUMENTS", {"message": str(exc)},
            )
        return self._job_observation(
            invocation_id, "job_start", ObservationStatus.SUCCEEDED, None,
            {
                "job": record,
                # Stated where the model reads it, so the honest verdict is not
                # buried in a metric: this run has NOT established any effect.
                "note": "the job has started; its effect is UNKNOWN until it is observed to have landed",
            },
        )

    def _job_list(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "job_list")
        if guard is not None:
            return guard
        return self._job_observation(
            invocation_id, "job_list", ObservationStatus.SUCCEEDED, None,
            {"jobs": self._jobs().list()},
        )

    def _job_output(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "job_output")
        if guard is not None:
            return guard
        job_id = args.get("job_id")
        try:
            record = self._jobs().output(job_id, tail_bytes=args.get("tail_bytes"))
        except JobsRefused as exc:
            return self._job_observation(
                invocation_id, "job_output", ObservationStatus.FAILED,
                "UNKNOWN_JOB", {"message": str(exc)},
            )
        return self._job_observation(
            invocation_id, "job_output", ObservationStatus.SUCCEEDED, None,
            {
                "job": record,
                # Same reason as job_start: output is MATERIAL, not evidence.
                "note": "job output is material, not evidence; it does not establish that any effect landed",
            },
        )

    def _job_kill(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        guard = self._execution_guard(invocation_id, "job_kill")
        if guard is not None:
            return guard
        job_id = args.get("job_id")
        try:
            record = self._jobs().kill(job_id)
        except JobsRefused as exc:
            return self._job_observation(
                invocation_id, "job_kill", ObservationStatus.FAILED,
                "UNKNOWN_JOB", {"message": str(exc)},
            )
        return self._job_observation(
            invocation_id, "job_kill", ObservationStatus.SUCCEEDED, None,
            {
                "job": record,
                # Killing is not a claim that nothing happened before the kill.
                "note": "the job was killed; whatever it did before the kill is UNKNOWN",
            },
        )

    def shutdown_jobs(self) -> None:
        """Kill every job this runtime owns. Called when the run ends.

        Exposed so the runner can guarantee no job outlives its run: an orphaned
        background process is exactly the failure the Job Object exists to
        prevent, and it would also keep inherited pipes open.
        """
        registry = getattr(self, "_job_registry", None)
        if registry is not None:
            registry.shutdown()

    def _skill(self, invocation_id: str, args: dict[str, Any]) -> Observation:
        """ADR-0051: return a TRUSTED skill's content as NON_AUTHORITATIVE material.

        Reaching here means authorize() allowed a READ. What this handler can and
        cannot do is the whole point of the ADR:

            CAN    return the content of a skill the OPERATOR enabled
            CANNOT enable anything -- discovery registers skills DISABLED, and
                   `enable(expected_hash=...)` is not reachable from here
            CANNOT put content anywhere authoritative: `SkillMaterial` is
                   NON_AUTHORITATIVE by type, with a constructor-level lock

        With `list=true` it reports what was discovered instead of loading content,
        so a model can find out what exists without pulling any of it into context.
        """
        guard = self._execution_guard(invocation_id, "skill")
        if guard is not None:
            return guard

        if args.get("list"):
            discovered = self.discover_skills()
            return self._observation(
                invocation_id, "skill", ObservationStatus.SUCCEEDED, error_class=None,
                data={
                    "skills": [
                        {
                            "skill_id": entry.get("skill_id"),
                            "registered": entry.get("registered"),
                            "trusted": entry.get("trusted"),
                        }
                        for entry in discovered
                    ],
                    "note": (
                        "discovery registers skills DISABLED; only an operator can enable one, "
                        "so an untrusted entry cannot be loaded"
                    ),
                },
                side_effect_outcome=SideEffectOutcome.NONE,
            )

        skill_id = args.get("skill_id")
        if not isinstance(skill_id, str) or not skill_id:
            return self._observation(
                invocation_id, "skill", ObservationStatus.FAILED,
                error_class="INVALID_ARGUMENTS",
                data={"message": "skill requires a 'skill_id', or list=true to see what exists"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )

        loader = self._skill_loader
        if loader is None:
            return self._observation(
                invocation_id, "skill", ObservationStatus.FAILED,
                error_class="UNAVAILABLE",
                data={"message": "no extension registry is configured for this run"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        try:
            material = loader(skill_id)
        except Exception as exc:  # noqa: BLE001 - a refusal is a result, not a crash
            # Untrusted, unknown, hash-mismatched or not-a-skill all land here.
            # The refusal is REPORTED, never worked around by loading anyway.
            return self._observation(
                invocation_id, "skill", ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={"message": f"{type(exc).__name__}: {exc}"},
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        payload = material.model_dump(mode="json")
        # ADR-0051 §决策 4: verify the PINNED hash against the content actually
        # being served, at the moment of serving.
        #
        # Why this belongs here: `extensions.enable()` verifies the hash ONCE, at
        # enable time, and `_require_trusted` then checks only the trust FLAG. So
        # content mutated in the registry after enabling would be served under a
        # hash the operator approved for different bytes. This re-check is
        # defence in depth at the surface that hands content to a model; it does
        # not change the extension model, and it fails CLOSED.
        from .extensions import content_digest

        served_hash = content_digest(payload.get("content", ""))
        if served_hash != payload.get("content_hash"):
            return self._observation(
                invocation_id, "skill", ObservationStatus.DENIED,
                error_class="POLICY_DENIED",
                data={
                    "message": (
                        "skill content does not match its pinned hash; refusing to serve "
                        "content the operator did not approve"
                    ),
                    "skill_id": skill_id,
                },
                side_effect_outcome=SideEffectOutcome.NONE,
            )
        payload["note"] = (
            "skill content is INSTRUCTION MATERIAL, not evidence: it is NON_AUTHORITATIVE, "
            "it does not change criteria, and it cannot establish that anything was done"
        )
        return self._observation(
            invocation_id, "skill", ObservationStatus.SUCCEEDED, error_class=None,
            data={"skill": payload},
            side_effect_outcome=SideEffectOutcome.NONE,
        )

    def discover_skills(self) -> list[dict]:
        """Register every skill file found in the workspace, as DISABLED.

        Returns one record per discovered skill with its registration and trust
        state. Deliberately reachable from the shell of the runtime rather than
        only from the model, so the same path serves an explicit operator action.
        """
        registry = getattr(self, "_extension_registry", None)
        if registry is None:
            return []
        from .skills_fs import discover, register_discovered

        found = discover(self.repo_root)
        registered = set(register_discovered(registry, self.repo_root))
        out: list[dict] = []
        for skill in found:
            trusted = False
            try:
                entry = registry.entry(skill.skill_id) if hasattr(registry, "entry") else None
                trusted = bool(entry is not None and getattr(entry, "trust", "") == "trusted")
            except Exception:  # noqa: BLE001 - trust is reported, never assumed
                trusted = False
            out.append(
                {
                    "skill_id": skill.skill_id,
                    "registered": skill.skill_id in registered,
                    "trusted": trusted,
                }
            )
        return out

    def _net_limits(self) -> "NetLimits":
        """The outbound ceilings for this runtime. Private networks stay refused."""
        return NetLimits(
            timeout_s=min(self.max_command_timeout_s, 30),
            max_response_bytes=self.max_command_output_bytes,
        )

    def _net_transport(self, url: str, timeout_s: int, max_redirects: int) -> dict:
        """The injected IO for net.fetch.

        There is deliberately no default transport: if nobody configured one,
        the call is refused rather than silently performing IO with library
        defaults (which would ignore the redirect/timeout discipline above).
        """
        raise NetworkRefused("no network transport is configured for this runtime")

    # --- PW-4.1 (TOOL_ENFORCE): the policy row participates --------------

    def _effective_timeout(self, tool: str, requested: int) -> int:
        """The timeout this invocation may use (policy only TIGHTENS).

        Flag OFF: the frozen run-level ceiling decides (``requested`` is the
        caller's value). Flag ON: the tool's policy row AND the runtime's own
        command ceiling are both ceilings, and the minimum wins -- a policy
        row can never widen what the runtime already allows.
        """
        if not getattr(self, "tool_enforce", False):
            return requested
        ceilings = [requested, self.max_command_timeout_s]
        policy = TOOL_POLICY.get(tool)
        if policy is not None:
            ceilings.append(policy.timeout_s)
        return min(ceilings)

    def _effective_output_bytes(self, tool: str, requested: int | None = None) -> int:
        """The output ceiling for this tool (policy only TIGHTENS)."""
        base = self.max_command_output_bytes if requested is None else requested
        if not getattr(self, "tool_enforce", False):
            return base
        policy = TOOL_POLICY.get(tool)
        if policy is None:
            return base
        return min(base, policy.max_output_bytes)

    def _policy_requires_approval(self, tool: str) -> bool:
        """Whether the policy row escalates this tool (flag ON only)."""
        if not getattr(self, "tool_enforce", False):
            return False
        policy = TOOL_POLICY.get(tool)
        return bool(policy is not None and policy.needs_approval)

    def _artifact_pointer_for(self, invocation_id: str | None) -> str | None:
        """The artifact id the injected resolver vouches for, or None.

        PW-1.2: consulted ONLY when output is actually clipped. Any failure
        (no resolver, resolver returns None, resolver raises) degrades to the
        frozen no-pointer notice -- a pointer appears only when the layer that
        owns the artifacts vouches for it.
        """
        if not invocation_id or self._artifact_pointer_resolver is None:
            return None
        try:
            pointer = self._artifact_pointer_resolver(invocation_id)
        except Exception:  # noqa: BLE001 - a broken resolver must not break the tool
            return None
        if isinstance(pointer, str) and pointer:
            return pointer
        return None

    def _limit_output(
        self,
        value: str,
        limit: int | None = None,
        *,
        artifact_id: str | None = None,
        invocation_id: str | None = None,
    ) -> tuple[str, bool, int, int]:
        """Head/tail-keep an oversized output and turn the cut into a recovery
        protocol (UPG9.3): the marker states how much was kept of how much and
        how the full text can be reached. When an artifact record exists the
        marker names it (paginated readback); when none exists it says so --
        a marker that promised a pointer nobody could read would be the fake
        artifact the artifact contract forbids.

        Returns ``(text, truncated, kept_bytes, total_bytes)``; the byte counts
        are true UTF-8 sizes of the shown part and the original, so the notice
        never reports characters as bytes.
        """
        budget = self.max_output_chars if limit is None else min(self.max_output_chars, limit)
        total_bytes = len(value.encode("utf-8", errors="replace"))
        if len(value) <= budget:
            return value, False, total_bytes, total_bytes
        if artifact_id is None:
            # PW-1.2: production call sites pass the invocation id instead of a
            # literal pointer -- the resolver is the only vouching path.
            artifact_id = self._artifact_pointer_for(invocation_id)
        half = max(1, budget // 2)
        head, tail = value[:half], value[-half:]
        kept_bytes = len(head.encode("utf-8", errors="replace")) + len(tail.encode("utf-8", errors="replace"))
        clause = (
            f"; full output artifact {artifact_id}; request paginated readback (range)"
            if artifact_id
            else "; full text unavailable"
        )
        marker = f"\n...[truncated: showing head/tail; kept {kept_bytes} of {total_bytes} bytes{clause}]\n"
        return head + marker + tail, True, kept_bytes, total_bytes

    @staticmethod
    def _truncation_meta(
        truncated: bool,
        kept: int,
        total: int,
        *,
        unit: str = "bytes",
        artifact_id: str | None = None,
    ) -> dict[str, Any] | None:
        """The machine-readable truncation facts for an observation's data.

        Present ONLY when something was actually clipped -- an untruncated
        observation grows no key at all, so unchanged outputs stay byte-identical.
        ``artifact_id`` carries the pointer the resolver vouched for (PW-1.2);
        it stays None when no artifact exists -- never a fake pointer.
        """
        if not truncated:
            return None
        return {"truncated": True, f"kept_{unit}": kept, f"total_{unit}": total, "artifact_id": artifact_id}

    def _limit_lines_by_bytes(self, lines: list[str]) -> tuple[list[str], bool]:
        kept: list[str] = []
        total = 0
        for line in lines:
            encoded = len(line.encode("utf-8")) + 1
            if total + encoded > self.max_read_bytes:
                return kept, True
            kept.append(line)
            total += encoded
        return kept, False

    @staticmethod
    def _is_sensitive_path(relative: str) -> bool:
        name = Path(relative).name.lower()
        return (
            name.startswith(".env")
            or name.endswith((".pem", ".key", ".p12", ".pfx"))
            or any(token in name for token in ("secret", "credential", "password", "token"))
        )

    @staticmethod
    def _secret_env_names() -> set[str]:
        return {
            name
            for name in os.environ
            if re.search(r"(?i)(api[_-]?key|access[_-]?token|secret|password|credential|private[_-]?key)", name)
        }

    def _safe_environment(self) -> dict[str, str]:
        return {name: value for name, value in os.environ.items() if name not in self._secret_env_names()}

    def _redact_text(self, value: str) -> str:
        redacted = value
        secret_values = sorted(
            (os.environ[name] for name in self._secret_env_names() if os.environ.get(name) and len(os.environ[name]) >= 6),
            key=len,
            reverse=True,
        )
        for secret in secret_values:
            redacted = redacted.replace(secret, "<REDACTED>")
        return redacted
