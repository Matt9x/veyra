"""DI0 — the Runtime application session: one integrated run's whole lifecycle.

**What this is.** The composition root for the integrated product. It owns the workspace, the
durable run home, the durable execution log, the recovery bootstrap, the tool registry, the
Broker, the authorizer, the scheduler, and the **production** Core client — assembled in one
place, from the builders that already exist.

**What this is NOT.** It is not a second runtime. Every collaborator here is an existing
production type (`build_production_core_client`, `open_run_log`, `Broker`, `ActionAuthorizer`,
`ToolRegistry`, `RuntimeLoop`, `recover`); this module decides *which* of them exist and how
they are wired, and it decides nothing semantic. It mints no authority, reaches no verdict,
and cannot produce a completion.

**Why a session object rather than free functions.** The Desktop must create and then
*dispose* a Core peer process. A peer that outlives the window is an orphan, and an orphan is
the one lifecycle defect a user cannot see. Making the lifetime an object with an explicit
`close()` — and making that `close()` idempotent and process-reaping — is how §33's "no
orphan child remains" becomes a property rather than a hope.

**Why the workspace is validated here rather than in the UI.** §15 says the first real effect
must not land in the Desktop, Documents, the home directory, or either repository. A safety
rule enforced only by widget state is a rule the next caller bypasses; enforced at the
composition root, every path to a real effect goes through it.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from threading import Event, Lock, get_ident
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..abi import (
    ABIRefusal,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
    RuntimeEventKind,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from .action import ActionIdentity, ActionProposal
from .adapter import ModelAdapter, ScriptedModelAdapter
from .approval_store import ApprovalStore
from .approving_authorizer import ApprovingAuthorizer
from .authorizer import ActionAuthorizer
from .broker import Broker
from .core_client import CoreClient
from .durability import (
    DurableExecutionLog,
    SESSION_RUN_HOME_NAME,
    StateRootRefused,
    open_run_log,
    prepare_state_root,
    run_db_path,
    safe_run_component,
)
from .edit_journal import EditJournal
from .effect_class import EffectClass, PermissionClass
from .log import Actor
from .loop import RunResult, RunOutcome, RuntimeLoop
from .real_core_client import build_production_core_client
from .recovery import RecoveryReport, recover
from .scheduler import SchedulerConfig
from .tools import FileWriteAdapter, ToolAdapter, ToolRegistration, ToolRegistry
from .tool_wiring import core_action_for

#: The environment variable naming the durable run root. Same name the Runtime already uses
#: (`durability.run_home`), so a Desktop session and a headless run share one convention.
RUN_HOME_ENV = "ZONGHE_RUN_HOME"

#: **PROCESS-SCOPE-01.** The Runtime tools that start a process. Their argv is not a write
#: plan: a child can construct any path at runtime, so the command text cannot prove that a
#: must_not_modify path is safe. While the Core projection carries a protected path, the
#: Runtime refuses to start either tool unless a proved execution boundary exists.
_PROCESS_SCOPE_TOOLS = ("run_command", "run_tests")
_PROCESS_SCOPE_UNPROVEN = "RUNTIME_PROCESS_SCOPE_UNPROVEN"
_PROCESS_SCOPE_UNAVAILABLE = "RUNTIME_PROCESS_SCOPE_UNAVAILABLE"

#: Directories a first-run workspace may NOT be. §15's list, expressed as a rule rather than
#: a UI hint: an unsafe workspace is refused at the composition root.
_FORBIDDEN_WORKSPACE_NAMES = ("Desktop", "Documents", "Downloads")


def _args_digest(tool_id: str, arguments: Any) -> str:
    """A canonical digest of a tool call's arguments.

    **DD1 moved the implementation to `tool_args.py`.** This was the second of two copies of the
    same canonical form, and its docstring conceded the duplication: *"Same construction as
    `openai_compatible.args_digest_of` … The two must agree"*, with a test as the only guard
    against drift. The reason given for the copy -- that the Desktop composition should not pull
    the provider transport onto its import path -- no longer applies, because `tool_args` imports
    nothing but `hashlib` and `json`.

    Delegating keeps the `tool_id` parameter for call-site compatibility; note that it was never
    mixed into the digest (the digest is over the arguments alone), so behaviour is unchanged.
    """
    from .tool_args import args_digest_of

    return args_digest_of(arguments)


class WorkspaceRefused(RuntimeError):
    """The selected workspace is not a safe place for a real effect (§15).

    A typed refusal rather than a boolean, because the callers that matter — the facade and the
    startup path — must surface *why* to a human, and a `False` carries no reason.
    """


class SessionRefused(RuntimeError):
    """The session could not be composed. Carries the underlying typed failure."""

    def __init__(self, message: str, *, cause: BaseException | None = None) -> None:
        super().__init__(message)
        self.cause = cause


# ======================================================================================
# Workspace safety (§15)
# ======================================================================================


def check_workspace_safety(
    workspace: Path, *, repo_roots: tuple[Path, ...] = ()
) -> list[str]:
    """Return the reasons this workspace may not receive a real effect. Empty means safe.

    Deliberately a list of reasons rather than a bool: the Desktop shows them, and a rule whose
    violation is invisible is a rule nobody can fix.

    The check is about **first-run safety**, not about permission. It does not ask whether the
    process *can* write somewhere; it asks whether a *first real effect* landing there would be
    surprising or destructive. Those are different questions and conflating them would refuse
    legitimate advanced use.
    """
    reasons: list[str] = []
    resolved = workspace.expanduser().resolve()
    home = Path.home().resolve()

    if resolved == home:
        reasons.append("the workspace is your home directory")
    if resolved.name in _FORBIDDEN_WORKSPACE_NAMES and resolved.parent == home:
        reasons.append(f"the workspace is your {resolved.name} folder")
    if resolved == Path(resolved.anchor):
        reasons.append("the workspace is a filesystem root")

    for root in repo_roots:
        try:
            root_resolved = Path(root).expanduser().resolve()
        except OSError:
            continue
        if resolved == root_resolved:
            reasons.append(f"the workspace IS the repository {root_resolved.name}")
        elif root_resolved in resolved.parents:
            reasons.append(
                f"the workspace is inside the repository {root_resolved.name}"
            )
    return reasons


# ======================================================================================
# The session
# ======================================================================================


@dataclass
class SessionStatus:
    """One snapshot of a live session. Every field is either read from Core or from the
    Runtime's own durable log; nothing here is inferred from a widget or a narration."""

    run_id: str = ""
    task_id: str = ""
    workspace: str = ""
    runtime_phase: str = ""
    core_phase: str = ""
    authority_revision: str = ""
    verification_status: str | None = None
    unproven_criteria: tuple[str, ...] = ()
    admitted_evidence: tuple[str, ...] = ()
    core_reachable: bool = False
    notes: tuple[str, ...] = field(default=())


@dataclass(frozen=True)
class SessionActivity:
    """Allowlisted event shape for presentation; log detail and model text never cross."""

    seq: int
    wall_time: float
    actor: str
    kind: str
    authority_epoch: int
    attempt_id: str = ""
    attempt_phase: str = ""


@dataclass(frozen=True)
class SessionRunSnapshot:
    """Safe run and provider facts. This is not a completion verdict."""

    run_id: str
    outcome: str
    core_verdict: str | None
    turns: int
    finish_attempts: int
    elapsed_ms: int
    provider_requests: int
    provider_retries: int
    input_tokens: int | None
    output_tokens: int | None
    cached_input_tokens: int | None
    reasoning_tokens: int | None
    activity: tuple[SessionActivity, ...] = ()
    usage_complete: bool = False
    user_question: str = ""
    public_text: str = ""
    response_artifact_id: str = ""
    termination_reason: str = ""
    question_id: str = ""
    request_body_hashes: tuple[str, ...] = ()
    acceptance_kind: str | None = None
    criterion_acceptance: tuple[dict, ...] = ()


def _extension_binding(family, tool_id):
    """Pin owner, admitted descriptor, schema, manifest and host transport configuration."""
    from dataclasses import asdict
    tool = family.registry.resolve_tool(tool_id)
    if tool is None:
        return None
    extension = family.registry.get(tool.extension_id)
    if extension is None:
        return None
    manifest = extension.manifest
    if tool.descriptor_hash != manifest.digest() or tuple(tool.declared_arguments) != tuple(manifest.tool_arguments):
        return None  # A changed declaration has not been explicitly enabled.
    if manifest.transport is not None and not manifest.transport_configured:
        return None
    # manifest.digest currently omits schema arguments/configuration; bind the complete object too.
    payload = {"tool": asdict(tool), "manifest": asdict(manifest),
               "http_transport_configuration": id(family.http_transport_for)}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class _EnabledExtensionAdapter:
    """A reference is valid only for the exact binding/version it was constructed for."""
    def __init__(self, adapter, family, tool_id):
        self.adapter = adapter
        self.family = family
        self.tool_id = tool_id
        self._binding = _extension_binding(family, tool_id)

    def invoke(self, invocation):
        if (invocation.tool_id != self.tool_id or self._binding is None
                or getattr(self.adapter, "closed", False)
                or _extension_binding(self.family, self.tool_id) != self._binding):
            from .tools import ToolOutcome
            return ToolOutcome(attempt_id=invocation.attempt_id, payload="extension binding changed or disabled",
                               payload_digest="", failed=True)
        return self.adapter.invoke(invocation)

    def __getattr__(self, name):
        return getattr(self.adapter, name)


class _EnabledExtensionHookAdapter:
    """Internal-only hook command adapter, pinned to an explicitly enabled package resource."""

    def __init__(self, adapter, family, tool_id):
        self.adapter = adapter
        self.family = family
        self.tool_id = str(tool_id)

    def invoke(self, invocation):
        binding = next((value for value in self.family.internal_hook_bindings.values()
                        if value.tool_id == self.tool_id), None)
        extension = self.family.registry.get(binding.extension_id) if binding is not None else None
        if binding is None or extension is None or not extension.enabled or invocation.tool_id != self.tool_id:
            from .tools import ToolOutcome
            text = "extension hook is disabled or its binding changed"
            import hashlib
            return ToolOutcome(attempt_id=invocation.attempt_id, payload=text,
                payload_digest=hashlib.sha256(text.encode("utf-8")).hexdigest(), failed=True)
        return self.adapter.invoke(invocation)

    def cancel(self):
        self.adapter.cancel()

    def close(self):
        self.adapter.close()

    def __getattr__(self, name):
        return getattr(self.adapter, name)


class RuntimeSession:
    """A composed, disposable integrated run session.

    Construction may fail, and when it does the failure is a typed exception carrying the
    original cause, so the Desktop can render §18's actionable shape instead of a traceback.
    """

    def __init__(
        self,
        *,
        core_root: Path,
        workspace: Path,
        meta_root: Path,
        run_id: str = "",
        runtime_root: Path | None = None,
        permission_profile: Path | None = None,
        python_executable: str | None = None,
        model: ModelAdapter | None = None,
        tool_adapter: ToolAdapter | None = None,
        tool_id: str = "file_write",
        effect_class: EffectClass = EffectClass.RECONCILABLE_WRITE,
        permission_class: PermissionClass = PermissionClass.WRITE,
        run_home: Path | None = None,
        allow_unsafe_workspace: bool = False,
        lease_ttl_seconds: int = 120,
        scheduler_config: SchedulerConfig | None = None,
        use_workspace_catalogue: bool = False,
        allowed_command_prefixes: tuple[str, ...] | None = None,
        enable_edit_journal: bool = False,
        approval_store_path: Path | None = None,
        edit_journal_path: Path | None = None,
        service: object | None = None,
        # UPG5 -- the extension tool family. Opt-in, exactly like `use_workspace_catalogue`: a
        # caller that supplies one gets its adapter table merged into the Broker and its
        # processes closed by `close()`. `None` leaves the pre-existing composition byte-for-byte
        # unchanged, which is what keeps a dozen qualification runs measuring the same thing.
        extension_tools: object | None = None,
        feed_back_not_started_refusals: bool = False,
        # UPG5 -- how this run may issue a bounded read-only child. `None` keeps the
        # pre-existing composition unchanged: the DELEGATE step then records a typed BLOCKED
        # rather than spinning, which is the behaviour a dozen qualification runs measure.
        delegation_policy: object | None = None,
        # UPG5 -- the child adapter for delegated reads. Supplying one is what makes the
        # DELEGATE step executable from this session: a policy is DERIVED from it plus the
        # catalogue's read-only tools, so a caller never assembles a scope by hand (a hand-built
        # scope is where an over-broad allow-list would be typed in). A caller that supplies
        # `delegation_policy` directly wins, because an explicit policy is a reviewed decision.
        child_model: object | None = None,
        context_budget: object | None = None,
        native_file_max_bytes: int | None = None,
        instruction_roots: tuple[str, ...] | None = None,
        artifacts: object | None = None,
        native_host_config: Path | None = None,
        model_request_bounds: object | None = None,
        tool_call_bounds: object | None = None,
        sdk_config: object | None = None,
        native_child_config: object | None = None,
        native_command_config: object | None = None,
        native_git_config: object | None = None,
        native_job_config: object | None = None,
        # UPG5 -- the trusted Host's owner-thread control pump for in-flight MCP work. It is
        # supplied by whoever owns the queue (the Desktop backend); `None` leaves every
        # existing composition unchanged, because a producer with no pump simply never gets a
        # control tick and an in-flight transfer then runs to its own Core deadline.
        mcp_control_pump: object | None = None,
        # G04 -- path to the parent-conversation checkpoint this child run inherits, written by
        # the Host on a related (follow_up/fork) start. `None` (every ordinary start) means this
        # run inherits nothing and behaves byte-identically to pre-G04. The file is digest-
        # verified in `open()` BEFORE Core creates the run, so a tampered/missing/cross-project
        # checkpoint refuses without leaving an undriven run behind.
        conversation_checkpoint_path: str | None = None,
    ) -> None:
        self._conversation_checkpoint_path = conversation_checkpoint_path
        self.conversation_checkpoint = None
        self.mcp_control_pump=mcp_control_pump
        self.sdk_config=sdk_config
        self.native_coding_config = None
        if native_child_config is not None:
            from .native_child import NativeCodingBatchConfig
            if isinstance(native_child_config, NativeCodingBatchConfig):
                self.native_coding_config = native_child_config
                native_child_config = None
        self.native_child_config=native_child_config
        self.native_command_config=native_command_config
        self.native_git_config=native_git_config
        self.native_job_config=native_job_config
        self.native_host_config = Path(native_host_config) if native_host_config is not None else None
        self.autonomy = None
        self.autonomy_supply_manifest = {}
        self.autonomy_artifact_root = None
        if self.native_host_config is not None:
            try:
                host = json.loads(self.native_host_config.read_bytes())
            except (OSError, ValueError):
                host = {}  # The Core constructor owns the existing Host admission error.
            if not isinstance(host, dict):
                host = {}
            self.autonomy = host.get("autonomy")
            if self.autonomy is not None:
                self.autonomy_supply_manifest = host.get("autonomy_supply_manifest", {})
                self.autonomy_artifact_root = host.get("artifact_root")
        self.model_request_bounds = model_request_bounds
        self.tool_call_bounds = tool_call_bounds
        if self.native_host_config is not None:
            from .real_core_client_v05 import ResourceBounds
            if not isinstance(tool_call_bounds, ResourceBounds) or tool_call_bounds.tool_calls < 1:
                raise SessionRefused("CONFIG_REQUIRED: explicit finite tool_call_bounds for ABI 0.5")
            if model is not None and (not isinstance(model_request_bounds, ResourceBounds) or model_request_bounds.requests < 1):
                raise SessionRefused("CONFIG_REQUIRED: explicit finite model_request_bounds for ABI 0.5")
        from .native_paths import validate_native_file_limit
        validate_native_file_limit(native_file_max_bytes)
        self.native_file_max_bytes = native_file_max_bytes
        self.core_root = Path(core_root)
        self.workspace = Path(workspace).expanduser().resolve()
        self.meta_root = Path(meta_root).expanduser().resolve()
        self.runtime_root = Path(runtime_root) if runtime_root else None
        self.permission_profile = Path(permission_profile) if permission_profile else None
        self.tool_id = tool_id
        self.run_id = run_id
        # UPG2 -- the inbox service this session drains at each loop boundary. None means no
        # inbox is attached, which is honest: an absent service must not read as an empty queue.
        self.service = service
        self._execution_control = "running"
        self._answered_questions = set()
        self.lease_ttl_seconds = int(lease_ttl_seconds)
        if self.lease_ttl_seconds <= 0:
            raise SessionRefused("lease_ttl_seconds must be positive")

        # §15 — refuse an unsafe workspace unless the caller explicitly overrides. The
        # override exists because an advanced operator may legitimately run elsewhere; it is
        # not the default, and it is recorded so a run's provenance shows which was used.
        self.workspace_reasons = check_workspace_safety(
            self.workspace,
            repo_roots=tuple(
                r for r in (self.core_root, self.runtime_root) if r is not None
            ),
        )
        if self.workspace_reasons and not allow_unsafe_workspace:
            raise WorkspaceRefused(
                "this workspace is not safe for a first real effect: "
                + "; ".join(self.workspace_reasons)
                + ". Choose a disposable folder outside your home directory and outside both "
                "repositories."
            )
        self.workspace_overridden = bool(self.workspace_reasons) and allow_unsafe_workspace

        # §9 — the durable run home is set BEFORE anything reads it, because the log, the
        # recovery pass and the client's meta root all resolve against it.
        #
        # **HF1 — one state root, decided here, created and validated here, then PUBLISHED.**
        # Three things were wrong before this hotfix and all three are fixed in the block below:
        #
        # 1. The computed default was never exported. `run_home` was assigned locally and only
        #    written into the environment when the caller passed one in explicitly, so with no
        #    `ZONGHE_RUN_HOME` the *rest* of the process still saw `durability.run_home()`'s old
        #    CWD-relative default. Two conventions, one process. Now the resolved root is always
        #    published, so every consumer — this session, `open_run_log`, recovery, diagnostics —
        #    reads the same directory by construction.
        # 2. Creation and validation happened implicitly, inside the SQLite driver. Now the root is
        #    created and proved writable *here*, before Core is contacted or a database is opened,
        #    so an unusable root is §18's actionable failure rather than a raw
        #    `OperationalError: unable to open database file`.
        # 3. The default is derived from the workspace, not from the process working directory, so
        #    launching the Desktop from inside a checkout can no longer deposit runtime state in a
        #    repository (§5/§15).
        #
        # Ordering matters: this is deliberately placed BEFORE `build_production_core_client`, so a
        # missing or unwritable state root fails as a *state root* problem. Otherwise it would be
        # misreported as a Core startup failure, which is exactly the misclassification HF1-N6
        # requires the product not to make in the other direction.
        if run_home is not None:
            self.run_home = Path(run_home).expanduser().resolve()
        else:
            override = os.environ.get(RUN_HOME_ENV)
            if override:
                self.run_home = Path(override).expanduser().resolve()
            else:
                # The canonical safe default: a sibling of the meta root, beside the workspace the
                # operator selected. Never the workspace itself (that would mix product state with
                # the user's files) and never a repository.
                self.run_home = (self.meta_root.parent / SESSION_RUN_HOME_NAME).resolve()

        try:
            self.run_home = prepare_state_root(self.run_home, workspace=self.workspace)
        except (StateRootRefused, OSError) as exc:
            raise SessionRefused(
                f"the Runtime state directory could not be prepared: {exc}", cause=exc
            ) from exc

        # Publish AFTER validation, so nothing downstream can read a path that has not been proven
        # usable. `setdefault` is deliberately not used: the value here IS the resolved root, and a
        # stale value inherited from the parent environment must not win over it.
        os.environ[RUN_HOME_ENV] = str(self.run_home)

        self.meta_root.mkdir(parents=True, exist_ok=True)

        from .context import default_context_budget
        from .artifacts import ArtifactStore
        self.context_budget = context_budget or default_context_budget()
        if not self.context_budget.bounded:
            raise SessionRefused("production session requires a finite context budget")
        self.instruction_roots = tuple(instruction_roots) if instruction_roots is not None else (str(self.workspace),)
        self.artifacts = artifacts if artifacts is not None else ArtifactStore(root=self.run_home / "artifacts")

        # The **production** client, and nothing else (§10). A failure here is re-raised as a
        # typed SessionRefused so the Desktop renders an actionable startup failure.
        try:
            if self.native_host_config is not None:
                from .real_core_client_v05 import RealCoreClientV05
                self.core = RealCoreClientV05(core_root=self.core_root, meta_root=self.meta_root,
                    host_config=self.native_host_config, permission_profile=self.permission_profile)
            else:
                self.core: CoreClient = build_production_core_client(
                    core_root=self.core_root,
                    meta_root=self.meta_root,
                    permission_profile=self.permission_profile,
                )
        except BaseException as exc:  # noqa: BLE001 — classified by the caller
            raise SessionRefused(f"the Core client could not be built: {exc}", cause=exc) from exc

        self._closed = False
        self._log: DurableExecutionLog | None = None
        self._recovery: RecoveryReport | None = None
        self._epoch = 0
        self._opened = False
        self._spec_ref = ""
        self._owner_thread_id: int | None = None
        self._loop_running = False
        self._last_loop: RuntimeLoop | None = None
        self._last_run_result: RunResult | None = None
        self._last_run_snapshot: SessionRunSnapshot | None = None
        self._stop_requested = Event()
        self._vision_queue = []
        self._vision_inbox = {}
        self._vision_missing = False
        self._state_lock = Lock()
        self._external_stop_requested: Callable[[], bool] | None = None
        # UPG5 -- the extension tool family, held so `close()` can release the processes it owns.
        # A family that nobody holds is a list of orphan processes waiting to happen.
        if (self.native_host_config is not None and extension_tools is not None
                and (not getattr(extension_tools, "trusted_host_config", False)
                     or getattr(getattr(extension_tools, "bridge", None), "trusted_descriptors", None) is None)):
            raise SessionRefused("NATIVE_EXTENSION_HOST_TRUST_REQUIRED")
        self.extension_tools = extension_tools
        # WP05 (OPT08): opt-in structured feedback for proven not-started refusals.
        self.feed_back_not_started_refusals = bool(feed_back_not_started_refusals)
        # UPG5 -- the delegation declaration, passed to the loop at execute_loop time. Held on
        # the session because the child's budget comes from THIS run's envelope.
        self.delegation_policy = delegation_policy

        # **DD3 — the journal and the approval store.** Both are opt-in (the pre-DD3 constructor
        # shape is unchanged byte-for-byte when they are off): the journal is the Runtime's
        # Core-format edit record beside its own effects (the mirror's differential controls pin
        # the semantics), and the approval store is the operator's three-key pre-grants. The
        # files live beside the durable run state, never inside the workspace: product state
        # and user files stay separated (the §15 reasoning that places run_home outside too).
        self.edit_journal: EditJournal | None = None
        self._native_edit_journal_requested=bool(enable_edit_journal and self.native_host_config is not None)
        self._native_edit_journal_path=edit_journal_path or (self.run_home / "native-edit-journal.json")
        if enable_edit_journal and self.native_host_config is None:
            # An explicit path wins so a caller that reads the same file (the bridge's diff and
            # rollback routes) and this session's writer agree on ONE location, independent of
            # the run-home environment default; the default stays beside the durable run state.
            self.edit_journal = EditJournal(
                edit_journal_path or (self.run_home / "edit-journal.json")
            )
        self.approvals = ApprovalStore(
            approval_store_path or (self.run_home / "approvals.json")
        )

        # The tool layer. A caller-supplied adapter wins; otherwise the file-write adapter is
        # bound to the workspace, which is what makes the effect observable from outside.
        #
        # **DD1.** `use_workspace_catalogue=True` swaps in the five-tool workspace family
        # (`read_file`/`list_dir`/`grep`/`apply_patch`/`run_command`) and its registry. It is
        # opt-in, and the default path below is unchanged byte-for-byte, because the `hello.txt`
        # write is the frozen evaluation fixture (`examples`/`evaluation.py`) and the DI0 UAT
        # effect: swapping it silently would change what a dozen qualification runs measure.
        if use_workspace_catalogue:
            from .workspace_tool_family import workspace_registry

            catalogue_kwargs = (
                {} if allowed_command_prefixes is None
                else {"allowed_command_prefixes": allowed_command_prefixes}
            )
            self.registry, catalogue = workspace_registry(
                self.workspace, **catalogue_kwargs
            )
            # UPG5 -- the extension tool family's adapters, merged into the SAME table the Broker
            # routes by. Merging rather than wrapping: section 31 requires exactly one module to
            # drive a ToolAdapter, and a wrapper here would be a second dispatch layer that
            # `test_r23_red_broker_path` exists to refuse.
            #
            # The ids are checked against the catalogue BEFORE the merge. A collision would mean
            # two families claim one tool name, and 'which adapter wins' must never be answered
            # by dict insertion order.
            if self.extension_tools is not None:
                skill_adapter = catalogue.get("skill")
                if skill_adapter is not None and hasattr(skill_adapter, "package_skills"):
                    skill_adapter.package_skills = self._approved_package_skills()
                extension_ids = self.extension_tools.adapter_ids()
                hook_ids = self.extension_tools.internal_hook_ids()
                collisions = sorted((set(extension_ids) | set(hook_ids)) & set(catalogue))
                if collisions:
                    raise SessionRefused(
                        "the extension tool family registers " + repr(collisions)
                        + ", which the workspace catalogue already owns; two families must not "
                        "claim one tool name"
                    )
                self._builtin_tool_ids = tuple(catalogue)
                catalogue = dict(catalogue)
                for tool_id in tuple(extension_ids) + tuple(hook_ids):
                    registration = self.extension_tools.bridge.dispatch_registration(tool_id)
                    if registration is None:
                        raise SessionRefused("extension has no trusted registration: " + tool_id)
                    self.registry.register(registration)
                catalogue.update({tool_id: _EnabledExtensionAdapter(adapter, self.extension_tools, tool_id)
                                  for tool_id, adapter in self.extension_tools.adapters.items()})
                catalogue.update({tool_id: _EnabledExtensionHookAdapter(adapter, self.extension_tools, tool_id)
                                  for tool_id, adapter in self.extension_tools.internal_hook_adapters.items()
                                  if tool_id in hook_ids})
            # The Broker stays the single dispatch point (§31) and routes to the catalogue by the
            # tool id it already resolved from this registry. `self.tool_adapter` is kept pointing
            # at one member for callers that read it, but dispatch uses the catalogue.
            self.tool_adapter = next(iter(catalogue.values()))
            # **DD3.** The approving wrapper sits between the Broker's ask and Core: recorded
            # three-key pre-grants answer first, Core answers everything else. The wrap is the
            # one authorization path — there is no second authorizer and no bypass, because
            # both Broker constructions below wrap the same way.
            base_authorizer = ActionAuthorizer(core=self.core)
            self.broker = Broker(
                registry=self.registry,
                authorizer=ApprovingAuthorizer(
                    wrapped=base_authorizer, approvals=self.approvals
                ),
                adapter=self.tool_adapter,
                adapters=catalogue,
                workspace_root=self.workspace,
            )
        else:
            self.tool_adapter = tool_adapter or FileWriteAdapter(
                path=self.workspace / "hello.txt",
                content_template="zonghe uat ok",
                workspace_root=self.workspace,
            )
            self.registry = ToolRegistry(
                (
                    ToolRegistration(
                        tool_id=self.tool_id,
                        effect_class=effect_class,
                        permission_class=permission_class,
                    ),
                )
            )
            self.broker = Broker(
                registry=self.registry,
                authorizer=ApprovingAuthorizer(
                    wrapped=ActionAuthorizer(core=self.core), approvals=self.approvals
                ),
                adapter=self.tool_adapter,
                workspace_root=self.workspace,
            )
        self._configure_native_special_tools()
        self._configure_native_commands()
        self._configure_native_file_paths()
        self._configure_native_git_jobs()
        self._configure_native_mcp()
        self._configure_artifact_readback()
        self._configure_process_isolation()
        self.config = scheduler_config or SchedulerConfig()
        if self.autonomy is not None:
            from dataclasses import replace

            self.config = replace(self.config, max_turns=min(self.config.max_turns, self.autonomy["max_turns"]))
        self.model: ModelAdapter = model or ScriptedModelAdapter([], name="desktop-idle")
        cache_binding = getattr(self.model, "bind_exact_cache_workspace", None)
        if callable(cache_binding):
            cache_binding(self.workspace, self.core_root)
        if getattr(self.model, "contract_version", 1) == 2:
            from .tool_catalog import build_catalog
            self.model.bind_tools(lambda: self.registry,
                self.model_manifest)
            catalog = getattr(self.extension_tools, "progressive_catalog", None)
            if catalog is not None and callable(getattr(self.model, "bind_progressive_catalog", None)):
                self.model.bind_progressive_catalog(catalog)
        if self.native_host_config is not None:
            self.broker.budget_core = self.core
            self.broker.tool_call_bounds = self.tool_call_bounds
            # A local cached pregrant is never native Core authorization.
            self.broker.authorizer = ActionAuthorizer(core=self.core)
            self.broker.local_veto = lambda proposal: self.approvals.peek(proposal.tool_id, proposal.args_digest) == "deny"
            # A Runtime denial, not a Core grant: Core still authorizes every action that gets
            # past this point, and the guard can only refuse.
            self.broker.pre_dispatch_guard = self._process_scope_guard
            transport = getattr(self.model, "_transport", None)
            if transport is not None:
                from .budgeted_model import BudgetedTransport
                self.model._transport = BudgetedTransport(transport=transport, core=self.core,
                                                          bounds=self.model_request_bounds)
        # G01 C2 Task 4: the dedicated failed-check diagnostic tool registers after
        # `self.model` is assigned and the Native budget wiring above is complete,
        # and before the first model `_view`/`next_turn` (DESIGN §9). `bind_tools`
        # above stays callback-only; nothing about the original initialization is
        # reordered, and the gate below reads `broker.budget_core` only now that it
        # is already set.
        self._configure_repair_diagnostics(model_was_supplied=model is not None)
        # G14: the bounded plan tool, gated by the trusted Host sidecar. It registers
        # AFTER `bind_tools` for the same reason the C2 tool does -- the callback-only
        # binding re-reads `model_manifest()` on every `_view`, so the enabled
        # descriptor reaches the model without reordering initialization. The tool
        # never reaches Core: it is Runtime-only state, and its DONE is a declaration.
        self._configure_task_plan(model_was_supplied=model is not None)
        # G13: the Host-gated skill index. Like the plan tool, availability is a sidecar decision
        # beside `host.json`; the policy reaches the loop as policy only, never as an index.
        self._configure_skill_routing()
        # G02.1: the discovery gate. Only a `workbench.startDiscovery` run has the sidecar, so
        # only such a run offers the PURE_READ `propose_scope` tool; every other run is
        # byte-identical to pre-G02.1.
        self._configure_discovery()
        # UPG5 -- derive the delegation declaration. Order matters: the catalogue's read-only
        # tools are the allow-list, and a tool that is not PURE_READ cannot be admitted (the
        # scope constructor refuses it), so the derivation cannot widen what the catalogue
        # already classified. An explicit `delegation_policy` wins over the derivation, because
        # a hand-reviewed policy is a stronger statement than a derived one.
        self.delegation_policy = delegation_policy or (
            self._derive_delegation_policy(child_model) if child_model is not None else None
        )

    def _configure_process_isolation(self):
        """G03.4 — default OFF. Enabling it is the trusted Host's explicit decision.

        Absent `process_isolation` in the host config leaves `self.process_isolation` None and the
        `run_tests` adapter on its pre-G03 `subprocess.run` path. A config that asks for isolation
        but cannot prove it is a startup refusal, never a silent fallback to the host: the whole
        point of the boundary is that "we could not establish it" must not read as "it ran".
        """
        self.process_isolation = None
        # R58 / R23 slice B: the Host owns the ONLY write-back channel. An optional sidecar
        # beside host.json declares the planned merge-back (the model's proposed fix). No
        # sidecar => no write-back plan => R57's positive-control semantics are unchanged.
        self._g03_writeback_plan = None
        if self.native_host_config is None:
            return
        # The decision is a sidecar beside `host.json`, because Core validates `host.json`
        # itself with `extra="forbid"` and refuses the handshake on an unknown key.
        from .process_isolation import IsolationConfig, IsolationUnavailable, ProcessIsolation, check_isolation_ready

        autonomy = getattr(self, "autonomy", None)
        if autonomy and autonomy["mode"] == "plan":
            return
        required = bool(autonomy and (autonomy["mode"] == "full_auto"
                        or autonomy["acceptance_contract"] == "declared_checks_v1"
                        or self.native_coding_config is not None and self.native_coding_config.child_check is not None))

        try:
            config = IsolationConfig.from_host_file(self.native_host_config)
            if not config.enabled:
                if required:
                    raise IsolationUnavailable("AUTONOMY_ISOLATION_UNAVAILABLE")
                return
            host = json.loads(self.native_host_config.read_bytes())
            if required:
                check_isolation_ready(host.get("isolated_check"), self.autonomy_supply_manifest)
            self.process_isolation = ProcessIsolation(config)
        except IsolationUnavailable as exc:
            raise SessionRefused(f"PROCESS_ISOLATION_INVALID: {exc}") from exc
        if autonomy is None:
            self._read_g03_writeback_plan()
        # S3-a: the Core-side policy is what permits an isolated check through PROCESS-SCOPE-01.
        # The sidecar alone enables the mechanism; it never grants. A host config without the
        # policy leaves the old refusal exactly as it was.
        host = json.loads(self.native_host_config.read_text(encoding="utf-8"))
        policy = host.get("isolated_check") if isinstance(host, dict) else None
        if policy is not None:
            if not isinstance(policy, dict):
                raise SessionRefused("ISOLATION_POLICY_INVALID")
            # Normalize to the exact shape Core's model dumps (defaults included), so the two
            # digests describe the same policy rather than the same author's abbreviations.
            normalized = {
                "version": policy.get("version"),
                "interpreter_path": policy.get("interpreter_path"),
                "interpreter_sha256": policy.get("interpreter_sha256"),
                "staging_root": policy.get("staging_root"),
                "writable_subdir": policy.get("writable_subdir", "results"),
                "max_timeout_s": policy.get("max_timeout_s", 300),
            }
            self._isolation_policy = normalized
            self._isolation_policy_digest = hashlib.sha256(
                json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
        else:
            self._isolation_policy = None
            self._isolation_policy_digest = None
        adapters = getattr(self.broker, "adapters", None)
        adapter = adapters.get("run_tests") if isinstance(adapters, dict) else None
        if adapter is None and autonomy and not autonomy["check_input_paths"]:
            return
        if adapter is None:
            raise SessionRefused("PROCESS_ISOLATION_REQUIRES_WORKSPACE_CATALOGUE")
        adapter.isolation = self.process_isolation
        self._process_isolation_wired = ("run_tests",)

    def _read_g03_writeback_plan(self):
        """R58 / R23 B: read the Host-declared, bounded merge-back plan. Fail closed.

        The plan is the Host's statement of what the model proposed to change; only the
        ControlledWriteback channel (allowed/protected/preimage/byte-cap) decides whether a
        write may actually happen. A malformed plan is a startup refusal, never a silent drop.
        """
        import base64 as _b64
        # The Host declares the plan in its own state root; `native_host_config` lives a few
        # levels below it (state/tasks/<id>/host.json). Bounded upward search, Host-owned
        # directories only, no arbitrary filesystem walk.
        sidecar = None
        cursor = self.native_host_config.parent
        for _ in range(4):
            candidate = cursor / "process-isolation-writeback.json"
            if candidate.is_file():
                sidecar = candidate
                break
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        if sidecar is None:
            return
        try:
            raw = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SessionRefused("G03_WRITEBACK_PLAN_INVALID") from exc
        if not isinstance(raw, dict) or raw.get("schema") != "zonghe.g03-writeback-plan/1":
            raise SessionRefused("G03_WRITEBACK_PLAN_SCHEMA")
        writes = raw.get("writes")
        if type(writes) is not list or len(writes) > 8:
            raise SessionRefused("G03_WRITEBACK_PLAN_SHAPE")
        plan = []
        for item in writes:
            if not isinstance(item, dict) or type(item.get("rel")) is not str or not item["rel"]:
                raise SessionRefused("G03_WRITEBACK_PLAN_ENTRY")
            try:
                content = _b64.b64decode(str(item.get("content_b64", "")), validate=True)
            except Exception as exc:
                raise SessionRefused("G03_WRITEBACK_PLAN_CONTENT") from exc
            if len(content) > 1024 * 1024:
                raise SessionRefused("G03_WRITEBACK_PLAN_BYTE_CAP")
            plan.append({"rel": item["rel"], "content_b64": _b64.b64encode(content).decode("ascii")})
        self._g03_writeback_plan = plan

    def _configure_artifact_readback(self):
        """The trusted Host selects availability; only Core grants each read."""
        self._artifact_readback_descriptor = None
        if self.native_host_config is None:
            return
        import json
        host = json.loads(self.native_host_config.read_text(encoding="utf-8"))
        enabled = host.get("artifact_readback_enabled", False)
        if type(enabled) is not bool:
            raise SessionRefused("ARTIFACT_READBACK_CONFIG_INVALID")
        if not enabled:
            return
        from .artifact_readback import ArtifactReadbackAdapter, artifact_readback_descriptor
        from .tool_wiring import registration_for
        root = getattr(self.artifacts, "_root", None)
        if (root is None or not host.get("artifact_root")
                or Path(root).resolve() != Path(host["artifact_root"]).resolve()):
            raise SessionRefused("ARTIFACT_READBACK_ROOT_MISMATCH")
        if getattr(self.core, "protocol", None) != "ZR-ABI/0.5" or not isinstance(self.broker.adapters, dict):
            raise SessionRefused("ARTIFACT_READBACK_NATIVE_CATALOGUE_REQUIRED")
        descriptor = artifact_readback_descriptor(enabled=True)
        if descriptor.tool_id in self.registry.declared_ids() or descriptor.tool_id in self.broker.adapters:
            raise SessionRefused("ARTIFACT_READBACK_TOOL_COLLISION")
        self.registry.register(registration_for(descriptor))
        self.broker.adapters[descriptor.tool_id] = ArtifactReadbackAdapter(self.artifacts)
        self._artifact_readback_descriptor = descriptor

    def _configure_repair_diagnostics(self, *, model_was_supplied: bool) -> None:
        """G01 C2 Task 4 — register the dedicated failed-check diagnostic tool.

        Registration is this session's own qualified composition, never a
        permission grant: Core still authorizes every prepare, authorize, issue
        and settle, and the general reader stays unchanged. It registers only
        when every one of the DESIGN §9 conditions holds — an explicit trusted
        C0 policy in the accepted Host object, no verification phase, an
        explicitly supplied model with contract_version 2, a Native Core bound
        as this same broker's budget core, and cumulative tool bounds that can
        carry the diagnostic dispatch. Everything else — no C0, no model, a
        non-v2 model, a phase — leaves the default-hidden descriptor declared
        but unregistered, exactly as the catalog ships it.
        """
        self._repair_diagnostic_descriptor = None
        if self.native_host_config is None or not model_was_supplied:
            return
        if getattr(self.model, "contract_version", 1) != 2:
            return
        if self.broker.budget_core is not self.core:
            return
        from .real_core_client_v05 import ResourceBounds
        if (not isinstance(self.tool_call_bounds, ResourceBounds) or self.tool_call_bounds.tool_calls < 1
                or self.tool_call_bounds.output_bytes < 1 or self.tool_call_bounds.wall_seconds < 1):
            return
        try:
            scope = self.core.host_repair_scope()
        except Exception:  # noqa: BLE001 - an unavailable scope must not become a registration
            return
        if scope.policy_version != 1 or scope.policy_mode != "model_coding_nonphase":
            return
        if scope.verification_phase_version is not None:
            return
        from .repair_diagnostics import RepairDiagnosticAdapter, repair_diagnostic_descriptor
        from .tool_wiring import registration_for
        descriptor = repair_diagnostic_descriptor(enabled=True)
        if descriptor.tool_id in self.registry.declared_ids() or descriptor.tool_id in self.broker.adapters:
            raise SessionRefused("REPAIR_DIAGNOSTIC_TOOL_COLLISION")
        self.registry.register(registration_for(descriptor))
        self.broker.adapters[descriptor.tool_id] = RepairDiagnosticAdapter(
            self.core, trusted_bounds=self.tool_call_bounds)
        self._repair_diagnostic_descriptor = descriptor

    def _approved_package_skills(self) -> dict:
        """D4a -- bindings BOTH Core (host.json) and the live Host surface still approve.

        Core materializes its `HostConfig` once per run, so host.json's map is the set of
        bindings Core can admit; the loader's live answer says which package skills the Host
        still enables. The adapter serves only the INTERSECTION, so disabling a package (or
        swapping its binding) drops the reader even though Core's per-run config cannot change,
        and a served read never exceeds what Core could admit. The digest is the join that ties
        served bytes to admitted bytes. Without a host config there is no Core binding at all,
        so packaged names keep the pre-D4a refusal.
        """
        if self.native_host_config is None:
            return {}
        try:
            host = json.loads(Path(self.native_host_config).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        entries = host.get("package_skills")
        bound = dict(entries) if isinstance(entries, dict) else {}
        family = self.extension_tools
        live = family.enabled_skill_paths() if family is not None else {}
        return {name: binding for name, binding in bound.items() if live.get(name) == binding}

    def configure_advisory(self, config, workspaces, state_root, prompt):
        if config and (config.memory_graph or config.retrieval_policy or config.skillforge):
            from .skill_routing import AdvisoryConsumer

            roots = tuple(workspaces) + tuple(root for root in (state_root, self.core_root, self.runtime_root) if root is not None)
            self.advisory_consumer = AdvisoryConsumer(config, self.workspace, roots, prompt)

    def _configure_skill_routing(self) -> None:
        """G13 — read the Host's skill-routing decision and hold it as POLICY only.

        The sidecar (`skill-routing.json`) is beside `host.json`, deliberately: adding a field to
        Core's `HostConfig` would move every frozen provider projection (dispatch trap B6), and
        this needs none of Core's authority machinery. No sidecar means no index at all.

        Package eligibility is the extension surface's own answer, not a second table here:
        `enabled_skill_paths()` returns exactly the package skills a human enabled, and every
        package skill that exists but is NOT in that map is recorded as an omission. That is
        G13.2's rule made structural — discovery cannot enable, and a refused package is visible.
        """
        self.skill_policy = None
        if self.native_host_config is None:
            return
        from .skill_routing import SkillRoutingPolicy

        family = self.extension_tools
        enabled = family.enabled_skill_paths() if family is not None else {}
        untrusted = self._untrusted_package_skills(family, enabled)
        try:
            self.skill_policy = SkillRoutingPolicy.from_host_file(
                Path(self.native_host_config),
                workspace_root=self.workspace,
                package_skills=enabled,
                untrusted_packages=untrusted,
            )
        except Exception as exc:  # noqa: BLE001 - a malformed Host decision is a refusal
            raise SessionRefused(f"SKILL_ROUTING_CONFIG_INVALID: {exc}") from exc

    @staticmethod
    def _untrusted_package_skills(family, enabled) -> dict:
        """Every package skill the extension surface did NOT enable, keyed by name.

        Two sources, both facts worth showing rather than silently dropping:

          - a `skill_markdown` resource of a loaded package that is not in `enabled` (the package
            exists, was not enabled, or lost a duplicate-name race in `enabled_skill_paths`);
          - a package the loader REFUSED outright. Its skill name is unknown, so it is recorded
            under a stable `package-<hash>` id with the refusal code and root as the detail.
        """
        out: dict = {}
        if family is None:
            return out
        for package in tuple(getattr(family, "packages", ()) or ()):
            extension_id = getattr(package.manifest, "extension_id", "")
            for resource in getattr(package.manifest, "resources", ()):
                if getattr(resource, "kind", "") != "skill_markdown":
                    continue
                name = str(resource.resource_id)
                if name not in enabled:
                    out.setdefault(name, f"PACKAGE_NOT_ENABLED ({extension_id})")
        for refusal in tuple(getattr(family, "refused_packages", ()) or ()):
            code = str(getattr(refusal, "code", "PACKAGE_REFUSED"))
            root = str(getattr(refusal, "package_root", ""))
            identity = hashlib.sha256((code + "\0" + root).encode("utf-8")).hexdigest()[:12]
            out.setdefault(f"package-{identity}", f"{code}: {root or 'unknown package'}")
        return out

    def _configure_task_plan(self, *, model_was_supplied: bool) -> None:
        """G14 — register the bounded, non-authoritative `update_plan` tool.

        Registration is this session's own composition decision, never a permission
        grant. It registers only when every condition holds: an explicitly supplied
        v2 model, Native Core bound as this same broker's budget core (so the turn
        accounting the no-progress policy reads is the loop's own), and a trusted
        Host sidecar that explicitly enables it. The tool is Runtime-only: it is
        never authorized by Core, so its registration adds no Core surface at all.

        The sidecar is a separate file beside `host.json`, deliberately: adding a
        field to Core's `HostConfig` would change every frozen provider projection
        (dispatch B6), and this tool needs none of Core's authority machinery.
        """
        self._task_plan_descriptor = None
        self._task_plan_config = None
        if self.native_host_config is None or not model_was_supplied:
            return
        if getattr(self.model, "contract_version", 1) != 2:
            return
        if getattr(self.broker, "budget_core", None) is not self.core:
            return
        from .task_plan import TaskPlanConfig
        try:
            config = TaskPlanConfig.from_host_file(Path(self.native_host_config))
        except Exception as exc:  # noqa: BLE001 - a malformed Host decision is a refusal
            raise SessionRefused(f"TASK_PLAN_CONFIG_INVALID: {exc}") from exc
        if not config.enabled:
            return
        from .task_plan import task_plan_descriptor
        from .tool_wiring import registration_for
        descriptor = task_plan_descriptor(enabled=True)
        if descriptor.tool_id in self.registry.declared_ids() or descriptor.tool_id in self.broker.adapters:
            raise SessionRefused("TASK_PLAN_TOOL_COLLISION")
        self.registry.register(registration_for(descriptor))
        self._task_plan_descriptor = descriptor
        self._task_plan_config = config

    def _configure_discovery(self) -> None:
        """G02.1 — read the Host's discovery decision and register `propose_scope` for it.

        The sidecar (`discovery-draft.json`, beside `host.json`) is written by the Host ONLY on
        `workbench.startDiscovery` runs — the same B6-avoiding sidecar pattern as the skill and
        plan gates: no Core HostConfig field moves. No sidecar means no proposal tool and every
        pre-G02.1 composition is byte-identical.

        The adapter validates every proposal against THIS workspace and the sidecar's protected
        paths at the tool boundary; the Host's apply path re-validates (defense in depth). The
        tool is PURE_READ/proposal-only: it grants no write, changes no authority and starts no
        execution — Core remains the only admission authority for the confirmed write run.
        """
        self._discovery_descriptor = None
        if self.native_host_config is None:
            return
        sidecar = Path(self.native_host_config).parent / "discovery-draft.json"
        if not sidecar.is_file():
            return
        import json as _json

        try:
            config = _json.loads(sidecar.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise SessionRefused(f"DISCOVERY_SIDECAR_INVALID: {exc}") from None
        if not isinstance(config, dict) or config.get("discovery") is not True:
            raise SessionRefused("DISCOVERY_SIDECAR_INVALID: not a discovery declaration")
        if not isinstance(config.get("protected_paths"), list) or not isinstance(config.get("max_files"), int) \
                or not isinstance(config.get("max_checks"), int):
            raise SessionRefused("DISCOVERY_SIDECAR_INVALID: bounds missing")
        if getattr(self.model, "contract_version", 1) != 2:
            return
        from .draft_proposals import ProposeScopeAdapter, propose_scope_descriptor
        from .tool_wiring import registration_for

        descriptor = propose_scope_descriptor(enabled=True)
        if descriptor.tool_id in self.registry.declared_ids() or descriptor.tool_id in self.broker.adapters:
            raise SessionRefused("PROPOSE_SCOPE_TOOL_COLLISION")
        self.registry.register(registration_for(descriptor))
        self.broker.adapters[descriptor.tool_id] = ProposeScopeAdapter(
            workspace=self.workspace, protected=tuple(config["protected_paths"]),
            task_id=self.core.task_id,
            run_id_provider=lambda: getattr(self, "run_id", "") or "unknown-run",
        )
        self._discovery_descriptor = descriptor
        self._discovery_bounds = dict(max_files=int(config["max_files"]), max_checks=int(config["max_checks"]))

    def model_manifest(self):
        from .tool_catalog import build_catalog
        from .tool_contracts import ToolManifest,ToolEffectClass
        from dataclasses import replace
        manifest=self.extension_tools.bridge.manifest if self.extension_tools is not None else build_catalog()
        readback = getattr(self, "_artifact_readback_descriptor", None)
        if readback is not None:
            manifest = ToolManifest([manifest.get(name) for name in manifest.tool_ids()
                if name != readback.tool_id] + [readback])
        # G01 C2 Task 4: when the session registered the diagnostic tool, the
        # enabled descriptor replaces the catalog's default-hidden one, so the
        # model sees exactly its four arguments. Unregistered runs keep the
        # hidden default, which model_schema never offers.
        repair = getattr(self, "_repair_diagnostic_descriptor", None)
        if repair is not None:
            manifest = ToolManifest([manifest.get(name) for name in manifest.tool_ids()
                if name != repair.tool_id] + [repair])
        # G14: the same substitution for the plan tool. The Host gate registered an
        # enabled descriptor, so the model sees its three arguments; every other run
        # keeps the catalog's default-hidden declaration, which model_schema never
        # offers. The tool is Runtime-only: it never reaches Core's authorize surface.
        plan = getattr(self, "_task_plan_descriptor", None)
        if plan is not None:
            manifest = ToolManifest([manifest.get(name) for name in manifest.tool_ids()
                if name != plan.tool_id] + [plan])
        # G02.1: the same substitution for the discovery proposal tool. Only a discovery run
        # registered it; the descriptor is PURE_READ and the adapter executes nothing.
        proposal = getattr(self, "_discovery_descriptor", None)
        if proposal is not None:
            manifest = ToolManifest([manifest.get(name) for name in manifest.tool_ids()
                if name != proposal.tool_id] + [proposal])
        if self.native_host_config is None:return manifest
        if getattr(self, "native_coding_config", None) is not None:
            from .tool_catalog import coding_batch_descriptor
            manifest = ToolManifest([manifest.get(name) for name in manifest.tool_ids()] + [coding_batch_descriptor()])
        # Discovery hints come only from the trusted Host's declared plan. They describe
        # the body Core expects; they neither request a demand nor grant execution, and
        # no proposed arguments are rewritten. Never expose private environment profiles.
        check_hint = ""
        if self.native_command_config is not None:
            import json
            host = json.loads(Path(self.native_host_config).read_text(encoding="utf-8"))
            checks = []
            for field in (host.get("draft") or {}).get("verification_plan", []):
                plan = field["value"]
                arguments = dict(commands=[plan["argv"]])
                # Missing optional fields belong to Core's defaults, not a Runtime copy.
                arguments.update({key: plan[key] for key in ("cwd", "timeout_s") if key in plan})
                checks.append(dict(check_id=plan["check_id"], arguments=arguments))
            if checks:
                check_hint = (" Host-declared checks: use only one arguments object as the call body; "
                    "check_id is a label, not an argument. Omit optional fields absent from that body. "
                    "Core still authorizes: " + json.dumps(checks))
        descriptors=[]
        reviewed_mcp_actions = {
            tool.action for contract in getattr(self.extension_tools,"native_mcp_contracts",())
            if "mcp_review" in contract.startup_descriptor for tool in contract.reviewed_tools
        }
        for descriptor in (manifest.get(tool_id) for tool_id in manifest.tool_ids()):
            if descriptor.tool_id=="run_code":
                descriptor=replace(descriptor,effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
                    configured=self.sdk_config is not None,unavailable_reason="explicit native SDK host configuration required" if self.sdk_config is None else "")
            elif descriptor.tool_id=="delegate_subagent":
                descriptor=replace(descriptor,configured=self.native_child_config is not None,
                    unavailable_reason="explicit native child host configuration required" if self.native_child_config is None else "")
            elif descriptor.tool_id in ("git_status","git_diff"):
                from .tool_contracts import ArgumentSpec
                configured=getattr(self,"native_git_config",None) is not None
                descriptor=replace(descriptor,arguments=(ArgumentSpec("paths","array"),),concurrent_safe=False,
                    configured=configured,unavailable_reason="explicit Native Git host configuration required" if not configured else "")
            elif descriptor.tool_id in ("job_start","job_list","job_output","job_kill"):
                from .tool_contracts import ArgumentSpec
                configured=getattr(self,'native_job_config',None) is not None
                descriptor=replace(descriptor,configured=configured,concurrent_safe=False,
                    unavailable_reason='' if configured else 'explicit Native job host configuration required')
                if descriptor.tool_id in ('job_list','job_output'):
                    descriptor=replace(descriptor,effect_class=ToolEffectClass.PURE_READ)
                if descriptor.tool_id=='job_start':descriptor=replace(descriptor,arguments=(*descriptor.arguments,ArgumentSpec('timeout_s','integer')))
                if descriptor.tool_id=='job_output':descriptor=replace(descriptor,arguments=(*descriptor.arguments,ArgumentSpec('offset','integer')))
            elif descriptor.tool_id in ("run_tests", "run_command"):
                descriptor=replace(descriptor,effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
                    configured=self.native_command_config is not None,
                    unavailable_reason="explicit native command host configuration required" if self.native_command_config is None else "")
                if descriptor.tool_id == "run_tests" and check_hint:
                    descriptor = replace(descriptor, arguments=tuple(
                        replace(argument, description=argument.description + (check_hint if argument.name == "commands"
                            else " Must match the same Host-declared check described in commands; omit undeclared optional fields."))
                        for argument in descriptor.arguments))
            autonomy = getattr(self, "autonomy", None)
            if autonomy is not None:
                allowed = {"read_file", "list_files", "list_dir", "list_tree", "grep", "search",
                           "git_status", "git_diff", "skill", "read_artifact",
                           "update_plan", "propose_scope"}
                if autonomy["mode"] != "plan":
                    allowed.update({"apply_patch", "delete_path", "move_path"})
                    allowed.update(reviewed_mcp_actions)
                    if self.native_coding_config is not None:
                        allowed.add("delegate_coding_batch")
                if descriptor.tool_id not in allowed:
                    descriptor = replace(descriptor, configured=False,
                                         unavailable_reason="not offered under this autonomy mode")
            descriptors.append(descriptor)
        return ToolManifest(descriptors)

    def _process_scope_guard(self, proposal):
        """Refuse process tools while Core says a path must not be modified.

        The check is deliberately about the *projection*, not the command text. `run_command`
        can build any path inside a child, and `run_tests` can write caches, logs or bytecode
        from a declared check, so neither argv nor a declared check is a write proof. An
        unavailable projection is also a refusal: no scope means no basis to start.
        """
        if proposal.tool_id not in _PROCESS_SCOPE_TOOLS:
            return None
        if getattr(self, "autonomy", None) is not None:
            adapter = (self.broker.adapters or {}).get(proposal.tool_id)
            if (proposal.tool_id == "run_tests" and getattr(adapter, "isolated_only", False)
                    and getattr(adapter, "isolation_plan", None) is not None
                    and getattr(self, "_isolation_policy", None) is not None):
                return None
            return "RUNTIME_PROCESS_SCOPE_AUTONOMY_ISOLATION_REQUIRED"
        # S3-a: a declared run_tests check with the mechanism (sidecar) and the Core-visible
        # policy may proceed -- but ONLY when this dispatch actually carries the demand-bound
        # isolation plan, which the verification dispatcher sets on the adapter BEFORE it calls
        # `broker.dispatch` (native_verification.py). A bare MODEL action carries no plan, and
        # Core issues isolation admissions only for verification demands, so it can never hold
        # one: the pre-S3-a projection rule applies to it unchanged (protected -> refused before
        # budget and start; unprotected -> the Core-admitted host plan is the legal route).
        # R117 attempt 5 measured the old blanket allow: the model action reached the container
        # admission-less and Core settled UNKNOWN (PROCESS_EXECUTION_BINDING_MISMATCH).
        # `run_command` is never allowed.
        if proposal.tool_id == "run_tests" and getattr(self, "process_isolation", None) is not None \
                and getattr(self, "_isolation_policy", None) is not None:
            adapter = self.broker.adapters.get("run_tests") if isinstance(
                getattr(self.broker, "adapters", None), dict) else None
            if adapter is not None and getattr(adapter, "isolation_plan", None) is not None:
                return None
        try:
            policy = self._current_native_path_policy()
        except Exception:  # noqa: BLE001 - an unavailable scope must not become an allow
            return _PROCESS_SCOPE_UNAVAILABLE
        if policy.must_not_modify:
            return _PROCESS_SCOPE_UNPROVEN
        return None

    def _current_native_path_policy(self):
        from .native_paths import NativePathPolicy,NativePathRefused
        if not getattr(self,"_opened",False):raise NativePathRefused("CORE_SCOPE_NOT_ADMITTED")
        authority=self.core.task_authority(authority_epoch=self._epoch)
        if isinstance(authority,ABIRefusal) or not authority.available or authority.projection is None:raise NativePathRefused("CORE_SCOPE_UNAVAILABLE")
        policy=NativePathPolicy.from_projection(self.workspace,authority.projection)
        # Host-selected private state/profile locations are extra denials, never read grants.
        from dataclasses import replace
        file_limit = getattr(self, "native_file_max_bytes", None)
        if file_limit is not None:
            policy = replace(policy, max_file_bytes=file_limit,
                             max_input_bytes=max(policy.max_input_bytes, 2 * (file_limit + 1)))
        autonomy = getattr(self, "autonomy", None)
        if autonomy is not None:
            write_paths = []
            for path in autonomy["allowed_write_paths"]:
                target = policy._candidate(path)
                if any(target.is_relative_to(policy._candidate(scope)) for scope in policy.write_scopes):
                    write_paths.append(path)
            oracle_paths = [path for check in autonomy["check_input_paths"].values()
                            for path in check["oracle_paths"]]
            policy = replace(policy, write_scopes=tuple(write_paths) if autonomy["mode"] != "plan" else (),
                             must_not_modify=tuple(dict.fromkeys((*policy.must_not_modify, *oracle_paths))))
        private=[]
        for value in (getattr(self,"permission_profile",None),getattr(self,"native_host_config",None),
                      getattr(self,"meta_root",None),getattr(self,"run_home",None)):
            if value is None:continue
            try:selections=(Path(os.path.abspath(value)),Path(value).resolve(strict=False))
            except OSError:
                from .native_paths import NativePathRefused
                raise NativePathRefused("PRIVATE_HOST_PATH_UNRESOLVED") from None
            for selected in selections:
                if selected==policy.workspace_root or policy.workspace_root in selected.parents:
                    private.append(selected.relative_to(policy.workspace_root).as_posix() or ".")
        bounds=getattr(self,"tool_call_bounds",None)
        if bounds is not None and bounds.output_bytes==0:raise NativePathRefused("OUTPUT_BUDGET_ZERO")
        return replace(policy,host_private_paths=tuple(dict.fromkeys(private)),
            max_output_bytes=min(policy.max_output_bytes,bounds.output_bytes) if bounds is not None else policy.max_output_bytes)

    def _configure_native_file_paths(self):
        """Native-only path restrictions. These adapters may deny; Core alone may allow."""
        if self.native_host_config is None:return
        adapters=self.broker.adapters
        for tool_id in ("git_status","git_diff","job_start","job_list","job_output","job_kill"):
            self.registry._by_id.pop(tool_id,None)
            if adapters is not None:adapters.pop(tool_id,None)
        if adapters is None:
            from .tools import FileWriteAdapter
            from .native_paths import NativeFixedWriteAdapter
            if isinstance(self.broker.adapter,FileWriteAdapter):
                self.broker.adapter=NativeFixedWriteAdapter(workspace_root=self.workspace,policy=self._current_native_path_policy,wrapped=self.broker.adapter)
            return
        if getattr(self,"_native_file_adapters_ready",False):return
        from .native_paths import NativeReadFileAdapter,NativeListDirAdapter,NativeGrepAdapter,NativeTreeAdapter,NativeWriteAdapter
        factory=self._current_native_path_policy
        replacements={"read_file":NativeReadFileAdapter,"list_dir":NativeListDirAdapter,"grep":NativeGrepAdapter,
                      "search":NativeGrepAdapter,"list_tree":NativeTreeAdapter,"list_files":NativeTreeAdapter}
        instances={}
        for tool_id,kind in replacements.items():
            if tool_id not in adapters:continue
            if kind not in instances:instances[kind]=kind(workspace_root=self.workspace,policy=factory)
            adapters[tool_id]=instances[kind]
        for tool_id in ("apply_patch","delete_path","move_path"):
            if tool_id in adapters:adapters[tool_id]=NativeWriteAdapter(workspace_root=self.workspace,policy=factory,wrapped=adapters[tool_id],journal=lambda:self.edit_journal)
        self._native_file_adapters_ready=True

    def _configure_native_git_jobs(self):
        """Trusted composition; the existing Broker and Core still own dispatch admission."""
        if self.native_host_config is None:return
        from .native_git import NativeGitConfig,NativeGitAdapter
        from .tool_wiring import registration_for
        config=getattr(self,"native_git_config",None)
        for tool_id in ("git_status","git_diff"):
            self.registry._by_id.pop(tool_id,None)
            if self.broker.adapters is not None:self.broker.adapters.pop(tool_id,None)
        if config is not None:
            if not isinstance(config,NativeGitConfig) or self.broker.adapters is None:raise SessionRefused("TRUSTED_NATIVE_GIT_CONFIG_REQUIRED")
            if config.max_output_bytes>self.tool_call_bounds.output_bytes or config.max_timeout_s>self.tool_call_bounds.wall_seconds:raise SessionRefused("GIT_LIMIT_EXCEEDS_CORE_RESERVATION")
            from .native_lifecycle import NativeLifecycleBridge
            lifecycle=NativeLifecycleBridge(core=self.core,artifact_root=self.artifacts._root) if getattr(self,'_opened',False) else None
            adapter=NativeGitAdapter(workspace_root=self.workspace,config=config,path_policy=self._current_native_path_policy,lifecycle=lifecycle)
            for tool_id in ("git_status","git_diff"):
                self.registry.register(registration_for(self.model_manifest().get(tool_id)))
                self.broker.adapters[tool_id]=adapter
        job_config=getattr(self,'native_job_config',None)
        for tool_id in ('job_start','job_list','job_output','job_kill'):
            self.registry._by_id.pop(tool_id,None)
            if self.broker.adapters is not None:self.broker.adapters.pop(tool_id,None)
        if job_config is not None:
            from .native_jobs import NativeJobConfig,NativeJobRegistry,NativeJobAdapter
            from .native_lifecycle import NativeLifecycleBridge
            if not isinstance(job_config,NativeJobConfig):raise SessionRefused('TRUSTED_NATIVE_JOB_CONFIG_REQUIRED')
            if job_config.max_output_bytes>self.tool_call_bounds.output_bytes or job_config.max_lifetime_s>self.tool_call_bounds.wall_seconds:
                raise SessionRefused('JOB_LIMIT_EXCEEDS_CORE_RESERVATION')
            if not getattr(self,'_opened',False):return
            registry=getattr(self,'native_jobs',None)
            if registry is None:
                bridge=NativeLifecycleBridge(core=self.core,artifact_root=self.artifacts._root)
                registry=NativeJobRegistry(root=self.run_home/safe_run_component(self.run_id)/'native-jobs',workspace=self.workspace,
                    run_id=self.run_id,config=job_config,reporter=bridge.report_job,path_policy=self._current_native_path_policy)
                bridge.registry=registry;self.native_jobs=registry;self._native_job_bridge=bridge
            # G11 B5 -- the Host-owned terminal surface over THIS registry. It exists only when
            # the Host config enabled `jobs.interactive_stdin` (a USER surface: the model-side
            # descriptor stays HIDDEN and no model adapter is wired here), so the default
            # remains byte-identical to the pre-B5 behaviour.
            if getattr(job_config,'interactive_stdin',False) and getattr(self,'native_terminal',None) is None:
                from .native_terminal import NativeTerminalRegistry
                self.native_terminal=NativeTerminalRegistry(registry=registry)
            adapter=NativeJobAdapter(registry=registry,binding_for=lambda inv:None,
                core_job_for=lambda runtime_id:registry._owned(runtime_id).core_job_id,lifecycle=self._native_job_bridge)
            for tool_id in ('job_start','job_list','job_output','job_kill'):
                self.registry.register(registration_for(self.model_manifest().get(tool_id)))
                self.broker.adapters[tool_id]=adapter

    @property
    def has_native_live_jobs(self):
        family=getattr(self,'extension_tools',None)
        producers=tuple(getattr(family,'native_mcp_producers',{}).values())
        if any(p.transport is not None and (not p.closed or (getattr(p.transport,'tree',None) is not None and not p.transport.tree.reclaimed_known)) for p in producers):return True
        registry=getattr(self,'native_jobs',None)
        if registry is None:return False
        with registry.lock:jobs=tuple(registry.jobs.values())
        return any(not job.terminal_reported or not job.tree.reclaimed_known for job in jobs)

    def poll_native_jobs(self):
        self._require_owner_thread()
        family=getattr(self,'extension_tools',None)
        mcp_results=()
        if getattr(family,'native_mcp_producers',None):
            if not self._heartbeat_writer():
                for producer in tuple(family.native_mcp_producers.values()):producer.signal_cancel()
            mcp_results=family.poll_native_mcp()
        registry=getattr(self,'native_jobs',None)
        if registry is None or registry.closed:return bool(mcp_results)
        with registry.lock:jobs=tuple(registry.jobs.values())
        before=[registry._record(job) for job in jobs]
        live=any(not job.terminal_reported or not job.tree.reclaimed_known for job in jobs)
        try:owner_live=not live or self._heartbeat_writer()
        except Exception:owner_live=False
        if not owner_live:
            # A lost lease removes power. Signals stay within the original owned trees;
            # only already-terminal facts may use the restricted settlement route.
            for job in jobs:
                if not job.tree.reclaimed_known:registry._signal(job,'OWNER_LEASE_LOST')
                if not job.terminal_reported and job.tree._process.poll() is not None:registry._refresh(job)
        else:registry.catalogue()
        return bool(mcp_results) or before!=[registry._record(job) for job in jobs]

    def _configure_native_mcp(self):
        family=self.extension_tools
        if self.native_host_config is None or not getattr(family,'native_mcp_contracts',()):return
        self._require_owner_thread()
        host=json.loads(Path(self.native_host_config).read_text(encoding='utf-8'))
        family.bind_native_mcp(core=self.core,artifact_root=host['artifact_root'],
            control_pump=self.mcp_control_pump)
        for tool_id,adapter in family.internal_mcp_adapters.items():
            registration=family.bridge.dispatch_registration(tool_id)
            if registration is None:raise SessionRefused('MCP_STARTUP_HOST_DESCRIPTOR_REQUIRED')
            self.registry.register(registration);self.broker.adapters[tool_id]=adapter
        self._native_mcp_starts={}
        self._native_mcp_phase_counts={}

    def _start_native_mcp(self,loop):
        """Explicit host enablement requests a distinct reviewed command, never a read grant."""
        family=self.extension_tools
        for tool_id,adapter in getattr(family,'internal_mcp_adapters',{}).items():
            if not adapter.enabled():continue
            producer=adapter.producer
            review_available = getattr(producer, "review_available", None)
            if callable(review_available) and review_available():continue
            contract=adapter.contract
            if getattr(producer, "closed", False):
                if not family.restart_reclaimed_mcp(adapter, core=self.core, artifact_root=self.artifacts._root,
                                                     stop_event=self._stop_requested):
                    return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,turns=0,finish_attempts=0,termination_reason='MCP_SESSION_CLOSED')
                producer=adapter.producer
            if producer.protocol_ready and getattr(producer, "review", None) is not None:
                phase='ping' if producer.health_reason=='MCP_PING_REQUIRED' else 'tools/list'
            elif not producer.session_id:
                phase='startup'
            elif contract.transport=='streamable_http' and producer.protocol_state=='INITIALIZE_REPLIED':
                phase='initialized'
            else:
                return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,turns=0,finish_attempts=0,termination_reason='MCP_PROTOCOL_NOT_READY')
            request_key=tool_id+':'+phase
            record=self._native_mcp_starts.get(request_key)
            if record is None:
                from uuid import uuid4
                from .tool_args import ToolCallArgs
                call=ToolCallArgs(args=dict(extension_id=contract.extension_id,resource_id=contract.resource_id))
                if phase!='startup':
                    call=ToolCallArgs(args=dict(extension_id=contract.extension_id,resource_id=contract.resource_id,
                        session_id=producer.session_id,operation='stdio_rpc' if contract.transport=='stdio' else 'post_rpc',
                        message_kind='notification' if phase=='initialized' else 'request',
                        method='notifications/initialized' if phase=='initialized' else phase))
                proposal=ActionProposal(tool_id=tool_id,args_digest=call.digest,call=call,rationale='Host explicitly enabled this reviewed MCP resource')
                invocation_id=self.run_id+':mcp-'+phase.replace('/','-')+':'+hashlib.sha256(tool_id.encode()).hexdigest()[:24]
                if getattr(producer, "review", None) is not None:
                    invocation_id += ':' + str(self._native_mcp_phase_counts.get(request_key,0))
                record=(proposal,uuid4().hex,invocation_id);self._native_mcp_starts[request_key]=record
            proposal,attempt_id,invocation_id=record
            dispatch=self.broker.dispatch(proposal=proposal,attempt_id=attempt_id,invocation_id=invocation_id,
                log=self._log,authority_epoch=self._epoch,wall_time=time.time())
            pending=self.core.pending_approval_for(invocation_id)
            if dispatch.refused_before_start and pending is not None and pending.status in ('PENDING','ALLOWED'):
                return RunResult(outcome=RunOutcome.ASKED_HUMAN,turns=0,finish_attempts=0,termination_reason='MCP_STARTUP_EXACT_APPROVAL_REQUIRED')
            if dispatch.refused_before_start:return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,turns=0,finish_attempts=0,termination_reason=dispatch.refusal_reason)
            loop._settle_to_core(dispatch,invocation_id=invocation_id,log=self._log,epoch=self._epoch,wall_time=time.time())
            if dispatch.observation is None or dispatch.attempt.state.value in ('SETTLED_UNKNOWN','OBSERVED_UNKNOWN'):
                return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,turns=0,finish_attempts=0,termination_reason='MCP_STARTUP_UNKNOWN')
            self._native_mcp_starts.pop(request_key,None)
            self._native_mcp_phase_counts[request_key]=self._native_mcp_phase_counts.get(request_key,0)+1
            if ((phase=='startup' and producer.protocol_state=='INITIALIZE_REPLIED')
                    or (phase in ('startup','initialized') and producer.protocol_ready and producer.review is not None)
                    or (phase=='tools/list' and producer.health_reason=='MCP_PING_REQUIRED')):
                return self._start_native_mcp(loop)
            if not producer.review_available():
                producer.signal_cancel()
                producer.close()
                adapter.finalize_lifetime()
                return RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,turns=0,finish_attempts=0,
                    termination_reason=producer.protocol_state if producer.review is not None else 'MCP_INITIALIZATION_UNKNOWN')
        return None

    def _configure_native_commands(self):
        if self.native_host_config is None:
            return
        from .native_commands import NativeCommandAdapter, NativeCommandConfig
        from .tool_wiring import registration_for
        for tool_id in ("run_tests", "run_command"):
            self.registry._by_id.pop(tool_id, None)
            if self.broker.adapters is not None:
                self.broker.adapters.pop(tool_id, None)
        config = self.native_command_config
        if config is None:
            return
        if not isinstance(config, NativeCommandConfig) or self.broker.adapters is None:
            raise SessionRefused("TRUSTED_NATIVE_COMMAND_CONFIG_REQUIRED")
        if config.max_output_bytes > self.tool_call_bounds.output_bytes or config.max_timeout_s > self.tool_call_bounds.wall_seconds:
            raise SessionRefused("COMMAND_LIMIT_EXCEEDS_CORE_RESERVATION")
        autonomy = getattr(self, "autonomy", None)
        tools = ("run_tests", "run_command") if autonomy is None else (
            ("run_tests",) if autonomy["mode"] != "plan" and autonomy["check_input_paths"] else ())
        for tool_id in tools:
            self.registry.register(registration_for(self.model_manifest().get(tool_id)))
            adapter = NativeCommandAdapter(workspace_root=self.workspace, config=config)
            adapter.isolated_only = autonomy is not None
            self.broker.adapters[tool_id] = adapter

    def _configure_native_special_tools(self):
        if self.native_host_config is None:return
        from .sdk import SDKCallbackConfig,SDKRunCodeAdapter
        from .native_child import NativeChildConfig,NativeChildAdapter
        from .tool_wiring import registration_for
        for value,expected in ((self.sdk_config,SDKCallbackConfig),(self.native_child_config,NativeChildConfig)):
            if value is not None and not isinstance(value,expected):raise SessionRefused("TRUSTED_NATIVE_CAPABILITY_CONFIG_REQUIRED")
        for tool_id in ("run_code","delegate_subagent"):
            self.registry._by_id.pop(tool_id,None)
            if self.broker.adapters is not None:self.broker.adapters.pop(tool_id,None)
        if self.sdk_config is not None:
            self.registry.register(registration_for(self.model_manifest().get("run_code")))
            self.broker.adapters["run_code"]=SDKRunCodeAdapter(workspace_root=self.workspace,
                callback_factory=lambda invocation:self.create_sdk_channel(getattr(self._last_loop,"active_invocation_id",invocation.attempt_id)),
                max_output_bytes=self.sdk_config.max_output_bytes)
        if self.native_child_config is not None:
            self.registry.register(registration_for(self.model_manifest().get("delegate_subagent")))
            self.broker.adapters["delegate_subagent"]=NativeChildAdapter(session=self,config=self.native_child_config)
        if self.native_coding_config is not None:
            from .native_child import NativeCodingBatchAdapter
            if self.autonomy is None or self.autonomy["mode"] == "plan":
                raise SessionRefused("CODING_DELEGATION_REQUIRES_CONFIRMED_WRITE_MODE")
            self.registry.register(registration_for(self.model_manifest().get("delegate_coding_batch")))
            self.broker.adapters["delegate_coding_batch"] = NativeCodingBatchAdapter(
                session=self, config=self.native_coding_config,
                preflight=self._coding_publish_preflight, publish=self._publish_coding_child,
            )

    def _coding_publish_preflight(self):
        from .native_edit_journal import coding_publication_recorded, recover_coding_transaction
        from .process_isolation import CodingPublishRefused, provision_local_coding_publish_state

        self._require_owner_thread()
        coding = self.native_coding_config
        state = self._coding_publication_state()
        root = Path(self.autonomy_artifact_root).parents[3]
        other = root if coding.publish_mode == "local_owner_handle_lock" else root / "coding-publication"
        if coding_publication_recorded(self.workspace, other):
            raise CodingPublishRefused("MERGE_RECOVERY_REQUIRED")
        if coding.publish_mode == "local_owner_handle_lock":
            provision_local_coding_publish_state(self.workspace, state, managed_anchor=coding.publisher_anchor)
        recover_coding_transaction(self.workspace, state, coding.publisher_sid,
                                   managed_anchor=coding.publisher_anchor, publish_mode=coding.publish_mode)

    def _coding_publication_state(self):
        # NativeDesktopBackend owns state/tasks/<task>/runtime/artifacts. The
        # publisher lease belongs to the workspace, never to an individual run.
        state = Path(self.autonomy_artifact_root).parents[3]
        return state / "coding-publication" if self.native_coding_config.publish_mode == "local_owner_handle_lock" else state

    def _publish_coding_child(self, *, invocation, cohort, receipt, changes):
        import math
        from ..abi import AuthorizationOutcome, AuthorizeActionRequest
        from .native_edit_journal import publish_coding_transaction
        from .process_isolation import CodingPublishRefused
        from .real_core_client_v05 import CoreV05Refused, ResourceBounds
        from .tool_args import ToolCallArgs

        self._require_owner_thread()
        if self._stop_requested.is_set() or self.execution_control in ("cancel", "pause"):
            return dict(status="rejected", reason="CHILD_CANCELLED")
        if not changes:
            return dict(status="merged", reason=None)
        start = time.monotonic()
        actual_changes, publication = [], []
        for change in changes:
            path, op, body = change['path'], change['action'], change['content']
            entry = dict(op=op, path=path)
            if body is not None:
                entry['content'] = body.decode('utf-8', errors='strict')
            actual_changes.append(entry)
            pre, post = change['preimage_sha256'], change['postimage_sha256']
            publication.append(dict(path=path, before_sha256=None if pre == 'ABSENT' else pre,
                                    after_sha256=None if post == 'ABSENT' else post, content=body))
        child_id = receipt['child_id']
        merge_id = 'merge-' + child_id
        args = ToolCallArgs(args=dict(changes=actual_changes, coding_merge=dict(batch_id=cohort['batch_id'], child_id=child_id)))
        identity = ActionIdentity(merge_id, "apply_patch", args.digest)
        effect = "RECONCILABLE_WRITE"
        try:
            self.core.prepare_tool_budget(merge_id, bounds=self.tool_call_bounds, actual_args=args.args)
            decision = self.core.authorize_action(
                AuthorizeActionRequest(invocation_id=merge_id, action="apply_patch", effect_class=effect,
                    args_digest=args.digest, binding_digest=identity.body_digest()), authority_epoch=self._epoch,
            )
        except CoreV05Refused as refused:
            return dict(status="rejected", reason=refused.code)
        if isinstance(decision, ABIRefusal):
            return dict(status="rejected", reason=decision.reason.value)
        if decision.outcome is not AuthorizationOutcome.ALLOW:
            reason = decision.scope_refusal.code if getattr(decision, 'scope_refusal', None) else 'CHILD_MERGE_CORE_DENIED'
            return dict(status="rejected", reason=reason)
        paths = [entry['path'] for entry in publication]
        outcome, reason = "FAILED", None
        try:
            if self._stop_requested.is_set() or self.execution_control in ("cancel", "pause"):
                raise CodingPublishRefused("CHILD_CANCELLED")
            if self.edit_journal is not None:
                self.edit_journal.capture_before(self.workspace, paths, "apply_patch", invocation_id=merge_id)
            result = publish_coding_transaction(self.workspace, self._coding_publication_state(), merge_id,
                publication, self.native_coding_config.publisher_sid,
                managed_anchor=self.native_coding_config.publisher_anchor,
                publish_mode=self.native_coding_config.publish_mode)
            if result.get("publish_isolation_mode") != self.native_coding_config.publish_mode:
                raise CodingPublishRefused("MERGE_RECOVERY_REQUIRED")
            outcome = "SUCCEEDED"
            if self.edit_journal is not None:
                self.edit_journal.mark_applied(self.workspace, paths, invocation_id=merge_id,
                    expected_after={entry['path']: dict(sha=entry['after_sha256'],
                        exists=entry['after_sha256'] is not None) for entry in publication})
        except CodingPublishRefused as refused:
            reason = refused.code
            if reason == "MERGE_RECOVERY_REQUIRED":
                outcome = "OUTCOME_UNKNOWN"
        except Exception:
            outcome, reason = "OUTCOME_UNKNOWN", "MERGE_RECOVERY_REQUIRED"
        answer = self.core.settle_effect(
            SettleEffectRequest(invocation_id=merge_id, tool="apply_patch", effect_class=effect,
                args_digest=args.digest, binding_digest=identity.body_digest(), outcome=outcome,
                affected_paths=paths if outcome == "SUCCEEDED" else ()), authority_epoch=self._epoch,
        )
        elapsed = math.ceil(time.monotonic() - start)
        actual = (None if outcome == "OUTCOME_UNKNOWN" else ResourceBounds(
            requests=0, tool_calls=1, tokens=0, output_bytes=0, wall_seconds=elapsed))
        usage = self.core.settle_tool_usage(merge_id, actual=actual)
        if (isinstance(answer, ABIRefusal) or usage is None or usage.outcome_certainty != "known"
                or usage.overrun or outcome == "OUTCOME_UNKNOWN"):
            return dict(status="unknown", reason=reason or "MERGE_RECOVERY_REQUIRED")
        return dict(status="merged" if outcome == "SUCCEEDED" else "rejected", reason=reason)

    def create_sdk_channel(self,invocation_id):
        from .sdk import SDKCallbackConfig,SDKCallbackChannel
        if self.native_host_config is None or not isinstance(self.sdk_config,SDKCallbackConfig):raise SessionRefused("SDK_NOT_CONFIGURED")
        if self._last_loop is None:raise SessionRefused("SDK_REQUIRES_ACTIVE_RUNTIME_LOOP")
        return SDKCallbackChannel(session=self,invocation_id=invocation_id,config=self.sdk_config)

    def _derive_delegation_policy(self, child_model) -> object:
        """UPG5 -- derive a read-only delegation declaration from the catalogue's read tools.

        The allow-list is the set of catalogue tools whose effect class is PURE_READ, filtered
        through DelegationScope, which refuses anything else at construction. So the derived
        policy cannot grant a write or an unknown effect: the tools it names were classified by
        the manifest, and the scope refuses the rest. max_actions and max_model_requests are
        the documented defaults, small on purpose.
        """
        from .delegation import DelegationPolicy
        from .tool_catalog import build_catalog
        from .tool_contracts import ToolEffectClass
        from .tool_wiring import registry_from_manifest

        manifest = build_catalog()
        dispatchable = registry_from_manifest(manifest)
        read_only = tuple(
            tool_id
            for tool_id in dispatchable.declared_ids()
            if manifest.get(tool_id).effect_class is ToolEffectClass.PURE_READ
        )
        return DelegationPolicy(
            child_adapter=child_model,
            allowed_tool_ids=read_only,
            objective="delegated read-only research",
        )

    # -- lifecycle ------------------------------------------------------------------

    def open(self, *, spec_ref: str, idempotency_key: str, start_wall_time: float = 0.0,
             recover_first: bool = True) -> "RuntimeSession":
        """Open (or re-bind) the Core run and the durable Runtime log.

        The order is the §20 recovery order: the Core run is opened first so the epoch is a
        **read** value, then the durable log is attached, then — if it already holds unsettled
        work — the canonical recovery pass runs. Nothing here calls a model.
        """
        if self._closed:
            raise SessionRefused("this session is closed")
        self._owner_thread_id = get_ident()
        self._spec_ref = spec_ref

        # **A run id that repeats its own task id is refused — BEFORE Core is called.**
        # Core derives `run_id = f"{task_id}:{idempotency_key}"`, so a caller that passes the
        # task id AS the key gets `UAT-1:UAT-1`. That id is legal and harmless to Core, but it is
        # meaningless to a human, it reads as a bug in every log it appears in, and it is how a
        # DI0 probe accidentally created a second run beside the intended one in one store.
        #
        # The check runs here, not after `open_run`, because Core CREATES the run as a side
        # effect of admitting it. A guard placed afterwards still leaves a `RUN_CREATED` row for
        # a run nothing will ever drive — measured, and it is exactly the kind of untidiness that
        # makes "which run was mine?" a question the operator has to ask. `task_id` is readable
        # from the spec before the call, and the run id is a pure function of the pair, so
        # nothing is guessed.
        #
        # Refused rather than renamed: silently rewriting the operator's key would make the run
        # id stop being a function of what they asked for, and the point of an idempotency key is
        # that the caller controls it.
        task_id = self._task_id_from_spec(spec_ref) if spec_ref else ""
        if task_id and idempotency_key:
            if idempotency_key == task_id or idempotency_key.startswith(f"{task_id}:"):
                raise SessionRefused(
                    f"the idempotency key {idempotency_key!r} repeats the task id {task_id!r}, "
                    f"which would make the run id {task_id}:{idempotency_key!r}. Use a key that "
                    "names the ATTEMPT (for example 'desktop' or 'uat-1'), not the task."
                )

        # **G04** -- the inherited conversation is verified BEFORE Core is called. A tampered,
        # missing or cross-project checkpoint refuses here so a child run is never created with
        # inheritance it cannot trust (the same "no undriven run" discipline as the idempotency
        # guard above). Loading is deterministic: a restart with the same file verifies the same
        # digest and recovers the same checkpoint.
        self.conversation_checkpoint = None
        self.checkpoint_anchor_status = "NOT_APPLICABLE"
        if self._conversation_checkpoint_path is not None:
            from .conversation_checkpoint import (
                CheckpointRefused, load_checkpoint, registry_beside, verify_checkpoint,
                TrustAnchorRefused,
            )

            try:
                self.conversation_checkpoint = load_checkpoint(
                    Path(self._conversation_checkpoint_path),
                    expected_workspace=str(self.workspace),
                )
            except CheckpointRefused as exc:
                raise SessionRefused(f"{exc.code}: {exc.detail}") from None
            # G04 D2=T1: the Host trust anchor is checked at LOAD, in the formal entry path.
            # A self-consistent rewrite loads fine on its own digest, so without this the
            # forged inheritance would be accepted. Default OFF: `verify_checkpoint` returns
            # DISABLED and nothing changes.
            try:
                self.checkpoint_anchor_status = verify_checkpoint(
                    self.conversation_checkpoint,
                    registry_beside(Path(self._conversation_checkpoint_path)),
                )
            except TrustAnchorRefused as exc:
                raise SessionRefused(f"{exc.code}: {exc.detail}") from None

        admitted_spec_ref = spec_ref
        if self.native_host_config is not None:
            bound_spec = self.core._host_spec_ref
            matches_path = False
            if bound_spec:
                selected = Path(spec_ref)
                if not selected.is_absolute():
                    selected = self.workspace / selected
                matches_path = selected.resolve() == Path(bound_spec).resolve()
            if spec_ref not in (self.core.task_id, bound_spec) and not matches_path:
                raise SessionRefused("HOST_BINDING_MISMATCH: spec differs from explicit native host")
            admitted_spec_ref = self.core.task_id
            self._spec_ref = admitted_spec_ref
        opened = self.core.open_run(
            OpenRunRequest(spec_ref=admitted_spec_ref, idempotency_key=idempotency_key)
        )
        if isinstance(opened, ABIRefusal):  # defensive: open_run has no refusal arm
            raise SessionRefused(f"Core refused the run: {opened.reason.value}")
        self.run_id = opened.run_id
        self._epoch = int(opened.authority_epoch)
        self.admitted = bool(getattr(opened, "admitted", True))
        if self.native_host_config is not None:
            authority = self.core.budget_view().get("authority")
            spec = authority.get("spec", authority) if isinstance(authority, dict) else None
            root = spec.get("repo_root") if isinstance(spec, dict) else None
            if not isinstance(root, str) or Path(root).expanduser().resolve() != self.workspace:
                raise SessionRefused("WORKSPACE_BINDING_MISMATCH: selected workspace differs from Core-admitted scope")

        self._log = open_run_log(
            run_id=self.run_id, start_wall_time=start_wall_time,
            path=self.run_home / safe_run_component(self.run_id) / "run.db",
        )
        self._log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.RUNTIME_STARTED,
            authority_epoch=self._epoch,
            wall_time=start_wall_time,
            detail=f"surface=integrated-desktop spec_ref={self._spec_ref} workspace={self.workspace}",
        )
        self._opened = True

        if recover_first:
            self.recover()
        if self.native_host_config is not None:
            self._current_native_path_policy()
            if self._native_edit_journal_requested:
                from .native_edit_journal import NativeEditJournal
                self.edit_journal=NativeEditJournal(self._native_edit_journal_path,
                    policy=self._current_native_path_policy,task_id=self.core.task_id,run_id=self.run_id)
            self._configure_native_file_paths()
            self._configure_native_git_jobs()
            self.attach_inbox()
            self._restore_native_presentation()
        return self

    def _restore_native_presentation(self) -> None:
        """Project durable Runtime presentation only; never mint a Core verdict or execute."""
        if self._log is None:return
        cursor=None;documents={};text="";artifact="";reason=""
        for linked in self._log.entries:
            entry=linked.entry
            if entry.kind is RuntimeEventKind.RUNTIME_STOPPED:reason=entry.detail
            try:item=json.loads(entry.detail)
            except (ValueError,TypeError):continue
            if not isinstance(item,dict):continue
            if item.get("event")=="MODEL_V2_BATCH":documents[item["document"]["turn_id"]]=item["document"]
            elif item.get("event")=="MODEL_V2_CURSOR":cursor=item["state"]
            elif item.get("event")=="PUBLIC_RESPONSE":text=item.get("public_text","");artifact=item.get("artifact_id","")
        if cursor is None:return
        document=documents.get(cursor.get("batch_id"),{})
        outcome=RunOutcome.STOPPED_FOR_SAFETY
        if cursor.get("status") in ("complete","pending") and document.get("termination")=="RESPONSE_ENDED":
            outcome=RunOutcome.RESPONSE_ENDED;reason="RESPONSE_ENDED"
        elif cursor.get("status") in ("question","approval"):
            outcome=RunOutcome.ASKED_HUMAN
            reason=reason.removeprefix("ASK_HUMAN: ")
            if cursor["status"]=="question":text=document.get("actions",[{}])[0].get("arguments",{}).get("question",text)
        elif cursor.get("status")=="dispatching":reason="UNKNOWN_PENDING_ACTION_REQUIRES_REVIEW"
        elif cursor.get("status")=="model_unknown":reason="MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW"
        self._last_run_snapshot=self._snapshot_run(RunResult(outcome=outcome,turns=len(documents),finish_attempts=0,
            termination_reason=reason,public_text=text,response_artifact_id=artifact),elapsed_ms=0)

    def _task_id_from_spec(self, spec_ref: str) -> str:
        """The task id the spec declares, read before Core is asked to admit a run.

        Only `task_id` is wanted — the one field `run_id` is derived from — so the spec is read
        as JSON rather than validated into Core's `TaskSpec` model. Two reasons: the Runtime does
        not own that model (Core does, and reaching for it would be the import this boundary
        exists to avoid), and a spec that fails Core's validation should fail **at Core's door**
        with Core's own refusal, not here with a different one.

        A spec that cannot be read yields an empty task id, which disables the self-reference
        guard rather than raising: the guard is a courtesy, and Core's refusal is the authority.
        """
        path = Path(spec_ref)
        if not path.is_absolute():
            path = self.meta_root / path
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ""
        if not isinstance(document, dict):
            return ""
        value = document.get("task_id")
        return str(value) if value else ""

    def recover(self) -> RecoveryReport:
        """Run the canonical recovery pass against the durable log.

        `recover` is the R5 §20 sequence: it re-reads Core's authority, re-reads proof state,
        settles uncertain effects by policy, and rebuilds the Frontier. It **never calls a
        model**, which is why it is safe to run on every open.
        """
        if self._log is None:
            raise SessionRefused("recover() requires an open durable log")
        self._recovery = recover(
            run_id=self.run_id, core=self.core, log=self._log,
            expected_protocol_version=None,
            lease_ttl_seconds=self.lease_ttl_seconds,
            holder=(self.core.holder if self.native_host_config is not None else None),
        )
        self._epoch = int(self._recovery.authority_epoch)
        return self._recovery

    @property
    def recovery(self) -> RecoveryReport | None:
        return self._recovery

    @property
    def log(self) -> DurableExecutionLog | None:
        return self._log

    def cache_attempts(self):
        """Replay owned cache telemetry without interpreting prompts or model batches."""
        from .providers import cache_attempt_from_log
        return (sample for entry in self._log or () if (sample := cache_attempt_from_log(entry)) is not None)

    def sync_extensions(self):
        """Owner-thread composition: validate the complete active surface before publishing."""
        family = self.extension_tools
        if family is None:
            return
        from copy import deepcopy
        from .extension_tool_bridge import ExtensionToolBridge
        from .extension_adapter import extension_adapters
        active_tools = family.registry.contributed_tools()
        allowed_actions = family.bridge.allowed_actions
        if allowed_actions is not None:
            active_tools = tuple(tool for tool in active_tools if tool.tool_id in allowed_actions)
        active_public = [] if getattr(family,'hooks_only',False) else [tool.tool_id for tool in active_tools]
        active_hooks = list(family.internal_hook_ids())
        active_mcp=list(family.internal_mcp_ids())
        for key,producer in tuple(family.native_mcp_producers.items()):
            extension=family.registry.get(key[0])
            if extension is None or not extension.enabled:producer.disable()
        from .budgeted_hooks import BudgetedHookProcessAdapter
        for hook_binding in family.internal_hook_bindings.values():
            if (not family.advisory_hooks and hook_binding.tool_id in active_hooks
                    and getattr(family.internal_hook_adapters.get(hook_binding.tool_id), "closed", False)):
                family.internal_hook_adapters[hook_binding.tool_id] = BudgetedHookProcessAdapter(hook_binding)
        active = active_public + active_hooks + active_mcp
        builtins = set(getattr(self, "_builtin_tool_ids", ()))
        if len(set(active)) != len(active) or builtins.intersection(active):
            raise SessionRefused("extension ids collide with an existing tool owner")
        bindings = {tool_id: _extension_binding(family, tool_id) for tool_id in active_public}
        for key, hook_binding in family.internal_hook_bindings.items():
            if hook_binding.tool_id in active_hooks:
                extension = family.registry.get(hook_binding.extension_id)
                bindings[hook_binding.tool_id] = (extension.manifest.digest(), hook_binding.descriptor.digest())
        for action in active_mcp:bindings[action]=family.internal_mcp_adapters[action].contract.model_dump_json()
        if any(binding is None for binding in bindings.values()):
            raise SessionRefused("extension declaration changed without valid enablement")
        signature = (
            tuple(sorted(bindings.items())),
            tuple(sorted((extension.manifest.extension_id, extension.state.value,
                          extension.manifest.digest()) for extension in family.registry.extensions())),
        )
        if getattr(self, "_extension_signature", None) == signature:
            return
        if family.progressive_catalog is not None:
            family.progressive_catalog.invalidate()
        bridge = ExtensionToolBridge(registry=family.registry, manifest=deepcopy(family.bridge.manifest),
            trusted_descriptors=family.bridge.trusted_descriptors,
            trusted_tool_effects=family.bridge.trusted_tool_effects, allowed_actions=allowed_actions)
        for tool_ids in family.bridge.contributed.values():
            for tool_id in tool_ids:
                bridge.manifest_forget(tool_id)
        ok, reason = bridge.bind()
        if not ok:
            raise SessionRefused("extension reconfiguration refused: " + reason)
        registrations = [self.registry.get(t) for t in self.registry.declared_ids() if t in builtins]
        for tool_id in active:
            registration = bridge.dispatch_registration(tool_id)
            if registration is None:
                raise SessionRefused("extension has no trusted registration: " + tool_id)
            registrations.append(registration)
        registry = ToolRegistry(tuple(registrations))
        owned_adapters = dict(family.adapters)
        owned_adapters.update(family.internal_hook_adapters)
        owned_adapters.update(family.internal_mcp_adapters)
        replaced = set()
        for tool_id in set(owned_adapters).intersection(active):
            if tool_id in active_public:
                if getattr(self.broker.adapters.get(tool_id), "_binding", None) != bindings[tool_id]:
                    replaced.add(tool_id)
            elif getattr(owned_adapters[tool_id], "closed", False):
                replaced.add(tool_id)
        removed = (set(owned_adapters) - set(active)) | replaced
        missing_public = (set(active_public) - set(family.adapters)) | (replaced & set(active_public))
        contributed = {extension_id: tuple(t for t in ids if t in missing_public)
                       for extension_id, ids in bridge.contributed.items()}
        contributed = {extension_id: ids for extension_id, ids in contributed.items() if ids}
        from dataclasses import replace
        configuration = replace(family, bridge=bridge)
        additions = extension_adapters(contributed, workspace_root=family.workspace_root,
            transports=configuration._declared_transports(), endpoints=configuration._declared_endpoints(),
            http_transport_for=family.http_transport_for,
            allow_loopback_http=family.allow_loopback_http,
            commands=family._declared_commands(),
            working_directories=family._declared_working_directories())
        for tool_id in removed:
            if tool_id in family.adapters:
                family.adapters.pop(tool_id).close()
            if tool_id in family.internal_hook_adapters:
                family.internal_hook_adapters[tool_id].close()
        family.adapters.update(additions)
        for contract in family.native_mcp_contracts:
            from .native_mcp import NativeMcpAdapter
            for tool in contract.reviewed_tools:
                if tool.action in active_public and not isinstance(family.adapters.get(tool.action),NativeMcpAdapter):
                    native=NativeMcpAdapter(contract,tool_id=tool.action,enabled=family.internal_mcp_adapters[contract.startup_action].enabled)
                    native.bind(family.native_mcp_producers[(contract.extension_id,contract.resource_id)])
                    family.adapters[tool.action]=native
        # Native special tools may be unavailable when their separately trusted SDK/child
        # configuration is absent. Preserve only the builtin adapters still actually bound;
        # the initial catalogue id set is not an enablement claim.
        active_builtins = builtins.intersection(self.broker.adapters)
        adapters = {tool_id: self.broker.adapters[tool_id] for tool_id in active_builtins}
        adapters.update({tool_id: _EnabledExtensionAdapter(adapter, family, tool_id)
                         for tool_id, adapter in family.adapters.items()})
        adapters.update({tool_id: _EnabledExtensionHookAdapter(family.internal_hook_adapters[tool_id], family, tool_id)
                         for tool_id in active_hooks})
        adapters.update({tool_id:family.internal_mcp_adapters[tool_id] for tool_id in active_mcp})
        family.bridge = bridge
        self.registry = registry
        self.broker.registry = registry
        self.broker.adapters = adapters
        skill_adapter = adapters.get("skill")
        if skill_adapter is not None and hasattr(skill_adapter, "package_skills"):
            skill_adapter.package_skills = self._approved_package_skills()
        self._extension_signature = signature

    def _drain_session_boundary(self):
        self.sync_extensions()
        if self.service is not None:
            return self.service.drain_all()
        return []

    def signal_cancel(self):
        """Input-thread signal only; Core and disposal stay on their owner thread."""
        event = getattr(self, "_stop_requested", None)
        if event is not None:
            event.set()
        cancel = getattr(getattr(self, "model", None), "cancel", None)
        if callable(cancel):
            cancel()
        adapters = getattr(getattr(self, "broker", None), "adapters", None) or {}
        for tool_id in ("run_code","delegate_subagent","delegate_coding_batch","run_tests","run_command","git_status","git_diff","job_start"):
            callback=getattr(adapters.get(tool_id),"cancel",None)
            if callable(callback):callback()
        family = getattr(self, "extension_tools", None)
        if family is not None:
            for producer in tuple(getattr(family,'native_mcp_producers',{}).values()):producer.signal_cancel()
            for adapter in getattr(family, "internal_hook_adapters", {}).values():
                adapter.cancel()

    def _write_artifact(self, artifact_id, content):
        import hashlib
        root = self.run_home / "artifacts"
        root.mkdir(parents=True, exist_ok=True)
        name = hashlib.sha256(str(artifact_id).encode("utf-8")).hexdigest() + ".txt"
        path = root / name
        with path.open("w", encoding="utf-8", newline="") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())

    @property
    def execution_control(self):
        return getattr(self, "_execution_control", "running")

    def set_initial_images(self, batch):
        with self._state_lock:
            self._vision_queue.append(batch)

    def queue_inbox_images(self, request_id, batch):
        with self._state_lock:
            self._vision_inbox[request_id] = batch

    def drop_inbox_images(self, request_id):
        with self._state_lock:
            self._vision_inbox.pop(request_id, None)

    def take_turn_images(self):
        from .providers import ProviderFailure, ProviderFailureKind

        with self._state_lock:
            batches, self._vision_queue = self._vision_queue, []
            missing, self._vision_missing = self._vision_missing, False
        if missing or any(expires <= time.monotonic() for expires, _ in batches):
            raise ProviderFailure("ATTACHMENT_RESELECT_REQUIRED", kind=ProviderFailureKind.MALFORMED_RESPONSE,
                                  provider_id="native-vision")
        return tuple(image for _, images in batches for image in images)

    def _discard_images(self):
        lock = getattr(self, "_state_lock", None)
        if lock is None:
            return
        with lock:
            self._vision_queue.clear()
            self._vision_inbox.clear()
            self._vision_missing = False

    def apply_inbox_message(self, message):
        """Owner-thread safe-boundary consumer. Never modifies Core authority."""
        from .inbox import InboxKind
        from .service import AppliedMessage, ApplyOutcome
        outcome, detail = ApplyOutcome.APPLIED, ""
        if message.kind is InboxKind.CONTROL:
            verb = message.payload.get("verb")
            if verb == "fork":
                outcome, detail = ApplyOutcome.DEFERRED, "fork requires lineage admission"
            elif verb == "resume" and self.execution_control != "pause":
                outcome, detail = ApplyOutcome.REFUSED, "only a paused session can resume"
            elif self.execution_control == "cancel":
                outcome, detail = ApplyOutcome.REFUSED, "cancelled session requires a new run"
            elif verb in ("pause", "cancel", "resume"):
                self._execution_control = "running" if verb == "resume" else verb
                if verb == "cancel":
                    self._discard_images()
                detail = "control " + verb
            else:
                outcome, detail = ApplyOutcome.REFUSED, "unknown control"
        elif message.kind is InboxKind.ANSWER:
            snapshot = getattr(self, "_last_run_snapshot", None)
            question_id = message.payload.get("question_id")
            answered = getattr(self, "_answered_questions", set())
            if not snapshot or not snapshot.user_question or not getattr(snapshot, "question_id", "") or question_id != snapshot.question_id or question_id in answered:
                outcome, detail = ApplyOutcome.REFUSED, "no matching unanswered question"
            else:
                answered.add(question_id)
                self._answered_questions = answered
                detail = "answer recorded as material; authority unchanged"
        else:
            detail = "steer recorded as material; authority unchanged"
            if "attachments" in message.payload:
                with self._state_lock:
                    batch = self._vision_inbox.pop(message.request_id, None)
                    if batch is None or [image.metadata for image in batch[1]] != message.payload["attachments"]:
                        self._vision_missing = True
                    else:
                        self._vision_queue.append(batch)
        # Material is published only after its delivery is known, and only in the untrusted zone.
        if outcome is ApplyOutcome.APPLIED and message.kind in (InboxKind.STEER, InboxKind.ANSWER):
            from .log import Actor, RuntimeEventKind
            import json
            self._log.append(actor=Actor.HUMAN, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                             authority_epoch=self._epoch, wall_time=0.0,
                             detail=json.dumps({"event": "USER_MATERIAL", "request_id": message.request_id,
                                                "kind": message.kind.value, "content": message.content,
                                                "question_id": message.payload.get("question_id", "")}, sort_keys=True))
        return AppliedMessage(message.request_id, message.kind, outcome, detail)

    def attach_inbox(self, *, wall_time: float | None = None):
        """UPG2 -- attach a durable inbox service to this OPEN session.

        Returns the service, or None when the session is not open. The sink is built from THIS
        session's durable log, so "persisted before acknowledged" means the message lands in the
        same tamper-evident chain as everything else the run did.

        Deliberately a separate call rather than a constructor argument: the log does not exist
        until `open()` has run, and a service attached before then would have nothing to write
        through -- which is exactly the unwired state this method exists to end.

        Idempotent: attaching twice returns the existing service rather than replacing it, so a
        caller cannot silently orphan messages already queued in the first one.
        """
        if self._log is None:
            return None
        existing = getattr(self, "_inbox_service", None)
        if existing is not None:
            return existing
        from .inbox_sink import make_log_sink, restore_log_messages
        from .service import SessionService

        if hasattr(self, "run_home"):
            import hashlib
            from .inbox_sink import DurableInboxFile
            name = hashlib.sha256(str(self.run_id).encode("utf-8")).hexdigest() + ".json"
            sink = DurableInboxFile(self.run_home / "inbox" / name)
            messages = sink.messages()
        else:
            # In-memory qualification sessions retain their log-backed fixture.
            sink = make_log_sink(self._log, wall_time=float(wall_time or 0), authority_epoch=self._epoch)
            messages = restore_log_messages(self._log)
        service = SessionService(durable_sink=sink)
        service.session = self
        service.restore(messages)
        from .inbox import InboxKind, InboxState
        for message in sorted(messages, key=lambda m: m.seq):
            if message.state is InboxState.APPLIED and message.kind is InboxKind.CONTROL:
                verb = message.payload.get("verb")
                if verb in ("pause", "cancel", "resume"):
                    self._execution_control = "running" if verb == "resume" else verb
            if message.state is InboxState.APPLIED and message.kind is InboxKind.ANSWER:
                self._answered_questions = getattr(self, "_answered_questions", set()) | {message.payload.get("question_id")}
        self._inbox_service = service
        self.service = service
        return service

    @property
    def inbox_service(self):
        """The attached inbox service, or None when none is attached."""
        return getattr(self, "_inbox_service", None)

    @property
    def authority_epoch(self) -> int:
        return self._epoch

    @property
    def last_loop(self) -> RuntimeLoop | None:
        return self._last_loop

    @property
    def last_run_result(self) -> RunResult | None:
        return self._last_run_result

    @property
    def last_run_snapshot(self) -> SessionRunSnapshot | None:
        return self._last_run_snapshot

    @property
    def loop_running(self) -> bool:
        with self._state_lock:
            return self._loop_running

    def dispatch_lifecycle_hooks(self, point, *, checkpoint, persist_event, cycle_id="", check_invocation_id="", occurrence=0, settle_capture=None):
        """Owner-only Hook coordination; Core alone grants/settles each action."""
        self._require_owner_thread()
        return self._dispatch_lifecycle_hooks(self,point,checkpoint=checkpoint,persist_event=persist_event,
            cycle_id=cycle_id,check_invocation_id=check_invocation_id,occurrence=occurrence,
            settle_capture=settle_capture or self._settle_hook_capture)

    def _settle_hook_capture(self, dispatch, invocation_id):
        from .native_process import settle_native_process
        adapter=self.broker.adapters.get(dispatch.attempt.proposal.tool_id)
        closure=settle_native_process(core=self.core,adapter=adapter,dispatch=dispatch,
            invocation_id=invocation_id,artifact_root=self.artifacts._root)
        if closure and closure.reason=='MEASURED_BUDGET_OVERRUN':self._hook_budget_halted=True
        return bool(closure and closure.known), (closure.artifact_ids if closure else ())

    @staticmethod
    def _dispatch_lifecycle_hooks(owner, point, *, checkpoint, persist_event, cycle_id="", check_invocation_id="", occurrence=0, settle_capture):
        from .extensions import HookOutcome
        from .action import ActionProposal
        from .tool_args import ToolCallArgs
        event=getattr(owner,'_stop_requested',None)
        control=getattr(owner,'execution_control','running')
        if event is not None and event.is_set() or control in ('pause','cancel') or checkpoint.get('halted'):
            return HookOutcome.ASK
        family=owner.extension_tools
        if family is None or family.registry is None:return HookOutcome.ALLOW
        if getattr(family, "advisory_hooks", None):
            RuntimeSession._dispatch_advisory_hooks(owner, point, checkpoint, persist_event,
                                                    cycle_id, check_invocation_id, occurrence)
            return HookOutcome.NO_OPINION
        entries=checkpoint.setdefault('entries',{})
        def runner(extension_id,resolved,resource_id):
            if event is not None and event.is_set() or getattr(owner,'execution_control','running') in ('pause','cancel'):
                return HookOutcome.ASK
            if not resource_id:return HookOutcome.ASK
            identity=(owner.run_id,cycle_id,check_invocation_id,resolved.value,str(extension_id),str(resource_id),occurrence)
            invocation_id='hook:'+hashlib.sha256(json.dumps(identity,separators=(',',':')).encode()).hexdigest()
            entry=entries.get(invocation_id)
            if entry and entry['state']=='RECORDED':return HookOutcome(entry['decision'])
            if entry and entry['state']=='REFUSED':return HookOutcome.DENY
            if entry and entry['state'] in ('DISPATCHING','UNKNOWN'):return HookOutcome.ASK
            binding=family.internal_hook_bindings.get((str(extension_id),str(resource_id)))
            if binding is None or binding.tool_id not in family.internal_hook_ids():return HookOutcome.ASK
            args=ToolCallArgs(args=dict(extension_id=str(extension_id),resource_id=str(resource_id),point=resolved.value))
            digest=binding.descriptor.digest()
            if entry and (entry['args_digest']!=args.digest or entry['descriptor_digest']!=digest):return HookOutcome.ASK
            if entry and entry['state']=='WAITING_FOR_APPROVAL':
                ticket=owner.core.pending_approval_for(invocation_id)
                if ticket is None or ticket.status in ('DENIED','EXPIRED','STALE'):return HookOutcome.DENY
                if ticket.request_id!=entry.get('approval_request_id'):return HookOutcome.ASK
                if entry.get('reservation_id') and getattr(ticket,'reservation_id',None)!=entry['reservation_id']:return HookOutcome.ASK
                if ticket.status!='ALLOWED':return HookOutcome.ASK
            if entry is None:
                entry=dict(invocation_id=invocation_id,attempt_id=invocation_id,point=resolved.value,
                    args_digest=args.digest,descriptor_digest=digest,state='PREPARED')
                entries[invocation_id]=entry
            entry['state']='DISPATCHING'
            persist_event('EXTENSION_HOOK_INTENT',**entry)
            dispatch=owner.broker.dispatch(proposal=ActionProposal(tool_id=binding.tool_id,args_digest=args.digest,call=args),
                attempt_id=entry['attempt_id'],invocation_id=invocation_id,authority_epoch=owner.authority_epoch,
                log=owner.log if hasattr(owner,'log') else owner._log,wall_time=time.time(),
                budget_action_class='tool_call',budget_bounds=owner.broker.tool_call_bounds)
            reservation=getattr(owner.core,'_tool_budgets',{}).get(invocation_id)
            if reservation is not None:entry['reservation_id']=reservation.reservation_id
            if dispatch.refused_before_start:
                ticket=owner.core.pending_approval_for(invocation_id) if hasattr(owner.core,'pending_approval_for') else None
                waiting=bool(ticket and ticket.status in ('PENDING','ALLOWED'))
                entry.update(state='WAITING_FOR_APPROVAL' if waiting else 'REFUSED',
                    approval_request_id=ticket.request_id if ticket else None,decision='ASK' if waiting else 'DENY',started=False,core_state='NOT_STARTED')
            else:
                known,artifacts=settle_capture(dispatch,invocation_id)
                if getattr(owner,'_hook_budget_halted',False):checkpoint['halted']=True
                raw=getattr(family.internal_hook_adapters.get(binding.tool_id),'last_outcome',HookOutcome.ASK)
                decision=HookOutcome.DENY if raw is HookOutcome.DENY else HookOutcome.ASK if not known or raw is HookOutcome.ASK or checkpoint.get('halted') else raw
                entry.update(state='RECORDED' if known else 'UNKNOWN',decision=decision.value,artifact_ids=list(artifacts),started=True,
                    core_state='SETTLED' if known else 'SETTLEMENT_UNKNOWN',raw_outcome=raw.value)
            persist_event('EXTENSION_HOOK_RESULT',**entry)
            return HookOutcome(entry['decision'])
        result,_=family.evaluate_hook(point,HookOutcome.ALLOW,runner=runner)
        return result

    @staticmethod
    def _dispatch_advisory_hooks(owner, point, checkpoint, persist, cycle, invocation, occurrence):
        from .action import ActionProposal
        from .budgeted_hooks import ADVISORY_POINTS, ADVISORY_OUTPUT_BYTES, ADVISORY_RESERVATION_WALL_S
        from .native_process import settle_native_process
        from .real_core_client_v05 import CoreV05Refused, ResourceBounds
        from .tool_args import ToolCallArgs

        if point not in ADVISORY_POINTS:
            return
        family = owner.extension_tools
        attempts = checkpoint.setdefault("advisory", {})
        count = sum(value == point for value in attempts.values())
        enabled = set(family.internal_hook_ids())
        for binding in family.internal_hook_bindings.values():
            if count >= ADVISORY_POINTS[point]:
                break
            if binding.tool_id not in enabled or point not in binding.hook_points:
                continue
            identity = (owner.run_id, point, binding.tool_id, cycle if point != "session" else "",
                        invocation if point != "session" else "", occurrence)
            key = "advisory-hook:" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()
            if key in attempts:
                continue
            attempts[key] = point
            count += 1
            persist("ADVISORY_HOOK_INTENT", invocation_id=key, point=point)
            args = ToolCallArgs(args=dict(extension_id=binding.extension_id, resource_id=binding.resource_id, point=point))
            bounds = ResourceBounds(requests=0, tokens=0, tool_calls=1, output_bytes=ADVISORY_OUTPUT_BYTES,
                                    wall_seconds=ADVISORY_RESERVATION_WALL_S)
            adapter = family.internal_hook_adapters[binding.tool_id]
            status = "HOOK_AUTHORIZATION_REFUSED"
            try:
                dispatch = owner.broker.dispatch(proposal=ActionProposal(
                    tool_id=binding.tool_id, args_digest=args.digest, call=args), attempt_id=key, invocation_id=key,
                    authority_epoch=owner.authority_epoch, log=owner.log if hasattr(owner, "log") else owner._log,
                    wall_time=time.time(), budget_action_class="tool_call", budget_bounds=bounds)
                if not dispatch.refused_before_start:
                    status = adapter.last_status
                    closure = settle_native_process(core=owner.core, adapter=adapter, dispatch=dispatch,
                                                    invocation_id=key, artifact_root=owner.artifacts._root)
                    if closure is None:
                        owner.core.settle_tool_usage(key, actual=None, source="advisory_hook_capture_unavailable")
                    elif status in ("NO_OPINION", "REVIEW_RECOMMENDED") and not closure.known:
                        status = "HOOK_SETTLEMENT_UNKNOWN"
            except CoreV05Refused:
                status = "HOOK_CORE_REFUSED"
            family.last_advisory_status = status
            persist("ADVISORY_HOOK_RESULT", invocation_id=key, point=point, code=status)

    def _require_owner_thread(self) -> None:
        if self._owner_thread_id is not None and get_ident() != self._owner_thread_id:
            raise SessionRefused(
                "the session must open, run, observe and close on its owning thread"
            )

    def _heartbeat_writer(self) -> bool:
        if self._stop_requested.is_set():
            return False
        if self._external_stop_requested is not None:
            try:
                if self._external_stop_requested():
                    return False
            except Exception:  # a broken stop signal removes power
                return False
        if self._log is None or self._recovery is None or self._recovery.writer is None:
            return False
        holder = self._recovery.writer.holder
        now_ms = int(time.time() * 1000)
        if not self._log.heartbeat_writer(
            holder=holder,
            now_ms=now_ms,
            ttl_ms=self.lease_ttl_seconds * 1000,
        ):
            return False
        if not hasattr(self.core, "lease"):
            return True
        answer = self.core.lease(
            LeaseRequest(
                op=LeaseOp.HEARTBEAT,
                ttl_seconds=self.lease_ttl_seconds,
                holder=holder,
            ),
            authority_epoch=self._epoch,
        )
        return not isinstance(answer, ABIRefusal) and bool(
            getattr(answer, "granted", False)
        )

    def _native_repair_scope(self):
        """G01 slice A: same-session injection of the Host-confirmed repair scope.

        No new run, owner, transport or budget is created: the scope rides this
        session's own Core client facts and the factory-built adapter declaration.
        Every non-native, non-v2 or unqualified path stays exactly as it was.
        """
        if getattr(self, "native_host_config", None) is None:
            return None
        client = getattr(self, "core", None)
        adapter = getattr(self, "model", None)
        accessor = getattr(client, "host_repair_scope", None)
        if accessor is None or getattr(adapter, "contract_version", 1) != 2:
            return None
        try:
            facts = accessor()
        except Exception:
            return None
        from .native_repair import confirm_repair_scope
        return confirm_repair_scope(facts)

    def _native_feedback_consumer(self):
        """G01 feedback consumer: same-session wiring, gated exactly like C2.

        The gate is the C2 tool's own (§9): an explicit trusted C0
        ``model_coding_nonphase`` policy, no verification phase, an explicitly
        supplied v2 model, a Native Core bound as THIS broker's budget core, and
        cumulative tool bounds that can carry the diagnostic dispatch. The gate is
        re-evaluated on every use, so a session that stops qualifying produces
        nothing. No new run, owner, transport or budget is created; the consumer
        holds no truth of its own (the facts live in this run's log).
        """
        if getattr(self, "native_host_config", None) is None:
            return None
        if getattr(self, "core", None) is None or getattr(self, "model", None) is None:
            return None
        if getattr(self.model, "contract_version", 1) != 2:
            return None
        if getattr(self.broker, "budget_core", None) is not self.core:
            return None
        from .real_core_client_v05 import ResourceBounds
        bounds = getattr(self, "tool_call_bounds", None)
        if (not isinstance(bounds, ResourceBounds) or bounds.tool_calls < 1
                or bounds.output_bytes < 1 or bounds.wall_seconds < 1):
            return None
        from .repair_feedback_consumer import RepairFeedbackConsumer

        def reconfirm():
            scope = self.core.host_repair_scope()
            if scope.policy_version != 1 or scope.policy_mode != "model_coding_nonphase":
                return "REPAIR_FEEDBACK_C0_POLICY_REQUIRED"
            if scope.verification_phase_version is not None:
                return "REPAIR_FEEDBACK_PHASE_NOT_SUPPORTED"
            if not {"read", "write"}.issubset(set(scope.capabilities)):
                return "REPAIR_FEEDBACK_CAPABILITIES_REQUIRED"
            return None

        # The same gate, evaluated now: an unqualified session has no consumer at
        # all (not a consumer that refuses later), so its loop stays byte-identical.
        try:
            if reconfirm() is not None:
                return None
        except Exception:  # noqa: BLE001 - an unavailable scope is not a registration
            return None
        return RepairFeedbackConsumer(
            core=self.core, run_id_provider=lambda: self.run_id, reconfirm=reconfirm,
            candidate_evidence=self._native_feedback_candidates)

    def _native_feedback_candidates(self):
        """The failed automatic-check evidence ids THIS run already holds.

        This slice adds no new check producer: it consumes the facts the C1/C2
        paths already created. The source is the session's own last verification
        state (``EVIDENCE_RECORDED`` rows with ``satisfied is False``), read
        without touching Core and without re-executing anything. A run that never
        ran a verification yields no candidates, which is a state this reports
        rather than invents.
        """
        state = getattr(self, "_last_verification_state", None)
        if not isinstance(state, dict):
            return ()
        if state.get("state") != "EVIDENCE_RECORDED":
            return ()
        out = []
        for row in state.get("checks") or ():
            if not isinstance(row, dict) or row.get("state") != "EVIDENCE_RECORDED":
                continue
            evidence_id = row.get("evidence_id")
            if row.get("satisfied") is False and type(evidence_id) is str and evidence_id:
                out.append(evidence_id)
        return tuple(out)

    def native_repair_continuation(self, evidence_id, *, verification_request_id=None):
        """Arm a new segment of this same run from a completely settled check."""
        self._require_owner_thread()
        autonomy = getattr(self, "autonomy", None)
        if not self._opened or not autonomy or autonomy["acceptance_contract"] != "declared_checks_v1":
            return False
        from .native_verification import NativeVerificationDispatcher

        dispatcher = NativeVerificationDispatcher(self)
        state = (dispatcher.run(verification_request_id, completed_only=True)
                 if verification_request_id else getattr(self, "_last_verification_state", {}))
        if (state.get("state") != "EVIDENCE_RECORDED" or state.get("current_acceptance_error")
                or state.get("binding") != dispatcher._binding()):
            return False
        row = next((item for item in state["checks"] if item.get("evidence_id") == evidence_id), None)
        if not row or row.get("status") != "FAILED" or row.get("satisfied") is not False:
            return False
        item = dict(event="AUTONOMY_REPAIR_READY", run_id=self.run_id, evidence_id=evidence_id,
                    check_id=row["demand"]["check"]["check_id"], exit_code=row["exit_code"],
                    diagnostics=row.get("diagnostics", "")[:8192])
        for linked in self._log.entries:
            entry = linked.entry
            if entry.actor == Actor.RUNTIME and entry.kind is RuntimeEventKind.OBSERVATION_RECORDED:
                if '"AUTONOMY_REPAIR_READY"' in entry.detail:
                    previous = json.loads(entry.detail)
                    if previous.get("evidence_id") == evidence_id:
                        return previous == item
        self._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.OBSERVATION_RECORDED,
                         authority_epoch=self._epoch, wall_time=time.time(),
                         detail=json.dumps(item, ensure_ascii=False, sort_keys=True))
        return True

    def execute_loop(
        self,
        *,
        start_wall_time: float | None = None,
        stop_requested: Callable[[], bool] | None = None,
    ) -> RunResult:
        """Drive RuntimeLoop on this session's exact Core run and durable log."""

        self._require_owner_thread()
        if getattr(self, "native_host_config", None) is not None:
            from .budgeted_model import BudgetedTransport
            transport = getattr(self.model, "_transport", None)
            if not isinstance(transport, BudgetedTransport) or transport.core is not self.core:
                raise SessionRefused("CONFIG_REQUIRED: native loop requires its Core-bound budgeted provider transport")
            if self.delegation_policy is not None:
                raise SessionRefused("NATIVE_DELEGATION_ADMISSION_UNAVAILABLE: child budget composition required")
        if not self._opened or self._log is None or self._recovery is None:
            raise SessionRefused("execute_loop() requires an open, recovered session")
        if not self._recovery.status.may_continue:
            raise SessionRefused(
                f"recovery status {self._recovery.status.value} may not continue"
            )
        loop = RuntimeLoop(
            core=self.core,
            adapter=self.model,
            broker=self.broker,
            config=self.config,
            task_authority=self._recovery.task_authority_snapshot,
            durable=True,
            writer_heartbeat=self._heartbeat_writer,
            edit_journal=self.edit_journal,
            # UPG2 -- the session owns the inbox service, so the loop gets a boundary to apply
            # its messages at. The loop does not import the service: it receives one callable,
            # which keeps the message vocabulary out of the kernel.
            drain_inbox=self._drain_session_boundary,
            # UPG5 -- the declared delegation policy. None means this run issues no children,
            # which is the loop's own documented default.
            delegations=self.delegation_policy,
            context_budget=self.context_budget,
            instruction_roots=self.instruction_roots,
            native_private_paths=tuple(str(value) for value in (self.permission_profile,self.native_host_config,self.meta_root,self.run_home) if value is not None),
            artifacts=self.artifacts,
            # A durable inbox cancel signals an in-flight child immediately, before the owner
            # reaches the next inbox drain boundary. Preserve pause as its durable control state.
            control_state=lambda: "cancel" if self._stop_requested.is_set() else self.execution_control,
            extension_tools=self.extension_tools,
            feed_back_not_started_refusals=self.feed_back_not_started_refusals,
            # G01 slice A: the same-session repair scope (None keeps the loop byte-identical).
            repair_scope=self._native_repair_scope(),
            # G01 feedback consumer (G01.1/G01.2): the same-session consumer. None
            # means this run has no consumer, and the loop then queries no feedback,
            # writes no fact and injects nothing. It re-runs the C2 §9 gate on every
            # use, so a session that stops qualifying stops producing.
            feedback_consumer=self._native_feedback_consumer(),
            # G14: the bounded plan tool's Host policy. None means this run carries
            # no plan tool at all, and every pre-G14 event sequence is unchanged.
            task_plan=self._task_plan_config if getattr(self, "_task_plan_descriptor", None) else None,
            # G13: the Host-gated skill index. None means this run offers no index at all, and
            # every pre-G13 event sequence and frame byte is unchanged.
            skill_policy=getattr(self, "skill_policy", None),
            advisory_consumer=getattr(self, "advisory_consumer", None),
            take_turn_images=self.take_turn_images,
            # G04 -- the digest-verified parent conversation, or None. Verified in `open()`
            # before Core created the run, so what reaches the loop here is trusted input.
            conversation_checkpoint=getattr(self, "conversation_checkpoint", None),
            autonomy_mode=(self.autonomy or {}).get("mode") if getattr(self, "autonomy", None)
                          and self.autonomy["acceptance_contract"] != "strict_v1" else None,
        )
        with self._state_lock:
            if self._loop_running:
                raise SessionRefused("a RuntimeLoop is already running for this session")
            self._loop_running = True
        self._last_loop = loop
        self._external_stop_requested = stop_requested
        measured_from = time.perf_counter()
        try:
            if not self._heartbeat_writer():
                raise SessionRefused("the Runtime writer lease/claim is no longer live")
            try:
                result = self._start_native_mcp(loop)
                if result is None:result = loop.run_opened(
                    spec_ref=self._spec_ref,
                    run_id=self.run_id,
                    log=self._log,
                    authority_epoch=self._epoch,
                    start_wall_time=start_wall_time,
                )
            except Exception as exc:
                from .providers import ProviderFailure
                if not isinstance(exc, ProviderFailure):
                    raise
                # Cancellation can interrupt transport before the next ordinary boundary.
                # Apply the already-durable control on its owner thread, then publish a terminal
                # execution fact. An unrelated provider failure retains its original semantics.
                self._drain_session_boundary()
                if self.execution_control != "cancel":
                    raise
                from .log import RuntimeEventKind
                self._log.append(actor=Actor.RUNTIME, kind=RuntimeEventKind.RUNTIME_STOPPED,
                                 authority_epoch=self._epoch, wall_time=time.time(), detail="USER_CANCEL")
                result = RunResult(outcome=RunOutcome.STOPPED_FOR_SAFETY,
                                   turns=loop.turn_at_boundary,
                                   finish_attempts=loop.finish_attempts_at_boundary,
                                   core_decision=None, termination_reason="USER_CANCEL")
            self._last_run_result = result
            self._last_run_snapshot = self._snapshot_run(
                result,
                elapsed_ms=max(0, round((time.perf_counter() - measured_from) * 1000)),
            )
            return result
        finally:
            self._external_stop_requested = None
            with self._state_lock:
                self._loop_running = False
                close_requested = self._stop_requested.is_set()
            if close_requested and not self._closed:
                self.close()

    def _snapshot_run(self, result: RunResult, *, elapsed_ms: int) -> SessionRunSnapshot:
        activity: tuple[SessionActivity, ...] = ()
        if self._log is not None:
            activity = tuple(
                SessionActivity(
                    seq=chained.entry.seq,
                    wall_time=chained.entry.wall_time,
                    actor=chained.entry.actor.value,
                    kind=chained.entry.kind.value,
                    authority_epoch=chained.entry.authority_epoch,
                    attempt_id=(
                        chained.entry.attempt.attempt_id
                        if chained.entry.attempt is not None
                        else ""
                    ),
                    attempt_phase=(
                        chained.entry.attempt.phase
                        if chained.entry.attempt is not None
                        else ""
                    ),
                )
                for chained in self._log
            )
        facts = getattr(self.model, "facts", None)
        if hasattr(facts, "cumulative_usage"):
            usage_complete = bool(getattr(facts, "usage_complete", False))
            usage = getattr(facts, "cumulative_usage", None) if usage_complete else None
        else:
            usage = getattr(facts, "last_usage", None)
            usage_complete = usage is not None and type(getattr(usage, "total_tokens", None)) is int

        def count(name: str) -> int:
            value = getattr(facts, name, 0)
            return value if isinstance(value, int) and not isinstance(value, bool) else 0

        def usage_value(name: str) -> int | None:
            value = getattr(usage, name, None)
            return value if isinstance(value, int) and not isinstance(value, bool) else None

        verdict = (
            result.core_decision.verdict.value
            if result.core_decision is not None
            else None
        )
        acceptance_kind = getattr(result.core_decision, "acceptance_kind", None)
        criterion_acceptance = tuple(c.model_dump() for c in getattr(result.core_decision, "criteria", ()))
        if acceptance_kind is not None:
            from ..abi import FinishVerdict
            verdict = "PASS" if result.core_decision.verdict is FinishVerdict.ACCEPTED else "UNKNOWN"
        question_id = ""
        if result.outcome.value == "ASKED_HUMAN" and self._log is not None:
            from .log import RuntimeEventKind
            for chained in reversed(self._log.entries):
                entry = chained.entry
                if entry.kind is RuntimeEventKind.RUNTIME_STOPPED and entry.detail.startswith("ASK_HUMAN"):
                    question_id = f"{self.run_id}:question:{entry.seq}"
                    break
        return SessionRunSnapshot(
            run_id=self.run_id,
            outcome=result.outcome.value,
            core_verdict=verdict,
            acceptance_kind=acceptance_kind,
            criterion_acceptance=criterion_acceptance,
            turns=result.turns,
            finish_attempts=result.finish_attempts,
            elapsed_ms=elapsed_ms,
            provider_requests=count("requests"),
            provider_retries=count("retries"),
            input_tokens=usage_value("input_tokens"),
            output_tokens=usage_value("output_tokens"),
            cached_input_tokens=usage_value("cached_input_tokens"),
            reasoning_tokens=usage_value("reasoning_tokens"),
            activity=activity,
            usage_complete=usage_complete,
            question_id=question_id,
            public_text=getattr(result,"public_text",""),
            response_artifact_id=getattr(result,"response_artifact_id",""),
            termination_reason=result.termination_reason,
            user_question=(
                result.termination_reason.strip()[:2000]
                if result.outcome.value == "ASKED_HUMAN"
                else ""
            ),
            request_body_hashes=tuple(getattr(facts, "request_body_hashes", ())),
        )

    def _release_writer(self) -> None:
        if self._log is None or self._recovery is None or self._recovery.writer is None:
            return
        holder = self._recovery.writer.holder
        if hasattr(self.core, "lease"):
            try:
                self.core.lease(
                    LeaseRequest(op=LeaseOp.RELEASE, holder=holder),
                    authority_epoch=self._epoch,
                )
            except Exception:  # noqa: BLE001 — disposal is best effort
                pass
        try:
            self._log.release_writer(holder=holder)
        except Exception:  # noqa: BLE001 — disposal is best effort
            pass

    def request_close(self) -> None:
        """Thread-safe cooperative stop request; the owner performs actual disposal."""

        self._stop_requested.set()

    def request_close_if_running(self) -> bool:
        """Atomically request stop only while an owner turn can consume it."""

        with self._state_lock:
            if not self._loop_running:
                return False
            self._stop_requested.set()
            return True

    def refresh_epoch(self) -> int:
        """Re-read the authority revision from **Core**. Never incremented locally.

        A Runtime-side counter would be a second authority; the epoch is an input this
        process observes, and this method is the only way it moves.
        """
        authority = self.core.task_authority(authority_epoch=self._epoch)
        if authority.available and authority.projection is not None:
            try:
                self._epoch = int(authority.projection.authority_revision)
            except (TypeError, ValueError):
                pass
        return self._epoch

    def close(self) -> int:
        """Dispose the session. Idempotent, and it reaps the Core peer.

        §33: on normal exit the Core peer must terminate and no orphan child may remain. The
        peer is a child of THIS process, so the session — not the widget tree — is what owns
        its lifetime. `close()` therefore waits for the peer to exit rather than merely
        requesting it, and a peer that ignores the request is killed rather than leaked.
        """
        if self._closed:
            return 0
        self._require_owner_thread()
        with self._state_lock:
            if self._loop_running:
                raise SessionRefused(
                    "cannot close while RuntimeLoop is running; call request_close()"
                )
        self._closed = True
        self._discard_images()
        # G11 B5 -- terminal handles close FIRST so each one gets its own kill receipt through
        # the registry; the jobs shutdown below still reclaims whatever remains (a kill on an
        # already-reclaimed tree is idempotent at that layer).
        native_terminal=getattr(self,'native_terminal',None)
        if native_terminal is not None:
            try:native_terminal.shutdown()
            except Exception:pass
        native_jobs=getattr(self,'native_jobs',None)
        if native_jobs is not None:
            native_jobs.shutdown()
        # Background jobs are the one effect that outlives the call that started it, so the session
        # is what must end them -- the same reasoning as the Core peer below. Left uncalled, a job
        # outlives its run and no registry can reach it again.
        try:
            from .tool_adapters import shutdown_jobs_for

            shutdown_jobs_for(self.workspace)
        except Exception:  # noqa: BLE001 - disposal must not raise
            pass
        # UPG5 -- the extension servers this session started. Same shape as the jobs above and
        # the same reasoning: an MCP server is a child of THIS process, so the session - not the
        # widget tree - is what ends it. Left uncalled, an extension server outlives the run
        # that enabled it and no registry can reach it again.
        if self.extension_tools is not None:
            try:
                self.extension_tools.release()
            except Exception:  # noqa: BLE001 - disposal must not raise
                pass
        self._release_writer()
        if self._log is not None:
            try:
                self._log.close()
            except Exception:  # noqa: BLE001 — disposal must not raise
                pass
        code = 0
        try:
            code = int(self.core.close())
        except Exception:  # noqa: BLE001
            code = -1
        return code

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self) -> "RuntimeSession":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- observation -----------------------------------------------------------------

    def status(self) -> SessionStatus:
        """Compose the status from **Core truth** and the Runtime's own durable log.

        Every Core field is read over the wire at call time. Nothing is cached between calls,
        because a cached authority reading is the "current-authority mutable cache" this
        architecture forbids.
        """
        notes: list[str] = []
        core_phase = ""
        revision = ""
        unproven: tuple[str, ...] = ()
        admitted: tuple[str, ...] = ()
        verification: str | None = None
        reachable = False

        counters = self.core.view(ViewRequest(what=ViewName.COUNTERS),
                                  authority_epoch=self._epoch)
        if not isinstance(counters, ABIRefusal) and counters.available:
            core_phase = str(counters.projection.get("phase", ""))
            reachable = True
        else:
            notes.append("Core COUNTERS view was unavailable")

        obligations = self.core.view(ViewRequest(what=ViewName.OBLIGATIONS),
                                     authority_epoch=self._epoch)
        if not isinstance(obligations, ABIRefusal) and obligations.available:
            proj = obligations.projection
            verification = proj.get("verification_status")  # type: ignore[assignment]
            unproven = tuple(proj.get("unproven_criteria", ()) or ())  # type: ignore[arg-type]
            admitted = tuple(proj.get("admitted_evidence", ()) or ())  # type: ignore[arg-type]

        authority = self.core.task_authority(authority_epoch=self._epoch)
        if authority.available and authority.projection is not None:
            revision = str(authority.projection.authority_revision)

        runtime_phase = ""
        if self._log is not None:
            frontier = self._recovery.frontier if self._recovery else None
            runtime_phase = "recovered" if frontier is not None else "running"

        return SessionStatus(
            run_id=self.run_id,
            task_id=self.run_id.split(":")[0] if ":" in self.run_id else self.run_id,
            workspace=str(self.workspace),
            runtime_phase=runtime_phase,
            core_phase=core_phase,
            authority_revision=revision,
            verification_status=str(verification) if verification is not None else None,
            unproven_criteria=unproven,
            admitted_evidence=admitted,
            core_reachable=reachable,
            notes=tuple(notes),
        )

    def core_phase(self) -> str:
        """Core's terminal phase, read fresh. The ONLY source the UI may call `DONE`."""
        counters = self.core.view(ViewRequest(what=ViewName.COUNTERS),
                                  authority_epoch=self._epoch)
        if isinstance(counters, ABIRefusal) or not counters.available:
            return ""
        return str(counters.projection.get("phase", ""))

    # -- one deterministic effect ----------------------------------------------------

    def run_hello_effect(self, *, wall_time: float = 0.0) -> dict[str, Any]:
        """Execute the RH0 UAT effect through the **one** production dispatch path.

        `Broker.dispatch` is the single path an action takes from proposal to settlement:
        resolve → authorize against Core → STARTED → invoke → settle → observe. The Desktop
        does not write the file; the Broker's adapter does, and Core authorizes the attempt
        first. That is what keeps "the effect happened" a claim Core can verify rather than a
        claim the UI makes about itself.

        The `args_digest` is computed from the same canonical serialisation the runtime uses
        for tool arguments, so the body Core authorizes is the body the adapter executes.
        """
        if self._log is None:
            raise SessionRefused("run_hello_effect() requires an open session")

        body = {"path": "hello.txt", "content": "zonghe uat ok"}
        args_digest = _args_digest(self.tool_id, body)
        proposal = ActionProposal(
            tool_id=self.tool_id,
            args_digest=args_digest,
            rationale="DI0 UAT: create hello.txt in the disposable workspace",
        )
        attempt_id = f"desktop-{int(time.time() * 1000)}"
        result = self.broker.dispatch(
            proposal=proposal,
            attempt_id=attempt_id,
            invocation_id="inv-desktop-1",
            authority_epoch=self._epoch,
            log=self._log,
            wall_time=wall_time,
            journal=self.edit_journal,
        )
        # The settlement names the same Core action the Broker's authorize step asked about:
        # Core's binding digest is computed over the tool name, so the two must agree. For the
        # UAT's own tool (a write) the mapping is the identity, so this is a no-op there; it
        # exists so a read tool driven through this path settles consistently too.
        core_action = core_action_for(self.tool_id)
        observation = getattr(result, "observation", None)

        # **The settlement report.** The Broker executed the effect and recorded the outcome
        # durably in the Runtime's own log; this step tells **Core** what execution produced,
        # so Core can construct its own Observation from what IT verifies in ITS workspace and
        # derive the locator itself. Until this call, the effect is a Runtime fact Core has
        # never seen — and "the effect happened" would be the Runtime's story about itself.
        #
        # `affected_paths` comes from the observation, not from this method: the adapter is
        # what knows which paths it touched. Reporting a path the adapter did not touch would
        # ask Core to verify something that is not there.
        settlement: dict[str, Any] | None = None
        if observation is not None and not result.refused_before_start:
            verdict = str(getattr(observation, "verdict", "")).split(".")[-1].upper()
            outcome = {
                "SUCCEEDED": "SUCCEEDED",
                "FAILED": "FAILED",
            }.get(verdict, "OUTCOME_UNKNOWN")
            reported = self.core.settle_effect(
                SettleEffectRequest(
                    invocation_id="inv-desktop-1",
                    tool=core_action,
                    effect_class=str(result.attempt.effect_class.value
                                     if hasattr(result.attempt.effect_class, "value")
                                     else result.attempt.effect_class),
                    args_digest=args_digest,
                    binding_digest=result.attempt.identity.body_digest(),
                    outcome=outcome,
                    affected_paths=tuple(getattr(observation, "affected_paths", ()) or ()),
                ),
                authority_epoch=self._epoch,
            )
            if isinstance(reported, ABIRefusal):
                settlement = {"refused": reported.reason.value, "detail": reported.detail}
            else:
                settlement = {
                    "state": reported.settlement_state,
                    "outcome": reported.outcome,
                    "locators": list(reported.locators),
                    "idempotent": reported.idempotent,
                }

        if self.native_host_config is not None:
            self.broker.settle_budget_usage(result, invocation_id="inv-desktop-1")

        return {
            "attempt_id": attempt_id,
            "effect_class": str(result.attempt.effect_class),
            "refused": bool(result.refused_before_start),
            "refusal_reason": result.refusal_reason,
            "observed": observation is not None,
            "body_digest": result.attempt.identity.body_digest(),
            "effect_path": str(self.workspace / "hello.txt"),
            "core_settlement": settlement,
        }
