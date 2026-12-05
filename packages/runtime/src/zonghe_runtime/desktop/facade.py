"""DI0 §8 — the single presentation boundary for the integrated Desktop.

**What the facade is.** Every widget in this package talks to `IntegratedDesktopFacade`, and
nothing else. It is the only object in the Desktop allowed to hold a `RuntimeSession`, and the
session is the only thing that holds a `RealCoreClient`. So the dependency graph is:

    widgets  →  IntegratedDesktopFacade  →  RuntimeSession  →  RealCoreClient  →  Core

**Why that shape and not a thinner one.** §8 forbids widgets from reaching `RealCoreClient`,
Broker internals, the state store, the Core peer or the test double directly, and DI-N9 plants
exactly that defect. A widget that called the client itself would be a second, unaudited path
to authority — and the second path is always the one nobody tests. Putting the session behind
one boundary means DI-N9 is detectable structurally (no other module may name
`build_production_core_client`) rather than only behaviourally.

**What the facade does not do.** It composes presentation state; it decides nothing semantic.
It does not compute completion (that is `status.completion_of`), does not authorize, and does
not write files. It also does not own authority: every Core-derived value it exposes was read
over the wire during the call that returned it, and none is cached between calls.

**Failure is a value here, not an exception.** `start()` returns a `StartupFailure` from the
RH0 diagnostics surface rather than raising, because a UI that must wrap every call in
`try/except` to render an error is a UI where some call site eventually forgets — and the
forgotten one shows a traceback or a blank window, which §18 forbids by name.
"""

from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..runtime.diagnostics import (
    BuildIdentity,
    StartupFailure,
    build_identity,
    build_support_bundle,
    classify_startup_error,
    write_support_bundle,
)
from ..runtime.session import (
    RuntimeSession,
    SessionRunSnapshot,
    SessionRefused,
    SessionStatus,
    WorkspaceRefused,
    check_workspace_safety,
)
from ..runtime.providers import ProviderFailure, ProviderFailureKind
from ..runtime.scheduler import SchedulerConfig
from ..runtime.native_jobs import NativeJobRefused
from ..runtime.native_terminal import TERMINAL_VERBS, TerminalRefused
from .provider_service import ProviderOption, ProviderProbeResult, ProviderService
from .status import CompletionDisplay, completion_of


@dataclass
class WorkspaceChoice:
    """The selected workspace, and whether it is safe for a first real effect (§15)."""

    path: Path | None = None
    reasons: tuple[str, ...] = ()

    @property
    def safe(self) -> bool:
        return self.path is not None and not self.reasons


@dataclass
class DesktopView:
    """Everything a widget needs, in one value. Composed; nothing here is authority."""

    identity: BuildIdentity
    workspace: WorkspaceChoice
    status: SessionStatus | None = None
    completion: CompletionDisplay | None = None
    failure: StartupFailure | None = None
    run_id: str = ""
    busy: bool = False
    history: tuple[str, ...] = field(default=())
    provider_options: tuple[ProviderOption, ...] = field(default=())
    selected_provider_id: str = ""
    provider_probe: ProviderProbeResult | None = None
    run_snapshot: SessionRunSnapshot | None = None


@dataclass(frozen=True)
class QuestionView:
    """One unanswered question Core has put to the operator.

    R21/O1: a *query*, so it carries no authority and asks for none. `available` is the
    first-class distinction the ABI's `ViewResult` makes: a projection that cannot be produced
    is **unknown**, not **empty**. Folding unavailable into "no questions" is how "we could not
    ask Core" silently becomes "Core has nothing to ask" -- the same defect class as treating
    an unavailable gate as a pass.
    """

    question_id: str = ""
    text: str = ""
    run_id: str = ""
    available: bool = True
    unavailable_reason: str = ""


@dataclass(frozen=True)
class PendingApprovalView:
    """One recorded approval decision for an exact (tool, action) pair.

    R21/O1: reading the approval ledger is a *query*. The decision itself is a separate,
    human-only act -- see `IntegratedDesktopFacade.decide_approval`.
    """

    tool_id: str = ""
    action: str = ""
    decision: str = ""
    available: bool = True
    unavailable_reason: str = ""


@dataclass(frozen=True)
class DiffEntryView:
    """One changed path with its ownership classification (ADR-0008's three-way split)."""

    path: str = ""
    ownership_class: str = ""
    available: bool = True


@dataclass(frozen=True)
class RollbackPlanView:
    """**The plan half of rollback** -- what would be reverted, and what cannot be known.

    R21/O1 decision: authorization (this) and effect (`rollback_apply`) are TWO methods.
    Collapsing them would make "the operator agreed to a plan" indistinguishable from "the
    world was changed", which is the authorization-is-not-effect rule ADR-0025/0058 hold.
    """

    applied_paths: tuple[str, ...] = ()
    unknown_paths: tuple[str, ...] = ()
    available: bool = True
    unavailable_reason: str = ""


@dataclass(frozen=True)
class RollbackApplyResult:
    """**The effect half of rollback.** `outcome` is never "clean" when it is not known."""

    outcome: str = "unknown"
    detail: str = ""


@dataclass(frozen=True)
class MessageSubmitResult:
    """**The command half of the inbox.** What the operator submitted, and what happened.

    Three facts are kept separate on purpose, because collapsing them is how a submitted
    message reads as an applied one:

      * `accepted` -- the message was durably recorded (a receipt exists);
      * `replay`   -- this was an idempotent repeat, so it is the SAME processing;
      * `refusal`  -- it was not recorded, with the reason.

    `accepted=True` does NOT mean the run acted on it yet. Applying happens at the next safe
    boundary, which is a later fact than durability, and the UI must not conflate them.
    """

    accepted: bool = False
    request_id: str = ""
    seq: int = 0
    kind: str = ""
    replay: bool = False
    refusal: str = ""


class IntegratedDesktopFacade:
    """The only presentation boundary. Widgets hold this and nothing deeper."""

    def __init__(
        self,
        *,
        core_root: Path,
        runtime_root: Path | None = None,
        default_meta_root: Path | None = None,
        run_home: Path | None = None,
        permission_profile: Path | None = None,
        permission_profile_explicit: bool = False,
        provider_service: ProviderService | None = None,
        native_host_config: Path | None = None,
        model_request_bounds: object | None = None,
        tool_call_bounds: object | None = None,
        task_max_turns: int | None = None,
        use_workspace_catalogue: bool = False,
        enable_edit_journal: bool = False,
        approval_store_path: Path | None = None,
        edit_journal_path: Path | None = None,
        extension_tools: object | None = None,
        native_command_config: object | None = None,
        sdk_config: object | None = None,
        native_child_config: object | None = None,
        native_git_config: object | None = None,
        native_job_config: object | None = None,
        mcp_control_pump: object | None = None,
        native_file_max_bytes: int | None = None,
    ) -> None:
        self.run_home = Path(run_home) if run_home is not None else None
        self.native_host_config = native_host_config
        self.model_request_bounds = model_request_bounds
        self.tool_call_bounds = tool_call_bounds
        self._extension_tools = extension_tools
        self._mcp_control_pump = mcp_control_pump
        self._native_file_max_bytes = native_file_max_bytes
        self._native_command_config = native_command_config
        self._sdk_config = sdk_config
        self._native_child_config = native_child_config
        self._native_git_config = native_git_config
        self._native_job_config = native_job_config
        self.core_root = Path(core_root)
        self.runtime_root = Path(runtime_root) if runtime_root else None
        self.default_meta_root = Path(default_meta_root) if default_meta_root else None
        self.permission_profile = (
            Path(permission_profile) if permission_profile else None
        )
        self._permission_profile_explicit = permission_profile_explicit
        self._provider_service = provider_service
        #: **DD2.** Whether the composed session carries DD1's five-tool workspace catalogue
        #: (`read_file`/`list_dir`/`grep`/`apply_patch`/`run_command`) instead of the single
        #: `hello.txt` fixture adapter.
        #:
        #: Default `False`, so every existing composition — the Qt workbench, the DI0 UAT effect,
        #: the evaluation harness — keeps the exact behaviour a dozen qualification runs measure.
        #: The bridge is what turns it on, because a browser-driven task is a *real* task and the
        #: `hello.txt` write is an evaluation fixture.
        #:
        #: Without this the run reaches the model, the model calls `read_file`, and the Broker
        #: refuses it as an undeclared tool — which is what the first bridge e2e measured: the whole
        #: chain worked and every tool call was refused, because nothing had registered a catalogue.
        self._use_workspace_catalogue = use_workspace_catalogue
        #: **DD3.** Journal and approval opt-ins, passed through to the session unchanged. The
        #: facade adds no policy of its own — it is a presentation boundary, and these are the
        #: session's own construction parameters carried to it.
        self._enable_edit_journal = enable_edit_journal
        self._approval_store_path = (
            Path(approval_store_path) if approval_store_path else None
        )
        self._edit_journal_path = (
            Path(edit_journal_path) if edit_journal_path else None
        )
        maximum_turns = 256 if self.native_host_config is not None else 10
        if task_max_turns is not None and (
            type(task_max_turns) is not int or not 1 <= task_max_turns <= maximum_turns
        ):
            raise ValueError(f"task model request limit must be between 1 and {maximum_turns}")
        self._task_max_turns = task_max_turns
        self._provider_probe: ProviderProbeResult | None = None
        #: UPG5 -- the workspace's discovered skills, as facts a UI or CLI can render. Set at
        #: start(); None before that, which is 'not looked yet' and must not read as 'none found'.
        self._skill_facts: dict | None = None
        self._last_run_snapshot: SessionRunSnapshot | None = None
        self._last_artifact_store = None
        self._last_artifact_ids = ()
        self._last_execution_control = "idle"
        self._session: RuntimeSession | None = None
        self._workspace: WorkspaceChoice = WorkspaceChoice()
        self._last_failure: StartupFailure | None = None
        self._history: list[str] = []

    # -- workspace (§15) -------------------------------------------------------------

    def choose_workspace(self, path: str | Path) -> WorkspaceChoice:
        """Select a workspace and report its safety. Never raises: a refusal is a value."""
        candidate = Path(path).expanduser()
        if not candidate.is_dir():
            self._workspace = WorkspaceChoice(
                path=candidate, reasons=("the folder does not exist",)
            )
            return self._workspace
        reasons = tuple(check_workspace_safety(
            candidate.resolve(),
            repo_roots=tuple(r for r in (self.core_root, self.runtime_root) if r),
        ))
        self._workspace = WorkspaceChoice(path=candidate.resolve(), reasons=reasons)
        return self._workspace

    @property
    def workspace(self) -> WorkspaceChoice:
        return self._workspace

    # -- provider configuration ------------------------------------------------------

    def _providers(self) -> ProviderService:
        if self._provider_service is None:
            raise ProviderFailure(
                "provider settings are unavailable in this Desktop composition",
                kind=ProviderFailureKind.CAPABILITY_UNSUPPORTED,
                provider_id="",
            )
        return self._provider_service

    def select_provider(self, provider_id: str) -> ProviderOption:
        option = self._providers().select(provider_id)
        self._provider_probe = None
        self._history.append(f"selected provider {option.provider_id}")
        return option

    def save_provider_key(self, provider_id: str, secret: str) -> None:
        self._providers().save_key(provider_id, secret)
        self._provider_probe = None
        self._history.append(f"configured provider credential for {provider_id}")

    def delete_provider_key(self, provider_id: str | None = None) -> bool:
        service = self._providers()
        selected = service.selected_provider_id if provider_id is None else provider_id
        deleted = service.delete_key(provider_id)
        self._provider_probe = None
        action = "removed" if deleted else "found no"
        self._history.append(f"{action} provider credential for {selected}")
        return deleted

    def add_provider(self, *, name: str, model: str, base_url: str) -> ProviderOption:
        """Create a user-defined provider, persist it, and select it.

        `UserProviderError` (invalid user input) propagates: the settings page renders it as
        field-level feedback rather than a provider failure.
        """
        option = self._providers().add_provider(name=name, model=model, base_url=base_url)
        self._provider_probe = None
        self._history.append(f"added user provider {option.provider_id}")
        return option

    def remove_provider(self, provider_id: str) -> bool:
        """Remove a user-defined provider together with its stored credential."""
        removed = self._providers().remove_provider(provider_id)
        self._provider_probe = None
        action = "removed" if removed else "did not find"
        self._history.append(f"{action} user provider {provider_id}")
        return removed

    def probe_provider(self, provider_id: str | None = None) -> ProviderProbeResult:
        result = self._providers().probe(provider_id)
        self._provider_probe = result
        suffix = f"/{result.failure_kind}" if result.failure_kind else ""
        self._history.append(
            f"provider probe {result.provider_id}: {result.status}{suffix}"
        )
        return result

    # -- lifetime (§9) ---------------------------------------------------------------

    def start(self, *, spec_ref: str = "spec.json", idempotency_key: str = "desktop",
              conversation_checkpoint_path: str | None = None) -> StartupFailure | None:
        """Compose the session against the real Core peer. Returns a failure, or None.

        `conversation_checkpoint_path` is G04's opt-in inheritance: the Host passes it only for
        a related (follow_up/fork) start whose checkpoint it wrote and digest-recorded. `None`
        (the default, every ordinary start) leaves the composed session byte-identical to
        pre-G04: the child inherits nothing.


        §15: a real effect requires an explicitly selected, safe workspace. Refusing here —
        before a client is even built — is what makes "the first real effect cannot land in
        your Documents folder" a property of the product rather than a warning in a manual.
        """
        self._last_failure = None
        if self._workspace.path is None:
            self._last_failure = StartupFailure(
                code="WORKSPACE_NOT_SELECTED",
                summary="No workspace has been selected, so Zonghe will not start a run.",
                action="Choose a disposable folder outside your home directory and outside both "
                       "repositories, then start again.",
            )
            return self._last_failure
        if not self._workspace.safe:
            self._last_failure = StartupFailure(
                code="WORKSPACE_UNSAFE",
                summary=(
                    "The selected workspace is not safe for a first real effect: "
                    + "; ".join(self._workspace.reasons)
                    + "."
                ),
                action="Choose a disposable folder outside your home directory and outside both "
                       "repositories.",
                detail={"workspace": str(self._workspace.path)},
            )
            return self._last_failure

        meta_root = self.default_meta_root or _discover_meta_root(self._workspace.path)
        try:
            session_kwargs: dict[str, object] = {
                "core_root": self.core_root,
                "runtime_root": self.runtime_root,
                "workspace": self._workspace.path,
                "meta_root": meta_root,
                "permission_profile": (
                    self.permission_profile
                    if self._permission_profile_explicit
                    else self.permission_profile or _discover_profile(self._workspace.path)
                ),
            }
            if self.run_home is not None:
                session_kwargs["run_home"] = self.run_home
            if self.native_host_config is not None:
                session_kwargs.update(native_host_config=self.native_host_config,
                    native_command_config=self._native_command_config,
                    sdk_config=self._sdk_config,native_child_config=self._native_child_config,
                    native_git_config=self._native_git_config,native_job_config=self._native_job_config,
                    model_request_bounds=self.model_request_bounds, tool_call_bounds=self.tool_call_bounds)
                if self._native_file_max_bytes is not None:
                    session_kwargs["native_file_max_bytes"] = self._native_file_max_bytes
            if self._provider_service is not None:
                selected = next(
                    (
                        option
                        for option in self._provider_service.catalogue()
                        if option.selected
                    ),
                    None,
                )
                if selected is not None and (selected.configured or (self.native_host_config is not None and getattr(selected,"execution_ready",False))):
                    session_kwargs["model"] = (
                        self._provider_service.adapter(selected.provider_id, max_retries=0)
                        if self._task_max_turns is not None
                        else self._provider_service.adapter(selected.provider_id)
                    )
            if self._task_max_turns is not None:
                session_kwargs["scheduler_config"] = SchedulerConfig(
                    max_turns=self._task_max_turns
                )
            if self._use_workspace_catalogue:
                # DD1's five-tool family instead of the single `hello.txt` fixture adapter. The
                # registry, the adapters and the assembly-time consistency check all come from
                # `workspace_registry`, so a registration with no adapter fails here rather than at
                # the first tool call.
                session_kwargs["use_workspace_catalogue"] = True
            if self._extension_tools is not None:
                session_kwargs["extension_tools"] = self._extension_tools
            if self._mcp_control_pump is not None:
                session_kwargs["mcp_control_pump"] = self._mcp_control_pump
            if self._enable_edit_journal:
                session_kwargs["enable_edit_journal"] = True
            if self._approval_store_path is not None:
                session_kwargs["approval_store_path"] = self._approval_store_path
            if self._edit_journal_path is not None:
                session_kwargs["edit_journal_path"] = self._edit_journal_path
            if conversation_checkpoint_path is not None:
                session_kwargs["conversation_checkpoint_path"] = conversation_checkpoint_path
            session = RuntimeSession(
                **session_kwargs,
            )
        except (WorkspaceRefused, SessionRefused) as exc:
            cause = getattr(exc, "cause", None) or exc
            self._last_failure = classify_startup_error(
                cause, core_root=self.core_root, meta_root=meta_root
            )
            return self._last_failure
        except BaseException as exc:  # noqa: BLE001 — classify, never propagate
            self._last_failure = classify_startup_error(
                exc, core_root=self.core_root, meta_root=meta_root
            )
            return self._last_failure

        try:
            session.open(spec_ref=spec_ref, idempotency_key=idempotency_key)
        except BaseException as exc:  # noqa: BLE001
            session.close()
            self._last_failure = classify_startup_error(
                exc, core_root=self.core_root, meta_root=meta_root
            )
            return self._last_failure

        # UPG2 -- attach the durable inbox now that the session owns a log. Without this the
        # service exists but nothing constructs it for a real run, which is the unwired state
        # the wiring rounds exist to close. A failure here is NOT fatal to the run: the inbox is
        # a message channel, and refusing to start a task because a channel could not be
        # attached would make an optional feature a startup requirement.
        try:
            session.attach_inbox()
        except BaseException as exc:  # noqa: BLE001 - recorded, never propagated
            self._history.append(f"inbox was not attached: {type(exc).__name__}")

        # UPG5 -- discover the workspace's skills. This is the production caller the discovery
        # module was missing: a catalogue nobody builds is a catalogue that answers nothing.
        # Discovery is a READ of the workspace's declared skills, so a failure is recorded and
        # the run continues -- an unreadable skill directory must not be a startup requirement,
        # but it also must not vanish: the refusal list survives so a reader can see it.
        try:
            from .skill_catalogue import workspace_skill_facts

            self._skill_facts = workspace_skill_facts(self._workspace.path)
            self._history.append("skills discovered: " + str(self._skill_facts.get("count", 0)))
        except BaseException as exc:  # noqa: BLE001 - recorded, never propagated
            self._skill_facts = {"available": False, "reason": type(exc).__name__}
            self._history.append("skills were not discovered: " + type(exc).__name__)

        self._session = session
        self._history.append(
            f"started run {session.run_id} (admitted={getattr(session, 'admitted', True)}), "
            f"recovery={session.recovery.status.value if session.recovery else 'not run'}"
        )
        return None

    def stop(self) -> int:
        """Close the session and reap the Core peer (§33). Idempotent."""
        if self._session is None:
            return 0
        session = self._session
        try:
            code = session.close()
        except SessionRefused:
            request_if_running = getattr(session, "request_close_if_running", None)
            if callable(request_if_running) and request_if_running():
                self._history.append(
                    "stop requested; the session owner will close after the active turn"
                )
                return 0
            raise
        self._cache_session_presentation()
        self._session = None
        self._history.append(f"stopped run; Core peer exit code {code}")
        return code

    @property
    def running(self) -> bool:
        return self._session is not None and not self._session.closed

    @property
    def execution_control(self) -> str:
        if self._session is not None:
            return str(getattr(self._session, "execution_control", "running"))
        return str(getattr(self, "_last_execution_control", "idle"))

    def _artifact_source(self):
        session = self._session
        if session is None:
            return getattr(self, "_last_artifact_store", None), getattr(self, "_last_artifact_ids", ())
        store = getattr(session, "artifacts", None)
        log = getattr(session, "log", None)
        ids = []
        if log is not None:
            for linked in log.entries:
                import json
                try: material=json.loads(linked.entry.detail)
                except (ValueError,TypeError):material=None
                if isinstance(material,dict) and material.get("event")=="PUBLIC_RESPONSE":
                    response_id=material.get("artifact_id")
                    if isinstance(response_id,str) and response_id not in ids and store is not None and store.get(response_id) is not None:
                        ids.append(response_id)
                attempt = linked.entry.attempt
                invocation = getattr(attempt, "invocation_id", "") if attempt is not None else ""
                candidate = "artifact:" + invocation
                if invocation and candidate not in ids and store is not None and store.get(candidate) is not None:
                    ids.append(candidate)
        return store, tuple(ids)

    def _cache_session_presentation(self):
        store, ids = self._artifact_source()
        self._last_artifact_store, self._last_artifact_ids = store, ids
        self._last_execution_control = self.execution_control

    def artifact_catalogue(self) -> tuple[dict, ...]:
        store, ids = self._artifact_source()
        if store is None:
            return ()
        result = []
        for artifact_id in ids:
            artifact = store.get(artifact_id)
            if artifact is not None:
                result.append(dict(artifact_id=artifact_id, stream=artifact.stream,
                    size_bytes=artifact.size_bytes, total_bytes=artifact.total_bytes,
                    partial=artifact.partial, readable=artifact.readable,
                    digest=artifact.digest(), missing_reason=artifact.missing_reason))
        return tuple(result)

    def read_artifact(self, *, artifact_id: str, offset: int = 0, limit: int = 65536):
        from ..runtime.artifacts import ReadRefusal
        if type(artifact_id) is str and artifact_id.startswith("review-file:"):
            return None, ReadRefusal.UNAUTHORISED
        store, ids = self._artifact_source()
        if type(artifact_id) is not str or artifact_id not in ids or store is None:
            return None, ReadRefusal.UNKNOWN_ARTIFACT
        if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 65536:
            return None, ReadRefusal.INVALID_PAGE
        artifact = store.get(artifact_id)
        encoded = artifact.content.encode("utf-8")
        if offset < len(encoded):
            lead = encoded[offset]
            width = 1 if lead < 128 else 2 if lead < 224 else 3 if lead < 240 else 4
            if lead & 192 == 128 or limit < width:
                return None, ReadRefusal.INVALID_PAGE
        return store.read(artifact_id=artifact_id, offset=offset, limit=limit)

    def execute_task(
        self,
        *,
        stop_requested: Callable[[], bool] | None = None,
    ) -> SessionRunSnapshot:
        """Run the attached RuntimeLoop and return its safe presentation snapshot."""

        if self._session is None:
            raise SessionRefused("execute_task() requires an active session")
        session = self._session
        try:
            session.execute_loop(stop_requested=stop_requested)
        finally:
            if session.closed and self._session is session:
                self._cache_session_presentation()
                self._session = None
        snapshot = session.last_run_snapshot
        if snapshot is None:
            raise SessionRefused("RuntimeLoop returned without a presentation snapshot")
        self._last_run_snapshot = snapshot
        self._history.append(
            f"runtime loop {snapshot.run_id}: {snapshot.outcome} "
            f"turns={snapshot.turns} core={snapshot.core_verdict or 'NO_DECISION'}"
        )
        return snapshot

    # -- the effect (§16) ------------------------------------------------------------

    def run_effect(self) -> StartupFailure | None:
        """Execute the UAT effect through the production dispatch path. Failure is a value.

        **A refused dispatch is not a success.** `Broker.dispatch` returns a `DispatchResult`
        rather than raising for every refusal — an undeclared tool, a Core denial, a stale
        permit — because those are *expected* outcomes of asking. That design is right for the
        Broker and wrong to leak upward unchanged: a UI that reported "done" after Core denied
        the action would be the blank-success window §18 forbids. So a refusal is converted
        here into the same actionable `StartupFailure` shape the rest of the startup path uses.
        """
        if self._session is None:
            return self._startup_required()
        try:
            result = self._session.run_hello_effect()
        except BaseException as exc:  # noqa: BLE001
            self._last_failure = classify_startup_error(
                exc, core_root=self.core_root, meta_root=self.default_meta_root
            )
            return self._last_failure

        settlement = result.get("core_settlement") or {}
        self._history.append(
            f"effect {result['attempt_id']}: refused={result['refused']} "
            f"core_settlement={settlement.get('state', 'none')}"
        )

        if result.get("refused"):
            # The action was refused BEFORE it started, so no world effect happened and the
            # UI must say so rather than implying progress.
            self._last_failure = StartupFailure(
                code="EFFECT_REFUSED",
                summary=(
                    "Core did not authorize this action, so nothing was written. "
                    f"Reason: {result.get('refusal_reason') or 'denied'}"
                ),
                action=(
                    "Check the operator permission profile: with no profile Core answers "
                    "PROMPT for every capability, which refuses an unattended run by design."
                ),
                technical=str(result.get("refusal_reason") or ""),
                detail={"attempt_id": str(result.get("attempt_id", ""))},
            )
            return self._last_failure

        if not settlement:
            self._last_failure = StartupFailure(
                code="SETTLEMENT_NOT_REPORTED",
                summary=(
                    "The action executed but Core did not confirm settlement, so the outcome "
                    "is not verified."
                ),
                action="Export diagnostics and report this; the run did not confirm.",
                detail={"attempt_id": str(result.get("attempt_id", ""))},
            )
            return self._last_failure

        if settlement.get("refused"):
            self._last_failure = StartupFailure(
                code="SETTLEMENT_REFUSED",
                summary=(
                    "Core refused the settlement report: "
                    f"{settlement.get('refused')}."
                ),
                action="Export diagnostics and report this; the effect is unverified.",
                technical=str(settlement.get("detail", "")),
            )
            return self._last_failure

        self._last_failure = None
        return None

    def _startup_required(self) -> StartupFailure:
        self._last_failure = StartupFailure(
            code="NOT_STARTED",
            summary="No run is active, so no effect was attempted.",
            action="Select a workspace and start a run, then try again.",
        )
        return self._last_failure

    # -- observation (§12/§13) -------------------------------------------------------

    def view(self, *, model_said_done: bool = False) -> DesktopView:
        """Compose everything a widget needs. Reads Core fresh; caches no authority."""
        provider_options = (
            self._provider_service.catalogue()
            if self._provider_service is not None
            else ()
        )
        selected_provider_id = (
            self._provider_service.selected_provider_id
            if self._provider_service is not None
            else ""
        )
        identity = build_identity(
            core_root=self.core_root,
            runtime_root=self.runtime_root,
            client=self._session.core if self._session else None,
        )
        if self._session is None:
            return DesktopView(
                identity=identity, workspace=self._workspace,
                failure=self._last_failure, history=tuple(self._history),
                provider_options=provider_options,
                selected_provider_id=selected_provider_id,
                provider_probe=self._provider_probe,
                run_snapshot=self._last_run_snapshot,
            )
        try:
            status = self._session.status()
        except BaseException as exc:  # noqa: BLE001 — a dead peer must not crash the UI
            self._last_failure = classify_startup_error(
                exc, core_root=self.core_root, meta_root=self.default_meta_root
            )
            return DesktopView(
                identity=identity, workspace=self._workspace,
                failure=self._last_failure, history=tuple(self._history),
                provider_options=provider_options,
                selected_provider_id=selected_provider_id,
                provider_probe=self._provider_probe,
                run_snapshot=(
                    getattr(self._session, "last_run_snapshot", None)
                    or self._last_run_snapshot
                ),
            )
        completion = completion_of(
            core_phase=status.core_phase,
            verification_status=status.verification_status,
            unproven_criteria=status.unproven_criteria,
            admitted_evidence=status.admitted_evidence,
            model_said_done=model_said_done,
        )
        return DesktopView(
            identity=identity, workspace=self._workspace, status=status,
            completion=completion, failure=self._last_failure,
            run_id=self._session.run_id, history=tuple(self._history),
            provider_options=provider_options,
            selected_provider_id=selected_provider_id,
            provider_probe=self._provider_probe,
            run_snapshot=(
                getattr(self._session, "last_run_snapshot", None)
                or self._last_run_snapshot
            ),
        )

    def refresh_epoch(self) -> int:
        """Re-read the authority revision from Core. Never incremented here."""
        if self._session is None:
            return 0
        return self._session.refresh_epoch()

    # -- diagnostics (§19) -----------------------------------------------------------

    def export_diagnostics(self, destination: str | Path | None = None) -> Path:
        """Write the RH0 support bundle. **Reuses the existing implementation.**

        §19 forbids inventing a second redaction implementation, and rightly: two redactors
        means one of them is the stale one. This delegates entirely to
        `runtime.diagnostics`, so the allow-list property proven by RH0's controls is the same
        property that holds here.

        **HF1 — export must survive a partial startup (§7).** The moment the bundle is most
        valuable is the moment startup failed, and before HF1 that was also the moment it could
        not be written: the default destination was `self._workspace.path`, and a startup failure
        raised before a workspace was chosen — or from an unusable state root — left it `None`,
        so the bundle fell back to `Path.cwd()`, an arbitrary directory the failure itself might
        be about. The destination is now resolved in order of decreasing wishfulness, and the
        final fallback is the user's temp directory, which is writable in every environment where
        the Desktop can display a dialog at all. Export therefore cannot be blocked by the same
        defect it exists to describe.
        """
        identity = build_identity(
            core_root=self.core_root,
            runtime_root=self.runtime_root,
            client=self._session.core if self._session else None,
        )
        status = None
        if self._session is not None:
            try:
                status = self._session.status()
            except BaseException:  # noqa: BLE001
                status = None
        bundle = build_support_bundle(
            identity=identity,
            failure=self._last_failure,
            meta_root=self._workspace.path,
            run_id=self._session.run_id if self._session else "",
            authority_revision=status.authority_revision if status else "",
            phase=status.core_phase if status else "",
            runtime_log=(
                self._session.log.path
                if self._session is not None and self._session.log is not None
                and hasattr(self._session.log, "path") else None
            ),
        )
        target = Path(destination) if destination else (
            _diagnostics_destination(self._workspace.path)
        )
        return write_support_bundle(bundle, target)

    @property
    def last_failure(self) -> StartupFailure | None:
        return self._last_failure

    @property
    def history(self) -> tuple[str, ...]:
        return tuple(self._history)


    # -- R21/O1: the six operations the owner ruled on --------------------------------
    #
    # Three QUERIES (no authority, no effect), two AUTHORIZATION halves, and ONE EFFECT.
    # The split is deliberate and is the whole point of the O1 decision: an approval changes
    # *authorization state* and must never be the thing that changes the world.

    def submit_message(
        self,
        *,
        kind: str,
        content: str,
        request_id: str,
        question_id: str = "",
        control_verb: str = "",
        image_batch=None,
    ) -> MessageSubmitResult:
        """**Command.** Submit one operator message to the running session inbox.

        This is the caller the inbox chain was missing: `submit` was reachable and nothing
        called it. The chain is durable-before-acknowledged, so a message that returns
        `accepted=True` is already recorded in the session log.

        `request_id` is REQUIRED and is the page idempotency key. Making it optional would let
        a double-click become two messages, which is the defect an idempotency key exists to
        prevent -- so its absence is a refusal, not a generated default.

        The kind-specific required fields (a question id for an answer, a verb for a control)
        are passed through to the service, which owns those rules. Duplicating them here would
        be a second place for the two to disagree.
        """
        if self._session is None:
            return MessageSubmitResult(refusal="no run is active, so there is no inbox")
        service = getattr(self._session, "inbox_service", None)
        if service is None:
            # An unattached inbox is reported as such rather than silently dropping the
            # message: "the channel is not wired" and "the message was refused" are dif
            # ferent repairs.
            return MessageSubmitResult(refusal="this session has no inbox attached")
        if not str(request_id).strip():
            return MessageSubmitResult(refusal="a request id is required for idempotency")
        payload: dict = {}
        if question_id:
            payload["question_id"] = question_id
        if control_verb:
            payload["verb"] = control_verb
        if image_batch:
            payload["attachments"] = [image.metadata for image in image_batch[1]]
            self._session.queue_inbox_images(request_id, image_batch)
        try:
            receipt, refusal = service.submit(
                request_id=request_id, kind=kind, content=content, payload=payload
            )
        except Exception as exc:  # noqa: BLE001 -- a wiring fault is reported, not raised
            if image_batch:
                self._session.drop_inbox_images(request_id)
            return MessageSubmitResult(refusal=f"the inbox refused the write: {type(exc).__name__}")
        if receipt is None or receipt.replay:
            if image_batch:
                self._session.drop_inbox_images(request_id)
        if receipt is None:
            return MessageSubmitResult(refusal=str(getattr(refusal, "value", refusal)))
        return MessageSubmitResult(
            accepted=True,
            request_id=receipt.request_id,
            seq=receipt.seq,
            kind=str(getattr(receipt.kind, "value", receipt.kind)),
            replay=bool(receipt.replay),
        )

    def _open_terminal_with_core_approval(self, *, registry, session, owner, request_id, argv):
        """D1 -- open a terminal as a Host-originated, user-approved `job_start`.

        Returns a receipt dict or a typed refusal when this composition CAN run the round
        trip, and `None` when it cannot (no Core approval channel / no lifecycle bridge), so
        the caller keeps the exact pre-D1 `TERMINAL_OPEN_REQUIRES_CORE_JOB` boundary.

        Binding: task (Core's), run (this session), owner (`host-cli`), invocation derived from
        (task, run, requestId) -- so repeating the SAME CLI requestId resumes the same prepared
        invocation instead of minting a second one. `job_start` is the existing Core action; no
        terminal-specific Core type is introduced, and interactive stdin remains a Host config
        decision.
        """
        core = getattr(session, "core", None)
        required = ("prepare_tool_budget", "host_prepare_invocation", "authorize_action")
        if core is None or any(not callable(getattr(core, name, None)) for name in required):
            return None
        lifecycle = getattr(session, "_native_job_bridge", None)
        run_id = str(getattr(session, "run_id", "") or "")
        task_id = str(getattr(core, "task_id", "") or "")
        holder = str(getattr(core, "holder", "") or "")
        if lifecycle is None or not run_id or not task_id or not holder:
            return None
        values = [str(value) for value in argv]
        if not values:
            return {"ok": False, "errorCode": "TERMINAL_ARGV_REQUIRED"}
        import hashlib as _hashlib

        from ..runtime.action import ActionAttempt, ActionProposal
        from ..abi.hypercalls import AuthorizeActionRequest
        from ..runtime.effect_class import EffectClass
        from ..runtime.native_jobs import NativeJobBinding
        from ..runtime.tool_args import ToolCallArgs

        arguments = {"argv": values,
                     "timeout_s": int(getattr(registry.registry.config, "max_lifetime_s", 60))}
        invocation_id = "cli-terminal-" + _hashlib.sha256(
            (task_id + ":" + run_id + ":" + request_id).encode("utf-8")).hexdigest()[:24]
        terminal_id = "term-" + _hashlib.sha256(
            (run_id + ":" + invocation_id).encode()).hexdigest()[:24]
        call = ToolCallArgs(args=arguments)
        attempt = ActionAttempt(
            proposal=ActionProposal(tool_id="job_start", args_digest=call.digest, call=call),
            effect_class=EffectClass.NON_IDEMPOTENT_COMMAND, attempt_id=invocation_id)
        # The local checks that can be made from the arguments and the handle table run BEFORE
        # the Core round trip: an approval is consumed by the resume, so a refusal afterwards
        # would kill the request. (Live/history job limits remain inside `start`; a failure
        # there is reported as FAILED_AFTER_APPROVAL and never as success.)
        try:
            registry.registry.validate_arguments(arguments)
        except Exception as exc:  # noqa: BLE001 - a local refusal is a typed terminal refusal
            return {"ok": False, "errorCode": str(getattr(exc, "code", "") or exc)}
        with registry.lock:
            existing = registry.terminals.get(terminal_id)
            if existing is not None and existing.owner != owner:
                return {"ok": False, "errorCode": "TERMINAL_HANDLE_FOREIGN_OWNER"}
            if existing is None and len(registry.terminals) >= registry.config.max_terminals:
                return {"ok": False, "errorCode": "TERMINAL_LIMIT"}
        if existing is not None:
            # Repeating the SAME requestId after a successful open returns the same handle.
            # A mutated argv or a closed handle refuses with its own code; neither can
            # resurrect the consumed approval.
            bound = lifecycle.bindings.get(invocation_id)
            if bound is not None and bound[2] != attempt.identity.body_digest():
                return {"ok": False, "errorCode": "TERMINAL_OPEN_ARGV_CHANGED"}
            if existing.closed:
                return {"ok": False, "errorCode": "TERMINAL_CLOSED",
                        "terminalId": existing.terminal_id}
            return {"ok": True, **registry._receipt(existing)}
        epoch = session.authority_epoch
        pending_for = getattr(core, "pending_approval_for", None)
        if callable(pending_for):
            pending = pending_for(invocation_id)
            status = str(getattr(pending, "status", "") or "")
            if status and status != "PENDING" and status != "ALLOWED":
                return {"ok": False, "errorCode": "TERMINAL_OPEN_APPROVAL_" + status,
                        "requestId": str(getattr(pending, "request_id", "") or ""),
                        "invocationId": invocation_id,
                        "detail": "the approval for this invocation is " + status}
        try:
            reservation = core.prepare_tool_budget(invocation_id, bounds=session.tool_call_bounds,
                                                   actual_args=arguments)
            core.host_prepare_invocation(
                idempotency_key="terminal-open:" + invocation_id,
                reservation_id=reservation.reservation_id, invocation_id=invocation_id,
                action="job_start", actual_args=arguments, args_digest=call.digest,
                binding_digest=attempt.identity.body_digest(),
                effect_class="NON_IDEMPOTENT_COMMAND")
            answer = core.authorize_action(AuthorizeActionRequest(
                invocation_id=invocation_id, action="job_start", args_digest=call.digest,
                binding_digest=attempt.identity.body_digest(),
                effect_class="NON_IDEMPOTENT_COMMAND"), authority_epoch=epoch)
        except Exception as exc:  # noqa: BLE001 - a Core refusal is a typed terminal refusal
            detail = str(getattr(exc, "detail", "") or "") or str(exc)
            return {"ok": False, "errorCode": str(getattr(exc, "code", "TERMINAL_OPEN_CORE_REFUSED")),
                    "detail": detail[:160]}
        outcome = str(getattr(getattr(answer, "outcome", None), "value",
                              getattr(answer, "outcome", "")))
        if outcome == "REQUIRE_HUMAN":
            return {"ok": False, "errorCode": "APPROVAL_REQUIRED",
                    "requestId": str(getattr(answer, "approval_request_id", "") or ""),
                    "invocationId": invocation_id,
                    "detail": ("approve this requestId, then repeat terminal open with the "
                               "same --request-id to consume the approved invocation")}
        if outcome != "ALLOW":
            return {"ok": False, "errorCode": "TERMINAL_OPEN_APPROVAL_" + outcome,
                    "detail": str(getattr(answer, "reason", "") or "")}
        binding = NativeJobBinding(
            run_id=run_id, invocation_id=invocation_id,
            reservation_id=reservation.reservation_id, args_digest=call.digest,
            authority_epoch=epoch, holder=holder, attempt_id=invocation_id)
        lifecycle.bind_job(binding, arguments, attempt.identity.body_digest())
        try:
            receipt = registry.open_terminal(binding=binding, arguments=arguments,
                                             task_id=task_id, owner=owner)
        except Exception as exc:  # noqa: BLE001 - the approval is consumed; say so
            # A start that failed AFTER spawning is reclaimed best-effort by its deterministic
            # job id; a tree that cannot be found here is left to the registry's own reclaim.
            job_id = "job-" + _hashlib.sha256(
                (run_id + ":" + invocation_id).encode()).hexdigest()[:24]
            try:
                registry.registry.kill(job_id)
            except Exception:  # noqa: BLE001 - cleanup must not mask the refusal
                pass
            return {"ok": False, "errorCode": "TERMINAL_OPEN_FAILED_AFTER_APPROVAL",
                    "detail": (str(getattr(exc, "code", "") or exc)[:120] +
                               "; the approval was consumed and Core's reservation stays held "
                               "until its expiry (no terminal was registered)"),
                    "invocationId": invocation_id}
        core_job = ""
        try:
            core_job = str(registry.registry._owned(receipt["job_id"]).core_job_id or "")
        except Exception:  # noqa: BLE001 - an unacknowledged start is the refusal below
            core_job = ""
        if not core_job:
            # Core did not acknowledge the start; a handle whose job Core never acknowledged
            # cannot settle. Reclaim it and report honestly instead of returning success.
            try:
                registry.close(receipt["terminal_id"], owner=owner,
                               idempotency_key="terminal-open-unacked:" + invocation_id)
            except Exception:  # noqa: BLE001 - cleanup must not mask the refusal
                pass
            return {"ok": False, "errorCode": "TERMINAL_CORE_JOB_UNACKNOWLEDGED",
                    "detail": ("Core did not acknowledge the job start; the handle was reclaimed. "
                               "The approval was consumed and Core's reservation stays held until "
                               "its expiry, so this invocation is not retryable."),
                    "invocationId": invocation_id}
        return {"ok": True, **receipt}

    #: The fixed owner identity for every CLI-originated terminal operation. The registry
    #: binds one owner per handle, so CLI operations can never touch a handle a different
    #: surface opened -- and the facade mints every handle this owner names.
    TERMINAL_OWNER = "host-cli"

    def terminal_operation(
        self,
        *,
        action: str,
        request_id: str,
        content: str = "",
        cursor: int = 0,
        limit: int = 1000,
        argv: list[str] | tuple[str, ...] = (),
        terminal_id: str = "",
    ) -> dict:
        """**Command (G11 B5).** The ONE Host path from the CLI to the session's terminal handle.

        The terminal is a USER surface: this method is the CLI's equivalent of the renderer's
        other workbench commands, not a tool call. It resolves the active session's
        `native_terminal` registry -- which exists ONLY when the Host config enabled
        `jobs.interactive_stdin` -- and dispatches one verb against the session's single
        open handle. Every refusal is typed (`errorCode`), because "no terminal", "stdin
        disabled" and "the child stopped reading" are different repairs.

        `open` (D1) is a Host-originated, USER-APPROVED action: the Host prepares the existing
        `job_start` action through the approval channel, the user approves the Core-minted
        requestId (`workbench.approve`, or the CLI's `approve <id> allow`), and repeating the
        same CLI requestId resumes that invocation and starts the job with its authorized
        reservation. The executable must still be one of the jobs config's declared aliases,
        and `interactive_stdin` remains a Host config decision. Compositions without the
        approval channel keep the pre-D1 `TERMINAL_OPEN_REQUIRES_CORE_JOB` refusal.
        """
        session = self._session
        if session is None or session.closed:
            return {"ok": False, "errorCode": "NO_SESSION"}
        registry = getattr(session, "native_terminal", None)
        if registry is None:
            return {"ok": False, "errorCode": "TERMINAL_UNAVAILABLE"}
        if action not in TERMINAL_VERBS:
            return {"ok": False, "errorCode": "TERMINAL_VERB_UNKNOWN"}
        owner = self.TERMINAL_OWNER
        try:
            if action == "open":
                # D1 -- the Host-originated, Core-approved opener. A terminal's job IS a
                # jobs-registry job, so its start needs a `resource_intents` row Core wrote
                # for THIS invocation. The Host prepares a `job_start` intent through the
                # approval channel (the same Host-originated path the workbench already uses),
                # the user approves the Core-minted requestId, and only then does the terminal
                # registry start the job with that authorized binding. When the composition
                # cannot run the round trip, the pre-D1 refusal below still answers.
                opened = self._open_terminal_with_core_approval(
                    registry=registry, session=session, owner=owner,
                    request_id=str(request_id), argv=argv)
                if opened is not None:
                    return opened
                # Fallback boundary (pre-D1): a terminal's job IS a jobs-registry job, and
                # the registry reports every start to Core (`host_job_started`), where Core
                # requires a `resource_intents` row for the invocation. A Host-minted binding
                # with a forged reservation would fail loudly there -- and forging one is not
                # an option. When this composition cannot run the approval round trip, `open`
                # refuses with THIS code and the argv is not touched; send/follow/interrupt
                # still work on any handle a legitimate opener creates.
                return {"ok": False, "errorCode": "TERMINAL_OPEN_REQUIRES_CORE_JOB",
                        "detail": ("a terminal job must be Core-authorized, and this composition "
                                   "has no approval channel (pre-D1 fallback)")}
            terminal = str(terminal_id).strip()
            if not terminal:
                with registry.lock:
                    owned = [t.terminal_id for t in registry.terminals.values()
                             if t.owner == owner and not t.closed]
                if len(owned) == 1:
                    terminal = owned[0]
                elif not owned:
                    return {"ok": False, "errorCode": "TERMINAL_NOT_OPEN"}
                else:
                    return {"ok": False, "errorCode": "TERMINAL_SELECTOR_REQUIRED"}
            if action == "send":
                if type(content) is not str or not content:
                    return {"ok": False, "errorCode": "TERMINAL_INPUT_INVALID"}
                receipt = registry.input(terminal, content.encode("utf-8"), owner=owner,
                                         idempotency_key=str(request_id))
                return {"ok": True, **receipt}
            if action == "follow":
                page = registry.output(terminal, owner=owner, cursor=int(cursor),
                                       max_bytes=int(limit))
                return {"ok": True, **page}
            if action == "interrupt":
                receipt = registry.close(terminal, owner=owner,
                                         idempotency_key=str(request_id))
                return {"ok": True, **receipt}
            return {"ok": False, "errorCode": "TERMINAL_VERB_UNKNOWN"}
        except TerminalRefused as exc:
            return {"ok": False, "errorCode": str(exc.code), "detail": str(exc.detail or "")}
        except NativeJobRefused as exc:
            return {"ok": False, "errorCode": str(exc)}
        except (OSError, ValueError) as exc:
            return {"ok": False, "errorCode": "TERMINAL_OPERATION_FAILED",
                    "detail": str(exc)[:160]}

    def drain_inbox(self):
        """**Command.** Apply pending messages at a safe boundary.

        Exposed so a caller that controls the boundary (the loop does it automatically) can
        apply messages without waiting for the next iteration. Returns the applied records.
        """
        if self._session is None:
            return ()
        service = getattr(self._session, "inbox_service", None)
        if service is None:
            return ()
        return tuple(service.drain_all())

    def skills(self) -> dict:
        """**Query.** The workspace's discovered skills, as renderable facts.

        R21/O1: a query has no authority and no effect. This one is honest about its three
        states -- not looked yet (no run), looked and found, looked and could not read -- because
        collapsing any two of them is how a UI ends up showing a blank as a success.
        """
        if self._session is None:
            return _unavailable_skill_facts("no run is active, so skills were never discovered")
        facts = self._skill_facts
        if facts is None:
            return _unavailable_skill_facts("skills were never discovered for this run")
        return facts



    def questions(self) -> tuple[QuestionView, ...]:
        """**Query.** What Core has asked the operator and not yet had answered.

        R21/O1: `available=False` when there is no run to ask -- an empty tuple means
        "Core has no open questions", which is a different fact from "we could not look".
        """
        if self._session is None:
            return (QuestionView(
                available=False,
                unavailable_reason="no run is active, so there is nothing to ask",
            ),)
        snapshot = getattr(self._session, "last_run_snapshot", None)
        question = getattr(snapshot, "user_question", "") if snapshot else ""
        if not question:
            return ()
        run_id = str(getattr(snapshot, "run_id", "") or "")
        question_id = str(getattr(snapshot, "question_id", "") or "")
        if not question_id:
            return (QuestionView(available=False, unavailable_reason="question identity is unavailable"),)
        if question_id in getattr(self._session, "_answered_questions", set()):
            return ()
        return (QuestionView(question_id=question_id, text=str(question), run_id=run_id),)

    def pending_approvals(self) -> tuple[PendingApprovalView, ...]:
        """**Query.** The recorded approval ledger. Reading it decides nothing.

        The ledger maps (tool_id, action) -> decision. A recorded decision is what a *human*
        put there; this method only reports it.
        """
        if self._session is None:
            return (PendingApprovalView(
                available=False,
                unavailable_reason="no run is active, so there is no approval ledger",
            ),)
        store = getattr(self._session, "approvals", None)
        if store is None:
            return (PendingApprovalView(
                available=False,
                unavailable_reason="this composition carries no approval store",
            ),)
        rows: list[PendingApprovalView] = []
        for key, decision in sorted(store.all_decisions().items()):
            tool_id, _, action = str(key).partition("|")
            rows.append(PendingApprovalView(
                tool_id=tool_id, action=action or str(key), decision=str(decision),
            ))
        return tuple(rows)

    def native_approval_records(self):
        """Owner-thread query of exact Core records; never the local approval ledger."""
        session = self._session
        if session is None:
            return ()
        query = getattr(session.core, "list_approvals", None)
        if getattr(session, "native_host_config", None) is None or not callable(query):
            raise SessionRefused("CORE_APPROVAL_UNAVAILABLE")
        return query()

    @property
    def has_native_live_jobs(self):
        # Input threads may inspect owned memory, never query Core.
        return bool(self._session is not None and getattr(self._session,'has_native_live_jobs',False))

    def native_job_tick(self):
        session=self._session
        return bool(session is not None and session.poll_native_jobs())

    def native_raw_public(self,artifact_id):
        from ..runtime.native_mcp import McpRawStorage
        if McpRawStorage.is_private_identifier(artifact_id):return False
        if not artifact_id.startswith('native:') or ':metadata:' not in artifact_id:return True
        invocation_id=artifact_id[len('native:'):].rsplit(':metadata:',1)[0]
        adapters=getattr(getattr(self._session,'broker',None),'adapters',None) or {}
        for adapter in adapters.values():
            bridge=getattr(adapter,'lifecycle',None)
            result=getattr(bridge,'completions',{}).get(invocation_id)
            if result is not None and result.state=='KNOWN':return True
        return False

    def native_decide_approval(self, *, request_id: str, decision: str):
        """Owner-thread host decision. Execution remains a separate loop operation."""
        session = self._session
        decide = getattr(session.core, "host_decide_approval", None) if session else None
        if session is None or getattr(session, "native_host_config", None) is None or not callable(decide):
            raise SessionRefused("CORE_APPROVAL_UNAVAILABLE")
        if decision not in {"allow", "deny"}:
            raise SessionRefused("APPROVAL_DECISION_INVALID")
        return decide(request_id, decision=decision)

    def native_output_review(self, artifact_id: str):
        """Ask Core to create a human review of an already registered output."""
        session = self._session
        if session is None or not hasattr(session.core, "request_human_review"):
            raise SessionRefused("CORE_REVIEW_UNAVAILABLE")
        import hashlib
        return session.core.request_human_review(idempotency_key="output-review:" + hashlib.sha256(artifact_id.encode()).hexdigest(),
            criterion_id="HUMAN-REVIEW", artifact_ids=(artifact_id,))

    def native_output_reviews(self):
        session = self._session
        if session is None or not hasattr(session.core, "list_human_reviews"):
            return ()
        return session.core.list_human_reviews()

    def native_review_sample(self):
        """Read one bounded authority/review/acceptance batch on the existing Owner.

        The review's digest is never an input to the independent identity. Failure
        to read acceptance does not erase a valid review or a recorded decision.
        """
        import hashlib
        import json
        from datetime import datetime, timezone
        session = self._session
        sample = dict(identity={key: None for key in ("taskId", "runId", "workspaceId",
            "authorityRevision", "engineGeneration", "holder", "ownerEpoch", "authorityDigest")},
            authority=None, reviews=[], acceptance=None, verified=False, reasonCodes=[],
            reviewListAvailable=False,
            acceptanceReasonCode=None, authoritySourceRef=None, reviewSourceRef=None,
            acceptanceSourceRef=None, observedAt=datetime.now(timezone.utc).isoformat())
        if session is None:
            sample["reasonCodes"] = ["CORE_REVIEW_UNAVAILABLE"]
            return sample
        session._require_owner_thread()
        core = session.core
        selected_workspace = session.workspace
        selected_host = session.native_host_config

        def digest(authority):
            return hashlib.sha256(json.dumps(authority, sort_keys=True,
                separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()

        def binding():
            if (self._session is not session or session.core is not core or session.workspace != selected_workspace
                    or session.native_host_config != selected_host):
                raise SessionRefused("REVIEW_IDENTITY_CHANGED")
            host = json.loads(session.native_host_config.read_text(encoding="utf-8"))
            if host.get("task_id") != core.task_id or core._run_id != session.run_id:
                raise SessionRefused("REVIEW_IDENTITY_CHANGED")
            return dict(taskId=core.task_id, runId=session.run_id, workspaceId=host.get("workspace_id"),
                authorityRevision=core.authority_revision, engineGeneration=core.engine_generation,
                holder=core.holder, ownerEpoch=core.owner_epoch, authorityDigest=None)

        try:
            start = binding()
            owner_before = core.verify_owner()
            before = core.budget_view()
            authority = before.get("authority")
            if not isinstance(authority, dict) or not isinstance(authority.get("execution_metadata"), dict):
                raise SessionRefused("REVIEW_AUTHORITY_UNAVAILABLE")
            for key, wire in (("taskId", "task_id"), ("authorityRevision", "authority_revision"),
                              ("engineGeneration", "engine_generation")):
                if type(before.get(wire)) is not type(start[key]) or before.get(wire) != start[key]:
                    raise SessionRefused("REVIEW_IDENTITY_CHANGED")
                if type(authority.get(wire)) is not type(start[key]) or authority.get(wire) != start[key]:
                    raise SessionRefused("REVIEW_IDENTITY_CHANGED")
            spec = authority.get("spec")
            if (not isinstance(spec, dict) or spec.get("task_id") != start["taskId"]
                    or not isinstance(spec.get("repo_root"), str)
                    or Path(spec["repo_root"]).expanduser().resolve() != session.workspace):
                raise SessionRefused("REVIEW_WORKSPACE_BINDING_MISMATCH")
            if owner_before.valid is not True or type(owner_before.epoch) is not int or owner_before.epoch != start["ownerEpoch"]:
                raise SessionRefused("REVIEW_OWNER_UNVERIFIED")
            start["authorityDigest"] = digest(authority)
            sample.update(identity=start, authority=authority,
                authorityBefore=dict(owner=owner_before.model_dump(mode="json") if hasattr(owner_before, "model_dump")
                    else dict(valid=owner_before.valid, epoch=owner_before.epoch), budget=before))
            sample["reviews"] = [r.model_dump(mode="json") for r in core.list_human_reviews()]
            sample["reviewListAvailable"] = True
            try:
                acceptance = core.acceptance_status()
                sample["acceptance"] = acceptance.model_dump(mode="json")
            except Exception as exc:
                sample["acceptanceReasonCode"] = getattr(exc, "code", "CORE_ACCEPTANCE_UNAVAILABLE")
            after = core.budget_view()
            owner_after = core.verify_owner()
            ended = binding()
            ended["authorityDigest"] = digest(after.get("authority"))
            sample["authorityAfter"] = dict(owner=owner_after.model_dump(mode="json") if hasattr(owner_after, "model_dump")
                else dict(valid=owner_after.valid, epoch=owner_after.epoch), budget=after)
            if (ended != start or after.get("authority") != authority
                    or any(type(after.get(wire)) is not type(start[key]) or after.get(wire) != start[key]
                        for key, wire in (("taskId", "task_id"), ("authorityRevision", "authority_revision"),
                                          ("engineGeneration", "engine_generation")))
                    or owner_after.valid is not True or type(owner_after.epoch) is not int
                    or owner_after.epoch != start["ownerEpoch"]):
                raise SessionRefused("REVIEW_IDENTITY_CHANGED")
            sample["verified"] = True
        except Exception as exc:
            sample["reasonCodes"] = [str(exc) if isinstance(exc, SessionRefused)
                else getattr(exc, "code", "REVIEW_SOURCE_UNAVAILABLE")]
        return sample

    def native_capture_review(self, request_id, review_id):
        """Capture one original literal and its entire registered text bundle on Owner.

        This produces read-only evidence. Actual rendering and human decisions are
        deliberately unavailable; no cached file card is an input to this path.
        """
        import hashlib
        import json
        from datetime import datetime, timezone
        from uuid import uuid4
        from .contracts import (_ra03_BINDING, _ra03_bound, _ra03_valid_identity,
            _ra03_valid_artifact, _ra03_authority_criterion, _ra03_time)
        from ..runtime.native_workbench import NativeWorkbenchDispatcher
        from ..runtime.native_paths import NativeFileCapture, NativeReadFileAdapter
        result = dict(state="REFUSED", reasonCode=None, files=[], documents=[],
            fileBindingStatus="UNAVAILABLE", registeredBodiesStatus="UNAVAILABLE",
            canAcceptModelResponse=False, canAcceptFileVersion=False,
            documentBatchId="review-document-" + uuid4().hex, reviewId=review_id)
        sample = None
        def refuse(code):
            raise SessionRefused(code)
        def canonical(value):
            return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
        try:
            session = self._session
            if session is None: refuse("RECOVERY_REQUIRED")
            session._require_owner_thread()
            host = json.loads(session.native_host_config.read_text(encoding="utf-8"))
            if "read" not in host.get("capabilities", []): refuse("READ_SCOPE")
            # Also require a currently readable authority, including private denies.
            policy = session._current_native_path_policy()
            sample = self.native_review_sample()
            identity = sample.get("identity", {})
            if sample.get("verified") is not True or not _ra03_valid_identity(identity): refuse("REVIEW_SOURCE_UNAVAILABLE")
            matches = [r for r in sample["reviews"] if r.get("review_id") == review_id]
            if len(matches) != 1: refuse("REVIEW_TARGET_INVALID")
            review = matches[0]
            if not _ra03_bound(review, identity): refuse("REVIEW_BINDING_MISMATCH")
            expiry = _ra03_time(review.get("expires_at"))
            if expiry is None or expiry <= datetime.now(timezone.utc): refuse("REVIEW_EXPIRED")
            if review.get("state") not in {"PENDING", "USER_CONFIRMED", "REJECTED"}: refuse("REVIEW_CURRENT_TARGET_UNAVAILABLE")
            current = [r for r in sample["reviews"] if r.get("criterion_id") == review["criterion_id"]
                and r.get("state") in {"PENDING", "USER_CONFIRMED", "REJECTED"} and _ra03_bound(r, identity)]
            if len(current) != 1: refuse("REVIEW_BINDING_AMBIGUOUS")
            criterion = _ra03_authority_criterion(sample["authority"], identity, review["criterion_id"])
            if not criterion: refuse("REVIEW_CRITERION_UNAVAILABLE")
            selectors = criterion["evidence_paths"]
            if selectors and (len(selectors) != 1 or type(selectors[0]) is not str
                or Path(selectors[0]).is_absolute() or any(c in selectors[0] for c in "*?[]\\:\0")
                or selectors[0] in {".", ".."} or ".." in Path(selectors[0]).parts
                or Path(selectors[0]).as_posix() != selectors[0]): refuse("SINGLE_LITERAL_REQUIRED")
            artifacts = review.get("artifacts", [])
            ids = review.get("artifact_ids")
            if (not isinstance(ids, list) or not ids or len(ids) > 16 or len(set(ids)) != len(ids)
                or ids != [a.get("artifact_id") for a in artifacts]
                or not all(_ra03_valid_artifact(a, identity) and a["capture_complete"] for a in artifacts)
                or not any(a["source_kind"] == "model" for a in artifacts)): refuse("REVIEW_ARTIFACT_BINDING_UNAVAILABLE")
            documents, files, captures, registered_bytes = [], [], [], {}
            for artifact in artifacts:
                if artifact["source_kind"] not in {"model", "readtext"}: refuse("REGISTERED_BODY_KIND_UNSUPPORTED")
                raw = session.artifacts.read_registered_bytes(artifact["artifact_id"],
                    expected_sha256=artifact["sha256"], expected_size_bytes=artifact["size_bytes"],
                    expected_stream=artifact["stream"], max_bytes=65536)
                registered_bytes[artifact["artifact_id"]] = raw
                documents.append(dict(kind="REGISTERED_ARTIFACT", artifactId=artifact["artifact_id"],
                    sourceRef="review-body-" + uuid4().hex, sha256=artifact["sha256"], sizeBytes=len(raw),
                    complete=True, content=raw.decode("utf-8")))
            if selectors:
                path = selectors[0]
                selected = policy.check(path)
                if selected.relative_to(policy.workspace_root).as_posix() != path: refuse("SINGLE_LITERAL_REQUIRED")
                dispatcher = NativeWorkbenchDispatcher(session)
                # A new capture never replays a persisted read checkpoint.
                if dispatcher._path(request_id).exists(): refuse("NEW_CAPTURE_REQUIRED")
                state = dispatcher.run(request_id, "read", {"path": path}, private_capture=True)
                if state.get("state") != "READABLE" or state.get("reason"): refuse(state.get("reason") or "FILE_CAPTURE_UNAVAILABLE")
                row, = state["rows"]
                adapter = session.broker.adapters["read_file"]
                capture = getattr(adapter, "last_capture", None)
                metadata = getattr(adapter, "last_file_identity", None)
                source = row.get("core_settlement", {})
                if (not isinstance(adapter, NativeReadFileAdapter) or not isinstance(capture, NativeFileCapture)
                    or capture.attempt_id != row["invocation_id"] or capture.path != path or not capture.capture_complete
                    or not isinstance(metadata, dict) or metadata["size"] != len(capture.data)
                    or source.get("invocation_id") != capture.attempt_id or source.get("core_invocation_id") != capture.attempt_id
                    or source.get("effect_class") != "PURE_READ" or source.get("core_action") != "read_file"
                    or source.get("core_settlement_state") != "SETTLED" or source.get("usage_outcome_certainty") != "known"
                    or not source.get("observation_known") or source.get("observation_outcome") != "SUCCEEDED"
                    or not source.get("usage_reservation_id")): refuse("FILE_CAPTURE_SOURCE_UNAVAILABLE")
                raw = capture.data
                if len(raw) > 65536: refuse("REVIEW_TEXT_LIMIT")
                if any(value < 32 and value not in {9, 10, 13} or value == 127 for value in raw): refuse("REVIEW_BINARY")
                text = raw.decode("utf-8", errors="strict")
                file = dict(path=path, exists=True, sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw),
                    file_id=[metadata["device"], metadata["fileId"]], mtime_ns=metadata["mtimeNs"])
                manifest = dict(binding={snake: identity[camel] for camel, snake in _ra03_BINDING.items()},
                    files={path: file}, selectors={path: dict(selector=path, rule="core-matches-v1", complete=True,
                        exists=True, directories=[], members=[path])})
                expected = canonical(manifest)
                if expected != review.get("workspace_snapshot_digest"): refuse("REVIEW_WORKSPACE_DIGEST_MISMATCH")
                # Bind the complete persisted bytes to this same trusted capture,
                # not two digest strings. Model prose is a different object.
                linked_artifacts = []
                for artifact in artifacts:
                    if artifact["source_kind"] == "readtext":
                        if registered_bytes[artifact["artifact_id"]] != raw:
                            refuse("REGISTERED_FILE_VERSION_UNLINKED")
                        linked_artifacts.append(dict(artifactId=artifact["artifact_id"],
                            registrationInvocationId=artifact["source_invocation_id"],
                            registrationReservationId=artifact["reservation_id"],
                            captureInvocationId=capture.attempt_id, method="COMPLETE_BYTES_AND_CORE_LITERAL_MANIFEST"))
                delivery = dispatcher.delivery_view()
                delivery_sources = [ref for change in delivery["changes"] if change["relativePath"] == path
                    and change["settlement"] == "SETTLED_KNOWN" and change["afterSha256"] == file["sha256"]
                    for ref in change["sourceRefs"]]
                document = dict(kind="WORKSPACE_FILE", path=path, sourceRef="review-body-" + uuid4().hex,
                    sha256=file["sha256"], sizeBytes=len(raw), complete=True, content=text)
                documents.append(document)
                files.append(dict(path=path, sha256=file["sha256"], sizeBytes=len(raw),
                    fileIdentity=dict(metadata, mtimeNsDecimal=str(metadata["mtimeNs"])), captureSource=row, deliverySources=delivery_sources,
                    documentSourceRef=document["sourceRef"], registeredArtifactLinks=linked_artifacts))
                captures.append(dict(manifest=manifest, manifestCanonicalJson=json.dumps(manifest,
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False), expectedWorkspaceDigest=expected, invocationId=capture.attempt_id))
            # Core re-reads original bundle/workspace; sampling is not skipped for latency.
            ended = self.native_review_sample()
            sample = ended
            current_reviews = [r for r in ended.get("reviews", []) if r.get("review_id") == review_id]
            if (ended.get("verified") is not True or ended.get("identity") != identity
                or current_reviews != [review] or _ra03_time(review["expires_at"]) <= datetime.now(timezone.utc)):
                refuse("REVIEW_CHANGED_DURING_CAPTURE")
            result.update(state="VERIFIED", fileBindingStatus="VERIFIED" if selectors else "NOT_DECLARED",
                registeredBodiesStatus="VERIFIED", identity=identity, review=review, criterion=criterion,
                declaredWorkspaceSelectors=selectors, files=files, documents=documents, captures=captures,
                expectedWorkspaceDigest=captures[0]["expectedWorkspaceDigest"] if captures else None)
            from .contracts import MAX_FRAME_BYTES
            if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_FRAME_BYTES - 65536:
                result.update(state="REFUSED", files=[], documents=[], captures=[],
                    fileBindingStatus="UNAVAILABLE", registeredBodiesStatus="UNAVAILABLE",
                    expectedWorkspaceDigest=None, reasonCode="REVIEW_CAPTURE_FRAME_LIMIT")
        except Exception as exc:
            if isinstance(exc, UnicodeError): code = "REVIEW_TEXT_ENCODING_INVALID"
            elif isinstance(exc, SessionRefused): code = str(exc)
            elif type(exc) is ValueError and str(exc).startswith("REGISTERED_ARTIFACT_"): code = str(exc)
            else: code = getattr(exc, "code", "REVIEW_CAPTURE_UNAVAILABLE")
            result.update(reasonCode=code)
        return result, sample

    def native_decide_review(self, *, request_id, presentation, display_binding, on_submit=None, on_capture=None):
        """Owner-only accept after actual display and a new authorized full capture.

        Host membership and immutable source verification precede this call. No
        boolean attestation or old ref-only route can skip this current gate.
        """
        import hashlib
        from copy import deepcopy
        from .contracts import RequestError, validate_review_display, validate_review_recapture
        session = self._session
        if session is None or not hasattr(session.core, "host_decide_human_review"):
            raise SessionRefused("CORE_REVIEW_UNAVAILABLE")
        session._require_owner_thread()
        try:
            validate_review_display(presentation, display_binding)
            capture_id = "review-decide-capture-" + hashlib.sha256(request_id.encode("utf-8")).hexdigest()
            current, _sample = self.native_capture_review(capture_id, presentation["reviewId"])
            if on_capture is not None:
                # Provenance sinks get detached values and cannot change the
                # capture being checked or convert a refusal into permission.
                on_capture(deepcopy(current), deepcopy(_sample))
            validate_review_recapture(presentation, current)
            # Capture has sampled first/last authority and Core review. A replaced
            # session must still never receive the old click after that sampling.
            if self._session is not session:
                raise SessionRefused("REVIEW_SESSION_MISMATCH")
        except RequestError as exc:
            raise SessionRefused(exc.code) from None
        if on_submit is not None:
            on_submit()
        return session.core.host_decide_human_review(idempotency_key=request_id,
            review_id=presentation["reviewId"], decision="accept")

    def native_decide_output(self, *, request_id: str, review_id: str, decision: str):
        if decision == "accept":
            raise SessionRefused("REVIEW_DISPLAY_BINDING_REQUIRED")
        session = self._session
        if session is None or not hasattr(session.core, "host_decide_human_review"):
            raise SessionRefused("CORE_REVIEW_UNAVAILABLE")
        return session.core.host_decide_human_review(idempotency_key=request_id, review_id=review_id, decision=decision)

    def native_acceptance(self):
        session = self._session
        if session is None or not hasattr(session.core, "acceptance_status"):
            raise SessionRefused("CORE_REVIEW_UNAVAILABLE")
        return session.core.acceptance_status()

    def native_verify(self, request_id, *, completed_only=False, expected_repair_check=None, frozen_user_check=None):
        from ..runtime.native_verification import NativeVerificationDispatcher
        session = self._session
        if session is None or getattr(session, "native_host_config", None) is None:
            raise SessionRefused("NATIVE_VERIFICATION_UNAVAILABLE")
        session._require_owner_thread()
        dispatcher = NativeVerificationDispatcher(session)
        if expected_repair_check is not None or frozen_user_check is not None:
            return dispatcher.run(request_id, completed_only=completed_only,
                                  expected_repair_check=expected_repair_check, frozen_user_check=frozen_user_check)
        return dispatcher.run(request_id, completed_only=True) if completed_only else dispatcher.run(request_id)

    def native_workbench(self,request_id,kind,payload):
        from ..runtime.native_workbench import NativeWorkbenchDispatcher
        if self._session is None:raise SessionRefused("NO_SESSION")
        return NativeWorkbenchDispatcher(self._session).run(request_id,kind,payload)

    def native_repair_continuation(self, evidence_id, *, verification_request_id=None):
        return bool(self._session and self._session.native_repair_continuation(
            evidence_id, verification_request_id=verification_request_id))

    def native_mcp_operation(self,request_id,payload):
        """One finite Host MCP operation, dispatched through the ordinary Broker path.

        The payload is exactly what the public contract carried: four identity fields and,
        for `respond`/`cancel`, one Core-issued ref. No URL, header, body, argv or
        environment is accepted here -- the Host derives all of it from the reviewed
        contract and the Core claim, so a caller cannot steer the wire.
        """
        from ..runtime.native_mcp import NativeMcpOperationDispatcher
        if self._session is None:raise SessionRefused("NO_SESSION")
        state=NativeMcpOperationDispatcher(self._session).run(request_id,payload)
        return NativeMcpOperationDispatcher.view(state)

    def native_mcp_in_flight(self):
        """True while any MCP producer of this session has an exchange on the wire.

        Query only, owner-independent read of the producer's own marker: no Core call, no
        authority, and it cannot start or finish anything. Used by the Host to decide whether a
        deferred operation may be performed now.
        """
        for producer in self.native_mcp_producers():
            if getattr(producer,'_wire_exchange',None) is not None:return True
        return False

    def native_mcp_producers(self):
        """The MCP producers this session's extension family owns, if any.

        Query only: it exposes the producers so a consumer can read the Core-issued refs a
        legitimate `respond`/`cancel` must name. It grants nothing -- every operation still
        travels the Broker and Core, and the producer's own methods are owner-thread only.
        """
        session=self._session
        if session is None:return ()
        family=getattr(session,'extension_tools',None)
        producers=getattr(family,'native_mcp_producers',None)
        return tuple(producers.values()) if producers else ()

    def native_inspector_query(self,request_id,kind):
        session=self._session
        if session is None:raise SessionRefused("NO_SESSION")
        session._require_owner_thread()
        if kind=="files":
            from ..runtime.native_workbench import NativeWorkbenchDispatcher
            dispatcher=NativeWorkbenchDispatcher(session)
            return dispatcher.catalogue_view(dispatcher.run(request_id,"catalogue",{}))
        journal=session.edit_journal
        if journal is None:raise SessionRefused("EDIT_JOURNAL_UNAVAILABLE")
        if kind=="changes":return journal.change_view()
        if kind=="rollbackPreview":return journal.rollback_preview()
        raise SessionRefused("UNKNOWN_INSPECTOR_QUERY")

    def diff(self) -> tuple[DiffEntryView, ...]:
        """**Query.** Changed paths and their ownership class. Never a verdict.

        Ownership is the three-way split ADR-0008 fixes: a change the operator made before the
        run (`pre_existing`) is not the same fact as one this run produced, and neither is
        an `overlap_conflicts`. Collapsing them would credit the agent with work it did not do.
        """
        journal = self._edit_journal()
        if journal is None:
            return (DiffEntryView(path="", ownership_class="unavailable", available=False),)
        rows: list[DiffEntryView] = []
        for path in sorted(str(p) for p in journal.applied_paths()):
            rows.append(DiffEntryView(path=path, ownership_class="runtime_changes"))
        for path in sorted(str(p) for p in journal.unknown_paths()):
            rows.append(DiffEntryView(path=path, ownership_class="overlap_conflicts"))
        return tuple(rows)

    def _review_journal(self):
        """D4b -- the composition's LIVE journal, with the mirror file as the fallback.

        The native desktop composition writes `native-edit-journal.json` (a hash-enveloped
        native format) and keeps the journal object on the session; reading that file with the
        mirror `EditJournal` would fail. The mirror is only for non-native compositions.
        """
        session = self._session
        live = getattr(session, "edit_journal", None) if session is not None else None
        if live is not None:
            return live
        return self._edit_journal()

    def review_source_state(self, paths=None) -> dict:
        """D4b -- settled per-path versions plus conflict/missing facts, scoped to `paths`."""
        journal = self._review_journal()
        if journal is None:
            raise SessionRefused("EDIT_JOURNAL_UNAVAILABLE")
        if callable(getattr(journal, "review_state", None)):
            return journal.review_state(paths)
        if self._session is None:
            raise SessionRefused("EDIT_JOURNAL_UNAVAILABLE")
        from ..runtime.diff_overlay import build_overlay

        overlay = build_overlay(Path(self._session.workspace), journal, include_content=False)
        selected = None if paths is None else set(paths)
        rows = [entry for entry in overlay.entries if selected is None or entry.path in selected]
        return dict(versions={entry.path: entry.current_sha for entry in rows},
                    conflictPaths=sorted(entry.path for entry in rows
                                         if entry.disposition == "conflict"),
                    missingPaths=sorted(entry.path for entry in rows
                                        if entry.disposition == "missing"))

    def review_change_projection(self, paths=None) -> dict:
        """D4b -- bounded before/after/current projection from the settled journal."""
        journal = self._review_journal()
        if journal is None:
            raise SessionRefused("EDIT_JOURNAL_UNAVAILABLE")
        if callable(getattr(journal, "review_change_projection", None)):
            return journal.review_change_projection(paths)
        if self._session is None:
            raise SessionRefused("EDIT_JOURNAL_UNAVAILABLE")
        from ..runtime.diff_overlay import review_change_projection

        return review_change_projection(Path(self._session.workspace), journal, paths=paths)

    def decide_approval(self, *, tool_id: str, action: str, decision: str) -> str:
        """**Authorization -- NOT an effect.** Record a human decision for one exact action.

        R21/O1: this changes authorization *state only*. Whatever the decision permits still has
        to go through its own effect path afterwards; making this method execute anything would
        be the "authorization equals effect" defect ADR-0025/0058 exist to prevent.
        """
        if self._session is None:
            raise SessionRefused("no run is active, so no approval can be recorded")
        if getattr(self._session, "native_host_config", None) is not None and decision != "deny":
            raise SessionRefused("APPROVAL_UNAVAILABLE: native approval requires Core admission")
        store = getattr(self._session, "approvals", None)
        if store is None:
            raise SessionRefused("this composition carries no approval store")
        store.record(str(tool_id), str(action), str(decision))
        self._history.append(f"recorded approval {decision} for {tool_id}.{action}")
        return str(decision)

    def rollback_plan(self) -> RollbackPlanView:
        """**Authorization half.** What a rollback *would* touch. Changes nothing.

        `unknown_paths` is not a detail: a path whose effect cannot be shown to have landed
        is reported as unknown, never folded into the reversible set.
        """
        journal = self._edit_journal()
        if journal is None:
            return RollbackPlanView(
                available=False,
                unavailable_reason="no edit journal in this composition, so no plan exists",
            )
        return RollbackPlanView(
            applied_paths=tuple(sorted(str(p) for p in journal.applied_paths())),
            unknown_paths=tuple(sorted(str(p) for p in journal.unknown_paths())),
        )

    def rollback_apply(self) -> RollbackApplyResult:
        """**Effect.** Actually revert the journal. This one changes the world.

        It is a separate method from `rollback_plan` on purpose (R21/O1): the operator
        authorizes a plan, and then something distinct executes it. When the outcome cannot be
        established the result says `unknown` -- it never reports a clean revert it cannot
        evidence.
        """
        if self._session is not None and getattr(self._session,"native_host_config",None) is not None:
            raise SessionRefused("NATIVE_ROLLBACK_REQUIRES_CORE_APPROVAL")
        journal = self._edit_journal()
        if journal is None:
            return RollbackApplyResult(
                outcome="unknown",
                detail="no edit journal in this composition, so nothing was reverted",
            )
        report = journal.rollback()
        fully = bool(getattr(report, "fully_reverted", False))
        outcome = "reverted" if fully else "partial"
        detail = "" if fully else "at least one path could not be shown to revert cleanly"
        self._history.append(f"rollback {outcome}")
        return RollbackApplyResult(outcome=outcome, detail=detail)

    def _edit_journal(self):
        """The journal this composition carries, or None. Never invents one. (R21/W1)"""
        cached = getattr(self, "_edit_journal_obj", None)
        if cached is not None:
            return cached
        path = self._edit_journal_path
        if path is None or self._session is None:
            return None
        from ..runtime.edit_journal import EditJournal

        # `EditJournal.load` is an instance method; constructing the journal is enough because
        # every reader (`build_overlay`) reloads it from this path.
        journal = EditJournal(path)
        journal.load()
        self._edit_journal_obj = journal
        return journal


def _diagnostics_destination(workspace: Path | None) -> Path:
    """Where `Export diagnostics` writes when the caller names no destination.

    **HF1 (§7).** Ordered by wishfulness, and it never returns a path it has not shown to be
    writable — a diagnostics export that fails is worse than useless, because it turns "tell me
    what went wrong" into a second thing that went wrong. Falls back to the user's temp directory,
    which is available wherever the Desktop can run.
    """
    import tempfile

    name = "zonghe-diagnostics.json"
    candidates: list[Path] = []
    if workspace is not None:
        candidates.append(Path(workspace) / name)
    candidates.append(Path(tempfile.gettempdir()) / name)
    for candidate in candidates:
        try:
            parent = candidate.parent
            if not parent.is_dir():
                continue
            probe = parent / ".zonghe-diagnostics-probe"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
            return candidate
        except OSError:
            continue
    # Every candidate refused. Return the temp path anyway so `write_support_bundle` raises its
    # own clear OSError about the destination rather than this function inventing one.
    return Path(tempfile.gettempdir()) / name


def _discover_meta_root(workspace: Path | None) -> Path:
    """Where the task spec lives for a UAT workspace.

    Two conventional layouts are accepted, and both are things a person would reasonably
    create:

        <uat>/meta/spec.json  +  <uat>/workspace/     <- the UAT runbook's layout
        <workspace>/meta/spec.json                    <- the self-contained layout

    The sibling layout is checked FIRST because it is the one the runbook documents, and
    guessing wrong produces `spec_ref not found` — a failure that tells the operator nothing
    about where the spec was expected to be. Falling back to `<workspace>/meta` keeps the
    self-contained layout working, and the chosen root is used as the peer's `--meta-root`,
    which is what Core resolves a relative `spec_ref` against.
    """
    if workspace is None:
        return Path.cwd() / "meta"
    sibling = workspace.parent / "meta"
    if (sibling / "spec.json").is_file():
        return sibling
    inside = workspace / "meta"
    if (inside / "spec.json").is_file():
        return inside
    # Neither exists yet: return the sibling, which is where the runbook's setup writes it.
    return sibling


def _discover_profile(workspace: Path | None) -> Path | None:
    """The conventional operator profile for a UAT workspace, or None.

    The runbook creates `operator-profile.json` as a **sibling of the workspace folder**, so
    both that location and one inside the workspace are accepted. Discovery is deliberately
    narrow and silent: if neither exists the session is built with no profile, which Core
    answers with PROMPT for every capability — a typed refusal, not a crash — and the Desktop
    then shows the actionable message that explains it.
    """
    if workspace is None:
        return None
    for candidate in (
        workspace / "operator-profile.json",
        workspace.parent / "operator-profile.json",
    ):
        if candidate.is_file():
            return candidate
    return None


def default_core_root() -> Path:
    """Resolve the Core root via env override, monorepo sibling, or installed package."""
    override = os.environ.get("VEYRA_CORE_ROOT") or os.environ.get("ZONGHE_CORE_ROOT")
    if override:
        return Path(override)
    sibling = Path(__file__).resolve().parents[4] / "core"
    if (sibling / "src" / "veritas" / "zr_abi_v05.py").is_file():
        return sibling
    spec = importlib.util.find_spec("veritas")
    if spec is not None and spec.origin:
        pkg_parent = Path(spec.origin).resolve().parents[1]
        if pkg_parent.name == "src" and (pkg_parent / "veritas" / "zr_abi_v05.py").is_file():
            return pkg_parent.parent
        if (pkg_parent / "veritas" / "zr_abi_v05.py").is_file():
            return pkg_parent
    return sibling


def default_runtime_root() -> Path:
    pkg_parent = Path(__file__).resolve().parents[2]
    if pkg_parent.name == "src" and (pkg_parent.parent / "pyproject.toml").is_file():
        return pkg_parent.parent
    return pkg_parent


def _unavailable_skill_facts(reason: str) -> dict:
    """The facts for a skills query that could not be answered. Names WHY, never just empty."""
    return {
        "available": False,
        "reason": str(reason),
        "count": 0,
        "names": [],
        "summaries": [],
        "refused": [],
        "scanned_roots": [],
    }
