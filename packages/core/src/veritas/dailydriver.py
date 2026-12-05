"""Veritas Daily-Driver surface (E phase vertical slice).

The product question: can a user point Veritas at a real repo, start a task,
watch it work, pause, close the process, come back, resume, verify, and finish
or roll back -- WITHOUT ever opening SQLite, JSON, the journal, or a checkpoint
by hand?

This module is a thin PRODUCT layer over existing machinery:

    run      -> AgentRunner + LongTaskController (same loop, same verifier)
    status   -> persisted long-task state + last result (read-only)
    pause    -> a pause REQUEST file honored at the next safe boundary
    resume   -> LongTaskController.restore (Recovery: journal -> reconcile ->
                checkpoint) + a fresh run segment in THIS process
    diff     -> three-way ownership classification + journal hashes
    verify   -> an explicit Verifier re-run; it NEVER maps to DONE
    rollback -> EditJournal.rollback; conflicts are refused loudly
    history  -> per-task terminal summaries

Hard product rules enforced here:

- NO new authority. This layer cannot mint a DONE, cannot grant permissions,
  cannot extend budgets. There is no such method -- and a structural test
  asserts that.
- Persistence stays OUTSIDE the repo (``.<repo>.veritas/`` sibling directory by
  default). A real repo stays clean.
- Users see plain language ("Working", "Paused", "Verification failed"); raw
  evidence stays traceable in the store and journal.
"""

from __future__ import annotations

import json
import tempfile
import time
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import brand, environment
from . import experience as experience_layer
from .admission import AdmissionLog
from .contracts import VERIFICATION_POLICY_VERSION, DelegationFact, Observation, TaskResult, TaskSpec, VerificationConclusion
from .events import EventKind, build_event
from .experience import TaskExperience
from .experience_pipeline import EvalVerdict, HumanApproval, LessonCandidate, approve, pin_version
from .longtask import LongTaskController
from .persistence import write_json_atomic
from .prerequisites import require_git_executable, system_prompt_text
from .questions import Answer, Question, QuestionBook, QuestionState
from .recovery import EditJournal

# Re-exported for the surfaces: reading Core's supersession marker is one function, and the
# desktop may not reach past this application layer to get it (T1AuthoritySourceGuardTests).
from .runner import (
    AUTHORITY_PRINCIPALS,
    DEFAULT_PROVIDER_PROTOCOL,
    EXTENSION_REGISTRY_FILENAME,
    EXTENSION_SECURITY_EVENTS_FILENAME,
    LOCAL_OPERATOR,
    AgentRunner,
    AuthorityChainMissing,
    AuthorityVersionCollision,
    InvalidPrincipal,
    StaleAuthorityBase,
    UnknownProposal,
    _now_iso,
    _spec_digest,
    acceptance_logical_key,
    append_authority_event,
    delegation_fact_from_record,
    derive_effective_authority,
    # Restored 2026-10-08: `ruff --fix` removed this as an unused import, but it is a
    # RE-EXPORT, not an import. `facade.py:59` does `from ..dailydriver import ...
    # result_carries_supersession_trace`, and `test_p5f_recovery_history.py` pins that
    # by asserting the call appears in both `daily` and `facade` source. Removing it
    # broke the desktop (ImportError) and the P6-G baseline collector, which is how it
    # was caught. The module docstring above says the re-export is deliberate; a
    # mechanical fixer cannot see that, so `dailydriver.py` now carries a per-file
    # F401 exemption in ruff.toml alongside cli.py and provider_v2.py.
    result_carries_supersession_trace,
)
from .spec_lint import spec_lint
from .state import Phase, RunState
from .store import StateStore
from .subagent import DelegationBudget, DelegationLedger, DelegationLedgerError
from .tools import ToolRuntime, tool_limits
from .verifier import RuleVerifier
from .workspace import classify_three_way, git_preexisting_paths, snapshot_files

QUESTIONS_SCHEMA = "veritas.questions/v1"
# ADR-0023: the Core refuses a resume/steer while a question is open. Deliberately NOT
# `QUESTION_CLOSED`: the question is open, and reporting it as closed would make the
# projection surface (UI / status()) render an open question as a closed one. What is
# refused is THIS request, not the question.
ANSWER_REQUIRED_CODE = "ANSWER_REQUIRED"
# A run can only be CONTINUED from the states that mean "waiting for something".
# Answering a DONE or BLOCKED task admits the input and closes nothing to run.
CONTINUABLE_STATUSES = ("WAITING_FOR_INPUT", "PAUSED")

# Plain-language task states. Users never need to see Phase enums.
HUMAN_STATES = {
    "CREATED": "Created",
    "RUNNING": "Working",
    "WAITING_FOR_INPUT": "Waiting for input",
    "VERIFYING": "Verifying",
    "DONE": "Completed",
    "BLOCKED": "Blocked",
    "STOPPED": "Stopped",
    "PAUSED": "Paused",
}


class SpecLintError(ValueError):
    """G0: the task's completion semantics are ambiguous or unmapped."""


class UnknownTaskError(FileNotFoundError):
    """There is no task to act on -- either none exists yet, or this id never did.

    It is a ``FileNotFoundError`` so every caller that already catches that keeps
    working. It exists because the surfaces must not infer this condition from
    exception TEXT: the OS error it replaced printed an absolute state-store path
    to the user, and a command line cannot translate that into an exit code without
    reading a filename it has no business parsing.
    """


class TaskHasOpenQuestion(RuntimeError):
    """ADR-0023: resume/steer are refused while a question is open.

    ``code`` is ``ANSWER_REQUIRED`` rather than ``QUESTION_CLOSED`` on purpose: the
    question is OPEN, and reporting it as closed would make every projection surface
    render an open question as a finished one. What is refused is this request.
    """

    code = ANSWER_REQUIRED_CODE

    def __init__(self, task_id: str, what: str, questions: list) -> None:
        self.task_id = task_id
        self.what = what
        self.question_ids = [question.question_id for question in questions]
        super().__init__(
            f"task {task_id} is waiting for an answer to {len(questions)} question(s) "
            f"({', '.join(self.question_ids)}); {what} cannot stand in for an answer -- "
            "answer through the answer path"
        )


def _parse_iso(value) -> float | None:
    """Epoch seconds for a recorded timestamp, or None if it is not one."""
    if not value:
        return None
    try:
        from datetime import datetime

        return datetime.fromisoformat(str(value)).timestamp()
    except ValueError:
        return None


def human_state(status: str) -> str:
    return HUMAN_STATES.get(status, status)


@dataclass
class OwnershipDiff:
    """What belongs to whom on disk right now."""

    user_changes: list[str]
    veritas_changes: list[str]
    conflicts: list[str]          # changed by the user AFTER Veritas's last write
    reverted: list[str]           # Veritas edits that are no longer on disk

    def to_json(self) -> dict:
        return {
            "user_changes": self.user_changes,
            "veritas_changes": self.veritas_changes,
            "conflicts": self.conflicts,
            "reverted": self.reverted,
        }


class VeritasApp:
    """One app instance per process. All state lives on disk, so dying and
    constructing a new instance over the same repo is a safe resume."""

    def __init__(
        self,
        repo_root: Path,
        *,
        meta_root: Path | None = None,
        provider_factory: Callable[[], object] | None = None,
        clock: Callable[[], float] | None = None,
        allow_commands: bool = False,
        allow_writes: bool = True,
        provider_protocol: str = DEFAULT_PROVIDER_PROTOCOL,
        progress: Callable[[str, dict], None] | None = None,
        runtime_wrapper: Callable[[object], object] | None = None,
        # G3 increment 2 wiring (ADR-0055): a mid-flight cancellation probe handed to
        # every ToolRuntime this app builds. The DEFAULT here is the honest one: read
        # the task's cancel-request file WITHOUT consuming it -- consumption stays the
        # exclusive job of the boundary stop-policy, so the file's lifecycle has one
        # owner. Callers may pass their own probe; None keeps the frozen path.
        cancel_predicate: Callable[[], bool] | None = None,
        fixture_scope: object | None = None,
    ):
        if fixture_scope is not None:
            from .owner_migration import DisposableFixtureScope
            if type(fixture_scope) is not DisposableFixtureScope:
                raise TypeError("Explicit disposable fixture scope required")
        self._fixture_scope = fixture_scope
        # GENERIC runtime-composition seam -- a TRUSTED composition point, not a
        # sandbox. A caller may wrap the ToolRuntime it is handed; Veritas
        # understands nothing about what the wrapper does.
        #
        # Authority stays owned by ToolRuntime: `authorize(name, args)` answers
        # "does ToolRuntime expose an AUTHORITY refusal for this invocation?"
        # without side effects, and `call()` consults it. (Its `None` means "no
        # authority refusal exposed", NOT "this will succeed".) An AUTHORITY-PRESERVING wrapper consults or delegates through that
        # contract -- e.g. refuse-by-refusal rather than substituting its own
        # result. Veritas cannot structurally prevent arbitrary Python wrapper
        # code from failing to delegate, so this is a trust boundary, not an
        # enforcement one.
        #
        # A failing wrapper propagates -- it never silently falls back to the
        # unwrapped runtime.
        self.runtime_wrapper = runtime_wrapper
        self.repo = Path(repo_root).resolve()
        # H2: the naming rule for a project's meta root lives in one place. This class used
        # to spell f".{repo.name}.veritas" itself and two other modules spelled it again, so
        # "where does a project keep its state" had three answers. The rule is unchanged --
        # including the part E1 keeps and U6 closes: the name follows the checkout directory.
        self.meta_root = Path(meta_root) if meta_root is not None else environment.meta_root_for(self.repo)
        self.meta_root.mkdir(parents=True, exist_ok=True)
        self._explicit_factory = provider_factory is not None
        self.provider_factory = provider_factory or self._default_provider_factory
        # v0.1.1: the provider profile + model this app is bound to. Persisted
        # per task so a fresh-process resume rebuilds the SAME provider instead
        # of silently falling back to auto.
        self.provider_spec: dict = {"profile": "auto", "model": None}
        self._explicit_cancel_predicate = cancel_predicate
        # Phase A (ADR-0024): the wire contract this app's runs decode under.
        # Persisted per task so a fresh-process resume cannot switch stacks
        # mid-task; ADR-0024 §5 allows exactly one consumption path per run.
        self.provider_protocol = provider_protocol
        self.clock = clock or time.monotonic
        self.allow_commands = allow_commands
        # allow_writes is an EXISTING ToolRuntime permission that the product
        # layer simply never surfaced. It is plumbed here unchanged so a surface
        # that offers the choice (the desktop shell) can preserve it without
        # inventing a second permission model: ToolRuntime still owns the
        # refusal, this layer only carries the user's decision to it.
        self.allow_writes = allow_writes
        self.progress = progress
        # PB-1: project-level memory, persistent ACROSS tasks. Lives outside the
        # repo, one store per project; task isolation stays in the scope string.
        #
        # SQLite connections are thread-affine: a connection created on the UI
        # thread must never be used by the run worker (and vice versa). The TUI
        # reads status on the UI thread while run_task executes on a worker, so
        # each thread gets its OWN memory pair. Found by dogfooding -- the shared
        # handles raised "SQLite objects created in a thread can only be used in
        # that same thread" and killed the run before it started.
        import threading

        self._memory_local = threading.local()
        self._memory_handles: list = []
        # M6A: MemoryGraph backends created for this app lifecycle. EMPTY unless
        # VERITAS_MEMORY_GRAPH is ON -- with the flag off no backend object is
        # ever constructed, so no graph is opened, created or read.
        self._memory_graph_backends: list = []
        # a failed close is RECORDED, not silently swallowed: lifecycle evidence
        # must be able to tell "closed cleanly" from "close raised"
        self.memory_close_errors: list[str] = []
        # W2: a failed EXPERIENCE recording is RECORDED too, by the same
        # fail-soft-but-visible rule. A recording failure never changes the
        # task's terminal outcome; it is reported by status().
        self.experience_record_errors: list[str] = []
        # ADR-0023: one question book per task, rebuilt from its task directory on
        # first use in this process. The durable record is the file, not this cache.
        self._question_books: dict[str, QuestionBook] = {}
        # The admitted request TEXT, keyed by (session, client_message_id). The
        # admission layer deliberately never stores content -- only its hash -- but a
        # restart has to replay each recorded decision to reproduce its receipt, and
        # replaying needs the text. The Core persists what the user said, which it
        # already does in task.json (the request) and the steer request file.
        self._admission_contents: dict[str, dict[str, str]] = {}
        self._hot_memory = None
        self._episodic_memory = None

    def close(self) -> None:
        # M6A: release the MemoryGraph backends through this EXISTING teardown --
        # no new lifecycle framework. Each backend closes only the graph instance
        # owned by the calling thread.
        for backend in list(self._memory_graph_backends):
            try:
                backend.close()
            except Exception as exc:  # noqa: BLE001 -- teardown must never raise
                self.memory_close_errors.append(f"memory_graph close: {type(exc).__name__}: {exc}")
        self._memory_graph_backends.clear()
        # close every store we created, whichever thread created it
        for store in list(self._memory_handles):
            try:
                store.close()
            except Exception as exc:  # noqa: BLE001 -- teardown must never raise
                self.memory_close_errors.append(f"close: {type(exc).__name__}: {exc}")
        self._memory_handles.clear()
        self._memory_local = __import__("threading").local()
        self._hot_memory = None
        self._episodic_memory = None

    @property
    def project_scope(self) -> str:
        return f"project:{self.repo.name}"

    def close_thread_memories(self) -> None:
        """Release THIS thread's memory stores.

        SQLite handles are thread-affine: a connection can only be closed by the
        thread that opened it, and a worker thread that exits without releasing
        its stores leaves the files locked until the process ends. The run worker
        calls this in a finally.
        """
        local = self._memory_local
        for name in ("hot", "episodic"):
            store = getattr(local, name, None)
            if store is None:
                continue
            try:
                store.close()
            except Exception as exc:  # noqa: BLE001 -- release is best-effort
                self.memory_close_errors.append(f"close_thread: {type(exc).__name__}: {exc}")
            if store in self._memory_handles:
                self._memory_handles.remove(store)
            setattr(local, name, None)
        # M6A: same reasoning for the MemoryGraph backend -- it is thread-local,
        # so this releases exactly THIS thread's graph instance and no other.
        for backend in self._memory_graph_backends:
            try:
                backend.close()
            except Exception as exc:  # noqa: BLE001 -- release is best-effort
                self.memory_close_errors.append(f"close_thread mg: {type(exc).__name__}: {exc}")

    def _memories(self):
        from .memory import EpisodicMemory, HotProjectMemory

        local = self._memory_local
        if getattr(local, "hot", None) is None:
            memory_dir = self.meta_root / "project-memory"
            local.hot = HotProjectMemory(memory_dir / "l1.sqlite3")
            local.episodic = EpisodicMemory(memory_dir / "l2.sqlite3")
            # remembered only so close() can release them from any thread
            self._memory_handles.extend([local.hot, local.episodic])
            self._hot_memory = local.hot
            self._episodic_memory = local.episodic
        return local.hot, local.episodic

    # ------------------------------------------------------------------ paths

    def _task_dir(self, task_id: str) -> Path:
        path = self.meta_root / task_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _task_ids(self) -> list[str]:
        # task directories are named task-*; project-memory (PB-1) is not a task
        return sorted((p.name for p in self.meta_root.iterdir() if p.is_dir() and p.name.startswith("task-")), reverse=True)

    def _latest_task_id(self) -> str:
        ids = self._task_ids()
        if not ids:
            raise UnknownTaskError(
                f"this workspace has no {brand.DISPLAY_ASCII} tasks yet; start one with the run verb"
            )
        return ids[0]

    def _resolve(self, task_id: str | None) -> str:
        """The task a request refers to, or a refusal that names no paths.

        Deliberately separate from ``_task_dir``, which CREATES: a read or a command
        aimed at an id that never existed must not materialise a task directory.
        """
        resolved = task_id or self._latest_task_id()
        if not (self.meta_root / resolved).is_dir():
            raise UnknownTaskError(
                f"no {brand.DISPLAY_ASCII} task {resolved!r} in this workspace; list them with the history verb"
            )
        return resolved

    def _new_task_id(self) -> str:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        task_id = f"task-{stamp}"
        counter = 2
        while (self.meta_root / task_id).exists():
            task_id = f"task-{stamp}-{counter}"
            counter += 1
        return task_id

    # ------------------------------------------------------------- machinery

    @staticmethod
    def _build_provider(provider_spec: dict) -> object:
        """THE canonical provider reconstruction.

        Both the initial run and a fresh-process resume go through this one
        function, so the two paths cannot drift. A custom OpenAI-compatible
        provider is reached through ``base_url`` + ``api_key_env``; only the env
        var NAME travels in the spec, never a key value.
        """
        from .provider import build_provider

        return build_provider(provider_spec, system_prompt=VeritasApp._system_prompt())

    @staticmethod
    def _provider_from_spec_static(provider_spec: dict):
        return VeritasApp._build_provider(provider_spec)

    @staticmethod
    def _system_prompt() -> str:
        """The canonical V0.2 system prompt, resolved as a PACKAGED resource.

        P1-2: the launch working directory must not be able to change it, and a
        missing resource must fail explicitly rather than silently fall back to a
        37-character stub. ``veritas.prerequisites`` owns the one source of truth.
        """
        return system_prompt_text()

    @classmethod
    def for_provider(
        cls,
        repo_root: Path,
        *,
        provider_profile: str = "auto",
        model: str | None = None,
        base_url: str | None = None,
        api_key_env: str | None = None,
        meta_root: Path | None = None,
        allow_commands: bool = False,
        allow_writes: bool = True,
        progress: Callable[[str, dict], None] | None = None,
        clock: Callable[[], float] | None = None,
        runtime_wrapper: Callable[[object], object] | None = None,
    ) -> "VeritasApp":
        """Build an app bound to one provider profile and model.

        The caller names a profile and a model and nothing else; provider
        construction stays inside this module. ``base_url`` and ``api_key_env``
        let a user-registered OpenAI-compatible provider resolve without the
        caller ever importing provider internals -- and only the env var NAME is
        accepted, never a key value.
        """
        spec = {"profile": provider_profile or "auto", "model": model}
        if base_url:
            spec["base_url"] = base_url
        if api_key_env:
            spec["api_key_env"] = api_key_env
        app = cls(
            repo_root,
            meta_root=meta_root,
            provider_factory=lambda: cls._provider_from_spec_static(spec),
            clock=clock,
            allow_commands=allow_commands,
            allow_writes=allow_writes,
            progress=progress,
            runtime_wrapper=runtime_wrapper,
        )
        app.provider_spec = dict(spec)
        return app

    @classmethod
    def _default_provider_factory(cls):
        from .provider import build_provider

        return build_provider({"profile": "auto"}, system_prompt=cls._system_prompt())

    def _memory_graph_backend(self, task_id: str):
        """M6A: the OPTIONAL MemoryGraph backend for one controller.

        Returns ``None`` -- and constructs nothing at all -- unless
        ``VERITAS_MEMORY_GRAPH`` is ON. Even when it is ON the graph is NOT
        opened here: the backend is lazy and opens (read-only, and only if the
        store already exists) on the first recall.

        One backend per app/facade lifecycle, scopes exactly
        ``task:<task_id>``, ``project:<repo.name>``, ``global`` in that order.
        No public plugin framework is introduced.
        """
        from .memory_graph_adapter import (  # noqa: PLC0415 -- OFF path stays minimal
            RETRIEVAL_LIMIT_PER_SCOPE,
            MemoryGraphBackend,
            feature_enabled,
            graph_path_for,
        )

        if not feature_enabled():
            return None
        backend = MemoryGraphBackend(
            graph_path=graph_path_for(self.repo, self.meta_root),
            scopes=[f"task:{task_id}", self.project_scope, "global"],
            limit=RETRIEVAL_LIMIT_PER_SCOPE,
            enabled=True,
        )
        # X1: when the X1 gate is ON, MemoryGraph evidence reaches Z3 ONLY
        # through the real RetrievalPolicy -- the routing backend replaces the
        # M6A-rendered lines wholesale, so no direct-injection path remains.
        # With the gate OFF nothing here changes and M6A stays byte-identical.
        from .retrieval_policy_adapter import (  # noqa: PLC0415 -- OFF path stays minimal
            RetrievalPolicyRoutingBackend,
            x1_enabled,
        )

        if x1_enabled():
            backend = RetrievalPolicyRoutingBackend(backend)
        self._memory_graph_backends.append(backend)
        return backend

    def _controller(self, task_id: str) -> LongTaskController:
        meta = self._task_dir(task_id)
        hot_memory, episodic_memory = self._memories()
        return LongTaskController(
            meta,
            task_id=task_id,
            project_scope=self.project_scope,
            hot_memory=hot_memory,
            episodic_memory=episodic_memory,
            memory_graph_backend=self._memory_graph_backend(task_id),
            clock=self.clock,
        )

    def _pause_policy(self, event, controller):
        request = controller.meta_dir / "pause-request"
        if request.exists():
            return "pause requested"
        return None
    def _cancel_predicate_for(self, task_id: str):
        """G3 increment 2: the mid-flight probe for this task's COMMAND children.

        Default: a pure READ of the task's cancel-request file -- never an unlink.
        Consumption stays the exclusive job of the boundary stop-policy, so the
        file has exactly one lifecycle owner. An explicit cancel_predicate given
        to the app replaces this default wholesale (a caller that owns the
        channel decides the semantics); None keeps the frozen path.
        """
        if self._explicit_cancel_predicate is not None:
            predicate = self._explicit_cancel_predicate
            return lambda: bool(predicate())
        meta = self.meta_root / task_id
        request = meta / "cancel-request"

        def _probe() -> bool:
            try:
                return request.exists()
            except OSError:
                return False

        return _probe
    def _stop_policy(self, event, controller):
        """G3 (ADR-0055): consume-once cancellation request (terminal, not resumable).

        Consumed exactly once like the steer request: a cancel that lands just
        after the last boundary must not linger in the task directory after the
        task it asked to stop is already terminal -- the file's existence after
        a STOPPED record would be a second, contradicting claim about the task.
        """
        request = controller.meta_dir / "cancel-request"
        if not request.exists():
            return None
        try:
            reason = request.read_text(encoding="utf-8").strip()
        except OSError:
            reason = ""
        try:
            request.unlink()
        except OSError:
            pass
        return reason or "cancel requested"

    def _steer_policy(self, event, controller) -> str | None:
        """Consume a pending steering request EXACTLY ONCE.

        Called by the runner at a safe boundary. The file is removed before the
        text is returned, so a request can never be applied twice -- not across
        turns, and not across a process boundary.
        """
        request = controller.meta_dir / "steer-request"
        if not request.exists():
            return None
        try:
            text = request.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        try:
            request.unlink()
        except OSError:
            pass
        return text or None

    def _runner(self, task_id: str, provider, spec: TaskSpec, controller: LongTaskController) -> AgentRunner:
        meta = self._task_dir(task_id)
        task_meta = self._task_meta(task_id)
        baseline = task_meta["start_snapshot"]
        # permission continuity: the permission profile recorded at run_task time
        # is the authority for every later segment of this task
        allow_commands = task_meta.get("allow_commands", self.allow_commands)
        # same permission continuity for the write permission: the profile
        # recorded at run_task time is the authority for every later segment
        allow_writes = task_meta.get("allow_writes", self.allow_writes)
        # P1-1: NO blanket except here any more. A missing `git` executable raises
        # GitExecutableMissing and must reach the surface as an explicit failure;
        # the old `except Exception -> set()` silently replaced the user's
        # pre-existing-path set with an empty one, weakening ownership. The
        # "not a git repository" case is unaffected: git runs, fails, and
        # git_preexisting_paths itself returns the correct empty set.
        preexisting = git_preexisting_paths(self.repo)
        cancel_predicate = self._cancel_predicate_for(task_id)
        runtime = ToolRuntime(
            self.repo,
            allow_commands=allow_commands,
            allow_writes=allow_writes,
            cancel_predicate=cancel_predicate,
            **tool_limits(spec.budget),
        )
        if self.runtime_wrapper is not None:
            # deliberately NOT wrapped in try/except: a failing wrapper must fail
            # the run rather than silently degrade to an unlabelled no-wrapper run
            runtime = self.runtime_wrapper(runtime)
        return AgentRunner(
            provider=provider,
            fixture_scope=self._fixture_scope,
            runtime=runtime,
            store=StateStore(meta / "state.sqlite3"),
            recovery=EditJournal(meta / "journal.json"),
            checkpoint_path=meta / "checkpoint.json",
            baseline_snapshot=baseline,
            preexisting_paths=preexisting,
            long_task=controller,
            # ADR-0040: every product segment gets an authority source, so the guard is
            # never carried by a test-only injection.
            authority_reader=self._authority_digest,
            stop_policy=self._stop_policy,
            provider_cancel_check=cancel_predicate,
            provider_request_deadline_s=spec.budget.max_elapsed_s,
            pause_policy=self._pause_policy,
            steer_policy=self._steer_policy,
            on_event=self.progress,
            # Phase A: the task's own recorded protocol wins over this process's
            # setting, so a resumed segment decodes the same way the task began.
            # A task.json predating this field reports the default; the app's
            # constructor value is the fallback only for a first run.
            provider_protocol=task_meta.get("provider_protocol") or self.provider_protocol,
        )

    def _task_meta(self, task_id: str) -> dict:
        path = self._task_dir(task_id) / "task.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def _authority_events(self, task_id: str) -> list[dict]:
        """The task's proposal and acceptance records, read from its own event log.

        A missing database means the task never ran, so it has recorded no acceptances --
        that is an empty chain rather than an unreadable one. A present database on the v1
        schema carries no typed events at all, which the store reports the same way.
        """
        path = self._task_dir(task_id) / "state.sqlite3"
        if not path.exists():
            return []
        store = StateStore(path, read_only=True)
        try:
            return store.authority_events(task_id)
        finally:
            store.close()

    def refused_actions(self, task_id: str | None = None) -> list[str]:
        """What this run asked for and was refused, in the sentences the CLI also prints.

        PG-2b, contract §4b. The rows are the durable ``AUTHORIZATION_DECIDED`` records the
        run already appended, handed to ``application.refused_actions`` -- the one producer of
        that wording -- so the desktop and the CLI cannot disagree about a refusal. Nothing
        here decides: no policy is consulted, no freshness or validity is interpreted, and
        the result never reaches ``DONE`` (INV-2, INV-7, INV-8). Run selection is
        ``_latest_run_id``'s, the rule every other read already uses, rather than a second
        notion of which run is current.

        This mirrors ``_authority_events`` for the same reason: a task that never ran and a
        task whose log predates typed events both recorded no refusal, and each is an empty
        answer rather than an error. It is not merely named "read" -- measured on this tree, a
        write-capable open of a v1 store migrates it in place (schema 1 -> 2, file bytes
        changed), which would make drawing a panel rewrite the history it displays.
        """
        from . import application

        task_id = self._resolve(task_id)
        path = self._task_dir(task_id) / "state.sqlite3"
        if not path.exists():
            return []
        store = StateStore(path, read_only=True)
        try:
            try:
                run_id = self._latest_run_id(store)
            except FileNotFoundError:
                return []
            return application.refused_actions(application.read_typed_envelopes(store, run_id))
        finally:
            store.close()

    def _effective_authority(self, task_id: str):
        """derive(base spec, this task's acceptance events) -- recomputed every time.

        There is no cached or stored "current authority" behind this (ruling R2). Every
        caller -- the runner's comparison, the CLI's status, the next run's spec -- derives
        from the same two sources, so there is only ever one answer to give.
        """
        base = TaskSpec.model_validate(self._task_meta(task_id)["spec"])
        return derive_effective_authority(base, self._authority_events(task_id))

    def _authority_digest(self, task_id: str) -> str | None:
        """The digest of the authority this task answers to right now.

        P4-A left this reading the persisted base spec alone, and named this function as
        the seam where the derived authority would take its place. That substitution is
        what the runner's comparison is now comparing against: the base spec plus every
        valid acceptance event, never a copy of the base spec.

        A missing task.json reports None: there is no durable authority to compare
        against here. A present-but-unreadable one raises instead, because a corrupt
        authority is not evidence that the authority is unchanged.
        """
        path = self._task_dir(task_id) / "task.json"
        if not path.exists():
            return None
        return _spec_digest(self._effective_authority(task_id).spec)

    #: The one sentence that names "this demand was opened before reasons were recorded". A
    #: surface that invented its own wording would be asserting something the Core never said.
    REASON_UNRECORDED = "该核验义务在本版本之前开启，原因未被记录"

    #: The three consequences a reader must be able to tell apart (§8.4, §8.5). They live here
    #: because the distinction is a statement about authority, not a styling choice: the CLI and
    #: the desktop render these values, so neither can paraphrase a 候选判据 into something as
    #: harmless as a 核验义务, or read an ordinary pause as a superseded one.
    PROPOSAL_EFFECT = "这会改变完成条件"
    OBLIGATION_EFFECT = "这只是额外核验"
    SUPERSEDED_EFFECT = "完成条件已更新，需要按新判据继续。"

    #: The consequence of a capped obligation candidate, stated once here so no surface has to
    #: word it (P5-A, on residual R-P45-3). The sentence says what a refusal is NOT: not run,
    #: and not counted toward completion.
    OBLIGATION_REFUSAL_EFFECT = "有核验候选因达到义务上限被拒绝：它们没有执行，也不计入完成。"

    def authority_view(self, task_id: str | None = None) -> dict:
        """What counts as done now, what is owed against it, and why -- from one producer.

        P4-F's parity clause is satisfied by this being the only place these answers are
        assembled: the CLI and the desktop render the returned values and compute nothing. The
        判据 come from ``derive``, the 核验义务 from the durable activation ledger, and the
        supersession from the reason the runner itself wrote. Nothing is stored here -- a
        cached authority view would be the second mutable store ruling R2 forbids.
        """
        from .runner import SPEC_SUPERSEDED

        task_id = self._resolve(task_id)
        current = self._effective_authority(task_id)
        digest = _spec_digest(current.spec)
        rows: list[dict] = []
        proposals: list[dict] = []
        refusals: list[str] = []
        events_path = self._task_dir(task_id) / "state.sqlite3"
        if events_path.exists():
            store = StateStore(events_path, read_only=True)
            try:
                rows = store.obligation_activations(task_id, digest)
                events = store.authority_events(task_id)
                refusals = self._obligation_refusals(store, task_id)
            finally:
                store.close()
            # A proposal stops being a decision to make the moment its own acceptance
            # lands. The open set is derived from the two durable kinds here rather than
            # stored as a third "pending" state, because a pending list a crash could
            # disagree with is a second authority store (INV-10).
            granted = {
                row["payload"].get("proposal_id")
                for row in events
                if row["kind"] == EventKind.CRITERION_ACCEPTED.value
            }
            proposals = [
                {
                    "proposal_id": row["payload"]["proposal_id"],
                    "description": row["payload"]["description"],
                    "reason": row["payload"].get("reason") or self.REASON_UNRECORDED,
                }
                for row in events
                if row["kind"] == EventKind.CRITERION_PROPOSED.value
                and row["payload"].get("proposal_id") not in granted
            ]
        state = self._controller(task_id).load_state_for_status()
        last = self._last_result(task_id)
        # Both traces are written by the same Core line (`_pause_as_superseded`), and which
        # one exists depends on the run shape: a long task carries the pause token, a run
        # with no long-task record carries only the digest-bearing receipt. Reading either
        # is a derivation, not a third place that decides what supersession means.
        superseded = bool(state is not None and state.pause_reason == SPEC_SUPERSEDED) or (
            result_carries_supersession_trace(last)
        )
        return {
            "task_id": task_id,
            "revision": current.revision,
            "authority_digest": digest,
            "criteria": [
                {"criterion_id": c.criterion_id, "description": c.description}
                for c in current.spec.success_conditions
            ],
            "obligations": [
                {
                    "criterion_id": row.get("criterion_id", ""),
                    "shape": row.get("shape", ""),
                    "target": row.get("target", ""),
                    "tool": row.get("tool", ""),
                    "reason": row.get("reason") or self.REASON_UNRECORDED,
                    "raised_by": row.get("raised_by") or self.REASON_UNRECORDED,
                }
                for row in rows
            ],
            "proposals": proposals,
            # Non-authoritative by construction, and it has to stay that way: these are the
            # verification candidates the obligation policy refused, read back from the run
            # record exactly as the runner wrote them. They are not obligations, they are not
            # evidence, and they are not counted by the cap -- a surface that turned one into
            # "what is still owed" would be making the policy's decision its own.
            "obligation_refusals": refusals,
            "superseded": superseded,
            # The consequence sentences travel as values, so a surface cannot paraphrase one
            # into the other, and an absent reason stays absent rather than being filled in.
            "proposal_effect": self.PROPOSAL_EFFECT,
            "obligation_effect": self.OBLIGATION_EFFECT,
            "obligation_refusal_effect": self.OBLIGATION_REFUSAL_EFFECT,
            "superseded_reason": self.SUPERSEDED_EFFECT if superseded else None,
        }

    def _obligation_refusals(self, store: StateStore, task_id: str) -> list[str]:
        """The capped obligation candidates of this task's latest run, read back verbatim.

        One producer, one reader: the runner writes the note into ``RunState.known_risks`` at
        the moment it drops a candidate, and this returns those notes without re-deciding
        anything about them. Run selection is ``_latest_run_id``'s, the same rule the read-only
        re-verification uses, rather than a third notion of which run is current.
        """
        from .runner import OBLIGATION_CAP_REFUSED

        try:
            run_id = self._latest_run_id(store)
        except FileNotFoundError:
            return []
        return [
            note
            for note in store.load_state(run_id).known_risks
            if note.startswith(OBLIGATION_CAP_REFUSED)
        ]

    def accept_criterion_proposal(
        self,
        proposal_id: str,
        *,
        expected_revision: int,
        task_id: str | None = None,
        accepted_by: str = LOCAL_OPERATOR,
    ) -> dict:
        """The one Core action that turns a 候选判据 into an authoritative criterion.

        This is the door ADR-0040 §7 says must exist and must be the only one: the CLI and
        the desktop call it, and nothing that is not this function appends a
        ``CRITERION_ACCEPTED`` event. It fails hard -- every refusal below raises before
        anything is written, and a write failure propagates -- because an acceptance that
        was not persisted did not happen, and a caller that carried on would be finishing
        work under a name nobody granted.

        ``expected_revision`` is the authority revision the human was shown when they
        decided. It is a caller-supplied number on purpose: an acceptance made against a
        chain that moved since the proposal was read is refused rather than silently
        re-based, which is what makes the supersession visible to the person deciding.
        """
        # NOT self._resolve: accepting into a task that has no event log is an
        # authority refusal with a reason of its own (AuthorityChainMissing), and a
        # P5-C surface fix may not replace it with a shallower "no such task".
        task_id = task_id or self._latest_task_id()
        base_path = self._task_dir(task_id) / "state.sqlite3"
        if not base_path.exists():
            raise AuthorityChainMissing(
                f"{task_id} has no event log, so {proposal_id} was never proposed by anything durable"
            )
        store = StateStore(base_path)
        try:
            events = store.authority_events(task_id)
            base = TaskSpec.model_validate(self._task_meta(task_id)["spec"])
            current = derive_effective_authority(base, events)
            granted = next(
                (
                    row
                    for row in events
                    if row["kind"] == EventKind.CRITERION_ACCEPTED.value
                    and row["payload"].get("proposal_id") == proposal_id
                ),
                None,
            )
            if granted is not None:
                # One logical acceptance, one authority effect (§4.3). A caller that retried
                # after a crash is told the truth -- this is already granted, at this id --
                # rather than watching the Core mint a second name for the same decision and
                # collide with the row it already has. Nothing is written on this path.
                return {
                    "task_id": task_id,
                    "proposal_id": proposal_id,
                    "criterion_id": granted["payload"]["criterion_id"],
                    "event_id": granted["event_id"],
                    "replayed": True,
                    "revision": current.revision,
                    "success_conditions": [criterion.criterion_id for criterion in current.spec.success_conditions],
                }
            if current.revision != expected_revision:
                raise StaleAuthorityBase(
                    f"{task_id}'s authority is at revision {current.revision}, but this acceptance was "
                    f"decided against revision {expected_revision}; re-read the criteria and decide again"
                )
            if accepted_by not in AUTHORITY_PRINCIPALS:
                raise InvalidPrincipal(
                    f"{accepted_by!r} is not a principal v1 recognises; an authority record may name a "
                    "role, not a machine-local identity nobody else can check"
                )
            proposal_row = next(
                (row for row in events if row["kind"] == EventKind.CRITERION_PROPOSED.value and row["payload"].get("proposal_id") == proposal_id),
                None,
            )
            if proposal_row is None:
                raise UnknownProposal(
                    f"{proposal_id} was never recorded for {task_id}; nothing is being accepted"
                )
            if not proposal_row["correlation_id"] or not proposal_row["run_id"]:
                raise AuthorityChainMissing(
                    f"proposal {proposal_id} carries no correlation chain, so an acceptance of it could "
                    "not be traced to the decision that raised it"
                )
            criterion_id = f"accepted-{current.revision + 1}"
            if criterion_id in {criterion.criterion_id for criterion in current.spec.success_conditions}:
                raise AuthorityVersionCollision(
                    f"the name this acceptance would mint, {criterion_id!r}, is already an authoritative "
                    f"criterion of {task_id}; refusing to write a link that cannot be derived"
                )
            receipt = append_authority_event(
                store,
                kind=EventKind.CRITERION_ACCEPTED,
                payload={
                    "proposal_id": proposal_id,
                    "proposal_digest": proposal_row["payload"]["proposal_digest"],
                    "criterion_id": criterion_id,
                    "accepted_by": accepted_by,
                    "base_authority_revision": current.revision,
                    "resulting_authority_revision": current.revision + 1,
                    "spec_version": current.spec.spec_version,
                    "policy_version": VERIFICATION_POLICY_VERSION,
                    "logical_key": acceptance_logical_key(task_id, proposal_id),
                },
                logical_key=acceptance_logical_key(task_id, proposal_id),
                correlation_id=proposal_row["correlation_id"],
                occurred_at=_now_iso(),
                run_id=proposal_row["run_id"],
                task_id=task_id,
            )
            after = derive_effective_authority(base, store.authority_events(task_id))
        finally:
            store.close()
        return {
            "task_id": task_id,
            "proposal_id": proposal_id,
            "criterion_id": criterion_id,
            "event_id": receipt["event_id"],
            "replayed": receipt["replayed"],
            "revision": after.revision,
            "success_conditions": [criterion.criterion_id for criterion in after.spec.success_conditions],
        }

    def _write_task_meta(self, task_id: str, payload: dict) -> None:
        path = self._task_dir(task_id) / "task.json"
        handle, temp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        with open(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(payload, ensure_ascii=False, indent=1))
        Path(temp).replace(path)

    def _save_last_result(self, task_id: str, result: TaskResult) -> None:
        path = self._task_dir(task_id) / "last-result.json"
        handle, temp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        with open(handle, "w", encoding="utf-8") as out:
            out.write(result.model_dump_json(indent=1))
        Path(temp).replace(path)

    # ------------------------------------------------- experience (W2 wiring)

    def _record_experience(self, task_id: str, result: TaskResult) -> None:
        """W2: persist one task's :class:`TaskExperience` in its task directory.

        HP5 substrate: every field is read from the result the runner already
        produced (``result.metrics`` / ``result.changed_files`` /
        ``result.terminal_status``) or from the task metadata already on disk.
        Nothing is inferred from prose and no field is invented.

        Fail-soft but NOT silent: a recording failure never changes the task's
        terminal outcome, and it is appended to ``experience_record_errors`` so
        ``status()`` can report it -- the same precedent as
        ``memory_close_errors``. Persistence is atomic (``write_json_atomic``),
        so a reader never sees a half-written record.

        This is the RECORDING SUBSTRATE only. It generates no lesson
        candidates, evaluates nothing, promotes nothing and injects nothing --
        the P3 loop is a separate, design-frozen phase.
        """
        meta = self._task_dir(task_id)
        try:
            meta_info = self._task_meta(task_id)
            spec = meta_info.get("spec") or {}
            provider_spec = meta_info.get("provider") or {}
            reliability = result.metrics.get("protocol_reliability") or {}
            metrics = dict(result.metrics)
            # the three keys the runner records OUTSIDE `metrics`: without them
            # the mapper would have to guess a task id or a changed-file set
            metrics["task_id"] = task_id
            metrics["task_dir"] = str(meta)
            metrics["terminal_outcome"] = result.terminal_status
            metrics["changed_files"] = list(result.changed_files)
            experience = TaskExperience.from_telemetry(
                metrics,
                # mechanical classifications already on disk: the spec's
                # execution profile, and the provider spec persisted at run time
                task_class=str(spec.get("execution_profile") or "adhoc"),
                provider=str(provider_spec.get("profile") or "auto"),
                model=str(provider_spec.get("model") or "auto"),
                # H0 lifetime protocol-error counter, verbatim
                protocol_errors=int(reliability.get("total_protocol_errors") or 0),
            )
            write_json_atomic(meta / "experience.json", experience.model_dump(mode="json"))
        except Exception as exc:  # noqa: BLE001 -- recording must never fail the run
            self.experience_record_errors.append(
                f"experience record {task_id}: {type(exc).__name__}: {exc}"
            )

    # --------------------------------------------------- enablement (WP-29)
    #
    # WP-25 built the pipeline that ends at an APPROVED, PINNED lesson and
    # deliberately applies nothing. This section is the wiring that lets an
    # OPERATOR make one such version live, and it is the only place in the
    # product that can. Two hard boundaries, straight from the source's §6.7:
    #
    #   * NO AUTOMATIC AUTHORITY. `enable_experience_version` takes an operator
    #     `HumanApproval` as a required keyword argument with no default, and it
    #     routes it through WP-25's own `approve()` -- which refuses an agent
    #     identity, a rejected approval, and an eval that was not SUPPORTED --
    #     before anything is pinned or enabled. There is no overload, no
    #     convenience wrapper and no default that reaches the state change
    #     without it: a candidate that merely looks confident enables nothing.
    #   * ONE-CLICK ROLLBACK. The exit takes no approval at all. It restores the
    #     exact record that was live before, field for field.
    #
    # Enabling still changes no prompt, threshold, budget, permission or the
    # Verifier (HP8): it decides which *validated lesson version* is current and
    # records who decided it, when, and at which content hash.

    def experience_enablement(self, task_id: str | None = None) -> dict:
        """Read-only: this task's enablement registry, empty before any change."""
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        path = meta / experience_layer.ENABLEMENT_RECORD_FILENAME
        if not path.exists():
            return {
                "task_id": task_id,
                "schema_version": experience_layer.ENABLEMENT_SCHEMA,
                "current": None,
                "history": [],
            }
        try:
            registry = experience_layer.ExperienceEnablement.model_validate(
                json.loads(path.read_text(encoding="utf-8"))
            )
        except (OSError, ValueError) as exc:
            # a read must never be silent about a record it cannot parse
            return {"task_id": task_id, "unreadable": f"{type(exc).__name__}: {exc}"}
        current = registry.current
        return {
            "task_id": task_id,
            "schema_version": registry.schema_version,
            "current": current.model_dump(mode="json") if current else None,
            "history": [entry.model_dump(mode="json") for entry in registry.history],
        }

    def _load_enablement(self, task_id: str) -> experience_layer.ExperienceEnablement:
        path = self._task_dir(task_id) / experience_layer.ENABLEMENT_RECORD_FILENAME
        if not path.exists():
            return experience_layer.ExperienceEnablement()
        return experience_layer.ExperienceEnablement.model_validate(
            json.loads(path.read_text(encoding="utf-8"))
        )

    def _anchor_enablement_event(
        self,
        task_id: str,
        *,
        action: str,
        version: str | None,
        content_digest: str | None,
        occurred_at: str,
    ) -> dict:
        """Anchor one enablement change into the EXISTING typed event surface.

        ``EXPERIENCE_RECORDED`` is the experience-review layer's own kind, and
        it is the kind the frozen 21-kind vocabulary provides for a record of
        this shape -- ADR-0029 decision 4 says such a record rides the existing
        event face instead of inventing a private one. The payload carries a
        reference; who / when / which-hash live in the record it points at,
        because the frozen payload schema has no field for them and
        ``extra="forbid"`` refuses one. Nothing here adds a kind.

        The ``event_id`` is a fresh uuid, matching the convention the runner
        already uses for its typed events: it identifies a row in the stream,
        not the change. The change's identity is the record, whose content is
        deterministic (``experience_ref`` names it exactly).
        """
        meta = self._task_dir(task_id)
        store = StateStore(meta / "state.sqlite3")
        digest = content_digest or ""
        try:
            # The anchor is the latest run's chain: an enablement is a decision
            # ABOUT the evidence a run produced, and a task with no run has no
            # chain to anchor it to.
            run_id = self._latest_run_id(store)
            envelope = build_event(
                EventKind.EXPERIENCE_RECORDED,
                event_id=f"evt-{uuid.uuid4().hex}",
                correlation_id=f"corr-{run_id}",
                occurred_at=occurred_at,
                payload={
                    "experience_ref": (
                        f"{experience_layer.ENABLEMENT_RECORD_FILENAME}#{action}:{version}:{digest[:16]}"
                    ),
                    "safety_facts_observed": [],
                },
                run_id=run_id,
                task_id=task_id,
            )
            sequence = store.append_event(envelope)
            return {
                "event_id": envelope.event_id,
                "kind": envelope.kind.value,
                "sequence": sequence,
                "experience_ref": envelope.payload["experience_ref"],
            }
        finally:
            store.close()

    def enable_experience_version(
        self,
        *,
        candidate: LessonCandidate,
        eval_verdict: EvalVerdict,
        approval: HumanApproval,
        version: str,
        occurred_at: str,
        task_id: str | None = None,
    ) -> dict:
        """Operator-only: pin and enable one approved lesson version.

        THE negative-control surface. ``approval`` is required, keyword-only and
        has no default; ``approve()`` is WP-25's gate and does the refusing, so
        the human check is not re-implemented here. The change is anchored
        BEFORE it is persisted: if the event cannot be written, nothing is
        enabled -- a change that could not be announced must not happen.
        """
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        record = approve(candidate, approval, eval_verdict=eval_verdict)
        pin = pin_version(record, version=version)
        updated = experience_layer.enable_version(
            self._load_enablement(task_id), approval=record, pin=pin, occurred_at=occurred_at
        )
        entry = updated.current
        if entry is None:  # unreachable: enable_version always pushes one
            raise RuntimeError("enable_version returned a registry with nothing enabled")
        event = self._anchor_enablement_event(
            task_id,
            action="promote",
            version=pin.version,
            content_digest=pin.content_digest,
            occurred_at=occurred_at,
        )
        write_json_atomic(
            meta / experience_layer.ENABLEMENT_RECORD_FILENAME, updated.model_dump(mode="json")
        )
        return {
            "task_id": task_id,
            "enabled": True,
            "current": entry.model_dump(mode="json"),
            "event": event,
        }

    def rollback_experience_version(
        self,
        *,
        reason: str,
        actor: str,
        occurred_at: str,
        task_id: str | None = None,
    ) -> dict:
        """One-click rollback of the live version. Needs NO approval.

        Restores the exact record that was live before the current version --
        the same object, not a rebuilt equivalent -- so the pre-enablement state
        comes back field for field, version hash and enablement record included.
        """
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        registry = self._load_enablement(task_id)
        rolled_back = registry.current
        updated = experience_layer.rollback_version(
            registry, occurred_at=occurred_at, reason=reason, actor=actor
        )
        event = self._anchor_enablement_event(
            task_id,
            action="rollback",
            version=rolled_back.version if rolled_back else None,
            content_digest=rolled_back.content_digest if rolled_back else None,
            occurred_at=occurred_at,
        )
        write_json_atomic(
            meta / experience_layer.ENABLEMENT_RECORD_FILENAME, updated.model_dump(mode="json")
        )
        current = updated.current
        return {
            "task_id": task_id,
            "rolled_back": rolled_back.model_dump(mode="json") if rolled_back else None,
            "current": current.model_dump(mode="json") if current else None,
            "event": event,
        }

    # --------------------------------------------------- collaboration (WP-24)
    #
    # ADR-0029 / ADR-0030 wiring at the PUBLIC app layer. The delegation reaches
    # the runner's entry (`AgentRunner.delegate`) through this facade -- never
    # below it -- and everything it reports is CANDIDATE EVIDENCE: DELEGATION_
    # statuses, hash-locked results, authority locked NON_AUTHORITATIVE. This
    # layer mints no verdict from a subagent conclusion, exactly as it mints no
    # DONE of its own.

    def delegate(
        self,
        brief: dict,
        *,
        subagent_provider,
        budget_slice: DelegationBudget | None = None,
        task_id: str | None = None,
    ) -> DelegationFact:
        """Delegate one read-only research unit for a task (ADR-0029).

        The parent's segment must exist (the delegation forks at an event of the
        parent's stream). The runner is built through the SAME machinery a run
        segment uses (``_runner``), so the delegation rides the task's exact
        permission continuity; its forced read-only profile is constructed by
        the subagent layer and cannot be widened from here -- this surface
        accepts no profile, capability or verdict parameter.

        ``budget_slice`` defaults to a quarter of the task's own budget (at
        least one unit each), rounded down; pass an explicit
        :class:`~veritas.subagent.DelegationBudget` for a different slice.
        The parent ledger is debited ONE delegation unit either way; the
        subagent's consumption draws only from the slice.
        """
        task_id = self._resolve(task_id)
        payload = self._task_meta(task_id)
        spec = TaskSpec.model_validate(payload["spec"])
        controller = self._controller(task_id)
        if self._explicit_factory:
            provider = self.provider_factory()
        else:
            provider = self._provider_from_spec(payload.get("provider") or {"profile": "auto", "model": None})
        runner = self._runner(task_id, provider, spec, controller)
        try:
            slice_ = budget_slice or DelegationBudget(
                max_tool_calls=max(1, spec.budget.max_tool_calls // 4),
                max_model_requests=max(1, spec.budget.max_model_requests // 4),
            )
            return runner.delegate(
                dict(brief),
                subagent_provider=subagent_provider,
                budget_slice=slice_,
                parent_budget=spec.budget,
            )
        finally:
            runner.store.close()

    def collaboration(self, task_id: str | None = None) -> dict:
        """The task's collaboration facts, read from the task-state area.

        Delegations come from the delegation ledger (``delegations.json``),
        extension facts from the registry snapshot (``extensions.json``) and
        the persisted security events (``extension-security-events.json``).
        Pure read: nothing here runs, enables or closes anything. A tampered
        delegation ledger is REPORTED (``delegation_ledger_error``), never
        silently skipped -- a record that fails re-validation is an audit
        incident, not an empty list.
        """
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        payload: dict = {
            "task_id": task_id,
            "delegations": [],
            "extensions": None,
            "extension_security_events": [],
        }
        try:
            ledger = DelegationLedger(meta)
            payload["delegations"] = [
                delegation_fact_from_record(record).model_dump(mode="json")
                for record in ledger.records()
            ]
        except DelegationLedgerError as exc:
            payload["delegation_ledger_error"] = str(exc)
        registry = meta / EXTENSION_REGISTRY_FILENAME
        if registry.exists():
            try:
                payload["extensions"] = json.loads(registry.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                payload["extensions"] = {"unreadable": f"{type(exc).__name__}: {exc}"}
        security = meta / EXTENSION_SECURITY_EVENTS_FILENAME
        if security.exists():
            try:
                payload["extension_security_events"] = json.loads(security.read_text(encoding="utf-8")).get("events", [])
            except (OSError, ValueError) as exc:
                payload["extension_security_events"] = [{"unreadable": f"{type(exc).__name__}: {exc}"}]
        return payload

    # ------------------------------------------------------------------- run

    def run_task(
        self,
        request: str | None,
        *,
        subgoals: list[str] | None = None,
        allowed_paths: list[str] | None = None,
        must_not_modify: list[str] | None = None,
        budget_overrides: dict | None = None,
        provider=None,
        success_criteria: list[str] | None = None,
        verify_commands: list[list[str]] | None = None,
        spec_file: Path | None = None,
        provider_spec: dict | None = None,
    ) -> TaskResult:
        """Create task metadata and run the agent loop in this process.

        PB-2: the TaskSpec is assembled STRICTLY through the canonical contract
        (``veritas.contracts``) -- the same objects the benchmark and runner use.
        There is no second completion semantics here.

        - ``spec_file``: a full TaskSpec JSON (canonical contract, validated by
          the contract itself). Only the bookkeeping task_id is rebound to the
          new task directory; everything else is authority.
        - ``success_criteria``: explicit success conditions; with none given the
          spec keeps the minimal demo-grade criterion (request text) -- which the
          product renders honestly as a weak, adhoc spec instead of pretending
          to strong completion evidence.
        - ``verify_commands``: executable verification checks (VerificationCheck),
          the contract's own completion evidence channel. They require
          ``allow_commands`` on the app (existing permission policy, unchanged).
        """
        from .contracts import Budget

        # P1-1: the prerequisite is checked BEFORE any task directory, task
        # metadata or controller state is created, so a missing `git` cannot
        # leave a half-registered task behind either.
        require_git_executable()
        task_id = self._new_task_id()
        budget = Budget(**(budget_overrides or {}))
        if spec_file is not None:
            spec = TaskSpec.model_validate_json(Path(spec_file).read_text(encoding="utf-8"))
            request = request or spec.request
            spec = spec.model_copy(update={"task_id": task_id})
            lint_errors = spec_lint(spec)
            if lint_errors:
                raise SpecLintError(
                    "spec file rejected by G0 lint; fix the completion semantics before running:\n- "
                    + "\n- ".join(lint_errors)
                )
        else:
            request = request or ""
            criteria = [
                {"criterion_id": f"C{index + 1}", "description": description, "evidence_method": "read_file"}
                for index, description in enumerate(success_criteria or [request])
            ]
            all_ids = [item["criterion_id"] for item in criteria]
            from .command_parser import split_verification_entry

            checks = []
            for index, entry in enumerate(verify_commands or []):
                # the criterion binding is separated BEFORE argv parsing, by the
                # same shared parser the TUI validates with
                declared, argv = split_verification_entry(entry)
                if not declared:
                    # G0: implicit binding is ONLY safe when one criterion exists
                    if len(all_ids) != 1:
                        # U5: `VerificationCheck.criterion_ids` is `min_length=1`, so an
                        # empty binding used to die INSIDE pydantic -- the user saw
                        # "1 validation error for TaskSpec" plus a pydantic docs URL,
                        # raised BEFORE spec_lint could speak, and mentioning neither
                        # the offending command nor the ids to choose from. The
                        # friendly SpecLintError below was unreachable on this path.
                        # Refuse here, in the G0 voice, and name the criteria.
                        raise SpecLintError(
                            f"verification command {index + 1} ({' '.join(argv)}) declares no criterion "
                            f"mapping, and this task has {len(all_ids)} success criteria "
                            f"({', '.join(all_ids)}); an implicit binding is only unambiguous with exactly "
                            'one criterion. Map it explicitly, e.g. --verify-command "C1,C2::CMD".'
                        )
                    declared = all_ids
                checks.append(
                    {
                        "check_id": f"V{index + 1}",
                        "criterion_ids": declared,
                        "argv": argv,
                        "cwd": ".",
                    }
                )
            spec = TaskSpec(
                task_id=task_id,
                repo_root=str(self.repo),
                request=request,
                allowed_paths=allowed_paths or ["."],
                must_not_modify=must_not_modify or [],
                success_conditions=criteria,
                verification_plan=checks,
                budget=budget,
                execution_profile="adhoc" if not success_criteria and not verify_commands else "task",
            )
            lint_errors = spec_lint(spec)
            if lint_errors:
                raise SpecLintError(
                    "verification mapping rejected by G0 lint; declare which criteria each check covers "
                    "(--verify-command \"C1,C2::CMD\") or use --spec-file:\n- " + "\n- ".join(lint_errors)
                )
        # The task directory is created only NOW, once a spec has survived the
        # contract and the G0 lint above. PC-01/DF-01 showed what the earlier
        # ordering produced: a spec refused by G0 left an EMPTY task-<stamp>
        # directory behind, and history() renders a task directory with no
        # persisted state as human_state("RUNNING") -- i.e. the shell showed a
        # "Working" task record for a task that never started. Validation still
        # lives exactly where it did; only the point at which state comes into
        # existence moved, and it moved to after validation.
        self._write_task_meta(
            task_id,
            {
                "task_id": task_id,
                # persisted so a fresh-process RESUME rebuilds the same provider
                "provider": provider_spec or getattr(self, "provider_spec", None) or {"profile": "auto", "model": None},
                # permission continuity (beta R4 BLOCKER): a resume must run
                # under the SAME permission profile as the original run -- no
                # silent downgrade, no silent upgrade
                "allow_commands": self.allow_commands,
                # permission continuity for the write permission, same as above
                "allow_writes": self.allow_writes,
                # Phase A wire continuity, same rule as the two permissions above:
                # a resumed segment must decode the provider's responses under the
                # SAME protocol the task started under. A task that began on v1
                # finishing on v2 (or the reverse) would produce two consumption
                # paths in one task record, which ADR-0024 §5 rules out.
                "provider_protocol": self.provider_protocol,
                "request": request,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                "spec": spec.model_dump(mode="json"),
                "start_snapshot": snapshot_files(self.repo),
            },
        )
        controller = self._controller(task_id)
        try:
            controller.start(run_id="pending", task_request=request)
            controller.declare_subgoals(subgoals or [request])
        except Exception as exc:
            # PC-02: task.json exists from the line above, so a failure while the
            # long-task state is being opened is still a post-registration,
            # pre-terminal failure -- and must be recorded as one rather than
            # escaping as a bare exception that leaves the task "Working". The
            # exception itself still propagates: recording is not swallowing.
            self._record_pre_terminal_failure(task_id, exc, controller=controller)
            raise
        return self._execute_segment(task_id, spec, provider, controller=controller)

    # ------------------------------------------------- questions and answers
    #
    # ADR-0023. The three ways new input can reach a waiting task are exclusive, and
    # the exclusivity lives in the RECORD rather than in the caller's discipline:
    #
    #   * every write request is admitted once, keyed by (content_hash, kind), so a
    #     resume cannot be laundered into an answer by reusing its key;
    #   * a question is answered only through `answer`, which admits as `answer`,
    #     closes the question and returns a durable receipt;
    #   * `resume` and `steer` are REFUSED while a question is open. The old
    #     behaviour -- resume continues, the question is silently dropped -- is
    #     reproducible data loss, and it is what this section removes.
    #
    # The durable record is `<task_dir>/questions.json`, the same shape as the other
    # task-dir artefacts (journal.json, checkpoint.json, experience.json). Loading
    # REPLAYS the recorded admissions through the public API with the clock frozen at
    # each recorded instant, which reproduces every receipt byte for byte -- a client
    # holding a receipt must get the same one back after a restart, or the receipt was
    # never a proof. Question STATE is restored from the record rather than re-decided:
    # loading is not deciding, and re-running `answer_question` would append replay
    # records that never happened.

    def _questions_path(self, task_id: str) -> Path:
        return self._task_dir(task_id) / "questions.json"

    def _questions_payload(self, task_id: str) -> dict:
        path = self._questions_path(task_id)
        if not path.exists():
            return {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # A corrupt record is not "no questions": say so instead of starting the
            # task again with a clean slate that silently loses the pending question.
            # `from exc` keeps the original parse error visible in the traceback rather
            # than replacing it, which is what makes a corrupt record diagnosable.
            raise RuntimeError(f"{path} exists but cannot be read as JSON; refusing to guess") from exc
        if payload.get("schema") != QUESTIONS_SCHEMA:
            raise RuntimeError(f"{path} carries schema {payload.get('schema')!r}, expected {QUESTIONS_SCHEMA!r}")
        return payload

    @staticmethod
    def _content_key(session_id: str, client_message_id: str) -> str:
        return f"{session_id}\x00{client_message_id}"

    def _load_questions(self, task_id: str) -> QuestionBook:
        cached = self._question_books.get(task_id)
        if cached is not None:
            return cached
        payload = self._questions_payload(task_id)
        contents = dict(payload.get("contents", {}))
        clock = [time.time()]
        admissions = AdmissionLog(clock=lambda: clock[0])
        for entry in payload.get("admissions", []):
            key = self._content_key(entry["session_id"], entry["client_message_id"])
            if key not in contents:
                raise RuntimeError(f"questions.json is missing the content for admission key {key!r}")
            clock[0] = _parse_iso(entry.get("decided_at")) or clock[0]
            admissions.admit(entry["session_id"], entry["client_message_id"], contents[key], entry["kind"])
        book = QuestionBook(admissions=admissions, clock=lambda: clock[0])
        for item in payload.get("questions", []):
            recorded = Question.model_validate(item)
            clock[0] = _parse_iso(recorded.raised_at) or clock[0]
            ttl_s = None if recorded.expires_at is None else max(0.0, recorded.expires_at - clock[0])
            restored = book.raise_question(
                recorded.session_id, recorded.question, ttl_s=ttl_s, question_id=recorded.question_id
            )
            if recorded.state is QuestionState.ANSWERED and recorded.answer is not None:
                # Integrity: the restored answer must be the one the admission log's
                # receipt names. A record that disagrees with itself is not loadable.
                receipt = admissions.receipt_for(recorded.session_id, recorded.answer.client_message_id)
                if receipt is None or receipt.message_id != recorded.answer.message_id:
                    raise RuntimeError(
                        f"question {recorded.question_id!r} names an answer the admission log does not hold"
                    )
                restored.answer = Answer.model_validate(recorded.answer.model_dump())
                restored.state = QuestionState.ANSWERED
            elif recorded.state is QuestionState.CLOSED:
                restored.state = QuestionState.CLOSED
                restored.closed_at = recorded.closed_at
                restored.close_reason = recorded.close_reason
            elif recorded.state is QuestionState.EXPIRED:
                # Let the module's own rule mark it, rather than asserting the state.
                clock[0] = max(clock[0], float(recorded.expires_at or clock[0]))
                book.get(recorded.question_id)
        self._admission_contents[task_id] = contents
        self._question_books[task_id] = book
        return book

    def _save_questions(self, task_id: str, book: QuestionBook | None = None) -> None:
        book = book or self._load_questions(task_id)
        payload = self._questions_payload(task_id)
        contents = self._admission_contents.setdefault(task_id, {})
        write_json_atomic(
            self._questions_path(task_id),
            {
                "schema": QUESTIONS_SCHEMA,
                "admissions": [
                    {
                        "session_id": record.session_id,
                        "client_message_id": record.client_message_id,
                        "kind": record.kind.value,
                        "decided_at": record.decided_at,
                    }
                    for record in book.admissions.records()
                ],
                "contents": contents,
                "questions": [question.model_dump(mode="json") for question in book.questions()],
                "reported": sorted(payload.get("reported", [])),
            },
        )

    def _session_for(self, task_id: str) -> str:
        """The session a task's questions belong to. In v0.1 a task IS its session."""
        return task_id

    def _raise_pending_questions(self, task_id: str, result: TaskResult) -> list[Question]:
        """Give a WAITING_FOR_INPUT result a question identity, once.

        Deduplicated by text against the questions already recorded, so a task that
        waits twice on the same question does not accumulate duplicates.
        """
        if result.terminal_status != Phase.WAITING_FOR_INPUT.value:
            return []
        book = self._load_questions(task_id)
        known = {question.question for question in book.questions()}
        raised: list[Question] = []
        for text in result.unresolved_items:
            text = str(text or "").strip()
            if not text or text in known:
                continue
            raised.append(book.raise_question(self._session_for(task_id), text))
            known.add(text)
        if raised:
            self._save_questions(task_id, book)
        return raised

    def unanswered(self, task_id: str | None = None) -> list[Question]:
        """The open questions of a task. What a UI card renders, and nothing more."""
        task_id = self._resolve(task_id)
        return self._load_questions(task_id).open_for_session(self._session_for(task_id))

    def get_question(self, task_id: str, question_id: str) -> Question | None:
        """One question as of now. A READ: it cannot answer, close or expire anything."""
        return self._load_questions(task_id).get(question_id)

    def _refuse_while_asking(self, task_id: str, what: str) -> None:
        open_questions = self.unanswered(task_id)
        if open_questions:
            raise TaskHasOpenQuestion(task_id, what, open_questions)

    def _pending_answer_reports(self, task_id: str) -> tuple[list[dict], list[str]]:
        """Answers that have been admitted but not yet reported to a run segment."""
        book = self._load_questions(task_id)
        reported = set(self._questions_payload(task_id).get("reported", []))
        pending = [
            question
            for question in book.questions()
            if question.state is QuestionState.ANSWERED
            and question.answer is not None
            and question.question_id not in reported
        ]
        return (
            [
                {
                    "question_id": question.question_id,
                    "answer_digest": question.answer.content_hash,
                    "closed": True,
                }
                for question in pending
            ],
            [question.question_id for question in pending],
        )

    def _mark_answers_reported(self, task_id: str, question_ids: list[str]) -> None:
        if not question_ids:
            return
        payload = self._questions_payload(task_id)
        reported = sorted(set(payload.get("reported", [])) | set(question_ids))
        payload = {**payload, "schema": QUESTIONS_SCHEMA, "reported": reported}
        payload.setdefault("admissions", [])
        payload.setdefault("contents", {})
        payload.setdefault("questions", [])
        write_json_atomic(self._questions_path(task_id), payload)

    def answer(
        self,
        question_id: str,
        content: str,
        *,
        client_message_id: str,
        task_id: str | None = None,
        provider=None,
        continue_run: bool = True,
    ) -> dict:
        """The ONE way to answer. Admits, closes the question, and continues.

        Returns the receipt plus what happened next, so a caller never has to infer
        "did it work?" from the absence of an exception:

            {"task_id", "question_id", "receipt", "continued", "result"}

        ``continued`` is False when another question is still open -- the run must not
        proceed past an unanswered question, so the caller answers that one next.
        """
        task_id = self._resolve(task_id)
        book = self._load_questions(task_id)
        session = self._session_for(task_id)
        receipt = book.answer_question(session, question_id, client_message_id, content)
        self._admission_contents.setdefault(task_id, {})[
            self._content_key(session, receipt.client_message_id)
        ] = content
        self._save_questions(task_id, book)
        outcome = {"task_id": task_id, "question_id": question_id, "receipt": receipt,
                   "continued": False, "result": None}
        if not continue_run:
            return outcome
        if self.unanswered(task_id):
            return outcome
        # A terminal task has nothing to continue: answering it admits the input and
        # closes the question, and says so rather than re-running a finished run.
        last = self._last_result(task_id)
        if last is None or last.terminal_status not in CONTINUABLE_STATUSES:
            return outcome
        outcome["result"] = self.resume(task_id, provider=provider)
        outcome["continued"] = True
        return outcome

    def _last_result(self, task_id: str) -> TaskResult | None:
        """The last recorded terminal result, or None. Never a guess."""
        path = self._task_dir(task_id) / "last-result.json"
        if not path.exists():
            return None
        try:
            return TaskResult.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def resume(self, task_id: str | None = None, *, provider=None) -> TaskResult:
        """Fresh-process resume: rebuild from persisted state and continue."""
        # P1-1: same shared preflight as run_task -- a resume is a run segment.
        require_git_executable()
        task_id = self._resolve(task_id)
        # ADR-0023: a resume is not an answer. Continuing past an open question drops
        # the user's input without recording it, which is the defect this refuses.
        self._refuse_while_asking(task_id, "a resume")
        meta = self._task_dir(task_id)
        request_file = meta / "pause-request"
        if request_file.exists():
            request_file.unlink()
        payload = self._task_meta(task_id)
        # ADR-0040: a resumed segment runs under the task's *effective* authority, not the
        # base spec alone. task.json stays the immutable base; what a new segment answers
        # to is that base plus every valid acceptance (ruling R1 = A-prime).
        spec = self._effective_authority(task_id).spec
        controller = self._controller(task_id)
        journal = EditJournal(meta / "journal.json")
        controller.restore(workspace=self.repo, journal=journal, checkpoint_path=meta / "checkpoint.json")
        if provider is None and payload.get("provider") and not self._explicit_factory:
            # no scripted/injected factory: rebuild the SAME provider the run
            # started with (profile + model persisted at run_task time)
            provider = self._provider_from_spec(payload["provider"])
        return self._execute_segment(task_id, spec, provider, controller=controller, journal=journal)

    def _provider_from_spec(self, provider_spec: dict) -> object:
        """Rebuild the provider from the spec persisted at run_task time.

        Uses the SAME canonical reconstruction as the initial run, so a resumed
        task reaches the exact endpoint it started on -- including a custom
        OpenAI-compatible provider whose registry entry may since have been
        deleted. Historical task metadata is sufficient on its own.
        """

        def factory():
            return VeritasApp._build_provider(provider_spec)

        return factory()

    def _execute_segment(
        self,
        task_id: str,
        spec: TaskSpec,
        provider,
        *,
        controller: LongTaskController | None = None,
        journal: EditJournal | None = None,
    ) -> TaskResult:
        meta = self._task_dir(task_id)
        controller = controller or self._controller(task_id)
        journal = journal or EditJournal(meta / "journal.json")
        # PC-02: everything in this region runs AFTER the task has been
        # registered -- the task directory, task.json and the long-task state
        # already exist on disk. It is therefore the smallest exception boundary
        # that can still turn an unrecoverable failure into an explicit terminal
        # record instead of leaving a task that renders as "Working" forever.
        # Building the provider and building the runner sit INSIDE it on purpose:
        # both are post-registration steps that can fail too.
        runner: AgentRunner | None = None
        try:
            provider = provider or self.provider_factory()
            # ADR-0023: the answers already admitted are this segment's CAUSE, and the
            # runner records them as such (ANSWER_ADMITTED) at segment start.
            admitted_answers, reported_ids = self._pending_answer_reports(task_id)
            runner = self._runner(task_id, provider, spec, controller)
            runner.admitted_answers = admitted_answers
            # Marked once the segment has been handed them. A segment that dies before
            # emitting loses the report rather than repeating it; the answer itself
            # stays durable in questions.json either way, because this is the advisory
            # event and not the receipt.
            self._mark_answers_reported(task_id, reported_ids)
            result = runner.run(spec)
        except KeyboardInterrupt:
            # a hard stop lands on the nearest persisted state; the pause marks
            # the task for a clean resume instead of a silent half-run
            controller.pause("interrupted by user")
            result = TaskResult(
                run_id=controller.state.run_id if controller.state else task_id,
                task_id=task_id,
                terminal_status="PAUSED",
                summary="interrupted by user",
            )
        except Exception as exc:
            # PC-02: the verifier already converts every ProviderError into a
            # BLOCKED result inside the runner. This covers the remaining class:
            # an unrecoverable failure raised after registration but before any
            # Core terminal result (DF-01 Attempt 2 -- the ContextBuilder refused
            # a context it could not fit, and the task stayed "Working").
            #
            # The failure state is recorded FIRST and the exception then carries
            # on. Swallowing it here would silently change two fail-closed
            # contracts that predate this repair: a failing ``runtime_wrapper``
            # (tests/test_runtime_seam.py) and a bridge failure at call time
            # (tests/test_live_bridge_integration.py) must both FAIL THE RUN,
            # not be absorbed into an ordinary-looking result.
            self._record_pre_terminal_failure(
                task_id, exc, controller=controller, runner=runner
            )
            raise
        finally:
            if runner is not None:
                runner.store.close()
        # subgoal bookkeeping driven by mechanical evidence, never by self-report
        if controller.state is not None:
            if result.terminal_status == "DONE":
                for subgoal in controller.state.subgoals:
                    if subgoal.status in ("PENDING", "IN_PROGRESS"):
                        subgoal.status = "DONE"
                        subgoal.evidence_refs = [f"verifier:PASS:{result.verification_report_ref or ''}"]
                controller.save()
            elif result.changed_files:
                current = controller.current_subgoal()
                if current is not None and current.status == "IN_PROGRESS":
                    controller.complete_current([f"file:{path}" for path in result.changed_files])
        self._save_last_result(task_id, result)
        # W2: the terminal point. The experience is recorded from the SAME
        # result that was just persisted, so the two cannot disagree.
        self._record_experience(task_id, result)
        # ADR-0023: a waiting run gets a question identity, so the input it is waiting
        # for can be ANSWERED -- and, because of that identity, can never be supplied by
        # a resume or a steer. Recorded after the experience so a question-book write
        # can never delay the terminal record.
        self._raise_pending_questions(task_id, result)
        return result

    # ------------------------------------------------- pre-terminal failure

    _FAILURE_TRACEBACK_LIMIT = 16_000

    def _record_pre_terminal_failure(
        self,
        task_id: str,
        exc: BaseException,
        *,
        controller: LongTaskController | None = None,
        runner: AgentRunner | None = None,
    ) -> TaskResult:
        """PC-02: convert a post-registration, pre-terminal exception into an
        explicit Core failure record.

        The task is ALREADY REGISTERED when this runs (its directory and its
        ``task.json`` exist). The ``LongTaskState`` may or may not exist: it is
        present only when ``controller.start()`` succeeded. If ``start()``
        itself failed, the recorder must not invent or re-enter lifecycle
        initialization; the honest outcome is an explicit failure:

        - NOT DONE, and no verifier conclusion is manufactured;
        - the registration is NOT deleted -- it is real evidence;
        - the task does NOT stay "Working" forever.

        No new state is invented. Core already owns both halves of this: the
        ``Phase.BLOCKED`` run phase and the ``LongTaskState.task_status =
        "BLOCKED"`` mirror that :meth:`AgentRunner._result` already writes for a
        gate-blocked run. The original exception is preserved verbatim as the
        persisted diagnostic.

        RECORDING IS NOT SWALLOWING: every caller re-raises the original
        exception after this returns, so the fail-closed propagation contracts
        around this layer (a failing ``runtime_wrapper``, a bridge failure at call
        time) are unchanged. What changes is only what the task record says once
        the exception has left.
        """
        detail = f"{type(exc).__name__}: {exc}"
        run_id = (
            controller.state.run_id
            if controller is not None and controller.state is not None
            else task_id
        )

        # 1. the Core run record: phase BLOCKED plus the reason, written through
        #    the same store the run itself used (no new event vocabulary).
        if runner is not None:
            try:
                state = runner.store.load_state(run_id)
                state.block()
                state.known_risks.append(f"pre-terminal failure: {detail}")
                runner.store.save_state(state)
            except Exception:  # noqa: BLE001 -- the diagnostic below is the authority
                pass

        # 2. LONGTASK_FAILURE_MIRROR -- decided by a PURE PREDICATE, before
        #    anything is written.
        #
        #    A failure recorder must never re-enter the operation that just
        #    failed. When that operation IS `controller.start()`, there is no
        #    LongTaskState and none may be invented:
        #
        #      - calling `start()` again would repeat the failing call, and its
        #        own exception would then REPLACE the original one on the way out;
        #      - hand-writing the state file would fabricate a lifecycle step that
        #        never succeeded.
        #
        #    So the mirror is reported honestly as unavailable, and only what is
        #    already safe to persist is persisted.
        mirrored = controller is not None and controller.state is not None
        mirror = "BLOCKED" if mirrored else "UNAVAILABLE_BECAUSE_START_FAILED"

        # 3. the diagnostic: the original exception, verbatim, next to the task.
        self._write_failure(task_id, run_id=run_id, exc=exc, longtask_mirror=mirror)

        # 4. close the long-task state the controller ALREADY opened. This is the
        #    mirror history()/status() read; without it the surface keeps
        #    rendering "Working" for a run that is dead. It never initialises.
        if mirrored:
            controller.finish("BLOCKED")

        result = TaskResult(
            run_id=run_id,
            task_id=task_id,
            terminal_status=Phase.BLOCKED.value,
            summary=f"run failed before a Core terminal state: {detail}",
            unresolved_items=[detail],
            false_done=False,
            stop_class=True,
            metrics={
                "pre_terminal_failure": {
                    "error_class": type(exc).__name__,
                    "message": str(exc),
                    "run_id": run_id,
                    "longtask_mirror": mirror,
                }
            },
        )
        # 4. the run result the surface reads: history()/status() then report the
        #    failure and its reason instead of an absent result.
        self._save_last_result(task_id, result)
        # W2: a pre-terminal failure is ALSO a terminal record, so it gets the
        # same experience -- recorded from this result, never from the exception
        self._record_experience(task_id, result)
        return result

    def _write_failure(
        self, task_id: str, *, run_id: str, exc: BaseException, longtask_mirror: str
    ) -> None:
        """Persist the original exception so the reason survives the process.

        ``longtask_mirror`` records whether the long-task state could be closed
        (``BLOCKED``) or whether it never came into existence at all
        (``UNAVAILABLE_BECAUSE_START_FAILED``) -- see
        :meth:`_record_pre_terminal_failure`.
        """
        payload = {
            "task_id": task_id,
            "run_id": run_id,
            "at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            "error_class": type(exc).__name__,
            "message": str(exc),
            "traceback": "".join(
                traceback.format_exception(type(exc), exc, exc.__traceback__)
            )[: self._FAILURE_TRACEBACK_LIMIT],
            "terminal_state": Phase.BLOCKED.value,
            "longtask_failure_mirror": longtask_mirror,
        }
        path = self._task_dir(task_id) / "failure.json"
        handle, temp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        with open(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(payload, ensure_ascii=False, indent=1))
        Path(temp).replace(path)

    # ----------------------------------------------------------------- pause

    def pause(self, reason: str = "user request", task_id: str | None = None) -> dict:
        """Request a pause. Honored at the NEXT safe boundary of the running
        process (or, if nothing is running, the next run/resume segment)."""
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        (meta / "pause-request").write_text(reason, encoding="utf-8")
        return {"task_id": task_id, "pause_requested": True, "reason": reason}
    def cancel(self, reason: str = "cancelled by user", task_id: str | None = None) -> dict:
        """G3 (ADR-0055): request COOPERATIVE CANCELLATION. Honored at the next

        safe boundary of the running process (or, if nothing is running, by the
        next run/resume segment, which stops immediately). Unlike :meth:`pause`,
        the outcome is TERMINAL (STOPPED): the task will not be resumable. The
        request is a durable file like pause/steer, so a cancel issued from
        another process reaches the running one without any in-process handle.
        """
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        (meta / "cancel-request").write_text(reason, encoding="utf-8")
        return {"task_id": task_id, "cancel_requested": True, "reason": reason}

    # ---------------------------------------------------------------- steer

    def steer(self, text: str, task_id: str | None = None) -> dict:
        """Request a mid-task goal change, applied at the next safe boundary.

        Same request-file pattern as pause. Steering rewrites ``current_goal``
        and nothing else: it cannot add scope, permissions, criteria or budget.
        The runner consumes the request exactly once. If a second request arrives
        before the first is consumed the newer one wins and the superseded text
        is logged rather than silently dropped.
        """
        cleaned = str(text or "").strip()
        if not cleaned:
            raise ValueError("steering text cannot be empty")
        task_id = self._resolve(task_id)
        # ADR-0023: a steer is not an answer either. It rewrites the goal and cannot
        # close a question, so accepting one here would leave the question open while
        # the run moved on -- the same silent drop, wearing a different hat.
        self._refuse_while_asking(task_id, "a steering request")
        meta = self._task_dir(task_id)
        request = meta / "steer-request"
        superseded = None
        if request.exists():
            try:
                superseded = request.read_text(encoding="utf-8").strip() or None
            except OSError:
                superseded = None
            if superseded:
                with (meta / "steer-superseded.jsonl").open("a", encoding="utf-8") as handle:
                    handle.write(
                        json.dumps(
                            {
                                "superseded": superseded,
                                "superseded_by": cleaned,
                                "at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                            }
                        )
                        + "\n"
                    )
        request.write_text(cleaned, encoding="utf-8")
        return {"task_id": task_id, "steer_requested": True, "superseded": superseded}

    # ---------------------------------------------------------------- status

    def status(self, task_id: str | None = None) -> dict:
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        controller = self._controller(task_id)
        state = controller.load_state_for_status()
        meta_info = self._task_meta(task_id)
        payload: dict = {
            "task_id": task_id,
            "state": human_state(self._rendered_task_state(state, meta)),
            "request": meta_info["request"],
            "current_goal": state.current_goal if state else meta_info["request"],
            "subgoals": [
                {"description": sg.description, "status": sg.status, "evidence": sg.evidence_refs}
                for sg in (state.subgoals if state else [])
            ],
            "pause_reason": state.pause_reason if state else None,
        }
        payload["authority"] = self.authority_view(task_id)
        last_result_path = meta / "last-result.json"
        if last_result_path.exists():
            last = json.loads(last_result_path.read_text(encoding="utf-8"))
            payload["last_result"] = {
                "status": human_state(last["terminal_status"]),
                "summary": last["summary"],
                "files_changed": last.get("changed_files", []),
                # 哪些证据不足: the items the Core itself could not close, kept under the
                # field name the result was written with. A surface that renamed them into
                # its own "insufficient" concept would be a second truth about the same list.
                "unresolved_items": list(last.get("unresolved_items", [])),
            }
        # W3: a lifecycle that "PASSED" while a resource failed to close was
        # invisible to the product; these two lists are now READ, not just
        # written. Both are empty on a clean run, so the shape is unchanged.
        payload["memory_close_errors"] = list(self.memory_close_errors)
        payload["experience_record_errors"] = list(self.experience_record_errors)
        # W2: the persisted per-task TaskExperience, read back as the durable
        # record a future P3 can consume. Additive: absent before any terminal
        # result, exactly as `last_result` is.
        experience_path = meta / "experience.json"
        if experience_path.exists():
            try:
                payload["experience"] = json.loads(experience_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                # write_json_atomic makes this unexpected, but a read must never
                # be silent about a file it cannot parse
                payload["experience"] = {"unreadable": f"{type(exc).__name__}: {exc}"}
        # budgets: tool/model counters plus cumulative active seconds (LT-2).
        # PB-3: pure read-only semantics -- status NEVER opens a running
        # segment. It reports the last PERSISTED active elapsed; if another
        # process is running the task right now, this value lags and says so.
        if state:
            from .contracts import Budget

            budget = Budget(**meta_info["spec"]["budget"])
            payload["budget"] = {
                "tool_calls_used": state.tool_calls,
                "tool_calls_max": budget.max_tool_calls,
                "model_requests_used": state.model_requests,
                "model_requests_max": budget.max_model_requests,
                "active_elapsed_s": round(state.active_elapsed_s, 3),
                "elapsed_max_s": budget.max_elapsed_s,
                "active_elapsed_source": "last persisted value",
            }
            payload["files_touched"] = state.completed_side_effects
            payload["spec_strength"] = meta_info["spec"].get("execution_profile", "adhoc")
        # WP-24: collaboration facts (delegations / extensions), additive.
        # Candidate evidence only: nothing here changes what the surface
        # reports about completion or verification.
        payload["collaboration"] = self.collaboration(task_id)
        return payload

    def metrics_read(self, task_id: str | None = None) -> dict:
        """Read-only: the ``metrics`` dict of this task's last terminal result.

        G2 (ADR-0054): an external orchestrator could always read
        ``last-result.json`` itself, but only by knowing the task-directory
        layout -- the one thing an orchestrator should not have to know. This
        reader exposes the SAME durable record (``_save_last_result`` is the
        single writer, at both terminal paths) without a second copy: nothing
        is re-derived, re-projected or written here.

        A task with no terminal result yet is a different fact from a task
        whose record cannot be parsed, so the two do not fold into one
        exception: absent reads as ``{}`` with ``record_present=False``, a
        parse failure raises ``ValueError`` with the original error attached --
        the same "a read must never be silent about a record it cannot parse"
        discipline as the ``experience.json`` read in :meth:`status`.
        """
        task_id = self._resolve(task_id)
        path = self._task_dir(task_id) / "last-result.json"
        if not path.exists():
            return {"task_id": task_id, "record_present": False, "metrics": None}
        try:
            last = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"last-result.json for {task_id!r} is unreadable: {type(exc).__name__}: {exc}") from exc
        return {"task_id": task_id, "record_present": True, "metrics": dict(last.get("metrics") or {})}
    # -- G4 (ADR-0056): session titles -------------------------------------------------

    #: Title caps, mirrored from the DSH session-title contract (all three are
    #: REQUIRED there precisely so no caller can dodge the bound). The fallback is
    #: deterministic from the task's own request, so it is COMPUTED, never stored:
    #: storing it would create a second copy of a prefix of ``task.json``'s request.
    #: Only an operator rename persists (``title.json``). A title is display
    #: metadata and NEVER enters model input.
    TITLE_FALLBACK_MAX_WORDS = 8
    TITLE_FALLBACK_MAX_BYTES = 96
    TITLE_MAX_BYTES = 120

    @classmethod
    def _fallback_title(cls, request: str) -> str:
        """First words of the request, within both byte caps. Deterministic."""
        words = str(request or "").split()
        candidate = " ".join(words[: cls.TITLE_FALLBACK_MAX_WORDS])
        encoded = candidate.encode("utf-8")
        if len(encoded) <= cls.TITLE_FALLBACK_MAX_BYTES:
            return candidate
        truncated = encoded[: cls.TITLE_FALLBACK_MAX_BYTES]
        # never split a UTF-8 sequence: drop any partial trailing byte run
        while truncated:
            try:
                return truncated.decode("utf-8").rstrip()
            except UnicodeDecodeError:
                truncated = truncated[:-1]
        return ""

    def _read_title_record(self, task_id: str) -> dict | None:
        path = self._task_dir(task_id) / "title.json"
        if not path.exists():
            return None
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # a read must never be silent about a record it cannot parse
            raise ValueError(f"title.json for {task_id!r} is unreadable: {type(exc).__name__}: {exc}") from exc
        return record

    def task_title(self, task_id: str | None = None) -> dict:
        """The display title of one task: operator rename, else the deterministic

        fallback derived from the task's own request. The fallback is computed,
        not stored (a stored copy of a request prefix would be a second claim
        about what task.json says). Source names which half produced it.
        """
        task_id = self._resolve(task_id)
        record = self._read_title_record(task_id)
        if record is not None:
            title = str(record.get("title") or "")
            if len(title.encode("utf-8")) > self.TITLE_MAX_BYTES:
                raise ValueError(f"stored title for {task_id!r} exceeds the {self.TITLE_MAX_BYTES}-byte cap")
            return {"task_id": task_id, "title": title, "source": "operator"}
        request = str(self._task_meta(task_id).get("request") or "")
        return {
            "task_id": task_id,
            "title": self._fallback_title(request),
            "source": "fallback",
        }

    def rename_task(self, title: str, task_id: str | None = None) -> dict:
        """Operator rename: persist an explicit title (the only persistent source).

        The bound is enforced at the write, not read: an over-cap rename is
        refused rather than silently truncated -- the operator decides the
        words, the cap decides the length.
        """
        if not isinstance(title, str) or not title.strip():
            raise ValueError("a task title must be non-empty text")
        title = title.strip()
        if len(title.encode("utf-8")) > self.TITLE_MAX_BYTES:
            raise ValueError(f"a task title may not exceed {self.TITLE_MAX_BYTES} UTF-8 bytes")
        task_id = self._resolve(task_id)
        path = self._task_dir(task_id) / "title.json"
        handle, temp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        with open(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps({"title": title, "source": "operator"}, ensure_ascii=False, indent=1))
        Path(temp).replace(path)
        return {"task_id": task_id, "title": title, "source": "operator"}
    # ------------------------------------------------------------------ diff

    def diff(self, task_id: str | None = None) -> OwnershipDiff:
        """Classify current disk state: user changes vs Veritas changes vs
        conflicts (user edited a file after Veritas's last write)."""
        import hashlib

        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        baseline_shas = self._task_meta(task_id)["start_snapshot"]
        journal = EditJournal(meta / "journal.json")
        journal.load()

        def text_sha(target: Path) -> str | None:
            if not target.exists():
                return None
            try:
                return hashlib.sha256(target.read_text(encoding="utf-8").encode("utf-8")).hexdigest()[:16]
            except UnicodeDecodeError:
                return "BINARY"

        veritas: list[str] = []
        conflicts: list[str] = []
        reverted: list[str] = []
        journal_paths: set[str] = set()
        for record in journal.entries():
            journal_paths.add(record.path)
            if record.status != "applied":
                continue
            current_sha = text_sha(self.repo / record.path)
            if current_sha is None:
                reverted.append(record.path)
            elif record.after_sha is not None and current_sha == record.after_sha:
                veritas.append(record.path)
            elif record.before_sha is not None and current_sha == record.before_sha:
                reverted.append(record.path)
            else:
                conflicts.append(record.path)

        current_files = snapshot_files(self.repo)
        user_changes = []
        for path, current_sha in current_files.items():
            if path in journal_paths:
                continue
            base_sha = baseline_shas.get(path)
            if base_sha is None or base_sha != current_sha:
                # a new file, or a pre-existing file whose content moved without
                # Veritas journaling it: that is user work by construction
                user_changes.append(path)
        return OwnershipDiff(
            user_changes=sorted(set(user_changes)),
            veritas_changes=sorted(set(veritas)),
            conflicts=sorted(set(conflicts)),
            reverted=sorted(set(reverted)),
        )

    # ---------------------------------------------------------------- verify

    def verify(self, task_id: str | None = None) -> dict:
        """Re-run the Verifier explicitly. This NEVER maps to DONE: only a run
        whose own verification passes finishes the task."""
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        payload = self._task_meta(task_id)
        # The same authority a run is judged under: if `verify` re-ran the gates against
        # the base spec while runs answer to the derived one, the two surfaces would
        # disagree about what "done" means, and the disagreement would be the user's to
        # adjudicate.
        spec = self._effective_authority(task_id).spec
        store = StateStore(meta / "state.sqlite3")
        try:
            run_id = self._latest_run_id(store)
            observations = self._load_observations(store, run_id)
            state = RunState(run_id=run_id, task_id=task_id)
            state.start()
            state.begin_verification()
            classification = classify_three_way(payload["start_snapshot"], payload["start_snapshot"], snapshot_files(self.repo))
            state.pre_existing_files = sorted(classification.pre_existing)
            state.veritas_files = sorted(classification.veritas_changes)
            requested = {}
            for criterion in spec.success_conditions:
                refs = []
                for observation in observations:
                    refs.extend(observation.evidence_refs)
                requested[criterion.criterion_id] = refs
            artifact_ref = f"artifact:{run_id}:verify"
            bound = AgentRunner._bind_evidence(spec, state, observations, requested, artifact_ref)
            report = RuleVerifier(workspace_root=self.repo).verify(spec, state, observations, bound, artifact_ref=artifact_ref)
            return {
                "task_id": task_id,
                "conclusion": report.conclusion.value,
                "human": self._human_verification(report.conclusion.value),
                "gates": [{"gate": g.gate, "status": g.status, "reason": g.reason} for g in report.gates],
                "task_status_unchanged": True,
            }
        finally:
            store.close()

    @staticmethod
    def _human_verification(conclusion: str) -> str:
        return {
            VerificationConclusion.PASS.value: "Verification passed",
            VerificationConclusion.PASS_WITH_WARNINGS.value: "Verification passed with warnings",
            VerificationConclusion.REPAIR_REQUIRED.value: "Verification failed - repairs needed",
            VerificationConclusion.MORE_EVIDENCE_REQUIRED.value: "Verification needs more evidence",
            VerificationConclusion.BLOCKED.value: "Verification blocked",
        }.get(conclusion, conclusion)

    def _latest_run_id(self, store: StateStore) -> str:
        row = store.connection.execute("SELECT run_id FROM runs ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()
        if row is None:
            raise FileNotFoundError("no runs recorded for this task")
        return row["run_id"]

    @staticmethod
    def _load_observations(store: StateStore, run_id: str) -> list[Observation]:
        observations = []
        for event in store.events(run_id):
            if event["event_type"] == "OBSERVATION":
                observations.append(Observation.model_validate(event["payload"]))
        return observations

    # -------------------------------------------------------------- rollback

    def rollback(self, task_id: str | None = None) -> dict:
        """Undo Veritas's edits, preserving user work. Conflicts are reported
        loudly and NEVER overwritten."""
        task_id = self._resolve(task_id)
        meta = self._task_dir(task_id)
        journal = EditJournal(meta / "journal.json")
        journal.load()
        report = journal.rollback(self.repo)
        human = {
            "restored": f"reverted {len(report.restored)} {brand.DISPLAY_ASCII} edit(s)",
            "deleted_created": f"removed {len(report.deleted_created)} {brand.DISPLAY_ASCII}-created file(s)",
            "already_matching": f"{len(report.already_matching)} file(s) already back to their original content",
            "missing_workspace_file": f"{len(report.missing_workspace_file)} file(s) missing - inspect manually",
        }
        lines = [human[key] for key in ("restored", "deleted_created", "already_matching", "missing_workspace_file") if getattr(report, key)]
        if report.external_change_conflicts:
            lines.append(
                f"ROLLBACK CONFLICT: these files were changed after {brand.DISPLAY_ASCII}'s last write, "
                "most likely by you. They were NOT touched: " + ", ".join(report.external_change_conflicts)
            )
        return {
            "task_id": task_id,
            "fully_reverted": report.fully_reverted,
            "conflicts": report.external_change_conflicts,
            "detail": lines,
            "report": {
                "restored": report.restored,
                "deleted_created": report.deleted_created,
                "already_matching": report.already_matching,
                "missing_workspace_file": report.missing_workspace_file,
                "external_change_conflicts": report.external_change_conflicts,
            },
        }

    def _rendered_task_state(self, state, meta: Path) -> str:
        """The task status the surface renders.

        Normally this is simply the persisted long-task status. PC-02's final
        edge adds one case: a REGISTERED task whose ``controller.start()`` itself
        failed has NO long-task state, and the old "no state => RUNNING" fallback
        then renders it as "Working" -- the exact phantom the campaign is closing.

        When a terminal result WAS persisted, that recorded outcome is what gets
        shown. This is the smallest local change that makes the rendering honest:
        it reuses ``TaskResult.terminal_status`` (already read from the same file
        for ``last_status``) and ``human_state``, invents no vocabulary, and
        touches nothing else. A task with a live long-task state is unaffected,
        and a task directory with no persisted result at all still falls back
        exactly as before.
        """
        if state is not None:
            return state.task_status
        last_result = meta / "last-result.json"
        if last_result.exists():
            try:
                return json.loads(last_result.read_text(encoding="utf-8"))["terminal_status"]
            except (OSError, ValueError, KeyError):
                return "RUNNING"
        return "RUNNING"

    # --------------------------------------------------------------- history

    def history(self) -> list[dict]:
        summaries = []
        for task_id in self._task_ids():
            meta = self._task_dir(task_id)
            controller = self._controller(task_id)
            state = controller.load_state_for_status()
            entry = {
                "task_id": task_id,
                "state": human_state(self._rendered_task_state(state, meta)),
            }
            if (meta / "task.json").exists():
                entry["request"] = self._task_meta(task_id)["request"]
            if (meta / "last-result.json").exists():
                last = json.loads((meta / "last-result.json").read_text(encoding="utf-8"))
                entry["last_status"] = human_state(last["terminal_status"])
                entry["summary"] = last["summary"]
                entry["files_changed"] = last.get("changed_files", [])
            # W2 note: `experience` is deliberately NOT added to a history entry.
            # `history()` is a FROZEN Core projection surface -- the D2 contract
            # says the desktop presents Core's records "and nothing else", and
            # `tests/test_desktop_d2.py::CORE_HISTORY_KEYS` pins the exact key
            # set. The durable record is read back by status(); widening the
            # history surface would be a contract revision, not a wiring change.
            summaries.append(entry)
        return summaries
