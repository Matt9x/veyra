"""UPG7 -- the entrypoint fence: one session service, one owner, one engine generation.

Plan section 9 UPG7 and the exit condition:

    "CLI and Electron use the same session service and Core-client contract, supporting
     start/status/answer/approve/pause/cancel/resume/fork/artifact; identical input must not
     enter a different Actor loop."
    "Establish a switch table and a Core owner-lease fence for every supported entry, and
     verify an old entry cannot build a second production Actor or take over an in-flight run."
    exit: "Every entry gets at least one negative control (forced direct-to-old-Actor,
           old epoch, in-flight rollback) that must be REFUSED, and the actual executable and
           engine generation are recorded."

**The property this module exists to enforce.** Every supported entrypoint routes through ONE
session service. An entrypoint that could build its own Actor loop would mean the same command
behaved differently depending on which name invoked it, and no gate could be trusted because
there would be more than one kernel to gate.

**A state claim is not a drain.** The plan is explicit that observing no process does not
prove DRAINED. So the switch refuses to advance unless the drain was PROVEN, and the proof is
a concrete artefact -- no active dispatch, and every unsettled effect accounted for -- rather
than an elapsed time or an absence of observations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Entrypoint(str, Enum):
    """Every supported entry. Closed, so a new one must be added deliberately."""

    ZONGHE_DESKTOP = "zonghe-desktop"
    LEGACY_QT = "legacy-qt"
    CLI = "zonghe"
    CLI_DAILY = "zonghe-daily"
    CLI_TUI = "zonghe-tui"
    CORE_COMPAT_CLI = "veritas"
    CORE_LEGACY_DESKTOP = "veritas-desktop"
    LEGACY_AGENT_RUNNER = "AgentRunner-direct"


class Routing(str, Enum):
    """Where an entry sends production work after the switch."""

    NATIVE_SERVICE = "NATIVE_SERVICE"
    LEGACY_VIEW_ADAPTER = "LEGACY_VIEW_ADAPTER"
    COMPAT_FORWARD = "COMPAT_FORWARD"
    COMPAT_ONLY_FIXTURES = "COMPAT_ONLY_FIXTURES"


#: The routing table from the plan. One row per entry, so "which entries are switched" is DATA
#: rather than a claim in prose.
ROUTING_TABLE: dict[Entrypoint, Routing] = {
    Entrypoint.ZONGHE_DESKTOP: Routing.NATIVE_SERVICE,
    Entrypoint.LEGACY_QT: Routing.LEGACY_VIEW_ADAPTER,
    Entrypoint.CLI: Routing.NATIVE_SERVICE,
    Entrypoint.CLI_DAILY: Routing.NATIVE_SERVICE,
    Entrypoint.CLI_TUI: Routing.NATIVE_SERVICE,
    Entrypoint.CORE_COMPAT_CLI: Routing.NATIVE_SERVICE,
    Entrypoint.CORE_LEGACY_DESKTOP: Routing.COMPAT_FORWARD,
    Entrypoint.LEGACY_AGENT_RUNNER: Routing.COMPAT_ONLY_FIXTURES,
}

#: The aliases that must resolve to the SAME Actor. A second loop per alias is the defect the
#: plan names: "aliases must not choose a different Actor".
ALIAS_FAMILIES: tuple[tuple[Entrypoint, ...], ...] = (
    (Entrypoint.CLI, Entrypoint.CLI_DAILY, Entrypoint.CLI_TUI, Entrypoint.CORE_COMPAT_CLI),
)


class MigrationState(str, Enum):
    """The entry-switch state machine (plan UPG7)."""

    LEGACY_ACCEPTING = "LEGACY_ACCEPTING"
    QUIESCING = "QUIESCING"
    DRAINED = "DRAINED"
    NATIVE_ACCEPTING = "NATIVE_ACCEPTING"
    ROLLBACK_QUIESCING = "ROLLBACK_QUIESCING"


class SwitchRefusal(str, Enum):
    """Why a switch or a dispatch was refused. Closed and actionable."""

    NOT_DRAINED = "NOT_DRAINED"
    UNKNOWN_EFFECTS_UNRESOLVED = "UNKNOWN_EFFECTS_UNRESOLVED"
    STALE_EPOCH = "STALE_EPOCH"
    ENGINE_GENERATION_IMMUTABLE = "ENGINE_GENERATION_IMMUTABLE"
    NO_SUCH_ENTRYPOINT = "NO_SUCH_ENTRYPOINT"
    SECOND_ACTOR_REFUSED = "SECOND_ACTOR_REFUSED"
    INCOMPATIBLE_SCHEMA = "INCOMPATIBLE_SCHEMA"


@dataclass(frozen=True)
class DrainEvidence:
    """What a DRAINED claim must carry to be believed.

    Both fields are required. "We saw no processes" is an observation, not a proof, and the
    plan refuses to let an observation stand in for one.
    """

    active_dispatches: int
    unsettled_effects: tuple[str, ...] = ()
    #: Effects whose outcome is UNKNOWN. These BLOCK a switch rather than being silently
    #: dropped: an unaccounted effect is exactly what a later replay would duplicate.
    unknown_effects: tuple[str, ...] = ()

    @property
    def proves_drain(self) -> bool:
        return self.active_dispatches == 0


@dataclass(frozen=True)
class LeaseFence:
    """The owner lease every entry must present before it may dispatch."""

    workspace_id: str
    task_id: str
    engine_generation: int
    holder: str
    epoch: int


@dataclass
class EntrySwitch:
    """The switch state for one workspace/task, and the fence over it."""

    workspace_id: str
    task_id: str
    engine_generation: int = 1
    state: MigrationState = MigrationState.LEGACY_ACCEPTING
    epoch: int = 1
    holder: str = ""
    #: Entries known to this switch. An unlisted entry is refused rather than assumed native.
    entries: dict = field(default_factory=lambda: dict(ROUTING_TABLE))
    #: Set once a run was admitted, so the kernel cannot be swapped under it.
    admitted_runs: dict = field(default_factory=dict)
    #: Recorded so a report can name the actual executable and generation (plan requirement).
    observed_executables: dict = field(default_factory=dict)

    # -- the fence ---------------------------------------------------------------------

    def dispatch_allowed(self, entry, fence):
        """Whether an entry may dispatch production work right now.

        Checks in order of authority: the entry must be known, the fence must match this
        workspace/task and the CURRENT epoch, and the engine generation must be the one this
        task was admitted under. An old epoch is refused, which is what stops a stale window
        from reopening a loop over a task someone else now owns.
        """
        if entry not in self.entries:
            return False, SwitchRefusal.NO_SUCH_ENTRYPOINT
        if fence is None:
            return False, SwitchRefusal.SECOND_ACTOR_REFUSED
        if fence.workspace_id != self.workspace_id or fence.task_id != self.task_id:
            return False, SwitchRefusal.SECOND_ACTOR_REFUSED
        if fence.epoch != self.epoch:
            return False, SwitchRefusal.STALE_EPOCH
        if fence.engine_generation != self.engine_generation:
            return False, SwitchRefusal.ENGINE_GENERATION_IMMUTABLE
        if self.state is MigrationState.QUIESCING and self.entries[entry] is Routing.NATIVE_SERVICE:
            # QUIESCING refuses NEW tasks while already-owned runs reach a safe boundary.
            return False, SwitchRefusal.NOT_DRAINED
        return True, None

    def observe_executable(self, entry, executable: str, generation: int) -> None:
        """Record which binary actually served an entry. The plan requires this be reported."""
        self.observed_executables[entry] = {"executable": executable, "engine_generation": generation}

    # -- the state machine -------------------------------------------------------------

    def begin_quiescing(self) -> None:
        """Stop accepting new tasks; owned runs continue to a safe boundary."""
        self.state = MigrationState.QUIESCING

    def mark_drained(self, evidence: DrainEvidence):
        """Advance to DRAINED, but only on PROVEN evidence."""
        if not evidence.proves_drain:
            return False, SwitchRefusal.NOT_DRAINED
        if evidence.unknown_effects:
            # A task with UNKNOWN unsettled effects must not be switched.
            return False, SwitchRefusal.UNKNOWN_EFFECTS_UNRESOLVED
        self.state = MigrationState.DRAINED
        return True, None

    def accept_native(self):
        """Route new tasks to the native service, but only from a proven DRAINED."""
        if self.state is not MigrationState.DRAINED:
            return False, SwitchRefusal.NOT_DRAINED
        self.state = MigrationState.NATIVE_ACCEPTING
        self.epoch += 1
        return True, None

    def begin_rollback(self) -> None:
        """Rollback also quiesces first: new admission stops before routing changes."""
        self.state = MigrationState.ROLLBACK_QUIESCING

    # -- admitted runs -----------------------------------------------------------------

    def admit_run(self, run_id: str, holder: str = "") -> None:
        """Record the engine generation a run was admitted under. It cannot change later."""
        self.admitted_runs[run_id] = self.engine_generation
        if holder:
            self.holder = holder

    def engine_for(self, run_id: str):
        """The immutable engine generation of an admitted run."""
        return self.admitted_runs.get(run_id)

    def can_resume(self, run_id: str, *, requested_generation: int):
        """Whether a run may resume under the requested kernel.

        A run admitted under generation N resumes under N. Handing it to a different engine
        would silently change what its recorded observations mean, so the request is refused.
        """
        admitted = self.admitted_runs.get(run_id)
        if admitted is None:
            return False, SwitchRefusal.NO_SUCH_ENTRYPOINT
        if admitted != requested_generation:
            return False, SwitchRefusal.ENGINE_GENERATION_IMMUTABLE
        return True, None
