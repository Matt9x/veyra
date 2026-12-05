"""R5.2 — the recovery scenarios, on the production path, across real process boundaries.

**R5.8 §4/§40 reclassification.** Benchmark ids are part of the contract: each of B6 / B7 / B10 /
B14 names a distinct signed failure class, and the R5.8 brief ruled that four of this file's
controls were wearing ids that belong to other semantics. The useful controls stay — under honest
names — and the signed benchmarks now live in `tests/contract/test_r58_benchmarks.py`:

| old label here | what it actually tests | honest name now |
| --- | --- | --- |
| "B6 checkpoint lie" | a corrupt checkpoint is discarded, recovery unaffected | `CHECKPOINT_CORRUPTION_CONTROL` |
| "B7 pre-effect crash" | a crash before the effect settles `not_applied`; retry once | `PRE_EFFECT_CRASH_RETRY` |
| "B10 prefix refusal" | the §81 protected-prefix fail-closed gate | `PREFIX_DRIFT_CONTROL` |
| "B14 three processes" | ids continue; a resumed run finishes | `MULTI_PROCESS_SMOKE` |

`B8` keeps its name: the signed B8 *is* process crash, and both B8 controls test exactly that.

The crash instrument is the same one the RED controls use (`tests/crashpoints/run_and_die.py`): a
fresh interpreter runs the production loop, performs a real fsync'd world effect, and dies with
`os._exit(9)`. Everything a recovering process learns, it learns from disk.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = REPO_ROOT / "tests" / "crashpoints" / "run_and_die.py"


def _spawn(
    tmp_path: pathlib.Path,
    *,
    crash_at: str,
    run_id: str,
    effect_class: str = "IDEMPOTENT_COMMAND",
    sidecar: pathlib.Path | None = None,
):
    """Run the crashing subprocess. Returns `(completed, run_home, world, sidecar)`."""
    run_home = tmp_path / "runs"
    world = tmp_path / "world.txt"
    sidecar = sidecar or (tmp_path / f"side-{crash_id(run_id, crash_at)}.json")
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    proc = subprocess.run(
        [
            sys.executable,
            str(RUNNER),
            "--run-id",
            run_id,
            "--world",
            str(world),
            "--run-home",
            str(run_home),
            "--crash-at",
            crash_at,
            "--effect-class",
            effect_class,
            "--sidecar",
            str(sidecar),
        ],
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        env=env,
        timeout=120,
    )
    return proc, run_home, world, sidecar


def crash_id(run_id: str, crash_at: str) -> str:
    """A distinct sidecar name per (run, crash point), so multi-cycle tests never overwrite."""
    return f"{run_id}-{crash_at}"


@pytest.fixture()
def run_home_env(tmp_path, monkeypatch):
    """Point the Runtime's durable root at this test's tmp dir."""
    home = tmp_path / "runs"
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(home))
    return home


def _log(run_id: str):
    from zonghe_runtime.runtime import open_run_log

    return open_run_log(run_id=run_id, start_wall_time=0.0)


class _Probe:
    """A probe the world answers honestly: the mark is there, or it is not."""

    def __init__(self, world: pathlib.Path) -> None:
        self.world = world

    def probe(self, record):  # noqa: ANN001
        from zonghe_runtime.runtime import ProbeObservation, ProbeVerdict

        landed = self.world.exists() and "effect" in self.world.read_text(encoding="utf-8")
        return ProbeObservation(
            verdict=ProbeVerdict.LANDED if landed else ProbeVerdict.NOT_LANDED,
            evidence={"attempt_id": record.attempt_id, "tool": record.tool_id},
            reason="observed the world file",
        )


def _recover(log, run_id: str, *, world: pathlib.Path | None, holder: str):
    """One recovery, with its writer claim released afterwards.

    A successful recovery **keeps** its claim by design (the report carries it so a caller can
    release or heartbeat it); every test here except the lease test is measuring something else, so
    they release. The lease test calls `recover` directly.
    """
    from zonghe_runtime.runtime import ProbeRegistry, recover

    probes = ProbeRegistry({"journal-append": _Probe(world)}) if world is not None else None
    report = recover(run_id=run_id, core=_authority(), log=log, probes=probes, holder=holder)
    log.release_writer(holder=holder)
    return report


class _MarkingAdapter:
    """The retry's tool, as a *real* world effect: append a mark, fsync, report the evidence pairs.

    `DeterministicToolAdapter` simulates a tool in memory, which is right for most controls and
    wrong for these: B7/B8/B14's property is about the world file, so the resumed process must
    write it the same way the crashed runner did.
    """

    def __init__(self, world: pathlib.Path, *, pairs: tuple[tuple[str, str], ...] = (("C-1", "ev-1"),)) -> None:
        from zonghe_runtime.runtime import ToolOutcome

        self._outcome_type = ToolOutcome
        self.world = world
        self.pairs = pairs
        self.invocations: list[object] = []

    def invoke(self, invocation):  # noqa: ANN001 — mirrors ToolAdapter
        self.invocations.append(invocation)
        with self.world.open("a", encoding="utf-8") as fh:
            fh.write(f"effect attempt={invocation.attempt_id}\n")
            fh.flush()
            os.fsync(fh.fileno())
        payload = ";".join(f"{c}::{e}" for c, e in self.pairs)
        return self._outcome_type(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest="d:mark",
            effect_receipt=f"appended mark for {invocation.attempt_id}",
        )


def _resume_loop(
    run_id: str,
    *,
    task_authority=None,
    resume_prefix_causes=(),
    world: pathlib.Path | None = None,
    max_turns: int = 4,
):
    """The production resume: a fresh loop on the durable log, with the scripted happy path.

    One `journal-append` turn (the declared-repeatable retry), then `PROPOSE_FINISH` — the run's
    criterion is satisfied by the new attempt's observation, so Core can accept.
    """
    from fakecore import FakeCore
    from zonghe_runtime.runtime import (
        DeterministicToolAdapter,
        EffectClass,
        PermissionClass,
        Proposal,
        ProposalKind,
        SchedulerConfig,
        ScriptedModelAdapter,
        ScriptedTurn,
        ToolRegistration,
        ToolRegistry,
    )
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.loop import RuntimeLoop

    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    # R9 C2-R2C: the rig declares what the retry's tool produces, so the loop's
    # `settle_effect` discharge binds exactly this evidence (and nothing else).
    core.state.declared_production["journal-append"] = frozenset({"ev-1"})
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="journal-append",
                effect_class=EffectClass.IDEMPOTENT_COMMAND,
                permission_class=PermissionClass.COMMAND,
            ),
        )
    )
    # The §81 parameters exist only once the control does (this file is committed RED against the
    # missing enforcement), so they are passed only when the caller declares them.
    kwargs: dict[str, object] = {}
    if task_authority is not None:
        kwargs["task_authority"] = task_authority
    if resume_prefix_causes:
        kwargs["resume_prefix_causes"] = tuple(resume_prefix_causes)
    loop = RuntimeLoop(
        core=core,
        adapter=ScriptedModelAdapter(
            [
                ScriptedTurn(
                    proposal=Proposal(
                        kind=ProposalKind.TOOL_CALL, action="journal-append", args_digest="body-2"
                    )
                ),
                ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, action="finish")),
            ]
        ),
        # When a world file is given, the retry performs a *real* effect (B7/B8/B14's subject);
        # otherwise the deterministic in-memory adapter keeps the control compiler-only.
        broker=Broker(
            registry=registry,
            authorizer=ActionAuthorizer(core=core),
            adapter=(
                _MarkingAdapter(world)
                if world is not None
                else DeterministicToolAdapter(effects={"journal-append": (("C-1", "ev-1"),)})
            ),
        ),
        # The run budget is SHARED across lifetimes (R5.8 §23): a crashed lifetime spent its own
        # turns, so this lifetime's config carries the run's total, not just its slice.
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
        durable=True,
        **kwargs,
    )
    return loop


# ======================================================================================
# PRE_EFFECT_CRASH_RETRY — a crash before the effect: `not_applied`, and the retry runs once
# ======================================================================================


def test_pre_effect_crash_retry_settles_not_applied_and_the_retry_runs_once(
    tmp_path, run_home_env
) -> None:
    """B7/§21: a rerunnable class crashed pre-effect recovers by probe, then runs once."""
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C3", run_id="r5-b7", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    assert not world.exists() or "effect" not in world.read_text(encoding="utf-8"), (
        "premise: C3 is pre-effect; the world must not have moved"
    )

    log = _log("r5-b7")
    report = _recover(log, "r5-b7", world=world, holder="recoverer-b7")
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    assert [(s.attempt_id, s.outcome) for s in report.settlements] == [
        ("r5-b7:att-1", "not_applied")
    ], report.settlements

    # The resume is a NEW attempt, and the world ends with exactly one mark — the retry's.
    result = _resume_loop("r5-b7", world=world).run(spec_ref="spec-r5", run_id="r5-b7", start_wall_time=0.0)
    assert result.core_accepted, f"the resumed run should satisfy Core: {result.outcome}"
    marks = world.read_text(encoding="utf-8").splitlines()
    assert len(marks) == 1, f"B7: the effect runs exactly once after recovery: {marks}"
    assert "att-2" in marks[0], (
        f"the mark must name the retry attempt, not the crashed one: {marks}"
    )
    log.close()


# ======================================================================================
# B8 — a crash after the effect: `applied`, no replay, and the honest block (signed B8)
# ======================================================================================


def test_b8_crash_after_the_effect_settles_applied_and_recovery_never_replays(
    tmp_path, run_home_env
) -> None:
    """B8/§24: the probe proves the effect landed; the resume repeats as a NEW attempt, never a replay."""
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C4", run_id="r5-b8", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    assert world.read_text(encoding="utf-8").count("effect") == 1

    log = _log("r5-b8")
    before = len(log)
    report = _recover(log, "r5-b8", world=world, holder="recoverer-b8")
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    assert [(s.attempt_id, s.outcome) for s in report.settlements] == [
        ("r5-b8:att-1", "applied")
    ], report.settlements
    # Recovery decides; it never dispatches. Between the crash and the resume, the durable log
    # grew by settlement and recovery entries only — no new STARTED.
    started_after = [
        c.entry
        for c in log
        if c.entry.seq > before and c.entry.kind.value == "ACTION_PROPOSED"
        and c.entry.detail.startswith("STARTED")
    ]
    assert started_after == [], (
        f"§24: recovery must not re-run the crashed attempt; it dispatched {started_after!r}"
    )

    result = _resume_loop("r5-b8", world=world).run(spec_ref="spec-r5", run_id="r5-b8", start_wall_time=0.0)
    assert result.core_accepted, f"the resumed run should satisfy Core: {result.outcome}"
    marks = world.read_text(encoding="utf-8").splitlines()
    # Two marks, each naming its own attempt: the crash's (att-1) and the resume's new one (att-2).
    # The duplicate-free property is per attempt: att-1 appears once, att-2 once, and no mark is
    # attributed to a replay of att-1.
    assert len(marks) == 2, f"expected one mark per attempt: {marks}"
    assert any("att-1" in m for m in marks) and any("att-2" in m for m in marks), marks
    log.close()


def test_b8b_non_idempotent_unknown_blocks_replay_until_a_human_speaks(
    tmp_path, run_home_env
) -> None:
    """B8/§24 hard half: an unknown non-idempotent outcome never auto-replays — the loop observes."""
    from fakecore import FakeCore
    from zonghe_runtime.runtime import (
        RecoveryStatus,
        Scheduler,
        SchedulerConfig,
        assert_replay_allowed,
        recover,
    )
    from zonghe_runtime.runtime.scheduler import StepKind

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C4", run_id="r5-b8b", effect_class="NON_IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    assert world.read_text(encoding="utf-8").count("effect") == 1

    log = _log("r5-b8b")
    report = _recover(log, "r5-b8b", world=None, holder="recoverer-b8b")
    assert report.status is RecoveryStatus.BLOCKED_UNSETTLED_HUMAN, (report.status, report.notes)
    assert report.requires_human

    pending = log.unsettled_attempts()
    assert pending, "the unknown settlement is still an open question (§47)"
    with pytest.raises(Exception, match="replay"):
        assert_replay_allowed(pending[0]), "§24: replay must be refused, not merely discouraged"

    # The Scheduler's own order: unsettled work is observed, never re-executed. What the resumed
    # process would be told to do is OBSERVE — settle outstanding work before starting more.
    decision = Scheduler(config=SchedulerConfig()).decide(
        frontier=report.frontier, turn=0, recent_steps=()
    )
    assert decision.kind is StepKind.OBSERVE, (
        f"§24: with unsettled work the scheduler must observe before anything new; got {decision}"
    )
    assert world.read_text(encoding="utf-8").count("effect") == 1, (
        "the world is untouched: recovery decided, nothing re-ran"
    )
    log.close()


# ======================================================================================
# CHECKPOINT_CORRUPTION_CONTROL — the checkpoint is an accelerator, never an authority
# ======================================================================================


def test_checkpoint_corruption_control_a_lying_checkpoint_is_discarded(
    tmp_path, run_home_env
) -> None:
    """B6/§34: a checkpoint that lies is discarded with a recorded reason, and recovery is unaffected."""
    from zonghe_runtime.runtime import (
        CheckpointVerdict,
        ProbeRegistry,
        RecoveryStatus,
        recover,
    )

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C3", run_id="r5-b6", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]

    # The pre-crash process never wrote a checkpoint (the runner does not accelerate), so write one
    # now — and then make it lie about the watermark it names.
    log = _log("r5-b6")
    log.write_checkpoint()
    log.corrupt_checkpoint(field="last_event_digest", value="0000000000000000")
    log.close()

    log = _log("r5-b6")
    report = _recover(log, "r5-b6", world=world, holder="recoverer-b6")
    assert report.checkpoint is not None and report.checkpoint.verdict is CheckpointVerdict.DISCARDED, (
        f"B6: a corrupt checkpoint must be discarded, not obeyed: {report.checkpoint}"
    )
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    assert [(s.attempt_id, s.outcome) for s in report.settlements] == [
        ("r5-b6:att-1", "not_applied")
    ], report.settlements
    discarded = [
        c.entry for c in log if c.entry.kind.value == "CHECKPOINT_DISCARDED"
    ]
    assert discarded, "§36: the discard must be recorded in the log, not silently swallowed"
    log.close()

    # And deleting it changes nothing: the same recovery, decided the same way. (att-1 was already
    # settled `not_applied` above, so this recovery settles nothing new — the property under test is
    # that the verdict reached, and the frontier it leaves, are the ones the log implies.)
    log = _log("r5-b6")
    log.delete_checkpoint()
    again = _recover(log, "r5-b6", world=world, holder="recoverer-b6-2")
    assert again.checkpoint is not None and again.checkpoint.verdict is CheckpointVerdict.ABSENT
    assert again.status is RecoveryStatus.RECOVERED
    assert again.settlements == (), "a settled attempt is not re-settled"
    from zonghe_runtime.runtime.frontier import FrontierTermKind

    assert [
        t for t in again.frontier.terms if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK
    ] == [], "B6: the checkpoint's absence must not change what recovery decides"
    log.close()


# ======================================================================================
# MULTI_PROCESS_SMOKE — three processes, one run, ids continue, the run finishes
# ======================================================================================


def test_multi_process_resume_smoke_attempt_ids_continue_and_the_run_finishes(
    tmp_path, run_home_env
) -> None:
    """B14: crash, recover, crash again, recover again, resume — and finish honestly."""
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    world = tmp_path / "world.txt"

    # Cycle 1 — process A crashes before the effect.
    proc1, _home, _world, side1 = _spawn(
        tmp_path, crash_at="C3", run_id="r5-b14", effect_class="IDEMPOTENT_COMMAND", sidecar=tmp_path / "s1.json"
    )
    assert proc1.returncode == 9, proc1.stderr[-400:]
    crashed1 = json.loads(side1.read_text(encoding="utf-8"))

    log = _log("r5-b14")
    r1 = _recover(log, "r5-b14", world=world, holder="recoverer-b14-1")
    assert r1.status is RecoveryStatus.RECOVERED, (r1.status, r1.notes)
    log.close()

    # Cycle 2 — process B resumes, is authorized (a recorded recovery exists), crashes post-effect.
    proc2, _home, _world, side2 = _spawn(
        tmp_path, crash_at="C4", run_id="r5-b14", effect_class="IDEMPOTENT_COMMAND", sidecar=tmp_path / "s2.json"
    )
    assert proc2.returncode == 9, proc2.stderr[-400:]
    crashed2 = json.loads(side2.read_text(encoding="utf-8"))

    log = _log("r5-b14")
    r2 = _recover(log, "r5-b14", world=world, holder="recoverer-b14-2")
    assert r2.status is RecoveryStatus.RECOVERED, (r2.status, r2.notes)
    assert [(s.attempt_id, s.outcome) for s in r2.settlements] == [
        (crashed2["attempt_id"], "applied")
    ], r2.settlements
    log.close()

    # Cycle 3 — process C resumes and finishes.
    result = _resume_loop("r5-b14", world=world, max_turns=5).run(spec_ref="spec-r5", run_id="r5-b14", start_wall_time=0.0)
    assert result.core_accepted, f"the long-horizon run should finish: {result.outcome}"

    # The ids a fresh process reads from disk: strictly increasing, never reused.
    log = _log("r5-b14")
    ids = [r.attempt_id for r in log.attempt_records()]
    assert ids == sorted(set(ids)) and len(ids) >= 3, (
        f"B14/§60: three processes must not collide or reuse an id: {ids}"
    )
    assert crashed1["attempt_id"] == ids[0] and crashed2["attempt_id"] == ids[1], ids

    # One mark per attempt that ran: cycle 1 pre-effect (no mark), cycles 2 and 3 one each.
    marks = world.read_text(encoding="utf-8").splitlines()
    assert len(marks) == 2, f"one mark per executed attempt: {marks}"
    assert ids[1] in marks[0] and ids[2] in marks[1], (marks, ids)
    log.close()


# ======================================================================================
# The writer claim — the cross-process half of §37
# ======================================================================================


def test_the_writer_claim_refuses_a_second_concurrent_recoverer(tmp_path, run_home_env) -> None:
    """§37/§38: two processes, one run — the second recovery is refused while the first holds it."""
    from zonghe_runtime.runtime import RecoveryStatus, recover

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C3", run_id="r5-lease", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]

    from zonghe_runtime.runtime import ProbeRegistry

    log_a = _log("r5-lease")
    first = recover(
        run_id="r5-lease",
        core=_authority(),
        log=log_a,
        probes=ProbeRegistry({"journal-append": _Probe(world)}),
        holder="recoverer-a",
    )
    assert first.status is RecoveryStatus.RECOVERED, (first.status, first.notes)
    assert first.writer is not None and first.writer.holder == "recoverer-a"

    # A second process — a fresh connection to the same durable file — asks for the same run.
    log_b = _log("r5-lease")
    second = recover(run_id="r5-lease", core=_authority(), log=log_b, holder="recoverer-b")
    assert second.status is RecoveryStatus.BLOCKED_LEASE, (
        f"§37: a second writer must be refused while the first holds the claim: {second.status}"
    )
    assert second.writer is None
    assert any("recoverer-a" in n for n in second.notes), second.notes

    # The claim is coordination, not property: released, the next recoverer proceeds.
    log_a.release_writer(holder="recoverer-a")
    log_a.close()
    third = recover(run_id="r5-lease", core=_authority(), log=log_b, holder="recoverer-b")
    assert third.status in (RecoveryStatus.RECOVERED, RecoveryStatus.NOTHING_TO_RECOVER), (
        third.status
    )
    log_b.close()


# ======================================================================================
# §81 — the prefix control (committed RED: the enforcement does not exist yet)
# ======================================================================================


def _snapshot(spec_ref: str):
    from zonghe_runtime.runtime import CriterionFact, TaskAuthoritySnapshot

    return TaskAuthoritySnapshot(
        spec_ref=spec_ref,
        spec_version=1,
        authority_revision="rev-1",
        criteria=(CriterionFact(criterion_id="C-1", description="the journal has one mark", evidence_method="read_file"),),
    )


def test_prefix_drift_control_a_changed_task_authority_cannot_resume_silently(
    tmp_path, run_home_env
) -> None:
    """§81: the resumed process's protected prefix is compared against the durable record.

    The crashed process compiled its frames with **no** task snapshot (Z1 said UNAVAILABLE). A
    resume that hands the loop a task authority moves the protected prefix — Z1 is half of it —
    and §10/§30/§81 say that movement must be declared or refused.

    Three **independent** runs, one per phase: each resume durably records its own
    CONTEXT_COMPILED, so a completed resume changes what the next comparison compares against
    (and, since R5.8, spends the run's shared turn budget). One run per phase keeps each phase's
    comparison about the durable record, not about the previous phase's leftovers.
    """
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    def _crashed_run(run_id: str):
        proc, _r, world, _s = _spawn(
            tmp_path, crash_at="C3", run_id=run_id, effect_class="IDEMPOTENT_COMMAND"
        )
        assert proc.returncode == 9, proc.stderr[-400:]
        log = _log(run_id)
        report = _recover(log, run_id, world=world, holder=f"recoverer-{run_id}")
        assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
        log.close()
        return world

    # Phase 1 — the ordinary resume: the same inputs as the crashed process, prefix unchanged.
    world = _crashed_run("r5-pd-a")
    result = _resume_loop("r5-pd-a", world=world).run(
        spec_ref="spec-r5", run_id="r5-pd-a", start_wall_time=0.0
    )
    assert result.core_accepted, f"an unchanged prefix resumes plainly: {result.outcome}"

    # Phase 2 — undeclared drift: a fresh run's resume hands the loop a task authority; the
    # protected prefix moves and nothing declared it. It must fail closed.
    from zonghe_runtime.runtime import PrefixDriftRefused

    _crashed_run("r5-pd-b")
    loop = _resume_loop("r5-pd-b", task_authority=_snapshot("spec-r5"))
    with pytest.raises(PrefixDriftRefused):
        loop.run(spec_ref="spec-r5", run_id="r5-pd-b", start_wall_time=0.0)

    # Phase 3 — declared: the same drift, named at the API surface, is a legitimate epoch change.
    _crashed_run("r5-pd-c")
    loop = _resume_loop(
        "r5-pd-c",
        task_authority=_snapshot("spec-r5"),
        resume_prefix_causes=("task spec revision changed",),
    )
    result = loop.run(spec_ref="spec-r5", run_id="r5-pd-c", start_wall_time=0.0)
    assert result.core_accepted, f"a declared prefix change resumes: {result.outcome}"


def _authority():
    """A fresh authority fixture per recovery call (FakeCore models one lease per run)."""
    from fakecore import FakeCore

    core = FakeCore()
    core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]
    return core
