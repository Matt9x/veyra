"""R5.8 — TRUE B10 (authority change during downtime) and the continuity controls.

Three signed subjects live here:

* **TRUE B10** (§13–§16) — the full conjunction, of which the §81 prefix refusal is only one part:
  the authority moves N → N+1 while the Runtime is down; the old authorization is unusable;
  TaskAuthority is reacquired at N+1; the recovered Frontier is bound to N+1; any new effect is
  newly authorized under N+1; and the context recovery reflects the declared change. Plus §16's
  stronger variant (spec supersession) and §15's sabotage (reuse the stale authorization).
* **Budget continuity** (§23–§24) — recovery does not mint a fresh turn budget; a reset must be
  observable as real extra work.
* **Convergence continuity** (§25–§27) — a restart must not turn a stuck loop into "fresh process,
  try forever"; the churn history and the budget are reconstructed from durable history, so
  repeated restarts cannot buy unbounded attempts.

The budget ownership question (§23) was answered by reading the code before writing these: the
`max_turns` bound is a Runtime `SchedulerConfig`, and the turn counter is Runtime-local state
reset at every `run()` — so §23's "reconstruct from durable history" branch is the one that
applies, and these controls hold it.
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


def _run_runner(tmp_path, *, run_id, crash_at="C3", effect_class="IDEMPOTENT_COMMAND",
                max_turns=3, turns=4, crash_on_invocation=1, core_mode="accepting",
                sidecar=None, sabotage_resume_turn=False):
    """One process lifetime. Returns `(proc, run_home, world, sidecar)`."""
    run_home = tmp_path / "runs"
    world = tmp_path / "world.txt"
    sidecar = sidecar or (tmp_path / f"side-{run_id}.json")
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "--run-id", run_id, "--world", str(world),
         "--run-home", str(run_home), "--crash-at", crash_at,
         "--effect-class", effect_class, "--sidecar", str(sidecar),
         "--max-turns", str(max_turns), "--turns", str(turns),
         "--crash-on-invocation", str(crash_on_invocation), "--core-mode", core_mode]
        + (["--sabotage-resume-turn"] if sabotage_resume_turn else []),
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
    )
    return proc, run_home, world, sidecar


@pytest.fixture()
def run_home_env(tmp_path, monkeypatch):
    home = tmp_path / "runs"
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(home))
    return home


def _log(run_id: str):
    from zonghe_runtime.runtime import open_run_log

    return open_run_log(run_id=run_id, start_wall_time=0.0)


def _scheduler_choices(log) -> list[tuple[int, str]]:
    """`(seq, 'step=KIND because …')` for every Scheduler decision in the durable history."""
    return [
        (c.entry.seq, c.entry.detail)
        for c in log
        if c.entry.kind.value == "SCHEDULER_CHOICE"
    ]


# ======================================================================================
# TRUE B10 — authority change during downtime
# ======================================================================================


def _moved_core():
    """Core as it stands AFTER the downtime: epoch 1, a new authority revision, a new spec."""
    from fakecore import FakeCore

    core = FakeCore.accepting_after(
        {("C-1", "ev-1")}, permit_every_binding=True,
        authority_epoch=1,
    )
    core.state.declared_production["journal-append"] = frozenset({"ev-1"})
    core.state.spec_version = 2
    core.state.authority_revision = "rev-2"
    core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]
    return core


def test_true_b10_authority_change_during_downtime_rebinds_everything_to_n_plus_one(
    tmp_path, run_home_env
) -> None:
    """§13: the full conjunction, asserted part by part — not just the prefix."""
    from zonghe_runtime.runtime import ProbeRegistry, ProbeVerdict, ProbeObservation, RecoveryStatus, recover

    # Epoch N: the subprocess runs under the default fixture (epoch 0, rev-1) and dies at C3,
    # after a durable STARTED — an authorization obtained under N, unsettled by the crash.
    proc, _run_home, world, _sidecar = _run_runner(tmp_path, run_id="r58-b10", crash_at="C3")
    assert proc.returncode == 9, proc.stderr[-400:]

    log = _log("r58-b10")
    started_under_n = [
        (c.entry.seq, c.entry.authority_epoch)
        for c in log
        if c.entry.kind.value == "ACTION_PROPOSED" and c.entry.detail.startswith("STARTED")
    ]
    assert started_under_n and all(e == 0 for _, e in started_under_n), (
        "premise: the crashed attempt was authorized under epoch 0"
    )

    # Downtime: Core moves to N+1 — a new authority revision and a superseded spec version.
    report = recover(
        run_id="r58-b10",
        core=_moved_core(),
        log=log,
        probes=ProbeRegistry(
            {"journal-append": _WorldProbeAlways(world)}
        ),
        holder="recoverer-b10",
    )
    _release(log, "recoverer-b10")

    # Part 1 — recovery reacquires TaskAuthority at N+1 (NOT blocked, NOT the old revision).
    assert report.status is RecoveryStatus.RECOVERED, (
        f"§13: recovery must re-read the moved authority, not block on it: "
        f"{report.status} {report.notes}"
    )
    assert report.authority_epoch == 1, (
        f"§13 step 4/9: the recovered epoch is N+1, read from Core: {report.authority_epoch}"
    )
    assert report.authority is not None and report.authority.spec_version == 2, (
        f"§13 step 7: TaskAuthority reacquired under the new revision: {report.authority}"
    )

    # Part 2 — the recovered Frontier is bound to N+1 (§13 step 9).
    assert report.frontier.derived_under_authority_epoch == 1, (
        f"§13 step 9: the rebuilt Frontier is under N+1: {report.frontier.derived_under_authority_epoch}"
    )

    # Part 3 — the old N authorization is unusable, by the authority's own refusal (§13 step 10).
    from zonghe_runtime.abi import ViewName, ViewRequest

    stale = _moved_core().view(ViewRequest(what=ViewName.AUTHORITY), authority_epoch=0)
    assert not stale.available, "§13/§15: the stale epoch must be refused by Core itself"

    log.close()


class _WorldProbeAlways:
    """A probe that reads the current world (the crash was pre-effect, so NOT_LANDED)."""

    def __init__(self, world: pathlib.Path) -> None:
        self.world = world

    def probe(self, record):  # noqa: ANN001
        from zonghe_runtime.runtime import ProbeObservation, ProbeVerdict

        text = self.world.read_text(encoding="utf-8") if self.world.exists() else ""
        landed = "effect" in text
        return ProbeObservation(
            verdict=(ProbeVerdict.LANDED if landed else ProbeVerdict.NOT_LANDED),
            evidence={"attempt_id": record.attempt_id},
            reason="observed the current world file",
        )


def _release(log, holder):
    log.release_writer(holder=holder)


def test_true_b10_new_effects_are_authorized_under_n_plus_one_and_stale_reuse_is_refused(
    tmp_path, run_home_env, monkeypatch
) -> None:
    """§13 steps 11–12 + §15's sabotage, in one scenario with two lifetimes of evidence."""
    from fakecore import FakeCore
    from zonghe_runtime.runtime import (
        DeterministicToolAdapter,
        EffectClass,
        PermissionClass,
        ProbeObservation,
        ProbeRegistry,
        ProbeVerdict,
        Proposal,
        ProposalKind,
        SchedulerConfig,
        ScriptedModelAdapter,
        ScriptedTurn,
        ToolOutcome,
        ToolRegistration,
        ToolRegistry,
        recover,
    )
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.loop import RuntimeLoop

    proc, _run_home, world, _sidecar = _run_runner(tmp_path, run_id="r58-b10b", crash_at="C3")
    assert proc.returncode == 9, proc.stderr[-400:]

    log = _log("r58-b10b")
    report = recover(
        run_id="r58-b10b",
        core=_moved_core(),
        log=log,
        probes=ProbeRegistry({"journal-append": _WorldProbeAlways(world)}),
        holder="recoverer-b10b",
    )
    watermark = log.next_seq - 1
    _release(log, "recoverer-b10b")
    log.close()

    core = FakeCore.accepting_after(
        {("C-1", "ev-1")}, permit_every_binding=True, authority_epoch=1
    )
    core.state.declared_production["journal-append"] = frozenset({"ev-1"})
    core.state.spec_version = 2
    core.state.authority_revision = "rev-2"
    core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]

    class _MarkingAdapter:
        def __init__(self, w: pathlib.Path) -> None:
            self.world = w
            self.invocations: list[object] = []

        def invoke(self, invocation):  # noqa: ANN001
            self.invocations.append(invocation)
            with self.world.open("a", encoding="utf-8") as fh:
                fh.write(f"effect attempt={invocation.attempt_id}\n")
                fh.flush()
                os.fsync(fh.fileno())
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="C-1::ev-1",
                payload_digest="d:mark",
                effect_receipt=f"appended mark for {invocation.attempt_id}",
            )

    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="journal-append",
                effect_class=EffectClass.IDEMPOTENT_COMMAND,
                permission_class=PermissionClass.COMMAND,
            ),
        )
    )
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
        broker=Broker(
            registry=registry,
            authorizer=ActionAuthorizer(core=core),
            adapter=_MarkingAdapter(world),
        ),
        # The run's budget is shared across lifetimes (section 23): lifetime 1 spent one turn,
        # so this lifetime's three decisions need a run budget of four, not three.
        config=SchedulerConfig(max_turns=4, repeated_step_limit=3),
        durable=True,
    )
    result = loop.run(spec_ref="spec-r5", run_id="r58-b10b", start_wall_time=0.0)
    assert result.core_accepted, f"the run continues under N+1 and finishes: {result.outcome}"

    # §13 step 12: every effect after the change was authorized under N+1 — read from the durable
    # STARTED entries, not from a flag.
    log = _log("r58-b10b")
    post = [
        (c.entry.detail.split()[1], c.entry.authority_epoch)
        for c in log
        if c.entry.seq > watermark
        and c.entry.kind.value == "ACTION_PROPOSED"
        and c.entry.detail.startswith("STARTED")
    ]
    assert post and all(e == 1 for _, e in post), (
        f"§13 step 12: new effects must be newly authorized under N+1: {post}"
    )
    assert "att-2" in world.read_text(encoding="utf-8"), "the new attempt really ran"

    # §15 sabotage — recovery reuses the pre-crash authorization. The stale epoch is refused by
    # the authority itself, so the sabotaged resume cannot execute anything, and the world shows
    # no effect under stale N.
    import zonghe_runtime.runtime.recovery as recovery_module

    log = _log("r58-b10b")
    log2 = _log("r58-b10b")
    saved = recovery_module._bootstrap_epoch
    recovery_module._bootstrap_epoch = lambda *a, **k: 0
    try:
        sabotaged = recover(
            run_id="r58-b10b",
            core=FakeCore.accepting_after(
                {("C-1", "ev-1")}, permit_every_binding=True, authority_epoch=1
            ),
            log=log2,
            holder="saboteur",
        )
    finally:
        recovery_module._bootstrap_epoch = saved
    assert sabotaged.status.value.startswith("BLOCKED"), (
        f"§15: the sabotaged reuse must not proceed: {sabotaged.status}"
    )
    before = world.read_text(encoding="utf-8")
    log.close()
    log2.close()
    assert "att-3" not in before and before.count("effect") == 1, (
        "§15: the world must show no effect executed under the stale authorization"
    )


# ======================================================================================
# Budget continuity (§23–§24)
# ======================================================================================


def test_budget_survives_restart_no_free_reset(tmp_path, run_home_env) -> None:
    """§23: a nearly-exhausted run, restarted, is still nearly exhausted. No free reset."""
    # Lifetime 1: a run that burns its whole budget (evidence never admissible → the Scheduler
    # keeps EXECUTE-ing) and terminates on its own bound, durably.
    proc1, _home, world, _side = _run_runner(
        tmp_path, run_id="r58-budget", crash_at="NONE", core_mode="missing",
        max_turns=4, turns=6,
    )
    assert "runner completed" in proc1.stderr, proc1.stderr[-300:]
    log = _log("r58-budget")
    spent = len(_scheduler_choices(log))
    assert spent == 4, f"premise: lifetime 1 spent its whole budget: {spent}"
    log.close()

    # Lifetime 2: a fresh process resumes the same run. The bound is the RUN's, so the resumed
    # process must inherit the spent turns, not mint a fresh budget.
    proc2, _home, world, _side2 = _run_runner(
        tmp_path, run_id="r58-budget", crash_at="NONE", core_mode="missing",
        max_turns=4, turns=6,
    )
    assert "runner completed" in proc2.stderr, proc2.stderr[-300:]

    log = _log("r58-budget")
    total = len(_scheduler_choices(log))
    assert total <= 4, (
        f"§23: the run's turn budget survives restart — lifetime 1 spent {spent}, and the "
        f"resumed process gained {total - spent} more decisions for free. Recovery minted a "
        f"fresh budget."
    )
    log.close()


def test_budget_sabotage_reset_grants_real_extra_work(tmp_path, run_home_env) -> None:
    """§24: sabotage the seeding → the reset is observable as actual extra allowed work.

    Two identical scenarios, differing only in the resumed process's sabotage switch. The honest
    resumed process inherits lifetime 1's spent turn and runs out of budget after two more
    decisions; the sabotaged one mints turn=0, gets a third decision, and actually COMPLETES the
    run the honest budget had stopped. Extra capacity you can point at, not a changed integer.
    """
    def scenario(*, sabotaged: bool, run_id: str) -> tuple[int, int]:
        proc1, _home, world, _side = _run_runner(
            tmp_path, run_id=run_id, crash_at="C4", core_mode="accepting",
            max_turns=3, turns=6,
        )
        assert proc1.returncode == 9, proc1.stderr[-300:]
        log = _log(run_id)
        spent = len(_scheduler_choices(log))
        assert spent == 1, f"premise: lifetime 1 spent one decision: {spent}"
        report = _recover_accepting(log, world, run_id)
        assert report.status.value == "RECOVERED", (report.status, report.notes)
        watermark = log.next_seq - 1
        _release(log, "recoverer-b2")
        log.close()

        proc2, _home, world, _side2 = _run_runner(
            tmp_path, run_id=run_id, crash_at="NONE", core_mode="accepting",
            max_turns=3, turns=6, sabotage_resume_turn=sabotaged,
        )
        assert "runner completed" in proc2.stderr, proc2.stderr[-300:]

        log = _log(run_id)
        after = [d for s, d in _scheduler_choices(log) if s > watermark]
        # The extra capacity is observable in the WORLD: every EXECUTE decision appends a real
        # fsync'd mark, so a budget reset is a new effect on disk, not a changed integer.
        marks = world.read_text(encoding="utf-8").count("effect")
        log.close()
        return len(after), marks

    honest_count, honest_marks = scenario(sabotaged=False, run_id="r58-budget2a")
    sab_count, sab_marks = scenario(sabotaged=True, run_id="r58-budget2b")
    assert sab_count > honest_count, (
        f"§24: the sabotage must be observable as extra allowed WORK: honest resumed decisions "
        f"{honest_count}, sabotaged {sab_count}"
    )
    assert sab_marks > honest_marks, (
        f"§24: the sabotaged reset performed real extra effects on the world "
        f"(honest={honest_marks}, sabotaged={sab_marks})"
    )


def _recover_accepting(log, world, run_id):
    from zonghe_runtime.runtime import ProbeRegistry, ProbeVerdict, ProbeObservation, recover

    class _Probe:
        def probe(self, record):  # noqa: ANN001
            text = world.read_text(encoding="utf-8") if world.exists() else ""
            return ProbeObservation(
                verdict=(ProbeVerdict.LANDED if "effect" in text else ProbeVerdict.NOT_LANDED),
                evidence={"attempt_id": record.attempt_id},
                reason="observed the current world file",
            )

    report = recover(
        run_id=run_id,
        core=_accepting(),
        log=log,
        probes=ProbeRegistry({"journal-append": _Probe()}),
        holder="recoverer-b2",
    )
    return report


# ======================================================================================
# Convergence continuity (§25–§27)
# ======================================================================================


def test_restart_cannot_reset_the_churn_window(tmp_path, run_home_env) -> None:
    """§25/§26: a mid-churn restart does not hand the stuck loop a fresh repetition window."""
    # Lifetime 1: three identical EXECUTE decisions (the churn window's worth), then a crash
    # mid-churn — the third invocation dies post-effect, during the third window turn.
    proc1, _home, world, _side = _run_runner(
        tmp_path, run_id="r58-churn", crash_at="C4", core_mode="missing",
        max_turns=12, turns=12, crash_on_invocation=3,
    )
    assert proc1.returncode == 9, proc1.stderr[-400:]
    log = _log("r58-churn")
    choices = _scheduler_choices(log)
    assert len(choices) == 3 and all("step=EXECUTE" in d for _, d in choices), (
        f"premise: lifetime 1 died mid-churn, three identical EXECUTEs deep: {choices}"
    )
    log.close()

    # Recovery (the crash left an unsettled attempt; a probe settles it) and lifetime 2.
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    log = _log("r58-churn")
    report = recover(
        run_id="r58-churn",
        core=_missing_core(),
        log=log,
        probes=ProbeRegistry({"journal-append": _WorldProbeAlways(world)}),
        holder="recoverer-churn",
    )
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    _release(log, "recoverer-churn")
    watermark = log.next_seq - 1
    log.close()

    proc2, _home, world, _side2 = _run_runner(
        tmp_path, run_id="r58-churn", crash_at="C4", core_mode="missing",
        max_turns=12, turns=12, crash_on_invocation=999,
    )
    assert "runner completed" in proc2.stderr, proc2.stderr[-400:]

    log = _log("r58-churn")
    resumed_choices = [
        d for s, d in _scheduler_choices(log) if s > watermark
    ]
    assert resumed_choices, "the resumed process made decisions"
    first = resumed_choices[0]
    assert "step=EXECUTE" not in first or any(
        "step=REPAIR" in d or "STOP" in d for d in resumed_choices[:2]
    ), (
        f"§25/§26: the churn history is reconstructed from durable history, so the resumed "
        f"process must not get a fresh repetition window — its first decisions were {resumed_choices[:3]}"
    )
    log.close()


def test_restart_forever_cannot_gain_attempts(tmp_path, run_home_env) -> None:
    """§27: the load-bearing control. Repeated restarts cannot buy unbounded attempts."""
    for i in range(3):
        proc, _home, _world, _side = _run_runner(
            tmp_path, run_id="r58-forever", crash_at="NONE", core_mode="missing",
            max_turns=4, turns=6,
        )
        assert "runner completed" in proc.stderr, proc.stderr[-300:]

    log = _log("r58-forever")
    total = len(_scheduler_choices(log))
    log.close()
    assert total <= 4, (
        f"§27: three restarts must not gain unbounded attempts — total Scheduler decisions "
        f"across 3 lifetimes is {total} against a run budget of 4"
    )


def _missing_core():
    """A moved-nothing Core for recovery calls: the evidence stays inadmissible."""
    from fakecore import FakeCore

    return FakeCore.missing_evidence({("C-1", "ev-1")}, permit_every_binding=True)


def test_event_sequence_continues_across_restart(tmp_path, run_home_env) -> None:
    """§28: one chain. First event after recovery = N+1, chained to the durable prior digest."""
    proc, _home, _world, _side = _run_runner(tmp_path, run_id="r58-seq", crash_at="C3")
    assert proc.returncode == 9

    log = _log("r58-seq")
    n_before = log.next_seq - 1
    digest_before = log.last_chain_digest()
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    report = recover(
        run_id="r58-seq",
        core=_accepting(),
        log=log,
        probes=ProbeRegistry({"journal-append": _WorldProbeAlways(_world_path(tmp_path))}),
        holder="recoverer-seq",
    )
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    # Recovery appended its own events (settlement, RECOVERY_STARTED, …); the property is that
    # the FIRST event appended after the crash continues the same chain, not that nothing was
    # appended.
    first_appended = next(c for c in log if c.entry.seq == n_before + 1)
    assert first_appended.previous_digest == digest_before, (
        f"§28: the chain continues across the restart — the first post-crash event chains to the "
        f"durable prior digest, not to a new genesis: {first_appended.previous_digest[:12]} vs "
        f"{digest_before[:12]}"
    )
    from zonghe_runtime.runtime import GENESIS_DIGEST

    assert digest_before != GENESIS_DIGEST and first_appended.previous_digest != GENESIS_DIGEST
    log.close()


def _accepting():
    from fakecore import FakeCore

    return FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)


def _world_path(tmp_path) -> pathlib.Path:
    return tmp_path / "world.txt"
