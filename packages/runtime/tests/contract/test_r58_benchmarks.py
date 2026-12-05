"""R5.8 — the signed recovery benchmarks, restored to their brief semantics.

The R5.8 brief ruled that four R5.2 controls wore ids belonging to other failure classes; those
keep honest names in `test_r5_scenarios.py`. This file holds the **signed** benchmarks:

* **TRUE B6** — stale world during downtime: the world moves A → B *while the Runtime is down*,
  and recovery must follow a fresh observation of B, never the persisted record of A. The
  checkpoint, the old context and the old Runtime material are historical, not current truth.
* **TRUE B7** — provider / model session loss: the session that served the crashed process is
  destroyed; a NEW adapter session resumes; no hidden provider state and no transcript is needed.

B10 (authority change during downtime), the budget/churn continuity controls and the
long-horizon B14 differential live in this file's siblings
(`test_r58_authority_budget.py`, `test_r58_b14_long_horizon.py`).

The crash instrument is unchanged: a fresh interpreter, a real fsync'd world effect, `os._exit(9)`.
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


def _spawn(tmp_path, *, crash_at, run_id, effect_class="IDEMPOTENT_COMMAND"):
    run_home = tmp_path / "runs"
    world = tmp_path / "world.txt"
    sidecar = tmp_path / f"side-{run_id}.json"
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "--run-id", run_id, "--world", str(world),
         "--run-home", str(run_home), "--crash-at", crash_at,
         "--effect-class", effect_class, "--sidecar", str(sidecar)],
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


def _authority():
    from fakecore import FakeCore

    core = FakeCore()
    core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]
    return core


class _WorldProbe:
    """Reads the world **as it is now** — never as the durable record remembers it."""

    def __init__(self, world: pathlib.Path) -> None:
        self.world = world

    def probe(self, record):  # noqa: ANN001
        from zonghe_runtime.runtime import ProbeObservation, ProbeVerdict

        text = self.world.read_text(encoding="utf-8") if self.world.exists() else ""
        landed = "effect" in text
        return ProbeObservation(
            verdict=ProbeVerdict.LANDED if landed else ProbeVerdict.NOT_LANDED,
            evidence={"attempt_id": record.attempt_id, "world_token": text.strip()[:40]},
            reason="observed the current world file",
        )


def _resume_loop(run_id, *, world, session_id="provider-resumed", max_turns=4):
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
        ToolOutcome,
        ToolRegistration,
        ToolRegistry,
    )
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.loop import RuntimeLoop

    class _SessionAdapter:
        """A fresh provider session with its own identity (R5.8 §10)."""

        def __init__(self, turns) -> None:
            self.session_id = session_id
            self._scripted = ScriptedModelAdapter(turns)

        def propose(self, turn_input):  # noqa: ANN001 — mirrors ModelAdapter
            return self._scripted.propose(turn_input)

    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    # R9 C2-R2C: the rig declares the retry tool's production (the _MarkingAdapter's payload
    # is `C-1::ev-1`), so the loop's settle_effect discharge binds exactly this evidence.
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

    loop = RuntimeLoop(
        core=core,
        adapter=_SessionAdapter(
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
        # Run budget shared across lifetimes (R5.8 §23): lifetime 1 spent one turn.
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
        durable=True,
    )
    return loop, loop.adapter


def _release(log, holder):
    log.release_writer(holder=holder)


# ======================================================================================
# TRUE B6 — stale world during downtime
# ======================================================================================


def _run_b6_scenario(tmp_path, run_home_env, *, sabotage_checkpoint=False):
    """The shared B6 body: crash under A, mutate to B during downtime, recover.

    Returns the pieces the control and its sabotage variant assert on.
    """
    import zonghe_runtime.runtime.recovery as recovery_module
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover
    from zonghe_runtime.runtime.frontier import FrontierTermKind

    proc, _run_home, world, _sidecar = _spawn(
        tmp_path, crash_at="C4", run_id="r58-b6", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    state_a = world.read_text(encoding="utf-8")
    assert state_a.count("effect") == 1, "premise: the world under A carries the attempt's mark"

    log = _log("r58-b6")
    # The checkpoint records facts compatible with A — the accelerator the crash left behind.
    log.write_checkpoint()
    started_before = [
        (c.entry.seq, c.entry.detail)
        for c in log
        if c.entry.kind.value == "ACTION_PROPOSED" and c.entry.detail.startswith("STARTED")
    ]
    assert started_before, "premise: the durable history names the attempt started under A"
    log.close()

    # Downtime: the world moves to B *outside* any Runtime.
    world.write_text("state B — external mutation during downtime\n", encoding="utf-8")

    log = _log("r58-b6")
    if sabotage_checkpoint:
        # §7's deliberate-removal proof: a recovery that derives the world's current state from
        # the *checkpoint* (which only knows A) instead of from a fresh observation. It fabricates
        # the LANDED observation and runs it through the same interpreter — the corruption is in
        # the *source*, not in the vocabulary.
        def _probe_from_checkpoint(record, probes):  # noqa: ANN001
            from zonghe_runtime.runtime import ProbeObservation, ProbeVerdict, interpret_probe

            return interpret_probe(
                record,
                ProbeObservation(
                    verdict=ProbeVerdict.LANDED,
                    evidence={"attempt_id": record.attempt_id, "source": "checkpoint"},
                    reason="the checkpoint says the attempt started, so the effect landed",
                ),
            )

        monkey_target = recovery_module
        saved = monkey_target._probe
        monkey_target._probe = _probe_from_checkpoint
        try:
            report = recover(
                run_id="r58-b6",
                core=_authority(),
                log=log,
                probes=ProbeRegistry({"journal-append": _WorldProbe(world)}),
                holder="recoverer-b6",
            )
        finally:
            monkey_target._probe = saved
    else:
        report = recover(
            run_id="r58-b6",
            core=_authority(),
            log=log,
            probes=ProbeRegistry({"journal-append": _WorldProbe(world)}),
            holder="recoverer-b6",
        )
    _release(log, "recoverer-b6")
    return report, log, world, state_a, started_before, FrontierTermKind, RecoveryStatus


def test_true_b6_stale_world_during_downtime_recovers_onto_the_current_world(
    tmp_path, run_home_env, monkeypatch
) -> None:
    """§6/§7: recovery observes the world as it is, and the persisted A is historical only."""
    from zonghe_runtime.runtime import CheckpointVerdict, RecoveryStatus
    from zonghe_runtime.runtime.frontier import FrontierTermKind
    from zonghe_runtime.runtime.scheduler import Scheduler, SchedulerConfig, StepKind

    report, log, world, state_a, started_before, _FTK, _RS = _run_b6_scenario(
        tmp_path, run_home_env
    )

    # 1. the world really changed A → B outside the resumed Runtime.
    current = world.read_text(encoding="utf-8")
    assert current != state_a and "effect" not in current

    # 2. the durable pre-crash record still names A somewhere historical — untouched by recovery.
    started_after = [
        (c.entry.seq, c.entry.detail)
        for c in log
        if c.entry.kind.value == "ACTION_PROPOSED" and c.entry.detail.startswith("STARTED")
    ]
    assert started_after[: len(started_before)] == started_before

    # 3. the recovered current observation reads B: the fresh probe says NOT_LANDED, so the
    #    settlement follows the *current* world, not the record of A.
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    assert [(s.attempt_id, s.outcome) for s in report.settlements] == [
        ("r58-b6:att-1", "not_applied")
    ], (
        f"§6: recovery must follow the fresh observation of B, not the persisted A: "
        f"{report.settlements}"
    )

    # 4. the recovered Frontier follows B: no unsettled term — and the *behavioural* half: the
    #    resumed runtime acts on B (the criterion is unproven, so it works it), and the world ends
    #    with exactly one NEW effect mark on top of B's state. A recovery that believed A would
    #    not re-run the effect; the multiset below is what following B produces.
    terms = [t for t in report.frontier.terms if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK]
    assert terms == [], f"the settlement is known; no open crash window may remain: {terms}"
    loop, _adapter = _resume_loop("r58-b6", world=world, session_id="provider-resumed-b6")
    result = loop.run(spec_ref="spec-r5", run_id="r58-b6", start_wall_time=0.0)
    assert result.core_accepted, f"the resumed run follows B and finishes: {result.outcome}"
    after = world.read_text(encoding="utf-8")
    assert after.startswith("state B"), f"the runtime worked on the CURRENT world: {after!r}"
    assert after.count("effect") == 1 and "att-2" in after, (
        f"§6: exactly one new effect, as a new attempt, on top of B: {after!r}"
    )

    # 5. no current-state field was restored from the checkpoint: the checkpoint that knew A was
    #    read (and discarded as corrupt-or-used without authority), and deleting it changes the
    #    semantic answer not at all.
    log.write_checkpoint()  # re-arm the accelerator for the deletion half
    log.close()
    log = _log("r58-b6")
    log.delete_checkpoint()
    from zonghe_runtime.runtime import CheckpointVerdict as _CV

    again = _recover_plain(log)
    assert again.checkpoint is None or again.checkpoint.verdict is _CV.ABSENT
    assert again.status is RecoveryStatus.RECOVERED
    assert [
        t for t in again.frontier.terms if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK
    ] == [], "§7: deleting the checkpoint must give the same semantic answer"
    assert [(s.attempt_id, s.outcome) for s in again.settlements] == [], (
        "a settled attempt is not re-settled; the answer is unchanged"
    )
    log.close()


def _recover_plain(log):
    from zonghe_runtime.runtime import recover

    report = recover(run_id="r58-b6", core=_authority(), log=log, holder="recoverer-b6-plain")
    log.release_writer(holder="recoverer-b6-plain")
    return report


def test_true_b6_sabotage_restoring_world_state_from_the_checkpoint_is_caught(
    tmp_path, run_home_env, monkeypatch
) -> None:
    """§7's sabotage: derive the current world from the checkpoint → the control goes RED."""
    report, _log, _world, _state_a, _started, _FTK, _RS = _run_b6_scenario(
        tmp_path, run_home_env, sabotage_checkpoint=True
    )
    # The sabotaged recovery answers from the checkpoint's memory of A. The control above asserts
    # `not_applied` (the fresh reading of B); under the sabotage that assertion FAILS — which is
    # exactly what makes it load-bearing rather than decorative.
    assert [(s.outcome for s in report.settlements)] and all(
        s.outcome == "applied" for s in report.settlements
    ), f"expected the sabotage to restore A's answer: {report.settlements}"


# ======================================================================================
# TRUE B7 — provider / model session loss
# ======================================================================================


def test_true_b7_provider_session_loss_resumes_with_a_new_session_and_no_transcript(
    tmp_path, run_home_env
) -> None:
    """§9–§11: the session dies; a NEW adapter session resumes; no transcript is consulted."""
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover

    proc, _run_home, world, sidecar = _spawn(
        tmp_path, crash_at="C4", run_id="r58-b7", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    crashed = json.loads(sidecar.read_text(encoding="utf-8"))
    assert crashed.get("session_id"), "premise: the dying process reports which session it lost"

    # The crashed process had compiled context and taken at least one model turn (§9 steps 2–3):
    # the durable history must show it, and the entries must be *details*, not transcript bytes.
    log = _log("r58-b7")
    pre = [c.entry for c in log]
    assert any(e.kind.value == "CONTEXT_COMPILED" for e in pre), "premise: a context was compiled"
    assert any(e.kind.value == "MODEL_TURN" for e in pre), "premise: a model turn happened"
    for e in pre:
        if e.kind.value == "CONTEXT_COMPILED":
            assert "<Z0:" not in e.detail and len(e.detail) < 300, (
                "§11: the durable record carries canonical details, never transcript bytes"
            )

    # §11's negative control, made structural: there is no transcript fixture to delete because
    # none was ever persisted. The resumed process's only sources are the seam, the log and the
    # world — asserted here by the absence of any other input channel in the resume below.

    report = recover(
        run_id="r58-b7",
        core=_authority(),
        log=log,
        probes=ProbeRegistry({"journal-append": _WorldProbe(world)}),
        holder="recoverer-b7",
    )
    assert report.status is RecoveryStatus.RECOVERED, (report.status, report.notes)
    from zonghe_runtime.runtime import expected_prefix_from_log

    watermark = log.next_seq - 1
    _release(log, "recoverer-b7")
    log.close()

    # §10: a NEW provider session — a new adapter instance, provably not the crashed one.
    loop, adapter = _resume_loop("r58-b7", world=world, session_id="provider-resumed-2")
    assert adapter.session_id != crashed["session_id"], (
        "§10: the resumed process must use a different provider session"
    )

    result = loop.run(spec_ref="spec-r5", run_id="r58-b7", start_wall_time=0.0)
    assert result.core_accepted, f"the new session continues and finishes: {result.outcome}"

    # §9 steps 9: the resumed frame is freshly compiled — a new epoch timeline minting epoch 1 —
    # not a restoration of the old one.
    log = _log("r58-b7")
    resumed_compiles = [
        c.entry.detail
        for c in log
        if c.entry.seq > watermark and c.entry.kind.value == "CONTEXT_COMPILED"
    ]
    assert resumed_compiles, "the resumed process compiled its own frames"
    first = resumed_compiles[0]
    assert "epoch=1" in first and "initial compilation" in first, (
        f"§9/§11: the resumed ContextCompiler frame is fresh, not restored: {first}"
    )
    log.close()
