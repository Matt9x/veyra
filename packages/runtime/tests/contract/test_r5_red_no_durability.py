"""R5 §73 → §47 — the durability gaps, measured before and after, on the production path.

**This file is the RED commit's own controls, flipped.** They were committed failing at `381dad9`
with the readings in that commit's message; each one now asserts the **desired** property, so the
file is the before-and-after record rather than a rewritten history. Nothing about the instrument
changed: a real subprocess runs the production loop, performs a real fsync'd world effect, and dies
with `os._exit(9)`, so what a second process can learn is exactly what is on disk.

The five §73 measurements, and what replaced each:

| § | RED at `381dad9` | now |
| --- | --- | --- |
| A/B | durable root held **0 files** | durable STARTED, replayable by a second process |
| C | no durable artefact named the tool or the start | the attempt is typed and its settlement is unknown |
| D | the restarted run reissued `att-1` | the restarted run continues the sequence |
| E | `UNSETTLED_RUNTIME_WORK` had no producer | exactly one term, and it disappears after settlement |
| F/G | no canonical task-authority seam | the projection exists, is Core-origin, and re-acquires Z1 |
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
    run_id: str = "r5-red",
    effect_class: str = "NON_IDEMPOTENT_COMMAND",
):
    """Run the crashing subprocess. Returns `(completed, run_home, world, sidecar)`."""
    run_home = tmp_path / "runs"
    world = tmp_path / "world.txt"
    sidecar = tmp_path / "side.json"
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


def _durable_bytes(run_home: pathlib.Path) -> str:
    """Every byte the crashed run left behind, as text (the log is a SQLite file)."""
    if not run_home.exists():
        return ""
    blob = ""
    for path in sorted(run_home.rglob("*")):
        if path.is_file():
            blob += path.read_bytes().decode("utf-8", errors="ignore")
    return blob


def _durable_files(run_home: pathlib.Path) -> list[pathlib.Path]:
    if not run_home.exists():
        return []
    return sorted(p for p in run_home.rglob("*") if p.is_file())


@pytest.fixture()
def run_home_env(tmp_path, monkeypatch):
    """Point the Runtime's durable root at this test's tmp dir, and hand it back."""
    home = tmp_path / "runs"
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(home))
    return home


def _log(run_id: str):
    from zonghe_runtime.runtime import open_run_log

    return open_run_log(run_id=run_id, start_wall_time=0.0)


# ======================================================================================
# A/B — the durable STARTED, and a second process that can read it
# ======================================================================================


def test_a_b_a_crashed_run_leaves_the_started_fact_on_disk(tmp_path, run_home_env) -> None:
    """§16/§75: `STARTED` is committed before the effect, so a crash cannot lose it."""
    proc, run_home, world, sidecar = _spawn(tmp_path, crash_at="C4")
    crashed = json.loads(sidecar.read_text(encoding="utf-8"))

    assert proc.returncode == 9, (
        f"premise: the subprocess must die at the crash point with `os._exit(9)`; got "
        f"{proc.returncode}. stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )
    assert world.read_text(encoding="utf-8").count("effect") == 1, (
        "premise: the world effect must really have happened before the crash"
    )

    files = _durable_files(run_home)
    assert files, (
        "DURABILITY_GAP (A/B) is back: a run performed a real world effect, reached STARTED, and "
        "died; the durable root holds no files at all, so a second process cannot learn that the "
        "attempt was ever started."
    )

    # The second process's view of the first process's history — the whole point.
    log = _log("r5-red")
    records = log.attempt_records()
    assert [r.attempt_id for r in records] == [crashed["attempt_id"]], (
        f"the durable history does not carry the attempt the dying process reported: "
        f"{[r.attempt_id for r in records]} vs {crashed['attempt_id']!r}"
    )
    assert records[0].started and records[0].unsettled, (
        f"the durable record must say the attempt was STARTED and is not settled: {records[0]}"
    )
    assert records[0].tool_id == "journal-append"
    assert records[0].effect_class.value == "NON_IDEMPOTENT_COMMAND"
    log.close()


def test_c_an_effect_before_settlement_recovers_as_unknown_and_never_a_retry(
    tmp_path, run_home_env
) -> None:
    """§17/§24: the crash window becomes `UNKNOWN`, and a non-idempotent effect is not replayed."""
    from zonghe_runtime.runtime import decide_after_crash

    proc, _run_home, _world, _sidecar = _spawn(tmp_path, crash_at="C4")
    assert proc.returncode == 9

    log = _log("r5-red")
    pending = log.unsettled_attempts()
    assert pending, "the crashed attempt must be visible as unsettled in the durable history"

    decision = decide_after_crash(pending[0])
    assert decision.action == "mark_OUTCOME_UNKNOWN", (
        f"a started non-idempotent attempt must be settled as OUTCOME_UNKNOWN, not {decision.action!r}"
    )
    assert decision.auto_replay_allowed is False, (
        "§24: NON_IDEMPOTENT + UNKNOWN must never auto-replay — the effect may already have happened"
    )
    assert decision.requires_human is True
    assert decision.effect_class.value == "NON_IDEMPOTENT_COMMAND"
    log.close()


# ======================================================================================
# D — the attempt sequence continues rather than restarting
# ======================================================================================


def test_d_a_restarted_run_continues_the_attempt_sequence(tmp_path, run_home_env) -> None:
    """§60: `next_attempt_number` comes from durable history, so a retry cannot masquerade.

    The class is `IDEMPOTENT_COMMAND` on purpose: its policy is `RECONCILE_BY_PROBE`, so a probe may
    settle the crashed attempt and the run may legitimately continue. A `NON_IDEMPOTENT_COMMAND`
    crash cannot continue at all — its policy is a human's — and that is B8's subject, not this one.
    """
    proc, _run_home, _world, sidecar = _spawn(
        tmp_path, crash_at="C3", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9
    crashed = json.loads(sidecar.read_text(encoding="utf-8"))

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
    from zonghe_runtime.runtime import ProbeRegistry, RecoveryStatus, recover
    from zonghe_runtime.runtime.authorizer import ActionAuthorizer
    from zonghe_runtime.runtime.broker import Broker
    from zonghe_runtime.runtime.loop import RuntimeLoop

    # §20 — recovery first. The durable history holds an unsettled attempt, so the loop *refuses* to
    # continue without a recorded recovery; that guard is `RuntimeLoop._require_recovery`, and this
    # test is one of the places it is exercised rather than described. The probe settles the attempt,
    # which is what makes continuing legal.
    log = _log("r5-red")
    settle_core = FakeCore()
    settle_core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]

    class _Probe:
        def probe(self, record):  # noqa: ANN001
            from zonghe_runtime.runtime import ProbeObservation, ProbeVerdict

            return ProbeObservation(verdict=ProbeVerdict.LANDED, reason="observed the mark")

    report = recover(
        run_id="r5-red",
        core=settle_core,
        log=log,
        probes=ProbeRegistry({"journal-append": _Probe()}),
        holder="recoverer-d",
    )
    assert report.status is RecoveryStatus.RECOVERED, (
        f"premise: recovery must settle the crashed attempt before the loop may continue: "
        f"{report.status} {report.notes}"
    )
    log.close()

    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="journal-append",
                effect_class=EffectClass.IDEMPOTENT_COMMAND,
                permission_class=PermissionClass.COMMAND,
            ),
        )
    )
    tools = DeterministicToolAdapter(effects={})
    loop = RuntimeLoop(
        core=core,
        adapter=ScriptedModelAdapter(
            [
                ScriptedTurn(
                    proposal=Proposal(
                        kind=ProposalKind.TOOL_CALL, action="journal-append", args_digest="body-2"
                    )
                )
                for _ in range(2)
            ]
        ),
        broker=Broker(registry=registry, authorizer=ActionAuthorizer(core=core), adapter=tools),
        config=SchedulerConfig(max_turns=2, repeated_step_limit=3),
        durable=True,
    )
    loop.run(spec_ref="spec-r5", run_id="r5-red", start_wall_time=0.0)
    issued = [
        c.entry.detail.split()[1]
        for c in loop.last_log
        if c.entry.kind.value == "ACTION_PROPOSED" and c.entry.detail.startswith("STARTED")
    ]

    # **The newest STARTED, not the first.** A durable log replays the crashed process's entries too
    # — that is what makes it durable — so `last_log` is cumulative and `issued[0]` is the *previous*
    # process's attempt. The question this control asks is what *this* process dispatched.
    assert issued and issued[-1] != crashed["attempt_id"], (
        f"§60: the crashed process dispatched {crashed['attempt_id']!r} and the restarted run must "
        f"not reissue it — got {issued[-1:]!r}. The sequence is seeded from durable history, so a "
        f"retry is a NEW attempt linked to the uncertain one rather than a reuse of its id."
    )
    assert issued[-1].endswith("att-2"), f"expected the next ordinal, got {issued[-1:]!r}"


# ======================================================================================
# E/§47 — R3-OBS-1's producer, and the term's disappearance
# ======================================================================================


def test_e_r3_obs_1_producer_exists_and_the_term_disappears_after_settlement(
    tmp_path, run_home_env
) -> None:
    """§47: one `UNSETTLED_RUNTIME_WORK` with the Runtime source, gone after a durable settlement."""
    from fakecore import FakeCore
    from zonghe_runtime.runtime import ProbeObservation, ProbeRegistry, ProbeVerdict, recover
    from zonghe_runtime.runtime.frontier import FrontierTermKind, TermSource

    proc, _run_home, _world, _sidecar = _spawn(
        tmp_path, crash_at="C4", effect_class="IDEMPOTENT_COMMAND"
    )
    assert proc.returncode == 9

    class _Probe:
        """A declared probe that observes the world: the mark is there, so the effect landed."""

        def probe(self, record):  # noqa: ANN001
            return ProbeObservation(
                verdict=ProbeVerdict.LANDED,
                evidence={"attempt_id": record.attempt_id, "tool": record.tool_id},
                reason="observed the mark",
            )

    log = _log("r5-red")

    def _authority() -> FakeCore:
        """A **fresh** authority fixture per recovery call.

        Not a convenience: `FakeCore.lease` models one lease per run, so a second recovery through the
        *same* fixture is refused with `STALE_LEASE` — which is correct Core-like behaviour and would
        make this control measure the lease instead of the producer. Each call here stands for a
        separate process's view of Core. The honest limit that leaves: the fixture cannot model
        Core's lease state *across* processes, so the cross-process half of §37 is exercised against
        the Runtime's own writer claim (see `test_r5_scenarios.py`) and recorded as a residual.
        """
        core = FakeCore()
        core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]
        return core

    # First recovery, with no probe declared: the policy permits one, there is none, so the outcome
    # stays unknown and the term stays.
    first = recover(run_id="r5-red", core=_authority(), log=log, holder="recoverer-a")
    # The declaration is what the policy consults: `RECONCILE_BY_PROBE` says "a probe can be asked",
    # and with none registered the answer is *unknown* rather than a guess (§22).
    terms = [t for t in first.frontier.terms if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK]
    assert len(terms) == 1, (
        f"§18/§47: exactly one UNSETTLED_RUNTIME_WORK term is expected for one unsettled attempt; "
        f"got {[(t.kind.value, t.key) for t in first.frontier.terms]}"
    )
    assert terms[0].source is TermSource.RUNTIME, "§19: the term's source stays RUNTIME, not Core"
    assert terms[0].key.startswith("unsettled-attempt:"), terms[0].key
    assert first.requires_human, "an unknown outcome with no probe resolves to a human, not to a guess"
    assert first.unsettled, "the attempt is still unsettled — nothing decided it"

    # Now the run declares a probe. The same unsettled attempt settles, and the term goes.
    probes = ProbeRegistry({"journal-append": _Probe()})
    second = recover(run_id="r5-red", core=_authority(), log=log, probes=probes, holder="recoverer-b")
    assert [(s.attempt_id, s.outcome) for s in second.settlements] == [
        ("r5-red:att-1", "applied")
    ], f"the probe observed the effect; settlement should be `applied`: {second.settlements}"
    remaining = [t for t in second.frontier.terms if t.kind is FrontierTermKind.UNSETTLED_RUNTIME_WORK]
    assert remaining == [], (
        f"§47: the term must disappear once the attempt is durably settled; still present: "
        f"{[t.key for t in remaining]}"
    )
    assert second.status.value == "RECOVERED", second.status
    log.close()


# ======================================================================================
# F/G — the canonical task-authority seam
# ======================================================================================


def test_f_the_task_authority_projection_exists_and_is_askable() -> None:
    """§5/§78: the Runtime side of the approved projection exists and is reachable."""
    from zonghe_runtime.abi import ViewName, ViewRequest
    from zonghe_runtime.runtime.core_client import CoreClient

    assert "TASK_AUTHORITY" in {member.value for member in ViewName}
    with pytest.raises(Exception):
        ViewRequest(what="NOT_A_VIEW")  # the enum is still closed
    surface = {name for name in dir(CoreClient) if not name.startswith("_")}
    assert {"task_authority", "lease"} <= surface, surface


def test_g_a_core_origin_snapshot_is_produced_by_the_seam_not_by_the_caller() -> None:
    """§7 TA-NC4 / §8: only a Core response may produce a Core-origin snapshot.

    The load-bearing half is the negative one: a *local* qualification snapshot must not be able to
    serve as the recovery source. It is unrepresentable here because the local snapshot's origin is
    `RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT` and the projection's `origin` is a fixed `Literal["CORE"]`
    — so a recovery that used the local one would be visibly using it.
    """
    from fakecore import FakeCore
    from zonghe_runtime.runtime import TaskAuthoritySnapshot

    core = FakeCore()
    core.state.spec_ref = "spec-canonical"
    core.state.task_criteria = [("C-1", "the journal has one mark", "read_file")]
    core.state.must_not_modify = ["no-second-mark"]

    projection = core.task_authority(authority_epoch=0).require()
    assert projection.origin == "CORE"
    assert projection.spec_ref == "spec-canonical"

    local = TaskAuthoritySnapshot(spec_ref="spec-local", spec_version=1, authority_revision="rev-1")
    assert local.origin == "RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT"
    assert local.origin != projection.origin, (
        "§8: the two origins must be distinguishable, or a fixture could be promoted to authority"
    )


def test_the_recovery_uses_the_core_projection_and_blocks_when_it_is_unavailable(
    tmp_path, run_home_env
) -> None:
    """§29/§80: recovery re-reads Z1 from Core, and an unavailable projection blocks it.

    Nothing here consults a snapshot, a previous prompt or model memory: the only source is the
    projection, and when the projection is withheld the recovery stops with a typed status rather
    than proceeding on a fallback.
    """
    from fakecore import FakeCore
    from zonghe_runtime.runtime import RecoveryStatus, recover

    proc, _run_home, _world, _sidecar = _spawn(tmp_path, crash_at="C3")
    assert proc.returncode == 9

    log = _log("r5-red")
    unavailable_core = FakeCore()
    unavailable_core.state.task_authority_unavailable = True
    blocked = recover(run_id="r5-red", core=unavailable_core, log=log, holder="recoverer-c")
    assert blocked.status is RecoveryStatus.BLOCKED_AUTHORITY_UNAVAILABLE, blocked.status
    assert blocked.authority is None
    assert blocked.notes and "TASK_AUTHORITY" in blocked.notes[0], blocked.notes

    assert "spec-" not in json.dumps([n for n in blocked.notes]), (
        "no fallback source may appear in a blocked recovery's report"
    )
    log.close()
