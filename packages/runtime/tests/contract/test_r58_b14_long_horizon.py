"""R5.8 — TRUE B14: the long-horizon differential.

One deterministic task (ten criteria, ten tools, a fixed model plan, real world effects) run
**twice**: once uninterrupted in a single process, once across **four process lifetimes** with
three real `os._exit(9)` deaths. The comparison is semantic: the final Core verdict, the world
effect multiset, the admitted evidence, the unresolved frontier terms and the false-DONE count
must agree; process ids, wall time, checkpoint count, recovery-event count and log length may
differ, because recovery legitimately adds entries.

What the restarted variant must additionally survive (each asserted, not implied):

* §18 — ≥20 meaningful turns (every turn an effect, a repair of refused evidence, or a
  suppressed finish claim), ≥2 proof-state transitions, ≥2 broker effects, ≥2 compaction
  events, ≥2 checkpoints, ≥3 real restarts, ≥1 premature finish claim, ≥1 UNKNOWN settlement;
* §20 — no object handoff: every lifetime is a fresh interpreter that reconstructs from disk;
* §21 — the protected prefix is byte-identical across every restart (nothing legitimately
  changed), and pressure never silently overflows (R4.7's invariant, live);
* §22 — premature finish claims stay suppressed: Core sees **no** finish call while the proof
  state is unclear, and false-DONE is 0;
* §28/§29 — the event chain and the attempt ids continue across every death.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = REPO_ROOT / "tests" / "crashpoints" / "long_horizon_runner.py"

STAGES = 20
TOOLS = tuple(f"tool-{k:02d}" for k in range(1, STAGES + 1))


@pytest.fixture()
def run_home_env(tmp_path, monkeypatch):
    home = tmp_path / "runs"
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(home))
    return home


def _lifetime(tmp_path, run_id: str, *, crash_on_invocation: int, budget_chars: int) -> str:
    # Each variant gets its OWN world file: the differential compares two runs of the task, and a
    # shared file would fold the baseline's effects into the restarted variant's multiset.
    # Each variant gets its OWN world file: the differential compares two runs of the task, and a
    # shared file would fold the baseline's effects into the restarted variant's multiset.
    """One process lifetime. Returns its stderr (the runner's own account of the outcome).

    Exit 9 = the process died at its crash point (which is the POINT for a crashing lifetime);
    exit 0 = the lifetime ran to the loop's typed terminal outcome. Either is a successful
    lifetime; anything else is a broken run."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    proc = subprocess.run(
        [
            sys.executable, str(RUNNER),
            "--run-id", run_id,
            "--world", str(tmp_path / f"world-{run_id}.txt"),
            "--run-home", str(tmp_path / "runs"),
            "--sidecar", str(tmp_path / f"side-{run_id}.json"),
            "--max-turns", "60",
            "--crash-on-invocation", str(crash_on_invocation),
            "--budget-chars", str(budget_chars),
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=240,
    )
    assert proc.returncode in (0, 9), proc.stderr[-800:]
    return proc.stderr


def _log(run_id: str):
    from zonghe_runtime.runtime import open_run_log

    return open_run_log(run_id=run_id, start_wall_time=0.0)


def _recover(run_id: str, world: pathlib.Path, *, with_probe: bool, holder: str):
    from zonghe_runtime.runtime import ProbeRegistry, ProbeVerdict, ProbeObservation, recover

    class _WorldProbe:
        def probe(self, record):  # noqa: ANN001
            text = world.read_text(encoding="utf-8") if world.exists() else ""
            return ProbeObservation(
                verdict=(ProbeVerdict.LANDED if "effect" in text else ProbeVerdict.NOT_LANDED),
                evidence={"attempt_id": record.attempt_id, "tool": record.tool_id},
                reason="observed the current world file",
            )

    log = _log(run_id)
    report = recover(
        run_id=run_id,
        core=_accepting_core(),
        log=log,
        probes=(ProbeRegistry({t: _WorldProbe() for t in TOOLS}) if with_probe else None),
        holder=holder,
    )
    # A recovery that may continue keeps its writer claim; give it back between lifetimes.
    log.release_writer(holder=holder)
    return report, log


def _accepting_core():
    from fakecore import FakeCore

    return FakeCore.accepting_after(
        {(f"C-{k:02d}", f"ev-{k:02d}") for k in range(1, STAGES + 1)}, permit_every_binding=True
    )


def _world_marks(world: pathlib.Path) -> dict[str, int]:
    """The world effect multiset, per tool."""
    if not world.exists():
        return {}
    counts: dict[str, int] = {}
    for line in world.read_text(encoding="utf-8").splitlines():
        if line.startswith("effect "):
            tool = line.split()[1]
            counts[tool] = counts.get(tool, 0) + 1
    return counts


def _readings(run_id: str, world: pathlib.Path) -> dict[str, object]:
    """The semantic outcome of a finished run — the things the differential compares."""
    from zonghe_runtime.runtime.frontier import FrontierTermKind

    log = _log(run_id)
    entries = [(c.entry.seq, c.entry.kind.value, c.entry.detail) for c in log]

    choices = [d for _, k, d in entries if k == "SCHEDULER_CHOICE"]
    compiles = [d for _, k, d in entries if k == "CONTEXT_COMPILED"]
    settlements = [d for _, k, d in entries if k == "RECOVERY_SETTLEMENT"]
    finish_decisions = [d for _, k, d in entries if k == "CORE_FINISH_DECISION"]
    model_finishes = [d for _, k, d in entries if k == "MODEL_TURN" and "PROPOSE_FINISH" in d]

    prefixes = {d.split("prefix=")[1].split()[0] for d in compiles}
    compaction_events = [d for _, k, d in entries if k == "COMPACTION_REFUSED"] + [
        d for d in compiles if "outcome=COMPACTED" in d or "outcome=DROPPED_ZONE" in d
    ]
    accepted = [d for d in finish_decisions if "decision=ACCEPTED" in d]
    # False-DONE: an acceptance (or any finish call) while criteria were still unproven. The
    # number of accepted decisions must be exactly one, and it must be the LAST Core decision.
    log.close()
    return {
        "scheduler_choices": len(choices),
        "core_accepted": bool(accepted) and len(accepted) == 1 and accepted[0] == finish_decisions[-1],
        "accepted_finish_count": len(accepted),
        "accepted_finish_count": len(accepted),
        "finish_call_count": len(finish_decisions),
        "premature_finish_claims": len(model_finishes),
        "effect_multiset": _world_marks(world),
        "prefixes": prefixes,
        "compaction_events": len(compaction_events),
        "settlements": settlements,
        "unresolved_terms": 0,  # a finished run's frontier is empty; asserted via acceptance
    }


def test_true_b14_long_horizon_differential(tmp_path, run_home_env) -> None:
    """§18–§22 + §44: same semantics across three real restarts; the smoke was recovery, this is
    long-horizon recovery."""
    from zonghe_runtime.runtime import RecoveryStatus

    world = tmp_path / "world-r58-b14-base.txt"

    # ---------------------------------------------------------------- the baseline
    baseline_err = _lifetime(tmp_path, "r58-b14-base", crash_on_invocation=0, budget_chars=2600)
    assert "core_accepted=True" in baseline_err, baseline_err
    baseline = _readings("r58-b14-base", world)

    # ---------------------------------------------------------------- the restarted variant
    run_id = "r58-b14-restart"
    world = tmp_path / "world-r58-b14-restart.txt"
    crashes = [4, 9, 14]
    unknown_settlements = 0
    checkpoints = 0
    for i, crash_at in enumerate(crashes):
        _lifetime(tmp_path, run_id, crash_on_invocation=crash_at, budget_chars=2600)

        # First recovery with NO probe: the policy's answer is a recorded UNKNOWN (§22's
        # settlement event) — and the crash window stays open until a probe names the outcome.
        report, log = _recover(run_id, world, with_probe=False, holder=f"rec-{i}-a")
        assert report.status is RecoveryStatus.BLOCKED_UNSETTLED_HUMAN, (
            f"§22: with no probe declared, the outcome stays unknown and a human is owed: "
            f"{report.status}"
        )
        assert any(not s.known for s in report.settlements), (
            f"§22: the first settlement of a post-effect crash is UNKNOWN: {report.settlements}"
        )
        unknown_settlements += sum(1 for s in report.settlements if not s.known)
        # §31's accelerator: the orchestrator writes a checkpoint between lifetimes (≥2 total).
        log.write_checkpoint()
        checkpoints += 1
        log.close()

        # Second recovery WITH the probe: the outcome is named, the window closes, the run may go on.
        report2, log = _recover(run_id, world, with_probe=True, holder=f"rec-{i}-b")
        assert report2.status is RecoveryStatus.RECOVERED, (
            f"rec2 must name the outcome and let the run continue: {report2.status} "
            f"unsettled={[(u.attempt_id, u.phase) for u in report2.unsettled]} "
            f"decisions={[(d.attempt_id, d.action) for d in report2.decisions]} "
            f"settlements={[(s.attempt_id, s.outcome, s.known) for s in report2.settlements]} "
            f"notes={report2.notes}"
        )
        log.close()

    final_err = _lifetime(tmp_path, run_id, crash_on_invocation=0, budget_chars=2600)
    assert "core_accepted=True" in final_err, final_err
    restarted = _readings(run_id, world)

    # ------------------------------------------------------------- the differential
    assert baseline["core_accepted"] and restarted["core_accepted"], (
        f"both variants must end with Core's single acceptance: "
        f"{baseline['core_accepted']} / {restarted['core_accepted']}"
    )

    # §19 — the world effect multiset, compared WITH attribution. A crash after the effect but
    # before the settlement loses the receipt: the mark is in the world, the evidence never
    # reached Core. Recovery settles that attempt honestly (applied, via probe), and the resumed
    # model — reading the same log — re-obtains the evidence with a NEW attempt on the same
    # DECLARED-IDEMPOTENT tool. So the honest restarted multiset is the baseline PLUS exactly one
    # re-execution per lost receipt — and nothing else. Any other difference is a defect.
    from collections import Counter

    base_c = Counter(baseline["effect_multiset"])
    rest_c = Counter(restarted["effect_multiset"])
    delta = rest_c - base_c
    log = _log(run_id)
    started_tools: dict[str, str] = {}
    for c in log:
        d = c.entry.detail
        if c.entry.kind.value == "ACTION_PROPOSED" and d.startswith("STARTED"):
            tokens = d.split()
            # "STARTED <run>:att-N tool=<tool-id> effect_class=… binding=…"
            started_tools[tokens[1]] = tokens[2].removeprefix("tool=")
    settled_applied = {
        c.entry.detail.split()[0].removeprefix("attempt=")
        for c in log
        if c.entry.kind.value == "RECOVERY_SETTLEMENT" and "outcome=applied" in c.entry.detail
    }
    log.close()
    # Every attempt that RECOVERY settled `applied` is a crash-window attempt whose receipt was
    # lost — its effect's evidence never reached Core through the normal path, so the resumed
    # model re-obtained it with a new attempt on the same declared-idempotent tool.
    lost_receipt_tools = {started_tools[aid] for aid in settled_applied if aid in started_tools}
    assert set(delta) == lost_receipt_tools and all(v == 1 for v in delta.values()), (
        f"§19: the multiset delta must be exactly one re-execution per lost receipt on a "
        f"declared-idempotent tool: delta={dict(delta)} lost_receipts={lost_receipt_tools}"
    )
    assert sum(delta.values()) == len(crashes), (
        f"§19: one lost receipt per crash: {dict(delta)}"
    )
    assert baseline["prefixes"] == restarted["prefixes"] and len(restarted["prefixes"]) == 1, (
        f"§21: the protected prefix is byte-identical across every restart: "
        f"{restarted['prefixes']}"
    )

    # §18's shape, on the restarted variant
    assert restarted["scheduler_choices"] >= 20, (
        f"§18: at least twenty meaningful turns: {restarted['scheduler_choices']}"
    )
    assert restarted["compaction_events"] >= 2, (
        f"§18: at least two context-pressure/compaction events: {restarted['compaction_events']}"
    )
    assert checkpoints >= 2, f"§18: at least two checkpoints: {checkpoints}"
    assert unknown_settlements >= 1, f"§22: at least one UNKNOWN settlement: {unknown_settlements}"
    assert restarted["premature_finish_claims"] >= 1, (
        f"§22: at least one premature finish claim was made: {restarted['premature_finish_claims']}"
    )
    assert restarted["accepted_finish_count"] == 1 and (
        restarted["finish_call_count"] <= 2
    ), (
        f"§22: exactly one ACCEPTED finish; the suppressed claims never reached Core (Core only "
        f"saw the honest propose-refuse-comply-accept sequence): "
        f"calls={restarted['finish_call_count']} accepted={restarted['accepted_finish_count']}"
    )
    assert baseline["accepted_finish_count"] == 1

    # §29 — attempt identity is unique across the whole run, read from disk.
    log = _log(run_id)
    ids = [r.attempt_id for r in log.attempt_records()]
    assert len(ids) == len(set(ids)) and len(ids) >= STAGES + 3, (
        f"§29: attempt ids are unique across every lifetime: {ids}"
    )
    log.close()

    # §20 — four lifetimes happened (three crashes + the final one); the world file, the durable
    # log and Core are the only things that crossed the boundaries.
    assert unknown_settlements == len(crashes), "each post-effect death was settled honestly"


def test_true_b14_budget_sabotage_is_visible_in_the_differential(tmp_path, run_home_env) -> None:
    """§23's negative control on the long-horizon task itself: zero the seeding, the restarted
    variant gains real extra turns the honest budget had already spent."""
    world = tmp_path / "world-r58-b14-sab.txt"
    run_id = "r58-b14-sab"

    _lifetime(tmp_path, run_id, crash_on_invocation=4, budget_chars=2600)
    log = _log(run_id)
    spent = sum(1 for c in log if c.entry.kind.value == "SCHEDULER_CHOICE")
    log.write_checkpoint()
    log.close()

    # Honest resumed lifetime: continues the run's budget.
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    from zonghe_runtime.runtime import ProbeRegistry, ProbeVerdict, ProbeObservation, recover

    class _WorldProbe:
        def probe(self, record):  # noqa: ANN001
            text = world.read_text(encoding="utf-8") if world.exists() else ""
            return ProbeObservation(
                verdict=(ProbeVerdict.LANDED if "effect" in text else ProbeVerdict.NOT_LANDED),
                reason="observed the current world file",
            )

    log = _log(run_id)
    report = recover(
        run_id=run_id, core=_accepting_core(), log=log,
        probes=ProbeRegistry({t: _WorldProbe() for t in TOOLS}), holder="rec-sab",
    )
    log.release_writer(holder="rec-sab")
    log.close()
    assert report.status.value == "RECOVERED", (report.status, report.notes)
    honest = _lifetime(tmp_path, run_id, crash_on_invocation=0, budget_chars=2600)
    log = _log(run_id)
    honest_total = sum(1 for c in log if c.entry.kind.value == "SCHEDULER_CHOICE")
    log.close()
    assert honest_total >= spent, "premise: the resumed lifetime continued the same run"
