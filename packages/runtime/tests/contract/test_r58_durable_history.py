"""R5.8 — durable-history fail-closed controls (§30–§32), and the intentional asymmetry.

§28 proved the chain *continues* across a restart. These controls prove the chain **refuses**
when it is broken — and that the refusal is graded exactly as the brief's §31 rules:

* **checkpoint corruption → discard the checkpoint, replay the Log** (an accelerator's death costs
  startup time and nothing else);
* **Log corruption → STOP, fail closed** (the history is the truth; "replay what looks usable"
  is how a forged past becomes a resumed present).

Plus §32: an unsupported durable schema is refused with a typed error, never migrated by guesswork.

All corruption here is performed by opening the SQLite file directly — the same bytes a resumed
process would read — and every control expects the *open* (which is also the verification) to
raise rather than hand a loop a usable-looking lie.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import sqlite3

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = REPO_ROOT / "tests" / "crashpoints" / "run_and_die.py"


@pytest.fixture()
def run_home_env(tmp_path, monkeypatch):
    home = tmp_path / "runs"
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(home))
    return home


def _crashed_run(tmp_path, run_id: str) -> pathlib.Path:
    """One real process lifetime: C3 crash, durable STARTED left on disk. Returns the run home."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(REPO_ROOT / "src"), str(REPO_ROOT / "tests"))),
    }
    proc = subprocess.run(
        [sys.executable, str(RUNNER), "--run-id", run_id, "--world", str(tmp_path / "world.txt"),
         "--run-home", str(tmp_path / "runs"), "--crash-at", "C3",
         "--effect-class", "IDEMPOTENT_COMMAND", "--sidecar", str(tmp_path / f"{run_id}.json")],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120,
    )
    assert proc.returncode == 9, proc.stderr[-400:]
    return tmp_path / "runs"


def _db(run_home: pathlib.Path, run_id: str) -> pathlib.Path:
    return run_home / run_id / "run.db"


def _open_fails(run_home: pathlib.Path, run_id: str) -> str:
    """Opening the durable log must fail closed. Returns the reason text for the assertion."""
    from zonghe_runtime.runtime import open_run_log

    with pytest.raises(Exception) as excinfo:
        open_run_log(run_id=run_id, start_wall_time=0.0)
    return str(excinfo.value)


# ======================================================================================
# §30 — the four corruptions, each failing closed at open
# ======================================================================================


def test_log_corruption_altered_payload_fails_closed(tmp_path, run_home_env) -> None:
    """§30 A: an edited payload no longer hashes to its own chain digest."""
    run_home = _crashed_run(tmp_path, "r58-c-a")
    db = _db(run_home, "r58-c-a")
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE events SET detail = detail || ' FORGED' WHERE seq = 3")
    conn.commit()
    conn.close()

    reason = _open_fails(run_home, "r58-c-a")
    assert "digest" in reason.lower() or "chain" in reason.lower(), reason


def test_log_corruption_altered_previous_digest_fails_closed(tmp_path, run_home_env) -> None:
    """§30 B: a re-pointed `previous_digest` breaks the link to the past."""
    run_home = _crashed_run(tmp_path, "r58-c-b")
    db = _db(run_home, "r58-c-b")
    conn = sqlite3.connect(str(db))
    conn.execute(
        "UPDATE events SET previous_digest = '00000000000000000000000000000000' WHERE seq = 3"
    )
    conn.commit()
    conn.close()

    reason = _open_fails(run_home, "r58-c-b")
    assert "digest" in reason.lower() or "chain" in reason.lower(), reason


def test_log_corruption_disturbed_sequence_fails_closed(tmp_path, run_home_env) -> None:
    """§30 C: a duplicated/d disturbed seq is not a replayable history."""
    run_home = _crashed_run(tmp_path, "r58-c-c")
    db = _db(run_home, "r58-c-c")
    conn = sqlite3.connect(str(db))
    # Re-sequence the tail so the world of seqs no longer matches what was committed.
    conn.execute("UPDATE events SET seq = seq + 10 WHERE seq >= 3")
    conn.commit()
    conn.close()

    reason = _open_fails(run_home, "r58-c-c")
    assert reason != "", "the open must refuse, not replay a re-numbered past"


def test_log_corruption_truncated_middle_entry_fails_closed(tmp_path, run_home_env) -> None:
    """§30 D: a deleted committed middle entry leaves a hole the chain cannot paper over."""
    run_home = _crashed_run(tmp_path, "r58-c-d")
    db = _db(run_home, "r58-c-d")
    conn = sqlite3.connect(str(db))
    conn.execute("DELETE FROM events WHERE seq = 3")
    conn.commit()
    conn.close()

    reason = _open_fails(run_home, "r58-c-d")
    assert reason != "", "a history with a hole is not a history"


# ======================================================================================
# §31 — the asymmetry is intentional: checkpoint dies, history refuses
# ======================================================================================


def test_checkpoint_corruption_discards_while_log_corruption_refuses(tmp_path, run_home_env) -> None:
    """§31: the two degradations are graded differently, on purpose."""
    from zonghe_runtime.runtime import CheckpointVerdict, open_run_log, recover
    from fakecore import FakeCore

    run_home = _crashed_run(tmp_path, "r58-c-e")
    log = open_run_log(run_id="r58-c-e", start_wall_time=0.0)
    log.write_checkpoint()
    log.corrupt_checkpoint(field="last_event_digest", value="0000000000000000")
    log.close()

    # Checkpoint corruption: discard and continue — recovery still runs, still correct.
    log = open_run_log(run_id="r58-c-e", start_wall_time=0.0)
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    from zonghe_runtime.runtime import ProbeRegistry, ProbeVerdict, ProbeObservation

    class _Probe:
        def probe(self, record):  # noqa: ANN001
            return ProbeObservation(verdict=ProbeVerdict.NOT_LANDED, reason="no effect yet")

    report = recover(
        run_id="r58-c-e", core=core, log=log,
        probes=ProbeRegistry({"journal-append": _Probe()}), holder="recoverer-c-e",
    )
    assert report.checkpoint is not None
    assert report.checkpoint.verdict is CheckpointVerdict.DISCARDED
    assert report.status.value == "RECOVERED", (report.status, report.notes)
    log.release_writer(holder="recoverer-c-e")
    log.close()

    # Log corruption: the same run with one forged event fails closed. Not the same response.
    db = _db(run_home, "r58-c-e")
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE events SET detail = detail || ' FORGED' WHERE seq = 3")
    conn.commit()
    conn.close()
    reason = _open_fails(run_home, "r58-c-e")
    assert reason != ""


# ======================================================================================
# §32 — an unsupported schema refuses recovery; no migration by guesswork
# ======================================================================================


def test_unsupported_schema_version_refuses_to_recover(tmp_path, run_home_env) -> None:
    """§32: a future (or forged) schema version is a typed refusal, never a best-effort replay."""
    from zonghe_runtime.runtime.durability import SchemaVersionRefused

    run_home = _crashed_run(tmp_path, "r58-c-f")
    db = _db(run_home, "r58-c-f")
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE meta SET value = 'ZR-RUNS/999' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()

    from zonghe_runtime.runtime import open_run_log

    with pytest.raises(SchemaVersionRefused) as excinfo:
        open_run_log(run_id="r58-c-f", start_wall_time=0.0)
    assert "999" in str(excinfo.value), "the refusal names what it found and what it implements"
