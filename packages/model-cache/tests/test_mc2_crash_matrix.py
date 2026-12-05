"""MC2 test family 10 -- crash matrix (C1-C5), with REAL process kills.

Each point is exercised by killing a subprocess with `os._exit`, so the transaction is abandoned by
the operating system rather than unwound by Python. That is the only way to prove the atomicity claim
honestly: catching an exception in-process would still run `finally` blocks and could still COMMIT.

Expected: C1-C4 publish nothing; C5 publishes a HIT. Retrying after any point is safe and
idempotent, and no lock survives process exit.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import NS_MC2_A, make_store_request

from zonghe_model_cache import DurableResponseStore, LookupOutcome, build_durable_entry

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER = REPO_ROOT / "tools" / "mc2_crash_worker.py"

#: The tool must not exist for the test to be meaningful.
pytestmark = pytest.mark.skipif(not WORKER.exists(), reason="crash worker not present")

#: Points where the transaction has NOT committed: nothing may be visible afterwards.
BEFORE_COMMIT = ("C1_before_transaction", "C2_after_cas_insert", "C3_after_map_insert", "C4_before_commit")


def _run(store_path: Path, *, kill_at: str = "", report: Path | None = None, rationale: str = "done"):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    command = [
        sys.executable,
        str(WORKER),
        "--store", str(store_path),
        "--namespace", NS_MC2_A,
        "--rationale", rationale,
    ]
    if kill_at:
        command += ["--kill-at", kill_at]
    if report:
        command += ["--report", str(report)]
    return subprocess.run(command, capture_output=True, text=True, env=env, cwd=str(REPO_ROOT))


def _counts(store_path: Path) -> tuple[int, int]:
    connection = sqlite3.connect(str(store_path))
    try:
        entries = connection.execute("SELECT COUNT(*) FROM cas_entries").fetchone()[0]
        mappings = connection.execute("SELECT COUNT(*) FROM request_map").fetchone()[0]
    finally:
        connection.close()
    return entries, mappings


@pytest.mark.parametrize("point", BEFORE_COMMIT)
def test_no_hit_is_published_when_killed_before_commit(store_root, point: str) -> None:
    """C1-C4: the transaction never commits, so no mapping may be visible."""
    path = store_root / f"crash-{point}.sqlite3"
    DurableResponseStore(path)  # initialize the store first

    completed = _run(path, kill_at=point)
    assert completed.returncode == 42, f"worker should have died at {point}: {completed.stderr[-400:]}"

    entries, mappings = _counts(path)
    assert mappings == 0, f"{point}: a mapping was published before COMMIT"
    assert entries == 0, f"{point}: a CAS entry survived a rollback"

    store = DurableResponseStore(path)
    assert store.lookup(make_store_request()).outcome == LookupOutcome.MISS


def test_c5_hit_exists_when_killed_after_commit(store_root) -> None:
    """C5: the transaction HAS committed, so the entry is durable even though the caller died."""
    path = store_root / "crash-C5.sqlite3"
    DurableResponseStore(path)

    completed = _run(path, kill_at="C5_after_commit")
    assert completed.returncode == 42, "worker should have died after commit"

    entries, mappings = _counts(path)
    assert mappings == 1, "C5: the committed mapping must survive the caller dying"
    assert entries == 1

    store = DurableResponseStore(path)
    assert store.lookup(make_store_request()).outcome == LookupOutcome.HIT


@pytest.mark.parametrize("point", BEFORE_COMMIT + ("C5_after_commit",))
def test_retry_after_crash_is_safe_and_idempotent(store_root, point: str) -> None:
    """Retrying after any crash point must be safe; after C5 it must be idempotent."""
    path = store_root / f"retry-{point}.sqlite3"
    DurableResponseStore(path)
    _run(path, kill_at=point)

    report = store_root / f"report-{point}.json"
    completed = _run(path, report=report)
    assert completed.returncode == 0, completed.stderr[-400:]
    status = json.loads(report.read_text(encoding="utf-8"))["status"]

    if point == "C5_after_commit":
        assert status == "IDEMPOTENT_SAME", "retry after a committed capture must be idempotent"
    else:
        assert status == "STORED", "retry after a rolled-back capture must store cleanly"

    entries, mappings = _counts(path)
    assert (entries, mappings) == (1, 1)


def test_no_lock_survives_process_death(store_root) -> None:
    """A killed writer must not leave the store locked against the next process."""
    path = store_root / "lock.sqlite3"
    DurableResponseStore(path)
    _run(path, kill_at="C4_before_commit")
    # If a lock survived, this open + write would block or fail.
    store = DurableResponseStore(path)
    result = store.capture(request=make_store_request(), response={
        "cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "after crash",
    })
    assert result.status == "STORED"
    assert store.lookup(make_store_request()).outcome == LookupOutcome.HIT


def test_crash_between_entry_and_mapping_leaves_no_orphan_mapping(store_root) -> None:
    """C2: the CAS row exists in an aborted transaction; the rollback must remove it too."""
    path = store_root / "orphan.sqlite3"
    DurableResponseStore(path)
    _run(path, kill_at="C2_after_cas_insert")
    entries, mappings = _counts(path)
    assert entries == 0, "an aborted CAS insert must not persist"
    assert mappings == 0


def test_worker_without_kill_stores_normally(store_root) -> None:
    """Control: the worker harness itself is sound, so the crash results are not an artifact."""
    path = store_root / "control.sqlite3"
    DurableResponseStore(path)
    report = store_root / "control-report.json"
    completed = _run(path, report=report)
    assert completed.returncode == 0
    assert json.loads(report.read_text(encoding="utf-8"))["status"] == "STORED"
