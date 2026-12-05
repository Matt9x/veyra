"""R1-Q1 -- deterministic pre-commit reader visibility.

The MC2 concurrency campaign observed only clean states, but every recorded reader outcome was HIT.
That means pre-commit invisibility was never actually demonstrated: the readers happened to arrive after
the writer committed. Scheduling luck is not evidence.

This module forces the overlap. A writer process opens a transaction, inserts the CAS row and the request
mapping, then BLOCKS ON A BARRIER while the transaction stays open. A separate reader process then uses
the real production lookup path and must observe the PRE-COMMIT state.

Overlap is proven from phase markers written by the writer itself, not inferred from process launch
times: the assertions require the reader to have finished strictly before the recorded commit.

This control also depends on a real fix. The store open path originally issued BEGIN IMMEDIATE to apply
CREATE TABLE IF NOT EXISTS, so opening a store while a writer was mid-transaction failed with
STORE_UNAVAILABLE. Reads were always fine under WAL; the open path simply demanded a write lock it did
not need. It is now a read-only fast path for an already-initialized store, which is what lets a reader
participate during an open transaction at all.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from zonghe_model_cache import DurableResponseStore, LookupOutcome, entry_digest, response_digest

REPO_ROOT = Path(__file__).resolve().parents[1]
BARRIER_WRITER = REPO_ROOT / "tools" / "r1_barrier_writer.py"

NS = "ws-" + hashlib.sha256(b"C:/ws/barrier").hexdigest()[:32]

pytestmark = pytest.mark.skipif(not BARRIER_WRITER.exists(), reason="barrier writer not present")


def _request(namespace: str = NS) -> dict:
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": namespace,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "USER BYTES"},
        ],
        "stream": False,
    }


def _wait_for(path: Path, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)
    return False


def _phases(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def _phase_names(path: Path) -> list[str]:
    return [entry["phase"] for entry in _phases(path)]


def _spawn_writer(work: Path, store_path: Path, *, skip_entry_insert: bool = False):
    """Start the barrier writer; return (process, ready, release, phase_log)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    ready = work / "ready.json"
    release = work / "release"
    phase_log = work / "writer-phases.json"
    command = [
        sys.executable,
        str(BARRIER_WRITER),
        "--store", str(store_path),
        "--namespace", NS,
        "--ready-file", str(ready),
        "--release-file", str(release),
        "--phase-log", str(phase_log),
        "--timeout", "60",
    ]
    if skip_entry_insert:
        command.append("--skip-entry-insert")
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(REPO_ROOT)
    )
    return process, ready, release, phase_log


def test_pre_commit_reader_sees_miss_then_post_commit_reader_sees_hit(store_root, tmp_path) -> None:
    """The R1-Q1 control: deterministic overlap rather than a race.

    Requires the reader to run while the writer provably holds an uncommitted transaction, the
    pre-commit outcome to be exactly MISS, and a fresh post-commit reader to observe HIT with both
    digests verifying.
    """
    store_path = store_root / "barrier.sqlite3"
    DurableResponseStore(store_path)  # initialize before the writer starts

    work = tmp_path / "barrier"
    work.mkdir()
    process, ready, release, phase_log = _spawn_writer(work, store_path)

    try:
        assert _wait_for(ready), f"writer never reached the barrier; phases={_phase_names(phase_log)}"
        assert process.poll() is None, "writer must still be alive with the transaction open"

        phases_before = _phase_names(phase_log)
        assert phases_before[-1] == "holding_uncommitted", phases_before
        assert "committed" not in phases_before, "writer must not have committed yet"

        ready_payload = json.loads(ready.read_text(encoding="utf-8"))
        writer_holding_at = ready_payload["at"]

        # ---- PRE-COMMIT READER ----
        # A FRESH store handle opened while the writer transaction is open. This is the exact case
        # that previously failed with STORE_UNAVAILABLE.
        pre_store = DurableResponseStore(store_path)
        reader_started = time.time()
        pre_result = pre_store.lookup(_request())
        reader_finished = time.time()

        assert reader_started >= writer_holding_at, "reader must start after the writer began holding"
        assert process.poll() is None, "writer must STILL be uncommitted while the reader ran"
        assert not release.exists(), "the writer must not have been released yet"

        assert pre_result.outcome == LookupOutcome.MISS, (
            f"pre-commit reader must see MISS, saw {pre_result.outcome}: {pre_result.detail}"
        )
        assert pre_result.outcome != LookupOutcome.HIT, "an uncommitted write must never be a HIT"
        assert pre_result.outcome != LookupOutcome.CORRUPT_REFUSAL, (
            "an uncommitted transaction must not present as corruption; a reader sees the "
            "pre-commit state (MISS) or the post-commit state (HIT), never a torn one"
        )

        assert "committed" not in _phase_names(phase_log), "writer committed during the pre-commit read"

        # ---- RELEASE AND COMMIT ----
        release.write_text("go", encoding="utf-8")
        assert process.wait(timeout=60) == 0, process.stderr.read()[-400:]

        phases_after = _phases(phase_log)
        names_after = [entry["phase"] for entry in phases_after]
        assert "committed" in names_after, names_after
        commit_time = next(e["at"] for e in phases_after if e["phase"] == "committed")

        # ---- OVERLAP PROOF ----
        # The reader FINISHED before the commit happened. Temporal overlap established from the
        # writer own markers, not from launch ordering.
        assert reader_finished < commit_time, (
            f"no proven overlap: reader finished at {reader_finished}, commit at {commit_time}"
        )

        # ---- POST-COMMIT READER ----
        post_store = DurableResponseStore(store_path)
        post_result = post_store.lookup(_request())
        assert post_result.outcome == LookupOutcome.HIT

        # ---- SAME KEY, SAME ENTRY, BOTH DIGESTS VERIFY ----
        assert post_result.entry_digest == ready_payload["entry_digest"]
        assert response_digest(post_result.entry["semantic"]) == post_result.entry["response_digest"]
        assert entry_digest(post_result.entry) == post_result.entry_digest
    finally:
        if process.poll() is None:
            release.write_text("go", encoding="utf-8")
            process.wait(timeout=30)


def test_phase_markers_record_the_full_ordered_lifecycle(store_root, tmp_path) -> None:
    """The evidence artifact must show the whole ordered sequence."""
    store_path = store_root / "sequence.sqlite3"
    DurableResponseStore(store_path)

    work = tmp_path / "sequence"
    work.mkdir()
    process, ready, release, phase_log = _spawn_writer(work, store_path)
    try:
        assert _wait_for(ready)
        release.write_text("go", encoding="utf-8")
        assert process.wait(timeout=60) == 0
    finally:
        if process.poll() is None:
            release.write_text("go", encoding="utf-8")
            process.wait(timeout=30)

    names = _phase_names(phase_log)
    assert names == [
        "begun",
        "cas_inserted",
        "map_inserted",
        "holding_uncommitted",
        "released",
        "committed",
    ], names

    times = {entry["phase"]: entry["at"] for entry in _phases(phase_log)}
    assert times["begun"] <= times["cas_inserted"] <= times["map_inserted"]
    assert times["map_inserted"] <= times["holding_uncommitted"] <= times["released"]
    assert times["released"] <= times["committed"]


def test_reader_during_open_transaction_does_not_block_indefinitely(store_root, tmp_path) -> None:
    """Opening a store during an uncommitted write must be viable, not a lock timeout.

    This is the production-availability half of the finding: before the fix the open path took
    BEGIN IMMEDIATE and failed. It must now complete promptly.
    """
    store_path = store_root / "availability.sqlite3"
    DurableResponseStore(store_path)

    work = tmp_path / "availability"
    work.mkdir()
    process, ready, release, phase_log = _spawn_writer(work, store_path)
    try:
        assert _wait_for(ready)
        started = time.time()
        reader = DurableResponseStore(store_path)
        opened = time.time()
        result = reader.lookup(_request())
        finished = time.time()
        assert result.outcome == LookupOutcome.MISS
        assert (opened - started) < 10.0, f"store open took {opened - started:.2f}s during an open txn"
        assert (finished - started) < 10.0
    finally:
        release.write_text("go", encoding="utf-8")
        process.wait(timeout=60)
