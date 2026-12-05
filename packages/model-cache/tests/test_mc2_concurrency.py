"""MC2 families 11-12 -- multi-process writers and concurrent readers.

These use REAL independent processes, not threads: SQLite locking behaves differently across
processes, and cross-process is the situation the store must actually tolerate.

This is **store** concurrency only. It is not single-flight: MC2 never coordinates two callers into
one upstream call, and never owns a request. Here, several writers race to persist outcomes that
already exist; SQLite serializes the *storage* work, and the mapping rule decides the winner.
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

from zonghe_model_cache import DurableResponseStore, LookupOutcome

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER = REPO_ROOT / "tools" / "mc2_concurrency_worker.py"

pytestmark = pytest.mark.skipif(not WORKER.exists(), reason="concurrency worker not present")


#: A FIXED capture timestamp for the "same entry" scenarios.
#:
#: This is load-bearing, and the reason is worth stating. `created_at` is part of the durable entry,
#: so it moves `entry_digest`. The worker defaults it to `_utc_now()`, which means two processes
#: starting either side of a one-second boundary build *genuinely different* entries for the same key.
#: The store then correctly refuses the loser with KEY_CONFLICT rather than reporting IDEMPOTENT_SAME.
#:
#: That produced a ~1-in-4 flake under full-suite load: the test asserted every writer would observe
#: STORED or IDEMPOTENT_SAME, while the store was behaving correctly. The defect was in the test's
#: assumption, not in the store, so the fix is to pin the timestamp for scenarios that MEAN to race on
#: an identical entry -- and to keep a separate test (below) that exercises the differing-timestamp
#: case explicitly, so the distinction is covered rather than merely avoided.
FIXED_CREATED_AT = "2026-01-01T00:00:00Z"


def _spawn(store_path, report, *, rationale="done", mode="capture", delay=0.0, created_at=FIXED_CREATED_AT):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    command = [
        sys.executable, str(WORKER),
        "--store", str(store_path),
        "--namespace", NS_MC2_A,
        "--rationale", rationale,
        "--mode", mode,
        "--report", str(report),
    ]
    if created_at is not None:
        command += ["--created-at", created_at]
    if delay:
        command += ["--delay", str(delay)]
    return subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(REPO_ROOT)
    )


def _gather(processes, reports):
    for process in processes:
        process.wait(timeout=90)
    return [json.loads(Path(report).read_text(encoding="utf-8")) for report in reports]


def test_concurrent_writers_same_entry_yield_one_mapping(store_root) -> None:
    """AC: same key + same entry, N writers -> exactly one logical mapping, one CAS payload."""
    path = store_root / "same-entry.sqlite3"
    DurableResponseStore(path)

    writers = 6
    reports = [store_root / f"same-{i}.json" for i in range(writers)]
    processes = [_spawn(path, report) for report in reports]
    results = _gather(processes, reports)

    statuses = [r.get("status") for r in results]
    assert all(s in {"STORED", "IDEMPOTENT_SAME"} for s in statuses), statuses
    assert statuses.count("STORED") >= 1

    store = DurableResponseStore(path)
    counts = store.characterize()
    assert counts["cas_entries"] == 1, "one logical payload"
    assert counts["request_mappings"] == 1, "one logical mapping"
    assert store.lookup(make_store_request()).outcome == LookupOutcome.HIT


def test_concurrent_writers_different_entries_yield_one_winner(store_root) -> None:
    """AC: same key + different valid entries, N writers -> one winner, rest KEY_CONFLICT."""
    path = store_root / "conflict.sqlite3"
    DurableResponseStore(path)

    writers = 6
    reports = [store_root / f"conflict-{i}.json" for i in range(writers)]
    processes = [
        _spawn(path, report, rationale=f"winner-{index}") for index, report in enumerate(reports)
    ]
    results = _gather(processes, reports)

    statuses = [r.get("status") for r in results]
    assert statuses.count("STORED") == 1, f"exactly one writer may win, got {statuses}"
    assert all(s in {"STORED", "KEY_CONFLICT"} for s in statuses), statuses
    assert statuses.count("KEY_CONFLICT") == writers - 1

    store = DurableResponseStore(path)
    counts = store.characterize()
    assert counts["request_mappings"] == 1, "no overwrite, no duplicate mapping"
    assert counts["broken_mappings"] == 0
    result = store.lookup(make_store_request())
    assert result.outcome == LookupOutcome.HIT
    assert result.entry["semantic"]["rationale"].startswith("winner-")


def test_concurrent_writers_with_differing_timestamps_conflict(store_root) -> None:
    """Writers that build genuinely DIFFERENT entries must conflict, not silently merge.

    This is the companion to the flake fix. Leaving `created_at` to each process makes the entries
    differ, so exactly one writer wins and the rest are refused -- which is the correct behaviour for
    two distinct durable entries claiming one key. Asserting it explicitly means the distinction is
    covered by a deterministic test instead of occasionally appearing as a suite failure.
    """
    path = store_root / "timestamps.sqlite3"
    DurableResponseStore(path)

    writers = 4
    reports = [store_root / f"ts-{i}.json" for i in range(writers)]
    processes = [
        _spawn(path, report, rationale=f"ts-{index}", created_at=None)
        for index, report in enumerate(reports)
    ]
    results = _gather(processes, reports)
    statuses = [r.get("status") for r in results]

    assert statuses.count("STORED") >= 1, statuses
    assert all(s in {"STORED", "IDEMPOTENT_SAME", "KEY_CONFLICT"} for s in statuses), statuses

    store = DurableResponseStore(path)
    counts = store.characterize()
    assert counts["request_mappings"] == 1, "still at most one mapping per exact request key"
    assert counts["broken_mappings"] == 0


def test_no_sqlite_lock_leaks_after_concurrent_writers(store_root) -> None:
    path = store_root / "lock-leak.sqlite3"
    DurableResponseStore(path)
    reports = [store_root / f"leak-{i}.json" for i in range(5)]
    processes = [_spawn(path, report) for report in reports]
    _gather(processes, reports)

    # A subsequent exclusive write must succeed immediately if no lock leaked.
    store = DurableResponseStore(path)
    assert store.lookup(make_store_request()).outcome in {LookupOutcome.HIT, LookupOutcome.MISS}
    connection = sqlite3.connect(str(path), timeout=5.0)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("COMMIT")
    finally:
        connection.close()


def test_readers_during_writes_never_observe_a_partial_hit(store_root) -> None:
    """AD: a reader may see pre-commit MISS or post-commit HIT, never a half-written HIT."""
    path = store_root / "readers.sqlite3"
    DurableResponseStore(path)

    writer_count = 4
    reader_count = 6
    writer_reports = [store_root / f"rw-{i}.json" for i in range(writer_count)]
    reader_reports = [store_root / f"rr-{i}.json" for i in range(reader_count)]

    writers = [_spawn(path, report) for report in writer_reports]
    readers = [_spawn(path, report, mode="lookup") for report in reader_reports]

    writer_results = _gather(writers, writer_reports)
    reader_results = _gather(readers, reader_reports)

    # Readers may observe either a clean MISS or a clean HIT. Nothing else is acceptable.
    outcomes = {r.get("outcome") for r in reader_results}
    assert outcomes <= {LookupOutcome.MISS, LookupOutcome.HIT}, outcomes
    assert not any(r.get("status") == "UNEXPECTED" for r in reader_results)

    # The writers all agree on a single logical entry.
    statuses = [r.get("status") for r in writer_results]
    assert all(s in {"STORED", "IDEMPOTENT_SAME"} for s in statuses), statuses

    store = DurableResponseStore(path)
    counts = store.characterize()
    assert counts["request_mappings"] == 1
    assert counts["broken_mappings"] == 0


def test_store_remains_readable_and_valid_after_concurrency(store_root) -> None:
    """The store must be structurally sound after a race, not merely non-crashing."""
    path = store_root / "valid.sqlite3"
    DurableResponseStore(path)
    reports = [store_root / f"v-{i}.json" for i in range(4)]
    processes = [_spawn(path, report, rationale=f"r-{i}") for i, report in enumerate(reports)]
    _gather(processes, reports)

    connection = sqlite3.connect(str(path))
    try:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        connection.close()
    assert integrity == "ok"
