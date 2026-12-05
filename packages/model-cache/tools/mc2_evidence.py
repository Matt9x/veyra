"""Produce the MC2 evidence artifacts the gate verdict reads.

Runs the crash matrix, the concurrency matrix and the independent verifier against fresh disposable
stores, and records the measured results. These are summaries of real runs, not restatements of
intent.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from reference import store_verifier  # noqa: E402

from zonghe_model_cache import DurableResponseStore, LookupOutcome  # noqa: E402

CRASH_WORKER = REPO_ROOT / "tools" / "mc2_crash_worker.py"
CONCURRENCY_WORKER = REPO_ROOT / "tools" / "mc2_concurrency_worker.py"

NS = "ws-" + hashlib.sha256(b"C:/ws/evidence").hexdigest()[:32]
BEFORE_COMMIT = ("C1_before_transaction", "C2_after_cas_insert", "C3_after_map_insert", "C4_before_commit")


def _worker_env() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run_crash(store_path: Path, point: str) -> int:
    return subprocess.run(
        [
            sys.executable,
            str(CRASH_WORKER),
            "--store", str(store_path),
            "--namespace", NS,
            "--kill-at", point,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(REPO_ROOT),
        env=_worker_env(),
    ).returncode


def _counts(store_path: Path) -> tuple[int, int]:
    connection = sqlite3.connect(str(store_path))
    try:
        entries = connection.execute("SELECT COUNT(*) FROM cas_entries").fetchone()[0]
        mappings = connection.execute("SELECT COUNT(*) FROM request_map").fetchone()[0]
    finally:
        connection.close()
    return entries, mappings


def _crash_matrix() -> dict:
    rows = []
    for point in BEFORE_COMMIT:
        root = Path(tempfile.mkdtemp(prefix="mc2-crash-"))
        path = root / "cache.sqlite3"
        DurableResponseStore(path)
        code = _run_crash(path, point)
        entries, mappings = _counts(path)
        rows.append({
            "point": point,
            "killed": code == 42,
            "cas_entries_after": entries,
            "mappings_after": mappings,
            "published_hit": mappings > 0,
        })

    root = Path(tempfile.mkdtemp(prefix="mc2-crash-c5-"))
    path = root / "cache.sqlite3"
    DurableResponseStore(path)
    code = _run_crash(path, "C5_after_commit")
    entries, mappings = _counts(path)
    c5 = {
        "point": "C5_after_commit",
        "killed": code == 42,
        "cas_entries_after": entries,
        "mappings_after": mappings,
        "published_hit": mappings > 0,
    }

    no_partial = all(not row["published_hit"] for row in rows) and c5["published_hit"]
    return {
        "artifact": "MC2-CRASH-MATRIX",
        "phase": "MC2",
        "method": (
            "Real process kills via os._exit in a subprocess worker, so transactions are abandoned by",
            "the OS rather than unwound by Python. No in-process exception can prove atomicity.",
        ),
        "before_commit": rows,
        "after_commit": c5,
        "no_partial_hit_proven": no_partial,
        "summary": {
            "points_tested": len(rows) + 1,
            "before_commit_published_nothing": all(not r["published_hit"] for r in rows),
            "after_commit_published_hit": c5["published_hit"],
        },
    }


def _concurrency() -> dict:
    # Same entry, many writers.
    root = Path(tempfile.mkdtemp(prefix="mc2-conc-same-"))
    path = root / "cache.sqlite3"
    DurableResponseStore(path)
    reports = [root / f"same-{i}.json" for i in range(6)]
    procs = [
        subprocess.Popen(
            [sys.executable, str(CONCURRENCY_WORKER), "--store", str(path), "--namespace", NS,
             "--report", str(report)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(REPO_ROOT),
            env=_worker_env(),
        )
        for report in reports
    ]
    for proc in procs:
        proc.wait(timeout=120)
    same_statuses = [json.loads(r.read_text(encoding="utf-8")).get("status") for r in reports]
    same_counts = _counts(path)

    # Different entries, many writers: exactly one winner.
    root2 = Path(tempfile.mkdtemp(prefix="mc2-conc-conflict-"))
    path2 = root2 / "cache.sqlite3"
    DurableResponseStore(path2)
    reports2 = [root2 / f"conflict-{i}.json" for i in range(6)]
    procs2 = [
        subprocess.Popen(
            [sys.executable, str(CONCURRENCY_WORKER), "--store", str(path2), "--namespace", NS,
             "--rationale", f"winner-{i}", "--report", str(report)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(REPO_ROOT),
            env=_worker_env(),
        )
        for i, report in enumerate(reports2)
    ]
    for proc in procs2:
        proc.wait(timeout=120)
    conflict_statuses = [json.loads(r.read_text(encoding="utf-8")).get("status") for r in reports2]
    conflict_counts = _counts(path2)

    # Readers racing writers: only clean MISS or clean HIT.
    root3 = Path(tempfile.mkdtemp(prefix="mc2-conc-rw-"))
    path3 = root3 / "cache.sqlite3"
    DurableResponseStore(path3)
    writer_reports = [root3 / f"w-{i}.json" for i in range(4)]
    reader_reports = [root3 / f"r-{i}.json" for i in range(6)]
    writer_procs = [
        subprocess.Popen(
            [sys.executable, str(CONCURRENCY_WORKER), "--store", str(path3), "--namespace", NS,
             "--report", str(report)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(REPO_ROOT),
            env=_worker_env(),
        )
        for report in writer_reports
    ]
    reader_procs = [
        subprocess.Popen(
            [sys.executable, str(CONCURRENCY_WORKER), "--store", str(path3), "--namespace", NS,
             "--mode", "lookup", "--report", str(report)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(REPO_ROOT),
            env=_worker_env(),
        )
        for report in reader_reports
    ]
    for proc in writer_procs + reader_procs:
        proc.wait(timeout=120)
    reader_outcomes = [json.loads(r.read_text(encoding="utf-8")).get("outcome") for r in reader_reports]

    writers_safe = all(s in {"STORED", "IDEMPOTENT_SAME"} for s in same_statuses) and same_counts == (1, 1)
    readers_safe = set(reader_outcomes) <= {LookupOutcome.MISS, LookupOutcome.HIT}

    return {
        "artifact": "MC2-CONCURRENCY",
        "phase": "MC2",
        "method": "Independent OS processes, not threads: SQLite locking differs across processes.",
        "same_entry_many_writers": {
            "writers": len(reports),
            "statuses": same_statuses,
            "cas_entries": same_counts[0],
            "mappings": same_counts[1],
        },
        "different_entries_many_writers": {
            "writers": len(reports2),
            "statuses": conflict_statuses,
            "winners": conflict_statuses.count("STORED"),
            "conflicts": conflict_statuses.count("KEY_CONFLICT"),
            "mappings": conflict_counts[1],
        },
        "readers_racing_writers": {"outcomes": reader_outcomes},
        "writers_safe": writers_safe and conflict_statuses.count("STORED") == 1,
        "readers_safe": readers_safe,
        "summary": {
            "same_entry_writers": len(reports),
            "same_entry_mappings": same_counts[1],
            "conflict_winners": conflict_statuses.count("STORED"),
            "conflict_refusals": conflict_statuses.count("KEY_CONFLICT"),
            "reader_outcomes": sorted(set(reader_outcomes)),
        },
    }


def _independent_verify() -> dict:
    from zonghe_model_cache import build_durable_entry

    root = Path(tempfile.mkdtemp(prefix="mc2-verify-"))
    path = root / "cache.sqlite3"
    store = DurableResponseStore(path)
    request = {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "USER BYTES"},
        ],
        "stream": False,
    }
    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "done"}
    entry = build_durable_entry(request=request, response=response, created_at="2026-01-01T00:00:00Z")
    store.capture(request=request, response=response, entry=entry)

    clean = store_verifier.verify_store(path)

    # Plant corruption and require the verifier to notice.
    connection = sqlite3.connect(str(path))
    try:
        original = bytes(connection.execute("SELECT entry_bytes FROM cas_entries").fetchone()[0])
        mutated = bytearray(original)
        mutated[len(mutated) // 2] ^= 0x01
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (bytes(mutated),))
        connection.commit()
    finally:
        connection.close()
    corrupted = store_verifier.verify_store(path)

    connection = sqlite3.connect(str(path))
    try:
        connection.execute("UPDATE cas_entries SET entry_bytes = ?", (original,))
        connection.commit()
    finally:
        connection.close()
    restored = store_verifier.verify_store(path)

    return {
        "artifact": "MC2-INDEPENDENT-VERIFY",
        "phase": "MC2",
        "method": (
            "Opens the SQLite file read-only and recomputes every digest with its own implementation.",
            "Imports nothing from zonghe_model_cache.",
        ),
        "imports_production_code": "zonghe_model_cache" in store_verifier.imported_module_names(),
        "clean_store_verifies": clean["problems"] == [],
        "clean_problems": clean["problems"],
        "corruption_detected": bool(corrupted["problems"]),
        "corruption_problems": corrupted["problems"],
        "restore_returns_clean": restored["problems"] == [],
        "checked": clean["checked"],
        "summary": {
            "clean_entries": clean["checked"]["entries"],
            "clean_mappings": clean["checked"]["mappings"],
            "corruption_problems_found": len(corrupted["problems"]),
            "independent": "zonghe_model_cache" not in store_verifier.imported_module_names(),
        },
    }


def main() -> int:
    outputs = {
        "MC2-CRASH-MATRIX.json": _crash_matrix(),
        "MC2-CONCURRENCY.json": _concurrency(),
        "MC2-INDEPENDENT-VERIFY.json": _independent_verify(),
    }
    for name, payload in outputs.items():
        out = REPO_ROOT / "outputs" / name
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {out}")
    print()
    crash = outputs["MC2-CRASH-MATRIX.json"]
    print(f"  crash no_partial_hit: {crash['no_partial_hit_proven']}  {crash['summary']}")
    concurrency = outputs["MC2-CONCURRENCY.json"]
    print(f"  concurrency writers_safe={concurrency['writers_safe']} readers_safe={concurrency['readers_safe']}")
    verification = outputs["MC2-INDEPENDENT-VERIFY.json"]
    print(f"  verifier clean={verification['clean_store_verifies']} corruption={verification['corruption_detected']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
