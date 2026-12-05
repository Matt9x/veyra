"""Produce the R1-Q1 reader-visibility evidence artifact.

Runs the barrier control and records the full phase sequence with timestamps, so the overlap claim is
backed by the writer OWN markers rather than by process launch times.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import DurableResponseStore, entry_digest, response_digest  # noqa: E402

BARRIER_WRITER = REPO_ROOT / "tools" / "r1_barrier_writer.py"
NS = "ws-" + hashlib.sha256(b"C:/ws/barrier").hexdigest()[:32]


def _request() -> dict:
    return {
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


def _phases(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def _wait_for(path: Path, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)
    return False


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="r1-q1-evidence-"))
    store_path = work / "cache.sqlite3"
    DurableResponseStore(store_path)

    ready = work / "ready.json"
    release = work / "release"
    phase_log = work / "writer-phases.json"

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    process = subprocess.Popen(
        [
            sys.executable, str(BARRIER_WRITER),
            "--store", str(store_path),
            "--namespace", NS,
            "--ready-file", str(ready),
            "--release-file", str(release),
            "--phase-log", str(phase_log),
            "--timeout", "60",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(REPO_ROOT),
    )

    try:
        if not _wait_for(ready):
            raise SystemExit(f"writer never reached the barrier: {_phases(phase_log)}")

        held_at = json.loads(ready.read_text(encoding="utf-8"))
        phases_pre = _phases(phase_log)

        reader_started = time.time()
        pre_store = DurableResponseStore(store_path)
        reader_opened = time.time()
        pre_result = pre_store.lookup(_request())
        reader_finished = time.time()
        phases_during = _phases(phase_log)

        release.write_text("go", encoding="utf-8")
        returncode = process.wait(timeout=60)
        phases_post = _phases(phase_log)
        commit_time = next(
            (entry["at"] for entry in phases_post if entry["phase"] == "committed"), None
        )

        post_store = DurableResponseStore(store_path)
        post_result = post_store.lookup(_request())

        report = {
            "artifact": "MC2-R1-Q1-READER-VISIBILITY",
            "phase": "MC2-R1",
            "question": (
                "Does an independent reader observe the PRE-COMMIT state during an uncommitted writer "
                "transaction, and the POST-COMMIT state after it?"
            ),
            "method": (
                "The writer opens a transaction, inserts the CAS entry and the request mapping, then "
                "BLOCKS on a file barrier while the transaction stays open. A separate reader process "
                "then uses the real production lookup path. Overlap is proven from the writer own phase "
                "markers, not from process launch times."
            ),
            "writer": {
                "phases_before_barrier": [e["phase"] for e in phases_pre],
                "phases_while_reader_ran": [e["phase"] for e in phases_during],
                "phases_after_release": [e["phase"] for e in phases_post],
                "held_at": held_at.get("at"),
                "commit_at": commit_time,
                "exit_code": returncode,
                "entry_digest": held_at.get("entry_digest"),
                "key_locator_digest": held_at.get("key_locator_digest"),
            },
            "reader": {
                "started_at": reader_started,
                "store_opened_at": reader_opened,
                "finished_at": reader_finished,
                "open_ms": round((reader_opened - reader_started) * 1000, 2),
                "pre_commit_outcome": pre_result.outcome,
                "pre_commit_detail": pre_result.detail,
                "post_commit_outcome": post_result.outcome,
            },
            "overlap_proven": bool(
                commit_time is not None
                and reader_started >= held_at.get("at", 0)
                and reader_finished < commit_time
            ),
            "assertions": {
                "pre_commit_is_miss": pre_result.outcome == "MISS",
                "pre_commit_is_not_hit": pre_result.outcome != "HIT",
                "pre_commit_is_not_corruption": pre_result.outcome != "CORRUPT_REFUSAL",
                "writer_uncommitted_during_read": "committed" not in [e["phase"] for e in phases_during],
                "post_commit_is_hit": post_result.outcome == "HIT",
                "same_entry_digest": post_result.entry_digest == held_at.get("entry_digest"),
                "response_digest_verifies": bool(
                    post_result.entry is not None
                    and response_digest(post_result.entry["semantic"])
                    == post_result.entry["response_digest"]
                ),
                "entry_digest_verifies": bool(
                    post_result.entry is not None
                    and entry_digest(post_result.entry) == post_result.entry_digest
                ),
            },
        }
        report["all_assertions_pass"] = all(report["assertions"].values())

        out = REPO_ROOT / "outputs" / "MC2-R1-READER-VISIBILITY.json"
        out.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"wrote {out}")
        print(f"  pre-commit outcome:  {report['reader']['pre_commit_outcome']}")
        print(f"  post-commit outcome: {report['reader']['post_commit_outcome']}")
        print(f"  overlap proven:      {report['overlap_proven']}")
        print(f"  all assertions:      {report['all_assertions_pass']}")
        return 0 if report["all_assertions_pass"] else 1
    finally:
        if process.poll() is None:
            release.write_text("go", encoding="utf-8")
            process.wait(timeout=30)


if __name__ == "__main__":
    raise SystemExit(main())
