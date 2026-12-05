"""R1-Q1 barrier writer: holds an uncommitted transaction open until released.

This is the deterministic instrument the MC2 concurrency campaign lacked. Rather than launching
processes "around the same time" and hoping for overlap, this writer:

1. opens the store;
2. `BEGIN IMMEDIATE`;
3. inserts the CAS entry;
4. inserts the request mapping;
5. writes a `ready` phase marker and a `holding` marker, with timestamps;
6. **blocks** until a release file appears (or a hard timeout expires);
7. commits, writes a `committed` marker with a timestamp, and exits.

The transaction is genuinely open across step 6, so a reader that runs during that window is
provably racing an uncommitted write rather than a hypothetical one.

The barrier is a file, not a signal or a pipe, so it works identically on every host and leaves an
auditable artifact of exactly when the writer was paused.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import build_durable_entry  # noqa: E402
from zonghe_model_cache.canonical_json import canonical_json_bytes  # noqa: E402
from zonghe_model_cache.store import _key_material, _SCHEMA  # noqa: E402
from zonghe_model_cache.store_entry import (  # noqa: E402
    canonical_key_material_bytes,
    entry_digest,
    key_locator_digest,
)
from zonghe_model_cache.request_identity import derive_identity  # noqa: E402


def _now() -> float:
    return time.time()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--store", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--ready-file", required=True)
    parser.add_argument("--release-file", required=True)
    parser.add_argument("--phase-log", required=True)
    parser.add_argument("--timeout", type=float, default=60.0)
    #: Test-only falsifier: commit the CAS entry in its OWN transaction, then hold a SECOND
    #: transaction open with only the mapping. That is a two-transaction publication shape, which is
    #: exactly the atomicity the production capture path refuses to have. It must make the pre-commit
    #: reader control go RED, proving the control discriminates.
    parser.add_argument("--split-transactions", action="store_true")
    args = parser.parse_args()

    phases: list[dict] = []

    def mark(phase: str) -> None:
        phases.append({"phase": phase, "at": _now()})
        Path(args.phase_log).write_text(json.dumps(phases, indent=2), encoding="utf-8")

    path = Path(args.store)
    request = {
        "cache_contract_epoch": 1,
        "workspace_namespace": args.namespace,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": "USER BYTES"},
        ],
        "stream": False,
    }
    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "barrier"}
    created_at = "2026-01-01T00:00:00Z"
    entry = build_durable_entry(request=request, response=response, created_at=created_at)
    identity = derive_identity(request)
    key = _key_material(identity)
    digest = entry_digest(entry)
    locator = key_locator_digest(key)

    # Open raw and drive the transaction by hand: the production `capture()` cannot be paused
    # mid-transaction, and adding a pause hook to production code purely for testing would put a
    # test affordance in the shipped path. Driving SQLite directly is the honest alternative.
    connection = sqlite3.connect(str(path), timeout=30.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=30000")

    try:
        if args.split_transactions:
            # BROKEN SHAPE: the entry is committed first, on its own. A reader arriving during the
            # second transaction would then be able to see a committed entry whose mapping is not yet
            # visible -- and, once the mapping commits, would see a HIT that was never atomic with it.
            connection.execute("BEGIN IMMEDIATE")
            mark("begun")
            connection.execute(
                "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) "
                "VALUES (?, ?, ?, ?)",
                (digest, canonical_json_bytes(entry), entry["response_digest"], created_at),
            )
            mark("cas_inserted")
            connection.execute("COMMIT")
            mark("cas_committed_separately")
            connection.execute("BEGIN IMMEDIATE")
            mark("begun_second_transaction")
        else:
            connection.execute("BEGIN IMMEDIATE")
            mark("begun")
            connection.execute(
                "INSERT INTO cas_entries(entry_digest, entry_bytes, response_digest, created_at) "
                "VALUES (?, ?, ?, ?)",
                (digest, canonical_json_bytes(entry), entry["response_digest"], created_at),
            )
            mark("cas_inserted")

        connection.execute(
            "INSERT INTO request_map(key_locator_digest, key_bytes, entry_digest, invalidated, "
            "invalidated_reason, created_at) VALUES (?, ?, ?, 0, NULL, ?)",
            (locator, canonical_key_material_bytes(key), digest, created_at),
        )
        mark("map_inserted")

        # The transaction is now open with both rows written but NOT committed.
        Path(args.ready_file).write_text(
            json.dumps({"entry_digest": digest, "key_locator_digest": locator, "at": _now()}),
            encoding="utf-8",
        )
        mark("holding_uncommitted")

        release = Path(args.release_file)
        deadline = _now() + args.timeout
        while not release.exists():
            if _now() > deadline:
                mark("barrier_timeout")
                connection.execute("ROLLBACK")
                mark("rolled_back")
                return 3
            time.sleep(0.01)
        mark("released")

        connection.execute("COMMIT")
        mark("committed")
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
