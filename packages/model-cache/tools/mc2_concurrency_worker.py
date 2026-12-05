"""Concurrency worker: one process attempts one capture against a shared store.

Reports the outcome as JSON so the parent can count winners, idempotent observers and conflicts
across independent processes. Multi-process is the point: threads in one interpreter would share a
connection cache and would not exercise SQLite locking between processes.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import DurableResponseStore, LookupOutcome, build_durable_entry  # noqa: E402
from zonghe_model_cache.store_errors import KeyConflict, StoreError  # noqa: E402


def make_request(namespace: str, user: str = "USER BYTES") -> dict:
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": namespace,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": user},
        ],
        "stream": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--store", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--rationale", default="done")
    #: Empty string means "use the current time", for tests that WANT differing entries.
    parser.add_argument("--created-at", default="2026-01-01T00:00:00Z")
    parser.add_argument("--mode", default="capture", choices=["capture", "lookup"])
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()

    if args.delay:
        time.sleep(args.delay)

    if not args.created_at:
        # Explicit opt-in to a per-process timestamp, which makes entries differ.
        from datetime import datetime, timezone  # noqa: PLC0415

        args.created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report: dict = {}
    try:
        store = DurableResponseStore(args.store)
        request = make_request(args.namespace)
        if args.mode == "lookup":
            report = {"outcome": store.lookup(request).outcome}
        else:
            response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": args.rationale}
            # Pass `created_at` EXPLICITLY. `capture()` would otherwise call `_utc_now()` in this
            # process, so two writers straddling a one-second boundary would build genuinely
            # different durable entries for the same key and the loser would be correctly refused
            # with KEY_CONFLICT. The flag lets the parent choose: a fixed timestamp for scenarios
            # that mean to race on an identical entry, `--created-at ""` for the differing case.
            entry = build_durable_entry(
                request=request, response=response, created_at=args.created_at
            )
            report = {
                "status": store.capture(request=request, response=response, entry=entry).status
            }
    except KeyConflict:
        report = {"status": "KEY_CONFLICT"}
    except StoreError as exc:
        report = {"status": "STORE_ERROR", "code": exc.code}
    except Exception as exc:  # noqa: BLE001 - the worker records, the parent asserts
        report = {"status": "UNEXPECTED", "error": type(exc).__name__}

    Path(args.report).write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
