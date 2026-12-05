"""Crash-matrix worker: captures one entry, optionally killing itself at a named point.

Run as a subprocess so a crash is a REAL process death, not an exception caught in-process. The
worker writes a small JSON report to `--report` only when it survives to completion, so the parent
can distinguish "committed and returned" from "died mid-transaction".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import DurableResponseStore, build_durable_entry  # noqa: E402
from zonghe_model_cache.store_errors import KeyConflict  # noqa: E402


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
    parser.add_argument("--created-at", default="2026-01-01T00:00:00Z")
    parser.add_argument("--kill-at", default="")
    parser.add_argument("--report", default="")
    args = parser.parse_args()

    def hook(point: str) -> None:
        if args.kill_at and point == args.kill_at:
            # Simulate abrupt process death: no unwinding, no finally, no COMMIT.
            os._exit(42)

    store = DurableResponseStore(args.store, crash_hook=hook)
    request = make_request(args.namespace)
    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": args.rationale}
    entry = build_durable_entry(request=request, response=response, created_at=args.created_at)

    status = ""
    error = ""
    try:
        result = store.capture(request=request, response=response, entry=entry)
        status = result.status
    except KeyConflict:
        status = "KEY_CONFLICT"
    except Exception as exc:
        status = "ERROR"
        error = type(exc).__name__

    if args.report:
        Path(args.report).write_text(
            json.dumps({"status": status, "error": error}, sort_keys=True), encoding="utf-8"
        )
    print(status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
