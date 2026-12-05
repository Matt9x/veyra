"""MC2 performance characterization (MC2 section AX).

Characterization only. No correctness gate depends on these numbers, and no optimization is attempted
before correctness is established.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import DurableResponseStore, build_durable_entry  # noqa: E402

NS = "ws-" + hashlib.sha256(b"C:/ws/mc2-perf").hexdigest()[:32]


def _request(size: str, index: int = 0) -> dict:
    body = "Context line.\n" * (4 if size == "small" else 120)
    return {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "SYSTEM BYTES"},
            {"role": "user", "content": f"{body}variant-{index}"},
        ],
        "stream": False,
    }


def _response(size: str) -> dict:
    text = "The work is complete. " * (3 if size == "small" else 150)
    return {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": text}


def _time(fn, iterations: int) -> dict:
    samples: list[float] = []
    for _ in range(3):
        fn()
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1_000_000)
    samples.sort()
    return {
        "iterations": iterations,
        "median_us": round(statistics.median(samples), 2),
        "p95_us": round(samples[int(len(samples) * 0.95) - 1], 2),
        "min_us": round(samples[0], 2),
        "max_us": round(samples[-1], 2),
    }


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="mc2-perf-"))
    results: dict = {
        "artifact": "MC2-PERFORMANCE-CHARACTERIZATION",
        "phase": "MC2",
        "note": ("Characterization only. Local synthetic runs; no threshold gates correctness."),
        "host": {"python": sys.version.split()[0], "platform": sys.platform},
        "operations": {},
    }

    def fresh_store() -> DurableResponseStore:
        path = Path(tempfile.mkdtemp(prefix="mc2-perf-store-")) / "cache.sqlite3"
        return DurableResponseStore(path)

    results["operations"]["new_store_initialization"] = _time(fresh_store, 30)

    for size in ("small", "medium"):
        store = fresh_store()
        counter = {"n": 0}

        def capture(s=store, sz=size, c=counter) -> None:
            c["n"] += 1
            request = _request(sz, c["n"])
            store.capture(request=request, response=_response(sz))

        results["operations"][f"capture_{size}"] = _time(capture, 100)

        hit_request = _request(size, 1)
        results["operations"][f"lookup_hit_{size}"] = _time(lambda r=hit_request: store.lookup(r), 200)

        miss_request = _request(size, 999999)
        results["operations"][f"lookup_miss_{size}"] = _time(
            lambda r=miss_request: store.lookup(r), 200
        )

    store = fresh_store()
    entry = build_durable_entry(
        request=_request("small"), response=_response("small"), created_at="2026-01-01T00:00:00Z"
    )
    same_request = _request("small")
    response_small = _response("small")
    store.capture(request=same_request, response=response_small, entry=entry)
    results["operations"]["idempotent_same_entry_capture"] = _time(
        lambda: store.capture(request=same_request, response=response_small, entry=entry), 100
    )

    invalidated_store = fresh_store()
    invalidated_store.capture(request=same_request, response=response_small, entry=entry)
    invalidated_store.invalidate(same_request, reason="perf probe")
    results["operations"]["lookup_stale_bypass"] = _time(
        lambda: invalidated_store.lookup(same_request), 200
    )

    out = REPO_ROOT / "outputs" / "MC2-PERFORMANCE-CHARACTERIZATION.json"
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    for name, timing in results["operations"].items():
        print(f"  {name:34s} median={timing['median_us']:9.1f}us  p95={timing['p95_us']:9.1f}us")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
