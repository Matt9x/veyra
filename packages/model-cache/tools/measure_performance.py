"""Performance characterization for local identity overhead (MC1 §AJ).

Characterization only. The correctness gate does not depend on any microsecond target, and no
premature optimization is attempted here. Times are wall-clock and include the CPython overhead
of the measurement itself; they are reported for shape, not for benchmarking.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import (  # noqa: E402
    build_key_material,
    canonical_request_bytes,
    derive_identity,
    validate_request,
    workspace_namespace,
)

NS = "ws-" + hashlib.sha256(b"C:/ws/perf").hexdigest()[:32]


def _tool(index: int) -> dict:
    return {
        "type": "function",
        "function": {
            "name": f"tool_{index}",
            "description": f"Synthetic tool number {index} used for size characterization.",
            "parameters": {
                "type": "object",
                "properties": {
                    f"param_{j}": {"type": "string", "description": f"Parameter {j}."}
                    for j in range(6)
                },
                "required": [f"param_{j}" for j in range(3)],
            },
        },
    }


def _request(size: str) -> dict:
    if size == "small":
        system = "You supply one step."
        user = "Summarise the frontier."
        tools = None
    elif size == "medium":
        system = "You supply one step this turn. " + ("Instruction sentence. " * 40)
        user = "Summarise the current frontier for the operator. " + ("Context line.\n" * 60)
        tools = None
    else:  # tool-bearing
        system = "You supply one step this turn. " + ("Instruction sentence. " * 40)
        user = "Propose one tool call. " + ("Context line.\n" * 40)
        tools = [_tool(i) for i in range(8)]

    request = {
        "cache_contract_epoch": 1,
        "workspace_namespace": NS,
        "provider_id": "sensenova",
        "model_id": "deepseek-flash",
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "stream": False,
    }
    if tools is not None:
        request["tools"] = tools
        request["tool_choice"] = "auto"
    return request


def _time(fn, iterations: int) -> dict:
    samples: list[float] = []
    for _ in range(3):  # warm-up rounds, discarded
        fn()
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1_000_000)
    samples.sort()
    return {
        "iterations": iterations,
        "median_us": round(statistics.median(samples), 3),
        "mean_us": round(statistics.fmean(samples), 3),
        "p95_us": round(samples[int(len(samples) * 0.95) - 1], 3),
        "min_us": round(samples[0], 3),
        "max_us": round(samples[-1], 3),
    }


def main() -> int:
    results: dict = {
        "artifact": "MC1-PERFORMANCE-CHARACTERIZATION",
        "phase": "MC1",
        "note": (
            "Characterization only. Local identity overhead on synthetic representative requests.",
            "No correctness gate depends on these numbers."
        ),
        "host": {"python": sys.version.split()[0], "platform": sys.platform},
        "shapes": {},
    }

    for size in ("small", "medium", "tool-bearing"):
        request = _request(size)
        payload_bytes = len(canonical_request_bytes(request))
        tools = len(request.get("tools", []))

        timings = {
            "validate_request": _time(lambda r=request: validate_request(r), 300),
            "canonical_serialization": _time(lambda r=request: canonical_request_bytes(r), 300),
            "request_digest": _time(
                lambda r=request: hashlib.sha256(
                    b"zonghe.model-request/v1" + b"\x00" + canonical_request_bytes(r)
                ).hexdigest(),
                300,
            ),
            "derive_identity_total": _time(lambda r=request: derive_identity(r), 300),
            "build_key_material": _time(
                lambda r=request: build_key_material(derive_identity(r)), 300
            ),
        }
        results["shapes"][size] = {
            "canonical_bytes": payload_bytes,
            "tool_count": tools,
            "timings": timings,
        }

    results["workspace_namespace"] = _time(
        lambda: workspace_namespace(str(REPO_ROOT)), 500
    )
    results["end_to_end"] = _time(
        lambda: build_key_material(derive_identity(_request("medium"))), 300
    )

    out = REPO_ROOT / "outputs" / "MC1-PERFORMANCE-CHARACTERIZATION.json"
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print(f"wrote {out}")
    for size, data in results["shapes"].items():
        timings = data["timings"]
        print(
            f"  {size:14s} bytes={data['canonical_bytes']:6d} tools={data['tool_count']} "
            f"validate={timings['validate_request']['median_us']:8.1f}us "
            f"serialize={timings['canonical_serialization']['median_us']:7.1f}us "
            f"digest={timings['request_digest']['median_us']:7.1f}us "
            f"identity={timings['derive_identity_total']['median_us']:7.1f}us"
        )
    print(f"  workspace_namespace median: {results['workspace_namespace']['median_us']} us")
    print(f"  end_to_end (medium) median: {results['end_to_end']['median_us']} us")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
