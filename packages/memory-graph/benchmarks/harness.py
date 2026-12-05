"""Benchmark harness helpers.

Scenario documents are plain JSON: {"scenario": NAME, "steps": [op, ...]}.
Every op's structured output comes from the engine's own .to_dict() forms.
fts_rank values are MASKED (absolute bm25 numbers are not research evidence —
only order/presence is asserted); the mask keeps the frozen JSON portable
across SQLite versions while G11 determinism stays byte-identical.

Scenarios call the live engine, then pass the live objects to these op
builders. A scenario module exposes: NAME, build(mg), exercise(mg) -> steps,
METRICS (expectations for the six metrics).
"""

from __future__ import annotations

import datetime as dt
import json

BM25_MASK = "<masked:bm25-not-research-evidence>"


class SteppedClock:
    """Deterministic injected clock: advances `step` seconds per call."""

    def __init__(self, base: str = "2026-01-01T00:00:00Z", step: int = 60):
        self.t = dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%SZ")
        self.step = dt.timedelta(seconds=step)

    def __call__(self) -> str:
        self.t += self.step
        return self.t.strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(doc) -> str:
    return json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=False)


def _mask_bundle(bundle: dict) -> dict:
    out = json.loads(json.dumps(bundle))  # deep copy
    for result in out["results"]:
        if result["fts_rank"] is not None:
            result["fts_rank"] = BM25_MASK
    return out


# -- op builders (take LIVE engine objects) ----------------------------------


def retrieve_op(bundle, *, query, scope, at_time, limit, include_inactive,
                note=None) -> dict:
    op = {
        "op": "retrieve",
        "query": query,
        "scope": scope,
        "at_time": at_time,
        "limit": limit,
        "include_inactive": include_inactive,
        "bundle": _mask_bundle(bundle.to_dict()),
    }
    if note:
        op["note"] = note
    return op


def conflicts_op(sets, *, active_only, scope, at_time, note=None) -> dict:
    op = {
        "op": "conflicts",
        "active_only": active_only,
        "scope": scope,
        "at_time": at_time,
        "conflict_sets": [cs.to_dict() for cs in sets],
    }
    if note:
        op["note"] = note
    return op


def lineage_op(view, *, claim_id, note=None) -> dict:
    op = {"op": "lineage", "claim_id": claim_id, "view": view.to_dict()}
    if note:
        op["note"] = note
    return op


def provenance_chain_op(chain, *, claim_id, note=None) -> dict:
    op = {"op": "provenance_chain", "claim_id": claim_id,
          "chain": [c.to_dict() for c in chain]}
    if note:
        op["note"] = note
    return op


def explain_op(explanation, *, target, note=None) -> dict:
    op = {"op": "explain", "target": target,
          "explanation": explanation.to_dict()}
    if note:
        op["note"] = note
    return op


def doc(name: str, steps: list) -> dict:
    return {"scenario": name, "steps": steps}
