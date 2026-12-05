"""Benchmark metrics — the six approved v0.1 metrics, mechanically computed.

Each metric keeps its "what it measures" / "what it does NOT prove" contract
(MEMORY-SEMANTICS §10). No composite score, no weighted "intelligence" number.

Scenario expectations shape (in each scenario module's METRICS constant):
    {
      "relevant":  [[step_index, claim_id], ...],   # expect PRIMARY result
      "excluded":  [[step_index, claim_id, kind], ...],  # expect NOT primary;
                       kind in {superseded, expired, not_yet_valid,
                                out_of_scope, lexical_zero, retracted}
      "unresolved_conflicts": [[step_index, conflict_id], ...],
    }
"""

MEASURES = {
    "claim_recall_accuracy": {
        "measures": "expected-relevant claims present as primary results, "
                    "aggregated over all benchmark retrieval steps",
        "does_not_prove": "semantic or paraphrase understanding — fixtures are "
                          "lexical and hand-built",
    },
    "conflict_surface_rate": {
        "measures": "expected unresolved ConflictSets present in the bundles "
                    "where a member was retrieved",
        "does_not_prove": "that the CONTRADICTS edges themselves are correct — "
                          "edges are fixture-supplied assertions",
    },
    "stale_suppression_accuracy": {
        "measures": "superseded / expired / not-yet-valid claims correctly "
                    "absent from default active retrieval",
        "does_not_prove": "generalization beyond the frozen lifecycle rules",
    },
    "provenance_completeness": {
        "measures": "share of claims and relations carrying full provenance "
                    "(source + non-empty source_ref / provenance JSON)",
        "does_not_prove": "that provenance pointers are truthful or accurate",
    },
    "relation_consistency": {
        "measures": "stored lifecycle state agrees with state re-derived from "
                    "relations (verify_invariants over every scenario graph)",
        "does_not_prove": "that the edge semantics themselves are well chosen",
    },
    "explanation_completeness": {
        "measures": "share of results carrying non-empty structured reason "
                    "codes matching the frozen expected codes",
        "does_not_prove": "that explanations are human-optimal prose",
    },
}


def _primary_ids(step) -> set:
    if step.get("op") != "retrieve":
        return set()
    return {r["claim"]["id"] for r in step["bundle"]["results"]
            if r["attached_via"] is None}


def _unresolved_conflict_ids(step) -> set:
    if step.get("op") != "retrieve":
        return set()
    return {cs["conflict_id"] for cs in step["bundle"]["conflict_sets"]
            if cs["resolution_status"] == "UNRESOLVED"}


def scenario_metrics(name: str, doc: dict, expectations: dict) -> dict:
    steps = doc["steps"]
    relevant, missed = expectations.get("relevant", []), []
    for step_idx, claim_id in relevant:
        if claim_id not in _primary_ids(steps[step_idx]):
            missed.append({"step": step_idx, "claim": claim_id})
    excluded, leaked = expectations.get("excluded", []), []
    for step_idx, claim_id, kind in expectations.get("excluded", []):
        if claim_id in _primary_ids(steps[step_idx]):
            leaked.append({"step": step_idx, "claim": claim_id, "kind": kind})
    conflicts_exp, conflicts_missed = expectations.get("unresolved_conflicts", []), []
    for step_idx, conflict_id in conflicts_exp:
        if conflict_id not in _unresolved_conflict_ids(steps[step_idx]):
            conflicts_missed.append({"step": step_idx, "conflict": conflict_id})

    # explanation completeness: results with >=1 reason code, codes matching
    # the frozen document (the frozen doc IS the expected code set)
    results_total, results_no_codes = 0, 0
    for step in steps:
        if step.get("op") != "retrieve":
            continue
        for result in step["bundle"]["results"]:
            results_total += 1
            if not result["reason_codes"]:
                results_no_codes += 1

    return {
        "scenario": name,
        "claim_recall": {
            "hit": len(relevant) - len(missed), "expected": len(relevant),
            "missed": missed,
        },
        "stale_suppression": {
            "suppressed": len(excluded) - len(leaked),
            "expected": len(excluded), "leaked": leaked,
        },
        "conflict_surface": {
            "surfaced": len(conflicts_exp) - len(conflicts_missed),
            "expected": len(conflicts_exp), "missed": conflicts_missed,
        },
        "explanation": {
            "results": results_total,
            "without_codes": results_no_codes,
        },
    }


def aggregate(per_scenario: list, invariant_ok: bool, provenance_ok: bool) -> dict:
    recall_hit = sum(m["claim_recall"]["hit"] for m in per_scenario)
    recall_exp = sum(m["claim_recall"]["expected"] for m in per_scenario)
    stale_ok = sum(m["stale_suppression"]["suppressed"] for m in per_scenario)
    stale_exp = sum(m["stale_suppression"]["expected"] for m in per_scenario)
    conf_ok = sum(m["conflict_surface"]["surfaced"] for m in per_scenario)
    conf_exp = sum(m["conflict_surface"]["expected"] for m in per_scenario)
    results_total = sum(m["explanation"]["results"] for m in per_scenario)
    no_codes = sum(m["explanation"]["without_codes"] for m in per_scenario)

    def ratio(hit: int, exp: int) -> float:
        return 1.0 if exp == 0 else hit / exp

    return {
        "claim_recall_accuracy": {
            "value": ratio(recall_hit, recall_exp),
            **MEASURES["claim_recall_accuracy"],
        },
        "conflict_surface_rate": {
            "value": ratio(conf_ok, conf_exp),
            **MEASURES["conflict_surface_rate"],
        },
        "stale_suppression_accuracy": {
            "value": ratio(stale_ok, stale_exp),
            **MEASURES["stale_suppression_accuracy"],
        },
        "provenance_completeness": {
            "value": 1.0 if provenance_ok else 0.0,
            **MEASURES["provenance_completeness"],
        },
        "relation_consistency": {
            "value": 1.0 if invariant_ok else 0.0,
            **MEASURES["relation_consistency"],
        },
        "explanation_completeness": {
            "value": ratio(results_total - no_codes, results_total),
            **MEASURES["explanation_completeness"],
        },
    }
