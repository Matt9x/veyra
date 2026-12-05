"""Deterministic benchmark harness: fixture loading, multi-cycle scenario
runner, and the six frozen metrics (METRIC-SEMANTICS.md, METRIC_VERSION v0.1).

All metrics are computed without runtime RetrievalBundle content — using
RetrievalBundleRecords plus the frozen scenario/experiment ground truth
(R5_DOCUMENTATION_CORRECTION = AUDIT_RECORD_PLUS_FROZEN_GROUND_TRUTH).
"""

from __future__ import annotations

import json
from pathlib import Path

from veritas_retrieval_policy import (
    Budget,
    BudgetState,
    EvidenceItem,
    EvidenceNeed,
    EvidenceState,
    InMemoryProvider,
    NeedPriority,
    Novelty,
    RetrievalBundleRecord,
    Scope,
    ScopeFilters,
    candidate_from_fixture,
    retrieve,
    to_audit_record,
    update_state,
)

SCENARIOS_DIR = Path(__file__).parent / "scenarios"
MAX_CYCLES_DEFAULT = 4


def load_scenario(name: str) -> dict:
    base = SCENARIOS_DIR / name
    with open(base / "corpus.json", "r", encoding="utf-8") as f:
        corpus = tuple(candidate_from_fixture(entry) for entry in json.load(f)["candidates"])
    with open(base / "request.json", "r", encoding="utf-8") as f:
        request_data = json.load(f)
    with open(base / "expected.json", "r", encoding="utf-8") as f:
        expected = json.load(f)
    return {"name": name, "corpus": corpus, "request": request_data, "expected": expected}


def build_initial_state(request_data: dict) -> EvidenceState:
    initial = request_data.get("initial_state", {})
    items = tuple(
        EvidenceItem(
            candidate=candidate_from_fixture(entry),
            cycle_id=entry.get("cycle_id", 0),
            retrieved_at=entry.get("retrieved_at"),
            need_ids=tuple(entry.get("need_ids", ())),
            reason_codes=tuple(entry.get("reason_codes", ())),
            novelty=Novelty(entry.get("novelty", "NOVEL")),
        )
        for entry in initial.get("evidence_items", ())
    )
    budget = Budget(**(request_data.get("budget") or {}))
    used = initial.get("budget_state_used", {})
    budget_state = BudgetState(
        rounds_used=used.get("rounds_used", 0),
        items_used=used.get("items_used", 0),
        chars_used=used.get("chars_used", 0),
        ledger_capacity=initial.get("ledger_capacity"),
    )
    return EvidenceState(
        needs=tuple(_need_from_fixture(n) for n in request_data.get("needs", ())),
        evidence_items=items,
        seen_content_hashes=tuple(initial.get("seen_content_hashes", ())),
        budget=budget,
        budget_state=budget_state,
    )


def _need_from_fixture(data: dict) -> EvidenceNeed:
    data = dict(data)
    data["query_terms"] = tuple(data["query_terms"])
    if data.get("blocked_by"):
        data["blocked_by"] = tuple(data["blocked_by"])
    if data.get("required_source_types"):
        data["required_source_types"] = tuple(data["required_source_types"])
    data["priority"] = NeedPriority[data.get("priority", "P1")]
    data["scope"] = Scope(**data["scope"]) if data.get("scope") else None
    return EvidenceNeed(**data)


def build_request(request_data: dict, state: EvidenceState) -> "RetrievalRequest":
    from veritas_retrieval_policy import RetrievalRequest

    return RetrievalRequest(
        request_id=request_data["request_id"],
        query=request_data["query"],
        current_goal=request_data.get("current_goal", ""),
        evidence_state=state,
        scope=Scope(**(request_data.get("scope") or {})),
        budget=state.budget,
        query_time=request_data.get("query_time"),
    )


def run_scenario(name: str) -> dict:
    scenario = load_scenario(name)
    request_data, expected, corpus = scenario["request"], scenario["expected"], scenario["corpus"]
    state = build_initial_state(request_data)
    provider = InMemoryProvider(corpus)
    max_cycles = expected.get("max_cycles", MAX_CYCLES_DEFAULT)

    records: list[RetrievalBundleRecord] = []
    final_state = state
    for _ in range(max_cycles):
        request = build_request(request_data, final_state)
        # The benchmark exercises the POLICY, so the provider is queried without
        # scope pre-filtering: the policy is the scope authority (In12) and
        # rejects out-of-scope candidates itself.
        candidates = provider.search(request.query, ScopeFilters(), None, request.query_time)
        bundle = retrieve(request, candidates)
        records.append(to_audit_record(bundle))
        final_state = update_state(final_state, bundle)
        if bundle.stop_decision.state.value != "CONTINUE":
            break

    return {
        "name": name,
        "records": records,
        "final_state": final_state,
        "expected": expected,
        "request_data": request_data,
    }


# -- assertions over machine-checkable expectations --------------------------


def assert_expected(result: dict) -> None:
    expected = result["expected"]
    records = result["records"]
    final_state = result["final_state"]
    assert records, "scenario produced no cycles"

    actual_stop = records[-1].stop_decision.state.value
    assert actual_stop == expected["expected_stop_state"], (
        f"{result['name']}: stop {actual_stop} != {expected['expected_stop_state']}"
    )

    if "expected_selected_cycle1" in expected:
        actual = [i.candidate_id for i in records[0].selected_items]
        assert actual == expected["expected_selected_cycle1"], (
            f"{result['name']}: cycle-1 selection {actual} != {expected['expected_selected_cycle1']}"
        )

    all_rejections = {
        r.candidate_id: set(rc.value for rc in r.reason_codes)
        for record in records
        for r in record.rejected_candidates
    }
    for cid, codes in expected.get("expected_rejected_codes", {}).items():
        assert cid in all_rejections, f"{result['name']}: {cid} was not rejected"
        assert set(codes) <= all_rejections[cid], (
            f"{result['name']}: {cid} codes {all_rejections[cid]} missing {codes}"
        )

    if "expected_need_statuses" in expected:
        status_map = {}
        for record in records[-1].covered_needs:
            status_map[record.need_id] = record.status.value
        for record in records[-1].remaining_needs:
            status_map[record.need_id] = record.status.value
        for need_id, status in expected["expected_need_statuses"].items():
            assert status_map.get(need_id) == status, (
                f"{result['name']}: need {need_id} status {status_map.get(need_id)} != {status}"
            )

    all_conflicts = [c for record in records for c in record.attached_conflicts]
    for spec in expected.get("expected_conflicts", []):
        assert _conflict_matching(all_conflicts, spec), (
            f"{result['name']}: no conflict matching {spec} in {[ (c.basis.value, c.availability.value) for c in all_conflicts ]}"
        )

    if "expected_blocked" in expected:
        blocked_map = {
            b.need_id: (b.blocked_reason.value, list(b.blocked_by))
            for b in records[-1].stop_decision.blocked_summary
        }
        for spec in expected["expected_blocked"]:
            actual = blocked_map.get(spec["need_id"])
            assert actual is not None, f"{result['name']}: {spec['need_id']} not in blocked summary"
            assert actual[0] == spec["blocked_reason"], (
                f"{result['name']}: {spec['need_id']} reason {actual[0]} != {spec['blocked_reason']}"
            )
            if "blocked_by" in spec:
                assert actual[1] == spec["blocked_by"], (
                    f"{result['name']}: {spec['need_id']} blocked_by {actual[1]} != {spec['blocked_by']}"
                )

    selection_codes = {}
    for record in records:
        for item in record.selected_items:
            selection_codes.setdefault(item.candidate_id, set()).update(item.reason_codes)
    for cid, codes in expected.get("expected_selection_codes", {}).items():
        assert cid in selection_codes, f"{result['name']}: {cid} not selected"
        assert set(codes) <= selection_codes[cid], (
            f"{result['name']}: {cid} codes {selection_codes[cid]} missing {codes}"
        )


def _conflict_matching(conflicts, spec) -> bool:
    for record in conflicts:
        data = record.model_dump()
        if all(data.get(k) == v for k, v in spec.items()):
            return True
    return False


# -- the six frozen metrics (from RetrievalBundleRecords + frozen ground truth) --


def compute_metrics(records: list[RetrievalBundleRecord], request_data: dict, expected: dict) -> dict:
    needs = request_data.get("needs", [])
    required_ids = [
        n["need_id"]
        for n in needs
        if NeedPriority[n.get("priority", "P1")] <= 2
    ]
    ce_ids = [n["need_id"] for n in needs if n.get("kind") == "COUNTEREVIDENCE"]

    final = records[-1]
    final_status = {}
    for record in final.covered_needs:
        final_status[record.need_id] = record.status.value
    for record in final.remaining_needs:
        final_status[record.need_id] = record.status.value

    covered_required = sum(
        1 for nid in required_ids if final_status.get(nid) in ("COVERED", "CONTESTED")
    )
    coverage = covered_required / len(required_ids) if required_ids else 1.0

    initial_hashes = set(request_data.get("initial_state", {}).get("seen_content_hashes", []))
    initial_hashes |= {
        i["content_hash"]
        for i in request_data.get("initial_state", {}).get("evidence_items", [])
        if "content_hash" in i
    }
    for i in request_data.get("initial_state", {}).get("evidence_items", []):
        initial_hashes.add(_hash_of_fixture_content(i.get("content", "")))
    known = set(initial_hashes)
    redundant = 0
    total_selected = 0
    complete_provenance = 0
    for record in records:
        for item in record.selected_items:
            total_selected += 1
            if item.content_hash in known:
                redundant += 1
            known.add(item.content_hash)
            provenance = item.provenance
            if (
                provenance is not None
                and provenance.provider_id
                and provenance.query
                and provenance.retrieved_at is not None
                and provenance.candidate_rank is not None
            ):
                complete_provenance += 1

    redundant_rate = redundant / total_selected if total_selected else 0.0
    provenance_completeness = complete_provenance / total_selected if total_selected else 1.0

    conflicts_surfaced = sum(len(record.attached_conflicts) for record in records)
    gt_conflicts = expected.get("ground_truth_conflicts", 0)
    conflict_surface_rate = conflicts_surfaced / gt_conflicts if gt_conflicts else 1.0

    contested_ce = sum(1 for nid in ce_ids if final_status.get(nid) == "CONTESTED")
    ce_recall = contested_ce / len(ce_ids) if ce_ids else 1.0

    return {
        "evidence_need_coverage": coverage,
        "redundant_retrieval_rate": redundant_rate,
        "conflict_surface_rate": conflict_surface_rate,
        "provenance_completeness": provenance_completeness,
        "counterevidence_recall": ce_recall,
        "stop_state": final.stop_decision.state.value,
    }


def _hash_of_fixture_content(content: str) -> str:
    from veritas_retrieval_policy import compute_content_hash

    return compute_content_hash(content)
