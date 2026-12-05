"""M5 standalone adversarial dogfood runner.

Gates implemented:
  3. FILE_BACKED_REOPEN       — durable standalone use across 3 instances
  5. PREREGISTRATION          — corpus/contract hashes; expectations were
                                authored from corpus semantics BEFORE any
                                retrieval output was inspected
  6-7. QUERY SET + ADVERSARIAL A-H
  8. REOPEN PARITY            — identical query set on a reopened instance
  9. INVARIANT PROBE          — bounded test-only corruption; detection only,
                                NO repair
  10. PERFORMANCE SANITY      — ~1k claims / ~2k relations; wall time, DB
                                size, query count; no scalability claims

Artifacts → runtime/m5/*.json (machine-readable, no secret values).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "dogfood"))
sys.path.insert(0, str(ROOT / "benchmarks"))

import harness  # noqa: E402  (SteppedClock, masking)
from corpus_definition import CONFIDENCE_VARIANT, CORPUS  # noqa: E402
from veritas_memory_graph import MemoryGraph  # noqa: E402
from veritas_memory_graph import contracts as C  # noqa: E402

RUNTIME = ROOT / "runtime" / "m5"
CONTRACT_PATH = ROOT / "dogfood" / "M5-DOGFOOD-CONTRACT.json"

WINNER_FIELD_RE = re.compile(
    r'"(winner|selected_value|truth_value|resolved_value|chosen_claim)"\s*:'
)


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def mask_doc(doc: dict) -> dict:
    """Mask non-semantic values: fts_rank (absolute bm25 is not evidence) and
    confidence (only for the confidence non-authority comparison)."""
    out = json.loads(json.dumps(doc))
    for step in out["steps"]:
        if step.get("op") != "retrieve":
            continue
        for result in step["bundle"]["results"]:
            if result["fts_rank"] is not None:
                result["fts_rank"] = harness.BM25_MASK
    return out


def build_corpus(mg: MemoryGraph, corpus: dict | None = None) -> None:
    corpus = corpus if corpus is not None else CORPUS
    for claim in corpus["claims"]:
        kwargs = {k: v for k, v in claim.items()
                  if k not in ("id", "content", "scope", "source", "source_ref")}
        mg.remember(claim["content"], claim["scope"], claim["source"],
                    claim["source_ref"], claim_id=claim["id"], **kwargs)
    for op in corpus["operations"]:
        if op["op"] == "relate":
            mg.relate(op["src"], C.RelationKind(op["kind"]), op["dst"],
                      provenance=op["provenance"])
        elif op["op"] == "confirm":
            mg.confirm(op["claim"], op["at"], provenance=op["provenance"])
        elif op["op"] == "expire":
            mg.expire(op["claim"], op["at"], provenance=op["provenance"])
        else:
            raise ValueError(f"unknown corpus op {op['op']}")


# -- contract execution -------------------------------------------------------


def execute_contract(mg: MemoryGraph, contract: dict) -> list:
    steps = []
    for q in contract["queries"]:
        op = q["op"]
        if op == "retrieve":
            bundle = mg.retrieve(q["query"], scope=q["scope"],
                                 at_time=q["at_time"], limit=10,
                                 include_inactive=q["include_inactive"])
            steps.append(harness.retrieve_op(
                bundle, query=q["query"], scope=q["scope"],
                at_time=q["at_time"], limit=10,
                include_inactive=q["include_inactive"], note=q["id"]))
        elif op == "lineage":
            view = mg.lineage(q["claim_id"])
            steps.append(harness.lineage_op(view, claim_id=q["claim_id"],
                                            note=q["id"]))
        elif op == "conflicts":
            sets = mg.conflicts(active_only=q["active_only"], scope=q["scope"],
                                at_time=q["at_time"])
            steps.append(harness.conflicts_op(sets, active_only=q["active_only"],
                                              scope=q["scope"],
                                              at_time=q["at_time"], note=q["id"]))
        elif op == "provenance_chain":
            chain = mg.provenance_chain(q["claim_id"])
            steps.append(harness.provenance_chain_op(chain,
                                                     claim_id=q["claim_id"],
                                                     note=q["id"]))
        else:
            raise ValueError(f"unknown contract op {op}")
    return steps


def _step_by_note(doc: dict, note: str) -> dict:
    for step in doc["steps"]:
        if step.get("note") == note:
            return step
    raise KeyError(f"op {note} not found")


def check_op(step: dict, expect: dict) -> list:
    """Compare one op result against its pre-registered expectation."""
    failures = []
    op = step["op"]
    if op == "retrieve":
        primary = sorted(r["claim"]["id"] for r in step["bundle"]["results"]
                         if r["attached_via"] is None)
        attached = sorted(r["claim"]["id"] for r in step["bundle"]["results"]
                          if r["attached_via"] is not None)
        conflicts = sorted(cs["conflict_id"]
                           for cs in step["bundle"]["conflict_sets"])
        for key, actual in (("primary", primary), ("attached", attached),
                            ("conflicts", conflicts)):
            expected = sorted(expect.get(key, []))
            if actual != expected:
                failures.append(f"{key}: expected {expected}, actual {actual}")
        for claim_id in expect.get("excluded_primary", []):
            if claim_id in primary:
                failures.append(f"excluded_primary leak: {claim_id}")
        codes_by_claim = {}
        for r in step["bundle"]["results"]:
            codes_by_claim[r["claim"]["id"]] = {
                rc["code"] for rc in r["reason_codes"]}
        for claim_id, wanted in expect.get("reason_code_subsets", {}).items():
            actual = codes_by_claim.get(claim_id, set())
            missing = set(wanted) - actual
            if missing:
                failures.append(
                    f"reason codes for {claim_id}: missing {sorted(missing)} "
                    f"(actual {sorted(actual)})")
        ctx_by_claim = {}
        for r in step["bundle"]["results"]:
            ctx_by_claim[r["claim"]["id"]] = [
                rc["claim"]["id"] for rc in r["relation_context"]]
        for claim_id, wanted in expect.get("context_claims", {}).items():
            actual = ctx_by_claim.get(claim_id, [])
            missing = set(wanted) - set(actual)
            if missing:
                failures.append(
                    f"context claims for {claim_id}: missing {sorted(missing)}")
    elif op == "lineage":
        actual_pred = [c["id"] for c in step["view"]["predecessors"]]
        actual_succ = [c["id"] for c in step["view"]["successors"]]
        if actual_pred != expect.get("predecessors", []):
            failures.append(f"predecessors: expected "
                            f"{expect.get('predecessors')}, actual {actual_pred}")
        if actual_succ != expect.get("successors", []):
            failures.append(f"successors: expected "
                            f"{expect.get('successors')}, actual {actual_succ}")
    elif op == "conflicts":
        actual_ids = sorted(cs["conflict_id"] for cs in step["conflict_sets"])
        expected_ids = sorted(expect.get("conflict_ids", []))
        if actual_ids != expected_ids:
            failures.append(f"conflict_ids: expected {expected_ids}, "
                            f"actual {actual_ids}")
        unresolved = {cs["conflict_id"]: cs["resolution_status"]
                      for cs in step["conflict_sets"]}
        for cid in expected_ids:
            if unresolved.get(cid) != "UNRESOLVED":
                failures.append(f"conflict {cid}: not UNRESOLVED "
                                f"({unresolved.get(cid)})")
    elif op == "provenance_chain":
        actual_chain = [c["id"] for c in step["chain"]]
        if actual_chain != expect.get("chain", []):
            failures.append(f"chain: expected {expect.get('chain')}, "
                            f"actual {actual_chain}")
    return failures


def run_contract_checks(mg: MemoryGraph, contract: dict) -> tuple[dict, list]:
    steps = execute_contract(mg, contract)
    doc = harness.doc("M5-DOGFOOD", steps)
    failures = []
    per_query = {}
    for q in contract["queries"]:
        step = _step_by_note(doc, q["id"])
        op_failures = check_op(step, q.get("expect", {}))
        per_query[q["id"]] = {"ok": not op_failures, "failures": op_failures}
        failures.extend(f"{q['id']}: {f}" for f in op_failures)
    adversarial = adversarial_checks(mg, contract, doc)
    return {"doc": doc, "per_query": per_query, "failures": failures,
            "adversarial": adversarial}


# -- adversarial assertions (§7) ------------------------------------------------


def adversarial_checks(mg: MemoryGraph, contract: dict, doc: dict) -> dict:
    out = {}
    adv = contract["adversarial"]

    # A — current entry point
    q1 = _step_by_note(doc, adv["A_current_entry"]["current_query"])
    q2 = _step_by_note(doc, adv["A_current_entry"]["lineage_query"])
    primary_q1 = {r["claim"]["id"] for r in q1["bundle"]["results"]
                  if r["attached_via"] is None}
    preds = [c for c in q2["view"]["predecessors"]]
    sweep_ok = True
    for step in doc["steps"]:
        if step.get("op") == "retrieve" and not step["include_inactive"]:
            ids = {r["claim"]["id"] for r in step["bundle"]["results"]}
            if adv["A_current_entry"]["superseded_claim"] in ids:
                sweep_ok = False
    out["A_current_entry"] = {
        "ok": (adv["A_current_entry"]["superseded_claim"] not in primary_q1
               and "mc_entry_new" in primary_q1
               and preds and preds[0]["id"] == "mc_entry_old"
               and "app.py" in preds[0]["content"]
               and sweep_ok),
        "superseded_absent_from_all_active_results": sweep_ok,
    }

    # B — contextual coexistence
    q3 = _step_by_note(doc, adv["B_contextual"]["general_query"])
    q4 = _step_by_note(doc, adv["B_contextual"]["legacy_query"])
    pair = set(adv["B_contextual"]["pair"])
    q3_primary = {r["claim"]["id"] for r in q3["bundle"]["results"]}
    q4_primary = {r["claim"]["id"] for r in q4["bundle"]["results"]}
    statuses = {r["claim"]["id"]: r["claim"]["status"]
                for r in q4["bundle"]["results"]}
    all_sets = mg.conflicts(active_only=False)
    pair_conflict = any({cs.claims[0].id, cs.claims[1].id} == pair
                        for cs in all_sets)
    out["B_contextual"] = {
        "ok": (pair <= q4_primary and "mc_test_pytest" in q3_primary
               and "mc_test_unittest" not in q3_primary
               and all(statuses[c] == "ACTIVE" for c in pair if c in statuses)
               and not pair_conflict),
        "no_edge_between_pair": not pair_conflict,
    }

    # C — unresolved timeout, no winner fields
    q6 = _step_by_note(doc, adv["C_unresolved"]["query"])
    q6_text = canonical(q6)
    out["C_unresolved"] = {
        "ok": (bool(q6["bundle"]["conflict_sets"])
               and all(cs["resolution_status"] == "UNRESOLVED"
                       for cs in q6["bundle"]["conflict_sets"])
               and not WINNER_FIELD_RE.search(q6_text)),
        "no_winner_field": not WINNER_FIELD_RE.search(q6_text),
    }

    # D — recency non-authority
    out["D_recency_non_authority"] = {
        "ok": all(
            r["claim"]["status"] == "ACTIVE"
            for r in q6["bundle"]["results"]
            if r["claim"]["id"] in adv["D_recency_non_authority"]["older_claims"]
        ),
    }

    # F — scope isolation across all alpha-scoped queries
    beta_only = set(adv["F_scope_isolation"]["beta_only_claims"])
    leaks = []
    for qid in adv["F_scope_isolation"]["alpha_scoped_queries"]:
        step = _step_by_note(doc, qid)
        for r in step["bundle"]["results"]:
            if r["claim"]["id"] in beta_only:
                leaks.append(f"{qid}:{r['claim']['id']}")
            for rc in r["relation_context"]:
                if rc["claim"]["id"] in beta_only:
                    leaks.append(f"{qid}:context:{rc['claim']['id']}")
    out["F_scope_isolation"] = {"ok": not leaks, "leaks": leaks}

    # G / H are enforced by the contract expectations; finalized below
    return out


def finalize_adversarial(adversarial: dict, per_query: dict,
                         contract: dict, baseline_doc: dict) -> dict:
    adv = contract["adversarial"]
    adversarial["G_temporal"] = {
        "ok": all(per_query[qid]["ok"] for qid in adv["G_temporal"]["ops"])
    }
    adversarial["H_contradiction_surfacing"] = {
        "ok": all(per_query[qid]["ok"] for qid in
                  adv["H_contradiction_surfacing"]["queries"])
    }
    adversarial["E_confidence_non_authority"] = confidence_check(
        contract, baseline_doc)
    adversarial["_all_ok"] = all(v.get("ok") for k, v in adversarial.items()
                                 if k != "_all_ok")
    return adversarial


def confidence_check(contract: dict, baseline_doc: dict) -> dict:
    """E: same corpus, inverted confidences → identical semantics (primary
    sets, conflicts, statuses, reason codes). Confidence values are masked
    from the comparison."""
    variant_claims = []
    for claim in CORPUS["claims"]:
        c = dict(claim)
        if c["id"] in CONFIDENCE_VARIANT:
            c["confidence"] = CONFIDENCE_VARIANT[c["id"]]
        variant_claims.append(c)
    variant = {"corpus_version": CORPUS["corpus_version"] + "-conf-variant",
               "clock": CORPUS["clock"], "claims": variant_claims,
               "operations": CORPUS["operations"]}
    wanted = {"Q01", "Q06"}

    def normalized(doc):
        d = mask_doc(doc)

        def scrub(node):
            # confidence appears at result claims AND inside embedded
            # conflict_sets[].claims[] / relation_context[].claim dicts
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "confidence":
                        node[key] = None
                    else:
                        scrub(value)
            elif isinstance(node, list):
                for item in node:
                    scrub(item)

        scrub(d)
        return canonical(d)

    with MemoryGraph(":memory:", clock=harness.SteppedClock()) as mg:
        build_corpus(mg, variant)
        # non-vacuity guard: the variant build MUST actually carry the
        # overridden confidences, otherwise E proves nothing
        built = {c.id: c.confidence for c in
                 (mg.get_claim(cid) for cid in CONFIDENCE_VARIANT)}
        variant_applied = all(
            abs(built[cid] - conf) < 1e-9
            for cid, conf in CONFIDENCE_VARIANT.items())
        steps = [s for s in execute_contract(mg, contract)
                 if s.get("note") in wanted]
        variant_doc = harness.doc("M5", steps)

    base = harness.doc("M5", [s for s in baseline_doc["steps"]
                              if s.get("note") in wanted])
    same = normalized(variant_doc) == normalized(base)
    return {"ok": same and variant_applied,
            "compared_ops": sorted(wanted),
            "variant_confidences_applied": variant_applied,
            "confidence_masked": True}


# -- main ----------------------------------------------------------------------


def main() -> int:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    contract_text = CONTRACT_PATH.read_text(encoding="utf-8")
    contract = json.loads(contract_text)
    contract_hash = sha256(canonical(contract))
    corpus_hash = sha256(canonical(CORPUS))
    prereg_ok = contract["corpus_hash"] == corpus_hash
    print(f"corpus_hash   {corpus_hash}")
    print(f"contract_hash {contract_hash}")
    print(f"preregistration (corpus hash pinned in contract): "
          f"{'PASS' if prereg_ok else 'FAIL'}")

    failures = []

    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(pathlib.Path(tmp) / "dogfood.sqlite")

        # -- instance A: build corpus on FILE db, run full contract ----------
        mg_a = MemoryGraph(db_path, clock=harness.SteppedClock())
        build_corpus(mg_a)
        inv_a = mg_a.verify_invariants()
        run_a = run_contract_checks(mg_a, contract)
        run_a["adversarial"] = finalize_adversarial(
            run_a["adversarial"], run_a["per_query"], contract, run_a["doc"])
        mg_a.close()

        results_a = mask_doc(run_a["doc"])
        (RUNTIME / "results.json").write_text(
            canonical({
                "scenario": "M5 dogfood (instance A, file-backed)",
                "corpus_version": CORPUS["corpus_version"],
                "corpus_hash": corpus_hash,
                "contract_hash": contract_hash,
                "preregistration_ok": prereg_ok,
                "invariants_ok": inv_a.ok,
                "per_query": run_a["per_query"],
                "adversarial": run_a["adversarial"],
                "steps": results_a["steps"],
            }) + "\n", encoding="utf-8")

        # -- instance B: reopen, preservation checks + full rerun -------------
        mg_b = MemoryGraph(db_path)
        reopen_checks = preservation_checks(mg_b)
        run_b = run_contract_checks(mg_b, contract)
        mg_b.close()
        results_b = mask_doc(run_b["doc"])
        parity_ok = canonical(results_a) == canonical(results_b)

        file_reopen_ok = all(reopen_checks.values())
        parity_failures = [q for q, per in run_b["per_query"].items()
                           if not per["ok"]]
        (RUNTIME / "reopen-results.json").write_text(
            canonical({
                "scenario": "M5 dogfood (instance B, reopened)",
                "preservation_checks": reopen_checks,
                "parity_byte_identical": parity_ok,
                "per_query": run_b["per_query"],
                "steps": results_b["steps"],
            }) + "\n", encoding="utf-8")

        if not prereg_ok:
            failures.append("preregistration: corpus hash mismatch")
        failures.extend(run_a["failures"])
        if not run_a["adversarial"]["_all_ok"]:
            bad = [k for k, v in run_a["adversarial"].items()
                   if isinstance(v, dict) and not v.get("ok", True)]
            failures.append(f"adversarial failures: {bad}")
        if not inv_a.ok:
            failures.append("invariants failed on instance A")
        if not file_reopen_ok:
            failures.append(f"file-backed reopen: {reopen_checks}")
        if not parity_ok:
            failures.append("reopen parity: outputs differ (byte compare)")
        failures.extend(f"reopen {q}: {f}" for q in parity_failures
                        for f in run_b["per_query"][q]["failures"])

        # -- §9 invariant probe ------------------------------------------------
        probe_doc = invariant_probes()
        (RUNTIME / "invariant-probe.json").write_text(
            canonical(probe_doc) + "\n", encoding="utf-8")
        if not all(p["detected"] for p in probe_doc["probes"]):
            failures.append("invariant probe: a corruption went undetected")

        # -- §10 performance sanity --------------------------------------------
        perf_doc = performance_sanity()
        (RUNTIME / "performance-sanity.json").write_text(
            canonical(perf_doc) + "\n", encoding="utf-8")
        if perf_doc["pathological"]:
            failures.append(f"performance sanity: {perf_doc['pathological']}")

    # artifacts that do not need the temp db
    print()
    print(f"FILE_BACKED_REOPEN : {'PASS' if file_reopen_ok else 'FAIL'}")
    print(f"REOPEN_PARITY      : {'PASS' if parity_ok else 'FAIL'} "
          f"(byte-identical canonical output)")
    print(f"INVARIANT_PROBE    : "
          f"{'PASS' if all(p['detected'] for p in probe_doc['probes']) else 'FAIL'}")
    print(f"PERFORMANCE_SANITY : claims={perf_doc['claims']} "
          f"relations={perf_doc['relations']} queries={perf_doc['query_count']} "
          f"wall={perf_doc['total_wall_seconds']:.2f}s "
          f"db={perf_doc['db_file_bytes']} bytes")
    print(f"DOGFOOD QUERIES    : "
          f"{sum(1 for p in run_a['per_query'].values() if p['ok'])}"
          f"/{len(run_a['per_query'])} matched pre-registered expectations")
    if failures:
        print()
        print("M5 FAILURES:")
        for f in failures:
            print("  -", f)
        return 1
    print()
    print("M5 DOGFOOD: ALL GATES PASS")
    return 0


def preservation_checks(mg: MemoryGraph) -> dict:
    """§3 gate: prove everything survived close+reopen on a NEW instance."""
    claims = {c.id: c for c in
              (mg.get_claim(cid) for cid in
               (claim["id"] for claim in CORPUS["claims"]))}
    checks = {
        "claims_preserved":
            all(c is not None for c in claims.values()) and len(claims) == 26,
        "relations_preserved":
            len(mg._store.all_relations()) == 7
            and len(mg.conflicts(active_only=False)) >= 3,
        "supersession_preserved":
            claims["mc_entry_old"].status.value == "SUPERSEDED"
            and claims["mc_entry_old"].superseded_by == "mc_entry_new",
        "effective_status_preserved":
            C.effective_status(claims["mc_flag"],
                               "2026-01-01T00:40:00Z") == C.EffectiveStatus.EXPIRED
            and C.effective_status(claims["mc_test_pytest"],
                                   "2026-01-01T00:40:00Z") == C.EffectiveStatus.ACTIVE
            and C.effective_status(claims["mc_expire_demo"],
                                   "2026-01-01T00:40:00Z") == C.EffectiveStatus.EXPIRED,
        "conflict_sets_preserved":
            sorted(cs.conflict_id for cs in mg.conflicts(active_only=True)) ==
            ["cs:mc_timeout_30:mc_timeout_60", "cs:mc_timeout_30:mc_timeout_90",
             "cs:mc_timeout_60:mc_timeout_90"],
        "lineage_preserved":
            [c.id for c in mg.lineage("mc_entry_new").predecessors] ==
            ["mc_entry_old"],
        "fts_works":
            [r.claim.id for r in mg.retrieve(
                "api entry point", scope="project:alpha",
                at_time="2026-01-01T00:40:00Z").results] == ["mc_entry_new"],
        "reason_codes_correct": all(
            {"LEXICAL_MATCH", "SCOPE_EXACT", "ACTIVE_AT_QUERY_TIME"} <=
            {rc.code for rc in r.reason_codes}
            for r in mg.retrieve("api entry point", scope="project:alpha",
                                 at_time="2026-01-01T00:40:00Z").results),
        "invariants_ok_after_reopen": mg.verify_invariants().ok,
    }
    return checks


def invariant_probes() -> dict:
    """§9: bounded test-only corruption; verify_invariants must DETECT.
    Probes run on throwaway in-memory graphs; the dogfood database is never
    corrupted and nothing is auto-repaired."""
    probes = []

    def corrupt(name: str, sql: str, expect_check: str) -> None:
        mg = MemoryGraph(":memory:", clock=harness.SteppedClock())
        try:
            build_corpus(mg)
            assert mg.verify_invariants().ok
            mg._store._conn.execute(sql)
            report = mg.verify_invariants()
            failed = [c.name for c in report.checks if not c.ok]
            probes.append({
                "probe": name,
                "corruption": sql.strip()[:120],
                "detected": not report.ok and expect_check in failed,
                "failed_checks": failed,
            })
        finally:
            mg.close()

    corrupt("superseded_status_overwritten",
            "UPDATE claims SET status='ACTIVE' WHERE id='mc_entry_old'",
            "status_consistent_with_relations")
    corrupt("superseded_by_cache_corrupted",
            "UPDATE claims SET superseded_by='mc_bogus' WHERE id='mc_entry_old'",
            "status_consistent_with_relations")
    corrupt("fts_index_row_removed",
            "INSERT INTO claims_fts(claims_fts, rowid, content) "
            "SELECT 'delete', rowid, content FROM claims WHERE id='mc_flag'",
            "fts_synchronized")
    return {"probes": probes, "auto_repair": False,
            "note": "detection only; corrupt graphs are discarded, never "
                    "silently repaired"}


def performance_sanity() -> dict:
    """§10: NOT a benchmark campaign. Wall time / DB size / query count only."""
    import os
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(pathlib.Path(tmp) / "perf.sqlite")
        t0 = time.perf_counter()
        mg = MemoryGraph(db_path, clock=harness.SteppedClock(step=1))
        prov = {"source": "benchmark", "source_ref": "perf-synth"}
        n = 1000
        for i in range(n):
            mg.remember(
                f"synthetic claim number {i} about module {i % 50} "
                f"and widget {i % 17}",
                "project:perf", "benchmark", f"perf:{i}",
                claim_id=f"mc_p{i:04d}")
        for i in range(1, n):  # SUPPORTS chain
            mg.relate(f"mc_p{i:04d}", C.RelationKind.SUPPORTS,
                      f"mc_p{i - 1:04d}", provenance=prov)
        for i in range(2, n, 2):  # DERIVED_FROM forest (acyclic)
            mg.relate(f"mc_p{i:04d}", C.RelationKind.DERIVED_FROM,
                      f"mc_p{i - 2:04d}", provenance=prov)
        for i in range(5, n, 5):  # CAUSED_BY forest (acyclic)
            mg.relate(f"mc_p{i:04d}", C.RelationKind.CAUSED_BY,
                      f"mc_p{i - 3:04d}", provenance=prov)
        for i in range(300):  # CONTRADICTS pairs
            mg.relate(f"mc_p{i:04d}", C.RelationKind.CONTRADICTS,
                      f"mc_p{i + 500:04d}", provenance=prov)
        for j in range(50):  # supersession chain
            mg.remember(f"synthetic superseder number {j}", "project:perf",
                        "benchmark", f"perf:sup:{j}",
                        claim_id=f"mc_p{s_up(j)}")
            if j > 0:
                mg.relate(f"mc_p{s_up(j)}", C.RelationKind.SUPERSEDES,
                          f"mc_p{s_up(j - 1)}", provenance=prov)
        build_wall = time.perf_counter() - t0

        queries = [
            ("synthetic claim number 7", None, False),
            ("module 3 widget 5", "project:perf", False),
            ("synthetic", "project:perf", False),
            ("synthetic", "project:perf", True),
            ("claim number 42 widget 10", "project:perf", False),
            ("module 3", None, False),
        ]
        q0 = time.perf_counter()
        result_bundles = 0
        for q, scope, inactive in queries:
            mg.retrieve(q, scope=scope, at_time="2026-01-01T00:30:00Z",
                        limit=10, include_inactive=inactive)
            result_bundles += 1
        sets = mg.conflicts(active_only=True)
        result_bundles += 1
        inv = mg.verify_invariants()
        query_wall = time.perf_counter() - q0
        total = time.perf_counter() - t0
        db_size = os.path.getsize(db_path)
        relation_count = len(mg._store.all_relations())
        claim_count = len(mg._store.all_claim_rows())
        mg.close()

    pathological = []
    if total > 60.0:
        pathological.append(f"total wall {total:.1f}s exceeds 60s guard")
    if db_size > 50 * 1024 * 1024:
        pathological.append(f"db size {db_size} exceeds 50MB guard")
    return {
        "claims": claim_count,
        "relations": relation_count,
        "query_count": result_bundles,
        "build_wall_seconds": round(build_wall, 3),
        "query_wall_seconds": round(query_wall, 3),
        "total_wall_seconds": round(total, 3),
        "db_file_bytes": db_size,
        "invariants_ok": inv.ok,
        "pathological": pathological,
        "disclaimer": "sanity gate against pathological behaviour only; "
                      "NO production scalability claim",
    }


def s_up(j: int) -> int:
    return 1000 + j


if __name__ == "__main__":
    raise SystemExit(main())
