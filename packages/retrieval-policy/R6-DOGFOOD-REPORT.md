# R6 DOGFOOD REPORT — veritas-retrieval-policy v0.1

- Experiment: `r6-dogfood-001` (preregistered in `runtime/r6/r6-preregistration.json`, committed `de1a66c` BEFORE any outcome existed)
- Authority: PLAN.md `v0.1-closure1.1`; R0–R5 final HEAD `87ad430e`
- R5 correction: `R5_DOCUMENTATION_CORRECTION = AUDIT_RECORD_PLUS_FROZEN_GROUND_TRUTH` (commit `1a0a2d9`; doc-only, no formula, no version bump)
- Policy: frozen v0.1 (`RETRIEVAL_POLICY_VERSION = "v0.1"`), zero semantic or constant changes during R6

## 1. Corpus freeze

7 real repository documents (everything that existed before registration), 251 chunks.

- Chunking rule: blank-line-separated blocks in document order, no merging/rewriting (`corpus-manifest.json`).
- Per-file SHA256 + per-chunk SHA256 recorded.
- `corpus_snapshot_hash = 68201e68bfc6a7b91d17ea7a6e7e7bd771836e5818a8ea96563f40477cf1704f`
- Verified unchanged at run time (the runner re-extracts and asserts the snapshot hash).

No document was authored for R6. Conflict ground truth: **NONE_OBSERVED** — the corpus
documents are mutually consistent; no conflict task was preregistered and none was
manufactured.

## 2. Design

Single variable: selection policy only. Both arms received identical corpus, queries,
chunking, scope, candidate pool (all 251 chunks), `max_items = 3`, `max_total_chars = 5000`,
`query_time = 1`.

- **CONTROL** `naive-lexical-topk`: raw question-token overlap (+1 all-terms bonus), ties by
  chunk id, greedy top-k within budget. No needs, no novelty, no conflicts, stop = TOP_K.
- **TREATMENT**: frozen v0.1 policy (`retrieve()`) with preregistered `EvidenceNeed`s,
  novelty ledger, conflict attachment, 9-state stop policy.

## 3. Per-task results

| Task | Question (abridged) | Control selected | Treatment selected | Expected useful | Hit C/T | Chars C/T | Stop | Notes |
|---|---|---|---|---|---|---|---|---|
| D01 | Who may authorize DONE? | INTEGRATION-CONTRACT#006, #004, PLAN#005 | INTEGRATION-CONTRACT#009 | INVARIANTS#008, INTEGRATION-CONTRACT#009 | ✗/✓ | 2388/349 | ENOUGH_EVIDENCE | Control bought scope/noise chunks; treatment went straight to the ownership clause |
| D02 | Does evidence_need_coverage prove correctness? | PLAN#046, #047, METRIC-SEMANTICS#005 | METRIC-SEMANTICS#005 | METRIC-SEMANTICS#005 | ✓/✓ | 3304/476 | ENOUGH_EVIDENCE | Both hit |
| D03 | When does STRUCTURAL conflict exist? | PLAN#031, #046, AGENTS#009 | PLAN#030 | RETRIEVAL-SEMANTICS#046–048 | ✗/✗ | 3818/470 | ENOUGH_EVIDENCE | Treatment selected PLAN#030 — the structural proof rule itself; topically correct but outside my preregistered chunk set. Preregistration narrowness, counted as a miss |
| D04 | Can src/config.py include src/config.py.bak? | RETRIEVAL-SEMANTICS#021 + 2 others | RETRIEVAL-SEMANTICS#021 | RETRIEVAL-SEMANTICS#021, #020 | ✓/✓ | 1810/362 | ENOUGH_EVIDENCE | Both hit the boundary rule |
| D05 | Is novel empirical evidence automatically counterevidence? | PLAN#046, #047, METRIC-SEMANTICS#005 | RETRIEVAL-SEMANTICS#055 | RETRIEVAL-SEMANTICS#052/#053/#055 | ✗/✓ | 4194/241 | ENOUGH_EVIDENCE | Discriminating task: control drowned in metric-plan chunks; treatment hit the opposition-only rule |
| D06 | Where does RetrievalBundle enter Veritas? | PLAN#045, #047, #052 | PLAN#052 | INTEGRATION-CONTRACT#008 | ✗/✗ | 3188/604 | ENOUGH_EVIDENCE | Treatment selected PLAN#052 (§30 Future Veritas seam, names zone Z3) — correct content, again outside the narrow preregistered set |
| D07 | Stop states + ENOUGH_EVIDENCE meaning? | PLAN#058, #023, #013 | INVARIANTS#005 | RETRIEVAL-SEMANTICS#063/#065/#066 | ✗/✗ | 4340/176 | ENOUGH_EVIDENCE | Multi-need: one invariant chunk covered both needs (stop ≠ complete, ENOUGH_EVIDENCE in In07); relevant but not preregistered |

## 4. Aggregate measures

| Measure | Control | Treatment |
|---|---|---|
| useful_source_hit | 2 / 7 | **4 / 7** |
| irrelevant_items_selected (total) | 14 | **1** |
| duplicate_items_selected | 0 | 0 |
| conflicts_surfaced | 0 | 0 (no preregistered conflict ground truth) |
| selected_chars (per task, range) | 1810–4340 | 176–604 |
| need_coverage (frozen M1, per task) | n/a | 1.00 on all 7 tasks |
| stop states | TOP_K ×7 | ENOUGH_EVIDENCE ×7 (= preregistered class) |

- **CONTROL_VS_TREATMENT: TREATMENT_BETTER** (preregistered rule: 4 > 2 hits).
- **REAL_CORPUS_DISCRIMINATION: OBSERVED** (D01 and D05: control missed, treatment hit).
- Treatment covered every task's needs with 1 chunk and stopped with `ENOUGH_EVIDENCE`
  (coverage-complete ⇒ stop); it spent 5–25× fewer characters than control.

The three treatment "misses" (D03, D06, D07) are reported, not tuned away: in each case the
policy selected topically correct, decision-useful chunks (PLAN.md#030 structural rule,
PLAN.md#052 Z3 seam, INVARIANTS#005 stop≠complete) that were *not* in the preregistered
useful sets. The mechanical miss definition stands; the narrow expectation sets are recorded
as preregistration error, not policy failure. No constant, threshold, or rule was changed
after outcomes (commit history is the evidence).

## 5. Integrity gate

| Criterion | Verdict | Evidence |
|---|---|---|
| A. Preregistration existed before outcomes | PASS | `de1a66c` (preregistration + manifest) precedes the results commit; `preregistration.py` is byte-idempotent |
| B. Corpus hashes unchanged | PASS | runner re-extracts corpus and asserts `corpus_snapshot_hash` before running |
| C. No semantic/version drift | PASS | `src/` untouched during R6 (only `runtime/` + docs); versions v0.1 everywhere |
| D. All runs reproducible | PASS | two full runs produced byte-identical `results.json` |
| E. Audit artifacts content-free | PASS | serialization scan over all 7 treatment records: no chunk content, no absolute paths, no secret-like strings |
| F. Failures reported, not tuned | PASS | D03/D06/D07 misses reported with explanations; zero constant changes |
| G. Non-vacuous real task end-to-end | PASS | 7 real-corpus tasks, all ended in the preregistered stop class with coverage 1.0 |

**R6_INTEGRITY_GATE = PASS**

## 6. Security check on the real corpus

`audit_content_safety`: 7 records scanned; 0 content leaks, 0 absolute local paths,
0 secret-like strings; all `source_ref`s are portable repository-relative paths.
The runtime bundle contains selected PUBLIC chunk content (by design); the persisted
`RetrievalBundleRecord`s do not.

## 7. Known limitations

- 7 tasks on one author's corpus; the author also wrote the docs, so expectation
  authoring was easy but the useful sets were still too narrow in 3 cases — an honest
  demonstration that preregistering *chunk-granular* expectations is harder than
  preregistering needs.
- Control uses raw question tokens including stopwords; a stronger lexical baseline
  (stopword filtering) was NOT used to keep the preregistered comparison simple — this
  inflates the treatment's apparent advantage and is recorded as such.
- The corpus has uniform `source_type` ("documentation"), so source-type defaults could
  not discriminate here.
- D07 shows the policy satisfies two needs with one chunk when a chunk legitimately
  covers both — efficient, but it makes per-need provenance coarser.
- Dogfood diagnostics are R6-only and live outside `METRIC_VERSION v0.1`; they are not
  the frozen six metrics and do not claim agent-task success.
