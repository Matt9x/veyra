# METRIC-SEMANTICS — frozen metric definitions for v0.1

`METRIC_VERSION = "v0.1"`. Exactly six metrics are frozen. Every metric is
computed without runtime `RetrievalBundle` content — using `RetrievalBundleRecord`s plus the frozen scenario/experiment ground truth each metric requires (R5_DOCUMENTATION_CORRECTION = AUDIT_RECORD_PLUS_FROZEN_GROUND_TRUTH).
Adding, removing, or redefining a metric requires a `METRIC_VERSION` bump.

For each metric: exact formula, required ground truth, what it measures, and
what it does NOT prove. No metric implies agent task success; that linkage
belongs to a future VeritasBench study and is out of scope here.

---

## M1. evidence_need_coverage

- Formula: `(# required needs with final status COVERED or CONTESTED) / (# required needs)`,
  where required = priority rank < 3. Empty denominator ⇒ 1.0 by convention.
- Ground truth: the scenario's declared need list (from request.json).
- Measures: whether retrieval reached declared evidence sufficiency.
- Does NOT prove: that the retrieved content is correct, complete, or
  authoritative (N01). CONTESTED needs count as covered — disputed coverage is
  still coverage.

## M2. redundant_retrieval_rate

- Formula: `(# selected items whose content_hash was already known — in the
  ledger or live evidence — immediately before their selection) / (# selected
  items)`. Known-before is replayed in cycle order across records, seeded with
  the scenario's initial ledger/evidence hashes (ground truth).
- Ground truth: initial `seen_content_hashes` + initial evidence item hashes.
- Measures: discipline against context pollution (target 0; asserted in R03,
  R12).
- Does NOT catch near-duplicates below the Jaccard 0.9 threshold, nor
  topically redundant but hash-distinct evidence.

## M3. conflict_surface_rate

- Formula: `(# ConflictRecords surfaced across bundles) / (# conflicts in the
  scenario ground truth)`, counted across ALL availability states — a WITHHELD
  or UNAVAILABLE counterpart counts as surfaced (the disagreement is surfaced;
  its content is not).
- Ground truth: the scenario's declared conflict pairs.
- Measures: whether known disagreement reaches the agent (N03). Asserted in
  R05, R16.
- Does NOT prove: that surfaced conflicts are exhaustive over the corpus, nor
  that any conflict is resolved.

## M4. stop_decision_accuracy

- Formula: `(# scenarios whose final stop state equals the expected state) / (# scenarios)`.
- Ground truth: `expected_stop_state` per scenario.
- Measures: correctness of the stop policy against frozen expectations.
- Does NOT prove: real-task sufficiency — that a human would agree retrieval
  was enough; only that the policy applied its frozen rules.

## M5. provenance_completeness

- Formula: `(# selected audit items with all four provenance fields present
  and non-null: provider_id, query, retrieved_at, candidate_rank) / (# selected
  audit items)`. Empty denominator ⇒ 1.0. Must equal 1.0 in every scenario.
- Ground truth: none beyond the records themselves (structural property).
- Measures: the no-anonymous-chunks guarantee.
- Does NOT prove: that host/provider-supplied provenance is truthful — only
  that it is present.

## M6. counterevidence_recall

- Formula: `(# COUNTEREVIDENCE needs whose final status is CONTESTED via
  explicit opposition) / (# COUNTEREVIDENCE needs)`. Empty denominator ⇒ 1.0.
- Ground truth: the scenario's COUNTEREVIDENCE need list.
- Measures: whether disconfirming evidence is actually reached when requested
  (R10). A need "covered" by novelty alone would be a policy violation, not a
  recall success.
- Does NOT prove: hypothesis quality, nor that the opposition is the strongest
  available.

---

Rejected metrics (frozen rejections): composite "retrieval utility" scalars
(the bundle already decomposes coverage / novelty / scope / conflict / cost,
all recoverable); "retrieval_efficiency" (vague denominator). No metric may be
tuned after seeing model outcomes — evaluation discipline follows PLAN.md §38
(freeze versions, fixtures, corpus hashes, budgets before outcomes).
