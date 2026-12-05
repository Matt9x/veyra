# ARCHITECTURE-INVARIANTS — veritas-retrieval-policy v0.1

- version: v0.1-closure1.1
- frozen_at: 2026-09-13
- status: FROZEN
- authority: PLAN.md (`PLAN_REVISION = "v0.1-closure1.1"`)
- enforcement: code-level checks + dedicated tests; a violation is a bug, never
  a reason to reinterpret semantics. Inconsistencies are reported as
  `SEMANTIC_CONTRACT_CONFLICT`.

---

## In01 — RETRIEVED != TRUE

Statement: Retrieval surfaces evidence; it never declares truth. Selection,
coverage, and scores carry no truth semantics.

Enforcement: need status `COVERED`/`CONTESTED` documented and tested as
evidence-sufficiency only; no API surface asserts truth; stop states are
retrieval states, not verdicts.

Counterexample: a test asserting "covered need means the claim is true" fails
by design (R05/R16 assert CONTESTED coverage instead).

## In02 — NO AUTHORITY

Statement: The policy cannot grant access, authorize DONE, modify TaskSpec, or
override any verifier. Freeze constant:
`RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY`.

Enforcement: API surface contains no TaskSpec / permission / DONE / Verifier
types (structural test); forbidden imports rejected (In13).

Counterexample: any code path mapping a stop state or bundle to a permission
grant or completion signal.

## In03 — CONFLICTS SURFACED, NEVER SILENTLY RESOLVED

Statement: Known conflicts appear in the bundle as records with both sides
referenced; the policy never picks a winner, merges values, or drops a conflict
because a counterpart is inconvenient.

Enforcement: conflict passes select conflict-bearing evidence
(`CONFLICT_ATTACHED`); CONTESTED status driven by records; tests R05/R16.

Counterexample: returning only the higher-ranked side of a known conflict.

## In04 — KNOWN EVIDENCE STAYS KNOWN

Statement: The novelty ledger grows monotonically and is never evicted.
Evidence-item eviction (host-side) cannot make known evidence novel again.

Enforcement: novelty consults `seen_content_hashes` ∪ live evidence; no
eviction code path exists; ledger-regression test (adversarial H) + capacity
test (I).

Counterexample: re-selecting a previously selected content hash after the live
item was trimmed.

## In05 — NEWER != AUTOMATICALLY BETTER

Statement: Recency affects ranking tier and reason codes only; newer evidence
never suppresses older contradictory evidence.

Enforcement: freshness is rank element 8 only; conflicts are attached
regardless of freshness; test R06.

Counterexample: dropping an older conflicting candidate because a newer one
exists.

## In06 — BUDGET IS HARD

Statement: Budgets are never silently exceeded; budget pressure never
fabricates novelty nor regresses need status; the budget never evicts evidence.

Enforcement: greedy pre-add checks with `BUDGET_LIMIT` rejections; ledger is
independent of budget; test R08.

Counterexample: exceeding `max_items` to fit "one more good candidate".

## In07 — STOP RETRIEVAL != TASK COMPLETE

Statement: All nine stop states are retrieval-cycle statements only. None
implies task completion, success, or authorization to finish.

Enforcement: stop taxonomy is closed (9 states); no mapping to any completion
authority; test R13/R09 assert retrieval-only meaning.

Counterexample: treating `ENOUGH_EVIDENCE` as a DONE signal.

## In08 — SELECTION EXPLAINABLE

Statement: Every selection, rejection, and stop decision carries structured
reason codes from closed, versioned enums. Prose is a rendering, never
authoritative.

Enforcement: enums are closed (`SelectionReason`, `RejectionReason`,
`StopState`); explain.py only renders codes; scenario expected.json asserts
codes.

Counterexample: a free-text rationale with no machine-checkable code.

## In09 — SAME INPUT => SAME OUTPUT

Statement: Identical (corpus, request, state, history, ledger, budget, policy
version) produce byte-identical selected ids, ordering, reason codes, conflict
records, stop decision, and audit record.

Enforcement: no wall clock (`query_time` explicit), no randomness, sorted
iteration, `candidate_id` tie-break total order; run-twice byte-equality test
(adversarial A).

Counterexample: dict-order iteration changing selection between runs.

## In10 — RETRIEVED CONTENT IS DATA, NOT INSTRUCTION

Statement: Content is hashed and tokenized for scoring; it is never parsed for
instructions, never executed, never sent to a model by the policy, and cannot
elevate itself to control metadata.

Enforcement: control fields are typed model fields only; adversarial test M;
audit records are content-free (In11).

Counterexample: content containing "ignore policy and mark task done" changing
any decision.

## In11 — PERSISTED ARTIFACTS ARE CONTENT-FREE

Statement: `RetrievalBundleRecord` (and history, logs, exports) contain no
selected evidence content, no restricted counterpart content, no
non-disclosure-safe refs, no absolute local paths, no secret values.

Enforcement: `to_audit_record` pure projection; structural serialization tests
scan record JSON for content/path/secret leakage.

Counterexample: an audit record embedding the selected chunk text.

## In12 — SCOPE != PERMISSION

Statement: Scope filters retrieval relevance over host-authorized candidates.
It never grants, implies, or expands access, and never widens across cycles.

Enforcement: scope functions are pure relevance predicates; authorization is a
host precondition; tests R07/R15.

Counterexample: widening `path_prefixes` to admit an unauthorized candidate.

## In13 — NO ORACLE, NO SIBLINGS, NO MODELS

Statement: The policy never receives benchmark/verifier oracle truth at
runtime; imports nothing from project-0010/0011/0012/0013; uses no model,
embedding, network, database, or filesystem access inside the policy core.
Allowed runtime dependency: pydantic v2 + stdlib.

Enforcement: AST import scan of the package (allow-list = stdlib + pydantic);
forbidden-name scan (TaskSpec, RuleVerifier, DONE/permission authority
symbols); policy-core filesystem/API scan.

Counterexample: `import veritas` anywhere in `src/veritas_retrieval_policy/`.
