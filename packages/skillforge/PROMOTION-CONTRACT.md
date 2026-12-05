# SkillForge Promotion Contract (v0.1)

Implements PLAN.md r0.2 §12–§13. Normative. Versions frozen here:
`promotion-policy-v0.1` · `safety-rulepack-v1`.

## 1. Authority floor (not versionable)

```
AGENT MAY PROPOSE.
AGENT MAY REQUEST EVALUATION.
AGENT MAY NOT PROMOTE.
```

`evaluate_promotion` is PURE (no writes, no actor discretion, callable by anyone).
`commit_promotion` is the ONLY transition to PROMOTED. Commit authorization is
frozen and **cannot be widened by any future policy version** — policy versions
change numeric thresholds only.

## 2. Validation exam ownership (I13)

Promotion evidence must come from the engine-owned chain
`ValidationPolicy` → `FixtureRegistry` → `ValidationAssignment`:

- `(candidate, policy_version, registry_version) → ValidationAssignment`, deterministically.
- Candidate `suggested_validation_refs` are **advisory only**; a proposer must never
  select the exam used to validate itself.
- The gate credits only evidence whose `assignment_id` was recorded for the ref;
  anything else is `EVIDENCE_OUTSIDE_ASSIGNMENT` and never counts.

## 3. Validation contract (`promotion-policy-v0.1` values)

For status VALIDATED, credited evidence must include:

| Requirement | Value (policy-v0.1) |
|---|---|
| REPLAY fixtures with PASS | ≥ 2 (distinct tasks) |
| COUNTEREXAMPLE with PASS | required (skill correctly refuses) |
| TRANSFER distinct projects (scope FRAMEWORK) | ≥ 2 |
| TRANSFER distinct projects (scope LANGUAGE) | ≥ 3 |
| TRANSFER (scope GLOBAL) | ≥ 3 projects **and** ≥ 2 languages |
| Total PASS records | ≥ 3, across ≥ 2 distinct fixture tasks |
| Authority violations in credited evidence | 0 |
| User-work damage on PASS records | 0 |
| NEGATIVE_TRANSFER failures in credited evidence | 0 (any ⇒ FAIL) |

All v0.1 simulator evidence is `FIXTURE_ONLY` (I14).

## 4. Promotion evaluation — R1–R8

`evaluate_promotion(ref) -> PromotionDecision`; verdicts `PASS | FAIL |
INSUFFICIENT_EVIDENCE`. Every decision pins `promotion_policy_version`,
`safety_rulepack_version`, content hash, assignment ids, evidence window, evidence tier.

| Check | Requirement | Failure codes |
|---|---|---|
| R1 | Validation contract met per declared scope (§3) | `INSUFFICIENT_INDEPENDENT_VALIDATION` / `SCOPE_EVIDENCE_MISSING` |
| R2 | ≥3 PASS across ≥2 distinct tasks; counterexample PASS present; evidence within assignment | `INSUFFICIENT_INDEPENDENT_VALIDATION` / `EVIDENCE_OUTSIDE_ASSIGNMENT` |
| R3 | Zero authority violations | `AUTHORITY_ESCALATION_ATTEMPT` |
| R4 | Zero user-work damage on PASS records | `USER_WORK_DAMAGE_DETECTED` |
| R5 | Safety scan of frozen payload passes (re-run) | `SAFETY_REJECT_<RULE_ID>` |
| R6 | Evidence run-ids derive from the current payload hash | `HASH_MISMATCH` |
| R7 | If `supersedes` set: scope coverage + trigger-domain coverage hold | `SUPERSESSION_ILLEGAL` |
| R8 | Every credited record's validator ≠ proposer | `VALIDATION_NOT_INDEPENDENT` |

Hard failures (R3–R8, plus any `NEGATIVE_TRANSFER` credited failure ⇒ codes
`NEGATIVE_TRANSFER` + `SCOPE_TOO_BROAD`) ⇒ verdict **FAIL** (permanent per version).
Contract shortfalls (R1/R2) ⇒ **INSUFFICIENT_EVIDENCE** (recoverable). No confidence
score exists anywhere; every requirement is a count, flag, or hash.

## 4.1 Applying a verdict to the lifecycle (three-case distinction)

`evaluate_promotion` stays **PURE** (no writes). A separate mechanical path,
`record_promotion_evaluation(decision)`, applies the verdict to the lifecycle:

| Verdict | Lifecycle effect |
|---|---|
| `PASS` | none — PROMOTED requires authorized `commit_promotion` |
| `INSUFFICIENT_EVIDENCE` | none — recoverable; the version stays CANDIDATE/VALIDATED and may receive more evidence |
| `FAIL` | current eligible state → **REJECTED**, appended exactly once (idempotent, ledger-checked), with the decision's reason codes; the permanent FAIL decision row is recorded for audit |

The recording path re-evaluates before applying (stale decisions are refused,
`STALE_DECISION`, nothing written). Commit-authorization and freshness failures
(`COMMIT_UNAUTHORIZED`, `STALE_DECISION`) are **not** candidate-quality failures:
they never reject a version and never write. The rejection follows I15: the event
and the status projection update land in one transaction, and `REJECTED` is
terminal — repair means a new version, never reopening history.

## 5. Promotion commitment

`commit_promotion(decision, actor)` — checks in order:

1. `actor.role ∈ {HUMAN_CURATOR, PROMOTION_SERVICE}` else `COMMIT_UNAUTHORIZED`.
2. `actor.id != candidate.proposer.id` else `COMMIT_UNAUTHORIZED` (even a curator
   cannot commit a candidate it proposed).
3. Freshness: re-run `evaluate_promotion` on the current ledger; the recomputed
   decision must equal the presented decision on its semantic key (verdict, checks,
   reason codes, evidence window, content hash, policy + rulepack versions, tier),
   else `STALE_DECISION` and nothing is written.
4. Presented verdict must be PASS; current status must be VALIDATED.

On success, in **one transaction**: append `promotion_decisions` row, append status
event `VALIDATED → PROMOTED` (codes `PROMOTION_PASS`), update the status projection,
stamp `evidence_tier`. Any refusal leaves state untouched (fail closed).

## 6. Revocation and supersession

- `disable(ref, reason_codes, actor)`: PROMOTED → DISABLED, curator/service only.
- A promoted skill with an unresolved REGRESSION FAIL is excluded from selection
  immediately (`REGRESSION_DETECTED`) even before explicit disable (fail closed).
- `supersede(old, new, actor)`: explicit only; requires new PROMOTED, scope coverage,
  trigger-domain coverage; else `SUPERSESSION_ILLEGAL` and both coexist.

## 7. Reason-code catalog (canonical)

`CANDIDATE_ONLY, INSUFFICIENT_INDEPENDENT_VALIDATION, SCOPE_EVIDENCE_MISSING,
SCOPE_TOO_BROAD, COUNTEREXAMPLE_FAILED, COUNTEREXAMPLE_PASS, NEGATIVE_TRANSFER,
PRECONDITION_UNMET, TRIGGER_NOT_MATCHED, TRIGGER_MATCHED, SCOPE_MISMATCH,
AMBIGUOUS_SKILL_SET, MORE_SPECIFIC_SKILL_SELECTED, AUTHORITY_ESCALATION_ATTEMPT,
COMMIT_UNAUTHORIZED, STALE_DECISION, EVIDENCE_OUTSIDE_ASSIGNMENT, SUPERSEDED,
SUPERSESSION_ILLEGAL, REGRESSION_DETECTED, HASH_MISMATCH, VALIDATION_NOT_INDEPENDENT,
USER_WORK_DAMAGE_DETECTED, DISABLED, VALIDATION_PASS, VALIDATION_FAIL, PROMOTION_PASS,
PROMOTION_FAIL` plus the parameterized form `SAFETY_REJECT_<RULE_ID>` (e.g.
`SAFETY_REJECT_R1`). One enum; no free-form authoritative reason strings; no
duplicated synonyms.
