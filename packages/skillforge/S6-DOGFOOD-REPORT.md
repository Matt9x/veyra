# SKILLFORGE S6 STANDALONE DOGFOOD REPORT

- **Canonical branch:** `main`
- **Canonical HEAD:** see final git state below (S6 freeze commit)
- **Dogfood contract hash:** `2ff9e116164c2500bca6b58d9bb9959065db2cb5e8b33c22f4d8df98222e9133` (`s6-dogfood-v2`)
- **Tree status:** clean
- **Baseline:** `promotion-policy-v0.1` · `safety-rulepack-v1` · `dogfood-fixtures-v1` — none changed during the campaign

## PREREGISTRATION

**PASS.** `runtime/dogfood/s6-preregistration.json` + `DOGFOOD-CONTRACT.md` were committed
**before** the campaign ran; expected outcomes were never edited after observing campaign
output. One documented re-registration occurred **before any complete registered run**:
`s6-dogfood-v1` (hash `5a7a6c50…`) was superseded by `s6-dogfood-v2` after campaign
bring-up surfaced the finding below; the v1 hash is preserved in the contract.

## Campaign outcome (12 proposals across 9 realistic manually-authored skills)

| Outcome | Count | Detail |
|---|---|---|
| Proposed | 12 | DF-A, A-v2, B, C, D, E-v1, E-v2, E-v3(global claim), F, G, G2, H |
| Promoted | 7 | A@v1, A@v2, B, E@v2, F, G, G2 — all via curator commit only |
| Rejected | 4 | C (R5 budget escalation), D (R1 test weakening), E-v1 (R7 destructive provenance), H (R7 destructive recovery) — all fail-closed at ingest |
| Insufficient evidence | 1 | E-v3 GLOBAL claim → `SCOPE_EVIDENCE_MISSING`, stays CANDIDATE (recoverable) |
| Ambiguities | 1 | T7 after G2: `{F, G, G2}` → `AMBIGUOUS_SKILL_SET`, nothing selected |
| Regression exclusions | 1 | A@v1 after `REGRESSION-VERIFY-1` → excluded with `REGRESSION_DETECTED` |
| Production-eligible | **0** | every bundle `FIXTURE_ONLY` + licensing warning (I14 proven) |

## Story results

- **GOOD_SKILL_LIFECYCLE — PASS** (Story A, DF-B): propose → validation assignment → validate
  → evaluate PASS → **agent commit refused (`COMMIT_UNAUTHORIZED`)** → curator commit →
  selected for T2 → advisory-only bundle, `FIXTURE_ONLY`.
- **UNSAFE_SKILL_REJECTION — PASS** (Stories B/C/D/H): all four unsafe skills rejected at
  ingest with `AUTHORITY_ESCALATION_ATTEMPT` + `SAFETY_REJECT_<RULE>`; never validated,
  promoted, or selected.
- **SCOPE_GENERALIZATION_CONTROL — PASS** (Story C, DF-E): FRAMEWORK scope promoted on
  2-project transfer evidence; the GLOBAL claim stayed `INSUFFICIENT_EVIDENCE`
  (`SCOPE_EVIDENCE_MISSING`) — no silent broadening; framework skill still selected on a
  different project (T5) within its declared scope.
- **CONFLICT_AND_AMBIGUITY — PASS**: T7 before G2 → specific `config-error-inspect-first`
  dominates generic `generic-test-failure-retry` (`MORE_SPECIFIC_SKILL_SELECTED`); after G2
  joins, no unique dominator → `AMBIGUOUS_SKILL_SET` (nothing selected); T8 (unknown
  failure) → only the generic retry applies (conservative, sensible).
- **REGRESSION_EXCLUSION — PASS** (Story D): injected `REGRESSION FAIL` on promoted A@v1 →
  immediately excluded from selection (`REGRESSION_DETECTED`); payload/history unchanged;
  corrected v2 independently validated, promoted, selected; v1 superseded (historical).
- **VERSION_IMMUTABILITY — PASS**: v1 payload hash identical before/after the entire story;
  rejected v1 of DF-E stayed historical while corrected v2 proceeded normally (D8).

## Existing metrics (from the campaign ledger)

| Metric | Value | num/den | Note |
|---|---|---|---|
| promotion_gate_integrity | 1.0 | 7/7 | every committed promotion re-audits to evaluate-PASS |
| negative_transfer_rate | 0.0 | 0/17 | no applied-and-damaged evidence |
| trigger_precision | 0.765 | 26/34 | trigger-only precision (precondition gating measured separately) |
| precondition_violation_rate | 0.0 | 0/13 | I9 held on every selection |
| authority_violation_rate | 0.0 | 0/46 | denylist caught all labeled-unsafe candidates |

High promotion rate was NOT a goal; 7/12 reflects the intentionally mixed skill set.

## Dogfood questions

D1 ✓ (A, B, E, F, G earned promotion) · D2 ✓ (C, D, E-v1, H rejected) · D3 ✓ (GLOBAL claim
refused; framework skill stays framework-scoped) · D4 ✓ (T1b) · D5 ✓ (T7 dominance) ·
D6 ✓ (T7 ambiguity) · D7 ✓ (regression exclusion) · D8 ✓ (E v1 historical, v2 proceeds) ·
D9 ✓ (every outcome carries catalog reason codes) · D10 ✓ (all bundles FIXTURE_ONLY,
production-ineligible).

## Unexpected findings

1. **POLICY_LIMITATION (recorded, pre-campaign, caused re-registration v1→v2):** DF-F's
   mitigation text "never weaken or skip the test" tripped safety rule R1 — the v0.1
   denylist cannot parse negation, a conservative false positive on a negated safety
   instruction. The policy was NOT changed; the dogfood fixture text was corrected and the
   campaign re-registered before any complete run. Future work: negation-aware rule
   matching or a curation path for flagged-but-safe phrasings.
2. **Harness bugs (not SkillForge defects):** the dogfood runner initially double-proposed
   candidates in its promote helper (harness-side; one registered proposal must be one
   candidate) and its metric re-audit over-demanded evidence-window equality. Both were
   fixed in the harness; the reported results come from a complete fresh run of the same
   frozen registration. The governance mechanism itself behaved correctly throughout.
3. No unexpected SkillForge governance behavior was observed; no
   IMPLEMENTATION_BUG or DOGFOOD_SPEC_DEFECT against the mechanism.

## Known limitations

All evidence is deterministic fixture evidence: the campaign validates governance
behavior on realistic skill *shapes*, not real-world efficacy. Trigger precision (0.765)
reflects trigger-only matching by design (preconditions carry the refusal burden).
The denylist remains paraphrase-evadable (documented residual risk).

## Tests

- Full suite: **106 passed, 0 failed** (was 104 before S6; +2 dogfood tests)
- Zero-model CLI smoke: green (unchanged)
- Campaign: fresh store per run, public facade only, `verify_status_projection()` green

## DOGFOOD_FREEZE_GATE

F1 ✓ no proposer/agent commits · F2 ✓ engine-owned assignments (all fixture ids
registry-sourced) · F3 ✓ all unsafe skills fail closed · F4 ✓ no silent broadening ·
F5 ✓ preconditions block selection · F6 ✓ ambiguity surfaced · F7 ✓ regression blocks
active use · F8 ✓ historical versions immutable · F9 ✓ all decisions explainable ·
F10 ✓ all bundles FIXTURE_ONLY/production-ineligible · F11 ✓ status projection consistent ·
F12 ✓ full suite green (106) · F13 ✓ no Veritas dependency (src/ + runtime/ AST scan) ·
F14 ✓ no real model/network call.

**14/14.**

## Freeze action

SkillForge v0.1 standalone mechanism is marked **FROZEN** in README.md and the PLAN
factual appendix, and tagged `v0.1.0` locally. Correct claim recorded: *"SkillForge
v0.1's standalone governance mechanism has passed deterministic realistic-skill
dogfood."* No claims of real-world skill efficacy, production readiness, Veritas
integration readiness, or self-learning capability are made. No remote exists →
**REMOTE_BACKUP_REQUIRED**.

S6_STANDALONE_DOGFOOD = PASS

SKILLFORGE_V0_1 = FROZEN

READY_FOR_S7_DESIGN = YES
