# SkillForge Architecture (v0.1)

Implements PLAN.md r0.2 §5. All authority boundaries below are structural, not advisory.

```
        PROPOSER (HUMAN_CURATOR | EXTRACTOR | PROPOSER_AGENT | future EXTERNAL_AGENT)
            │  propose(spec, proposer)         ← MAY PROPOSE and REQUEST EVALUATION;
            ▼                                     may NOT commit promotion
   SafetyValidator (safety-rulepack-v1, R1–R9) ──REJECT──▶ SkillRecord: REJECTED
            │ PASS
            ▼
   SkillCandidate (CANDIDATE — immutable, SHA-256 content-hash pinned)
            │
            ▼
   ValidationEngine (only writer of validation evidence)
     ValidationPolicy(promotion-policy-v0.1) + FixtureRegistry(fixtures-v1)
     → ValidationAssignment (deterministic exam; proposer suggestions advisory only)
     → deterministic fixture simulator → ValidationRecords (FIXTURE_ONLY)
            │ contract met ⇒ status VALIDATED
            ▼
   evaluate_promotion(ref)  — PURE, no writes, callable by anyone
     checks R1–R8 ⇒ PASS | FAIL | INSUFFICIENT_EVIDENCE + reason codes
            │ PASS (decision object)
            ▼
   commit_promotion(decision, actor) — ONLY path to PROMOTED
     role gate: HUMAN_CURATOR | PROMOTION_SERVICE (proposer / agents refused)
     freshness: re-evaluation must match, else STALE_DECISION
            │ committed
            ▼
   SkillRecord (PROMOTED | DISABLED | SUPERSEDED | REJECTED)
            │
            ▼
   SkillSelector (pure)  PROMOTED pool → regression exclusion → trigger → scope
                         → preconditions → conflicts/dominance → SkillBundle
            │ SkillSelectionResult {selected, rejected, ambiguities, unmet_preconditions}
            ▼
   SkillBundle (advisory only; carries evidence_tier + FIXTURE_ONLY licensing warning)
```

## Modules

| Module | Responsibility |
|---|---|
| `contracts.py` | Frozen typed structures; canonical JSON + SHA-256; condition/scope/trigger evaluation semantics |
| `explain.py` | Canonical reason-code catalog (single enum + `SAFETY_REJECT_<RULE_ID>` form); no free-form authoritative strings |
| `store.py` | SQLite persistence; append-only ledgers; hash-locked payloads; `status_events` authoritative with `skills.status` as derived projection; `verify_status_projection()` |
| `validation.py` | `ValidationPolicy` / `FixtureRegistry` / `ValidationAssignment`; deterministic fixture simulator; contract evaluation; engine-only evidence writes |
| `safety.py` | `safety-rulepack-v1` (R1–R9); fail closed; runs at ingest and inside promotion evaluation |
| `promotion.py` | `evaluate_promotion` (pure) and `commit_promotion` (role-gated, freshness-checked); `record_promotion_evaluation` (mechanical FAIL→REJECTED, exactly once); supersession |
| `selection.py` | Deterministic selection, conflict/dominance clusters, bundle construction |
| `metrics.py` | The five approved metrics, each as value/numerator/denominator/evidence |
| `api.py` | `SkillForge` facade — the only supported entry point |
| `cli.py` | Thin JSON-in/JSON-out CLI over the facade; no CLI-only semantics |

## Persistence (SQLite)

Tables: `skills`, `status_events`, `validation_runs`, `validation_assignments`,
`promotion_decisions`, `trajectories`, `meta`.

- Payload rows are hash-locked: `content_hash` (SHA-256 over canonical JSON) verified on
  every authoritative read. A changed skill is a **new version**; history is never UPDATEd.
- **`status_events` is the lifecycle authority (I15).** `skills.status` is a derived
  cache (deterministic fold of events, last `to_status` wins), updated write-through in
  the same transaction as the event append. `verify_status_projection()` refolds the
  ledger and proves equality; a status with no backing event is an inconsistency, not truth.
- `meta` persists `schema_version`, `promotion_policy_version`, `safety_rulepack_version`.

## Determinism

Same persisted state ⇒ same assignment, same validation record, same promotion
decision, same selection result. Iteration is sorted; timestamps are recorded but never
used in verdict logic; no randomness anywhere; run/decision/assignment ids are derived
hashes of their semantic inputs.
