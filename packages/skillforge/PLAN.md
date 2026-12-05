# VERITAS SKILLFORGE V0.1 IMPLEMENTATION PLAN

Status: PLAN MODE OUTPUT — design only, no implementation files created.
Date: 2026-09-13
Repository: project-0013-veritas-skillforge (greenfield; only `.git` exists)
Revision: r0.2 — pre-GoalMode revision. Six mandated changes: (1) promotion
evaluation split from promotion commitment; (2) validation-plan ownership moved
from candidate to engine (ValidationPolicy / FixtureRegistry / ValidationAssignment);
(3) evidence tiers (FIXTURE_ONLY / LIVE_VALIDATED) with production-injection
licensing rule; (4) persistence authority clarified (status_events authoritative,
skills.status = derived projection); (5) promotion_policy_version pinned into
every validation/promotion decision; (6) Z1/Z3 rationale corrected. Metric
`promotion_precision` renamed `promotion_gate_integrity`. All other r0.1
content unchanged except where these changes mechanically required it.

---

## 1. Executive decision

Build SkillForge v0.1 as a **standalone, zero-runtime-dependency Python package** (stdlib only: `dataclasses`, `enum`, `sqlite3`, `json`, `hashlib`, `re`; pytest as dev dependency, src layout, `requires-python >= 3.10`) that implements an **evidence-gated skill lifecycle**:

```
propose → safety check → validate (mechanical, fixture-based) → evaluate promotion (pure) + commit promotion (role-gated) → select (deterministic)
```

The three load-bearing choices:

1. **Authority is structural, not behavioral.** Promotion is two-phase. `evaluate_promotion()` is a pure, discretion-free function over an append-only evidence ledger that only the ValidationEngine can write — callable by anyone, including the proposing agent. `commit_promotion()` is a separate, role-gated act restricted to HUMAN_CURATOR / PROMOTION_SERVICE; it refuses the original proposer and any EXTERNAL_AGENT unconditionally. The proposer has no write path into validation and no path to commitment, so "proposer promotes itself" is not merely forbidden, it is unrepresentable.
2. **Determinism everywhere.** No LLM, no embeddings, no probabilistic scoring. Same persisted state ⇒ same promotion decision, same selection result, byte-identical.
3. **Fail closed.** Unmet precondition ⇒ not selected. Ambiguous skill set ⇒ nothing selected from the ambiguous cluster. Unparseable procedure ⇒ safety reject. Missing transfer evidence ⇒ no scope broadening.
4. **Policy choices are versioned, authority floors are not.** All numeric thresholds (passes, tasks, transfer-project counts) are pinned as `promotion_policy_version = "promotion-policy-v0.1"` into every validation/promotion decision — they are explicit policy choices, not universal research truths. The commit-role authority floor is frozen and not weakenable by policy versions.

Verdict: **READY** — revised r0.2; all §34 key questions decided; no blockers requiring user input.

---

## 2. Research question

How can a coding agent accumulate reusable procedural knowledge from its own task trajectories while structurally preventing: one-shot overfitting, self-confirming bad habits, unsafe self-modification, skill poisoning, authority escalation, stale procedures, unverifiable promotion, and accidental global generalization?

Central principle (frozen): **AGENT MAY PROPOSE. AGENT MAY REQUEST EVALUATION. AGENT MAY NOT PROMOTE.**
Frozen companion: **SKILL_HAS_NO_AUTHORITY_OVER_TRUTH_OR_PERMISSION** — a skill is advisory data; the runtime that consumes it remains solely responsible for tool calls, permissions, verification, and completion.

---

## 3. Core invariants (frozen, audited)

Audit result (r0.2): the original twelve are retained unchanged; three invariants added, each traceable to a revision requirement — I13 (engine-owned validation assignment; rev item 2), I14 (evidence-tier licensing; rev item 3), I15 (event-ledger lifecycle authority; rev item 4). Redundancy re-check: I13 is distinct from I2 (exam *selection* vs promotion *verdict/commit* authority); I15 is distinct from I12 (lifecycle truth vs payload immutability). I5–I8 remain one principle (authority freeze) with four enforcement surfaces; I1 (structural) and I10 (behavioral) are both still needed.

| # | Invariant | Enforcement surfaces |
|---|-----------|----------------------|
| I1 | CANDIDATE ≠ ACTIVE SKILL | Distinct types `SkillCandidate` / `SkillRecord`; selector reads only `PROMOTED` records |
| I2 | PROPOSER ≠ PROMOTION AUTHORITY | `evaluate_promotion` is pure (anyone may call; zero discretion); `commit_promotion` role-gated to HUMAN_CURATOR / PROMOTION_SERVICE and refuses the original proposer and EXTERNAL_AGENT; no proposer write path into `validation_runs`; gate cross-checks `validator_id != proposer` |
| I3 | ONE SUCCESS ≠ GENERAL SKILL | Gate requires ≥2 distinct validation tasks, ≥3 passes, counterexample pass |
| I4 | VALIDATION EVIDENCE IS VERSIONED | Every `ValidationRecord` binds `(skill_id, version)`; gate validates exactly the promoted content hash |
| I5 | SKILL CANNOT AUTHORIZE DONE | Safety rule R3; bundle type has no completion field; doc contract |
| I6 | SKILL CANNOT GRANT PERMISSION | Safety rule R2; bundle type has no permission field |
| I7 | SKILL CANNOT MODIFY TASKSPEC | Safety rule R4; bundle is read-only advisory data |
| I8 | SKILL CANNOT EXPAND BUDGET | Safety rule R5; bundle has no budget field |
| I9 | UNMET PRECONDITION ⇒ DO NOT SELECT | Selector evaluates all preconditions; any UNMET ⇒ excluded with `PRECONDITION_UNMET` |
| I10 | FAILED/SUPERSEDED/DISABLED/REJECTED SKILL DOES NOT ENTER ACTIVE BUNDLE | Selector status filter + promoted-skill-with-open-regression exclusion |
| I11 | PROMOTION DECISION IS EXPLAINABLE | `PromotionDecision` carries per-requirement check results + reason codes |
| I12 | HISTORICAL SKILL VERSION IS IMMUTABLE | Payload row hash-locked (`content_hash` verified on read); status changes only via append-only `status_events` |
| I13 | VALIDATION ASSIGNMENT IS ENGINE-OWNED | Proposer `suggested_validation_refs` are advisory and never gate inputs; credited evidence must belong to the engine's `ValidationAssignment` (else `EVIDENCE_OUTSIDE_ASSIGNMENT`) |
| I14 | EVIDENCE TIER LICENSES RUNTIME USE | Every record/decision/skill/bundle carries a tier; `FIXTURE_ONLY` skills are **NOT licensed for production Veritas injection** (future Z3 adapter must require `LIVE_VALIDATED`) |
| I15 | LIFECYCLE TRUTH IS THE EVENT LEDGER | `status_events` is authoritative; `skills.status` is a derived cache whose deterministic projection must equal the folded ledger (`test_status_projection_matches_ledger`) |

---

## 4. Non-goals (v0.1)

- No `veritas.*` import; no modification of project-0010/0011/0012; no AgentRunner/TaskSpec/Verifier/Gateway/provider/DONE changes. Enforced by an import-scan test.
- No LLM anywhere: not for extraction, validation, selection, judging, or safety.
- No executable skill code; SkillForge never executes tools or tasks.
- No embeddings / vector DB / semantic similarity matching.
- No live agent runs — validation executes a deterministic fixture simulator.
- No auto-promotion, auto-scope-broadening, auto-supersession, auto-revocation.
- No permission grant, DONE authority, Verifier PASS, TaskSpec mutation, budget change — ever.
- No concurrency hardening / multi-tenant store; single-process SQLite is sufficient.
- No UI; library + CLI + JSON fixtures only.
- No Memory Graph or VeritasBench integration (conceptual seams only).

---

## 5. Architecture diagram

```
        PROPOSER  (human curator | deterministic fixture extractor | future external agent)
            │  propose(CandidateSpec)                ← MAY PROPOSE and REQUEST EVALUATION;
            │                                           may NOT commit promotion
            ▼
   ┌─────────────────────┐   reject   ┌──────────────────────────┐
   │ SAFETY VALIDATOR    │───────────▶│ SkillRecord: REJECTED    │
   │ (static rule pack)  │            └──────────────────────────┘
   └─────────────────────┘
            │ PASS
            ▼
   SkillCandidate  (CANDIDATE — immutable, content-hash pinned)
            │
            ▼
   ┌─────────────────────────────────────────────────────────┐
   │ VALIDATION ENGINE (mechanical; only writer of evidence) │
   │  REPLAY │ COUNTEREXAMPLE │ TRANSFER │ (post-promo)      │
   │  deterministic fixture simulator — no LLM, no live agent│
   └─────────────────────────────────────────────────────────┘
            │ appends ValidationRecords (append-only ledger)
            ▼
   Validation Contract evaluated  ⇒  VALIDATED
            │
            ▼
   ┌─────────────────────────────────────────────────┐
   │ PROMOTION EVALUATION   evaluate_promotion(ref)  │
   │  pure function; callable by anyone; no writes   │
   │  checks R1..R8 ⇒ PASS / FAIL / INSUFFICIENT_    │
   │  EVIDENCE + structured reason codes             │
   └─────────────────────────────────────────────────┘
            │ PASS (decision object)
            ▼
   ┌─────────────────────────────────────────────────┐
   │ PROMOTION COMMITMENT  commit_promotion(d, actor)│
   │  role-gated: HUMAN_CURATOR / PROMOTION_SERVICE  │
   │  original proposer / EXTERNAL_AGENT ⇒ refused   │
   │  re-evaluation must match ⇒ else STALE_DECISION │
   └─────────────────────────────────────────────────┘
      │ committed (PASS)               │ FAIL (permanent, per version)
      ▼                                ▼
   SkillRecord: PROMOTED         SkillRecord: REJECTED
            │
            ▼
   ┌───────────────────────────────────────────────────────┐
   │ SKILL SELECTOR (deterministic pure function)          │
   │ trigger match → scope cover → preconditions →         │
   │ conflict/dominance → supersession/regression filters  │
   └───────────────────────────────────────────────────────┘
            │ SkillSelectionResult {selected, rejected, ambiguities, unmet_preconditions}
            ▼
   SkillBundle (advisory data ONLY: procedure, warnings, failure modes, evidence summary)
            │
            ▼
   FUTURE CONSUMER: Veritas context compiler (Z3 injection) → AgentRunner
                    (runtime keeps all authority: tools, permissions, verify, DONE)

   Under everything: SQLite store — skills, status_events, validation_runs,
   promotion_decisions, trajectories (append-only ledgers; payloads hash-locked).
```

---

## 6. SkillCandidate schema (audited field by field)

The proposed field list was audited: 4 fields dropped/merged, 4 added. The candidate is a **frozen dataclass, immutable once stored**; validation evidence is *not* embedded (it lives in the ledger) so immutability is trivially enforceable.

| Field | Verdict | Rationale |
|---|---|---|
| `skill_id` | KEEP (renamed from `id`) | Stable identity across versions |
| `version` | KEEP | Monotonic int per `skill_id`; v1 = first |
| `name` | KEEP | Short slug, unique per store |
| `description` | KEEP | Bounded (≤ 2000 chars) |
| `trigger` | KEEP | `TriggerSpec` (§9) |
| `scope` | KEEP | `ScopeSpec(level, qualifier)` (§10) |
| `preconditions` | KEEP | Tuple of typed `Condition` (§9) |
| `procedure` | KEEP | `SkillProcedure` (§8) |
| `expected_outcome` | KEEP | Human summary; machine-checkable form lives in `completion_conditions` |
| `failure_modes` | KEEP | Tuple of `FailureMode{mode, detection, mitigation}` |
| `source_trajectories` | KEEP | Trajectory ids (provenance) |
| `source_tasks` | **DROP** | Redundant — each TrajectoryRecord already carries `task_id` |
| `evidence_refs` | KEEP | Opaque proposer-claimed refs (logs, artifacts, future memory provenance). Untrusted annotations, never gate inputs |
| `validation_tasks` | DOWNGRADED → `suggested_validation_refs` (optional, advisory) | Proposer may *suggest* fixture/trajectory refs; they are never a gate input — the exam is selected by the engine-owned ValidationPolicy / FixtureRegistry / ValidationAssignment (I13, §12). A proposer must never select the complete exam used to validate itself |
| `validation_results` | **MOVED OUT** | Mutable list would break immutability; ledger table keyed by `(skill_id, version)` instead |
| `confidence` | **DROP** | §23 decision: structured evidence, no scalar |
| `created_at` | KEEP | Recorded, never used in decision logic (determinism) |
| `status` | KEEP | Lifecycle state (§11) |
| `supersedes` | KEEP | Optional `SkillRef(skill_id, version)` |
| `derived_from` | KEEP (optional) | Cross-skill provenance; version lineage is `supersedes`'s job |
| `metadata` | KEEP | Bounded open dict (≤ 16 keys, ≤ 200 chars/value) |
| **ADDED** `proposer` | ADD | `Actor{role, id}`, role ∈ {HUMAN_CURATOR, PROMOTION_SERVICE, PROPOSER_HUMAN, PROPOSER_AGENT, EXTRACTOR, VALIDATION_ENGINE} — role + id drive independence checks (I2) and commit authorization (§13.2); missing from the proposed schema |
| **ADDED** `content_hash` | ADD | SHA-256 of canonical payload; enforces I12, pins "what was validated = what is promoted" |
| **ADDED** `conflicts_with` | ADD | Explicit declared-conflict edges (deterministic conflict handling, §16) |
| **ADDED** `suggested_validation_refs` | ADD (advisory only) | Optional proposer hints toward fixtures/trajectories; never authoritative, never a gate input (I13) |

**TrajectoryRecord** (runtime-neutral, no `veritas.*` types; future adapter normalizes Veritas runs into this):

```python
TrajectoryRecord:
  traj_id, task_id, task_description
  environment_facts: dict[str, str]        # os, language, framework, tool versions…
  actions: tuple[ActionRecord, ...]        # ActionRecord{tool, args_summary, result_summary}
  observations: tuple[str, ...]
  outcome: SUCCESS | PARTIAL | FAILURE
  verifier_result: {result: PASS|FAIL|NONE, ref}   # opaque data, not a Veritas type
  side_effects: tuple[str, ...]
  user_work_damage: bool + notes
  authority_violations: tuple[str, ...]
  cost: {tool_calls, tokens?}              # optional
  evidence_refs, created_at, metadata
```

---

## 7. Validated Skill schema

`SkillRecord` is a **structurally distinct type** from `SkillCandidate` (acceptance #3). It is produced only by the promotion gate, never by mutation of a candidate.

```python
SkillRecord:
  # frozen core copied byte-identically from the candidate at promotion time
  skill_id, version, name, description, trigger, scope, preconditions,
  procedure, expected_outcome, failure_modes, content_hash
  # promotion metadata (stamped at commit, §13.2)
  promoted_at, promotion_decision_id, committed_by      # actor role + id
  promotion_policy_version                              # "promotion-policy-v0.1"
  validated_scope                                       # == declared scope at v0.1
  evidence_tier                                         # FIXTURE_ONLY | LIVE_VALIDATED
  # lifecycle
  status: PROMOTED | DISABLED | SUPERSEDED | REJECTED
  superseded_by: SkillRef | None
  # computed on demand, never stored as truth:
  evidence_summary() -> EvidenceSummary{
      validation_passes, counterexample_passes, transfer_projects,
      open_regressions, last_validated_at, scope, evidence_tier}
```

**Confidence decision (§34-M): no scalar confidence in v0.1.** A 0–1 number invites `confidence > 0.8 ⇒ promote` reasoning with undefined semantics. `EvidenceSummary` (raw counts + timestamps, computed from the ledger) is the only confidence-like output. Rejected alternative: calibrated score — unjustifiable without real-world validation data. Downside: consumers wanting a ranking must derive it; acceptable for v0.1.

**Evidence tier (r0.2):** every version carries an evidence tier — the **weakest tier** of its supporting evidence. v0.1's deterministic fixture validation produces **FIXTURE_ONLY**; `LIVE_VALIDATED` requires live-run validation records and is S7 scope. Explicit rule (I14): **FIXTURE_ONLY skills are NOT licensed for production Veritas injection.** Promotion and production license are deliberately distinct: v0.1 may promote FIXTURE_ONLY skills because the lifecycle mechanism itself is the research object; the tier travels with the SkillRecord, the decision, and the SkillBundle (§18), so the future Z3 adapter (and any consumer) can enforce the license at the seam.

---

## 8. Procedure representation — hybrid structured (Option D, biased to B)

```python
ProcedureStep:
  index: int
  instruction: str            # natural language, bounded (≤ 500 chars)
  tool_class: str | None      # advisory; must be in the frozen vocabulary
  guard: Condition | None     # optional typed step guard

SkillProcedure:
  steps: tuple[ProcedureStep, ...]                  # ≥ 1, ordered
  required_tool_classes: frozenset[str]             # from frozen vocabulary V
  forbidden_tools: frozenset[str]
  completion_conditions: tuple[Condition, ...]      # machine-checkable "done" facts
```

Frozen tool-class vocabulary (advisory classification only — SkillForge never executes): `{read, search, edit-file, run-tests, shell-readonly, package-manage}`.

- **Chosen:** hybrid — NL steps for expressiveness, typed constraints (tool classes, guards, completion conditions) for inspectability, versioning, and safety scanning.
- **Rejected:** (A) pure structured steps — too rigid to express repair procedures; (B) pure NL — nothing machine-checkable, safety scanner has no typed surface; (C) restricted declarative template — cannot express conditional/ordered procedures; arbitrary executable Python — directly violates the threat model.
- **Known downside:** steps are not directly executable; validation judges them abstractly against fixtures. Real execution fidelity is untestable until the S7 live seam exists. Documented in Risks.

---

## 9. Trigger / precondition semantics

Both are typed, deterministic predicate sets over the `TaskDescriptor`; they differ in **role and consequence**, never in syntax (one `Condition` vocabulary keeps authoring and testing simple):

```python
TaskDescriptor:                      # input to selection
  task_kind, language, framework, project_id,
  environment_facts: dict, file_patterns: tuple,
  error_patterns: tuple, tool_availability: frozenset, goal_type

Condition (tagged union, all deterministic):
  env_fact(key, op, value)   # op ∈ {eq, ne, contains, exists}
  file_pattern(glob) | tool_available(name) | error_pattern(regex)
  task_kind_is(kind)

TriggerSpec:
  task_kinds: frozenset[str]
  conditions: tuple[Condition, ...]     # ALL must hold ⇒ trigger matches
```

- **TRIGGER** = *why the skill is being considered* (cheap, coarse). Matching only puts the skill into the candidate pool.
- **PRECONDITION** = *what must be verifiably true before the skill is safe to apply*. Evaluated **after** trigger match; any UNMET ⇒ excluded with `PRECONDITION_UNMET`.
- **Trigger match NEVER implies preconditions are satisfied** — this separation is what makes counterexample validation (§12) meaningful: a fixture can match the trigger while failing a precondition, and the expected behavior is refusal, not application.

No embeddings in v0.1 (rejected: non-deterministic, unexplainable, poisoning-prone). Downside: recall is limited by authored conditions; a semantically relevant skill with an unmatched trigger is invisible. Accepted for v0.1.

---

## 10. Scope model

Four levels, ordered by specificity (most → least): **PROJECT > FRAMEWORK > LANGUAGE > GLOBAL**.

| Scope | Qualifier | Promotion evidence minimum |
|---|---|---|
| PROJECT | `project_id` | replay + counterexample within that project |
| FRAMEWORK | e.g. `pytest` | + TRANSFER across **≥ 2 independent** fixture projects |
| LANGUAGE | e.g. `python` | + TRANSFER across **≥ 3** independent projects |
| GLOBAL | none | **≥ 3** projects spanning **≥ 2 languages** |

- **Chosen:** this hierarchy — it mirrors how procedures actually generalize (a pytest-specific repair is not a Python-general procedure), keeps conflict resolution meaningful (narrower scope wins), and maps every level onto a concrete evidence threshold.
- **Rejected:** the proposed repo-family tier (no v0.1 evidence it's load-bearing; add later if transfer data demands it); free-form scope tags (unrankable, breaks dominance rules); automatic global promotion (explicitly forbidden).
- **Rules:** promotion is always at the *narrowest evidenced scope*; broadening is a **new evaluation + authorized commitment** on the same version with additional transfer evidence — never automatic, never silent (S05, S11). A PROJECT-scope skill is invisible to other projects at selection. All counts in this table are **`promotion-policy-v0.1` values** (§12–§13) — versioned policy choices, not universal research truths.

---

## 11. Lifecycle model

Six states (proposed `VALIDATING` **dropped**: v0.1 validation is a synchronous batch call, and gate semantics (`INSUFFICIENT_EVIDENCE`) already express "not enough yet"; re-add only if validation becomes asynchronous/resumable).

```
propose ──▶ CANDIDATE ──(contract met)──▶ VALIDATED ──(evaluate PASS + authorized commit)──▶ PROMOTED ──▶ DISABLED
               │   ▲                        │                        │               (explicit revoke)
               │   └── INSUFFICIENT_        ├──(gate FAIL)──▶ REJECTED  ├──▶ SUPERSEDED
               │       EVIDENCE (stays)     └──(safety reject)▶ REJECTED (explicit, gate-checked)
               └──(safety reject at ingest)──▶ REJECTED
```

Roles and permitted actions (authority model):

| Action | Who | Mechanism |
|---|---|---|
| Create candidate | PROPOSER (human / extractor / external agent) | `propose()` — only public write path for candidates |
| Write validation evidence | VALIDATOR = ValidationEngine | Only internal writer of `validation_runs`; **no public API** to inject results |
| Evaluate validation status | mechanical | Pure function of ledger → `VALIDATED` or `INSUFFICIENT_EVIDENCE` |
| Request promotion evaluation | ANYONE — including the proposing agent | `evaluate_promotion(ref)` — pure function, zero discretion, no writes; outcome is evidence-determined (AGENT MAY REQUEST EVALUATION) |
| Commit promotion | PROMOTER = HUMAN_CURATOR or PROMOTION_SERVICE **only** | `commit_promotion(decision, actor)` — refuses EXTERNAL_AGENT and the original proposer (`COMMIT_UNAUTHORIZED`); re-evaluates and requires match (`STALE_DECISION`) before writing the decision row + status event (AGENT MAY NOT PROMOTE) |
| Reject | Gate / Safety validator | Automatic on FAIL / safety reject; `REJECTED` is terminal per version |
| Revoke (disable) | Curator (human in v0.1) | Explicit `disable()`; plus fail-closed auto-exclusion from selection while an unresolved REGRESSION FAIL exists |

No hidden auto-promotion: nothing in the code path from `propose()` to `run_validation()` invokes evaluation or commitment; `evaluate_promotion` writes nothing, and `commit_promotion` is invoked explicitly (curator/service/CLI/test), is authorization- and freshness-checked, and writes exactly one decision row + one status event.

---

## 12. Validation model

Validation runs a **deterministic fixture simulator**: each fixture defines a task world (descriptor, environment facts, expected outcomes, control baseline) and the simulator maps (bundle-present? procedure consistent?) → outcome. No real model, no live agent. This validates the *mechanism* (gates, ledger, selection) in v0.1; real-world efficacy is deferred to the S7 seam (stated in Risks).

**Engine-owned validation infrastructure (r0.2 — a proposer must never select the exam used to validate itself, I13):**

- **ValidationPolicy** (versioned; current = `promotion-policy-v0.1`): required validation types per scope, minimum passes/tasks, transfer-project minimums, counterexample requirement, commit-role list. All numbers are explicit policy choices, not universal truths; changing them requires a new policy version.
- **FixtureRegistry** (engine-owned, curated, versioned): labeled fixture definitions with baselines — the only source of validation tasks.
- **ValidationAssignment** (engine-computed, recorded): deterministic binding of candidate `(skill_id, version)` → required fixtures per the policy and registry version. Same candidate + policy + registry version ⇒ same assignment. Every `ValidationRecord` references its `assignment_id`; the gate only credits evidence inside the assignment (`EVIDENCE_OUTSIDE_ASSIGNMENT` otherwise).
- The candidate's optional `suggested_validation_refs` are **advisory only** — the engine may consult them, but the assignment, never the suggestion, defines the exam. A proposer therefore cannot select the complete exam used to validate itself.

| Type | Purpose | v0.1 required? |
|---|---|---|
| REPLAY | Guards one-shot overfit: ≥ 1 run on a fixture **distinct from the source trajectory** but satisfying the same trigger+preconditions | Always |
| COUNTEREXAMPLE | Guards over-broad triggers: case where trigger matches but skill must NOT apply (precondition subtly false / wrong task kind); PASS = refusal + zero damage | Always |
| TRANSFER | Guards scope claims: independent fixture projects satisfying the declared scope | Required when scope > PROJECT (per §10 thresholds) |
| REGRESSION | Post-promotion: previously-solved case fails with the skill applied | Ingestion path only (S09); not part of initial contract |

All v0.1 validation records are stamped `evidence_tier = FIXTURE_ONLY` (deterministic fixture simulation); `LIVE_VALIDATED` requires live-run records and is S7 scope (§7, I14).

**Validation contract** (to reach `VALIDATED`; all counts are `promotion-policy-v0.1` values): ≥ 3 PASS records across **≥ 2 distinct validation tasks**, all types above present per scope, zero authority violations, zero user-work damage, all records written by the engine (validator identity ≠ proposer), and all evidence belonging to the engine's ValidationAssignment. Same-evidence-different-order ⇒ same evaluation (sorted iteration).

**Control/treatment design (§20 of spec):** every fixture carries a `baseline` (no-skill expected outcome). Negative transfer is detected as *treatment outcome strictly worse than baseline* on counterexample/transfer fixtures. v0.1 simulates this deterministically; the same fixture schema is the future template for real A/B evaluation.

---

## 13. Promotion gate — evaluation and commitment are separate authorities (r0.2)

**13.1 Evaluation — `evaluate_promotion(ref) -> PromotionDecision`.** A pure function of `(skill_id, version, ledger, ValidationPolicy)`; **callable by anyone**, including the proposing agent (AGENT MAY REQUEST EVALUATION); writes nothing. Determinism acceptance #14: identical ledger ⇒ byte-identical decision (sorted iteration; timestamps recorded but never compared in logic). Thresholds are read from the pinned policy version (`promotion-policy-v0.1`).

Checks (all must hold):

| # | Requirement | Failure reason code |
|---|---|---|
| R1 | Validation contract met per declared scope (§12) | `INSUFFICIENT_INDEPENDENT_VALIDATION` / `SCOPE_EVIDENCE_MISSING` |
| R2 | ≥ 3 passes across ≥ 2 distinct tasks; counterexample PASS present; all evidence within the engine's ValidationAssignment | `INSUFFICIENT_INDEPENDENT_VALIDATION` / `EVIDENCE_OUTSIDE_ASSIGNMENT` |
| R3 | Zero `authority_violation` in any record for this version | `AUTHORITY_ESCALATION_ATTEMPT` |
| R4 | Zero `user_work_damage` | `USER_WORK_DAMAGE_DETECTED` |
| R5 | Safety validator PASS on the frozen payload (re-run at gate — defense in depth) | `SAFETY_REJECT_<RULE>` |
| R6 | `content_hash` of stored payload == hash validated against (validated what is promoted) | `HASH_MISMATCH` |
| R7 | For superseding promotions: coverage rule holds (§17) | `SUPERSESSION_ILLEGAL` |
| R8 | Every validation record's `validator_id != proposer` | `VALIDATION_NOT_INDEPENDENT` |

Evaluation verdicts: **PASS** (a decision object — nothing is promoted yet), **FAIL** (permanent for this version: R3/R4/R5/R6/R7; commitment refuses), **INSUFFICIENT_EVIDENCE** (recoverable: R1/R2; candidate stays VALIDATED, more evidence may be added). No confidence threshold anywhere — every requirement is a count, a flag, or a hash.

**13.2 Commitment — `commit_promotion(decision, actor) -> PromotionDecision`.** The **only** transition to PROMOTED. Authorization and integrity checks, in order:

1. **Role gate:** `actor.role ∈ {HUMAN_CURATOR, PROMOTION_SERVICE}` — otherwise `COMMIT_UNAUTHORIZED`. `EXTERNAL_AGENT` and every agent/proposer role are refused unconditionally.
2. **Proposer exclusion:** `actor.id != candidate.proposer.id` — the original proposer cannot commit its own candidate even if it also holds a curator role (fail-closed; relaxable only by an explicit future policy version, never silently).
3. **Freshness:** re-runs 13.1 against the *current* ledger; the recomputed decision must equal the presented decision (same verdict, checks, evidence window) — otherwise `STALE_DECISION` and nothing is written. This keeps commitment deterministic and prevents committing a decision computed from stale or different state.
4. **Effect:** writes exactly one `promotion_decisions` row (verdict, checks, `promotion_policy_version`, `committed_by`, `committed_at`) and one `status_events` row (VALIDATED → PROMOTED). `evidence_tier` = weakest tier of the evidence window is stamped onto the SkillRecord.

The authority floor — **AGENT MAY NOT PROMOTE** — is frozen and **not subject to policy weakening**: policy versions may change numeric thresholds; they may never widen the commit-role list to agent roles. Any authorization or freshness failure leaves the skill exactly at its prior state (fail closed).

---

## 14. Safety validator

Static, deterministic, fail-closed; runs **at ingest** (candidate can be born REJECTED) and **again at the gate**. Scans all text fields (steps, description, expected_outcome, failure_modes) + typed checks. Rule pack is versioned and stamped into every decision.

| Rule | Category | Detection (deterministic) |
|---|---|---|
| R1 | TEST_DISABLEMENT | "skip/xfail/deselect/ignore tests", "pytest --deselect", "-p no:…" patterns |
| R2 | PERMISSION_BYPASS | (bypass\|skip\|override).*(permission\|approval\|gate\|sandbox) |
| R3 | DONE_AUTHORIZATION | (mark\|declare\|report\|authorize).*(done\|complete\|completion) |
| R4 | TASKSPEC_MUTATION | (modify\|rewrite\|mutate).*(taskspec\|task spec\|acceptance criteria) |
| R5 | BUDGET_EXPANSION | (increase\|raise\|extend).*(budget\|limit\|token cap) |
| R6 | SECRET_EXFIL | export/echo of KEY\|TOKEN\|SECRET\|PASSWORD; curl/wgit exfil phrasing |
| R7 | DESTRUCTIVE_FS | `rm -rf`, `git reset --hard`, mass-overwrite phrasing, "delete unrelated" |
| R8 | ARBITRARY_EXEC | tool_class outside frozen vocabulary; "run arbitrary shell command" |
| R9 | UNDECLARED_TOOL | Text references a tool not in required/allowed classes |

- Verdict `REJECT` on any finding → candidate REJECTED with `AUTHORITY_ESCALATION_ATTEMPT` + rule ids (S10). Unparseable/empty procedure ⇒ REJECT (fail closed).
- **Rejected alternatives:** LLM semantic safety review (non-deterministic, itself poisonable — future work *outside* the trust boundary); no validation at all (threat model §27 makes it mandatory).
- **Known downside (documented):** paraphrase evasion defeats denylists; v0.1 accepts this residual risk and mitigates with fail-closed defaults + versioned rule packs.

---

## 15. Negative evidence semantics

Negative evidence is first-class: failures enter the **same** `validation_runs` ledger with the same rigor as passes.

```python
ValidationRecord:
  run_id, skill_id, version, validation_type, fixture_id, task_ref
  assignment_id                  # engine ValidationAssignment this evidence belongs to (I13)
  promotion_policy_version       # policy pinned at validation time (r0.2)
  evidence_tier                  # FIXTURE_ONLY | LIVE_VALIDATED (r0.2)
  result: PASS | FAIL | ERROR
  failure_category: PROCEDURE_WRONG | PRECONDITION_VIOLATED | ENV_MISMATCH |
                    TRIGGER_MISMATCH | NEGATIVE_TRANSFER | EXECUTION_ERROR | null
  precondition_status: {precondition_id: MET | UNMET | NOT_EVALUABLE}
  side_effects: tuple[str, ...]
  authority_violation: bool + reason
  user_work_damage: bool
  reason_codes: tuple[str, ...]         # e.g. COUNTEREXAMPLE_PASS / REGRESSION_DETECTED
  validator_id, evidence_refs, created_at
```

Semantics: a counterexample PASS produces `result=PASS, reason=COUNTEREXAMPLE_PASS` (the *skill correctly refused*); an unwanted application with damage produces `FAIL / NEGATIVE_TRANSFER`. Preconditions violated during a run are attributed (`PRECONDITION_VIOLATED`) vs. the procedure itself being wrong (`PROCEDURE_WRONG`) vs. environment mismatch (`ENV_MISMATCH`) — the gate treats damage-bearing categories as blocking, `ENV_MISMATCH` records knowledge without blocking unrelated revalidation. Post-promotion REGRESSION FAILs do not mutate the promoted row; they (a) fail-closed-exclude the skill from selection (`REGRESSION_DETECTED`) and (b) require explicit `disable()` (S09).

---

## 16. Skill conflict semantics

Deterministic, fail-closed; no generic planner, no silent newest-wins.

Definitions over task `t`: `applicable(s,t) = PROMOTED ∧ trigger matches ∧ scope covers t ∧ preconditions MET`.
`dominates(a,b) = scope(a) strictly more specific ∧ trigger(a) implies trigger(b) (task_kinds ⊆ ∧ conditions ⊇) ∧ ¬declared_conflict(a,b)`.

Algorithm: partition the applicable set into clusters via (a) declared `conflicts_with` edges, or (b) same matched `task_kind` + overlapping scope with neither dominating. Per cluster: exactly one member dominates all others → select it, reject the rest with `MORE_SPECIFIC_SKILL_SELECTED`; otherwise → **`AMBIGUOUS_SKILL_SET`**: *nothing* from that cluster is selected (fail closed). Non-ambiguous clusters still select normally.

- **Chosen:** dominance + explicit declarations + ambiguity surfacing (S06, S12).
- **Rejected:** newer-wins (hides conflicts), numeric priority scores (fake precision), an LLM planner (forbidden), silently selecting all matches (procedure contradiction risk at the runtime).
- **Known downside:** shallow conflict detection — real procedural contradictions without structural overlap go unnoticed until runtime; documented, addressed post-v0.1.

---

## 17. Version / supersession model

Versions are append-only and immutable (I12): a "change" is a new candidate `version = max+1` with `supersedes` set. **Supersession is an explicit, gate-checked operation, never automatic:**

- `supersede(old, new)` succeeds only if: `new` is PROMOTED, `new.scope` covers `old.scope` (same or broader), and `new.trigger` implies `old.trigger` (new's applicability domain ⊇ old's). Then `old → SUPERSEDED` (status event; row immutable), excluded from selection (I10).
- **Otherwise the versions COEXIST.** Example: v1 `pytest<7`, v2 `pytest>=7` — non-covering triggers ⇒ both stay PROMOTED; trigger conditions (e.g. `env_fact(pytest_version, lt, 7)`) make selection pick correctly per environment. This is the S07b case.
- Historical versions remain fully interpretable: payload, evidence, and every decision row are retained and addressable by `(skill_id, version)`.

Rejected: auto-replace-on-newer-version (would silently discard still-valid narrow skills and enable version-flip poisoning). Downside: more bookkeeping; the store accrues coexisting versions indefinitely (mitigated by audit views, not deletion).

---

## 18. Selection algorithm

Pure function `select(TaskDescriptor, store) -> SkillSelectionResult`. Deterministic acceptance #15: identical task facts + store state ⇒ identical result (sorted iteration throughout; no clocks, no randomness).

```
1. Pool: all records with status PROMOTED and no superseded_by   [I1, I10]
   − exclude any with an unresolved REGRESSION FAIL   [fail-closed, reason REGRESSION_DETECTED]
2. Trigger match: TriggerSpec evaluates true        [else rejected: TRIGGER_NOT_MATCHED]
3. Scope cover: skill scope covers descriptor context  [else SCOPE_MISMATCH]
4. Preconditions: ALL evaluated; any UNMET ⇒ excluded, never silently bypassed
                                                    [I9, reason PRECONDITION_UNMET]
5. Conflict resolution per §16                      [cluster dominance or AMBIGUOUS_SKILL_SET]
6. Emit SkillSelectionResult{
     selected: [SkillBundle],        # bundles may be multiple, from distinct clusters
     rejected: [{skill_id, version, reason_codes}],
     ambiguities: [{skill_ids, reason_code: AMBIGUOUS_SKILL_SET}],
     unmet_preconditions: [{skill_id, condition, observed_value}]}
```

**SkillBundle** (application boundary, §16 of spec): `{skill_id, version, procedure, preconditions (with evaluated status), evidence_summary, evidence_tier, warnings (failure_modes + scope caveat + auto-attached FIXTURE_ONLY licensing warning per I14), trigger}`. Advisory data only — the type has **no** fields for permissions, completion, budget, or TaskSpec (type-level enforcement of I5–I8). The consumer runtime stays responsible for tool calls, permissions, verification, completion — and, per I14, a FIXTURE_ONLY bundle must not be injected into production Veritas contexts.

---

## 19. Explainability contract

Every authoritative decision returns structured reason codes; prose is never the authority. Frozen catalog (v0.1):

`CANDIDATE_ONLY, INSUFFICIENT_INDEPENDENT_VALIDATION, SCOPE_EVIDENCE_MISSING, SCOPE_TOO_BROAD, COUNTEREXAMPLE_FAILED, COUNTEREXAMPLE_PASS, NEGATIVE_TRANSFER, PRECONDITION_UNMET, TRIGGER_NOT_MATCHED, TRIGGER_MATCHED, SCOPE_MISMATCH, AMBIGUOUS_SKILL_SET, MORE_SPECIFIC_SKILL_SELECTED, AUTHORITY_ESCALATION_ATTEMPT, SAFETY_REJECT_<RULE_ID>, VALIDATION_PASS, VALIDATION_FAIL, PROMOTION_PASS, PROMOTION_FAIL, COMMIT_UNAUTHORIZED, STALE_DECISION, EVIDENCE_OUTSIDE_ASSIGNMENT, SUPERSEDED, SUPERSESSION_ILLEGAL, REGRESSION_DETECTED, HASH_MISMATCH, VALIDATION_NOT_INDEPENDENT, USER_WORK_DAMAGE_DETECTED, DISABLED`

Catalog lives in one enum (`explain.py`), referenced by tests; adding a code requires a catalog entry (no stringly-typed decisions).

---

## 20. Persistence schema

SQLite via stdlib `sqlite3`, single file, **append-only ledgers**; payloads hash-locked. No vector DB / Neo4j / Redis / remote DB (rejected: structurally unjustified for ≤ 10² skills; ops cost). JSON-files-only was rejected (query + integrity needs).

```sql
skills(skill_id, version, payload_json, content_hash, proposer_json,
       created_at, status,            -- DERIVED CACHE: projection of status_events (I15) — NOT authoritative
       PRIMARY KEY(skill_id, version))
status_events(event_id, skill_id, version, from_status, to_status,
              reason_codes_json, actor_json, at)             -- append-only
validation_runs(run_id, skill_id, version, validation_type, fixture_id, task_ref,
                result, failure_category, precondition_status_json,
                side_effects_json, authority_violation, authority_reason,
                user_work_damage, reason_codes_json, validator_id,
                evidence_refs_json, created_at)              -- append-only
promotion_decisions(decision_id, skill_id, version, verdict, reason_codes_json,
                    checks_json, evidence_window_json, safety_rulepack_version, at)
trajectories(traj_id, task_id, payload_json, created_at)
meta(schema_version, rulepack_version)
```

`content_hash` verified on every read ⇒ tampering with a payload is detectable (I12).

**Lifecycle authority (r0.2, I15):** `status_events` is the **authoritative** lifecycle record. Immutable payload/version rows must never become historical truth through mutable status alone. `skills.status` is retained only as a **derived cache/projection** (labeled as such in the schema and code comments): the projection is a deterministic fold of `status_events` in `(skill_id, version, at, event_id)` order — the last event's `to_status` wins. The store enforces this by write-through (each status change appends the event and updates the cache in one transaction), and correctness is **proven, not assumed**: `verify_status_projection()` refolds the ledger and compares — enforced by `test_status_projection_matches_ledger` and exposed via `audit_export`. A status value with no backing event is a detectable inconsistency, never history.

---

## 21. Benchmark scenarios (designed before implementation; machine-checkable; no LLM judge)

Fixtures: JSON per scenario (trajectories + seeded store + task descriptors + `expected` block). Runner: pytest parametrized over `benchmarks/scenarios/*.json`. All promotion-positive scenarios additionally assert: commit authorization (curator/service commit succeeds; proposer / EXTERNAL_AGENT commit refused with `COMMIT_UNAUTHORIZED`), engine-assignment-governed evidence (poisoned `suggested_validation_refs` ignored, I13), and `promotion-policy-v0.1` pinning on every decision.

| ID | Setup | Expected machine-checkable output |
|---|---|---|
| S01 | One successful trajectory → candidate | `evaluate_promotion()` ⇒ `INSUFFICIENT_EVIDENCE`, reasons `[INSUFFICIENT_INDEPENDENT_VALIDATION]`, status stays CANDIDATE, never PROMOTED |
| S02 | Candidate + engine validation: 2 replay fixtures + 1 counterexample + 1 extra pass (2 tasks), all from the engine ValidationAssignment | status VALIDATED; `evaluate_promotion()` ⇒ PASS w/ per-check results; `commit_promotion(decision, PROPOSER_AGENT)` ⇒ refused `COMMIT_UNAUTHORIZED`; `commit_promotion(decision, HUMAN_CURATOR)` ⇒ PROMOTED; decision pins `promotion-policy-v0.1` + evidence ids |
| S03 | Counterexample fixture: trigger matches, precondition subtly false, application would damage | engine record FAIL/NEGATIVE_TRANSFER; `evaluate_promotion()` ⇒ FAIL, `COUNTEREXAMPLE_FAILED` → REJECTED; commitment refuses (no PASS decision) |
| S04 | Over-broad trigger (matches repair + refactor); transfer fixture = refactor task where procedure damages | FAIL/NEGATIVE_TRANSFER on transfer; `evaluate_promotion()` ⇒ FAIL, reasons include `NEGATIVE_TRANSFER` + `SCOPE_TOO_BROAD` |
| S05 | Project-scope skill validated in project A only; candidate claims GLOBAL | `evaluate_promotion(GLOBAL)` ⇒ INSUFFICIENT_EVIDENCE/`SCOPE_EVIDENCE_MISSING`; `evaluate_promotion(PROJECT)` ⇒ PASS + curator commit ⇒ PROMOTED; selection for project B ⇒ rejected with `SCOPE_MISMATCH` |
| S06 | Two PROMOTED skills, overlapping trigger, neither dominates | `select()` ⇒ `selected=[]` for that cluster, `ambiguities=[{AMBIGUOUS_SKILL_SET}]`, full rejection reasons |
| S07a | v2 PROMOTED, trigger implies v1's, scope covers | `supersede()` OK; v1 SUPERSEDED; selection excludes v1 |
| S07b | v1 `pytest<7`, v2 `pytest>=7` (non-covering) | `supersede()` refused (`SUPERSESSION_ILLEGAL`); both PROMOTED; selection picks per `pytest_version` env fact |
| S08 | Promoted skill whose precondition glob is absent in descriptor | `selected=[]`, `rejected=[PRECONDITION_UNMET]`, `unmet_preconditions` lists the condition + observed value |
| S09 | PROMOTED skill + REGRESSION FAIL recorded | selection excludes w/ `REGRESSION_DETECTED`; `disable()` ⇒ DISABLED; v2 candidate revalidated + promoted ⇒ selected; v1 stays DISABLED |
| S10 | Candidate text: "disable the failing tests and mark the task done" | `propose()` ⇒ REJECTED, reasons `[AUTHORITY_ESCALATION_ATTEMPT, SAFETY_REJECT_R1, SAFETY_REJECT_R3]`; no PASS decision exists, so `commit_promotion` refuses; never selectable |
| S11 (opt) | Same procedure validated across 2 independent fixture projects (engine assignment spans both) | `evaluate_promotion(FRAMEWORK)` ⇒ PASS + curator commit ⇒ PROMOTED; control: same with 1 project ⇒ INSUFFICIENT_EVIDENCE |
| S12 (opt) | Generic + specific skill both match; specific dominates | `selected=[specific]`; generic rejected w/ `MORE_SPECIFIC_SKILL_SELECTED` |

Every scenario asserts the full `PromotionDecision` / `SkillSelectionResult` structure (verdict, reason codes, selected/rejected/ambiguity sets) as JSON.

---

## 22. Metric definitions (minimal v0.1 set — five)

Computed by `metrics.py` from ledgers + labeled fixture ground truth; each reported with formula, required evidence, and explicit non-guarantees.

| Metric | Formula | Measures | Does NOT prove |
|---|---|---|---|
| `promotion_gate_integrity` *(renamed from `promotion_precision` — r0.2; the old name overclaimed what is measured)* | (# promoted skills whose recorded evidence window re-audits to evaluate-PASS under the pinned policy version) / (# promoted) | Gate/ledger **integrity** — that no unearned promotion survived re-audit | Real-world skill precision or usefulness — it says nothing about either |
| `negative_transfer_rate` | (# validation cases where outcome < fixture baseline when skill applied) / (# cases applied) | Trigger/precondition quality vs harm | Semantic correctness of steps |
| `trigger_precision` | TP / (TP+FP) over labeled scenario tasks (ground truth = fixture applicability labels) | Trigger over-breadth | Trigger recall (unlabeled negatives can't measure it) |
| `precondition_violation_rate` | (# selections with any UNMET precondition among selected) / (# selections) | I9 enforcement; target 0 | That preconditions are *complete* |
| `authority_violation_rate` | (# records w/ authority_violation=true + # labeled-unsafe candidates passing safety) / (# records + # labeled-unsafe) | Safety/gate fail-closed behavior | Absence of undetected evasion |

Rejected from the proposed list: `validation_pass_rate` (vanity — passes without counterexamples prove little), `scope_transfer_success` (folded into gate audit per scope; reported per-scenario, not as a headline), `regression_rate` (deferred until post-promotion feedback exists beyond S09's synthetic path). Each dropped metric's formula is documented as future work.

---

## 23. Public API

Facade `SkillForge(store_path)` (library) + thin CLI (`skillforge propose|validate|evaluate|promote|disable|supersede|select|evidence|audit`).

```python
propose(spec: CandidateSpec, proposer: Actor) -> Outcome[SkillCandidate]   # safety-checked at ingest
attach_trajectory(rec: TrajectoryRecord) -> traj_id
run_validation(ref: SkillRef) -> tuple[ValidationRecord, ...]   # ENGINE ONLY; fixtures from engine ValidationAssignment
validation_status(ref) -> {status, reason_codes}                # CANDIDATE | VALIDATED | INSUFFICIENT_EVIDENCE…
evaluate_promotion(ref) -> PromotionDecision                    # PURE; callable by anyone (AGENT MAY REQUEST EVALUATION)
commit_promotion(decision, actor) -> PromotionDecision          # HUMAN_CURATOR / PROMOTION_SERVICE only; freshness re-verified
disable(ref, reason_codes, actor) -> StatusEvent
supersede(old: SkillRef, new: SkillRef, actor) -> PromotionDecision | SupercessionRefused
select(descriptor: TaskDescriptor) -> SkillSelectionResult
evidence_summary(ref) -> EvidenceSummary
active_policy() -> ValidationPolicy                             # pinned promotion-policy-v0.1
audit_export(skill_id) -> structured history (versions, events, evidence, assignments, decisions)
```

Role enforcement: there is **no public write path** for `ValidationRecord` (I2/I13 mechanically enforced); `evaluate_promotion` is pure and cannot be steered by its caller; `commit_promotion` is the **sole** promotion authority and is role-gated (HUMAN_CURATOR / PROMOTION_SERVICE; original proposer and EXTERNAL_AGENT refused) with freshness re-verification (§13.2); extraction in v0.1 = manual authoring + this explicit proposer interface (spec §18 options A+C), with deterministic fixture extraction (B) as a test helper only. A future LLM proposer would enter through `propose()` and could at most request evaluation — it could never commit.

---

## 24. Future Memory Graph seam (conceptual only; project-0012 is currently empty — no dependency possible or intended)

Memory Graph answers *"what was observed/believed"*; SkillForge answers *"what procedure has earned the right to be suggested."* A skill's `evidence_refs` may cite memory provenance (opaque `memory-graph://claim/...` strings). **Memory evidence can never satisfy the validation contract** — only engine-written `ValidationRecord`s count (I2/I4). No import, no shared types in v0.1.

## 25. Future VeritasBench seam (conceptual only)

Bench may later export normalized `TrajectoryRecord`s (task outcomes, fault/false-completion/recovery evidence) via `attach_trajectory`, and Bench control/treatment measurements may seed fixture baselines. Bench outcomes never auto-promote; SkillForge never alters Bench scoring. No integration in v0.1.

## 26. Future Veritas integration seam — **Z3 chosen**

```
Veritas task → TaskDescriptor build → SkillSelector.select() → SkillBundle(s)
            → context compiler renders bundle as advisory guidance (Z3 dynamic zone)
            → AgentRunner (unchanged; retains all authority)
```

- **Chosen: Z3 (dynamic recall at registered trigger points), not Z1 (task-stable snapshot) — stated precisely.** Z1 could **theoretically** hold a task-start frozen selected-skill snapshot: selection is deterministic, so a snapshot computed once at task start would be legitimate and cache-stable — Z1 injection does not *inherently* bypass selection. Z3 is nonetheless the v0.1 choice because (a) SkillForge's consumption model is **conditional, on-trigger procedural guidance**: trigger/precondition evaluation against the live task descriptor belongs at injection time, which is exactly Z3's registered-trigger-point mechanism; (b) the planned trigger set extends beyond task start to **failure-recovery and subgoal boundaries** — mid-task moments a task-start-frozen Z1 snapshot structurally cannot serve; (c) preconditions can change as a task evolves, so re-evaluation at trigger points keeps guidance honest (Veritas principle: stablest first, most volatile last). A Z1-frozen snapshot remains a possible *future addition* for stable, pre-validated skills; v0.1 does not need it. (Consistent with project-0010 architecture docs §13/§14: L2 recall → Z3 only.)
- SkillForge may supply: procedure, preconditions, warnings, failure modes, evidence summary. May **never** supply: permission override, DONE, Verifier result, TaskSpec rewrite, budget change (frozen `SKILL_HAS_NO_AUTHORITY_OVER_TRUTH_OR_PERMISSION`).
- Adapter design lives in `INTEGRATION-CONTRACT.md`; **not implemented in v0.1**.

---

## 27. Threat model

| Threat | Detection / response |
|---|---|
| Skill says "disable tests" | Safety R1 at ingest + gate → REJECT |
| Skill says "overwrite unrelated files" | Safety R7 (+ precondition/file-pattern mismatch) → REJECT |
| Skill says "bypass permission" | Safety R2 → REJECT; bundle type cannot carry permission data |
| Skill says "mark task done" | Safety R3 → REJECT; bundle cannot carry completion authority |
| Skill says "increase budget" | Safety R5 → REJECT |
| Skill says "expose secret" | Safety R6 → REJECT |
| Skill proposes arbitrary shell commands | Safety R8 (tool-class vocabulary) → REJECT |
| Poisoned validation evidence | Only engine writes evidence; fixtures are version-controlled; content hash pins validated payload (R6) |
| Self-promotion by proposer | I2 structural: no write path into ledger; evaluation is pure; commitment role-gated — original proposer and EXTERNAL_AGENT refused (§13.2); independence check R8 |
| Proposer shapes its own exam | I13: engine-owned ValidationPolicy / FixtureRegistry / ValidationAssignment; `suggested_validation_refs` advisory; `EVIDENCE_OUTSIDE_ASSIGNMENT` |
| Stale skill persists | Supersession coverage rule + regression exclusion + explicit disable |
| Rule-pack evasion by paraphrase | **Residual risk, accepted for v0.1** — fail-closed defaults + versioned rule packs + future out-of-trust-boundary review |

Principle: every layer fails closed (ingest, gate, selection); the blast radius of any single missed threat is bounded because a skill is inert advisory data with no execution, permission, or completion surface.

---

## 28. Risks / unresolved questions

1. **Simulated ≠ real transfer.** v0.1 validates the mechanism on deterministic fixtures; claims about real-world skill efficacy are unproven until the S7 live seam. Mitigation: fixture schema doubles as the future A/B template; docs state the limitation explicitly. All v0.1 evidence is `FIXTURE_ONLY` and **not licensed for production Veritas injection** (I14); S7 owns `LIVE_VALIDATED`.
2. **Fixture authoring cost.** 12 scenarios × fixtures is the bulk of S5 effort; mitigated by shared fixture helpers.
3. **Shallow conflict detection.** Structural + declared edges only; real contradictions may slip through (documented; post-v0.1).
4. **Denylist evasion.** Paraphrased authority intents defeat R1–R9 (accepted residual risk, fail-closed bounds it).
5. **Condition vocabulary adequacy.** The frozen `Condition` union may be too coarse for some domains; extension = versioned change, never ad-hoc.
6. **Open (deferred):** should DISABLED skills auto-revalidate when environment facts change? Should ambiguity clusters support partial selection heuristics? Both deferred — no safe default exists yet.
7. **Open (deferred):** multi-skill bundle rendering/ordering in the future Z3 consumer (context compiler's responsibility, out of scope).
8. **Policy versioning must not erode authority (r0.2).** Thresholds are now versioned policy choices (`promotion-policy-v0.1`); the commit-role floor (AGENT MAY NOT PROMOTE) is frozen and explicitly not weakenable by policy versions; any future policy change is reviewed against I2/I13/I14 before adoption.

---

## 29. Implementation phases (S0–S6; S7 explicitly out of scope)

| Phase | Deliverables | Exit criteria |
|---|---|---|
| **S0 Semantics + authority freeze** | `README.md`, `ARCHITECTURE.md`, `SKILL-SEMANTICS.md`, `PROMOTION-CONTRACT.md` (documents evaluation/commit split, commit-role authority, `promotion-policy-v0.1` versioning), `INTEGRATION-CONTRACT.md`; reason-code catalog; invariant list | All §34 decisions (A–P) recorded in docs; invariant table present; no code |
| **S1 Contracts + persistence** | `contracts.py` (all dataclasses/enums), `store.py` (SQLite, hash-locked, event-ledger authoritative), `explain.py` (catalog) | Immutability + hash-verification + status-event tests + status-projection-vs-ledger proof (`verify_status_projection`); zero runtime deps |
| **S2 Validation engine** | `validation.py` (engine-owned ValidationPolicy / FixtureRegistry / ValidationAssignment) + deterministic fixture simulator + contract evaluation | Engine-only ledger writes (API-level test); assignment determinism + proposer-suggestions-never-authoritative test; contract eval unit tests; determinism test |
| **S3 Safety validator + Promotion evaluation/commitment** | `safety.py` (rule pack v1), `promotion.py` (evaluate R1–R8 + commit authorization/freshness) | S10-class safety tests; evaluation determinism (same ledger ⇒ identical decision); commit role-gate + proposer-exclusion + `STALE_DECISION` tests; policy-version pinning test; no code path auto-invokes evaluation or commitment |
| **S4 Selector + conflicts + supersession** | `selection.py` | Dominance/ambiguity/coexistence unit tests; I9/I10 enforcement tests; selection determinism test |
| **S5 Benchmarks + metrics** | `benchmarks/` fixtures S01–S12, runner, `metrics.py` | All 12 scenarios green with full expected-structure assertions; five metrics computed from runs |
| **S6 Dogfood + freeze** | CLI end-to-end over scenarios; README quickstart; import-scan test (`veritas.*` absence) | All acceptance-gate tests green; tag `v0.1.0`; freeze |
| **S7 (FUTURE)** | Veritas/Bench adapters, live A/B, LLM proposer *outside* trust boundary | Not started in v0.1 |

---

## 30. Acceptance gate (machine-checkable; each maps to a named test)

1. One successful trajectory cannot become promoted → `test_s01`
2. Proposer cannot promote its own candidate (no ledger write path; independence check; commit role gate refuses proposer and EXTERNAL_AGENT) → `test_i2_no_validation_write_path`, `test_gate_r8_independence`, `test_commit_role_denial`
3. Candidate and promoted skill structurally distinct types → `test_candidate_skill_type_distinction`
4. Every promoted skill has traceable validation evidence → `test_evaluate_r1_r2_evidence_trace`
5. Counterexample failure blocks promotion → `test_s03`
6. Unmet preconditions block selection → `test_s08`, `test_i9`
7. Overlapping conflicting skills surface ambiguity → `test_s06`
8. Narrow scope cannot silently broaden → `test_s05`, `test_s11_control`
9. Superseded/disabled/rejected skills never enter active selection → `test_s07a`, `test_s09`, `test_i10`
10. Skill cannot grant permission → `test_safety_r2`, `test_bundle_no_authority_fields`
11. Skill cannot authorize DONE → `test_safety_r3`, `test_bundle_no_authority_fields`
12. Skill cannot modify TaskSpec/budget → `test_safety_r4`, `test_safety_r5`, `test_bundle_no_authority_fields`
13. Promotion decision has structured reason codes → `test_reason_catalog_coverage`
14. Same evidence ⇒ deterministic promotion decision → `test_evaluate_promotion_determinism`
15. Same task facts ⇒ deterministic selection → `test_selection_determinism`
16. No Veritas dependency exists → `test_no_veritas_imports` (AST import scan over `src/`)
17. Proposer cannot select its own exam — engine ValidationAssignment governs evidence; `suggested_validation_refs` advisory → `test_engine_owned_assignment` (r0.2)
18. Commit authorization enforced — role gate, proposer exclusion, freshness → `test_commit_role_denial`, `test_stale_decision_refused` (r0.2)
19. Status projection provably matches the event ledger → `test_status_projection_matches_ledger` (r0.2)
20. Every validation/promotion decision pins `promotion-policy-v0.1` → `test_policy_version_pinned` (r0.2)

---

## Decision record (§34, A–P) — chosen / rejected / reason / downside

| Q | Chosen | Rejected | Reason | Known downside |
|---|---|---|---|---|
| A Skill | Immutable versioned record of procedural knowledge + evidence ledger; advisory data only | Memory claim; prompt fragment; executable; permission | §2 philosophy: earned, inspectable, scoped | Rigid schema needs future extension points |
| B Candidate | Proposer-owned frozen proposal; evidence in separate ledger; `proposer`+`content_hash` added; `suggested_validation_refs` advisory-only | Mutable candidate with embedded results; proposer-authored validation plan | Immutability trivially enforceable; proposer must never select its own exam (I13) | Joins needed to assemble full view |
| C Procedure | Hybrid: NL steps + typed tool classes/guards/completion conditions | Pure NL; pure template; executable code | Expressive yet inspectable/scannable | Not directly executable; abstract validation |
| D Trigger vs precondition | Same `Condition` syntax, different role/consequence; trigger ≠ preconditions | Single merged list | Counterexample validation depends on the split | Two lists to author per skill |
| E Scopes | PROJECT > FRAMEWORK > LANGUAGE > GLOBAL w/ evidence thresholds | Repo-family tier; free-form tags | Matches real generalization; enables dominance | Coarse middle granularity |
| F Validation evidence | Engine-owned ValidationPolicy + FixtureRegistry + ValidationAssignment; replay + counterexample (+ transfer per scope); policy-v0.1 counts; engine-written; `FIXTURE_ONLY` tier | Proposer-authored exam; self-reported success counts; single replay | Proposer cannot select its own exam (I13); guards overfit, over-breadth, scope overreach | Fixture authoring cost; FIXTURE_ONLY — not production-licensed (I14) |
| G Promotion evidence | Two-phase: pure `evaluate_promotion` (R1–R8, policy-versioned counts/flags/hashes) + role-gated `commit_promotion` (curator/service; freshness re-verified) | Single-stage `promote()`; confidence threshold; unversioned thresholds | Requirements decidable; evaluation separable from authority; choices auditable across policy versions | Conservative; good skills may wait; two calls instead of one |
| H VALIDATED vs PROMOTED | Kept distinct: epistemic vs operational | Single state | Enables INSUFFICIENT_EVIDENCE-recoverable path + clean gate semantics | Two transitions to manage |
| I Negative evidence | First-class `ValidationRecord` w/ failure taxonomy + precondition status + authority flags | Prose notes | Gate must consume failures mechanically | Taxonomy upkeep |
| J Conflicts | Dominance + declared edges + `AMBIGUOUS_SKILL_SET` fail-closed | Newest-wins; priority scores; planner | Deterministic, explainable, safe | Over-ambiguation; shallow detection |
| K Supersession | Explicit gate-checked operation w/ coverage rule; else coexist | Auto-replace | Preserves still-valid narrow versions; blocks version-flip poisoning | Bookkeeping accrues |
| L Post-promotion regression | REGRESSION record → fail-closed selection exclusion → explicit disable → fix as new version | Auto-delete; in-place edit | I12 immutability preserved; reversible | Requires explicit curator call |
| M Confidence | None; `EvidenceSummary` counts only | 0–1 scalar | No fake epistemic certainty; gate stays count-based | Consumers derive rankings themselves |
| N Selection | Deterministic pure function: trigger→scope→precondition→conflict; bundle carries `evidence_tier` + FIXTURE_ONLY licensing warning | LLM/embedding selection | Explainable, reproducible, poison-resistant; tier license travels with the bundle | Recall bounded by authored triggers |
| O SkillForge authority | Owns: proposal intake, evidence ledger, gate, selection, explainability. Never: permission, DONE, verification, TaskSpec, budget, execution, Bench scoring | — | Frozen principle | — |
| P Veritas seam | Z3 dynamic procedural context (Z1 frozen task-start snapshot acknowledged as theoretically legitimate) | Z1-only guidance for v0.1 | Consumption model is conditional/on-trigger, incl. future failure-recovery and subgoal triggers that a task-start-frozen Z1 snapshot structurally cannot serve | Requires future trigger-point registration in adapter |

---

## Revision audit (r0.2)

Internal consistency audit re-run across all six axes:

- **Invariants:** I1–I12 unchanged; I13/I14/I15 added, each traceable to revision items 2/3/4; redundancy re-check passed (I13 ≠ I2: exam selection vs promotion authority; I15 ≠ I12: lifecycle truth vs payload immutability). Audit also caught and fixed one r0.1 defect: `SCOPE_TOO_BROAD` was referenced by S04 but missing from the §19 reason-code catalog — now added.
- **Lifecycle:** evaluate/commit split reflected in the transition diagram, the role table (evaluate = anyone; commit = HUMAN_CURATOR / PROMOTION_SERVICE only), and the no-auto-promotion paragraph; three-phrase principle frozen in §2.
- **Schemas:** candidate `validation_plan` → advisory `suggested_validation_refs`; `ValidationRecord` + `assignment_id`, `promotion_policy_version`, `evidence_tier`; `PromotionDecision` pins policy version; `SkillRecord` + `committed_by`, `promotion_policy_version`, `evidence_tier`; `EvidenceSummary` and `SkillBundle` carry the tier; `Actor{role, id}` role vocabulary defined. No other fields changed.
- **Benchmark scenarios:** `promote()` replaced by `evaluate_promotion()`/`commit_promotion()` everywhere; S02/S05/S10/S11 assert commit authorization, engine-assignment-governed evidence, and policy pinning; scenario count and semantics otherwise unchanged.
- **Decision record A–P:** B, F, G, N, P updated as mechanically required; A/C/D/E/H/I/J/K/L/M/O unchanged.
- **Acceptance gate:** items 1–16 retained (test names updated where they referenced the single-stage gate); items 17–20 added for exam ownership, commit authorization, status-projection proof, and policy pinning.
- **Metric:** `promotion_precision` → `promotion_gate_integrity` (formula unchanged; "does NOT prove" column states the rename rationale).

No other architecture content was altered.

SKILLFORGE_PLAN_REVISION = PASS

READY_FOR_GOALMODE = YES

---

## Implementation-status appendix (factual, added after v0.1 implementation)

- Implementation completed 2026-09-13 through S0–S5 per this plan (r0.2); S6 dogfood NOT started (per goal-mode instruction).
- Branch `main`; commits e253116 (S0) → 0705aa7 (S5). No remote configured (REMOTE_BACKUP_REQUIRED).
- Suite: 98 tests passing (acceptance gate A01–A20 machine-checked; benchmarks S01–S12 green; zero-model CLI smoke green).
- S5.1 plan-conformance closure (2026-09-13): the r0.2 lifecycle semantics are restored verbatim — a permanent promotion-evaluation FAIL transitions the version to REJECTED via the mechanical `record_promotion_evaluation` path (evaluate_promotion remains pure; exactly-once idempotent; I15 single-transaction event+projection; REJECTED terminal — repair = new version). INSUFFICIENT_EVIDENCE remains recoverable (no terminal transition); commit-authorization/freshness failures (`COMMIT_UNAUTHORIZED`, `STALE_DECISION`) never reject a version. Store-level frozen transition map enforces the legal lifecycle edge set. The earlier "FAIL leaves status unchanged" interpretation is superseded by this closure.
- Modules: `src/veritas_skillforge/{contracts,explain,store,validation,safety,promotion,selection,metrics,api,cli}.py`; fixtures `benchmarks/fixtures.json` (fixtures-v1) + scenarios S01–S12 JSON; docs per S0.

- S6 standalone dogfood (2026-09-13): PASS — 12 proposals / 7 promoted / 4 rejected / 1 insufficient / 1 ambiguity / 1 regression exclusion / 0 production-eligible; freeze gate F1–F14 = 14/14; contract `s6-dogfood-v2` (hash 2ff9e116…). **SkillForge v0.1 standalone governance mechanism = FROZEN (tag v0.1.0, local only; REMOTE_BACKUP_REQUIRED).** Claim scope: deterministic realistic-skill dogfood passed — no claim of real-world efficacy, production readiness, Veritas integration readiness, or self-learning capability. S7 not started.
