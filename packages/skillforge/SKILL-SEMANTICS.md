# SkillForge Skill Semantics (v0.1)

Freezes the semantic contracts of PLAN.md r0.2 (§6–§11, §23). Normative.

## What a Skill is

A **Skill** is immutable, versioned, reusable procedural knowledge with explicit
trigger, scope, preconditions, procedure, expected outcome, failure modes, and a
versioned evidence ledger. It is **advisory data** — never a permission, a completion
authority, a TaskSpec mutation, a budget change, or executable code.

A **SkillCandidate** is a proposer-owned proposal (status `CANDIDATE`): structurally
distinct from a promoted `SkillRecord` (A03). A candidate is never selectable. The
candidate payload is frozen at creation; `content_hash` = SHA-256 over canonical JSON
of the content fields. Changes create a new version.

## Actor roles (frozen vocabulary)

`Actor{role, id}` with `role ∈ {HUMAN_CURATOR, PROMOTION_SERVICE, PROPOSER_HUMAN,
PROPOSER_AGENT, EXTRACTOR, VALIDATION_ENGINE}`.

- Any role may **propose** and **request promotion evaluation**.
- Only `HUMAN_CURATOR` / `PROMOTION_SERVICE` may **commit promotion**, `disable`, or
  `supersede`. The original proposer (by id) and every agent role are refused (A02, A18).
- Only `VALIDATION_ENGINE` writes validation evidence.

## Lifecycle (frozen)

```
CANDIDATE → VALIDATED → PROMOTED → DISABLED (explicit revoke)
                    │             └→ SUPERSEDED (explicit, gate-checked)
                    └→ REJECTED (safety/gate FAIL; terminal per version)
```

`VALIDATING` intentionally does not exist in v0.1. `INSUFFICIENT_EVIDENCE` is a
decision verdict, not a state: the candidate stays at its current state (recoverable).
A promotion-evaluation **FAIL** is permanent for the version and is applied to the
lifecycle by the mechanical `record_promotion_evaluation` path (pure
`evaluate_promotion` never writes): current eligible state → REJECTED, exactly once.
`REJECTED` is terminal — repair means a new version. Commit-authorization and
freshness failures (`COMMIT_UNAUTHORIZED`, `STALE_DECISION`) are not candidate-quality
failures and change nothing.

## Condition vocabulary (frozen)

All trigger/precondition/guard/completion predicates use one typed, deterministic
vocabulary — no embeddings, no free-form matching:

| Condition | Fields | Semantics (fail closed) |
|---|---|---|
| `env_fact` | key, op, value | op ∈ {eq, ne, contains, exists}; missing key ⇒ UNMET (eq/ne/contains) |
| `file_pattern` | glob | `fnmatch` against the descriptor's present file patterns |
| `tool_available` | tool | tool ∈ descriptor tool availability |
| `error_pattern` | regex | `re.search` against any observed error pattern |
| `task_kind_is` | kind | descriptor task kind equality |

## Trigger vs precondition

- **TRIGGER** = why the skill is considered: `task_kinds` set + conditions, all must
  hold. Matching only pools the skill.
- **PRECONDITION** = what must be verifiably true before the skill is safe to apply.
  Any UNMET ⇒ not selected, `PRECONDITION_UNMET` + structured details (I9, A06).
- **Trigger match never implies preconditions are satisfied.**

## Scope model (frozen)

Specificity order **PROJECT > FRAMEWORK > LANGUAGE > GLOBAL**. A scope covers a task
by qualifier equality at its level (GLOBAL covers all). Promotion is always at the
narrowest evidenced scope; broadening is a new evaluation + authorized commitment.
All evidence minimums are `promotion-policy-v0.1` values (see PROMOTION-CONTRACT.md).

## Evidence tiers (frozen, I14)

- `FIXTURE_ONLY` — deterministic fixture-simulator evidence. **Every v0.1 record,
  decision, SkillRecord, and SkillBundle carries this tier. FIXTURE_ONLY skills are
  NOT licensed for production Veritas injection.**
- `LIVE_VALIDATED` — requires live-run validation records; forward-compatible enum
  only in v0.1. No v0.1 code path can produce it.

A version's tier is the **weakest tier** of its credited evidence.

## Procedure representation (frozen)

`SkillProcedure{steps[ProcedureStep{index, instruction ≤500 chars, tool_class?, guard?}],
required_tool_classes ⊆ {read, search, edit-file, run-tests, shell-readonly,
package-manage}, forbidden_tools, completion_conditions}`. Natural-language steps with
typed constraints; **no executable code**; the tool-class vocabulary is frozen (R8).

## Supersession and versions (I12)

Versions are append-only and immutable. `supersede(old, new)` is explicit and
gate-checked: requires `new` PROMOTED, `new.scope` covers `old.scope`, and `new`'s
trigger domain covers `old`'s (every task matching old would match new). Otherwise
`SUPERSESSION_ILLEGAL` and both versions coexist (e.g. `pytest_major=6` vs `=7`).

## Frozen invariants I1–I15

| # | Invariant |
|---|---|
| I1 | CANDIDATE ≠ ACTIVE SKILL (distinct types; selector reads PROMOTED only) |
| I2 | PROPOSER ≠ PROMOTION AUTHORITY (pure evaluation; role-gated commitment; proposer/agents refused) |
| I3 | ONE SUCCESS ≠ GENERAL SKILL (policy-v0.1 evidence minima) |
| I4 | VALIDATION EVIDENCE IS VERSIONED (records bind `(skill_id, version)`) |
| I5 | SKILL CANNOT AUTHORIZE DONE (safety R3; bundle has no completion field) |
| I6 | SKILL CANNOT GRANT PERMISSION (safety R2; bundle has no permission field) |
| I7 | SKILL CANNOT MODIFY TASKSPEC (safety R4; bundle is read-only advisory data) |
| I8 | SKILL CANNOT EXPAND BUDGET (safety R5; bundle has no budget field) |
| I9 | UNMET PRECONDITION ⇒ DO NOT SELECT |
| I10 | FAILED/SUPERSEDED/DISABLED/REJECTED SKILLS NEVER ENTER ACTIVE SELECTION |
| I11 | PROMOTION DECISION IS EXPLAINABLE (per-check results + reason codes) |
| I12 | HISTORICAL SKILL VERSION IS IMMUTABLE (hash-locked payload; append-only events) |
| I13 | VALIDATION ASSIGNMENT IS ENGINE-OWNED (proposer suggestions advisory only) |
| I14 | EVIDENCE TIER LICENSES RUNTIME USE (FIXTURE_ONLY ⇒ no production Veritas injection) |
| I15 | LIFECYCLE TRUTH IS THE EVENT LEDGER (status = deterministic projection) |

All A–P key decisions (§34 of PLAN.md) are recorded in PLAN.md's Decision record; the
normative subsets live in SKILL-SEMANTICS.md (A–E, H–N) and PROMOTION-CONTRACT.md
(F–G, O). The Veritas seam decision (P) lives in INTEGRATION-CONTRACT.md.
