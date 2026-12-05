# Veritas SkillForge v0.1 — STANDALONE MECHANISM FROZEN

> **Status: FROZEN (v0.1.0).** SkillForge v0.1's standalone governance mechanism has
> passed deterministic realistic-skill dogfood (S6, 14/14 freeze gate). This claims
> nothing about real-world skill efficacy, production readiness, Veritas integration
> readiness, or self-learning capability. All evidence remains FIXTURE_ONLY.

A standalone, deterministic, zero-LLM **skill governance engine**: it turns repeated
successful agent behaviour into validated, reusable procedural skills — without ever
letting the proposing agent promote its own skills or grant itself authority.

Authoritative design: [PLAN.md](PLAN.md) (revision r0.2, frozen).

## Central principle (frozen)

```
AGENT MAY PROPOSE.
AGENT MAY REQUEST EVALUATION.
AGENT MAY NOT PROMOTE.
SKILL_HAS_NO_AUTHORITY_OVER_TRUTH_OR_PERMISSION
```

A skill is **inert advisory data**. SkillForge never grants permissions, authorizes
DONE, verifies tasks, mutates a TaskSpec, or expands a budget. The consuming runtime
stays solely responsible for tool calls, permissions, verification, and completion.

## Lifecycle

```
propose → safety check → CANDIDATE → engine-owned validation (FIXTURE_ONLY)
        → evaluate_promotion (pure, anyone) → commit_promotion (HUMAN_CURATOR /
          PROMOTION_SERVICE only) → PROMOTED → deterministic selection → SkillBundle
```

- Promotion is two-phase: **evaluation** is a pure function any caller may run;
  **commitment** is the only path to PROMOTED and is role-gated. The original
  proposer and any external agent are refused unconditionally. A permanent
  evaluation **FAIL** transitions the version to REJECTED exactly once via the
  mechanical `record_promotion_evaluation` path; `INSUFFICIENT_EVIDENCE` stays
  recoverable; commit-authorization failures change nothing.
- Validation evidence comes from an engine-owned `ValidationPolicy` +
  `FixtureRegistry` + `ValidationAssignment`. A proposer can suggest, but can
  never select, the exam used to validate itself.
- All v0.1 evidence is `FIXTURE_ONLY`: **not licensed for production Veritas
  injection** (I14). `LIVE_VALIDATED` exists only as a forward-compatible contract.

## Install / test / run

```bash
python -m pytest            # full suite (benchmarks + acceptance gate A01–A20)
python -m veritas_skillforge --help   # thin CLI
```

Runtime dependencies: **Python stdlib only** (≥ 3.10). `pytest` is a dev dependency.

## Layout

```
src/veritas_skillforge/   contracts, store, validation, safety, promotion, selection, metrics, api, cli
benchmarks/               fixture registry + S01–S12 scenario fixtures
tests/                    behavioral proofs incl. the 20-item acceptance gate
```

Docs: [ARCHITECTURE.md](ARCHITECTURE.md) · [SKILL-SEMANTICS.md](SKILL-SEMANTICS.md) ·
[PROMOTION-CONTRACT.md](PROMOTION-CONTRACT.md) · [INTEGRATION-CONTRACT.md](INTEGRATION-CONTRACT.md) ·
`AGENTS.md` (unmigrated package rules) · [PLAN.md](PLAN.md)
