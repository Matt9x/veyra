# veritas-retrieval-policy

A deterministic, evidence-aware retrieval **decision layer** for coding agents.

This project is NOT a search engine. A `CandidateProvider` finds candidates;
this policy decides **whether, what, and why** evidence should enter an agent's
context now — and **when retrieval should stop**.

Central principle (frozen):

> RETRIEVAL MAY SURFACE EVIDENCE.
> RETRIEVAL MAY NOT DECLARE TRUTH.

- Semantic authority: [PLAN.md](PLAN.md) (`PLAN_REVISION = "v0.1-closure1.1"`).
- Frozen invariants: [docs/architecture/ARCHITECTURE-INVARIANTS.md](docs/architecture/ARCHITECTURE-INVARIANTS.md) (N01–N13).
- Decision semantics: [RETRIEVAL-SEMANTICS.md](RETRIEVAL-SEMANTICS.md).
- Metric semantics: [METRIC-SEMANTICS.md](METRIC-SEMANTICS.md).
- Future integration seams: [INTEGRATION-CONTRACT.md](INTEGRATION-CONTRACT.md).

## Status

v0.1 — R0–R6 complete (semantics freeze, contracts, ranking, evidence safety,
state/stop, deterministic benchmark, standalone dogfood). R7 adapters are OUT
of scope until separately authorized.

R6 dogfood on this repository's own documentation (7 real docs, 251 chunks,
7 preregistered tasks, committed before outcomes): treatment (frozen policy)
hit 4/7 expected useful sources vs control (naive lexical top-k) 2/7, with
1 irrelevant item selected vs 14, and 5–25× fewer selected characters per
task. Full record: [R6-DOGFOOD-REPORT.md](R6-DOGFOOD-REPORT.md) and
`runtime/r6/` (preregistration, corpus manifest, results).

## Layout

```
src/veritas_retrieval_policy/   policy core (pure, deterministic)
  contracts.py                  typed contracts, enums, version constants
  evidence.py                   evidence state, novelty ledger, update_state
  ranking.py                    scope lattice, need matching, lexical score, rank key
  policy.py                     retrieve/select orchestration, to_audit_record
  stop.py                       stop policy (9 states)
  explain.py                    reason-code rendering (prose is never authoritative)
  provider.py                   CandidateProvider seam + InMemoryProvider + fixture loader
benchmarks/                     deterministic scenarios R01–R17 + runner + metrics
tests/                          behavioural + adversarial + structural tests
```

## Rules that never bend

- `RETRIEVED != TRUE`, `SELECTED != TRUSTED`, `HIGH_SCORE != AUTHORITATIVE`,
  `CONFLICTING != RESOLVED`, `NO_RESULT != FALSE`, `STOP_RETRIEVAL != TASK DONE`.
- The policy cannot grant access, authorize DONE, modify TaskSpec, or override
  any verifier. It receives only host-authorized candidates.
- Scope is relevance, never permission.
- Same inputs ⇒ byte-identical decisions. No wall clock, no randomness, no
  embeddings, no LLM.
- Persisted audit artifacts are content-free.

This repository is independent of project-0010-Veritas,
project-0011-veritasbench, project-0012-veritas-memory-graph, and
project-0013-veritas-skillforge. No imports from them, ever, in v0.1.
