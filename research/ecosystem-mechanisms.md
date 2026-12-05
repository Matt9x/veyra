# Ecosystem Mechanism Case Studies (`aider`, `software-agent-sdk`, `langgraph`)

> Adapted from `supplementary/analysis.md`. Based on static inspection of pinned
> upstream commits during the October 2026 research cycle. Illustrates specific subsystem
> patterns and authority boundaries adopted or bounded in Veyra.

## 1. Repository Maps (`Aider-AI/aider`)
- **Pattern**: File-reference graph ranking under tight token budgets with hash-keyed AST
  caching (`repomap`).
- **Relevance to Veyra**: Core includes bounded tree + AST symbol scanning (`repomap`).
  Incremental file-change invalidation and deterministic priority ranking by active task
  paths offer low-cost improvements while keeping path permissions, symlink guards, and
  repo-root confinement strictly inside Core. Token estimates remain distinct from
  provider-measured usage.

## 2. Authoritative Append Log vs. Incremental View Projection (`OpenHands/software-agent-sdk`)
- **Pattern**: Converging event writes (`append_event`) cleanly while offering an
  independent, rebuildable incremental view tail (`EventView`).
- **Relevance to Veyra**: Veyra enforces strict separation between durable ledger writers
  (Core `DurableAuthorityStore` / `StateStore` and Runtime `events.jsonl`) and display
  projections (`desktop/projections_v2.py`, `timeline.py`). Cached UI projections can be
  rebuilt from the durable log at any time and **never** authorize file acceptance,
  approvals, or task completion.

## 3. Checkpoint Visibility & Pending Writes (`langchain-ai/langgraph`)
- **Pattern**: Tracking pending checkpoint writes explicitly around step crash boundaries.
- **Relevance to Veyra**: Reinforces crash-window test coverage separating four distinct
  states:
  1. Computation completed in memory;
  2. Durable record persisted to disk;
  3. External side effect executed (`APPLIED` vs. `UNKNOWN`);
  4. Operator approval / lease still valid for resume.
  No generic workflow checkpoint framework is adopted in place of Veyra's Core
  `reservation` / `effect_binding` / `settlement` state machine.

## 4. Strict Subsystem Authority Separation

Across Veyra's modular packages, optional ecosystem capabilities plug in exclusively
through non-authoritative read/proposal seams:

| Subsystem | Role in Pipeline | Hard Boundary |
|---|---|---|
| `veritas-memory-graph` | Temporal claim recall & conflict sets | `MEMORY_HAS_NO_TRUTH_AUTHORITY` |
| `veritas-retrieval-policy` | Evidence selection & stopping policy | `RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY` |
| `veritas-skillforge` | Skill proposal & fixture validation | Agent may propose, never promote |
| `veritas-toolbridge` | Capability discovery & normalized snapshots | Evidence plane only; never executes or permits |
| `zonghe-model-cache` | Canonical request identity & CAS storage | Cache hit != `DONE` != evidence != Core verdict |
| `veritasbench` | Fault injection & independent workspace oracle | Receives `TaskBrief` only; ground truth isolated |
