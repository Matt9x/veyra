# Ecosystem Mechanism Case Studies (`aider`, `software-agent-sdk`, `langgraph`)

> Adapted from October 2026 research notes. See the [provenance check](../THIRD-PARTY-NOTICES.md)
> for sampled public source revisions.

## 1. Repository Maps (`Aider-AI/aider`)
- **Pattern**: File-reference graph ranking under tight token budgets with hash-keyed AST
  caching (`repomap`).
- **Relevance to Veyra**: Veyra Core includes bounded tree + AST symbol scanning (`repomap`).
  Incremental file-change invalidation and deterministic priority ranking by active task
  paths offer low-cost improvements while keeping path permissions, symlink guards, and
  repo-root confinement strictly inside Core. Token estimates remain distinct from
  provider-measured usage.

## 2. Authoritative Append Log vs. Incremental View Projection (`OpenHands/software-agent-sdk`)
- **Pattern**. An append-oriented event store supports rebuilding projections from durable
  events. [Sample event store](https://github.com/OpenHands/software-agent-sdk/blob/1532bf1ec19b85c368b13560b9fe15ec8dbf4a08/openhands-sdk/openhands/sdk/conversation/event_store.py)
- **Relevance to Veyra**: Veyra enforces strict separation between durable ledger writers
  (Veyra Core `DurableAuthorityStore` / `StateStore` and Veyra Runtime `events.jsonl`) and display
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
| Veyra Memory Graph | Temporal claim recall & conflict sets | `MEMORY_HAS_NO_TRUTH_AUTHORITY` |
| Veyra Retrieval Policy | Evidence selection & stopping policy | `RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY` |
| Veyra SkillForge | Skill proposal & fixture validation | Agent may propose, never promote |
| Veyra ToolBridge | Capability discovery & normalized snapshots | Evidence plane only; never executes or permits |
| Veyra Model Cache | Canonical request identity & CAS storage | Cache hit != `DONE` != evidence != Veyra Core verdict |
| VeyraBench | Fault injection & independent workspace oracle | Receives `TaskBrief` only; ground truth isolated |
