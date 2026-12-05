# Mechanism: Standalone Research Modules

Five self-contained Python mechanisms live under `packages/` with explicit `NO AUTHORITY`
contracts and zero-dependency or minimal-Pydantic runtime footprints.

## 1. `veritas-memory-graph` (`packages/memory-graph`)
- **Purpose**: Structured temporal memory over SQLite + FTS5 (`claims`, `relations`, `claims_fts`).
- **Mechanism**: Stores explicit provenance-backed relations (`SUPPORTS`, `CONTRADICTS`,
  `SUPERSEDES`, `DERIVED_FROM`, `CAUSED_BY`). Conflict sets surface both sides without
  auto-picking a winner; recency never silently overrides an older claim.
- **Core Seam**: Read-only adapter in
  [memory_graph_adapter.py](../../packages/core/src/veritas/memory_graph_adapter.py) (`VERITAS_MEMORY_GRAPH`, default OFF).

## 2. `veritas-retrieval-policy` (`packages/retrieval-policy`)
- **Purpose**: Pure, deterministic evidence-aware selection and stop decisions.
- **Mechanism**: Scores candidates against explicit `EvidenceNeed`s, attaches unresolved conflict
  counterparts atomically, enforces `Budget` bounds, emits content-free audit records, and filters
  out `RESTRICTED` / `REDACTED` items.
- **Core Seam**: `X1` router in
  [retrieval_policy_adapter.py](../../packages/core/src/veritas/retrieval_policy_adapter.py) (`VERITAS_RETRIEVAL_POLICY_X1`, default OFF).

## 3. `veritas-skillforge` (`packages/skillforge`)
- **Purpose**: Procedural skill lifecycle with structural proposer/evaluator/promoter separation.
- **Mechanism**: Candidates ingest via safety scan (`propose`), run against engine-selected
  fixtures (`run_validation`, `evaluate_promotion`), and can only transition to `PROMOTED` via
  `commit_promotion` under `HUMAN_CURATOR` or `PROMOTION_SERVICE` actors (`AGENT` role refused).

## 4. `veritas-toolbridge` (`packages/toolbridge`)
- **Purpose**: Deterministic tool capability discovery, schema normalization, and snapshots.
- **Mechanism**: Normalizes heterogeneous CLI/MCP/native descriptors into `ToolDescriptor`s,
  executes allowlisted local probes with secret env redaction, and exports canonical SHA-256
  `RegistrySnapshot` payloads alongside local-only `RunReport`s.

## 5. `zonghe-model-cache` (`packages/model-cache`)
- **Purpose**: Exact request identity (`zonghe-model-request/1`), CAS storage (`DurableResponseStore`),
  and in-process single-flight request deduplication (`SingleFlightCoordinator`).
- **Mechanism**: Separates cache keys strictly (`cache_contract_epoch`, `workspace_namespace`,
  `provider_id`, `model_id`, `request_digest`) from credentials, retries, headers, or Runtime git SHA,
  accompanied by live request-shape compatibility verification against `packages/runtime`.
