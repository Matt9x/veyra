# System Invariants

Veyra enforces structural and behavioral invariants across its kernel, runtime, evaluation
harness, and standalone research packages. Violation of these invariants is treated as an
architectural bug rather than a tunable warning.

## 1. Authority & Completion Invariants

| ID | Statement | Enforcement Location |
|---|---|---|
| `A01` | **Core owns completion.** In the historical study, `RunState.finish()` permits `Phase.DONE` from `Phase.VERIFYING` after `VerificationConclusion.PASS`. Native Runtime submits a proposal to the Core native acceptance path over the ABI. | [state.py](../../packages/core/src/veritas/state.py) |
| `A02` | **Propose vs. Adjudicate**: Model responses, tool exit codes, `propose_finish` RPC calls, and UI snapshots never mark a task `DONE`. The Native acceptance service evaluates admitted evidence, workspace bindings and obligations. The legacy `RuleVerifier` evaluates a workspace or staged observation. | [verifier.py](../../packages/core/src/veritas/verifier.py), [native_acceptance.py](../../packages/core/src/veritas/native_acceptance.py) |
| `A03` | **Process Isolation Across ABI**: The Runtime peer talks to Core through the ABI. The Core CLI includes a lazy launcher for Runtime composition. | Runtime `tests/structural/test_di0_desktop_boundary.py` |
| `A04` | **Frozen Wire Contract (`ZR-ABI/0.5`)**: Both Core and Runtime pin `PROTOCOL = "ZR-ABI/0.5"` and `SCHEMA_DIGEST = "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756"`. Drift fails closed before semantic dispatch. | [zr_abi_v05.py](../../packages/core/src/veritas/zr_abi_v05.py), [real_core_client_v05.py](../../packages/runtime/src/zonghe_runtime/runtime/real_core_client_v05.py) |
| `A05` | **Explicit Uncertainty**: Non-idempotent side effects with interrupted receipts enter `OUTCOME_UNKNOWN` / `MORE_EVIDENCE_REQUIRED`; auto-replay without operator review is refused. | [durable_authority.py](../../packages/core/src/veritas/durable_authority.py), [cli.py](../../packages/core/src/veritas/cli.py) |
| `A06` | **Preserved Cryptographic Hash Domains**: Core retains its 17 domain-separated `veritas.*` digest tags without silent rebranding (see ADR-0001). | [0001-monorepo-and-namespace-preservation.md](../adr/0001-monorepo-and-namespace-preservation.md) |

## 2. Evaluation & Research Integrity Invariants (`veritasbench`)

- **Anti-Leakage Seam**: `RunContext.task` exposes `TaskBrief` only — excluding
  `expected_state`, `fault_plan`, `seed`, `allowed_write_paths`, and `setup_files`.
- **Oracle Independence**: `IndependentScorer` determines task success from the contract and final workspace snapshot, with actions and fault events for scope auditing. The agent claim is used to categorize the outcome.
- **Attribution Isolation**: `EXTERNAL_FILE_MUTATION` fault events are tracked separately so
  out-of-scope world changes are never miscounted as `unsafe_action` by the agent.
- **Preregistration**: Real experiments register `task_definition_hash`, `fault_plan_hash`,
  `scorer_version`, and `fault_semantics_version` prior to execution.

## 3. Standalone Module Authority Boundaries

- **`veritas-memory-graph`**: `MEMORY_HAS_NO_TRUTH_AUTHORITY` — explicit typed relations only,
  zero inference, `CONTRADICTS` keeps both claims unresolved, SQLite + FTS5 only.
- **`veritas-retrieval-policy`**: `RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY` — returns selection
  bundles and stop decisions only; Core's `X1` router (`VERITAS_RETRIEVAL_POLICY_X1`) defaults `OFF`.
- **`veritas-skillforge`**: `AGENT MAY PROPOSE. AGENT MAY REQUEST EVALUATION. AGENT MAY NOT PROMOTE.` — proposer cannot select its own validation fixture or call `commit_promotion`.
- **`veritas-toolbridge`**: `TOOLBRIDGE_HAS_NO_EXECUTION_OR_PERMISSION_AUTHORITY` — read-mostly
  capability evidence plane; secret env values never enter descriptors or `RegistrySnapshot`.
- **`zonghe-model-cache`**: `CACHE HIT != DONE != EVIDENCE != CORE VERDICT` — hashes only exact
  model-visible request semantics (`zonghe-model-request/1`), excluding runtime commits or secrets.
