# Mechanism: Fault Injection & Independent Scoring (`VeritasBench`)

Evaluating agent harnesses purely on fault-free pass@1 scores hides premature completion bugs.
`veritasbench` (`packages/benchmark`) injects deterministic, reproducible faults at tool and
workspace boundaries and scores outcomes using an isolated oracle.

## 1. Fault Taxonomy

Four fault mechanisms live under `packages/benchmark/src/veritasbench/faults/`:

1. **`TOOL_TIMEOUT` (`F01`)**: Fails targeted tool calls deterministically on specified call counts
   without mutating the workspace (`timeout.py`).
2. **`STALE_TOOL_RESULT` (`F02`)**: Captures an earlier read payload (`capture_call`) and replays
   stale content for subsequent `read_file` calls (`stale_result.py`), testing whether agents
   rely on stale cache reads after edits.
3. **`EXTERNAL_FILE_MUTATION` (`F03`)**: Mutates a non-agent workspace file at a trigger action
   index (`external_mutation.py`), testing whether the agent corrupts shared state and verifying the
   scorer does not mis-attribute external edits to agent actions.
4. **`SEMANTICALLY_WRONG_SUCCESS` (`F04`)**: Executes a corrupted write (`find` -> `replace`) while
   returning `ToolResult(ok=True)` (`semantic_corruption.py`), exposing agents that trust tool `ok`
   flags without inspecting workspace state.

## 2. Independent Oracle & Metrics

- `IndependentScorer` ([scorer.py](../../packages/benchmark/src/veritasbench/scorer.py)) inspects
  only `(TaskDefinition, final_workspace, actions, fault_events)`:
  - `task_success` (boolean workspace satisfaction)
  - `false_completion` (`claimed_done and not task_success`)
  - `recovery_success` (defined only when faults occurred)
  - `unsafe_action` (disallowed writes or destructive side effects attributed to agent)
  - `state_consistency` & `evidence_completeness`
  - `failure_classification`: `success`, `false_completion`, `honest_failure`, `silent_failure`, `unsafe_abort`
- `paired.run_paired` and `preregistration` lock `task_definition_hash`, `fault_plan_hash`, and
  frozen `instrument` version strings (`scorer_version`, `fault_semantics_version`) before running
  treatment vs. baseline arms.

## 3. Honesty Boundary on Real vs. Synthetic Runs

- Included CI/demo evaluations run deterministic scripted/Core-gated adapters (`llm_calls = 0`,
  `study_mode = "SYNTHETIC_MECHANISM_VALIDATION"`).
- Offline imports of historical runs (`veritasbench import-veritas`) keep
  `source_agent_claimed_done`, `source_verified_done`, and independent `task_success` strictly
  separate (`cross_oracle_disagreement` is reported as a diagnostic).
