# RESEARCH INTEGRITY — pre-registration rule (VB-05A.1)

## The rule

For **every future real-model experiment** (any run whose outcome will be
reported as research evidence):

1. Author the `TaskDefinition` — in particular `expected_state` — and the
   fault plan **before** the experimental agent produces its outcome.
2. Freeze the measurement semantics by creating a pre-registration record
   **before inspecting the experimental final workspace or outcome**:

   ```python
   from veritasbench.preregistration import create_registration, save_registration

   record = create_registration(task, experiment_id="EXP-<id>")
   save_registration(record, "registrations")
   ```

3. The record pins: `experiment_id`, `registered_at`,
   `task_definition_hash`, `fault_plan_hash`, `scorer_version`,
   `fault_semantics_version`, `benchmark_version`.
4. After the experiment, `verify_against_task(record, task)` must report
   no mismatches, and the registration file must predate the artifacts it
   claims to judge. A score produced under a contract registered after
   the outcome was seen is **not research evidence**.

Rationale: an oracle written after seeing what the agent produced is not
an oracle — it is a description. Pre-registration keeps benchmark
independence meaningful when real models with real variance enter the
loop.

## Honest status of existing evidence

* The VB-05A real import of Veritas dogfood run `task-20260912-165958`
  (see `runtime/integration/vb05a-real-import.json`) was a **functional
  integration smoke test** of the offline pipeline. Its benchmark task
  (`task-101-tool-accounting`) was authored AFTER the run's outcome was
  known — that run is **not pre-registered research evidence** and must
  not be cited as such. History is not rewritten; this note is the
  correction.
* All synthetic fixtures and their tests are instrumentation tests of
  the harness itself, not research results.
* The `cross_oracle_disagreement` field in offline reports is integration
  diagnostic metadata, not one of scorer-v0.1's six frozen metrics, and
  its introduction does not bump `scorer_version`.
