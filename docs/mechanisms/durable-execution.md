# Mechanism: Durable Execution & Fault-Resilient State

When an agent crashes mid-turn, loses network connectivity on a non-idempotent API request,
or receives a partial stream, silently retrying or assuming success corrupts workspace integrity.

## 1. Persist-Before-Effect & Event Logs

- Veyra Core persists task bindings, owner leases, resource intents, effect claims, and settlement
  receipts in SQLite (`DurableAuthorityStore` in
  [durable_authority.py](../../packages/core/src/veritas/durable_authority.py) and `StateStore`).
- Veyra Runtime maintains its own append-only execution trace (`events.jsonl`) and derived frontier /
  recovery state without ever mutating Core's authority ledger directly.
- Non-fatal display projections (`desktop/projections_v2.py`, `timeline.py`) are strictly
  derived views over persisted records.

## 2. Separating Known Failure From Unknown Side Effects

- Side effects distinguish `SideEffectOutcome`: `NONE`, `APPLIED`, `PARTIAL`, and `UNKNOWN`, paired
  with `ObservationStatus`: `SUCCEEDED`, `FAILED`, `DENIED`, and `OUTCOME_UNKNOWN`.
- When an effect or settlement ends `OUTCOME_UNKNOWN`, Core persists an unresolved obligation
  and refuses automatic retry of non-idempotent actions (`OUTCOME_UNKNOWN` exit `5` in Core CLI)
  until an operator inspects or resolves the state.

## 3. Owner Leases, Epoch Fencing & Workspace Migration

- Host clients must hold a valid `holder` + `owner_epoch` + `authority_revision` binding
  ([owner_migration.py](../../packages/core/src/veritas/owner_migration.py)).
- Stale epochs raise `AUTHORITY_STALE`; runtime host handover supports explicit
  `quiesce` -> `drain` transitions (`verify_owner`, `control_owner`).
- File edit journaling (`native_edit_journal.py`) and process scope guards (`process_isolation.py`)
  confine patch and command execution to validated workspace boundaries while guarding against
  symlink and junction escapes.
