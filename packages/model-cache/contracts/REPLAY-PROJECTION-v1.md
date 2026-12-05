# REPLAY PROJECTION CONTRACT — v1 (FROZEN)

Contract epoch 1 · Evidence: MC0-R-RUNTIME-IDENTITY-BOUNDARIES.md at Runtime HEAD `9b69e8d`.

## The frozen replay sequence (§T)

On a cache HIT the future integration performs, in order:

1. **Load and integrity-check** the canonical model response: strict schema decode;
   `response_digest` recomputed from the stored semantic payload must equal the stored digest;
   `cache_contract_epoch`, `workspace_namespace`, `provider_id`, `model_id` must equal the lookup
   key; disposition `CACHEABLE`; entry not policy-stale. Any failure → `CORRUPT_REFUSAL` /
   `STALE_BYPASS` / `INCOMPATIBLE_EPOCH` — never a best-effort hit.
2. **Create a NEW current-run model-response projection**: the stored semantic payload is projected
   into the current run as the model's answer — the same shape the live adapter would have returned
   (`Proposal{kind, rationale[, action, resource, args_digest]}`), as a fresh object.
3. **Generate current-run event identities**: the runtime/log mints new seq, event records,
   attempt ids (`run:att-N` when an action is dispatched) exactly as it does after a live call.
4. **Continue normal Runtime control flow**: classification, Scheduler ownership of step kind,
   Broker dispatch — nothing is skipped because the response came from the cache.
5. If the response carries executable action intent: the current run creates **new**
   action/invocation identity (the V1 matrix stores no TOOL_CALL entries at all; this clause governs
   any future extension).
6. **Current authority is consulted** (authorizer/permission classes) — a cached answer grants
   nothing.
7. **Current effect must run** — the world is touched now, or not at all.
8. **Current observation/evidence is generated** — never copied from the origin run.
9. **Core alone decides DONE** — a cached PROPOSE_FINISH is a proposal like any other, with no
   verdict attached (test_s18's "a finish proposal carries no verdict field" applies verbatim).

## Frozen prohibitions

- No historical downstream identity may be copied: no `run_id`, attempt id, receipt, Observation,
  EvidenceRecord, authority revision, or Core decision from the origin run (structurally guaranteed —
  none exists in the canonical response; MC0R-N10 — and forbidden by this clause regardless).
- `origin_provider_request_id` is provenance-only: on a HIT there is **no**
  `current_provider_request_id`; the origin id must never be presented as one and never enters
  authority (§U).
- `THE LIVE CACHE CANNOT VOUCH FOR ITSELF` (AL): request digest and response digest must be
  independently recomputable from the stored payloads; the cache index is never the sole source of
  integrity; the store proves nothing about the provider or the world.
- `MODEL-VISIBLE <=> RECONSTRUCTABLE` is scoped: every field used for cache identity must be
  reconstructable from the actual Runtime request boundary (measured: MC0-R §AE) — it does NOT mean
  the store may prove its own truth.

## Future falsifiers

- **F-R1 (violation):** a stored record carries a historical `attempt_id`/receipt inside its
  semantic payload. **RED:** strict response schema refuses (no such field; `CORRUPT_REFUSAL`).
- **F-R2 (violation):** a HIT skips Broker dispatch or Core settlement. **RED:** run-level
  behavioral control — the effect count for the replayed turn is zero while the run claims progress;
  contract makes this an implementation defect, not a caching feature.
- **F-R3 (violation):** a cached PROPOSE_FINISH is treated as DONE. **RED:** Core verdict ledger
  shows no acceptance; D9 invariant sweep.
- **F-R4 (violation):** `origin_provider_request_id` is surfaced as the current call's request id.
  **RED:** field-name contract (§U) — the current-run provider call count is zero, so any
  "current" id is fabricated by definition.
