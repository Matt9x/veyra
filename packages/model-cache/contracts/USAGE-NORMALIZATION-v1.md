# USAGE NORMALIZATION CONTRACT — v1 (FROZEN)

Contract epoch 1 · Evidence: MC0-R-USAGE-NORMALIZATION-CENSUS.md at Runtime HEAD `9b69e8d`.

## Frozen semantic accounting slots

| slot | meaning | current Runtime source | v1 state |
|---|---|---|---|
| `provider_uncached_input_tokens` | input tokens the provider served from outside its prompt cache | **no alias exists** (`prompt_cache_miss_tokens` is dropped by the Runtime alias table — MC0R-N6) | `unknown` until a future epoch adds a decode mapping |
| `provider_cache_read_tokens` | tokens served from the provider's prompt cache | `cached_input_tokens` via aliases `cached_tokens` / `prompt_cache_hit_tokens` / `cache_read_input_tokens` (+ nested `prompt_tokens_details` / `input_tokens_details`) | populated when the provider reports it |
| `provider_cache_write_tokens` | tokens written to the provider's prompt cache | **no alias exists** (`cache_creation_input_tokens` dropped) | `unknown` |
| `provider_output_tokens` | completion-side tokens | `output_tokens` | populated when reported |
| `provider_reasoning_tokens` | usage-side reasoning tokens | `reasoning_tokens` | populated when reported |

Additional recorded (verbatim, semantics vendor-dependent/UNKNOWN): `provider_input_tokens_reported`
— so the vendor's total-input fact is not lost; and `streamed_usage_complete: true|false|"unknown"`.

## Frozen rules

0. **R1-D — single representation of usage unknownness.** A `DurableCacheEntry` ALWAYS carries
   `origin_provider_usage`, and all five canonical slots ALWAYS exist inside it. A response whose
   provider reported no usage stores **all five slots as the literal string `"unknown"`** — that is
   the one and only representation of "the provider said nothing". Omitting
   `origin_provider_usage` is a schema RED (second representation forbidden); manufacturing zeros
   for absent provider data is a semantic control RED. `streamed_usage_complete` keeps its frozen
   tri-state rule (`true | false | "unknown"`).
1. Each slot is `integer ≥ 0` or the literal string `"unknown"`. **Unknownness is preserved; zeros are never
   manufactured** (the Runtime's `NO_DATA` discipline, inherited unchanged). An absent provider
   field and a zero are different facts.
2. Usage is **accounting only**. No slot, no aggregate, no derived "cost_saved" may grant authority,
   decide DONE, upgrade Evidence, or skip verification (AM — permanent, with falsifier MC-F-AM-1).
3. `origin_provider_usage` (on the stored entry) and `current_execution_provider_usage` (a future
   run-level counter) are **distinct concepts** (W): a local HIT performs **zero** provider calls, so
   the current run's provider charge is zero — the origin's token counts are cost-history of the
   historical call, never the HIT run's consumption.
4. Usage participates in **neither** digest (it is not in the response semantic digest and not in the
   request key). Two records with identical semantics but different usage are the same cached
   response with different accounting.
5. Provider prompt-cache reads/writes (D3) may be distinguished in future real-call accounting
   (§X) — missing vendor fields stay `unknown`. Provider prompt-cache state never affects local
   response-cache correctness.
6. `total_tokens` formulas are NOT assumed consistent across providers; the Runtime never computes
   totals and this contract never derives one (U-6 disposition: accounting UNKNOWN permitted).

## Future falsifiers

- **F-U1 (normal):** a capture whose provider reported no usage stores every slot as `"unknown"` —
  never `0`.
- **F-U2 (violation):** a synthetic payload carrying `prompt_cache_miss_tokens` is decoded. **RED:**
  the mapping cannot populate `provider_uncached_input_tokens` from today's Runtime (documented
  gap); the contract slot records `unknown` rather than a fabricated value (MC0R-N6 measured).
- **F-U3 (violation):** any code reads `provider_cache_read_tokens` or `local_cache_hit` to grant
  authority or skip verification. **RED:** structural sweep (AM) — authority vocabulary has no
  member reachable from accounting values.
