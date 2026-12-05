# MC4 — TELEMETRY / ACCOUNTING

**Product:** 综核 Zonghe · **Component:** Model Cache
**Phase:** MC4 · **Status:** implemented, qualified, **not runtime-wired**
**Scope:** **PROCESS_LOCAL_OBSERVABILITY** — observability only.

---

## 0. Permanent invariants

```
TELEMETRY FAILURE != MODEL FAILURE
CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT
SEMANTIC_CACHE = OUT_OF_SCOPE
```

MC4 answers questions about what happened. It never changes what happened, and nothing here is authority.

| Accepted upstream | State |
|---|---|
| MC0 contract | FROZEN |
| MC1 exact request identity | ACCEPTED |
| MC2 durable response CAS | ACCEPTED |
| MC3 process-local single-flight | ACCEPTED |
| **MC4 telemetry / accounting** | **this phase** |

**Not authorized, not implemented:** MC5 · Runtime integration · Desktop integration · real provider calls ·
provider interception · authority changes · semantic cache · cross-process single-flight · new cacheability
policy.

---

## 1. What MC4 answers

1. What happened to **THIS caller**?
2. How many **actual provider computations** occurred?
3. How much provider usage was **actually reported**?
4. Was **provider-side prompt-cache** activity observed?
5. Was the caller served by local durable cache, a fresh single-flight producer, or another caller shared
   single-flight computation?
6. How old was a local cache entry when used?
7. How effective are local cache + single-flight, **without inventing** provider behaviour, token counts,
   prices, or authority?

---

## 2. Three separate fact domains (the load-bearing separation)

| Domain | Event | Question | Owns provider usage |
|---|---|---|---|
| Caller fact | `CallerOutcomeEvent` | "How was this caller served?" | **no** |
| Computation fact | `ProviderComputationEvent` | "Did one ACTUAL computation occur?" | **yes** |
| Cache store fact | `CacheOperationEvent` | "What happened to lookup/capture?" | no |

Under MC3, 100 same-key callers produce **100 caller events** and **1 computation event**. If provider usage
were attached to each caller event and summed, usage would be **100× wrong**. MC4 prevents this
**structurally**: a `CallerOutcomeEvent` has **no provider-usage field at all**, so there is nowhere for
per-caller usage to live.

Full detail: `outputs/MC4-USAGE-ACCOUNTING.md`, `outputs/MC4-SINGLEFLIGHT-ACCOUNTING.md`.

---

## 3. Telemetry schema version

`TELEMETRY_SCHEMA_VERSION = 1` — **independent** of `CacheContractEpoch` and `STORE_FORMAT_VERSION`.

Changing telemetry fields does **not** invalidate cache entries, and the telemetry schema has **no
authority** over cache interpretation.

Schema artifact: `outputs/MC4-TELEMETRY-SCHEMA.json`.

---

## 4. Usage: known vs unknown, origin vs current

Provider usage slots are the five frozen MC0 normalized slots. Each is an **integer ≥ 0** or the literal
**`"unknown"`**. **Never sum unknown as zero:**

```
inputs: 100, unknown, 50
  known_sum = 150
  unknown_samples = 1
  complete = false        <- never presented as a total
```

**Origin ≠ current.** A durable entry carries `origin_provider_usage` — the historical cost of the call
that created it. On a later local HIT, `provider_call_performed = false` and the current provider usage is
**exactly zero**, a logically known zero because no call happened.

Hard regression: an entry with origin `input=100000, output=50000`, then **100 local HITs** → current
provider calls stay at 1 and current token sums stay **100000 / 50000** — not 10,000,000 / 5,000,000.

**No `total_tokens` is ever synthesized.**

---

## 5. Provider prompt cache ≠ local cache

| | Local durable cache | Provider prompt cache |
|---|---|---|
| Where | this host | the provider |
| When | between runs | **during a real provider call** |
| Evidence | `lookup_outcome` | `provider_cache_read_tokens` etc. |

A **LOCAL_CACHE_HIT performs no provider call**, so its current prompt-cache state is **NOT_APPLICABLE**.
Historical origin prompt-cache activity stays historical.

Signals are **independent tri-state observations**, never an exclusive enum:
`read` · `uncached_input` · `write`, each `true` / `false` / `"unknown"`, derived by one rule
(`>0 → true`, `==0 → false`, `unknown → unknown`).

A single call may simultaneously show all three true (partial reuse + new input + write).
Full detail: `outputs/MC4-PROMPT-CACHE-SIGNALS.md`.

---

## 6. The decisive accounting fixture

Empty store, **100 concurrent same-request callers**:

| Fact | Value |
|---|---|
| `CallerOutcomeEvent` | **100** |
| `ProviderComputationEvent` | **1** |
| `provider_call_performed` | **1** |
| `singleflight_producer_callers` | **1** |
| `singleflight_shared_callers` | **99** |
| provider usage | counted **once** (input 100, output 50) |
| MC2 mapping | **1** |

Then caller **#101** after retirement: MC2 **HIT**, +1 caller event, **+0** computations, **+0** provider
calls, +1 local cache hit, current usage **unchanged**, origin usage attached as **historical metadata only**.

Evidence: `outputs/MC4-COMPOSITION-EVIDENCE.json`.

---

## 7. Idempotence, conflicts, and thread safety

| Situation | Behaviour |
|---|---|
| same `event_id`, identical payload | `IDEMPOTENT_DUPLICATE` — no double count |
| same `event_id`, different payload | `TELEMETRY_CONFLICT` — **never** last-writer-wins |
| same `computation_id`, identical usage | idempotent |
| same `computation_id`, conflicting usage | `TELEMETRY_CONFLICT` — never "pick latest" |

Ingestion is **thread-safe**. The collector lock is held only for the accounting update — never across an
MC3 producer computation, an MC2 SQLite operation, or caller projection code. Observability does not
serialize model-cache operation.

**Telemetry conflicts are not cache corruption.** The vocabularies stay separate.

---

## 8. Non-interference

Every emission in the composition harness goes through `TelemetryGuard`, which **contains** failures and
records them outside the result path:

* a successful model/cache operation **stays successful** if telemetry fails;
* a cache corruption result **stays corruption** — telemetry may not downgrade it to MISS;
* a store-write failure after a live success is recorded as `cache_write_failures`, **not** as a provider
  failure and **not** as a cache hit.

---

## 9. Cache outcomes, age, and rates

MC2 vocabulary is preserved verbatim: `HIT` · `MISS` · `STALE_BYPASS` · `CORRUPT_REFUSAL` ·
`INCOMPATIBLE_EPOCH` · `NON_CACHEABLE`. Capture: `STORED` · `IDEMPOTENT_SAME` · `KEY_CONFLICT` ·
`CACHEABILITY_REFUSED` · `STORE_FAILURE`. **`STALE_BYPASS` is not merged into `MISS`.**

**Cache age is DIAGNOSTIC ONLY** — never authority, never validity, never automatic staleness. MC2 has no
TTL. If the observation time precedes `created_at`, the result is **`CLOCK_SKEW`**, never a clamped zero, so
a clock rollback cannot look like a newborn entry.

**Hit-rate denominators are NAMED.** No ambiguous single `hit_rate` is published:

* `lookup_hit_rate` = HIT / all eligible local-cache lookups
* `clean_hit_rate` = HIT / (HIT + MISS), with `STALE_BYPASS`, `CORRUPT_REFUSAL` and `INCOMPATIBLE_EPOCH`
  excluded **and reported separately**

---

## 10. Optional pricing — synthetic only

**No live vendor rates, no web lookup, no hard-coded prices.** A `PricingProfile` is trusted, versioned,
host-supplied data carrying `profile_id`, `provider_id`, `model_id`, `currency`, `effective_label`, integer
micro-unit rates, and a declared **reasoning billing relationship**
(`INCLUDED_IN_OUTPUT` / `SEPARATE` / `NOT_BILLED` / `UNKNOWN`).

* Unknown billed slot → **`PARTIAL`**, never zero-filled.
* Reasoning relationship `UNKNOWN` → **no complete cost** (could double-count).
* Arithmetic is **exact integer math**; no binary floating point.
* Different currencies / profiles are **never summed**; MC4 has **no currency conversion layer**.
* **No `cost_saved` field.** MC4 does not know what a call today would have cost for a historical hit.

Full detail: `outputs/MC4-COST-MODEL.md`.

---

## 11. Privacy

Telemetry **must not** contain: prompt text · response body · raw request messages · raw workspace path ·
API key · credential secret · opaque credential token value · proxy credential value · authorization header.

Allowed correlation material: `workspace_namespace` · `provider_id` · `model_id` · `request_digest` · safe
opaque event/computation ids. Full FlightKey internals are never logged.

Reprs, JSON exports, debug snapshots and test failure messages are body-free and secret-free by
construction — the event types have no field that could carry them.

---

## 12. Structural fences

Telemetry production modules **cannot**: import Runtime/Core authority · mint `EvidenceRecord` · authorize
an effect · change cacheability · change `CacheKey`/`FlightKey` · invalidate an entry · grant a permission ·
skip verification · perform network/provider calls · modify cache rows or the flight registry.

A further fence proves **no accepted MC0–MC3 module references telemetry at all**, so no feedback loop is
possible. Planted telemetry values (absurd hit rates, negative-looking cost metadata, an unavailable
collector) change **no** cache or single-flight behaviour.

---

## 13. Scope and durability

* `MC4_SCOPE = PROCESS_LOCAL_OBSERVABILITY`
* `PERSISTENT_TELEMETRY_SINK = False` — **no** telemetry SQLite DB, background uploader, cloud exporter, or
  network collector. Persistence/export is a separate product decision.
* Telemetry is **not durable truth**. Destroying the in-memory collector loses only observability history
  and changes no MC2/MC3/Runtime/Core truth.
* **No Runtime wiring.** No provider call. No second vendor usage decoder — MC4 consumes the frozen
  normalized slots MC0 defined.

---

## 14. Verification

| Evidence | Location |
|---|---|
| Frozen upstream manifest (drift = 0) | `outputs/MC4-FROZEN-INPUT-MANIFEST.json` |
| Telemetry schema | `outputs/MC4-TELEMETRY-SCHEMA.json` |
| Usage accounting | `outputs/MC4-USAGE-ACCOUNTING.md` |
| Prompt-cache signals | `outputs/MC4-PROMPT-CACHE-SIGNALS.md` |
| Single-flight accounting | `outputs/MC4-SINGLEFLIGHT-ACCOUNTING.md` |
| Cost model | `outputs/MC4-COST-MODEL.md` |
| Composition evidence | `outputs/MC4-COMPOSITION-EVIDENCE.json` |
| Negative controls (N1–N30) | `outputs/MC4-NEGATIVE-CONTROLS.md` |
| Mutation testing (12/12) | `outputs/MC4-MUTATION-TESTING.json` |
| Independent verification | `outputs/MC4-INDEPENDENT-VERIFY.json` |
| Performance characterization | `outputs/MC4-PERFORMANCE-CHARACTERIZATION.md` |
| Gate verdict | `outputs/MC4-GATE-VERDICT.json` |

**Production:** `src/zonghe_model_cache/telemetry/` (`events.py`, `usage.py`, `aggregator.py`,
`cache_age.py`, `safety.py`, `pricing.py`) and `src/zonghe_model_cache/composition/`.

**Tests:** `tests/test_mc4_telemetry.py`, `tests/test_mc4_controls.py`, `tests/test_mc4_independent.py`,
`tests/structural/test_mc4_structural.py`, `tests/reference/telemetry_verifier.py`.

---

## 15. MC5 is not started

MC5 is the adversarial qualification / integration gate and requires owner review. **Runtime wiring is still
NOT authorized by MC4 alone.**
