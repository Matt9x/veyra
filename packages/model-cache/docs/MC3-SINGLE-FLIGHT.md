# MC3 — SINGLE-FLIGHT / IN-FLIGHT REQUEST COALESCING

**Product:** 综核 Zonghe · **Repository:** Model Cache
**Phase:** MC3 · **Status:** implemented, qualified, **not runtime-wired**
**Scope:** **PROCESS-LOCAL COORDINATION ONLY** (`MC3_SINGLE_FLIGHT_SCOPE = PROCESS_LOCAL`)

---

## 0. Permanent invariants

```
CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT
SEMANTIC_CACHE = OUT_OF_SCOPE
```

Nothing in MC3 is authority. A flight outcome is **local coordination truth only**.

| Accepted upstream | State |
|---|---|
| MC0 contract | FROZEN |
| MC1 exact request identity | ACCEPTED |
| MC2 durable response CAS | ACCEPTED |
| MC2-R1 pre-commit reader visibility + host-private store boundary | ACCEPTED |
| **MC3 single-flight** | **this phase** |

**Not authorized, not implemented:** MC4 telemetry/accounting · MC5 release gate · Runtime wiring ·
provider interception · Desktop integration · cross-process distributed single-flight · network/provider
calls · semantic cache.

---

## 1. Mission

> For multiple concurrent callers requesting the **same safe-to-share provider computation**, exactly
> **ONE** producer computation runs, and every still-interested caller receives the same computation outcome
> through a **caller-local projection**.

```
N concurrent callers, same FlightKey
        │
     coordinator ──creates ONE flight──▶ coordinator-owned worker runs the producer
        │                                        │
   caller A projection                  shared immutable result
   caller B projection                           │
   caller C projection                  each waiter gets a FRESH local projection
        │
       STOP   (no Runtime authority, no effects, no receipts, no Core verdict)
```

### MC3 owns

process-local in-flight registry · FlightKey · exactly-one producer execution · waiter registration ·
waiter-local cancellation · all-waiters-gone behavior · producer failure fanout · generation/ABA safety ·
terminal-flight cleanup · caller-local result projection · optional composition tests with MC2.

### MC3 does NOT own

Runtime hooks · real provider calls · cross-process leases · distributed locking · persistent in-flight
ownership · provider billing attribution · `cost_saved` metrics · cache UI · provider prompt-cache
optimization · durable error caching · authority.

---

## 2. The critical distinction: CACHE KEY ≠ FLIGHT KEY

| Identity | Question |
|---|---|
| MC1 `CacheKeyMaterial` | "Are these two model requests **identical for durable memoization**?" |
| MC3 `FlightKey` | "Is it safe for these two **CALLERS** to share the **SAME in-progress provider computation**?" |

They are **not** identical, and the FlightKey is **stricter**:

```
same CacheKey  does NOT imply  same FlightKey
```

MC1 correctly excludes transport-only fields (timeouts, proxy, credential source, retry/backoff, attempt
ids) because they do not change *what the model was asked*. But an in-flight computation has **operational
ownership** — which credential, which route, which timeout, which retry policy. Two callers with different
operational profiles must never let one caller's policy govern the other, because that couples their
failure, cancellation, and security boundaries.

```
FlightKey = { cache_key_bytes, execution_profile_digest }
```

`CacheKeyMaterial` is **not modified**, and **no transport field is added to the durable cache key**.

**Full contract:** `outputs/MC3-FLIGHT-KEY-CONTRACT.md`.

---

## 3. Execution profile — and secrets (MC3-R1: structural, not regex-based)

Coordination-only operational identity. Only dimensions affecting ownership/lifecycle of a shared live call:

| Dimension | Type |
|---|---|
| `credential_identity` | `CredentialIdentityToken` (opaque) or `UNSPECIFIED` |
| `proxy_route_identity` | `ProxyRouteIdentity` (non-secret) or `UNSPECIFIED` |
| `proxy_credential_identity` | `ProxyCredentialIdentityToken` (opaque) or `UNSPECIFIED` |
| `connect_timeout_policy` | `PolicyField` (`EXPLICIT(...)`) or `UNSPECIFIED` |
| `request_timeout_policy` | `PolicyField` or `UNSPECIFIED` |
| `retry_policy_identity` | `PolicyField` or `UNSPECIFIED` |

**Deliberately absent:** raw credentials, API keys, authorization headers, prompt content, usage, run/task/
event ids, Core authority — and the **stream flag** (already key-relevant in the MC1 CacheKey; including it
here would double-count one distinction into two identities).

### Secrets: structural impossibility, not a string screen

MC3-R1 replaced the earlier secret-shaped-**marker screen** as the security boundary, because a screen only
catches secrets whose text matches a known marker and leaves the API able to accept arbitrary secret text.

The boundary is now a **typed data-flow impossibility**:

* the credential and proxy-credential dimensions are **opaque tokens**, minted by
  `new_credential_identity()` / `new_proxy_credential_identity()`, which **take no argument at all**;
* a token is **not constructible from raw text** — `CredentialIdentityToken(opaque="sk-abc")` raises
  `INVALID_EXECUTION_PROFILE`;
* `ExecutionProfile` accepts only those token types in those dimensions, so an arbitrary secret value —
  marker-shaped or not — **has nowhere to enter**.

MC3 does not hash raw secret bytes to claim they are absent: hashing a secret still leaves a stable
fingerprint of it. The marker screen is retained **only as optional defense-in-depth diagnostics** on the
remaining free-text policy fields, and is explicitly **not** the proof that secrets cannot enter a FlightKey.

### Proxy authentication is a separate ownership dimension

`ProxyRouteIdentity` carries **where** traffic goes (scheme / host / port / route profile id) — never
**whose authority** the proxy hop uses. Proxy authentication is a distinct dimension carried by an opaque
`ProxyCredentialIdentityToken`.

A proxy input carrying userinfo is **not** silently redacted and forgotten: a raw URL is not an accepted
route identity at all, so auth-bearing input **FAILS CLOSED** (`INVALID_EXECUTION_PROFILE`) unless the caller
supplies a trusted opaque proxy credential token. The token is never derived from the username or password.

### UNSPECIFIED is not a default

`UNSPECIFIED` means "this caller did not state a policy". It does **not** mean "the provider default".
MC3 has no frozen, measured provider-default mapping, so it refuses to assume one:

```
UNSPECIFIED  !=  EXPLICIT("<any policy, including one literally named default-v1>")
```

Each applicable dimension is a tagged field, so there is **no normalization path** from UNSPECIFIED to a
default. Diagnostics emit identity names and truncated opaque digests only.

---

## 4. Process-local scope (deliberate, not an omission)

MC3 does **not** implement: cross-process lease · SQLite flight ownership · file-lock leader election ·
Redis · named mutex · distributed semaphore · heartbeat · persistent in-flight record.

**Why:** MC2 already proves multiple processes stay **storage-safe** — duplicate upstream computation may
cause `KEY_CONFLICT` but **cannot corrupt the cache**. Cross-process duplicate-call suppression is a future
optimization requiring a separate ownership / UNKNOWN-outcome design. MC3 does not smuggle it in.

> MC3 must **NOT** be described as globally deduplicating requests. Two independent processes may each call
> the provider for the same key.

**Flight state is not durable truth.** Deleting or losing every flight may cause duplicate provider work and
must not alter MC2 store truth, Runtime truth, Core truth, Evidence, or authority. Process death losing all
flights requires no recovery.

---

## 5. Coordinator-owned producer (load-bearing)

The **first caller does NOT execute the producer** on its own stack frame. It registers as a waiter like
every other caller, and a **coordinator-owned worker** executes the producer.

```
caller registers as waiter → coordinator creates Flight → coordinator-owned worker runs producer
                          → ALL callers, including the first, are waiters on that Flight
```

**Why:** if the first caller cancelled or exited, a caller-owned producer would disappear while other
waiters still needed it. There is **no "leader"** here in any authority sense — only a coordinator that owns
the work and waiters that observe it. Cancellation of the first caller must not kill shared work.

---

## 6. Flight lifecycle

```
CREATED → RUNNING → SUCCEEDED | FAILED → RETIRED
```

A closed, non-exploding model. Invariants:

- one Flight **generation** → **at most one** producer invocation
- a **terminal** Flight → the producer never runs again
- a **retired** Flight → removed from the active registry
- a **new later request** → creates a **new generation**
- a **terminal-but-not-yet-retired** Flight → may still deliver its already-computed outcome
- a **RUNNING** Flight is **never** retired merely because its waiter count was temporarily zero

**Generation / ABA safety.** Waiter handles bind **FlightKey + generation identity**, so a delayed
cancellation or unregister belonging to flight #1 can never decrement or cancel flight #2 for the same key.

**Retirement is deterministic lifecycle state, not a sleep and not a TTL** — a flight retires when its
terminal outcome is fixed **and** no waiter needs delivery **and** no caller can still hold a registration
that may modify its lifecycle. No time-based grace period. Both the caller path and the producer path retire,
so a flight whose last waiter detached is still cleaned up.

---

## 7. Waiter identity and result ownership

A waiter is **process-local coordination only**. It may carry `waiter_id`, `flight_generation`,
cancellation state, delivery state. It must **not** contain or mint run-id semantics, task authority, tool
invocation ids, receipts, EvidenceRecords, or Core decisions. **A waiter is not a Runtime fact.**

Single-flight shares the **provider computation result** — it does **not** share run-local projection
identity. The producer outcome is stored internally as one shared computation result; every waiter receives
a **caller-local projection** (the default projection deep-copies). One caller mutating its returned value
cannot affect another's.

---

## 8. Cancellation, timeouts, and the BaseException boundary

| Event | Owner | Blast radius | Typed result |
|---|---|---|---|
| Waiter cancellation | one caller | that caller only | `WAITER_CANCELLED` |
| Waiter timeout | one caller's patience | that caller only | `WAITER_TIMEOUT` |
| Producer timeout/failure | the shared computation | every attached waiter | `PRODUCER_FAILED` (shared) |

`WAITER_TIMEOUT` ≠ `PRODUCER_TIMEOUT`. A waiter's local patience must not change the producer's lifetime,
another waiter's wait, or the FlightKey.

**All waiters gone → UNOBSERVED → default KEEP PRODUCER RUNNING.** MC3 has no real provider transport
integration and must not infer that cancelling a local wait safely cancels upstream work. No automatic
thread kill, no async exception injection. An **optional** producer-side cooperative cancellation token may
be *requested* when the producer declares support and all waiters are gone — but MC3 never claims the
provider definitely cancelled.

**A new waiter arriving after all others cancelled may join the still-RUNNING flight.** Producer count
stays 1.

### Process-control exception boundary (AE)

`KeyboardInterrupt` / `SystemExit` / `GeneratorExit` are not provider failures, and MC3 refuses the
forbidden shape `except BaseException: return failure`. But they must not be an *unobserved exit path*
either.

**Chosen boundary:** release waiters with a typed `PRODUCER_FAILED` naming the process-control class, let
normal cleanup retire the flight, then **re-raise unchanged** so process-control semantics are preserved.
The exception terminates **only** the coordinator-owned producer thread; it is never injected into a caller.

> **Defect found and fixed during qualification (D-1).** Before this boundary existed, a producer raising a
> `BaseException` killed the worker and left the flight **stranded in RUNNING with its registry entry
> leaking forever**; attached waiters hung until their own local timeout. Measured `registry=1 active=1
> state=RUNNING` after 1.5 s. Now `registry=0 active=0`, all waiters released, later callers get a fresh
> generation. Pinned by `TestProcessControlExceptionBoundary`. See `outputs/MC3-NEGATIVE-CONTROLS.md`.

**Full matrices:** `outputs/MC3-CANCELLATION-MATRIX.md`, `outputs/MC3-RACE-MATRIX.md`.

---

## 9. Reentrancy

A producer that recursively asks the coordinator for the **same** FlightKey would wait on itself and
deadlock. MC3 detects and refuses with typed `REENTRANT_FLIGHT` rather than silently joining the producer to
its own flight. A **different-key** nested request is allowed.

---

## 10. Lock discipline

The registry lock protects **registry mutation only**. It is **never** held while the producer executes,
while caller projection code runs, or while MC2 SQLite operations run. Waiters block on their own event, not
on the registry lock, so a slow producer in one flight cannot stall a different flight.

Flights for **different** FlightKeys must not serialize globally. Verified with a barrier: K1's producer
holds, and K2's producer reaches RUNNING and completes **before** K1 releases (measured order
`k1_started → k2_started → k1_end`).

---

## 11. TOOL_CALL live-sharing boundary

MC0 forbids **durable** `TOOL_CALL` caching when executable args are not durably reconstructable. That does
not automatically forbid live in-memory sharing — but MC3 must not pretend a lossy durable
`CanonicalModelResponse` can reconstruct a live executable `TOOL_CALL`.

> **`TOOL_CALL_LIVE_SINGLEFLIGHT = UNSUPPORTED_BY_CURRENT_RESULT_SHAPE`**

Live `TOOL_CALL` sharing is **not** implemented and **no missing executable args were invented**. Live
sharing is permitted only where the producer result preserves everything the normal live caller would have
received. Shared results are never routed through the durable-cache entry schema and are never persisted.

---

## 12. MC2 composition — tested, not runtime-wired

```
caller → MC2 lookup
           HIT                → return stored semantic result locally   (NO flight)
           CORRUPT_REFUSAL    → surface LOUDLY; never a producer fallback
           STALE_BYPASS       → policy bypass; a new flight may proceed (invalidation stays sticky)
           INCOMPATIBLE_EPOCH → surface explicitly; never share the old entry
           MISS               → join/create MC3 flight
                  producer → synthetic computation → MC2 capture (optional) → publish LIVE result
       STOP
```

- **N21** — a HIT creates **no flight, no waiter, no producer**.
- **N22** — on an empty store, **100 concurrent callers** → producer count **1**, **one** mapping, **one**
  CAS entry, 100 caller-local projections; a 101st caller gets an MC2 **HIT** with the producer count still
  1. The first end-to-end local proof that **exact identity + durable cache + single-flight compose without
  Runtime authority**.
- **N23** — `CORRUPT_REFUSAL` is **never** silently reinterpreted as MISS.
- **N25** — a `NON_CACHEABLE` live result is shared by one producer while **MC2 rows do not grow**; after
  retirement a new request runs a new producer.
- **N26** — if the store fails **after** a successful producer, waiters still receive the **live result**
  plus an internal cache-write status; a successful model result is never reclassified as a provider failure,
  and corruption is never hidden as a HIT.

**Full detail:** `outputs/MC3-MC2-COMPOSITION.md`.

---

## 13. Structural fences

MC3 production modules **must not**: import `zonghe_runtime` · import Core/veritas authority code · make
HTTP/network provider calls · open credentials · implement cross-process lease · write Runtime state · write
Core state · mint EvidenceRecord · decide DONE.

MC3 **may** import/use: MC1 identity · MC2 local store · threading/concurrent primitives.

Violations are planted and required RED (`tests/structural/test_mc3_structural.py`), including a check that
the fence is itself **discriminating** and a check that it **ignores prose** (no false positives).

**Provider calls: 0. No network calls. No Runtime/Core imports.**

---

## 14. Coordination metadata is not authority

Internal result fields (`flight_generation`, `waiter_role`, `producer_invoked`, `shared_result`) exist for
tests and debugging. MC3 does **not** implement `cost_saved`, `hit_rate`, `token_saved`, or billing
attribution — those are **MC4**. No coordination metadata may enter authority.

**Privacy:** the registry never exposes prompt text, raw request messages, API keys, credential secrets,
response bodies, or raw workspace paths in ordinary diagnostic representations. It uses digests, non-secret
profile ids, and generation ids. A result payload may contain the provider response **in memory**, but
reprs/diagnostics never dump it by default.

---

## 15. Failure vocabulary

Small and typed, and deliberately **separate from MC2 storage vocabulary** — a coordination event is not a
storage event:

`WAITER_CANCELLED` · `WAITER_TIMEOUT` · `PRODUCER_FAILED` · `REENTRANT_FLIGHT` · `FLIGHT_CLOSED` ·
`INVALID_EXECUTION_PROFILE`

MC2 corruption errors are never reused for coordination events.

---

## 16. Verification

| Evidence | Location |
|---|---|
| Frozen upstream manifest (drift = 0) | `outputs/MC3-FROZEN-INPUT-MANIFEST.json` |
| FlightKey contract | `outputs/MC3-FLIGHT-KEY-CONTRACT.md` |
| Cancellation matrix | `outputs/MC3-CANCELLATION-MATRIX.md` |
| Race matrix | `outputs/MC3-RACE-MATRIX.md` |
| MC2 composition | `outputs/MC3-MC2-COMPOSITION.md` |
| Negative controls (N1–N30) | `outputs/MC3-NEGATIVE-CONTROLS.md` |
| Mutation testing | `outputs/MC3-MUTATION-TESTING.json` |
| Performance characterization | `outputs/MC3-PERFORMANCE-CHARACTERIZATION.md` |
| Gate verdict | `outputs/MC3-GATE-VERDICT.json` |

**Production:** `src/zonghe_model_cache/flight.py`, `flight_identity.py`, `flight_errors.py`
**Tests:** `tests/test_mc3_flight.py`, `test_mc3_races.py`, `test_mc3_negative_controls.py`,
`test_mc3_mc2_composition.py`, `tests/structural/test_mc3_structural.py`

### Stop conditions honored

MC3 stopped rather than proceeding if: a safe FlightKey needed secret material · provider semantics required
incompatible transport sharing · producer lifetime could not be separated from the first caller · waiter
cancellation could not be isolated · same-key reentrancy could not be refused · single-flight required
Runtime modification or a cross-process lease · MC2 corruption semantics needed weakening · TOOL_CALL live
sharing would require inventing missing executable args · upstream frozen artifacts changed.

**None of these were hit.** One implementation defect (D-1) was found and fixed within MC3 scope; no upstream
artifact was modified, and no upstream defect required repair.

---

## 17. MC4 is not started

MC4 is **TELEMETRY / ACCOUNTING** and requires owner review. No Runtime wiring until a later phase
explicitly authorizes it.
