# MC0 THREAT MODEL

Status: STRUCTURAL (provider-field-independent)
Stage: MC0
Binding: This threat model is deliberately written WITHOUT reference to
concrete Runtime provider field names. Field-level binding is deferred to the
clean-Runtime-frontier revision. See docs/MC0-PROVENANCE.md section 7.

---

## 1. WHAT THE CACHE IS

The Zonghe Model Cache answers exactly one question:

    "Have we already performed this EXACT model computation?"

It must never answer:

    "Is the world true?"
    "Is this evidence valid?"
    "May this action happen?"
    "Is this task DONE?"

Those questions live outside the cache permanently.

---

## 2. TRUST BOUNDARY

    Zonghe Runtime  (authority-adjacent, owns validation and scheduling)
          |
          v
    final provider request
          |
          v
    Zonghe Model Cache   <-- UNTRUSTED OPTIMIZATION LAYER
          |
          v  MISS
    Provider Adapter
          |
     +----+----+----+
     v    v    v    v
    provA provB provC

The cache sits BELOW Runtime validation and ABOVE the provider adapter. It is
an optimization layer with no authority. Its output is an input to Runtime
validation, never a substitute for it.

Core is completely cache-unaware and remains so.

---

## 3. ASSET INVENTORY

| Asset | Owner | Cache may read | Cache may write |
|---|---|---|---|
| Final provider request | Runtime | yes | no |
| Provider response (raw) | Provider | yes | no |
| Normalized validated response | Runtime contract | yes | yes (cache entry) |
| Provider credentials | Runtime/owner | **NO** | **NO** |
| Core authority state | Core | **NO** | **NO** |
| Core evidence / criteria / DONE | Core | **NO** | **NO** |
| Workspace namespace identity | Runtime/owner | yes | yes (digest only) |
| Prompt text | user/workspace | yes | **only as digest, never raw** |

---

## 4. ADVERSARY AND FAILURE MODEL

The cache must remain correct under ALL of the following. None of these are
hypothetical; each maps to an executable control.

### T1 — Semantic collision (false HIT)
Two DIFFERENT model computations canonicalize to the same key, so one
computation's response is served for the other.
Impact: **CRITICAL** — incorrect model output presented as a legitimate result.
Mitigation: canonicalization must be injective over output-affecting material;
message and content ORDER is semantic and must never be sorted; unknown
output-affecting fields must cause BYPASS, never a partial key.
Controls: K-N1..K-N7, Q-N1..Q-N5, Q-N17, Q-N18.

### T2 — Semantic divergence (false MISS)
Two IDENTICAL model computations produce different keys, destroying hit rate.
Impact: performance regression only. Explicitly SAFE direction.
Mitigation: none required for correctness. Measured, not "fixed" by loosening
the key.
Controls: K-N9, Q-N7.

### T3 — Cross-tenant leakage (workspace boundary violation)
Workspace A's response served to workspace B.
Impact: **CRITICAL** — privacy breach.
Mitigation: workspace cache identity is part of the namespace; cross-workspace
reuse is OFF by default and NOT implemented in MC0-MC5.
Controls: K-N8, EX-N6, RI-N5, Q-N6, Q-N16.

### T4 — Provider/model substitution
Same prompt to a different provider or model served from the other's cache.
Impact: **CRITICAL** — wrong model's output attributed to the requested model.
Mitigation: provider identity and model identity are part of the key; a stable
model-cache identity is REQUIRED for persistent reuse.
Controls: K-N2, K-N3, EX-N4, EX-N5, RI-N4, Q-N2, Q-N3, Q-N12.

### T5 — Stale weights (model alias drift)
A marketing model name is silently repointed to new weights; cached responses
from the old weights are served.
Impact: **HIGH** — silent correctness rot with no local signal.
Mitigation: persistent reuse REQUIRES a stable model-cache identity (provider
model revision, snapshot id, or owner-controlled model cache epoch). If none
exists, persistent reuse is DISABLED for that provider/model or bounded by an
explicitly documented policy. A marketing name is never assumed immutable.
Controls: documented in MC0-KEY-MATERIAL.md; expiry policy must cite this.

### T6 — Corruption fabrication
A partially written, truncated, or bit-rotted entry is served as a valid
response.
Impact: **CRITICAL** — fabricated model output.
Mitigation: atomic commit (entry visible only after complete validated
response is committed); response digest verification on every read; strict
decode + response-contract validation before returning.
Controls: EX-N7, EX-N11, CR-N2, Q-N10.

### T7 — Cache as authority (boundary violation)
Cache state (presence, age, hit count, provenance) influences Core
verification semantics, or a HIT directly creates authority artifacts.
Impact: **CRITICAL** — breaks the entire authority model.
Mitigation: architectural. No cache field may be an input to Core. No cache
code path may construct Observation / EvidenceRecord / Criterion /
AcceptanceEvent / authority revision / DONE.
Controls: EX-N12, CR-N8, RI-N2, RI-N3, Q-N13.

### T8 — Validation bypass
A HIT skips Runtime response validation, tool-call validation, or
structured-output validation.
Impact: **CRITICAL** — unvalidated data reaches the Runtime consumer.
Mitigation: a HIT must pass the SAME response-contract validation as a fresh
response. Identical code path, not an equivalent-looking one.
Controls: EX-N11, RI-N1, Q-N12.

### T9 — Cached failure
A provider failure, timeout, or malformed response is cached and later served
as a normal success.
Impact: **CRITICAL** — permanent false success.
Mitigation: provider failure is NEVER a cacheable success. Failure is not
memoized indefinitely; after a failed shared call, the next request may retry
per normal Runtime retry policy.
Controls: SF-N3, RI-N6.

### T10 — Privacy leakage via storage
Raw prompts, credentials, environment variables, or unrelated Runtime context
persisted to disk.
Impact: **HIGH** — durable secret exposure.
Mitigation: store request DIGEST, not raw prompt. Never store credentials or
environment. Default diagnostics never include raw cached response bodies.
Controls: RI-N8, Q-N18 (storage policy section).

### T11 — Availability coupling
Cache unavailability (DB missing, corrupt, locked, or unreachable) prevents a
provider call that would otherwise have succeeded. The optimization becomes a
new single point of failure.
Impact: **HIGH** — cache becomes a reliability regression.
Mitigation: every cache failure mode must fall through to BYPASS and the normal
provider path. Cache failure must never become Agent failure where a provider
call is still possible.
Controls: CR-N6, RI-N7, Q-N11.

### T12 — Thundering herd / stampede
N concurrent identical requests cause N provider calls.
Impact: cost and latency multiplication.
Mitigation: L0 in-process single-flight (MC1) and durable cross-process
coordination (MC3).
Controls: SF-N1, SF-N2, CR-N4, Q-N8.

### T13 — Global serialization
The coordination mechanism serializes UNRELATED keys, turning a cache into a
bottleneck.
Impact: **HIGH** — latency regression across the board.
Mitigation: no global lock for all requests; per-key coordination only.
Controls: SF-N2, CR-N5, Q-N8.

### T14 — Orphaned in-flight state / poison key
A crash while holding coordination ownership permanently blocks a key, or an
orphan Future leaks.
Impact: **HIGH** — permanent denial of cache service for a key.
Mitigation: leases with bounded expiry and eventual reclaimability; ownership
recovery after process death; race-free cleanup.
Controls: SF-N4, CR-N1, CR-N3, CR-N7.

### T15 — Usage misattribution
A local HIT is reported as a provider call, or provider prompt-cache tokens are
merged with local exact-cache hits, corrupting cost/accounting signals.
Impact: **MEDIUM** — wrong economics, wrong operational decisions.
Mitigation: response_origin distinguishes PROVIDER vs LOCAL_CACHE. Local HIT
implies current_provider_calls = 0. Provider prompt-cache tokens are a SEPARATE
metric and are never summed into local hit counts.
Controls: EX-N10, RI-N10, Q-N14, Q-N15.

### T16 — Impossible durability claims
The system claims exactly-once provider billing, or claims a crash window does
not exist.
Impact: **HIGH** — false guarantees lead to wrong incident decisions.
Mitigation: the window between "provider received the request" and "response is
durably recorded" is IRRECOVERABLE-BY-DESIGN and must be reported as
OUTCOME_UNKNOWN / PREVIOUS_PROVIDER_OUTCOME_UNKNOWN. Duplicate provider billing
in that window must never be claimed impossible.
Controls: CR2, CR3 documentation; CR-N2.

### T17 — Semantic cache creep
Similarity/embedding/LLM-assisted matching is introduced under the name
"cache hit", silently converting exact caching into approximate recall.
Impact: **CRITICAL** — reverts T1 from "guarded" to "unguarded".
Mitigation: semantic caching is explicitly FORBIDDEN in MC0-MC5. Exact means
canonical model-visible request semantics are identical. If exact identity
cannot be established: MISS / BYPASS.
Controls: Q-N17 and the explicit exclusion in MC0-CACHE-CONTRACT.md.

### T18 — Streaming protocol substitution
A non-streaming cached response is served where a stream was requested, or a
replayed stream fakes token timing.
Impact: **MEDIUM-HIGH** — consumer semantics silently change.
Mitigation: streaming disposition is decided by MEASUREMENT of the real Runtime
streaming contract. If exact replay cannot preserve consumer semantics,
streaming is BYPASS in V1. Token timing is never faked.
Controls: deferred to the clean-frontier census (streaming policy is a
forbidden-to-freeze item).

---

## 5. FAILURE DIRECTION INVARIANT — THE CENTRAL RULE

    UNKNOWN MUST ALWAYS FAIL TOWARD: BYPASS / MISS.
    UNKNOWN MUST NEVER FAIL TOWARD: HIT.

Any code path that cannot establish exact identity with certainty must decline
to serve. Declining is always the correct answer.

Corollary: a false MISS is a performance bug. A false HIT is a correctness AND
privacy bug. These are not symmetric and must never be traded against each
other.

---

## 6. CRASH-SAFETY SEMANTICS — PRECISE STATEMENT

Crash safety DOES mean:

    - a committed cache entry is atomic;
    - a partially written response never becomes a HIT;
    - database corruption never fabricates a response;
    - a durable response survives restart;
    - in-flight ownership can recover after process death.

Crash safety DOES NOT mean (and must never be claimed to mean):

    - exactly-once provider billing if the process dies after the provider
      receives the request but before any response can be durably recorded.

That window is reported as OUTCOME_UNKNOWN. Claiming otherwise would be a
fabrication.

---

## 7. SEMANTIC CACHING — EXPLICIT EXCLUSION

MC0-MC5 implement EXACT caching only. The following are FORBIDDEN:

    - embedding similarity cache
    - fuzzy prompt matching
    - LLM-assisted cache lookup
    - semantic equivalence
    - nearest-neighbour response reuse
    - "similar enough" cache hits

Exact means the canonical model-visible request semantics are identical. If
exact identity cannot be established: MISS / BYPASS. Do not guess.

---

## 8. CORE BOUNDARY — ABSOLUTE

Never modify Core to support caching.
Never make cache state an authority input.
Never let cache presence, age, hit count, or provider response provenance
affect Core verification semantics.
Never let a cache HIT bypass Runtime response validation, tool-call validation,
structured-output validation, normal scheduling, or Core verification.
No cache entry may directly create Observation, EvidenceRecord, Criterion,
AcceptanceEvent, authority revision, or DONE.

CACHE HIT != EVIDENCE != VERIFICATION != PASS != DONE

---

## 9. THREAT-TO-CONTROL COVERAGE MATRIX

| Threat | Severity | Controls | Status |
|---|---|---|---|
| T1 semantic collision | CRITICAL | K-N1..N7, Q-N1..N5, Q-N17, Q-N18 | SPECIFIED, pending field binding |
| T2 semantic divergence | LOW (safe) | K-N9, Q-N7 | SPECIFIED |
| T3 cross-workspace leak | CRITICAL | K-N8, EX-N6, RI-N5, Q-N6, Q-N16 | SPECIFIED |
| T4 provider/model substitution | CRITICAL | K-N2, K-N3, EX-N4, EX-N5, RI-N4, Q-N2, Q-N3 | SPECIFIED |
| T5 stale weights | HIGH | identity policy (KEY-MATERIAL) | SPECIFIED (policy) |
| T6 corruption fabrication | CRITICAL | EX-N7, EX-N11, CR-N2, Q-N10 | SPECIFIED |
| T7 cache as authority | CRITICAL | EX-N12, CR-N8, RI-N2, RI-N3, Q-N13 | SPECIFIED |
| T8 validation bypass | CRITICAL | EX-N11, RI-N1, Q-N12 | SPECIFIED |
| T9 cached failure | CRITICAL | SF-N3, RI-N6 | SPECIFIED |
| T10 privacy leakage | HIGH | storage policy, RI-N8 | SPECIFIED |
| T11 availability coupling | HIGH | CR-N6, RI-N7, Q-N11 | SPECIFIED |
| T12 stampede | MEDIUM | SF-N1, SF-N2, CR-N4, Q-N8 | SPECIFIED |
| T13 global serialization | HIGH | SF-N2, CR-N5 | SPECIFIED |
| T14 orphan/poison | HIGH | SF-N4, CR-N1, CR-N3, CR-N7 | SPECIFIED |
| T15 usage misattribution | MEDIUM | EX-N10, RI-N10, Q-N14, Q-N15 | SPECIFIED |
| T16 impossible durability claim | HIGH | crash contract, CR-N2 | SPECIFIED |
| T17 semantic cache creep | CRITICAL | explicit exclusion | SPECIFIED |
| T18 streaming substitution | MEDIUM-HIGH | DEFERRED to census | DEFERRED |

"SPECIFIED" means the control is defined. It does NOT mean the control is
implemented or passing. Implementation occurs in MC1-MC5; every control must
discriminate (fail when the mitigation is removed) before its stage can be
called READY.

---

## 10. RESIDUAL RISKS ACCEPTED

R1. Marketing model aliases can be repointed by a provider without notice.
    Accepted, mitigated only by requiring a stable identity or disabling
    persistent reuse. Not fully solvable locally.
R2. The provider-call crash window (T16) cannot be closed. Accepted and
    reported, never hidden.
R3. A provider may return nondeterministic output for identical input
    (sampling without a fixed seed). Accepted; such requests are candidates for
    NO_STORE rather than a correctness failure.
R4. Clock skew across processes can make lease expiry early or late. Bounded
    by lease design; accepted with an explicit bounded window.
