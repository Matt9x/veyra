# MC0 EXACT-CACHE INVARIANTS

Status: STRUCTURAL (provider-field-independent)
Stage: MC0

These invariants hold regardless of which provider fields the Runtime census
eventually names. They are the acceptance criteria the MC1-MC5 implementations
must satisfy. Each is written so that a control can falsify it.

Field-level binding is deferred to the clean-Runtime-frontier revision.

---

## A. IDENTITY INVARIANTS

**I-A1 — Model-visible equivalence.**
Two Runtime states share a cache key if and only if their canonical
model-visible requests are byte-equivalent after canonicalization.
Runtime-internal state that the model cannot see MUST NOT enter the key.

**I-A2 — Semantic order preservation.**
Message order, content-part order, and tool-call order are semantic. They are
never sorted, deduplicated, or reordered during canonicalization.

**I-A3 — Injectivity over output-affecting material.**
Every field that can change model output must change the key. A field whose
output-affecting status is UNKNOWN must cause BYPASS, never be silently omitted.

**I-A4 — No silent coercion.**
NaN, Infinity, and unknown unserializable values are rejected, not coerced,
truncated, or stringified into a plausible-looking digest.

**I-A5 — Structural-only normalization.**
Canonicalization may normalize STRUCTURE (stable key ordering, stable
separators, explicit null handling, strict field ordering, stable enum
encoding). It must never normalize SEMANTIC TEXT.

Explicitly forbidden normalizations:
    trim prompt whitespace
    normalize line endings
    Unicode normalization that changes code points
    sort message arrays
    sort tool-call arrays
    rewrite system prompts
    rewrite paths
    lowercase content

**I-A6 — Key opacity.**
Keys are cryptographic digests. Key material and key representations must never
reveal prompt text.

---

## B. NAMESPACE INVARIANTS

**I-B1 — Workspace isolation.**
Namespace includes a stable workspace cache identity. Different workspace
produces MISS. Cross-workspace reuse is OFF by default and is NOT implemented
in MC0-MC5.

**I-B2 — Namespace ownability.**
Every entry belongs to exactly one namespace. An entry's namespace is
unambiguous and is verified on read, not inferred.

**I-B3 — No global reuse.**
No code path may serve an entry outside its namespace. There is no "global"
namespace in MC0-MC5.

---

## C. CACHEABILITY INVARIANTS

**I-C1 — Fail toward bypass.**
Unknown, unsupported, or unmeasurable input fails toward BYPASS / MISS. It
never fails toward HIT.

**I-C2 — No partial keys.**
An implementation must never construct a key from a subset of the
output-affecting material and proceed as though the key were complete.

**I-C3 — Explicit bypass reasons.**
BYPASS is always accompanied by a machine-readable reason. Silent bypass is
forbidden because it is indistinguishable from a bug.

**I-C4 — Policy states are explicit.**
Every request resolves to exactly one policy state
(CACHEABLE / NO_STORE / BYPASS / PROCESS_ONLY). There is no default-by-omission
state.

---

## D. RESPONSE INVARIANTS

**I-D1 — Validated storage.**
Only NORMALIZED, VALIDATED provider responses are stored. A raw unvalidated
provider response is never stored and later treated as valid.

**I-D2 — Validation parity.**
A HIT passes the SAME response-contract validation as a fresh response. Not an
equivalent-looking path — the same contract, the same code.

**I-D3 — Round-trip fidelity.**
Text/content, structured output, tool calls (names, arguments, ordering, and
call ids where semantically required), finish reason, provider/model identity,
and usage must round-trip without loss through canonicalization and storage.

**I-D4 — No hidden reasoning.**
Hidden chain-of-thought is never stored. Public reasoning metadata is stored
only if the provider contract exposes it.

**I-D5 — Digest verification on read.**
Every read verifies the stored response digest before decoding. Mismatch means
CORRUPT -> MISS/BYPASS plus a diagnostic. Partially decoded material is never
returned.

---

## E. USAGE INVARIANTS

**I-E1 — Origin labeling.**
Every response carries response_origin = PROVIDER or LOCAL_CACHE.

**I-E2 — No phantom provider calls.**
On a local HIT: current_provider_calls = 0,
current_billable_input_tokens = 0, current_billable_output_tokens = 0.
Historic provider usage is preserved separately as original_provider_usage and
is never presented as current.

**I-E3 — Metric separation.**
LOCAL_EXACT_HIT, LOCAL_SINGLEFLIGHT_COALESCED,
LOCAL_MISS_PROVIDER_PROMPT_HIT, and LOCAL_MISS_PROVIDER_PROMPT_MISS are four
distinct metrics. They are never collapsed into a single "cache hit" counter.

---

## F. DURABILITY INVARIANTS

**I-F1 — Atomic visibility.**
An entry becomes visible as HIT only after the complete validated response is
committed.

**I-F2 — No partial HIT.**
A crash during write leaves no HIT. A partial blob is never served.

**I-F3 — Corruption never fabricates.**
Corruption may produce MISS, BYPASS, quarantine, or delete. It must never
produce a response.

**I-F4 — Ownership recovery.**
In-flight ownership can be recovered after process death. No key is
permanently poisoned.

**I-F5 — Honest unknown window.**
The interval in which a provider may have executed but no response was durably
captured is reported as OUTCOME_UNKNOWN /
PREVIOUS_PROVIDER_OUTCOME_UNKNOWN. Exactly-once external billing is never
claimed.

**I-F6 — No implicit destructive migration.**
Schema versioning exists from day one. Migration is never destructive-by-default
and never runs implicitly without a guard.

---

## G. AVAILABILITY INVARIANTS

**I-G1 — Optimization, never a dependency.**
Every cache failure mode falls through to BYPASS and the normal provider path.
Cache failure must not become Agent failure where a provider call is still
possible.

**I-G2 — Per-key coordination only.**
No global lock serializes unrelated keys. Unrelated keys proceed independently.

**I-G3 — No orphan futures.**
Cancellation and failure paths leave no orphaned coordination state.

---

## H. AUTHORITY INVARIANTS (ABSOLUTE)

**I-H1 — No authority input.**
No cache field is ever an input to Core verification semantics.

**I-H2 — No artifact creation.**
No cache code path creates Observation, EvidenceRecord, Criterion,
AcceptanceEvent, authority revision, or DONE.

**I-H3 — No validation bypass.**
A HIT never bypasses Runtime response validation, tool-call validation,
structured-output validation, normal scheduling, or Core verification.

**I-H4 — Core stays cache-unaware.**
Core is never modified to support caching.

**I-H5 — Coordination state is not authority.**
Cache coordination/lease state (MC3) is cache coordination only. It is not a
Core lease, not Agent authority, not permission, and not verification. Core's
lease semantics are never reused.

---

## I. EXCLUSION INVARIANTS

**I-I1 — Exact only.**
No embedding similarity, fuzzy matching, LLM-assisted lookup, semantic
equivalence, nearest-neighbour reuse, or "similar enough" hits.

**I-I2 — No guessing.**
If exact identity cannot be established: MISS / BYPASS.

---

## J. CONTROL BINDING

Every invariant above must eventually be falsifiable by a named control. The
control sets are frozen in the goal:

    K-N1..K-N10   MC0 negative controls (identity/key)
    SF-N1..SF-N6  MC1 single-flight controls
    EX-N1..EX-N12 MC2 exact persistence controls
    CR-N1..CR-N8  MC3 crash / multi-process controls
    RI-N1..RI-N10 MC4 Runtime integration controls
    Q-N1..Q-N18   MC5 final adversarial controls

A stage is READY only when every control for that stage DISCRIMINATES: the
control must FAIL when its mitigation is removed. A control that passes both
with and without the mitigation is not evidence.

---

## K. INVARIANT-TO-OWNING-STAGE MAP

| Invariant group | Owning stage |
|---|---|
| A identity | MC0 (contract), MC2 (persistence proof) |
| B namespace | MC0 (contract), MC2 (isolation proof) |
| C cacheability | MC0 (policy), MC1 (BYPASS path) |
| D response | MC0 (contract), MC2 (revalidation proof) |
| E usage | MC0 (semantics), MC4 (Runtime labeling) |
| F durability | MC0 (definition), MC2/MC3 (proof) |
| G availability | MC1 (in-process), MC3 (cross-process) |
| H authority | ALL stages, continuously |
| I exclusion | ALL stages, continuously |
