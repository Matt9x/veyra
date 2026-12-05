# MC1 — EXACT REQUEST IDENTITY (candidate 1 — REJECTED)

> ## ⛔ MC1 candidate 1 = REJECTED_BY_OWNER_REVIEW
>
> **Reason: `WORKSPACE_NAMESPACE_COLLISION_ACROSS_DISTINCT_LOGICAL_ROOTS`**
>
> This document is **preserved as historical evidence**. Its body is not rewritten. It claimed
> `MC1 = READY_FOR_MC2`, and that claim was **rejected**.
>
> Two defects were found in it:
>
> 1. The namespace algorithm applied Unicode **NFC**, so the distinct directories `caf\u00e9` and
>    `cafe\u0301` collapsed to one namespace.
> 2. It used `Path.resolve()`, so a logical path and its link target collapsed.
>
> Both contradict `CROSS_WORKSPACE_CACHE = OFF`. **§19.5 of this document also asserted that NFC
> merging "can only make the cache scope more isolating" — that reasoning is REJECTED and was
> wrong.** Merging two workspace namespaces is *less* isolation, not more.
>
> The repair is `MC1-R1`: see `docs/MC1-R1-WORKSPACE-NAMESPACE-REPAIR.md` and
> `outputs/MC1-R1-GATE-VERDICT.json`. The rejected R1 contract text is preserved verbatim in
> `outputs/MC0-F-R2-HISTORY.md`.

Status: **SUPERSEDED** — see banner above.

---
# MC1 — EXACT REQUEST IDENTITY (candidate 1 record)

Status: **SUPERSEDED by MC1-R1** at Model Cache HEAD `ffd7f1159aeb70dd95fecf24b85360c357401960`
(uncommitted working tree, per this repository's Git-write rule).
Qualified against Runtime HEAD `9b69e8d312e1dc48a971b031f011ceabfe5edc21`.
Contract epoch: **1** (`zonghe-model-cache/epoch-1`).

MC1 implements **exact request identity only**. It turns the frozen MC0 contract into executable,
deterministic local identity machinery. It does not store responses, does not look anything up,
and does not touch the Runtime.

---

## 1. Scope: what MC1 owns, and what it refuses to own

```
request body  ->  CanonicalModelRequest  ->  RequestIdentity / CacheKeyMaterial  ->  STOP
```

**Owned by MC1:** strict validation against the frozen `zonghe-model-request/1` schema; workspace
namespace derivation; `zonghe-canonical-json/1` serialization; `request_digest` calculation;
`CacheKeyMaterial` construction; deterministic identity vectors; Runtime-boundary compatibility
checks; adversarial identity tests.

**Deliberately NOT owned, and not stubbed:** response persistence, response capture, response
digest storage, cache lookup against a store, CAS, SQLite, eviction, TTL policy, single-flight,
provider prompt-cache accounting, cache-hit replay into the Runtime, and the telemetry pipeline.
These are MC2+ work behind a separate authorization.

There is **no HIT and no MISS**, because there is no lookup. `CacheStore`, `ResponseStore`, `CAS`,
`put_response`, `get_response`, `lookup_response`, `evict`, `singleflight` and `lease` do not exist
anywhere in the production package — and that absence is enforced mechanically rather than
promised (see §8).

---

## 2. The frozen pieces MC1 implements

| frozen artifact | what MC1 does with it |
|---|---|
| `CANONICAL-MODEL-REQUEST-v1.json` | loaded from disk and used as the **only** request validator |
| `CACHE-KEY-MATERIAL-v1.json` | key field list and digest domain read from the artifact |
| `WORKSPACE-NAMESPACE-v1.md` | namespace algorithm implemented once, verbatim |
| `MC0-CONTRACT-EPOCH-v1.md` | epoch `const 1` enforced; bump conditions recorded as data |
| `docs/MC0-MODEL-CACHE-CONTRACT.md` | the authority for every ruling restated here |

MC1 never restates a schema by hand. `contracts.py` loads the frozen JSON Schema from
`contracts/` and hands it to a real Draft 2020-12 validator. A hand-written field checker would
drift from the frozen artifact the moment either side changed, which is exactly the failure mode
the MC0 contract warns about.

---

## 3. Canonical serialization — `zonghe-canonical-json/1`

Implemented once, in `canonical_json.py`. There is **no second serializer** in this repository.

| frozen rule | implementation |
|---|---|
| UTF-8 output | `canonical_json_bytes` always returns `bytes` |
| object keys sorted by Unicode codepoint | `keys.sort()`; no locale, no casefold |
| no insignificant whitespace | separators emitted as `,` and `:` |
| array order preserved | arrays are walked in order, never sorted |
| booleans / null | `true` / `false` / `null`, never `1` / `0` |
| integers only | floats raise `CanonicalSerializationError` |
| minimal escaping | only `"`, `\`, and C0 controls are escaped |
| non-ASCII preserved | emitted literally, encoded UTF-8, never `\uXXXX`-escaped |
| duplicate keys impossible | strict decode refuses duplicate keys |

Explicitly not used, per the contract: `repr()`, `pickle`, `hash()`, provider wire JSON, dict
insertion order, platform locale.

**Why not simply `json.dumps(sort_keys=True)`?** It would agree for the value space v1 uses today,
and a test asserts that agreement as an independent oracle. But the contract makes the *profile
text* the authority, and CPython's `json` has editable defaults (`ensure_ascii`, float `repr`,
`sort_keys` collision behaviour) that would silently become the contract. The explicit walker keeps
each frozen rule independently testable.

---

## 4. Request digest

```
request_digest = SHA256( "zonghe.model-request/v1" || 0x00 || canonical_request_bytes ).hexdigest()
```

64 lowercase hex characters. No truncation, no HMAC, no secret key, **no Runtime HEAD**, no
provider request id, no usage, no cache store location.

The digest means **request identity / lookup correlation only**. It is never authority, permission,
evidence, receipt, observation, authorization, or a Core verdict.

Two tests pin the recipe independently: one recomputes the digest from a literal byte string with
`hashlib` directly, and one removes the domain prefix or the `0x00` separator and asserts the
digest changes — so domain separation is demonstrated, not assumed.

---

## 5. Cache key material

Exactly five fields, and nothing else:

```json
{ "cache_contract_epoch", "workspace_namespace", "provider_id", "model_id", "request_digest" }
```

No transport field, no credential, no request id, no diagnostic, no usage, no timestamp, no
Runtime commit SHA. The namespace and epoch are read from the **canonical request**, never from a
caller argument: a caller who could pass a namespace different from the one inside the digested
request would mint a key that does not describe the request it claims to.

---

## 6. Workspace namespace — PATH IDENTITY

```
workspace_namespace = "ws-" + sha256(canonical_workspace_identity_bytes).hexdigest()[:32]
```

**32 hex characters = 16 bytes = 128 bits.** Never 16 hex characters.

Frozen algorithm, implemented verbatim: resolve to an absolute path (`Path.resolve()`, following
links); on Windows uppercase the drive-letter prefix; normalize separators to `/`; strip trailing
separators; encode UTF-8 NFC; SHA-256; take the first 16 bytes.

**This is PATH IDENTITY, not object identity.** It identifies the directory path an operator
selected on this host, canonically resolved — nothing stronger. It is not a content digest, not
stable across renames, and not Core filesystem authority. Nothing in MC1 claims otherwise.

Measured on this Windows host (all confirmed equivalent): trailing separator, forward/backward
separator variants, trailing `.`, inner `child/..`, drive-letter case, and relative-vs-absolute
resolution. Measured as **different**: a path escaping the root, a sibling directory, and a copy of
a workspace at another path. A directory symlink could not be created on this host without
developer mode, so that case is an honest skip rather than an unmeasured claim.

The one place NFC *is* applied is the path identity input. Message content is never normalized —
the contract normalizes the path and the prompt bytes differently, on purpose.

---

## 7. The Runtime bridge and its compatibility guard

The pinned Runtime builds the provider body once, in
`src/zonghe_runtime/runtime/openai_compatible.py::_request_body` (measured at HEAD `9b69e8d`), as
a dict over the closed key set declared by `ALLOWED_REQUEST_FIELDS`:

`{model, messages, tools, tool_choice, stream}` — exactly the five frozen model-visible fields.

`runtime_bridge.py` consumes that body **as plain data**. It does not import the Runtime, does not
monkey-patch it, and does not modify it; a structural fence asserts that no production module may
import `zonghe_runtime`. The Runtime remains read-only.

Two design points the contract requires:

* **Final model-visible bytes are authoritative.** The bridge takes the messages the Runtime
  compiled. It never re-derives a prompt, and there is no second prompt compiler. Consequently
  `MODEL_GUIDANCE` needs no key field: guidance lands inside the system bytes, so a guidance change
  moves the digest automatically. That is the frozen single-authority mechanism, and MC1 adds
  nothing to it.
* **Two trusted inputs arrive out of band.** The Runtime keeps `provider_id` out of the body on
  purpose, and the workspace namespace is a host fact. Both are passed in explicitly and validated
  at the boundary rather than inferred.

The guard requires the exact frozen vocabulary and **refuses rather than drops**. `temperature`
appearing, a third message, an attachment, a reasoning config, a new tool-related field, or a
missing required field each turn it RED with the reason text `CACHE_EPOCH_REVIEW_REQUIRED`.

`tools` and `tool_choice` are treated as the Runtime actually emits them: conditional,
capability-gated, and present together or not at all. The shipped catalogue has all four providers
`UNMEASURED`, so tools are dormant in production — but the bridge handles both shapes and the
guard checks the pairing.

---

## 8. Structural fences: what MC1 source must not contain

The MC1 authorization forbids a response store, a lookup path, and single-flight. Rather than
trust the author, `tests/structural/test_no_store_or_lookup.py` parses every production module with
`ast` and inspects **executable structure only** — class names, function names, arguments,
attribute names, import modules. Docstrings and comments are excluded by construction, which is
what lets the package document its own boundary without tripping its own guard.

Fences: the ten forbidden abstraction names; seven forbidden imports (including
`zonghe_runtime`); the lookup-outcome vocabulary (`HIT`, `MISS`, `STALE_BYPASS`,
`CORRUPT_REFUSAL`); and a scanner-liveness check.

Each fence carries a **discrimination control**: a planted violation is shown to be detected, and
a docstring naming a forbidden abstraction is shown *not* to trip it. A guard that cannot go red
cannot go green either.

This mattered immediately. The first fence run passed **vacuously** — a wrong path meant zero files
were scanned. The `test_source_files_exist` control caught it, which is precisely why that control
exists.

---

## 9. Validation and failure vocabulary

Seven typed failures, deliberately small: `INVALID_CANONICAL_REQUEST`,
`INCOMPATIBLE_CONTRACT_EPOCH`, `UNSUPPORTED_MODEL_VISIBLE_FIELD`,
`INVALID_WORKSPACE_NAMESPACE_INPUT`, `CANONICAL_SERIALIZATION_ERROR`, `RUNTIME_CONTRACT_DRIFT`, and
the shared `RequestIdentityError` base. A refusal is a value, never a silent fallback. No failure
implies Core authority.

Refusal order is chosen so the most informative reason wins: an uninterpretable epoch first, then a
field the contract names as absent, then the frozen schema. An unknown key and a contract-absent key
share one JSON Schema keyword but are **not** the same event, so they do not share a failure code.

Privacy: refusal messages carry a code and a field path, never the offending value. The validator's
own message can quote the offending content, so MC1 builds its text from the failing keyword and
path instead. A test plants a synthetic secret and asserts it never appears in the exception.

### One fail-open gap found and closed

Under JSON Schema semantics `1.0 == 1`, so `{"type": "integer", "const": 1}` **accepts** a Python
float `1.0` — verified against `jsonschema` 4.26.0 on this host. The frozen schema is correctly
describing a JSON document; the gap appears only for Python values JSON would not have produced.
MC1 therefore enforces "the epoch is the integer 1" explicitly, so the property is true of the
implementation and not merely of the schema.

---

## 10. What is never auto-filled

MC1 never silently injects `temperature`, `top_p`, `seed`, `stop`, `max_tokens`, `response_format`,
reasoning settings, `parallel_tool_calls`, attachments, or provider defaults. They are absent by
contract, and their appearance is an epoch event reported as RED — never a guessed default.

---

## 11. Identity vectors and independent verification

Thirteen frozen vectors in `outputs/MC1-IDENTITY-VECTORS.json`, each recording the canonical
structured request, the canonical bytes (UTF-8 and base64), the canonical-bytes SHA-256, the full
256-bit request digest, the five-field key material, and a seal over the recorded fields. Content is
entirely synthetic.

| relation | meaning |
|---|---|
| V7 == V8 | tool schema **object** insertion order is not identity |
| V9 != V10 | tool **array** order is identity |
| V5 != V6 | NFC and NFD are different bytes |
| V1 != V2 | `stream` is key-relevant in V1 |
| V1 != V11 / V12 / V13 | provider / model / namespace are identity |

`tests/reference/verifier.py` re-checks every vector **without importing the production package**:
its own serializer, its own digest recipe, its own regexes, plus a hard-coded FIPS SHA-256 vector
for `"abc"`. Independence is itself asserted from the parsed AST, and the check carries a
discrimination control proving it would catch a real dependency.

Two verifier controls matter. First, corrupting a vector must FAIL verification. Second — and this
was a genuine weakness found while testing — a naive verifier recomputes the digest from the
recorded text, so editing the text alone moves both together and still agrees. The record therefore
carries a **seal** over the recorded fields, and a control proves a lone text edit is caught.

---

## 12. Determinism

Twelve fresh interpreter processes with different `PYTHONHASHSEED` values produce byte-identical
canonical bytes, an identical digest, and an identical key. A control asserts the seed actually
varied, so the property is not proven by accident on a single seed.

---

## 13. Round-trip

For every vector: structured request → canonical bytes → digest, then strict decode → canonical
bytes, yields byte-identical bytes and a digest-identical digest, stable under five further cycles.
No semantic reformatting anywhere. The strict decoder refuses duplicate keys, invalid UTF-8, and
non-JSON input.

---

## 14. Contract census

`outputs/MC1-SOURCE-CONTRACT-CENSUS.json` mechanically proves: every required request field has
implementation handling (8/8), every frozen key field has handling (5/5), every current Runtime
model-visible field is represented (5/5), and all 20 disposition rows are accounted for.
**Orphan contract fields: 0. Invented implementation fields: 0.**

---

## 15. Performance

Characterization only; no correctness gate depends on it. Median local overhead for a medium
request is roughly 0.2 ms for the full identity, with workspace namespace derivation around
0.4 ms (dominated by filesystem resolution).

One honest finding: the tool-bearing shape is about 100× slower (~7.6 ms validation) because
`jsonschema` re-validates the recursive `toolValue` across eight declarations. That is recorded,
not optimized — the contract calls for characterization, and premature optimization is out of
scope for MC1.

---

## 16. What MC1 deliberately does not claim

* **No SHA-256 collision claim.** MC1 proves correct deterministic construction, a full 256-bit
  digest, domain separation, and no accidental truncation. Collision resistance is an assumed
  primitive, not something measured here.
* **No provider-now equivalence.** A digest correlates requests; what the provider does is
  governed by D1 and stays outside this layer.
* **No authority of any kind.** `CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT !=
  AUTHORIZATION != CORE VERDICT` is permanent, and MC1 has no HIT to begin with.
* **No Runtime modification.** The Runtime tree is byte-identical after MC1, and its HEAD is
  unchanged at the pin.

---

## 17. Files

```
src/zonghe_model_cache/__init__.py             public surface + scope statement
src/zonghe_model_cache/errors.py               seven typed local failures
src/zonghe_model_cache/contracts.py            frozen artifact loading; no restated schema
src/zonghe_model_cache/canonical_json.py       zonghe-canonical-json/1 (single serializer)
src/zonghe_model_cache/workspace_namespace.py  frozen PATH IDENTITY
src/zonghe_model_cache/request_identity.py     validation, digest, key material
src/zonghe_model_cache/runtime_bridge.py       Runtime boundary bridge + compatibility guard
```

Tests: `tests/test_schema_contract.py`, `tests/test_canonical_json.py`,
`tests/test_workspace_namespace.py`, `tests/test_request_identity.py`,
`tests/test_round_trip.py`, `tests/test_reference_verification.py`, `tests/test_determinism.py`,
`tests/test_runtime_compatibility.py`, `tests/test_negative_controls.py`,
`tests/structural/test_no_store_or_lookup.py`, plus `tests/reference/verifier.py`.

---

## 18. Next phase

MC1 stops here. MC2 (durable response CAS) is **NOT authorized** and has not been started.

---

## 19. Adversarial findings and how the suite was proven to discriminate

Three classes of defect were found by attacking the implementation rather than by reading it. All
are closed, and each has a regression test.

### 19.1 Untyped failures escaping the vocabulary

Two reachable inputs escaped as bare Python exceptions instead of the typed identity vocabulary the
MC1 authorization requires:

| input | before | now |
|---|---|---|
| a lone surrogate in model-visible text | `UnicodeEncodeError` | `CANONICAL_SERIALIZATION_ERROR` |
| ~200+ levels of nesting in tool parameters | `RecursionError` | `INVALID_CANONICAL_REQUEST` |

Both are genuinely reachable. A Python `str` may hold an unpaired surrogate while JSON Schema still
sees an ordinary `string`; and the frozen tool value domain is recursive with **no depth bound**, so
a deep document is valid input by the contract even though the validator cannot walk it. Neither
fix adds a limit the contract does not state — they only ensure the failure surfaces in the
vocabulary a caller can act on.

### 19.2 The epoch fail-open (and the schema numeric-equality hole)

Under JSON Schema semantics `1.0 == 1`, so the frozen `{"type": "integer", "const": 1}` accepts a
Python float epoch (verified against `jsonschema` 4.26.0). MC1 now enforces integer-ness explicitly.

### 19.3 A verifier that agreed with itself

The reference verifier recomputed the digest *from the recorded canonical text*, so editing that
text alone moved text and digest together and still verified. The vector record now carries a seal
over its recorded fields, with a control proving a lone text edit is caught.

### 19.4 Mutation testing: proof the suite discriminates

A green suite is not evidence unless it can go red. `tools/mutation_testing.py` plants eight known
defects into an isolated **copy** of the source — the real tree is never modified — and requires the
suite to fail for each:

| planted defect | suite | detected |
|---|---|---|
| namespace uses 16 hex chars instead of 32 | 23 failed | YES |
| serializer stops sorting object keys | 51 failed | YES |
| digest domain prefix and separator dropped | 17 failed | YES |
| key material gains a sixth field | 20 failed | YES |
| `stream` dropped from the canonical request | 2 failed | YES |
| compatibility guard stops rejecting unexpected fields | 15 failed | YES |
| tool array order no longer preserved | 2 failed | YES |
| namespace stops stripping trailing separators | 2 failed | YES |
| **`derive_identity` stops validating its input** (D2) | 22 failed | YES |
| **`request_digest` stops validating its input** | 21 failed | YES |
| **epoch check bypassed** | 10 failed | YES |
| **strict JSON-document guard bypassed** (D1) | 7 failed | YES |

**12 of 12 detected.** The first eight were caught by the suite as originally written. The last four
were **not** — they were found by independent adversarial review, and they are the reason this
section exists (see §19.6). The suite did not detect a `derive_identity` that accepted an epoch-2
request, and it did not detect `validate_request` accepting a non-JSON document.

Two further survivors from the original eight are worth noting: dropping `stream`, and sorting the
tools array, are caught only by golden-vector comparisons, not by any dedicated N-control.

### 19.5 A measured namespace consequence — **CORRECTED, AND THE CONCLUSION WAS WRONG**

> **Correction (R1).** This subsection reported that `caf\u00e9` and `cafe\u0301` share a namespace, and
> argued the direction was safe because "NFC-merging can only make a cache scope more isolating,
> never less". **That conclusion is rejected.** Merging two workspace namespaces is *less* isolation:
> it lets one workspace's cache scope be consulted for another workspace's request, directly
> contradicting `CROSS_WORKSPACE_CACHE = OFF`. The measurement below was accurate; the safety
> reasoning drawn from it was not. The observation is retained because the repair is only legible
> against the defect it fixed.

Two directory names differing only by Unicode composition (`caf\u00e9` vs `cafe\u0301`) are distinct
on disk on this host but receive the **same** namespace, because the frozen algorithm applies NFC to
the canonical path before hashing. This is the contract as written, and the direction is safe:
NFC-merging can only make a cache scope more isolating, never less, so no cross-workspace read can
result. It is documented in a test because an operator could otherwise be surprised by it.

### 19.6 Two defects found by independent adversarial review (missed by 329 tests)

An independent reviewer was asked to falsify the verdict rather than confirm it. It found two real
defects. Both are fixed, and both fixes are pinned by tests that mutation testing confirms can fail.

**D1 — `validate_request` fail-open on non-JSON documents.** The guard meant to reject non-JSON
values probed with `json.dumps`, which **coerces** rather than raises: `{1: "a"}` was accepted by
`validate_request`, and `json.dumps` would have silently rewritten the key to `"1"`. A function
named `validate_request` returning a dict that is not a JSON document is a fail-open even though the
serializer refused it later. The guard is now an explicit recursive walk that does not delegate that
judgement to a coercing library.

**D1b — the frozen schema does not actually reject `1.0`.** JSON Schema compares numbers by
mathematical value, so `1.0` satisfies the `integer` branch of `$defs.toolValue` and the frozen
schema reports **zero errors** (verified against `jsonschema` 4.26.0). MC0's R1-G states that
non-integer numbers are *schema*-rejected; in Python that holds only for non-integral floats. MC1 now
refuses the integral case explicitly, so the ruling holds at this layer with no change to MC0.

**D2 — the suite did not pin validation inside the deriving functions.** Replacing
`validate_request(candidate)` with `dict(candidate)` inside `derive_identity` left the entire suite
green, while `derive_identity` would then accept and key an **epoch-2 request**, unknown fields, a bad
namespace, three messages, swapped roles, and a non-boolean `stream`. That is precisely the R1-H /
`INCOMPATIBLE_EPOCH` guarantee MC2 would inherit. The cause was test shape: every invalid-input test
drove `validate_request` directly, so nothing asserted that the *deriving* entry points enforce the
contract. `tests/test_entry_point_enforcement.py` now parametrizes every invalid case across every
public entry point (`validate_request`, `canonical_request_bytes`, `request_digest`,
`derive_identity`), which is what the D2 mutation now trips.

The review also confirmed what survived: the digest recipe, all 13 vectors, key material, namespace
derivation, the no-store/no-lookup boundary, and the runtime drift guard all withstood independent
reimplementation. Its conclusion — that `READY_FOR_MC2` overstated assurance until these were fixed —
was correct, and this section records that rather than quietly absorbing the repair.

An honest note on how the gap arose: the original mutation set contained eight mutations the suite
already handled, so it *confirmed* the suite rather than stress-testing it. Adding the four mutations
implied by the review immediately reproduced both defects. A mutation set chosen by the same
reasoning as the tests cannot find what that reasoning missed.

### 19.7 What survived

The serializer is injective over the v1 value space (the only intentional byte-equality is the
documented object-key-reorder case). Structural variants, adversarial escaping pairs, dict
subclasses, non-string keys, `NaN`/`Infinity`, nested unknown fields, and unknown fields inside
tool declarations were all refused. Measured Runtime bodies across all four providers and both
tool paths translated correctly. No accidental digest collision was found.

Consistent with §16, none of this constitutes a SHA-256 collision claim.


---
