# MC0 — MODEL CACHE CONTRACT (FROZEN v1 — R1-repaired)

Status: **FROZEN** at MC0-F-R1 · Contract epoch: **1** (`zonghe-model-cache/epoch-1`)
Evidence base: MC0-R census artifacts at Runtime HEAD `9b69e8d312e1dc48a971b031f011ceabfe5edc21`
(owner-accepted `MC0_R = READY_FOR_CONTRACT_FREEZE`).
History: candidate 1 was **REJECTED_BY_OWNER_REVIEW** (machine-contract defects R1-A…R1-H); see
`outputs/MC0-F-HISTORY.md` — the original verdict is preserved verbatim as historical evidence.
Scope: **design contract only.** No implementation, no Runtime change, no storage engine, no digest code.

---

## 0. The seven layers (never collapsed)

```
1. LogicalModelRequest        what the model is asked, provider-independently
        ↓ canonicalize
2. CanonicalModelRequest      zonghe-model-request/1  (frozen schema)
        ↓ canonical serialization (zonghe-canonical-json/1) + domain digest
3. RequestIdentity            SHA256("zonghe.model-request/v1" || 0x00 || canonical_request_bytes)
        ↓ + key material
4. Cache lookup  /  provider call          (exactly one of the two happens per model call)
        ↓
5. ProviderResult             raw provider response — NEVER persisted by the cache (D5/§45 discipline)
        ↓ normalize (the Runtime's own decode)
6. CanonicalModelResponse     zonghe-model-response/1  (frozen schema; semantic payload digest + separated accounting/provenance)
        ↓ CURRENT-RUN projection
7. Run-local facts            new event identities, attempt ids, effects, receipts, Observations,
                              EvidenceRecords, authority, Core verdicts — all minted fresh downstream
```

The cache may store **only the model-call layer** (layers 2↔6). Layers 1, 3–4 (transient), and 7 are
outside the store. `CacheStore != Runtime event log != Core store != Observation store != Evidence
ledger` — deleting the entire CacheStore may affect only cost/latency/provider-call count, never
historical fact, authority, evidence, or task state (§AD; future negative control MC-F-AD-1).

## 1. Frozen semantics

| ruling | freeze |
|---|---|
| D1 | `CACHE_SEMANTICS = DETERMINISTIC_MEMOIZATION`. A HIT asserts: *under this exact contract identity, this normalized model request previously produced this normalized model response, and Zonghe may reproduce that historical MODEL RESPONSE.* It does **not** assert provider-now equivalence (provider-implicit defaults are outside the request object — AB §AB). |
| D2 | `SEMANTIC_CACHE = OUT_OF_SCOPE`, permanent. No embeddings, no fuzzy matching, no approximate identity. |
| D3 | `PROVIDER_PROMPT_CACHE = ACCOUNTING / COST / TTFT ONLY`. Not a correctness source, not authority, not completion. |
| D4 | `CROSS_WORKSPACE_CACHE = OFF`; `CACHE_NAMESPACE = WORKSPACE_SCOPED` (namespace id in key material — §5). |
| D5 | `ACTION_OR_TOOL_RESPONSE_WITH_REQUIRED_UNPERSISTED_ARGS = NON_CACHEABLE` → `TOOL_CALL_DURABLE_CACHE_V1 = DISABLED_WHEN_EXECUTABLE_ARGUMENTS_ARE_NOT_RECONSTRUCTABLE` (§7). Single-flight of a live in-memory result is not prohibited — but is not designed here either. |
| D6 | `stream` is KEY_RELEVANT in V1 — conservative exact-request-shape preservation, not a claim that stream changes model semantics. A future contract epoch may establish stream equivalence with stronger evidence. |
| D7 | provider identity and model identity are KEY_RELEVANT — exact strings, no cross-provider or cross-model reuse. |
| D8 | No deployment/alias epoch is invented. Soundness comes from D1 (historical memoization, not provider-current equivalence) + frozen `entry_created_at` + manual invalidation + contract epoch + exact provider/model strings. Optional age policy may exist later; **age is never validity or authority**. |
| D9 | `CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT` — permanent. The cache ends at the model-call boundary. |

## 2. CanonicalModelRequest — `zonghe-model-request/1`

Schema: `contracts/CANONICAL-MODEL-REQUEST-v1.json` (strict: `additionalProperties: false`, unknown
field → REFUSE → `INCOMPATIBLE_EPOCH`, §AI).

| field | type | required | notes |
|---|---|---|---|
| `cache_contract_epoch` | integer (v1: `1`) | REQUIRED | identity of this contract; see §6 |
| `workspace_namespace` | string (`ws-` + 32 lowercase hex chars = 16 bytes = 128 bits) | REQUIRED | §5; never a raw path, never model-provided; **PATH IDENTITY, not object identity** (R1 §7) |
| `provider_id` | string | REQUIRED | exact Runtime provider id (D7) |
| `model_id` | string | REQUIRED | exact Runtime model string (D7) |
| `messages` | **exactly 2** ordered messages: index 0 `role=system`, index 1 `role=user` (enforced by `prefixItems`, R1-C) | REQUIRED | **order preserved, never sorted** (§H). `content` is the exact model-visible byte string; no Unicode/content normalization (§H). Future conversation/message-shape expansion = epoch bump. |
| `tools` | ordered array of tool declarations | optional | present iff the model-visible request carries tools; Runtime ordering preserved (§I); parameter values recursively **integer-only** (R1-G: the measured Runtime tool declarations contain no numeric values; non-integer numbers are schema-rejected) |
| `tool_choice` | string | optional | required-together with `tools` (mirrors the Runtime invariant tools⟺tool_choice, openai_compatible.py:512-514); independently key-relevant |
| `stream` | boolean | REQUIRED | R1-A repaired (property now defined); V1 key-relevant (D6) |

**MODEL_GUIDANCE authority (single, no double-count):** the canonical request stores the **final
model-visible message bytes**; guidance is already deterministically inside the system message
(`_guided_system_prompt`, openai_compatible.py:191-196). No second guidance field exists. If a
future Runtime represents guidance outside message bytes → `CACHE_EPOCH_BUMP_REQUIRED`.

**Deliberately ABSENT (never invented):** temperature, top_p, seed, stop, max_tokens,
response_format, reasoning request config, parallel-tool config, attachments (§AA: `ATTACHMENTS_
UNSUPPORTED_BY_CACHE_CONTRACT_V1`; introduction → epoch bump), request ids, timestamps, credentials.
The canonical request records **what Zonghe controls/sends** — provider-implicit defaults stay
outside (§AB), which is exactly why D1 does not promise provider-now equivalence.

## 3. Canonical serialization + request digest (§J/§K)

`zonghe-canonical-json/1`: UTF-8; object keys sorted by codepoint; no insignificant whitespace
(separators `,` `:`); array order preserved; booleans `true/false`; v1 numbers are **integers only**
— and R1-G resolves the former prose/schema gap mechanically: tool `parameters` values are
**recursively schema-restricted to integers** (the current measured Runtime tool declarations
contain no numeric values at all, so no float canonicalization is needed; a float in a tool schema
is a planted RED control). Strings: minimal JSON escaping, non-ASCII preserved as UTF-8
characters (prompt text is never re-encoded); duplicate keys impossible (schema-strict parse, then
re-serialize — a document with duplicate keys fails the strict parse). This profile is a strict
subset of JCS/RFC 8785's behavior for the value space v1 actually uses; the profile text above is
the authority, not the citation (§J).

`request_digest = SHA256( "zonghe.model-request/v1" || 0x00 || canonical_request_bytes )`, lowercase
hex. Domain-separated and versioned; immutable once MC0 closes. The digest is **identity/lookup
correlation only** — never authority, permission, or evidence.

Deliberately NOT the digest input: provider wire-body bytes, `json.dumps` defaults, header order,
CPython dict behavior (U-4 closed by this profile), CacheStore index state.

## 4. CacheKeyMaterial — `zonghe-model-cache-key/1`

`contracts/CACHE-KEY-MATERIAL-v1.json`. Lookup key = `{cache_contract_epoch, workspace_namespace,
provider_id, model_id, request_digest}`.

**Normative-data declaration (R1 §11):** the `x-zonghe-key-disposition-table` inside that file **is
the normative frozen data** of the key contract (the object schema above it validates future key
instances; the table binds the contract). Likewise `contracts/PROVIDER-DISPOSITION-v1.json` and
`contracts/CACHEABILITY-MATRIX-v1.json` are **normative frozen instances**, each mechanically bound
by a paired strict validator (`PROVIDER-DISPOSITION-v1.schema.json`,
`CACHEABILITY-MATRIX-v1.schema.json`) rather than by descriptive extension lists alone.

Full disposition table for **every** MC0-R field:

| field | disposition |
|---|---|
| cache_contract_epoch | REQUIRED (in key) |
| workspace_namespace | REQUIRED (in key) |
| provider_id | REQUIRED (in key, exact) |
| model_id | REQUIRED (in key, exact) |
| messages (ordered, exact bytes) | REQUIRED (in key, via request_digest) |
| tools (ordered, when present) | REQUIRED (in key, via request_digest) — dormant today does not exempt them (AK: activation without identity change is contract-forbidden) |
| tool_choice (when present) | REQUIRED (in key, via request_digest) |
| stream | REQUIRED in V1 (D6) |
| MODEL_GUIDANCE | REQUIRED exactly once — through final system-message bytes; no separate field |
| connect/read timeouts | EXCLUDED (MC0R-N2: bodies byte-identical across timeout values) |
| proxy | EXCLUDED (routing only) |
| credentials / credential source | EXCLUDED (header only; secret-free) |
| retry count / backoff / Retry-After | EXCLUDED (MC0R-N5: retry is byte-stable) |
| attempt index / local request id | EXCLUDED (run-local) |
| provider request id | EXCLUDED from key; PROVENANCE on the response (`origin_provider_request_id`, §U) |
| usage (all accounting) | EXCLUDED FROM REQUEST KEY; stored separately as accounting (§V/§W) |
| diagnostics (status, last_path, body hashes, failure counts) | EXCLUDED |
| User-Agent / headers | EXCLUDED (transport-only; MC0R §M) |
| attachments | ABSENT — unsupported in v1 (§AA) |

## 5. Workspace namespace (§O / D4 / R1-E / **R2**)

`CACHE_NAMESPACE = WORKSPACE_SCOPED`. Namespace id = `ws-` + **the first 32 lowercase hex characters
(= 16 bytes = 128 bits)** of SHA256 over `canonical_workspace_identity_bytes`.

**R2 (current, FROZEN):** `WORKSPACE_NAMESPACE_IDENTITY = LEXICAL_ABSOLUTE_PATH_IDENTITY`. The
identity input is the operator-selected path, made absolute **lexically**, with `.`/`..` collapsed
**without resolving symlink/junction/reparse targets**, drive-letter prefix uppercased, separators
normalized to `/`, trailing separators stripped, and **no Unicode normalization of any kind**
(no NFC/NFD/NFKC/NFKD); then strict UTF-8 and SHA-256. Full algorithm, the measured primitive table,
and the frozen equivalence/distinction lists: `contracts/WORKSPACE-NAMESPACE-v1.md`.

The R1 algorithm — which used `Path.resolve()` and applied UTF-8 **NFC** — was
**REJECTED_BY_OWNER_REVIEW** for `WORKSPACE_NAMESPACE_COLLISION_ACROSS_DISTINCT_LOGICAL_ROOTS`:
it mapped distinct logical workspace paths onto one namespace, contradicting
`CROSS_WORKSPACE_CACHE = OFF`. The R1 text is preserved verbatim in `outputs/MC0-F-R2-HISTORY.md`.
Epoch remains **1** because no durable entry and no deployed lookup ever existed (see the R2 epoch
decision in the namespace contract).

Consequences, frozen and explicit: **NFC vs NFD directory names, non-drive path-component case,
symlink logical path vs target, and two links to one target each yield a DIFFERENT namespace.** The
safety preference is frozen as *false MISS is acceptable; cross-workspace false HIT is not*. Case
folding is applied to the drive letter **only**.

The namespace is still **not** object identity and **not** resolved-target identity. It is the
logical path the operator selected, lexically absolutized. It is never a model-provided string, never
raw prompt text; the digest form keeps usernames/home paths out of externally visible telemetry. The
namespace id is part of the key material (not just store partitioning), which makes accidental
cross-project reuse structurally impossible; physical store partitioning per namespace is permitted
to MC2 in addition. Cross-workspace sharing default: OFF (any future opt-in is a new owner decision +
contract review).

## 6. CacheContractEpoch (§L/§M)

`cache_contract_epoch` is an integer, v1 = 1, identity `zonghe-model-cache/epoch-1`. It **changes**
when any of: canonical request schema; canonical response schema; MODEL_GUIDANCE integration
semantics; tool serialization semantics; message construction semantics; response decode semantics;
stream-equivalence ruling; a disposition change that alters stored/replayed responses; attachment
identity support introduced. It does **NOT** change for: timeout-only, proxy-only, diagnostic-text,
or credential-location changes (unless they alter the model-visible request).

Runtime HEAD is **not** the cache epoch (§M): a Runtime change is classified
`CACHE_COMPATIBLE` or `CACHE_EPOCH_BUMP_REQUIRED` against §L's boundary list; implementation
enforcement is MC1+ work. Mixed-head freezing is forbidden.

## 7. CanonicalModelResponse and DurableCacheEntry — two contracts (R1-B)

`contracts/CANONICAL-MODEL-RESPONSE-v1.json` represents the **normalized model response itself** —
all three terminal kinds with discriminated, garbage-proof shapes:

- `PROPOSE_FINISH`: required `kind, rationale`; `action`/`resource`/`args_digest` forbidden;
- `REQUEST_INPUT`: required `kind, rationale`; `action`/`resource`/`args_digest` forbidden;
- `TOOL_CALL`: required `kind, rationale, action, resource, args_digest`.

`contracts/DURABLE-CACHE-ENTRY-v1.json` is the **stored** contract and may represent only classes
the frozen matrix marks CACHEABLE — enforced mechanically: its `semantic.kind` enum is
`PROPOSE_FINISH|REQUEST_INPUT` only, so a TOOL_CALL durable entry is a schema RED, not a prose
promise. The entry always carries `origin_provider_usage` with all five slots (R1-D: a provider
that reported nothing is stored as five `"unknown"` values — omitting the object is a second
representation and is schema-forgotten-forbidden). Response digest covers the semantic payload
only. Usage, provider provenance and cache provenance are separated layers (P).

## 8. Cacheability matrix — FROZEN (§Q/§R)

Final dispositions (from the MC0-R candidate matrix):

| response class | V1 disposition |
|---|---|
| completed text response (PROPOSE_FINISH / REQUEST_INPUT rationale), non-stream or streamed-to-terminal | **CACHEABLE** |
| TOOL_CALL response (executable arguments not durably reconstructable) | **NON_CACHEABLE** (D5; §S extension boundary) |
| transport error / timeout / cancelled / unknown terminal state | **NON_CACHEABLE** |
| partial stream | **NON_CACHEABLE** (no object exists — terminality gate, MC0R-N7) |
| malformed provider response | **NON_CACHEABLE** |
| connection probe / health check / authentication test | **NON_CACHEABLE** — and structurally unreachable: the capture boundary sits on the task-inference `propose()` path only; `probe_connection()` never reaches the cache |
| provider refusal / safety refusal, **where identifiable as such** | **NON_CACHEABLE** in V1 (R1-F) |

**R1-F refusal boundary (frozen owner ruling):** `IDENTIFIABLE_PROVIDER_REFUSAL =
NON_CACHEABLE`; `UNIDENTIFIABLE_HTTP_200_TEXT = CLASSIFIED_BY_CURRENT_NORMALIZED_RUNTIME_SHAPE` —
if HTTP-200 text decodes as an ordinary completed normalized response and no explicit refusal fact
exists in the Runtime, it follows the completed-text disposition. **This does NOT assert the
provider intended no refusal**, and no claim is made that all provider refusals are currently
detected (the Runtime decode computes no refusal field). If a future Runtime adds explicit refusal
semantics: `CACHE_EPOCH_BUMP_REQUIRED`. This boundary is flagged for owner awareness in the gate
verdict.

## 9. Streaming normalization (§Y)

Raw SSE chunk timing/boundaries are NOT SEMANTIC. The cache stores a **terminal normalized
response**, never a transport stream. `stream` remains in V1 key material (D6). Cache replay may
later synthesize UI-local presentation events — presentation behavior, not historical provider
timing. Full text: `contracts/STREAMING-NORMALIZATION-v1.md`.

## 10. Usage normalization (§V/§W/§X)

Frozen slots: `provider_uncached_input_tokens`, `provider_cache_read_tokens`,
`provider_cache_write_tokens`, `provider_output_tokens`, `provider_reasoning_tokens` — each
`integer | "unknown"`; UNKNOWNNESS IS PRESERVED, zeros are never manufactured. Current Runtime gaps
(cache-write dropped, uncached-input dropped, streamed usage provider-dependent) are recorded as
`unknown`, never invented. `origin_provider_usage` (attached to the stored origin) is distinct from
`current_execution_provider_usage` (a local HIT performs **zero** provider calls). Provider
prompt-cache reads/writes are accounting only (D3, §X). Full text: `contracts/USAGE-NORMALIZATION-v1.md`.

## 11. Replay projection (§T)

On HIT: load + integrity-check the canonical response → create a NEW current-run model-response
projection → generate current-run event identities → continue normal Runtime control flow → any
executable action intent gets NEW action/invocation identity → current authority is consulted →
current effect runs → current observation/evidence is generated → **Core alone decides DONE**. No
historical downstream identity may be copied. Full text: `contracts/REPLAY-PROJECTION-v1.md`.

## 12. Lookup outcomes + exact HIT (§AF/§AG)

`MISS | HIT | STALE_BYPASS | CORRUPT_REFUSAL | INCOMPATIBLE_EPOCH | NON_CACHEABLE`. Corruption is
never collapsed into ordinary MISS. A HIT requires: same namespace ∧ same epoch ∧ same provider_id ∧
same model_id ∧ same request_digest ∧ response digest re-verifies from the stored payload ∧
disposition permits replay ∧ entry not policy-stale. No fuzzy fallback exists anywhere.

## 13. Fail-closed error/partial policy (§Z)

`NO TERMINAL NORMALIZED RESPONSE → NO DURABLE CACHE ENTRY`. A crash between provider completion and
durable commit yields MISS next time — never a partially trusted hit. Atomicity is MC2
implementation work; the contract **requires** it.

## 14. Sensitive content boundary (§AE)

Canonical request/response may contain source code, workspace content, user text, provider output.
The CacheStore is **private local state**: no cache content in telemetry; no request/response bodies
in ordinary diagnostic logs; workspace-scoped access; no cross-workspace sharing by default; no
secret-shaped metadata indexing. Encryption is not designed here (the Runtime's existing storage
policy does not require it; redaction discipline is the existing boundary).

## 15. No authority through telemetry (§AM)

`provider_cache_read_tokens`, `local_cache_hit`, `cache_age`, `cost_saved` — descriptive only,
forever. None may grant authority, decide DONE, upgrade Evidence, or skip verification. This is a
permanent frozen invariant with a named future falsifier (MC-F-AM-1).

## 16. Strict decode / conditional fields (§AI/§AK)

Unknown field in either canonical schema → REFUSE (`INCOMPATIBLE_EPOCH` at lookup,
`CORRUPT_REFUSAL` at store). If Runtime ever begins sending a new model-visible field (sampling,
attachment, reasoning, response schema, new tool field), the integration must refuse the old
contract or bump the epoch — never silently ignore. If `tools`/`tool_choice` become present, they
immediately participate in identity (no code change may activate tools while cache identity ignores
them).

## 17. Principle (§AW)

The Model Cache exists to eliminate redundant **model computation** — not current-world observation,
current-run effects, current evidence, current verification, or Core authority. **Model computation
may be memoized. Reality may not.**

## 18. Falsification model (§AQ) — summary table

Full table with normal/planted-violation/RED per invariant: `outputs/MC0-F-ADVERSARIAL-REVIEW.md`
§3. These become MC1–MC5 test obligations.

## 19. Unknown-register dispositions (§AR)

U-1 FREEZE_AROUND (accounting best-effort) · U-2 FREEZE_AROUND (no provider-output-equality claim) ·
U-3 V1 tool/action durable caching disabled unless reconstructable (§7/S boundary) · U-4 solved by
`zonghe-canonical-json/1` · U-5 contract scoped to Runtime-controlled identity, residual recorded ·
U-6 accounting UNKNOWN permitted · U-7 conditional request identity + epoch rule (§16) · U-8 carried
unrelated qualification residual. No unresolved item disappeared; each also appears in the gate
verdict.

## 20. R1 repair record (MC0-F-R1)

Candidate 1 was **REJECTED_BY_OWNER_REVIEW**; its verdict is preserved as historical evidence
(`outputs/MC0-F-HISTORY.md`). R1 repaired the machine contracts without reopening the architecture
(§13): deterministic memoization, semantic-cache exclusion, provider prompt-cache separation,
provider/model key identity, workspace scoping, stream key relevance, transport-field exclusion,
guidance-via-system-bytes, semantic-only response digest, usage isolation, run-local identity
regeneration, current authority/effect/observation/evidence, Core-only DONE, and
Runtime-HEAD≠cache-epoch are all retained unchanged.

Repairs: **R1-A** `stream` property defined (was REQUIRED-but-undefined); **R1-B**
CanonicalModelResponse (all three discriminated terminal kinds) split from DurableCacheEntry
(CACHEABLE classes only; TOOL_CALL schema-unrepresentable); **R1-C** message cardinality/order
mechanically frozen (exactly 2: system, user); **R1-D** `origin_provider_usage` REQUIRED with all
five slots (single representation of unknownness); **R1-E** namespace = 128 bits = 32 lowercase hex
chars everywhere; **R1-F** refusal boundary frozen as an explicit ruling; **R1-G** tool parameter
values recursively integer-only (non-integer numbers schema-rejected); **R1-H** key epoch `const 1`.

**Normative-data declaration (§11):** in `CACHE-KEY-MATERIAL-v1.json`, the
`x-zonghe-key-disposition-table` **is the normative frozen data** of that contract (declared in the
file via `x-zonghe-normative` and here). `PROVIDER-DISPOSITION-v1.json` and
`CACHEABILITY-MATRIX-v1.json` are **normative frozen instances**, each paired with a strict
validator (`*.schema.json`) that mechanically binds the frozen members — the four provider slots by
const id (duplicates/additions RED), the thirteen matrix rows by class enum and bound dispositions.

**Validation (§14/§15):** `outputs/mc0f-contract-validation/` — a real Draft 2020-12 harness
(`jsonschema` 4.26.0) validating concrete GREEN and RED instances of every repaired rule, plus the
canonical-serialization round-trip (byte-identical, digest-identical). Results:
`mc0f_r1_validation_results.json`.
