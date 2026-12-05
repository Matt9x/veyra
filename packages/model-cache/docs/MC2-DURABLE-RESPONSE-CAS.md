# MC2 — DURABLE RESPONSE CAS

Status: **IMPLEMENTED** · Verdict: **`MC2 = READY_FOR_MC3`**
Model Cache HEAD `ffd7f1159aeb70dd95fecf24b85360c357401960` (uncommitted, per the Git-write rule).
Runtime HEAD `9b69e8d312e1dc48a971b031f011ceabfe5edc21` — **unchanged, tree clean, staged empty**.
Contract epoch **1** · `STORE_FORMAT_VERSION` **1**.

---

## 1. What MC2 answers

> Given one already-validated exact ModelRequest identity and one cacheable terminal
> CanonicalModelResponse, can Zonghe durably store and later recover the exact frozen response without
> corruption, partial trust, overwrite ambiguity, authority leakage, or cross-workspace leakage?

MC2 is a **local storage library**. It stores bytes, verifies them on every read, and refuses
everything else. It is not wired into the Runtime, calls no provider, and owns no request.

```
CanonicalModelRequest  ->  MC1 identity  ->  CacheKeyMaterial
                                                |
                                                v
                                   request_map (key_locator_digest, key_bytes)
                                                |
                                                v
                                   cas_entries (entry_digest -> entry bytes)
```

**Authority invariant, permanent.** A `HIT` means only: *this exact request, under this contract epoch
and this workspace, previously produced this exact stored response, and the bytes still verify.*
`CACHE HIT != DONE != EVIDENCE != OBSERVATION != RECEIPT != AUTHORIZATION != CORE VERDICT`.

---

## 2. Storage architecture and format

One local SQLite database, in a host-provided path. SQLite is **storage implementation only** — not
Runtime state, not Core state, not evidence, not a ledger, not task state. Deleting the whole
database changes no task truth; it means a future MISS and a new empty store.

| table | role |
|---|---|
| `store_meta` | `store_format_version`, `created_at` |
| `cas_entries` | `entry_digest` PK, `entry_bytes` BLOB, `response_digest`, `created_at` — **append-only** |
| `request_map` | `key_locator_digest` PK, `key_bytes`, `entry_digest`, `invalidated`, `invalidated_reason`, `created_at` — **insert-once** |

### `STORE_FORMAT_VERSION` is not `CacheContractEpoch`

`STORE_FORMAT_VERSION` is the **physical** representation revision; `CacheContractEpoch` is the
**semantic** interpretation identity. Reindexing or reshaping tables does not bump the epoch; changing
what a request or response *means* does. A format change requires an explicit migration or a
fail-closed incompatibility — **never a silent migration**. An unknown format is refused, and an
unversioned *populated* store is refused too.

### PRAGMAs — measured, not assumed

| pragma | measured result | why |
|---|---|---|
| `journal_mode=WAL` | `wal` | concurrent readers with one writer |
| `synchronous=FULL` | `2` | durability is **asymmetric**: losing a just-written entry is an acceptable later MISS; returning a partially trusted HIT is not |
| `foreign_keys=ON` | `1` | a mapping may not reference a missing entry |

Every value was read back on this host before being adopted. `SQLite 3.50.4`.

---

## 3. Three digests, three jobs

```
response_digest    = SHA256("zonghe.model-response/v1"  || 0x00 || canonical SEMANTIC payload)
entry_digest       = SHA256("zonghe.cache-entry/v1"     || 0x00 || canonical whole entry)
key_locator_digest = SHA256("zonghe.cache-key-index/v1" || 0x00 || canonical CacheKeyMaterial)
```

All full 256-bit. The separation is load-bearing and asserted **in both directions**: changing usage,
the origin provider request id, or cache provenance moves `entry_digest` but **not** `response_digest`.

`response_digest` is not the CAS identity: a durable entry also carries request identity, workspace,
provider/model, usage, provenance and `created_at`, and two entries may share semantic bytes while
differing in those facts. `key_locator_digest` is an **index only** — it does not replace or redefine
MC1's `request_digest`, and the semantic key remains the frozen five fields.

---

## 4. The capture path, in order

1. derive identity **through MC1** (never accepted from the caller);
2. validate the response against the frozen response schema;
3. enforce cacheability — `PROPOSE_FINISH` / `REQUEST_INPUT` only;
4. recompute `response_digest` and `entry_digest` independently;
5. insert the immutable CAS entry if absent;
6. insert the immutable request mapping, or classify the existing one;
7. **COMMIT** — one transaction for the whole capture.

Caller-supplied digests can only cause a **refusal**; they can never substitute for recomputation.

### Idempotence, conflict, and why conflict is not corruption

| situation | outcome |
|---|---|
| no mapping | `STORED` |
| mapping to the same entry | `IDEMPOTENT_SAME` |
| mapping to a **different** entry | `KEY_CONFLICT` — refused, winner untouched |

Two legitimate provider calls for the same exact request may return two different terminal responses.
So same-key/different-response is a **conflict**, not corruption. The first committed mapping is
immutable and **last-writer-wins is deliberately not implemented**. That is the MX3 boundary: MC3 may
later prevent duplicate upstream work, but MC2 must be safe without it.

---

## 5. Lookup re-verifies everything

A mapping hit triggers nine independent checks: stored key bytes decode and equal the requested key;
the locator matches; epochs agree; invalidation is checked; the referenced entry exists; its bytes hash
to `entry_digest`; it revalidates against the frozen schema; `response_digest` recomputes from the
stored payload; and every identity field agrees with the key.

Only then `HIT`. Any failed step is `CORRUPT_REFUSAL`. **Corruption is never collapsed into `MISS`** —
treating a damaged store as empty would silently discard everything it might still hold.

Lookup takes a `CanonicalModelRequest`, so the store derives the key through MC1 itself. There is no
API through which arbitrary caller-supplied key bytes could mint a `HIT`.

---

## 6. Manual invalidation — sticky, metadata-only

Invalidation writes **only** `request_map` metadata. The immutable CAS entry is never rewritten, the
mapping remains auditable, and the response digest still verifies. Lookup then returns `STALE_BYPASS`,
**not** `MISS`. Invalidation is **sticky** in V1: an ordinary recapture does not resurrect retired
data. There is no TTL and no age policy — invalidation is the only path to staleness.

---

## 7. Evidence

### Crash matrix — real process kills

Each point is exercised by killing a subprocess with `os._exit`, so the transaction is abandoned by
the OS rather than unwound by Python. An in-process exception could still run `finally` and commit, so
it cannot prove atomicity.

| point | result |
|---|---|
| C1 before transaction | nothing published |
| C2 after CAS insert | nothing published |
| C3 after map insert | nothing published |
| C4 before commit | nothing published |
| C5 after commit | **HIT exists** |

Retrying after any point is safe; after C5 it is `IDEMPOTENT_SAME`. No lock survives process death.

### Concurrency — independent processes

| scenario | result |
|---|---|
| 6 writers, same entry | all `STORED`/`IDEMPOTENT_SAME`; exactly **1** CAS payload, **1** mapping |
| 6 writers, different entries | exactly **1** winner, **5** `KEY_CONFLICT`, no overwrite |
| 6 readers racing 4 writers | only clean `MISS` or clean `HIT` — never a half-written HIT |
| after the race | `PRAGMA integrity_check` = `ok`; no lock leaked |

This is **store** concurrency only. SQLite locking serializes storage work; it does not coordinate
upstream calls and does not own a request. No single-flight exists.

### Corruption plants — all detected, none becomes MISS

| plant | outcome |
|---|---|
| C1 entry BLOB byte mutation | `CORRUPT_REFUSAL` |
| C2 wrong `entry_digest` | `CORRUPT_REFUSAL` |
| C3 wrong `response_digest` | `CORRUPT_REFUSAL` |
| C4 mapping references missing entry | `CORRUPT_REFUSAL` |
| C5 key bytes differ from locator | `CORRUPT_REFUSAL` |
| C6 entry identity fields disagree | `CORRUPT_REFUSAL` |
| C7 schema-invalid entry JSON | `CORRUPT_REFUSAL` |
| C8 invalidated mapping | `STALE_BYPASS` |
| C9 unsupported store format | `STORE_FORMAT_INCOMPATIBLE` |
| C10 malformed SQLite file | `STORE_CORRUPTION` |

### Cross-workspace isolation

Stored under namespace A, looked up under B → `MISS`, and no alternate index row exists in the
database. The **NFC/NFD regression fixture from MC1-R1 is carried into the store layer**: two
directories distinct only by Unicode composition are two distinct workspaces, so an entry stored under
one is a `MISS` under the other. If the namespace ever collapsed again, that test would fail.

### `TOOL_CALL` — refused end to end

A **well-formed** `TOOL_CALL` (valid against the response schema) reaches the cacheability gate and is
refused as `CacheabilityRefused`. No CAS payload, no mapping, and the subsequent lookup is `MISS`. The
frozen entry schema makes `TOOL_CALL` structurally unrepresentable as well, so this is enforced twice.

### Independent verifier

`tests/reference/store_verifier.py` opens the SQLite file **read-only**, reads rows with its own SQL,
and recomputes every digest with its own implementation of the domain-concatenation recipes. It
imports **nothing** from `zonghe_model_cache`, and that independence is asserted from the parsed AST
with its own discrimination control. It carries a hard-coded FIPS SHA-256 vector.

Plant/restore control: a clean store verifies GREEN, one mutated entry byte turns it RED, and restoring
returns it to GREEN.

### Mutation testing — 11/11 detected

| mutation | suite | detected |
|---|---|---|
| **M1** lookup skips `response_digest` verification | 4 failed | YES |
| **M2** corruption → `MISS` (missing entry) | 6 failed | YES |
| **M2b** corruption → `MISS` (bad entry digest) | 4 failed | YES |
| **M3** conflicting capture overwrites the winner | 3 failed | YES |
| **M4** manual invalidation ignored | 7 failed | YES |
| **M5** `TOOL_CALL` accepted | 4 failed | YES |
| **M6** key material omits workspace binding | 11 failed | YES |
| **M7** `entry_digest` domain prefix dropped | 7 failed | YES |
| **M8** CAS entry not inserted on fresh capture | 41 failed | YES |
| **M9** store format version not enforced | 5 failed | YES |
| **M10** raw sqlite exception leaks | 4 failed | YES |

M2/M2b originally mutated to code that failed to *parse* — a detection, but a weak one. They were
rewritten as valid-Python outcome swaps so they now prove the assertion fires rather than that Python
rejects the file.

### Full suite

**621 passed, 1 skipped, 0 failed** — 101 of them MC2-specific across 6 files — covering 18 test
families: store format, entry builder, semantic
digest, CAS addressing, request mapping, idempotence, conflict, invalidation, corruption, crash matrix,
multi-process writers, multi-process readers, workspace isolation, `TOOL_CALL` refusal, privacy,
independent verifier, mutation testing, and frozen-input integrity.

---

## 8. Privacy

The database may contain provider output text (it is a response cache), usage metadata and request
digests. It must **not** contain the raw workspace path, credentials, API keys, or prompt/message
bodies. The index tables hold key material only — asserted by a test that stores a synthetic secret in
the request and confirms it appears in no `key_bytes` row. No export, sharing, synchronization,
promotion or backup surface exists, and a test enumerates the public API to prove it.

---

## 9. Performance (characterization only)

| operation | median | p95 |
|---|---|---|
| new store initialization | 21.2 ms | 23.7 ms |
| capture, small | 11.6 ms | 13.6 ms |
| lookup HIT, small | 6.4 ms | 7.4 ms |
| lookup MISS, small | 5.7 ms | 6.5 ms |
| capture, medium | 15.2 ms | 16.9 ms |
| lookup HIT, medium | 7.3 ms | 8.4 ms |
| idempotent same-entry capture | 6.3 ms | 7.1 ms |
| lookup `STALE_BYPASS` | 5.7 ms | 6.6 ms |

The ~6 ms floor is dominated by WAL + `synchronous=FULL` fsync per operation. That is the deliberate
durability tradeoff described in §2, not overhead to optimize away. No threshold gates correctness, and
nothing was optimized before correctness was established.

---

## 10. What MC2 deliberately does not do

No Runtime interception, no provider avoidance, no model-call replacement, no cache-hit replay, no
single-flight or leader/waiter coordination, no provider prompt-cache accounting, no usage/cost
telemetry, no eviction or LRU, no TTL or age policy, no background cleanup, and no UI.

Structural fences enforce this over parsed ASTs: no MC2 module may import `zonghe_runtime`, Core, a
network client, or a coordination primitive. **`threading.Lock` is permitted** — it serializes access
to the store's own SQLite connection, which is storage integrity. What is forbidden is any primitive
that can express *waiting for another caller*: `Condition`, `Semaphore`, `Event`, `Barrier`, leases,
waiters and shared-request registries are all banned by name, and a positive control asserts
transactional locking is present while none of those are.

---

## 11. Honest notes

**The frozen-input manifest was wrong first, and the gate caught it.** It initially froze all of
`src/zonghe_model_cache/`, `tests/` and `tools/`, so three legitimate MC2 integration edits — exporting
the new store symbols from `__init__.py`, adding MC2 fixtures to `conftest.py`, and narrowing the MC1
fence that used to forbid the store — were reported as "upstream drift". The dangerous repair would
have been to widen the exclusion until the check passed. Instead the manifest now freezes the six MC1
**identity modules** and the twelve MC1 test sources, and names the three editable surfaces
explicitly; a test pins that set so it cannot grow unnoticed. "MC2 must not change what MC1 *means*"
is the real invariant, and it is now what is actually asserted.

**The `foreign_keys` PRAGMA nearly misreported.** The store-format artifact read pragmas from a bare
`sqlite3.connect`, which does not inherit the store's settings, and recorded `foreign_keys: 0`. It now
reads through the store's own connection factory, because `synchronous` and `foreign_keys` are
per-connection while `journal_mode` is per-file. The earlier value would have documented Python's
defaults while claiming to document the store.

**A flaky test found a real distinction, and the store was right.** `test_concurrent_writers_same_entry_
_yield_one_mapping` failed roughly 1 run in 4 under full-suite load, while passing 8/8 in isolation.

The cause was not the store. `created_at` is part of the durable entry and therefore moves
`entry_digest`, and the concurrency worker let `capture()` call `_utc_now()` in each process. Two writers
starting either side of a one-second boundary built **genuinely different** durable entries for the same
key, so the loser was refused with `KEY_CONFLICT` — which is exactly the correct behaviour for two
distinct entries claiming one key, and is the property §4 exists to protect.

The defect was in the test's assumption that every racing writer would build the identical entry. The
fix pins `created_at` for scenarios that *mean* to race on an identical entry, and adds a deterministic
companion test that exercises the differing-timestamp case explicitly. So the distinction is now covered
on purpose rather than surfacing as an intermittent failure.

This is worth recording because the lazy fix — loosening the assertion to accept `KEY_CONFLICT`
everywhere — would have hidden the same-key/different-entry rule behind a tolerant test. Widening an
assertion to match observed behaviour is only correct once you have established which side was wrong.

**The symlink-style skip.** No test here requires elevated privilege or Developer Mode; every control
runs on a normal host.

---

## 12. Files

```
src/zonghe_model_cache/store.py           durable CAS: schema, capture, lookup, invalidation
src/zonghe_model_cache/store_entry.py     entry builder, three digests, cacheability gate
src/zonghe_model_cache/store_errors.py    typed storage failure vocabulary
tests/test_mc2_store.py                   families 1-7
tests/test_mc2_corruption.py              families 8, 9, 13, 15
tests/test_mc2_crash_matrix.py            family 10 (real process kills)
tests/test_mc2_concurrency.py             families 11-12 (independent processes)
tests/test_mc2_verifier.py                family 16
tests/test_mc2_frozen_inputs.py           family 18
tests/reference/store_verifier.py         independent read-only verifier
tests/structural/test_no_runtime_or_singleflight.py   MC2 structural fences
tools/mc2_crash_worker.py                 crash-matrix worker (os._exit)
tools/mc2_concurrency_worker.py           concurrency worker
tools/mc2_evidence.py                     crash/concurrency/verifier evidence
tools/mc2_mutation_testing.py             M1-M10
tools/mc2_gate_verdict.py                 MC2 gate
```

---

## 13. Next phase

MC2 stops here. **MC3 is NOT authorized.** No single-flight, no Runtime integration, and no cache-hit
replay have been implemented. MC3 requires owner / planning-dialog review.
