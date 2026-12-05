# CACHE CONTRACT EPOCH — v1 (R1-repaired, FROZEN)

Contract epoch 1 · identity `zonghe-model-cache/epoch-1` · Evidence: MC0-R at Runtime HEAD `9b69e8d`.

**R1 note:** the contract repair (defects R1-A…R1-H) happened BEFORE any cache entry could exist and
did not change request/response interpretation semantics — it made the frozen machine contracts
satisfiable and mechanically binding. The epoch therefore **remains 1**; there is no migration and no
reinterpretation. All repaired artifacts (`zonghe-model-request/1`, `zonghe-model-response/1`,
`zonghe-model-cache-entry/1`, `zonghe-model-cache-key/1`) pin `cache_contract_epoch = const 1`
(R1-H: a future epoch gets a future contract artifact, and a cross-epoch key is a schema RED).

## Definition

`CacheContractEpoch` is a monotonically increasing integer embedded in every canonical request and
every stored entry. It is the identity of the **interpretation contract**: what request fields mean,
how responses normalize, what is cacheable, and how replay projects. Epoch 1 is this freeze.

## EPOCH BUMP REQUIRED (the boundary list)

Each of the following forces a new epoch (or an equivalent incompatibility boundary — strict-schema
refusal already provides one for unknown fields):

1. Canonical request schema changes (`zonghe-model-request/N` — new/removed/retyped fields, new
   message roles, content beyond exact text).
2. Canonical response schema changes (`zonghe-model-response/N` — semantic payload shape, digest
   domain string, separation of layers).
3. MODEL_GUIDANCE integration semantics change (e.g., guidance represented outside system-message
   bytes, or stripped at decode).
4. Tool serialization semantics change (tool declaration shape, ordering semantics, tool_choice
   vocabulary).
5. Message construction semantics change (role set, ordering, frame compilation semantics that
   alter which Runtime state is model-visible).
6. Response decode semantics change (what `_decode` produces from a wire payload — the Proposal
   tuple shape, digest computation, reasoning/refusal handling).
7. Stream-equivalence ruling changes (the D6 conservative distinction is removed or a stream-specific
   semantic difference is discovered).
8. Provider disposition changes in a way that alters stored/replayed responses (adapter family
   change, usage-mapping change that feeds the response payload, new reachable provider family with
   a different wire protocol).
9. Attachment identity support is introduced (any attachment surface in the request).
10. Key-material disposition changes for any field listed in `CACHE-KEY-MATERIAL-v1.json`
    (e.g., promoting a previously EXCLUDED field).
11. The canonical serialization profile changes (`zonghe-canonical-json/1` rules, digest domain
    strings, the `0x00` separator).

## NOT an epoch bump

- Timeout-only changes (connect/read values, split-timeout probes) — MC0R-N2 proved body-invariance.
- Proxy-only changes (routing).
- Diagnostic text / telemetry shape (facts, log-only).
- Credential source location (env var ↔ Credential Store) — the value never enters identity.
- Retry count/backoff changes — MC0R-N5 proved request byte-stability across attempts.
- Runtime HEAD movement **per se** (§M below).
- Added diagnostics, new failure kinds that map onto the existing vocabulary, log-format changes.

## Runtime HEAD is not the cache epoch (§M)

The contract is deliberately NOT keyed by git SHA — that would destroy reuse across unrelated
Runtime commits. Instead, every Runtime change is classified against the boundary list:

- `CACHE_COMPATIBLE` — no stored/replayed response interpretation changes; entries survive.
- `CACHE_EPOCH_BUMP_REQUIRED` — entries under the old epoch become `INCOMPATIBLE_EPOCH` at lookup
  (visible refusal, not silent corruption).

Classification is a review obligation recorded per Runtime change from MC1 onward; the boundary list
above is the mechanical test. Enforcement is implementation work (MC1+); this document is the frozen
rule it must enforce.

## Entry validity vs epoch

An entry whose `cache_contract_epoch` differs from the lookup epoch is `INCOMPATIBLE_EPOCH` —
reported distinctly, never silently dropped, never matched. Old-epoch entries are retained until
manual invalidation/future age policy removes them; they are never reinterpreted under a new epoch.

## Future falsifiers

- **F-E1 (violation):** a decode-semantics change ships without an epoch bump and old entries are
  served. **RED:** stored responses produced by the old decode fail the new decode's own round-trip
  (e.g., a changed `args_digest` recipe mismatches on independent recomputation) — the integrity
  check fires `CORRUPT_REFUSAL`; the classification obligation is the review control.
- **F-E2 (violation):** a timeout/proxy/diagnostics change bumps the epoch. **RED:** the boundary
  list review flags the bump as contract-invalid (unnecessary invalidation); MC1 tests assert
  digest invariance under transport-only changes (inherited from MC0R-N2).
- **F-E3 (violation):** lookup matches entries across epochs. **RED:** key comparison includes
  `cache_contract_epoch`; unequal epochs cannot produce a HIT by construction.
