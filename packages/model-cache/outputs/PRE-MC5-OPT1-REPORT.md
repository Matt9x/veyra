# PRE-MC5-OPT1 — SEMANTIC-PRESERVING OPTIMIZATION

**Product:** 综核 Zonghe · **Component:** Model Cache
**Phase:** PRE-MC5-OPT1 · **Parent:** `9ef597257b9261ae71786b89b3f5d278735f8a9f` (CP1)
**Verdict:** `PRE_MC5_OPT1 = READY`
**Change class:** faster + smaller, **zero semantic change** — same frozen contracts (epoch 1), same
digests, same identity vectors, same lookup vocabulary, same durability guarantees, same refusal
behavior.

---

## 1. Authorization and scope

The owner directed: continue optimizing; code reduction is permitted; pursue better/faster cache
hits. Everything the MC0 contract freezes (identity semantics, cacheability, cross-workspace OFF,
semantic-cache OUT_OF_SCOPE) is treated as untouchable, so "better hits" is delivered as: provably
identical hit semantics, less redundant work per hit/miss, and a stronger stored-bytes integrity
check on the read path.

Scope: `src/zonghe_model_cache/**` only, plus qualification tooling/evidence. **No contract, no
docs/MC*, no Runtime, no Core, no work/ scratch.** Runtime HEAD `9b69e8d…`, tracked clean, staged
empty at build time (recorded in the OPT1 manifest).

## 2. What changed (15 declared, justified paths — see `PRE-MC5-OPT1-MANIFEST.json`)

### Performance (measured, semantics identical)

| Change | Effect |
|---|---|
| Frozen-schema validators (MC1 request + MC2 response/entry) compiled **once per process** (`lru_cache` over the frozen artifact loader) instead of once per validation | Removes repeated construction from every validate/capture/lookup; measured effect on this host is small (jsonschema 4.26 constructs lazily) but the redundant work is gone |
| `capture()` derives the MC1 identity **once** (passed into the builder) and serializes the durable entry **once** (`entry_digest_of_bytes` over the bytes it is about to store) | previously: 2 full identity derivations + 2 entry serializations per capture; median idempotent capture **3437.8 → 3177.5 µs (−7.6%)** |
| `lookup()` verifies the **exact stored bytes** against `entry_digest` (was: re-serialize the decoded document and hash that) and computes the requested key locator **once** | one serialization cheaper AND strictly stronger: any byte mutation of the stored blob is now detectable at step 5, where previously a non-canonical blob could canonicalize its way past |
| `profile_digest` / `flight_key_digest` memoized (pure functions of immutable frozen dataclasses) | flight-key digest **1.19 → 0.62 µs (−47.9%)**; the default profile is no longer re-digested per registration |
| Composition harness derives its fixed request identity **once** and reuses it through lookup/capture/key-material | previously up to 3 full derivations per composed call (×100 callers in the decisive fixture) |
| `PRAGMA journal_mode=WAL` moved from every connection to initialization (WAL is a **persistent file property**) | one file-level pragma no longer re-issued per operation; `synchronous=FULL` / `foreign_keys=ON` / `busy_timeout` remain per-connection, unchanged |
| `validate_request` no-tools path | 70.0 → 69.3 µs (−1.0%); `derive_identity` no-tools **106.9 → 93.1 µs (−12.9%)**; tool-bearing validation −7.5% |

Measured not-improved, deliberately not forced: store lookup/fresh-capture are dominated by the
per-operation SQLite connect + `synchronous=FULL` fsync (~2.7 ms of the ~3.4 ms floor on this host).
Connection pooling was **prototyped and REJECTED**: holding connections across operations breaks
Windows file lifecycle (temp-dir cleanup fails with `WinError 32` sharing violations — demonstrated
during measurement), and direct-write corruption plants in the suite require no open handle. The
fsync floor is the durability tradeoff MC2 §2 already documents.

### Code reduction (net −14 lines in `src/`, 132 insertions / 146 deletions over 11 files)

Removed, all verified zero-reference before deletion: `_InjectedCrash`, `CRASH_POINTS`,
`default_store_path` (store.py) · `FlightOutcome`, `LIFECYCLE_STATES` (flight_errors.py) ·
`_USERINFO` regex, `_UnspecifiedPolicy.as_dict` (flight_identity.py) · `active_keys` (flight.py) ·
`_started_generation` (composition) · duplicate `MC4_SCOPE`/`PERSISTENT_TELEMETRY_SINK`/
`TELEMETRY_DURABILITY` (telemetry subpackage; canonical declarations remain at the package root) ·
`PHASE`/`IMPLEMENTED_PHASES` (package `__init__`) · dead `RuntimeContractDrift.REVIEW_BANNER`
duplicate (errors.py) · unused `KnownUnknownSum.total_samples`. The two strict JSON decoders and
the store-format version check were deduplicated.

### Read-path strengthening (quality, not speed)

Lookup step 5 now hashes the stored `entry_bytes` themselves. For every legitimately stored entry
the digest is identical (capture always stored canonical bytes); for a tampered store the check is
strictly stronger. This also aligns the implementation with MC2 §5's own wording ("its bytes hash
to `entry_digest`").

### Deliberately NOT done

* **No hand-written fast-path validator** — MC1's frozen design ruling makes the frozen JSON Schema
  the only authority; a hand checker is exactly the drift MC1 §2 forbids.
* **No removal of `telemetry/pricing.py`** (196 lines, no production call path) — it is a documented
  MC4 deliverable with tests and mutation coverage; retiring it is an owner decision, not cleanup.
* **No touch of the unreachable `INCOMPATIBLE_EPOCH` branch** (store lookup step 2) — deleting it
  vs. reordering checks is a semantic-vocabulary decision that needs an owner ruling.
* **No namespace/identity/equivalence relaxation** — cross-workspace reuse and semantic caching are
  permanently out of scope by frozen ruling D2/D4; hit *quality* is preserved, hit *semantics* are
  frozen.

## 3. Qualification

| Gate | Result |
|---|---|
| Full suite (worktree) | **EXIT 0** — all tests pass, incl. the 8 new OPT1 controls; 3 honest symlink-privilege skips |
| Identity vectors | byte-identical: the 13 frozen vectors verify through the production path (round-trip, reference-verifier, determinism tests green) |
| Mutation testing MC1 | **16/16 detected** (re-run) |
| Mutation testing MC2 | **17/17 detected** (re-run; M2b anchor updated to the OPT1 code shape, intent unchanged) |
| Mutation testing MC3 | 8/12 — **identical to the accepted MC3 record**; residuals are pre-existing (M1/M6 detected as M1'/M6' in the MC3-R1 set; M12 anchor missing before OPT1) |
| Mutation testing MC4 | **12/12 detected** (re-run) |
| Thread-warning promotion gate (`-W error::pytest.PytestUnhandledThreadExceptionWarning`, all MC3+MC4 files) | **EXIT 0** |
| OPT1 manifest | 47 semantic entries (added 0, removed 0), 43 evidence entries (+2 CP1 artifacts as history), 15 declared changes, 0 absolute-path leaks |
| CP1 artifact | preserved byte-for-byte, pinned by `cp1_manifest_sha256` |
| MC2 frozen-input manifest | rebaselined in place (CP1 precedent): 2 entries moved, previous hashes preserved per entry as `sha256_before_opt1` |
| Runtime frontier | `9b69e8d…`, tracked clean, staged empty; provider calls **0** |
| Core | untouched (0 writes) |

## 4. Honest notes

* The MC1 §15 characterization (~7.6 ms tool-bearing validation) did not reproduce on this host
  (jsonschema 4.26, Python 3.14: ~0.53 ms). The validator-construction cache was kept anyway: it
  removes real redundant work and is semantics-free, but it is not the headline number the doc
  suggests. The remaining identity cost is jsonschema iteration itself, which the frozen
  "schema is the only authority" ruling protects.
* `outputs/MC1-/MC2-/MC3-MUTATION-TESTING.json` are tool output artifacts and were regenerated by
  the re-run; they are declared OPT1 scope with justification. `MC4-MUTATION-TESTING.json`
  regenerated byte-identically (deterministic artifact) and needed no rebaseline.
* Benchmark numbers are medians of repeated micro-runs on a noisy Windows host; the lookup deltas
  (+1.9/+2.0%) are within run-to-run variance. The structural reductions (1 derive, 1 serialize,
  1 locator, 1 validator per operation) are facts of the code, not benchmark claims.

## 5. Commit

One commit on top of CP1: `model-cache: semantic-preserving optimization (OPT1) — faster identity/store paths, dead code removed`. No amend, no rebase, no push, no tag. Fresh-checkout verification is executed after the commit from a detached worktree and reported in the session completion record.
