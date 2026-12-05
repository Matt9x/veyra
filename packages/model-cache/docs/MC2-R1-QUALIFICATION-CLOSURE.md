# MC2-R1 — QUALIFICATION CLOSURE

Status: **IMPLEMENTED** · Verdict: **`MC2_R1 = READY_FOR_MC3`**
Model Cache HEAD `ffd7f1159aeb70dd95fecf24b85360c357401960` (uncommitted, per the Git-write rule).
Runtime HEAD `9b69e8d312e1dc48a971b031f011ceabfe5edc21` — **unchanged, clean, staged empty**.
Contract epoch **1** · `STORE_FORMAT_VERSION` **1** · upstream drift **0**.

Scope was **qualification closure only**. MC2 architecture is accepted and was not reopened: entry
digest design, response digest design, key locator, `KEY_CONFLICT`, manual invalidation, SQLite schema,
WAL/FULL policy, `TOOL_CALL` refusal, workspace namespace and corruption semantics are all untouched.

---

## 1. R1-Q1 — deterministic pre-commit reader visibility

### The gap

The MC2 concurrency campaign observed only clean states, but **every recorded reader outcome was `HIT`**:

```
reader outcomes recorded: ["HIT", "HIT", "HIT", "HIT", "HIT", "HIT"]
```

So pre-commit invisibility was never actually demonstrated — the readers happened to arrive after the
writer committed. **Scheduling luck is not evidence.**

### The control

A writer process opens a transaction, inserts the CAS entry, inserts the request mapping, and then
**blocks on a file barrier** with the transaction genuinely open. A separate reader process then uses the
real production lookup path. Overlap is proven from the **writer own phase markers**, not from process
launch times:

```
phases before barrier : ["begun", "cas_inserted", "map_inserted", "holding_uncommitted"]
phases while reader ran: ["begun", "cas_inserted", "map_inserted", "holding_uncommitted"]
pre-commit outcome    : MISS
post-commit outcome   : HIT
overlap proven        : true   (reader finished BEFORE the recorded commit)
```

| requirement | measured |
|---|---|
| pre-commit reader outcome | `MISS` |
| pre-commit is not `HIT` | PASS |
| pre-commit is not `CORRUPT_REFUSAL` | PASS |
| writer uncommitted during the read | PASS |
| post-commit reader outcome | `HIT` |
| same key, same entry, both digests verify | PASS |

### A real defect this uncovered

Opening a store while a writer held an uncommitted transaction **failed with `STORE_UNAVAILABLE`**. The
cause was not reader visibility: the store open path issued `BEGIN IMMEDIATE` to apply
`CREATE TABLE IF NOT EXISTS`, so merely *opening* demanded a write lock. Measured directly:

| operation during an open write transaction | before |
|---|---|
| plain `SELECT` on a fresh connection | works, returns pre-commit rows, **12 ms** |
| the store open path (`BEGIN IMMEDIATE`) | **blocked, then `database is locked`** |

This was a production availability defect, not a test artifact: a second process could not open a live
store while a first was mid-write. Fixed with a read-only fast path — an already-initialized store whose
schema and format version verify needs no write lock. The slow path (genuinely new, or schema missing)
still takes one. **The fast path relaxes locking, not verification**: an unsupported format still fails
closed before any lock is requested.

### Discrimination

The control must be able to fail. Mutation testing initially found a **coverage hole**: removing the
`if entry_row is None: CORRUPT_REFUSAL` guard still produced `CORRUPT_REFUSAL`, because a substituted
placeholder fails the *entry digest* check one step later. The outcome was right while the guard stayed
unpinned — the classic "passes for the wrong reason".

That is now fixed by asserting the refusal *reason* (`"does not exist"`), not just the outcome. All six R1
mutations are detected:

| mutation | suite | detected |
|---|---|---|
| R1-M1 missing-entry guard removed | 7 failed | YES |
| R1-M2 capture loses its single transaction | 20 failed + 44 errors | YES |
| R1-M3 open path takes a write lock again | 5 failed | YES |
| R1-M4 missing mapping reports `HIT` | 10 failed | YES |
| R1-M5 location check stops resolving | 6 failed | YES |
| R1-M6 relative store path silently anchored | 7 failed | YES |

A note on falsifier design: the first candidate was "commit the CAS entry in its own transaction, then
hold a second transaction for the mapping". **Measured, that still yields `MISS` pre-commit**, because
lookup starts from `request_map` and an orphan entry with no mapping is invisible. It is a real defect but
not the one this control detects. The defect the control actually detects is *mapping visibility without a
durable entry* — which is what losing the single transaction produces. Getting that distinction right is
why the first attempt was wrong and the second discriminates.

---

## 2. R1-Q2 — host-private store-path qualification boundary

A narrow safety precondition, **not** a product-location decision. No global product path, no `~/.zonghe`,
no `~/.veritas` migration, no Desktop preference, no Runtime configuration. The validator only refuses
dangerous locations; it never chooses one.

```
validate_store_location(candidate, forbidden_roots=[runtime_root, core_root, workspace_root])
```

### Why this is deliberately NOT the MC1 namespace rule

| | MC1 workspace namespace | R1-Q2 location check |
|---|---|---|
| question | *identity* — which workspace is this? | *containment* — is this inside a forbidden root? |
| resolution | **lexical**; must NOT follow links | **object-aware**; MUST follow links |
| reason | resolving would merge two distinct workspaces (the MC0-F-R2 defect) | a lexical check would let a junction into the Runtime repo pass while writing inside it |

They look contradictory only if identity is conflated with containment. A structural control asserts the
separation so a future refactor cannot "unify" them and silently reintroduce one of the two defects.

### Measured cases (12/12 match)

| case | expected | measured |
|---|---|---|
| known-good host-private root | allowed | allowed |
| inside Runtime repo | refused | refused |
| inside Core repo | refused | refused |
| inside task workspace | refused | refused |
| nested deep inside Runtime | refused | refused |
| the forbidden root itself | refused | refused |
| `..` traversal into Runtime | refused | refused |
| separator variant | refused | refused |
| case variant | refused | refused |
| relative path | refused (fail closed) | refused |
| empty path | refused (fail closed) | refused |
| sibling sharing a name prefix (`runtime-backup` vs `runtime`) | **allowed** | allowed |

The last row is the discrimination control for containment itself: a substring or `startswith` comparison
would wrongly refuse a sibling. **A check that rejects everything is not a check.** The store constructor
enforces the same policy.

### Fail-closed posture

A relative candidate is refused rather than anchored to the process working directory — silently anchoring
it would make the check depend on ambient state. An unresolvable candidate or root is refused rather than
assumed safe.

### Honest skip

This host refuses directory symlink creation without elevated privilege (`WinError 1314`), so the real
link-alias plant **skips honestly**. The property is established by the mandatory structural control
asserting that the location check resolves while the MC1 namespace module does not. Developer Mode was not
requested.

---

## 3. Full regression

**649 passed, 3 skipped, 0 failed.** Every prior MC2 control remains green: crash matrix (5 real process
kills, no partial HIT), concurrency (writers and readers safe), corruption plants C1–C10, `TOOL_CALL`
refusal, workspace isolation including the NFC/NFD fixture, and the independent store verifier.

Mutation testing: **17/17 detected** — the original 11 plus all six R1 mutations.

---

## 4. Honest notes

**Two of my own instruments were wrong before they were right.** The Q1 falsifier initially targeted a
split transaction, which measurement showed does not discriminate. And the mutation harness initially
*missed* the missing-entry guard because a later check masked it — a genuine coverage hole that the
harness itself surfaced. Both were corrected by measurement, not by reasoning about what ought to fail.

**The R1-Q1 control required a production fix, not just a test.** It could not have been written against
the original open path: a reader could not open the store at all while a writer was mid-transaction. That
is the value of insisting on deterministic overlap — a race campaign would never have found it, because the
readers simply arrived later and reported `HIT`.

**Nothing outside MC2 was touched.** MC0/MC1 frozen inputs: 69, drift 0. Runtime: exact HEAD, clean,
staged empty. Provider calls: 0.

---

## 5. Files

```
src/zonghe_model_cache/store_location.py       R1-Q2 location policy (new)
src/zonghe_model_cache/store.py                read-only open fast path (R1-Q1 fix)
tests/test_mc2_r1_reader_visibility.py         R1-Q1 barrier controls (new)
tests/test_mc2_r1_discrimination.py            R1-Q1 falsifier + guard pin (new)
tests/test_mc2_r1_store_location.py            R1-Q2 controls, 21 cases (new)
tools/r1_barrier_writer.py                     barrier writer (new)
tools/r1_reader_evidence.py                    Q1 evidence generator (new)
tools/r1_location_evidence.py                  Q2 evidence generator (new)
tools/r1_gate_verdict.py                       MC2-R1 gate (new)
outputs/MC2-R1-READER-VISIBILITY.json          phase evidence
outputs/MC2-R1-STORE-LOCATION-POLICY.json      policy evidence
outputs/MC2-R1-GATE-VERDICT.json               verdict
```

---

## 6. Next phase

MC2-R1 stops here. **MC3 is NOT authorized.** No single-flight, no Runtime integration, no cache-hit
replay. MC3 requires owner / planning-dialog review.
