# MC1-R1 — WORKSPACE NAMESPACE ISOLATION REPAIR

Status: **IMPLEMENTED** · Verdict: **`MC1_R1 = READY_FOR_MC2`**
Model Cache HEAD `ffd7f1159aeb70dd95fecf24b85360c357401960` (uncommitted, per the Git-write rule).
Runtime HEAD `9b69e8d312e1dc48a971b031f011ceabfe5edc21` — **unchanged, tree clean, staged empty**.
Contract epoch **1**, on the recorded basis in §6.

This document covers **MC0-F-R2 and MC1-R1 together**: the contract repair and the implementation
repair it required. Scope was deliberately narrow — workspace namespace semantics only.

---

## 1. Why this phase exists

MC1 candidate 1 was **REJECTED_BY_OWNER_REVIEW** for exactly one reason:

```
WORKSPACE_NAMESPACE_COLLISION_ACROSS_DISTINCT_LOGICAL_ROOTS
```

Two distinct workspace paths could collapse to one namespace, which contradicts
`CROSS_WORKSPACE_CACHE = OFF` and invalidates the claim that the namespace alone structurally
prevents cross-workspace reuse.

**Defect 1 — Unicode-normalization collapse.** The R1 algorithm applied UTF-8 **NFC** before hashing.
Measured on this host, two directories that exist separately on disk produced the *same* namespace:

| directory | R1 namespace (REJECTED) | R2 namespace (current) |
|---|---|---|
| `caf\u00e9` (NFC) | `ws-d969509e6fe0c2670b9a586a83e6c79f` | `ws-1a8f9ef90eb71f79eabb162701243661` |
| `cafe\u0301` (NFD) | `ws-d969509e6fe0c2670b9a586a83e6c79f` | `ws-d53cad96d271e8bb0a51f4bc11d8ded3` |

**Defect 2 — target-resolution collapse.** R1 used `Path.resolve()`, which follows symlink / junction /
reparse targets, so two operator-selected logical paths naming one target shared a namespace.

The candidate-1 assertion that NFC merging was acceptable because it made the namespace *"more
isolating"* is **rejected**. Merging two workspace namespaces is *less* isolation. That assertion is
preserved with a correction banner in `docs/MC1-EXACT-REQUEST-IDENTITY.md` §19.5 rather than deleted.

---

## 2. The new frozen ruling (MC0-F-R2)

```
WORKSPACE_NAMESPACE_IDENTITY = LEXICAL_ABSOLUTE_PATH_IDENTITY
```

NOT filesystem object identity, NOT resolved-target identity, NOT Unicode-normalized path identity.

**Safety preference, frozen:** a false MISS is acceptable; a cross-workspace false HIT is not.

### Algorithm (10 steps, frozen)

1. take the operator-selected workspace path;
2. convert to an absolute **lexical** path;
3. lexically collapse `.` and `..` — **no** target resolution;
4. uppercase **only** the drive-letter prefix;
5. normalize separators to `/`;
6. strip trailing separators, except the filesystem-root representation;
7. **no Unicode normalization** of any kind;
8. preserve all remaining code points exactly;
9. encode strict UTF-8;
10. `"ws-" + SHA256(identity_bytes).hexdigest()[:32]`.

Namespace width (128-bit), field name, and key field count are **unchanged**.

### Primitive choice — measured, not assumed from the name

| primitive | measured behaviour on this host | usable? |
|---|---|---|
| `Path.resolve()` | **follows** links/reparse points; returns the target | **NO — forbidden** |
| `ntpath.abspath` | absolutizes + lexically collapses `.`/`..`; no link resolution, no Unicode change, no case folding of existing components | **YES** |
| `ntpath.normcase` | lowercases the **entire** path | **NO** |
| `unicodedata.normalize` | composes/decomposes code points | **NO** |

The contract explicitly warns not to trust a function name, so each row is a measurement. In
particular `ntpath.abspath` was verified **not** to resolve a link target.

---

## 3. Same-path equivalences and required distinctions

**Same namespace (frozen list — do not broaden without owner review):** relative vs absolute to the
same lexical root; trailing separator; `.` component; `child/..`; `\` vs `/`; **drive-letter case only**.

**Different namespace (required):**

| case | why |
|---|---|
| NFC vs NFD directory names | no Unicode normalization — **the decisive repair** |
| non-drive path-component case | only the drive letter is folded |
| sibling directories / renamed path | different lexical root |
| two different links to one target | no target resolution |
| logical path vs its target | no target resolution |
| copied workspace at another path | contents equality deliberately not exploited |

### Case note (frozen, explicit)

`C:\Work` and `C:\work` may reach the same directory on a case-insensitive filesystem. V1 gives them
**different** namespaces. That costs cache hits and is accepted: it is the safety preference in
action, and cross-workspace false HIT is never traded for hit-rate.

---

## 4. Cross-workspace invariant — the claim MC1 can actually prove

> For any two **distinct** canonical lexical workspace identity byte strings, the namespace identity
> inputs differ.

No SHA-256 collision impossibility is claimed. Collision resistance is an assumed primitive. The
product guarantee is the provable one: **no deliberate normalization step maps distinct supported
lexical workspace identities to the same pre-hash bytes.** R1 violated this twice; R2 removes both.

---

## 5. Evidence

### §8 three evidence levels — A is honestly skipped

The owner ruling forbids requiring Developer Mode to make the suite green. This host refuses link
creation (`OSError WinError 1314`), so:

* **A — real symlink/junction test: SKIPPED honestly.** `test_mc1_r1_n2_*` calls `pytest.skip(...)`
  with the measured error. It is not weakened into a tautology, and Developer Mode was not requested.
* **B — lexical unit tests: MANDATORY, run.** 42 namespace tests pass.
* **C — structural proof: MANDATORY, run.** `tests/structural/test_namespace_no_target_resolution.py`
  parses the identity module with `ast` and asserts that `resolve`, `realpath`, `normcase`,
  `normalize`, `casefold`, `GetFinalPathNameByHandle`, `stat`, `lstat` never appear in executable code,
  and that `pathlib`/`unicodedata` are never imported. It carries its own discrimination controls,
  plus a precise control that `upper`/`lower` may only be applied to a subscripted single character
  (the drive letter).

### Controls

| control | result |
|---|---|
| **MC1-R1-N1** — NFC/NFD directories do not collapse | **PASS** (decisive) |
| MC1-R1-N1 (namespace suite) — same property, plus identity bytes | PASS |
| MC1-R1-N2 — link vs target vs link-b | SKIP (host cannot create links) |
| MC1-R1-N3 — R2 amendment scope is exactly authorized | PASS |
| structural level C — no target resolution / no normalization | PASS, with controls |
| Unicode adversarial matrix (9 pairs incl. emoji, Chinese, marks) | PASS |
| non-drive case variant → different namespace | PASS |
| drive-letter case → same namespace | PASS |

### Mutation testing — 16/16 detected, including the three mandatory R2 mutations

| mutation | suite | detected |
|---|---|---|
| **M13** reintroduce NFC normalization | 3 failed | **YES** |
| **M13b** NFC inside identity-bytes construction | 8 failed | **YES** |
| **M14** reintroduce `Path.resolve` / target resolution | 6 failed | **YES** |
| **M15** collapse non-drive component case | 4 failed | **YES** |

Plus the 12 mutations carried over from MC1 (including D1/D2), all still detected.

### Full suite (not only namespace tests)

**469 passed, 1 skipped, 0 failed**, covering schema, canonical JSON, namespace, digest, key material,
golden vectors, independent verification, round-trip (57), fresh-process determinism (12 processes,
varied `PYTHONHASHSEED`), Runtime compatibility (33), entry-point enforcement, structural fences, and
negative controls.

---

## 6. Epoch decision — remains 1, with the record explicit

The namespace algorithm changed. Under `MC0-CONTRACT-EPOCH-v1.md` boundary item 10 that is normally an
epoch-bump event. **Epoch remains 1**, on exactly this basis:

* there are **no durable cache entries** — MC2 has never been authorized and no store exists;
* no deployed cache lookup exists;
* the R1 namespace algorithm was a **rejected pre-storage contract candidate** that was never deployed
  and never persisted an identity.

The old algorithm is **not** erased: its full text is preserved verbatim in
`outputs/MC0-F-R2-HISTORY.md`, and its rejection is recorded in both gate verdicts. Had any durable
entry been found, an epoch bump would have been required instead.

---

## 7. What changed, and what deliberately did not

### Amended (4 of 42 frozen artifacts; 38 byte-identical)

| artifact | what changed |
|---|---|
| `contracts/WORKSPACE-NAMESPACE-v1.md` | **primary** — carries the R2 algorithm, primitive table, equivalence/distinction lists, invariant, epoch decision |
| `docs/MC0-MODEL-CACHE-CONTRACT.md` | §5 only — ruling restated, R1 rejection recorded |
| `contracts/CANONICAL-MODEL-REQUEST-v1.json` | `workspace_namespace` **description only**; pattern and constraints byte-identical |
| `contracts/CACHE-KEY-MATERIAL-v1.json` | namespace **description** + one disposition **note** only |

Full record with before/after hashes: `outputs/MC0-F-R2-AMENDMENTS.json`. Control **MC1-R1-N3** asserts
the changed set equals the declared set **exactly** — no more (unauthorized drift) and no less (stale
record).

`contracts/DURABLE-CACHE-ENTRY-v1.json` was inspected and **not** amended: its namespace node is a bare
`{type, pattern}` with no algorithm prose, so it encoded no namespace semantics. Verified byte-identical.

### Deliberately NOT touched

Namespace width · namespace field name · key field count · digest recipe · provider/model semantics ·
stream semantics · message semantics · tool semantics · usage semantics · authority semantics · MC1
modules other than `workspace_namespace.py` and its dependents.

### Implementation changes

Only `src/zonghe_model_cache/workspace_namespace.py` (rewritten for lexical identity) plus dependent
tests, vectors, and evidence. The other six production modules are unchanged.

---

## 8. Vector regeneration discipline (§14)

The owner required that vectors not be blindly regenerated to green. The diff was reviewed field by
field: for every vector, all recorded fields were compared individually.

**Result: V1–V13 were byte-identical in every field — zero changed.**

That is not a failure to regenerate; it is a property of the fixtures, and it was *proved* rather than
assumed: V1–V13 pass a **pre-computed namespace constant** into the request, so the namespace
*derivation* algorithm never runs for them and R2 cannot alter them.

Because the fixtures therefore could not show the R2 property, two vectors were **added**:

| vector | content | purpose |
|---|---|---|
| **V14** | namespace **derived** from `C:/ws/caf\u00e9` | exercises the algorithm |
| **V15** | namespace **derived** from `C:/ws/cafe\u0301` | the decisive contrast |

V14 and V15 have **different** canonical bytes, digests, and namespaces. Under the rejected R1
algorithm they would have been identical. The independent verifier now asserts this relation.

The added-vector path also required relaxing two hardcoded `== 13` assertions to `>= 13` **with the
required thirteen still pinned as a prefix**, so the required set cannot silently shrink.

---

## 9. What is still not built

No response store, no cache lookup, no CAS, no single-flight, no telemetry pipeline, no provider call,
no Runtime modification. There is no HIT and no MISS, because there is no lookup. **MC2 remains
NOT_AUTHORIZED.**

---

## 10. Files

```
src/zonghe_model_cache/workspace_namespace.py              R2 lexical identity (rewritten)
tests/test_workspace_namespace.py                         R2 namespace suite (rewritten)
tests/structural/test_namespace_no_target_resolution.py   evidence level C (new)
tests/test_negative_controls.py                           N27 narrowed + N3 added + N1 control
tools/build_frozen_manifest.py                            frozen-baseline allowlist (repaired twice)
tools/build_r2_amendments.py                              amendment scope record (new)
tools/mutation_testing.py                                 M13/M13b/M14/M15 (new)
tools/gate_verdict.py                                     MC1-R1 checks
tests/reference/verifier.py                               V14/V15 relation
```

---

## 11. Honest notes

**The manifest tool was wrong twice, in the same way.** It first enumerated evidence files by name and
froze a newly added one; then it used `outputs/MC1-*` prefixes and missed
`outputs/MC0-F-R2-AMENDMENTS.json`, plus the R2 history file via a *reference* from the namespace
contract. Both surfaced as MC0 "drift" that the gate caught. The fix is now an allowlist of what is
frozen rather than a list of what is not, and the reference scan applies the same exclusion. The gate
caught each failure — which is the argument for having the gate.

**Two host semantics were discovered while writing tests, and both are now asserted rather than
assumed.** Bare `C:` is drive-*relative* (resolved against that drive's CWD), not the root; and
`ntpath.normpath` strips a trailing space from a path component because Windows forbids one there, so
`"x"` and `"x "` are the same path on Windows but different on POSIX. Neither is a defect in the R2
algorithm; both would have been wrong to assert globally, and §10 of the authorization says not to
invent unsupported Windows names to satisfy a matrix.

**The symlink control does not run here.** The owner permitted an honest skip rather than a Developer
Mode requirement, so that is what it does. The property it would test is covered on this host by
evidence level C, which is why C is mandatory.
