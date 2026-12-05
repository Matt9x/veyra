# WORKSPACE NAMESPACE CONTRACT — v1 (R2-repaired, FROZEN)

Contract epoch 1 · Owner defaults (D4): `CROSS_WORKSPACE_CACHE = OFF`, `CACHE_NAMESPACE =
WORKSPACE_SCOPED`. Evidence: MC0-R-SURFACE-GRAPH.md §5 at Runtime HEAD `9b69e8d`.

**R2 status.** The R1 namespace algorithm was **REJECTED_BY_OWNER_REVIEW** and is superseded by this
repair. Reason: `WORKSPACE_NAMESPACE_COLLISION_ACROSS_DISTINCT_LOGICAL_ROOTS`. Two defects were
measured on the host — a Unicode-normalization collapse and a target-resolution collapse — both of
which mapped *distinct* logical workspace paths onto one namespace, contradicting
`CROSS_WORKSPACE_CACHE = OFF`. The R1 text is preserved verbatim in
`outputs/MC0-F-R2-HISTORY.md`; it is not deleted and not rewritten. Epoch remains **1** because no
durable entry ever existed (§Epoch decision below).

## R1-E — frozen length terminology (single form everywhere, UNCHANGED by R2)

`workspace_namespace = "ws-" + ` **the first 32 lowercase hex characters** (= **16 bytes** =
**128 bits**) `of SHA256(canonical_workspace_identity_bytes)`.

Schema pattern in every binding artifact (`CANONICAL-MODEL-REQUEST-v1.json`,
`CACHE-KEY-MATERIAL-v1.json`, `DURABLE-CACHE-ENTRY-v1.json`): `^ws-[0-9a-f]{32}$`.

**Never** write `[:16]` without stating bytes vs hex characters. The historical candidate-1 phrasing
("SHA256[:16]") was ambiguous and is superseded by this ruling.

Namespace **width**, **field name**, and **key field count** are unchanged by R2.

---

## R2 — frozen namespace identity (SUPERSEDES the R1 algorithm)

### Owner ruling

```
WORKSPACE_NAMESPACE_IDENTITY = LEXICAL_ABSOLUTE_PATH_IDENTITY
```

It is **NOT**:

* filesystem object identity,
* resolved-target identity,
* Unicode-normalized path identity.

**Safety preference, frozen:** a false MISS is acceptable; a cross-workspace false HIT is not.
Where the choice is between over-isolating and under-isolating, V1 always over-isolates.

### `canonical_workspace_identity_bytes` — the frozen algorithm

Computed once from the workspace path the operator selected:

1. take the operator-selected workspace path;
2. convert to an **absolute lexical path**;
3. **lexically** collapse `.` and `..` components — *without* resolving symlink / junction /
   reparse targets (see §No-target-resolution);
4. uppercase **only** the drive-letter prefix, where one is present;
5. normalize path separators to `/`;
6. strip trailing separators, except for the filesystem-root representation;
7. **do NOT normalize Unicode** — no NFC, no NFD, no NFKC, no NFKD;
8. preserve all remaining Unicode code points exactly;
9. encode as strict UTF-8;
10. `workspace_namespace = "ws-" + SHA256(identity_bytes).hexdigest()[:32]`.

### §No-target-resolution — the identity path must not resolve targets

Production namespace identity **MUST NOT** call a primitive whose semantic purpose includes
resolving filesystem symlink, junction, or reparse targets. `Path.resolve()` is such a primitive and
is **forbidden** in the identity path.

Measured on this host (`win32`, CPython 3.14.0), so the actual behaviour is evidence rather than an
assumption about names:

| primitive | measured behaviour | usable for identity? |
|---|---|---|
| `Path.resolve()` | **follows** links/reparse points; returns the target path | **NO** — forbidden |
| `ntpath.abspath` | absolutizes + lexically collapses `.`/`..`; **does not** touch links; **does not** alter Unicode; **does not** change case except the host cwd prefix it may prepend | YES |
| `ntpath.normcase` | lowercases the **entire** path on Windows | **NO** — would fold non-drive case |
| `unicodedata.normalize` | composes/decomposes code points | **NO** — forbidden by step 7 |

`ntpath.abspath` does not call `GetFinalPathNameByHandle`/`realpath`, so it cannot escape to a link
target. A structural control asserts the identity module never references a target-resolving API.

### §7 (R2) — canonicalization adversarial review, re-measured

| case | behaviour of the **R2** algorithm | honest consequence |
|---|---|---|
| relative vs absolute to the same lexical root | absolutized against the process selection path | same namespace |
| trailing separator / repeated separators | stripped / collapsed in step 6 | same namespace |
| `.` component | collapsed in step 3 | same namespace |
| `child/..` | collapsed lexically in step 3 | same namespace |
| `\` vs `/` | normalized in step 5 | same namespace |
| drive-letter case only (`C:\x` vs `c:\x`) | uppercased in step 4 | same namespace — **intentional** |
| **NFC vs NFD directory name** (`caf\u00e9` vs `cafe\u0301`) | no Unicode normalization (step 7) → distinct bytes | **DIFFERENT namespace — this is the R2 repair** |
| **non-drive path-component case** (`C:\Work` vs `C:\work`) | not folded | **DIFFERENT namespace** (see §Case note) |
| **symlink / junction: logical path vs target** | not resolved → different bytes | **DIFFERENT namespace** |
| **two links to one target** | not resolved → different bytes | **DIFFERENT namespace** |
| **directory rename / move** | lexical root changes | different namespace; old entries orphaned (bypassed, never matched) |
| **copy of a workspace at another path** | different lexical root | different namespace (contents-equality is deliberately not exploited) |

### §Case note (frozen, explicit)

`C:\Work` and `C:\work` may reach the same directory on a case-insensitive Windows filesystem. V1
intentionally gives them **different** namespaces. This costs cache hits and is accepted: it is the
safety preference in action. Drive-letter case remains the **only** intentionally folded case.
Cross-workspace false HIT is never traded for a hit-rate gain.

---

## The explicit identity statement (R2)

**The cache namespace is the identity of the operator-selected LOGICAL path, canonically resolved
lexically — not object identity, and not resolved-target identity.** It identifies *the path string
an operator selected on this host, lexically absolutized* — nothing stronger. It is NOT a content
digest, NOT stable across renames, NOT a filesystem-object identity, NOT Core filesystem authority,
and MUST NOT be described as any of those. Its frozen purpose is isolation/lifecycle plumbing only:
privacy separation, accidental cross-project reuse prevention, and future per-workspace cache
lifecycle control. Two machines, or a workspace reached via a different host mount, may name the same
directory differently; nothing here reconciles that, and no correctness claim rests on the namespace
beyond isolation.

## Cross-workspace invariant (§9)

The contract supports exactly this claim:

> For any two **distinct** canonical lexical workspace identity byte strings, the namespace identity
> inputs differ.

SHA-256 may theoretically collide — it is a cryptographic primitive, and **no mathematical collision
impossibility is claimed**. The product guarantee is the one that is actually provable and actually
needed:

> **No deliberate normalization step maps distinct supported lexical workspace identities to the
> same pre-hash bytes.**

R1 violated this guarantee twice (Unicode normalization, target resolution). R2 removes both.

## Frozen rules

1. The namespace id is **part of the key material** (`CANONICAL-MODEL-REQUEST-v1.json`,
   `CACHE-KEY-MATERIAL-v1.json`, `DURABLE-CACHE-ENTRY-v1.json`), not merely a store partition —
   accidental cross-project reuse is structurally impossible. Physical per-namespace store
   partitioning is additionally permitted (MC2 choice).
2. `CROSS_WORKSPACE_CACHE = OFF` in V1: no lookup may cross namespaces; no sharing, promotion, or
   export path exists. Any future opt-in requires a new owner decision and a contract review.
3. The namespace id is not secret and carries no authority.
4. **R2:** the identity path performs no target resolution and no Unicode normalization. Both are
   structural properties, asserted by tests, not merely documented.
5. **R2:** broadening any same-path equivalence beyond the frozen list in §7 requires owner review.

## Epoch decision (R2)

The namespace algorithm changed, which under `MC0-CONTRACT-EPOCH-v1.md` boundary item 10 is normally
an epoch-bump event. **Epoch remains 1**, on exactly this basis:

* there are **no durable cache entries** — MC2 has never been authorized and no store exists;
* no deployed cache lookup exists anywhere;
* the R1 namespace algorithm was therefore a **rejected pre-storage contract candidate** that was
  **never deployed** and never persisted a single identity.

The old algorithm is **not** erased: it is recorded verbatim in `outputs/MC0-F-R2-HISTORY.md` and its
rejection is recorded in the MC1 gate verdicts. If any durable entry were ever discovered, an epoch
bump would be required — and this document would be superseded rather than edited.

## Future falsifiers

- **F-W1 (violation):** a lookup omits or alters the namespace id. **RED:** key schema refuses
  (pattern `^ws-[0-9a-f]{32}$` / missing required field) — the HIT cannot occur.
- **F-W2 (violation):** workspace A's store is readable from workspace B by default. **RED:** key
  mismatch → MISS; store contract forbids cross-namespace indexes.
- **F-W3 (violation):** a raw absolute path (with username/home) appears in telemetry or an index
  export. **RED:** only the `ws-<32 hex>` form is representable in any schema field.
- **F-W4 (violation, R1-E):** any artifact derives a 64-bit (16-hex-char) namespace while another
  derives 128-bit. **RED:** all binding schemas share the single `^ws-[0-9a-f]{32}$` pattern; the
  harness validates the same example against all three schemas (A25).
- **F-W5 (violation, R2 — the decisive one):** two distinct logical workspace roots collapse to one
  namespace. **RED:** MC1-R1-N1 requires `namespace(caf\u00e9) != namespace(cafe\u0301)` for two
  directories that are distinct on disk; and the structural control requires that the identity path
  never calls a target-resolving API.
- **F-W6 (violation, R2):** the identity path resolves a symlink/junction target, so a logical path
  and its target share a namespace. **RED:** the structural control fails; MC1-R1-N2 checks the
  link-alias distinction wherever the host permits link creation.
