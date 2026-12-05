# X4 ACCEPTANCE MATRIX — what the adapter must validate, and how it fails closed

> **STATUS (revision 3 — RUL-6 ratification, 2026-09-14)**
>
> ```
> X4_EVIDENCE_CONTRACT = FROZEN      (this matrix)
> X4_EXECUTION_BINDING = BLOCKED
> X4_FULL_INTEGRATION_CONTRACT = BLOCKED
> OPEN-1 = CLOSED                    (RUL-6; X4_INTEGRATION_CONTRACT.md §15.2)
> RUL-6  = FROZEN
> ```
>
> Revision 3 ratifies operator ruling **RUL-6** (unresolved capability declaration) and closes
> `OPEN-1`; it changes no previously frozen rule. Revision 1 was DRAFT. Revision 2 applied the
> earlier operator rulings (see `X4_INTEGRATION_CONTRACT.md`, "OPERATOR RULINGS") and corrected the
> dead-field rule (§4.3), the unmapped-capability semantics (V-10, V-23, F-20, F-26, F-27, §4.5) and
> the freshness-carrier rule (§4.6). It does not amend ToolBridge v0.1 (frozen at
> `8d3dc272efa5dd16af1292987950b8c18c5bfe75`).
>
> Companion documents: `X4_INTEGRATION_CONTRACT.md`, `X4_AUTHORITY_MATRIX.md`,
> `X4_ADVERSARIAL_PLAN.md`.

---

## 0. The one separation this document exists to preserve

```
"evidence is usable"   !=   "execution is permitted"
```

These are different questions owned by different layers. The adapter answers only the first. It
never answers the second, and no value in the tables below may be read as an execution permit.

---

## 1. Validation items (what the adapter MUST check before exposing anything)

Every item is mandatory. The adapter processes a snapshot as a whole: a structural failure rejects
the **entire** snapshot. There is no partial acceptance.

| ID | Validation | Rule | Reference |
|---|---|---|---|
| V-01 | Well-formed JSON | The bytes must parse as JSON and the top level must be an object (a mapping), not an array or scalar | `canonical.py:144-149` |
| V-02 | Digest verification | Recompute `"sha256:" + sha256(canonical_json(payload minus snapshot_digest))` and compare with `hmac.compare_digest`. Verification is **semantic**; it never hashes raw file bytes | `canonical.py:114-123`, `137-208` |
| V-03 | `snapshot_schema_version` | Exact equality with `"v0.1"` (RUL-2) | `version.py:11`; `builder.py:266-271` |
| V-04 | `descriptor_schema_version` | Exact equality with `"v0.1"` (RUL-2) | `version.py:10`; `builder.py:272-277` |
| V-05 | `normalization_version` | Exact equality with `"v0.1"` (RUL-2) | `version.py:12`; `builder.py:278-283` |
| V-06 | `toolbridge_version` | Recorded as provenance; **not** a gate (RUL-2). Must be a non-empty string | `version.py:9`; see §4.1 |
| V-07 | `secret_guard` invariant | `secret_guard` must be `false` and `secret_guard_reasons` must be `[]`. `secret_guard == bool(reasons)` is ToolBridge's derived invariant; `false` with non-empty reasons, or `true` with empty reasons, is an internal-invariant violation | `builder.py:255-256,560`; `canonical.py:226-276`; `SNAPSHOT_SPEC.md` §8 |
| V-08 | Duplicate identity | No `tool_id` may appear twice. ToolBridge resolves duplicates deterministically (lexicographically smallest canonical descriptor bytes, `registry.py:200-224`) and records `DUPLICATE_ID`; a snapshot reaching X4 containing a duplicate is malformed | `registry.py:200-224` |
| V-09 | Descriptor shape | Every `tools[]` element must carry all required `ToolDescriptor` keys with the correct types and `null` where the value is absent | `models.py:253-268` |
| V-10 | Capability term conformance | Every `tools[].capabilities[].capability` must be one of the eleven frozen terms (exact match — no case folding, no aliasing, no fuzzy match) **or** be declared unresolved by a matching top-level `unmapped_capabilities[]` entry keyed on `(source_type, source_id, tool_id, capability)`. A term outside the vocabulary **without** that declaration is non-conforming descriptor content ⇒ reject the whole snapshot (CASE A). A term **with** the declaration is accepted as unresolved evidence (CASE B). Never inferred, never mapped to a known term. **RUL-6 (frozen)** — this is the final ruling on the matter; `OPEN-1` is closed | `vocabulary.py:16-53`; `registry.py:233-264`; `X4_INTEGRATION_CONTRACT.md` §6.5, §15.2 |
| V-11 | Schema status | `normalization_status` must be one of exactly four values. `UNSUPPORTED`/`INVALID` must carry `normalized == null`. `UNSUPPORTED` may carry a truncated raw digest | `models.py:37-42`; `DOMAIN_MODEL.md:44-63` |
| V-12 | Availability vocabulary | `availability_status` must be one of four values; `reason` must be one of six values | `models.py:55-68` |
| V-13 | Source status vocabulary | `sources[].status` must be one of `OK/PARTIAL/FAILED/SKIPPED` — and must be kept distinct from availability | `registry.py:46-57` |
| V-14 | Issue vocabulary | Every `issues[].code` must be a defined `ErrorCode` member; `scope` must be `SOURCE` or `TOOL` | `errors.py:6-23`; `registry.py:60-64` |
| V-15 | Freshness absence | The payload must contain no time-like key. The adapter must not infer freshness from contents, mtime, size or ordering | `tests/test_m5_snapshot.py:413-439` |
| V-16 | `source_version` null | `null` is a legitimate value and MUST be preserved as `null`. No sentinel substitution, no field omission | `DECISIONS.md` A10 `KEEP_NULL` |
| V-17 | Closed key set | The key set is determined by the schema version (RUL-3). Every expected key must be present (all keys are always present; absence is expressed as explicit `null`, never omission). An unexpected **structural** key under a supported version is a contract violation | `SNAPSHOT_SPEC.md` §7; `builder.py:247-264`; `X4_INTEGRATION_CONTRACT.md` §6.2 |
| V-18 | Descriptive hint wire type | `determinism_hint` (`bool \| str \| null`), `network_requirement` (`str \| null`) and `filesystem_scope_hint` (`str \| null`) are validated **against their declared wire type only**. Non-nullness is **not** a failure. A value outside the declared type is an ordinary descriptor shape violation (V-09). A value inside the declared type is accepted as inert descriptive evidence | `models.py:265-267`; `AUTHORITY_BOUNDARIES.md` §3; see §4.3 |
| V-19 | Count consistency | `source_count` must equal `len(sources)` and `tool_count` must equal `len(tools)` | `builder.py:247-264` |
| V-20 | Ordering | `sources` sorted by `(source_type, source_id)`; `tools` by `tool_id`; `probes` by `(source_type, source_id, probe_id)`; `issues` sorted and semantically deduped | `SNAPSHOT_SPEC.md:122-159` |
| V-21 | Single read | The snapshot bytes are read exactly once; verification and evidence construction use that one parsed object. No second read, ever | `X4_INTEGRATION_CONTRACT.md` §5.2 |
| V-22 | No ToolBridge import | The adapter must not import the ToolBridge package. Consumption is the file contract only | D19; `ARCHITECTURE.md` §7 |
| V-23 | Unresolved capability evidence | `unmapped_capabilities[]` entries must be preserved as inert, explicitly-unresolved descriptive evidence (CASE B, **RUL-6**). They are never indexed, never mapped to a frozen term, never dropped, and their absence from a tool is never read as "the tool lacks that capability" | `registry.py:112-141,241-264`; `DOMAIN_MODEL.md` §5; `AUTHORITY_BOUNDARIES.md` §4 |
| V-24 | No authority from hints | The adapter must not use `effect_class_hint`, `determinism_hint`, `network_requirement` or `filesystem_scope_hint` for permission, execution, ranking, selection, safety or trust | `AUTHORITY_BOUNDARIES.md` §3; `X4_INTEGRATION_CONTRACT.md` §4.6 |

**Note on V-19 and V-20.** A count mismatch or an out-of-order array cannot occur in a snapshot
produced by ToolBridge v0.1 — the producer constructs both deterministically. They are checked
because X4 accepts a *file*, and a file can be produced by something other than the producer. The
check is a tamper/conformance detector, not a producer-bug detector.

---

## 2. Fail-closed matrix

Column meanings:

- **Accept?** — is the snapshot as a whole accepted?
- **Tool?** — is the tool projected into the adapter's evidence model?
- **Capability?** — is the capability binding projected?
- **Execution?** — may execution proceed to `ToolRuntime.authorize`?
  **Always `NOT X4'S DECISION`.** The adapter has no execution authority; this column exists only
  to make the non-answer explicit. It is never `YES` from X4 for any row. (Revision 1 called this
  column "the Permission Gateway"; no such type exists in Core — see
  `X4_INTEGRATION_CONTRACT.md` §2.1.)
- **Effect** — what the outcome does to Core's knowledge.
- **Diagnostic** — the structured diagnostic the adapter must emit.

| ID | Condition | Accept? | Tool? | Capability? | Execution? | Effect | Diagnostic |
|---|---|---|---|---|---|---|---|
| F-01 | Digest mismatch | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_DIGEST_MISMATCH` |
| F-02 | Unparseable / non-object JSON | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_PARSE_FAILED` |
| F-03 | Unknown `snapshot_schema_version` | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_VERSION_UNSUPPORTED` |
| F-04 | Unknown `descriptor_schema_version` | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_VERSION_UNSUPPORTED` |
| F-05 | Unknown `normalization_version` | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_VERSION_UNSUPPORTED` |
| F-06 | Guarded snapshot (`secret_guard = true`) | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_GUARDED` |
| F-07 | Guard invariant violated (`false`+reasons, or `true`+empty) | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_GUARD_INVARIANT` |
| F-08 | Missing required key | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_SHAPE_INVALID` |
| F-09 | Unexpected structural key under a supported version (RUL-3) | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_SHAPE_INVALID` |
| F-10 | Malformed `ToolDescriptor` (wrong type / missing sub-key) — includes a descriptive hint whose JSON type is outside its declared union | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_SHAPE_INVALID` |
| F-11 | Duplicate `tool_id` in the supplied snapshot | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_DUPLICATE_IDENTITY` |
| F-12 | Count mismatch (`source_count`/`tool_count` vs arrays) | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing | `X4_E_SHAPE_INVALID` |
| F-13 | **Non-`null` descriptive hint of the declared wire type** (`determinism_hint` / `network_requirement` / `filesystem_scope_hint`) | **YES** | **YES** | YES | NOT X4'S DECISION | Inert descriptive claim, preserved; no producer in v0.1 sets these, so this is a *future-producer* case, not a defect | `X4_I_DESCRIPTIVE_HINT_PRESENT` (informational) |
| F-14 | `availability_status = UNKNOWN` | YES | **YES** | YES | NOT X4'S DECISION | Tool described; reachability unproven | `X4_W_AVAILABILITY_UNKNOWN` |
| F-15 | `availability_status = UNAVAILABLE` | YES | **YES** | YES | NOT X4'S DECISION | Tool described; a probe failed to reach it | `X4_W_AVAILABILITY_UNAVAILABLE` |
| F-16 | `availability_status = DEGRADED` | YES | **YES** | YES | NOT X4'S DECISION | Tool described; partially reachable | `X4_W_AVAILABILITY_DEGRADED` |
| F-17 | `normalization_status = LOSSY` | YES | **YES** | YES | NOT X4'S DECISION | Schema evidence present but lossy; must not be treated as authoritative | `X4_W_SCHEMA_LOSSY` |
| F-18 | `normalization_status = UNSUPPORTED` | YES | **YES** | **YES** | NOT X4'S DECISION | Tool described; **no normalized schema exists** (`normalized = null`) | `X4_W_SCHEMA_UNSUPPORTED` |
| F-19 | `normalization_status = INVALID` | YES | **YES** | **YES** | NOT X4'S DECISION | Tool described; **no normalized schema exists**; source supplied malformed schema | `X4_W_SCHEMA_INVALID` |
| F-20 | **CASE A (RUL-6)** — `tools[].capabilities[].capability` outside the eleven-term vocabulary **and no matching `unmapped_capabilities[]` entry** | **NO** | NO | NO | NOT X4'S DECISION | Core learns nothing. The file asserts a capability the frozen vocabulary cannot express without declaring the gap | `X4_E_CAPABILITY_TERM_UNKNOWN` |
| F-21 | `BOUND_EXCEEDED` present in `issues[]` (RUL-4) | YES | **YES** | YES | NOT X4'S DECISION | The evidence set is **incomplete**: some tools were not retained. Completeness must not be claimed, and a missing tool must not be read as a nonexistent tool | `X4_W_BOUND_EXCEEDED` |
| F-22 | `SOURCE_UNAVAILABLE` present in `issues[]` | YES | **YES** | YES | NOT X4'S DECISION | At least one configured source contributed nothing. Absence of a tool is not evidence of its absence | `X4_W_SOURCE_UNAVAILABLE` |
| F-23 | `sources[].status = FAILED` or `SKIPPED` | YES | **YES** | YES | NOT X4'S DECISION | As F-22; `SKIPPED` in v0.1 is the `PROVIDER` not-implemented outcome | `X4_W_SOURCE_NOT_PROCESSED` |
| F-24 | `source_version = null` | YES | **YES** | YES | NOT X4'S DECISION | The source declared no version. Explicit absence, preserved as `null` | `X4_I_SOURCE_VERSION_ABSENT` (informational) |
| F-25 | Freshness requested by a consumer | **N/A** | — | — | NOT X4'S DECISION | The adapter has no freshness to give and must not manufacture any | `X4_E_FRESHNESS_UNAVAILABLE` |
| F-26 | **CASE B (RUL-6)** — `tools[].capabilities[].capability` outside the vocabulary **with** a matching `unmapped_capabilities[]` entry | YES | **YES** | **EVIDENCE ONLY, UNRESOLVED** | NOT X4'S DECISION | The tool is described and the unknown term is preserved as explicitly unresolved. It MUST NOT be read as "has no such capability" and MUST NOT be mapped to a known term | `X4_W_CAPABILITY_UNRESOLVED` |
| F-27 | `unmapped_capabilities[]` non-empty for a `tool_id` **not** present in `tools[]` (dropped by the D18 bounds, or a duplicate loser) | YES | — (that tool is absent) | **EVIDENCE ONLY, UNRESOLVED** | NOT X4'S DECISION | Unresolved source-declared evidence about a tool the snapshot does not retain. Preserved; never used to re-materialise the tool | `X4_W_CAPABILITY_UNRESOLVED` |
| F-28 | A consumer presents a freshness claim not bound to a `snapshot_digest` | **N/A** | — | — | NOT X4'S DECISION | The claim is not a freshness claim about any evidence and must not be produced or consumed | `X4_E_FRESHNESS_UNBOUND` |

### 2.1 Why the "YES" rows still fail closed

Rows F-13 … F-24 and F-26 … F-27 accept the snapshot. That is deliberate and is **not** a weakening:

- Rejecting the whole snapshot because one tool is `UNAVAILABLE` would discard valid evidence about
  every other tool — a loss of information, not a safety gain.
- None of these conditions can enable anything. Core's permission and execution authority is
  unaffected by whether a tool is described as available. An `AVAILABLE` tool is not executable
  unless it is in `ToolRuntime._handlers` and passes `authorize()`.
- **`BOUND_EXCEEDED` is the sharpest case (RUL-4).** The snapshot stays acceptable and the retained
  tools stay valid evidence, but the evidence set is **incomplete** — so "tool X is not in the
  snapshot" must never be read as "tool X does not exist". This is why the row accepts *and* carries
  a mandatory incompleteness warning.
- The dangerous direction is *silence*: reading `UNRESOLVED` as "no capability", reading a hint as
  a permission, or reading an incomplete evidence set as complete. Each such row therefore carries
  a mandatory warning diagnostic, and the affected claim is explicitly marked unresolved rather
  than defaulted.

### 2.2 The composition property

Because the adapter can only *withhold* tools from Core's knowledge, and Core denies any tool name
it does not recognise (`tools.py:145-146`), the following holds:

> No adapter failure mode can cause an execution that Core's own authority would have permitted
> only because of the failure. Adapter failure strictly reduces what Core knows.

This is why `X4_ADAPTER_AUTHORITY = NONE` is not merely a stylistic constraint — it is what makes
the seam safe to leave unimplemented.

---

## 3. Adapter obligations that are not per-field

| ID | Obligation |
|---|---|
| O-01 | Read the snapshot bytes exactly once; verify and construct evidence from that one parsed object |
| O-02 | Retain the verified `snapshot_digest` and carry it with the evidence set, so it is available as the long-task pin (`X4_INTEGRATION_CONTRACT.md` §11) |
| O-03 | Emit structured diagnostics with a code and the offending field path; never a bare boolean |
| O-04 | Preserve `null` as `null`; never omit a key that was present, never invent a value for one that was `null` |
| O-05 | Expose no `MUST_NOT_CROSS_X4` field (`probes[]`, `secret_guard_reasons`) in the evidence model |
| O-06 | Emit no `Observation`; register nothing with `ToolRuntime`; read no `permission_decision` field |
| O-07 | Provide no ranking, scoring, filtering-for-fitness, or tool proposal |
| O-08 | Import no ToolBridge package; depend on the file contract only |
| O-09 | Perform no second read of the snapshot file, at any point, for a given evidence set |
| O-10 | Treat `description`, `display_name`, `canonical_name` and all schema content as untrusted data: never executed, never rendered as instructions, never interpreted |
| O-11 | Preserve unresolved capability evidence as unresolved: never index it, never map it to a frozen term, never drop it, and never let its absence imply the capability is absent |
| O-12 | Let no descriptive hint (`effect_class_hint`, `determinism_hint`, `network_requirement`, `filesystem_scope_hint`) reach a permission, execution, ranking, selection, safety or trust decision |
| O-13 | Report explicit unavailability when the pinned evidence of a task cannot be supplied; never fall back to a different snapshot or to silent emptiness |

---

## 4. Review items (explicitly flagged, not silently frozen)

These are places where the draft makes a call that a reviewer should confirm or overturn. They are
called out rather than buried because each one could be wrong.

### 4.1 `toolbridge_version` is not a gate (V-06) — **operator-ruled, RUL-2**

X4 gates on the three wire versions by exact equality and records `toolbridge_version` as
provenance. Rationale: ToolBridge's own frozen bump rules make `PACKAGE_VERSION` a build
identifier that moves for code-only changes, while the schema and normalization versions move for
wire/normalization-semantics changes (`AGENTS.md`; `SNAPSHOT_SPEC.md` §6). Gating on the build
identifier would reject wire-compatible snapshots.

**Residual risk:** X4 thereby relies on ToolBridge's bump discipline. If a wire-affecting change
ever shipped without a schema-version bump, X4 would accept an incompatible snapshot. This residual
is accepted by the operator ruling rather than left open.

### 4.2 Closed key set (V-17 / F-09) — **operator-ruled, RUL-3**

Because the version rule is exact equality and every key is always present, the key set is closed,
so an unexpected structural key is a violation. Additive, forward-compatible extensions are
therefore rejected until a schema-version bump — which is the intended behaviour, and is now a
ruling rather than a review question. The definition of "structural key" is fixed in
`X4_INTEGRATION_CONTRACT.md` §6.2 so that schema *contents* are not mistaken for wire keys.

### 4.3 Descriptive hint fields (V-18 / F-13) — **rule corrected in revision 2**

`determinism_hint`, `network_requirement` and `filesystem_scope_hint` are declared in the frozen M1
model (`models.py:265-267`) and have no producer in v0.1, so they are always `null` in producer
output.

**Revision 1** treated a non-`null` value as a producer-conformance violation and rejected the whole
snapshot (V-18 / F-13 / X4-A17). **That rule is withdrawn.** It contradicted
`AUTHORITY_BOUNDARIES.md` §3, which freezes these fields as unverified descriptive evidence, and it
would have converted a statement about v0.1's producer coverage into a consumer-side gate that
breaks silently the moment a future producer legitimately populates a hint — with no wire change
and no version bump.

**Revision 2 rule:** a non-`null` value is **not** a failure; it is validated against its declared
wire type only, and if the type conforms it is preserved as inert descriptive evidence that MUST NOT
affect permission, execution, ranking, selection, safety or trust. A value outside the declared wire
type fails closed through the ordinary shape rule (V-09 / F-10), not through a hint-specific rule.

**Residual risk (much smaller):** the declared wire types are `bool | str | None` for
`determinism_hint` and `str | None` for the other two. Because the union admits strings, a future
producer could carry an arbitrary string. X4 accepts it as an opaque inert claim — which is the
correct treatment for descriptive evidence, and is why V-24 exists to forbid it acquiring authority.

### 4.4 `BOUND_EXCEEDED` marks incompleteness, not failure (F-21) — **operator-ruled, RUL-4**

The snapshot is accepted, the retained tools remain valid evidence, and the evidence set MUST be
marked incomplete. The alternative reading — reject — was considered and ruled out. ToolBridge's own
design has bounds breaches as diagnostics, never silent drops, and rejecting would discard valid
evidence about every retained tool.

Note the deliberate limit: X4 **cannot** quantify the shortfall. `reported_total_tools`,
`retained_total_tools` and per-source before/after counts live only in the producer's local
`RunReport` (`SNAPSHOT_SPEC.md:157-159`) and are not part of the seam. A consumer that needs to know
*how many* tools were dropped cannot learn it from the snapshot, and must not pretend to.

### 4.5 Diagnostic codes are proposals — **namespace now ruled (RUL-5)**

The `X4_*` code strings in §2 are the adapter's own vocabulary. ToolBridge's `ErrorCode` enum is
frozen and closed, and X4 must not add members to it. RUL-5 fixes the boundary: `X4_*` belongs to
the adapter namespace, `ErrorCode` stays untouched. The exact `X4_*` spellings remain the adapter's
to finalise; the *existence* of a distinct adapter namespace does not.

Codes introduced or changed in revision 2:

| Code | Kind | Meaning |
|---|---|---|
| `X4_E_CAPABILITY_TERM_UNKNOWN` | reject | CASE A: descriptor capability term outside the vocabulary with no matching declaration |
| `X4_W_CAPABILITY_UNRESOLVED` | warn | CASE B: unresolved capability evidence preserved |
| `X4_I_DESCRIPTIVE_HINT_PRESENT` | informational | A descriptive hint carries a declared-type non-`null` value |
| `X4_E_FRESHNESS_UNBOUND` | refuse | A freshness claim not bound to a `snapshot_digest` |
| ~~`X4_E_CONFORMANCE`~~ | **removed** | Revision 1's dead-field rejection code. No longer reachable — the rule it served is withdrawn (§4.3) |

### 4.6 Freshness carrier binding — **rule corrected in revision 2**

Revision 1 required a future freshness carrier to be "signed/digested inside the snapshot payload".
That is withdrawn: it would have made X4 amend the v0.1 wire format, which RUL-3's closed key set
rejects and which this phase must not do. The replacement rule is that any future freshness claim
MUST be bound to the exact `snapshot_digest` it describes
(`X4_INTEGRATION_CONTRACT.md` §9.1). The carrier is a Core-side choice requiring its own frozen
decision; the three candidates are listed there and none is authorised.

### 4.7 Unresolved capability declaration (V-10 / V-23, F-20 / F-26 / F-27) — **operator-ruled, RUL-6**

The CASE A / CASE B split is the **final operator ruling** on out-of-vocabulary capability terms, and
it closes the open question carried at revision 2 (`OPEN-1`).

```
RUL-6  = FROZEN
OPEN-1 = CLOSED
```

- **CASE A** — a descriptor term outside the eleven-term vocabulary with **no** matching
  `unmapped_capabilities[]` entry on `(source_type, source_id, tool_id, capability)`: reject the
  **whole** snapshot (`X4_E_CAPABILITY_TERM_UNKNOWN`).
- **CASE B** — the same term **with** that matching entry: accept the snapshot and preserve the term
  as **unresolved** descriptive evidence (`X4_W_CAPABILITY_UNRESOLVED`); never indexed as a known
  capability, never mapped to one, never inferred from, never used for permission or execution, and
  its absence never read as capability absence.

The **literal** reading — "any descriptor term outside the vocabulary ⇒ reject, regardless of
declaration" — is **not** the ruling and **does not remain open**. It would have made CASE B
unreachable and contradicted the frozen producer contract (`AUTHORITY_BOUNDARIES.md` §4;
`DOMAIN_MODEL.md` §5), under which a conforming v0.1 snapshot continues and records the gap.

**The dual representation is preserved, not normalised away.** In v0.1 the same unknown term
legitimately appears in `tools[].capabilities[]` **and** in `unmapped_capabilities[]` simultaneously
(§1 V-10; `X4_INTEGRATION_CONTRACT.md` §6.5.1). That declaration linkage is exactly what makes CASE B
conforming.

RUL-6 closes contract ambiguity only. It does not unblock execution binding and does not establish a
Core consumer, an identity binding, or a pinning/freshness carrier.

---

## 5. Non-conditions (things X4 must not treat as failures)

| Condition | Why it is not a failure |
|---|---|
| `source_version = null` | Explicit, ruled absence. A missing optional source-owned value is not an error |
| `unmapped_capabilities[]` non-empty **and declared** | Legitimate evidence of a source's vocabulary drift; the source becomes `PARTIAL`, which is a producer-side state. Preserved as unresolved evidence (CASE B) |
| `tools[].capabilities[]` carrying an out-of-vocabulary term **declared** in `unmapped_capabilities[]` | The producer recorded the gap; the term is preserved as unresolved evidence and never mapped |
| `determinism_hint` / `network_requirement` / `filesystem_scope_hint` non-`null` **within the declared wire type** | Descriptive claims, not structural defects (§4.3) |
| `issues[]` non-empty with `SOURCE` scope | Legitimate diagnostic; does not invalidate the tools that were retained |
| `sources` empty or `tools` empty | A valid scan of a machine with nothing to discover. Not an error |
| `probes[]` empty | Availability evidence is optional in v0.1; `NOT_PROBED` is a legitimate reason |
| Snapshot bytes not identical to a previous read | Semantic verification is the contract; byte identity was never promised by X4 |

---

## 6. Status

```
X4_EVIDENCE_CONTRACT         = FROZEN      (this matrix)
X4_EXECUTION_BINDING         = BLOCKED
X4_FULL_INTEGRATION_CONTRACT = BLOCKED
OPEN-1                       = CLOSED      (RUL-6, §4.7)
RUL-6                        = FROZEN
```

Frozen for the evidence-ingestion scope. The execution-binding scope stays blocked on the identity
binding (`X4_INTEGRATION_CONTRACT.md` §12) and on the absence of a Core-side consumer
(`X4_INTEGRATION_CONTRACT.md` §7.1). Ratification of the Core-side obligations in §3 remains
outstanding: project-0010 is read-only in this phase and may record it as **one** ADR referencing
this directory (RUL-1) — not as a second copy of this contract.

No operator question is carried forward from this matrix. `OPEN-1` (unmapped descriptor term,
literal vs declared) was **closed** at revision 3 by RUL-6 — see §4.7 and
`X4_INTEGRATION_CONTRACT.md` §15.2. The separate Core-side question
`CORE_QUESTION_PINNED_EVIDENCE_MANDATORY` (`X4_AUTHORITY_MATRIX.md` §4.5) remains open and is
**not** affected by RUL-6.
