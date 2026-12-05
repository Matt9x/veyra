# X4 INTEGRATION CONTRACT — ToolBridge → Veritas Core

> **STATUS (revision 3 — RUL-6 ratification, 2026-09-14)**
>
> ```
> X4_EVIDENCE_CONTRACT               = FROZEN      (this document, §10 scope X4-EVIDENCE)
> X4_EXECUTION_BINDING               = BLOCKED     (§10, §12)
> X4_FULL_INTEGRATION_CONTRACT       = BLOCKED     (never "FULL X4 FROZEN")
> CORE_EVIDENCE_CONSUMER             = NOT_ESTABLISHED  (§7.1)
> TOOL_IDENTITY_BINDING              = BLOCKING    (§12)
> READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION = NO   (§15)
> READY_FOR_X4_EXECUTION_INTEGRATION           = NO   (§15)
> OPEN-1                             = CLOSED      (RUL-6, §15.2)
> RUL-6                              = FROZEN      (§6.5, §15.2)
> ```
>
> Revision 3 ratifies the final operator ruling **RUL-6** (unresolved capability declaration), which
> closes `OPEN-1`. No "all unknown descriptor terms reject" interpretation remains open. Revision 2
> applied the earlier rulings and corrected the dead-field rule (§4.3), the unmapped-capability
> semantics (§6.5) and the freshness-carrier rule (§9.1). Revision 1 was DRAFT.
>
> This revision freezes the **evidence-ingestion** scope only; it does not freeze the full X4
> integration and does not authorise implementation. It does not amend ToolBridge v0.1: the frozen
> authority for v0.1 remains `DECISIONS.md` (D01–D20 + P0.1 closures) at commit
> `8d3dc272efa5dd16af1292987950b8c18c5bfe75`, which is untouched.
>
> Phase: design / contract only. Read-only against product code. No implementation.

---

## OPERATOR RULINGS (frozen 2026-09-14)

These six rulings are authoritative. Each is recorded verbatim in effect, and each is enforced
somewhere in this document or its companions. RUL-1 … RUL-5 were frozen at revision 2; **RUL-6 is
the final ruling** and was frozen at revision 3.

| ID | Ruling | Enforced in |
|---|---|---|
| **RUL-1** | **Document ownership.** The canonical X4 seam contract location is `project-0015-veritas-toolbridge/docs/x4/`. Future project-0010 material is **one Core-side ADR / ratification reference only**. The canonical contract MUST NOT be duplicated. | §13; `X4_AUTHORITY_MATRIX.md` §3 |
| **RUL-2** | **Version gates.** `snapshot_schema_version`, `descriptor_schema_version` and `normalization_version` are **exact** gates. `toolbridge_version` is **provenance only** and is **NOT** an acceptance gate. | §8; `X4_ACCEPTANCE_MATRIX.md` V-03…V-06 |
| **RUL-3** | **Key set.** A supported wire version has a **closed** key set. An unexpected **structural** key ⇒ **reject**. | §8; `X4_ACCEPTANCE_MATRIX.md` V-17, F-09 |
| **RUL-4** | **`BOUND_EXCEEDED`.** The snapshot remains **acceptable**; the retained tools remain **valid evidence**; the evidence set **MUST be marked incomplete**; and the **absence of a tool MUST NOT imply its nonexistence**. | §6.5; `X4_ACCEPTANCE_MATRIX.md` F-21 |
| **RUL-5** | **Diagnostics.** `X4_*` codes belong to the **adapter** namespace. The ToolBridge `ErrorCode` enum remains **untouched**. | `X4_ACCEPTANCE_MATRIX.md` §4.5 |
| **RUL-6** | **Unresolved capability declaration (final ruling; closes `OPEN-1`).** A `tools[].capabilities[].capability` term outside the frozen vocabulary is **rejected whole-snapshot** *only* when the snapshot carries **no matching** `unmapped_capabilities[]` entry keyed on `(source_type, source_id, tool_id, capability)` — **CASE A** ⇒ `X4_E_CAPABILITY_TERM_UNKNOWN`. A term **with** that declaration is **accepted** and preserved as **unresolved descriptive evidence** — **CASE B** ⇒ `X4_W_CAPABILITY_UNRESOLVED`; it is never indexed as a known capability, never mapped to one, never inferred from, never used for permission or execution, and its absence is never read as evidence of capability absence. The literal "all unknown descriptor terms reject" reading is **not** the ruling and **remains open no longer**. | §6.5, §15.2; `X4_ACCEPTANCE_MATRIX.md` V-10, V-23, F-20, F-26, F-27; `X4_ADVERSARIAL_PLAN.md` X4-A04, X4-A22, X4-A23 |

---

## 0. Baselines observed in this revision

### 0.1 Revision-3 ratification readback (re-observed 2026-09-14, revision 3)

Only facts actually re-read at revision 3 appear in this table.

| Item | Observed value | How observed |
|---|---|---|
| Veritas Core branch | `veritas-product` | `git status --short --branch` |
| Veritas Core HEAD | `fb739c04e2835b39f460b9fcc850e4c8624f4abf` | `git log -1 --format=%H` |
| Veritas Core subject | `feat(retrieval): route MemoryGraph recall through RetrievalPolicy` | `git log -1 --format=%s` |
| Veritas Core worktree | **CLEAN** | `git status --short --branch` → branch line only; no ` M` / `??` entries |
| `X1_READ_ONLY_INTEGRATION` | `CLOSED` | Core X1 read-only integration is committed at the HEAD above |
| `X1_AUTHORITATIVE_HEAD` | `fb739c04e2835b39f460b9fcc850e4c8624f4abf` | `git log -1 --format=%H` — same commit |
| ToolBridge product baseline | `8d3dc272efa5dd16af1292987950b8c18c5bfe75` | `git rev-parse HEAD` |
| ToolBridge tracked source | **unchanged** | `git status --porcelain` → `?? docs/` only |

The Core working tree that was **dirty at revision 2 has since been committed on the Core side**.
At revision 3 Core HEAD is `fb739c04…`, which is the direct child of the revision-2 commit
`793b9d5…`, and its tree carries exactly the three files that were uncommitted at revision 2
(`src/veritas/dailydriver.py`, `src/veritas/retrieval_policy_adapter.py`,
`tests/test_retrieval_policy_adapter.py`). The Core worktree is now **clean**, so X1 read-only
integration is `CLOSED` and the authoritative X1 head is that same commit.

**Consequence for how Core is described in this document.** Any X4 statement about Core now refers to
a **committed, clean** Core revision. It is *not* a statement about "an observed commit plus an
uncommitted working tree". The revision-2 caveat to that effect has been superseded.

**Testing provenance — stated per revision, not conflated:**

| Evidence | Scope | Result |
|---|---|---|
| Revision-2 full suite | `pytest -q`, whole ToolBridge suite, this host | 374 collected / 374 passing / 0 failures |
| Revision-3 bounded doc gates | `test_m0_contracts` + `test_m6_closure` (RUL-6 documentation gates) | 32 passing |

The **374-test figure is revision-2 evidence**. The full suite was **not** re-run during revision 3;
revision 3 re-ran only the two bounded documentation gates above. Revision 3 changed documentation
only — it added no product code — so the revision-2 product result is not re-labelled as fresh.

### 0.2 Historical revision-2 evidence (superseded — retained for the audit trail)

These values were read at revision 2. The Core rows are **no longer current** and are kept only to
show what the revision-2 reasoning was anchored to. Do **not** read them as statements about Core
today.

| Item | Value observed at revision 2 (historical) | Status now |
|---|---|---|
| ToolBridge branch | `main` | still current |
| ToolBridge HEAD | `8d3dc272efa5dd16af1292987950b8c18c5bfe75` | still current |
| ToolBridge subject | `test: close ToolBridge v0.1` | still current |
| ToolBridge worktree | clean apart from the untracked `docs/` tree | still current |
| Veritas Core branch | `veritas-product` | still current |
| Veritas Core HEAD | `793b9d5228b256111e380c826cf160e4d37d3c48` | **superseded** by `fb739c04…` |
| Veritas Core subject | `fix(verifier): require semantic proof before DONE` | **superseded** |
| Veritas Core worktree | **DIRTY** — ` M src/veritas/dailydriver.py`, `?? src/veritas/retrieval_policy_adapter.py`, `?? tests/test_retrieval_policy_adapter.py` | **superseded** — Core is clean at revision 3 |

At revision 2 the Core baseline was **not assumed** — it was read, and it was not clean. That
observation was correct *for revision 2*; it is preserved here as historical evidence only. The
revision-3 readback in §0.1 is the current one.

---

## 1. Mission and non-goals

**Mission.** Freeze the contract at the seam between the ToolBridge capability evidence plane and
Veritas Core, answering exactly: what crosses the seam, what does not, who owns each decision,
what validation happens at the adapter, what happens when evidence is missing/stale/invalid, and
what must never become permission or execution authority.

**Non-goals (this phase).** No Core adapter code. No ToolRuntime change. No Permission Gateway
change. No ToolBridge change. No MCP invocation. No provider integration. No task routing. No
ranking. No GUI. No production code in either repository. No reopening of ToolBridge M0–M6.

---

## 2. Authority constitution

Ownership is frozen as follows. Each row is anchored to an artefact, not to convention.

| Concern | Authoritative owner | Anchor |
|---|---|---|
| Capability evidence | **ToolBridge** | `AUTHORITY_BOUNDARIES.md` (ownership table); `PRODUCT_CHARTER.md` |
| Discovery / normalization / availability / provenance evidence | **ToolBridge** | `DOMAIN_MODEL.md`; `SNAPSHOT_SPEC.md` |
| Deterministic snapshot production | **ToolBridge** | `SNAPSHOT_SPEC.md` §4; `AGENTS.md` determinism rules |
| Permission (allow / deny / policy) | **Veritas Core — `src/veritas/tools.py::ToolRuntime.authorize`** | `tools.py:100`; `ARCHITECTURE-STATUS-MATRIX.md:43` |
| Execution | **Veritas Core — `src/veritas/tools.py::ToolRuntime`** (`call`, `tools.py:283`) | `tools.py:44,283`; `ARCHITECTURE-STATUS-MATRIX.md:43` |
| Task-side interpretation of evidence | **Veritas Core** | `AUTHORITY_BOUNDARIES.md`; `VERITAS-ARCHITECTURE-V1.md` |
| DONE / truth | **Veritas Core — `src/veritas/state.py::RunState.finish`** (`state.py:65`), only after `RuleVerifier.verify` returns `PASS` (`verifier.py:422`) | `state.py:65-71`; `ARCHITECTURE-INVARIANTS.md` I01/I03 |
| Canonical X4 seam contract document | **ToolBridge / project-0015 — `docs/x4/`** (operator ruling RUL-1) | This document; §13 |
| The X4 adapter | **NO authority of its own** | This document, §2.3 |

### 2.1 Correction to the assumed architecture (evidence-backed)

The phase brief describes the chain as `ToolBridge Snapshot → Veritas Core Adapter → Permission
Gateway → ToolRuntime`. Inspection of Core shows that **no `PermissionGateway` abstraction exists**.
The facts are:

- `ToolGateway` (`src/veritas/gateway.py:49`) is a *dispatch + audit* wrapper. Its module docstring
  calls it "the authority boundary between a foreign runtime and the workspace", but the class
  itself **decides nothing**: `dispatch()` forwards to `self.runtime.call(...)` (`gateway.py:65`).
- The permission decision is made in `ToolRuntime.authorize()` (`tools.py:100-166`), which
  `ToolRuntime.call()` consults before dispatch (`tools.py:286-288`).
- `gateway.py:63` sets `permission_decision = "ALLOW"` as a **hardcoded literal** in the audit
  payload. It is never computed, never updated when the runtime denies, and is present on every
  record including denials.

Therefore, for X4 purposes:

```
PERMISSION_OWNER = src/veritas/tools.py :: ToolRuntime.authorize
EXECUTION_OWNER  = src/veritas/tools.py :: ToolRuntime  (entry: call)
DONE_OWNER       = src/veritas/state.py :: RunState.finish  (PASS produced by RuleVerifier.verify)
```

**Hard rule arising from `gateway.py:63`:** the literal `permission_decision` field of a
`ToolGateway` audit record is **not** a permission decision and MUST NOT be read, forwarded,
cached, or presented as one by any X4 artefact. It is a constant string. Treating it as a decision
would manufacture an authority signal that Core never produced.

### 2.2 Agreement check

The brief requires `X4_CONTRACT_CONFLICT` if the two projects disagree on authority ownership.
They do not. ToolBridge assigns permission, execution and DONE to Core
(`AUTHORITY_BOUNDARIES.md`); Core assigns permission and execution to `ToolRuntime` and DONE to
`RunState.finish` after `RuleVerifier` PASS. The two are consistent; the brief's *layering
vocabulary* ("Permission Gateway") was imprecise, not the ownership. **No authority conflict is
declared.** The naming correction above is recorded so the contract does not freeze a layer that
does not exist.

### 2.3 The adapter

The adapter is **not** a second gateway and **not** a second runtime. It may parse, validate,
translate, reject invalid evidence, and expose typed evidence to Core. It may **not** approve,
deny, execute, rank, choose, plan, declare truth, or declare DONE.

---

## 3. What crosses the seam

### 3.1 Consumption mode: FILE (frozen)

```
SNAPSHOT_CONSUMPTION = FILE
```

Evidence:

1. `DECISIONS.md` **D19** (verbatim): *"X4 seam: future Core adapter consumes the snapshot FILE
   (tool_id, capabilities, availability, normalized schema, provenance digest); sketch only, zero
   code — DEFERRED."*
2. `ARCHITECTURE.md` §7: the Core adapter "reads the snapshot FILE (no import, no shared process)";
   *"The seam is the file format frozen in SNAPSHOT_SPEC.md; nothing else."*
3. `AGENTS.md`: ToolBridge must never import Core; `FORBIDDEN_IMPORT_ROOTS` includes `veritas`.
4. Core's `pyproject.toml:10` declares `dependencies = ["pydantic>=2.0,<3.0", "textual>=1.0"]` —
   **no sibling dependency**, and no ToolBridge package exists to import.
5. The 0014 precedent (`src/veritas/retrieval_policy_adapter.py:357`) *does* import its sibling as
   a gated Python package. That precedent is **not** transferable: it consumes a *retrieval
   evidence* seam that has no frozen file contract, whereas the ToolBridge seam has an explicit,
   frozen, file-based definition (D19 + `SNAPSHOT_SPEC.md`). Choosing PACKAGE here would contradict
   a frozen sibling decision; choosing FILE does not contradict anything in Core.

**Consequence (load-bearing, and easy to miss):** ToolBridge's frozen public surface
(`src/toolbridge/__init__.py:21-27`) exports **only** `__version__` and the four version constants.
No canonicalization or digest helper is public, and adding one would require deliberately changing
the T5 authority-surface allowlist — i.e. reopening a frozen v0.1 surface, which §14 forbids.
Therefore the **canonical-JSON + digest algorithm must be specified as contract text inside X4**,
so that Core can implement it independently and identically. See §5.

### 3.2 What does NOT cross the seam

ToolBridge v0.1 does not provide, and the adapter MUST NOT synthesise:

- freshness, timestamps, scan time, expiry, age, or any "as of" value;
- any permission, authorization, allow/deny, or policy verdict;
- any ranking, score, preference, recommendation, or "best tool" judgement;
- execution hints: argv, resolved executable paths, working directory, command lines;
- any trust level, confidence, verification status, or safety verdict;
- raw payload content (only digests, sizes, truncation flags, formats);
- full local paths or machine-path fingerprints;
- a tool identity binding to Core's executable tool names (see §12);
- provider adapter output (v0.1 `PROVIDER` yields `SKIPPED`, zero tools, `NOT_IMPLEMENTED`).

**Explicitly crossing, as inert descriptive evidence only** (corrected in revision 2 — the
revision-1 draft implied these were effectively absent): `effect_class_hint`, `determinism_hint`,
`network_requirement`, `filesystem_scope_hint`. See §4.3 and §4.6. These are **claims**, not
facts, and they carry no authority whatsoever.

---

## 4. The data seam: field classification

Each field of the frozen snapshot payload is assigned **exactly one** class. The seven classes:

| Class | Meaning at the seam |
|---|---|
| `IDENTITY` | Establishes *which* tool or source this evidence is about. Usable as a key. |
| `STRUCTURAL_CONTRACT` | Participates in acceptance/validation of the snapshot itself. |
| `DESCRIPTIVE_EVIDENCE` | An unverified claim made by the source or operator. **Never** a grant. |
| `AVAILABILITY_EVIDENCE` | What the producer observed about reachability. **Never** a grant. |
| `PROVENANCE_EVIDENCE` | Where the evidence came from and how it was canonicalised. |
| `DIAGNOSTIC_ONLY` | May be recorded in Core's own diagnostic log. Never exposed to a model, never an authority input. |
| `MUST_NOT_CROSS_X4` | Present in the snapshot, but must not be projected into the adapter's evidence model at all. The adapter may use it locally only to decide accept/reject. |

### 4.1 Top level (14 keys; all keys are always present, `null` is explicit)

| Field | Class |
|---|---|
| `snapshot_schema_version` | `STRUCTURAL_CONTRACT` |
| `descriptor_schema_version` | `STRUCTURAL_CONTRACT` |
| `normalization_version` | `STRUCTURAL_CONTRACT` |
| `toolbridge_version` | `PROVENANCE_EVIDENCE` (RUL-2: never a gate) |
| `source_count` | `DIAGNOSTIC_ONLY` |
| `tool_count` | `DIAGNOSTIC_ONLY` |
| `secret_guard` | `STRUCTURAL_CONTRACT` (acceptance gate) |
| `secret_guard_reasons` | `MUST_NOT_CROSS_X4` |
| `sources` | container — see 4.2 |
| `tools` | container — see 4.3 |
| `probes` | `MUST_NOT_CROSS_X4` (whole array, all subfields) |
| `unmapped_capabilities` | `DESCRIPTIVE_EVIDENCE` **(unresolved)** — see §6.5.1 |
| `issues` | `DIAGNOSTIC_ONLY` |
| `snapshot_digest` | `STRUCTURAL_CONTRACT` |

**Revision-2 change:** `unmapped_capabilities` was `DIAGNOSTIC_ONLY` in revision 1. That was wrong
for a contract that requires the adapter to *preserve unresolved evidence* and *emit a warning*:
a `DIAGNOSTIC_ONLY` field may never be projected. It is now `DESCRIPTIVE_EVIDENCE (unresolved)` —
it crosses, it is inert, and it is explicitly marked unresolved.

### 4.2 `sources[]`

| Field | Class |
|---|---|
| `source_type` | `IDENTITY` |
| `source_id` | `IDENTITY` |
| `status` | `DIAGNOSTIC_ONLY` |
| `tool_count` | `DIAGNOSTIC_ONLY` |
| `issue_count` | `DIAGNOSTIC_ONLY` |
| `unmapped_count` | `DIAGNOSTIC_ONLY` |
| `config_label` | `DESCRIPTIVE_EVIDENCE` |
| `declared_command_basename` | `DESCRIPTIVE_EVIDENCE` |

**`sources[].status` is explicitly `DIAGNOSTIC_ONLY` and is NOT availability.** It is the M3
registry *processing* state (`OK` / `PARTIAL` / `FAILED` / `SKIPPED`) and is a different vocabulary
from `AvailabilityStatus`. Collapsing them would be a semantic error.

### 4.3 `tools[]` (one `ToolDescriptor`)

| Field | Class | Declared wire type |
|---|---|---|
| `tool_id` | `IDENTITY` | `str` |
| `canonical_name` | `IDENTITY` | `str` |
| `source` (`source_type`, `source_id`) | `IDENTITY` | `SourceType`, `str` |
| `source` (`config_label`, `declared_command_basename`) | `DESCRIPTIVE_EVIDENCE` | `str \| null` |
| `descriptor_schema_version` | `STRUCTURAL_CONTRACT` | `str` |
| `display_name` | `DESCRIPTIVE_EVIDENCE` | `str \| null` |
| `description` | `DESCRIPTIVE_EVIDENCE` — **untrusted data; never an instruction, never rendered, never interpreted** | `str \| null` |
| `input_schema` | see 4.4 | `SchemaBlock \| null` |
| `output_schema` | see 4.4 | `SchemaBlock \| null` |
| `capabilities[]` | `DESCRIPTIVE_EVIDENCE` — see §6.5.1 | `CapabilityBinding[]` |
| `availability` | `AVAILABILITY_EVIDENCE` | `Availability` |
| `effect_class_hint` | `DESCRIPTIVE_EVIDENCE` (inert claim) | `EffectClass \| null` |
| `determinism_hint` | `DESCRIPTIVE_EVIDENCE` (inert claim) | `bool \| str \| null` |
| `network_requirement` | `DESCRIPTIVE_EVIDENCE` (inert claim) | `str \| null` |
| `filesystem_scope_hint` | `DESCRIPTIVE_EVIDENCE` (inert claim) | `str \| null` |
| `provenance` | see 4.5 | `Provenance \| null` |

Frozen vocabularies referenced above (exact values, no aliases):
`EffectClass` = `READ | WRITE | COMMAND | UNKNOWN`; `BindingOrigin` = `ADAPTER_DEFAULT | OPERATOR_MAP`;
`AvailabilityStatus` = `AVAILABLE | UNAVAILABLE | DEGRADED | UNKNOWN`;
`AvailabilityReason` = `PROBE_OK | PROBE_TIMEOUT | PROBE_FAILED | PROBE_MISSING | PROBE_PARTIAL | NOT_PROBED`.

The capability vocabulary is exactly eleven flat terms
(`src/toolbridge/registry/vocabulary.py:16-28`): `fs.read`, `fs.write`, `git.inspect`,
`git.modify`, `shell.execute`, `python.execute`, `node.execute`, `browser.navigate`, `search.web`,
`net.http`, `mcp.tool_invoke`. Membership is **exact match only** — no case folding, no aliasing,
no fuzzy or substring matching (`vocabulary.py:34-53`).

#### 4.3.1 Descriptive hint fields — corrected policy (replaces the revision-1 "dead-field rule")

`determinism_hint`, `network_requirement` and `filesystem_scope_hint` are **declared in the frozen
M1 model** (`src/toolbridge/domain/models.py:265-267`) but have **no producer anywhere in ToolBridge
v0.1**, so a conforming producer emits `null` for all three. That producer-coverage fact is **not**
a consumer-side conformance rule. The frozen contract is:

1. **A non-`null` value alone is NOT a conformance failure.** The snapshot is accepted.
2. **The value is validated against its declared wire type only** (§4.3 table): `determinism_hint`
   is `bool | str | null`; `network_requirement` and `filesystem_scope_hint` are `str | null`. A
   value whose JSON type falls outside the declared union is an ordinary descriptor shape
   violation and fails closed through the *existing* shape rules (V-09 / F-10) — not through a
   hint-specific rule.
3. **A value inside the declared wire type is preserved only as inert descriptive evidence** if it
   is projected at all. It is a claim, exactly like `effect_class_hint`.
4. **It MUST NOT affect permission, execution, ranking, selection, safety, or trust.** Not now, not
   through a future consumer that "improves" on the hint.

**Why the revision-1 rule is withdrawn.** Revision 1 derived a **whole-snapshot rejection** from
the sentence *"no current producer sets this field"* (V-18 / F-13 / X4-A17). That rule was wrong on
its own terms, for two independent reasons:

- It **contradicted frozen ToolBridge authority.** `AUTHORITY_BOUNDARIES.md` §3 freezes these exact
  fields as unverified descriptive evidence: *"`effect_class_hint = WRITE` neither allows nor
  denies execution. Veritas Core policy MUST treat these as unverified descriptive evidence only."*
  A consumer that rejects a snapshot because a *descriptive claim is present* is treating a claim as
  a structural defect, which is precisely the confusion §3 forbids.
- It **converted a producer-coverage accident into a consumer gate.** "No producer sets this field
  today" is a statement about v0.1's producer set, not about the wire contract. Enforcing it at the
  seam would have made the seam break the moment a future producer legitimately populated a hint —
  a false rejection with no wire change and no version bump, i.e. exactly the failure mode the
  closed-key-set rule (RUL-3) exists to prevent.

`V-18`, `F-13` and `X4-A17` are rewritten accordingly. ToolBridge v0.1 is **not** modified.

### 4.4 `input_schema` / `output_schema` (`SchemaBlock`)

| Field | Class |
|---|---|
| `normalization_status` | `STRUCTURAL_CONTRACT` |
| `normalized` | `STRUCTURAL_CONTRACT` |
| `unsupported_keywords` | `DIAGNOSTIC_ONLY` |
| `raw_digest` | `PROVENANCE_EVIDENCE` |
| `raw_size` | `PROVENANCE_EVIDENCE` |
| `raw_truncated` | `PROVENANCE_EVIDENCE` |
| `raw_format` | `PROVENANCE_EVIDENCE` |

`NormalizationStatus` = `NORMALIZED | LOSSY | UNSUPPORTED | INVALID` — four values, and no fifth
value may ever be introduced. `UNSUPPORTED` and `INVALID` never carry a normalized object;
`UNSUPPORTED` may carry a truncated raw digest (`raw_truncated = true`).

### 4.5 `provenance`

| Field | Class |
|---|---|
| `source_type`, `source_id` | `IDENTITY` |
| `normalization_version` | `STRUCTURAL_CONTRACT` |
| `raw_digest` | `PROVENANCE_EVIDENCE` |
| `source_version` | `PROVENANCE_EVIDENCE` |
| `raw_size` | `PROVENANCE_EVIDENCE` |
| `raw_truncated` | `PROVENANCE_EVIDENCE` |
| `raw_format` | `PROVENANCE_EVIDENCE` |

`source_version` is **source-owned optional data** (ruling `A10_VERSION_UNKNOWN_RULING = KEEP_NULL`).
Declared version ⇒ that exact sanitised string. Not declared ⇒ `null` **with the key still
present**. ToolBridge never synthesises a sentinel, and a version probe's stdout is never parsed
into it. X4 inherits this: the adapter MUST preserve `null` as `null` and MUST NOT substitute
`"UNKNOWN"`, `"VERSION_UNKNOWN"`, or any other string.

### 4.6 The forbidden inferences (extended in revision 2)

Six classes of field are **evidence only** and MUST NOT be treated as permission grants, execution
authorisations, selection inputs, safety verdicts, or trust signals:

1. `effect_class_hint` — `WRITE` neither allows nor denies anything.
2. `capabilities[]` — a capability binding states what a tool is *declared* to do.
3. `availability` — `AVAILABLE` means a probe observed reachability; it does not authorise a run.
4. `determinism_hint` — a claim about reproducibility; it authorises nothing and forbids nothing.
5. `network_requirement` — a claim about network use; it neither permits nor blocks a call.
6. `filesystem_scope_hint` — a claim about filesystem reach; it neither permits nor blocks a read
   or a write.

Core policy **may** be informed by capability evidence. Capability evidence can never itself
authorise execution. These are separate questions and MUST NOT be collapsed.

---

## 5. Digest, integrity and TOCTOU

### 5.1 The algorithm (frozen wire text; Core must implement it identically)

```
canonical_json_bytes(obj) = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode("utf-8")   # no BOM
semantic_payload(payload) = {k: v for k, v in payload.items() if k != "snapshot_digest"}
snapshot_digest           = "sha256:" + sha256(canonical_json_bytes(semantic_payload(payload)))
snapshot file bytes       = canonical_json_bytes(payload) + b"\n"            # exactly one LF
```

Reference implementation (ToolBridge-internal, not public):
`src/toolbridge/snapshot/canonical.py:91-123`.

Two properties matter at the seam:

- The digest is **non-self-referential**: the `snapshot_digest` field is removed before
  canonicalisation, so the digest can never be an input to itself.
- Verification is **semantic, not byte-level**. It re-parses, re-canonicalises and recomputes. A
  file whose bytes differ but whose *semantics* are identical (key order, whitespace, trailing
  newline) still verifies. A digest check therefore says nothing about byte identity, and **must
  not be used as one**.

### 5.2 TOCTOU rule (frozen)

```
read bytes ONCE  →  parse ONCE  →  verify the parsed object's semantic digest
                 →  construct immutable adapter evidence from THAT SAME parsed object
                 →  retain the verified snapshot_digest alongside it
```

Rules:

1. **Exactly one read.** The adapter reads the snapshot file bytes once. It does not verify a path
   and then re-open it.
2. **Verify the object, not the path.** Verification operates on the parsed payload from that one
   read. No second file read occurs at any point in the adapter's lifetime for a given evidence set.
3. **The verified digest is retained** and travels with the evidence set, so downstream consumers
   can state *which* recorded state they reasoned about.
4. **No lazy re-reads.** If a consumer needs a different snapshot, that is a new evidence set,
   obtained by a new single read and a new verification. Silent re-reads are forbidden.
5. **File mtime, size, inode and path are never semantic evidence.** They may not be used to infer
   freshness, ordering, or identity.

This closes X4-A09 (snapshot swapped after verification): there is no window, because there is no
second read.

**This is also the mechanism the long-task pinning rule in §11 builds on.** The retained digest is
what a task pins.

---

## 6. Acceptance: versions, key set, bounds, and unresolved capability evidence

### 6.1 Version compatibility (RUL-2, frozen)

```
VERSION_COMPATIBILITY_RULE = EXACT EQUALITY on the three wire versions; toolbridge_version is
                             recorded evidence, not a gate.
```

| Version | Value | Gate? |
|---|---|---|
| `snapshot_schema_version` | `"v0.1"` | **Yes — exact equality** |
| `descriptor_schema_version` | `"v0.1"` | **Yes — exact equality** |
| `normalization_version` | `"v0.1"` | **Yes — exact equality** |
| `toolbridge_version` | `"0.1.0"` | No — `PROVENANCE_EVIDENCE` |

"Accept any newer version" is forbidden. There is no compatibility *set* in X4 v0.1 — a future
version is accepted only by a new frozen X4 decision.

`toolbridge_version` is deliberately **not** a gate. ToolBridge's own frozen bump rules
(`AGENTS.md`, `SNAPSHOT_SPEC.md` §6) make `PACKAGE_VERSION` a package-build identifier that moves
for code changes, while the two schema versions and `normalization_version` move only for
wire/normalization-semantics changes. Gating on the build identifier would reject wire-compatible
snapshots.

### 6.2 Closed key set (RUL-3, frozen)

Because the version rule is exact equality and every key is always present, the **key set is
closed**: the schema version fully determines which keys exist, and every key is always present.
An unexpected key under a supported version is therefore a contract violation, not an extension.
See X4-A16.

"Structural key" means a key at a position the schema defines as a fixed-shape mapping: the
top level, a `sources[]` element, a `tools[]` element, a `probes[]` element, an `unmapped_capabilities[]`
element, an `issues[]` element, a `SchemaBlock`, and a `provenance` object. The *contents* of
`input_schema.normalized` and of a raw schema are declared-schema data, not structural keys, and
are governed by the M2 normalization contract instead.

### 6.3 `BOUND_EXCEEDED` (RUL-4, frozen)

When `issues[]` carries `BOUND_EXCEEDED`:

- the snapshot **remains acceptable**;
- the **retained tools remain valid evidence**;
- the evidence set **MUST be marked incomplete** by the adapter;
- **the absence of a tool MUST NOT imply its nonexistence.**

The adapter cannot even quantify the shortfall: boundary arithmetic (`reported_total_tools`,
`retained_total_tools`, per-source before/after) lives only in the producer's local `RunReport` and
is deliberately **not** part of the seam. X4 must not pretend to know how many tools were dropped.

### 6.4 Adapter diagnostic namespace (RUL-5, frozen)

`X4_*` codes belong to the adapter's own diagnostic surface. ToolBridge's `ErrorCode` enum is frozen
and closed; X4 MUST NOT add members to it, and MUST NOT re-use its members as X4 diagnostics. The
two namespaces are disjoint by construction.

### 6.5 Capability conformance and unresolved capability evidence (corrected in revision 2)

Revision 1 conflated two distinct situations under one rule ("a term outside the vocabulary ⇒
UNMAPPED, accept"). They are now separated explicitly. Both are decidable on a v0.1 file, and the
distinguishing fact is **whether the snapshot declares the gap**.

#### 6.5.1 The producer's actual behaviour (measured, not assumed)

In ToolBridge v0.1 an out-of-vocabulary capability term appears in **both** places at once:

- it stays on the descriptor, in `tools[].capabilities[].capability` — the M1
  `CapabilityBinding.capability` field is an **unvalidated** `str`
  (`src/toolbridge/domain/models.py:232-235`), the registry filters the term only for *indexing*
  (`src/toolbridge/registry/registry.py:233-239`) and the snapshot projects the descriptor verbatim
  (`tools = retained`, `src/toolbridge/snapshot/builder.py:563`);
- and it is recorded at top level in `unmapped_capabilities[]` as an `UnmappedCapability`, collected
  from **all** submitted candidates (`registry.py:241-264`).

Measured on this host at the frozen baseline (one descriptor carrying `fs.read` and `fs.delete`):

```
tools[0].capabilities = [{'capability': 'fs.delete', ...}, {'capability': 'fs.read', ...}]
unmapped_capabilities  = [{'source_type': 'cli', 'source_id': 'demo',
                           'tool_id': 'tb:cli:demo:echo', 'capability': 'fs.delete', ...}]
sources[0].status      = PARTIAL   (unmapped_count = 1)
```

So the two arrays are **two views of one fact**, and a conforming v0.1 snapshot populates both. This
is also what frozen authority requires: `AUTHORITY_BOUNDARIES.md` §4 rules that a capability outside
the frozen vocabulary is "record[ed] as UNMAPPED evidence, not indexed" with "Snapshot continues?
**YES**", and `DOMAIN_MODEL.md` §5 rules that "unknown names from sources are recorded as UNMAPPED
evidence in the snapshot, never indexed".

#### 6.5.2 CASE A — a descriptor term that is not declared unresolved

A `tools[].capabilities[].capability` value outside the frozen eleven-term vocabulary **with no
matching `unmapped_capabilities[]` entry** is **NON-CONFORMING ToolDescriptor content**. The file
asserts a capability the frozen vocabulary cannot express and did not declare the gap. Result:

```
CASE_A_RESULT = REJECT WHOLE SNAPSHOT   (diagnostic X4_E_CAPABILITY_TERM_UNKNOWN)
```

The match key is `(source_type, source_id, tool_id, capability)` — the identity of the unresolved
fact. `binding_origin` and `evidence` are descriptive and are not part of the conformance key.

#### 6.5.3 CASE B — declared unresolved evidence

Top-level `unmapped_capabilities[]` entries, and descriptor terms that **do** have a matching entry,
are **unresolved source-declared capability evidence** — a valid ToolBridge outcome. Result:

```
CASE_B_RESULT = ACCEPT snapshot
                preserve the unresolved evidence as inert DESCRIPTIVE_EVIDENCE
                emit a warning
                NEVER infer a known capability from it
                NEVER interpret its absence as proof that the capability is absent
```

The unresolved entry is **not** indexed, **not** mapped to a frozen term, and **not** dropped. A
tool whose descriptor carries a declared-unresolved term is projected with that term marked
unresolved; a consumer MUST NOT read the tool as "has no such capability".

#### 6.5.4 Why the separation is drawn here — ruled by RUL-6, and closed

The separation is drawn on *declaration*, not on *which array the term sits in*, because in v0.1 the
term always sits in both. A rule that keyed on "term present in `tools[].capabilities[]`" alone
would reject **every** snapshot with vocabulary drift — including snapshots that
`AUTHORITY_BOUNDARIES.md` §4 and `DOMAIN_MODEL.md` §5 require to continue — and would make CASE B
unreachable. That would be an `X4` rule contradicting frozen ToolBridge producer authority, which
AGENTS.md forbids this project from doing silently.

**This reading was carried as operator question `OPEN-1` and is now settled by RUL-6, which is
frozen** (see the ruling table above and §15.2). RUL-6 rules the **declared** reading: CASE A
applies only to a descriptor term the snapshot does **not** declare in `unmapped_capabilities[]`.
The literal form — "any descriptor term outside the vocabulary ⇒ reject, regardless of declaration"
— is **not** the ruling and **no longer remains open**; it would have contradicted the frozen
producer contract at `AUTHORITY_BOUNDARIES.md:45` and `DOMAIN_MODEL.md:73-74`.

```
RUL-6  = FROZEN
OPEN-1 = CLOSED
```

---

## 7. Adapter output model

The adapter MUST NOT hand Core a raw ToolBridge JSON dictionary. It produces a small, typed,
read-only evidence model.

**Normative at the semantic level; non-normative at the naming level.** The *content and
prohibitions* below are frozen. The *type and field names* are a Core-side implementation choice:
any naming that carries the same semantics conforms. This is deliberate — the seam is the file
format, not a Python symbol table, and freezing names here would export ToolBridge's vocabulary
into Core's namespace for no benefit.

| Required element (semantics frozen) | Purpose |
|---|---|
| Evidence-set container | Carries the verified `snapshot_digest`, the accepted versions, the tool evidence, and the adapter's diagnostics. |
| Tool evidence, one per tool | Identity, descriptive evidence, availability evidence, schema evidence, provenance evidence. |
| Capability evidence, one per binding | Capability term, binding origin, evidence string, **and an explicit `resolved` marker** (frozen term vs declared-unresolved). |
| Schema evidence, one per schema block | Normalization status, normalized object or absent, provenance fields. |
| Provenance evidence, one per record | `source_version` preserved as absent when absent. |
| Structured diagnostic | An accept/warn/reject diagnostic with a code and the offending field path. |

Requirements on the model:

- immutable / read-only where practical;
- carries **no** permission decision, **no** execution callback, **no** hidden ranking, **no**
  freshness claim;
- carries the **pinned-eligible** `snapshot_digest` as a first-class member (§11);
- carries **no** unresolved capability evidence as a known capability — unresolved entries are
  marked unresolved and are never indexed or mapped;
- does not require a ToolBridge runtime dependency — it is constructed from the file contract only;
- never exposes `MUST_NOT_CROSS_X4` fields.

### 7.1 Core-side consumer: `NOT ESTABLISHED` (explicit)

Core has **no existing type for tool evidence**. Its tool surface is two compile-time constants:
`ToolRuntime._definitions` / `_handlers` (`tools.py:47-56`, `85-94`) and `_TOOL_INVENTORY`
(`context_compiler.py:349-358`), keyed by exact tool *name*. A search of Core's `src/` for
`catalogue` / `catalog` / `external tool` / `tool evidence` / `EvidenceSet` returns **no matches**,
and `tool_id` appears **nowhere** in Core. The 0014 precedent's output target
(`RecallOutcome` → Z3 `recalls: list[str]`) is a *retrieval evidence* shape and does not fit.

There is **no injection point** in Core for an external tool catalogue today. This fact is preserved
rather than worked around:

```
CORE_EVIDENCE_CONSUMER = NOT_ESTABLISHED
```

**What this does and does not block (the distinction is load-bearing):**

| Question | Answer |
|---|---|
| Does it block implementing the **evidence model** itself? | **No.** The evidence model is defined entirely by the file contract. Parsing, verifying, validating and projecting a snapshot file is self-contained; it can be built and exercised against fixture files with no Core consumer. |
| Does it block **meaningful product integration**? | **Yes.** Nothing in Core reads the evidence, so an implemented adapter would have no caller, no effect on any task, and no observable product behaviour. |
| Does it authorise creating an injection point? | **No.** Creating one is a Core-side design act requiring its own frozen decision. X4 must not create, sketch, or pre-shape it. |

X4 v0.1 therefore freezes the evidence model and the acceptance rules, but it does **not** connect
them to any Core consumer. That is expected for a contract-freeze phase, and it is one of the two
reasons `READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION = NO` in §15.

---

## 8. Selection and permission separation

Frozen sequence — the adapter appears only as a lookup:

```
Task / Core reasoning
    -> evidence lookup from the X4 adapter      (read-only, deterministic, non-authoritative)
    -> candidate tool identified by existing Core logic
    -> ToolRuntime.authorize()                  (PERMISSION_OWNER)
    -> ToolRuntime.call()                       (EXECUTION_OWNER)
    -> RuleVerifier.verify() -> RunState.finish() (DONE_OWNER)
```

The adapter MUST NOT implement `best_tool()`, `select_tool()`, `choose_tool()`, `recommend_tool()`
or `rank_tools()`.

X4 v0.1 permits only **key-addressed lookup** — return the evidence for a given `tool_id`, or
nothing. Lookup is deterministic, total-order-free, and has no notion of preference, so it is
provably non-authoritative. Anything that orders, scores, filters for fitness, or proposes a tool
for a task is outside X4 v0.1 and would require its own frozen decision.

**No ranking or selection surface may ever be added** — and none exists in either project to borrow
(`X4_AUTHORITY_MATRIX.md` row 19).

### 8.1 Fail-closed composition (why absence is safe)

When the adapter excludes a tool, Core simply does not know it exists. Core's own authority then
denies it: `ToolRuntime.authorize()` returns `DENIED / INVALID_ARGUMENT` for any name not in
`_handlers` (`tools.py:145-146`). The adapter's fail-closed behaviour therefore composes with Core's
existing unknown-tool denial — the adapter never has to deny anything itself, which is exactly why
it needs no authority.

---

## 9. Freshness

```
FRESHNESS_SOURCE = NONE. The snapshot is time-free by construction and X4 invents no substitute.
```

`RegistrySnapshot` contains no timestamps, no run ids and no local paths
(`DOMAIN_MODEL.md:111`; `SNAPSHOT_SPEC.md:8`), and this is enforced by
`tests/test_m5_snapshot.py:413-439`. `observed_at` and `run_id` exist only in the local
`RunReport`, which is not part of the seam.

Rules:

1. The adapter MUST NOT derive freshness from snapshot contents, from the file's mtime, from file
   size, or from ordering.
2. A snapshot is evidence of **a recorded state**, never a claim about **the current state**.
3. Any freshness requirement is a **Core-side** requirement and must be satisfied by an explicitly
   authorised carrier, frozen in a separate decision. `TEST_PLAN.md` already defers
   "X4-level freshness policy" (risk A13); this contract keeps it deferred rather than inventing it.

### 9.1 Future freshness carriers — binding rule (corrected in revision 2)

**Withdrawn (revision 1, §9 rule 4):** *"If a future decision adds a freshness carrier, it must be
signed/digested inside the snapshot payload."*

That rule is withdrawn. It required a future freshness carrier to be **physically inserted into the
ToolBridge snapshot payload**, which would make X4 amend the v0.1 wire format — the exact thing this
phase must not do, and which RUL-3's closed key set would reject anyway.

**Frozen replacement:**

```
FUTURE_FRESHNESS_BINDING = any future freshness claim MUST be bound to the exact
                           snapshot_digest it describes.
```

A freshness claim that is not bound to a specific `snapshot_digest` is not a freshness claim about
any evidence and MUST NOT be produced or consumed. The binding is what makes the claim answerable:
"the state identified by *this* digest was observed at *this* time."

Candidate future owners — **listed for completeness only; no choice among them is authorised by
this contract**:

1. a **Core-side evidence envelope** that pairs a digest with a Core-observed time;
2. **task/session metadata** that records when a task obtained the evidence;
3. an **execution-time reality check** that re-probes the tool at the moment of use (which is
   availability evidence, not freshness evidence, and would need its own frozen decision).

Any of the three requires its own frozen decision naming the carrier, its owner, its failure
behaviour, and its binding to `snapshot_digest`. Until then:

```
FRESHNESS_SOURCE = NONE
FRESHNESS_CARRIER = NOT AUTHORISED
```

---

## 10. Scope split: X4-EVIDENCE vs X4-EXECUTION

The X4 integration is **two scopes**, not one. They must be evaluated, frozen and reported
separately.

### 10.1 X4-EVIDENCE (evidence ingestion)

```
snapshot FILE  ->  verify  ->  evidence set
```

Properties:

- read-only against the snapshot file;
- produces no model-visible metadata;
- performs no ranking and no selection;
- performs no execution binding;
- registers nothing with `ToolRuntime`;
- has no authority of its own (§2.3).

**Status: `X4_EVIDENCE_CONTRACT = FROZEN`.** Every input, rule, refusal and diagnostic of this
scope is specified in this document and `X4_ACCEPTANCE_MATRIX.md`. It is self-contained: it depends
on the file contract and on nothing in Core.

### 10.2 X4-EXECUTION (executable binding)

```
evidence set  ->  executable Core tool binding  ->  ToolRuntime.authorize  ->  ToolRuntime.call
```

Properties:

- requires an **identity binding** between a ToolBridge `tool_id` and a Core executable tool name —
  which does not exist and is `BLOCKING` (§12);
- requires a Core-side consumer to exist — which is `NOT_ESTABLISHED` (§7.1);
- would touch `ToolRuntime` registration, which `docs/adr/0003-tool-contract.md:27` gates behind a
  schema/effect/policy/error contract for any new tool.

**Status: `X4_EXECUTION_BINDING = BLOCKED`.**

### 10.3 Consequence for the gate

`X4_EVIDENCE_CONTRACT` freezes **independently** of `X4_EXECUTION_BINDING`. That is exactly the
preferred outcome, and it is not a claim that X4 is done:

```
X4_EVIDENCE_CONTRACT         = FROZEN
X4_EXECUTION_BINDING         = BLOCKED
X4_FULL_INTEGRATION_CONTRACT = BLOCKED
```

**Calling the full X4 integration "complete" because evidence ingestion is specified would be
false.** The integration's purpose is to make external capability evidence usable by Core; until an
identity binding and a consumer boundary exist, the frozen half describes evidence that nothing can
act on.

---

## 11. Long-task snapshot pinning (new in revision 2)

A Veritas task can run for a long time — hours, with many tool calls, sleeps and resumptions. A
snapshot file can be re-exported during that window. Without a pinning rule, the evidence a task
reasoned about at minute 5 could silently differ from the evidence it reasons about at minute 300.

### 11.1 The rule

```
TASK_SNAPSHOT_PINNING = once a Veritas task/session consumes X4 evidence, it pins
                        EXACTLY ONE snapshot_digest.
```

During the task:

```
silent replacement with a different snapshot_digest = FORBIDDEN
```

"Silent" means: without an explicit, recorded, task-visible event. A different digest is a
**different recorded state**; a task that swaps evidence mid-run without recording the swap has
changed the basis of its own reasoning invisibly.

The pinned value is the **verified** digest retained per §5.2 rule 3 — the digest of the exact
parsed object the evidence set was built from. It is not re-derived, not re-read, and not
re-verified against the file at a later time (that would be a second read, forbidden by §5.2).

### 11.2 Resumption

On resume, exactly three cases exist, and each has one permitted outcome:

| Case | Condition | Permitted outcome |
|---|---|---|
| **A** | the **same** pinned evidence set is available | resume **may reuse it** — the pinned digest is re-verified against the supplied bytes, and reuse is permitted only if the recomputed digest equals the pinned one |
| **B** | only a **different** snapshot is available | MUST NOT silently substitute. The task may not proceed on different evidence under the same pin. Any use of the new snapshot is a **new evidence set** with its own digest and its own explicit record |
| **C** | the pinned evidence is **unavailable** | X4 evidence is **explicitly unavailable**. The adapter says so; it does not fall back to whatever file happens to be present, and it does not fall back to "no evidence" silently |

Case C is a positive statement, not a null: the task's evidence dependency is **reported as
unmet**, so a Core-side consumer can distinguish "the tool catalogue said this tool is absent" from
"we could not read the catalogue at all". Those two must never be conflated (RUL-4's
absence-≠-nonexistence principle, applied to the whole evidence set).

### 11.3 What this section deliberately does NOT decide

**Whether a task must FAIL when its pinned evidence is unavailable is NOT decided here.**

Deciding it would require knowing that X4 evidence is *mandatory* for a task — i.e. that some
existing Core contract makes external capability evidence a precondition for progress or for DONE.
**No such contract has been found.** Core's permission and DONE authority
(`ToolRuntime.authorize`, `RunState.finish` after `RuleVerifier` PASS) reference tool *names* and
verification *proof*, not external evidence; a task with unavailable X4 evidence can still be
denied or approved entirely on Core's own terms.

So this is recorded as an explicit **Core-side question**, not answered by X4:

```
CORE_QUESTION_PINNED_EVIDENCE_MANDATORY = OPEN
  Q: does any Core contract make external capability evidence a precondition for
     task progress, task completion, or DONE?
  A (current, from inspection): NO such contract found.
  Consequence: X4 does not declare whole-task failure on missing pinned evidence.
  Until Core answers, the adapter reports explicit unavailability (§11.2 case C) and
  decides nothing else.
```

---

## 12. Identity binding blocker (new in revision 2)

### 12.1 The two identity spaces

| Plane | Identity | Evidence |
|---|---|---|
| ToolBridge capability evidence | `tool_id` = `tb:{source_type}:{source_id}:{encoded_canonical_name}` (M1, `DOMAIN_MODEL.md` §1) | `src/toolbridge/domain/models.py:253-268`; `domain/toolid.py` |
| Core executable tool | exact **`ToolRuntime` handler name** string, matched against a fixed table | `src/veritas/tools.py:47-56` (`_definitions`), `85-94` (`_handlers`), `145` (`name not in self._handlers`) |

The Core handler names are exactly eight: `list_files`, `read_file`, `search`, `apply_patch`,
`run_command`, `git_status`, `git_diff`, `run_tests`, plus two aliases (`list_directory`,
`search_files`; `tools.py:57`). The same eight names appear as a second hardcoded inventory,
`_TOOL_INVENTORY` (`context_compiler.py:349-358`).

### 12.2 Does any existing artefact establish a mapping?

**No.** Checked, not assumed:

- `tool_id` appears **nowhere** in Core's `src/` (grep: no matches).
- No Core module consumes a ToolBridge artefact (grep for `toolbridge` / `ToolBridge` /
  `snapshot_digest` / `CoreEvidenceSet` in `src/`: no matches; the only hits anywhere in Core are
  unrelated `runtime/bakeoff/` capture artefacts).
- Core's tool identity is a name string; ToolBridge's is a derived `tool_id` whose encoding is
  reversible back to `(source_type, source_id, canonical_name)` — a **different tuple** that
  contains a source identity Core has no notion of.
- ToolBridge deliberately carries **no** equivalence claim: `canonical_name` is descriptive
  evidence, and no ToolBridge document asserts it equals a Core tool name.

```
EXISTING_BINDING_CONTRACT = NONE
TOOL_IDENTITY_BINDING     = BLOCKING
```

### 12.3 The prohibition

```
canonical_name == Core tool name   -> FORBIDDEN (not a rule, not a heuristic, not a fallback)
any fuzzy / case-folded / aliased / prefix-matched name mapping -> FORBIDDEN
```

The tempting shortcut is `canonical_name == name`. It is not a solution:

- **It is not evidence.** No artefact states the two namespaces are the same namespace. String
  equality between two independently-authored identifiers is an assumption, not a binding.
- **It would import ToolBridge's source identity into Core's tool authority.** A `tool_id` is
  qualified by `(source_type, source_id)`; two sources can legitimately declare the same
  `canonical_name` and produce two distinct `tool_id`s that would collapse to one Core name.
- **It would silently widen Core's tool surface.** If a snapshot ever declared `apply_patch`, the
  equality rule would map it onto Core's real `apply_patch` handler — making a foreign claim about
  a name Core executes. `AUTHORITY_BOUNDARIES.md` §6 and Core's ADR-0003 both forbid that path
  being opened by convenience.

A binding decision, if ever needed, requires its **own frozen decision** naming the mapping source,
its authority, its collision semantics, and its failure behaviour. Until then the adapter performs
lookup by `tool_id` only, and `canonical_name` may be carried as evidence but MUST NOT be treated
as an equivalence claim.

**This is the single largest gap between the frozen evidence plane and a usable Core integration.
It is a reason to keep execution binding blocked, not a reason to invent a mapping.**

---

## 13. Document ownership and location (operator-ruled)

```
CANONICAL_X4_CONTRACT_LOCATION = project-0015-veritas-toolbridge/docs/x4/
PROJECT_0010_MATERIAL          = ONE Core-side ADR / ratification reference only
DUPLICATION                    = FORBIDDEN
```

These artefacts live at `project-0015-veritas-toolbridge/docs/x4/`. **This is now an operator
ruling (RUL-1), not a provisional choice.**

Findings that support the location:

- ToolBridge's twelve normative documents live **flat at the repository root** and are resolved by
  bare filename (`tests/test_m0_contracts.py:22-24`, `tests/test_m6_closure.py:42-55,714-718`).
  There is no `docs/` directory and no rule mandating or forbidding one.
- No frozen ToolBridge test enumerates markdown files, asserts an exact root entry set, or scans
  documents for unfinished markers: the marker scan is scoped to `SRC_ROOT.rglob("*.py")`
  (`tests/test_m6_closure.py:113-114,733-741`), and the document gates read an explicit 12-name
  tuple. Adding `docs/x4/` therefore breaks **no** gate — verified by inspection, not assumed.
- `.gitignore` does not exclude `docs/` (confirmed with `git check-ignore`).
- Packaging is unaffected: `[tool.setuptools.packages.find] where = ["src"]` and
  `testpaths = ["tests"]` (`pyproject.toml`).
- Ownership is not inverted by putting the contract here. The **seam itself is ToolBridge's frozen
  artefact**: D19 and `ARCHITECTURE.md` §7 state that the seam is the snapshot file format frozen
  in `SNAPSHOT_SPEC.md`, and nothing else. Documenting the consumption of ToolBridge's own frozen
  interface extends the owner's specification of it.
- Core is READ-ONLY in this phase, so no Core-side location was available.

**Revision-2 change:** revision 1 recorded this location as *provisional* because no written rule in
either repository assigned ownership of a cross-project integration contract. RUL-1 supplies that
rule. The location is now durable, and the revision-1 "Residual (requires an operator ruling to
become durable)" paragraph is **closed**.

**What project-0010 may contain:** **one** Core-side ADR (or equivalent ratification reference)
that records Core's acceptance of the obligations in `X4_ACCEPTANCE_MATRIX.md` and points at this
directory. It is a *reference*, not a second copy. If the two ever disagree, **this directory is
canonical**.

---

## 14. What this document does not do

- It does not freeze the full X4 integration. `X4_EVIDENCE_CONTRACT` is frozen; `X4_EXECUTION_BINDING`
  and `X4_FULL_INTEGRATION_CONTRACT` are **BLOCKED** (§10).
- It does not authorise implementation, MCP invocation, provider adapters, or task routing.
- It does not amend ToolBridge v0.1: commit `8d3dc272efa5dd16af1292987950b8c18c5bfe75` is untouched
  and remains the frozen baseline.
- It does not modify Veritas Core or any of projects 0011–0014.
- It does not reopen M0–M6.
- It does not create a Core-side injection point, consumer, or identity mapping.
- It does not decide whether a task fails when its pinned evidence is unavailable (§11.3).
- It does not reopen any previously accepted X4 rule (RUL-1 … RUL-5). RUL-6 closes `OPEN-1` only and
  settles nothing else (§15.2); it does not unblock execution binding, establish a Core consumer, or
  establish an identity/pinning/freshness carrier.

**PRODUCT_CODE_CHANGED = NO. 0010_CHANGED = NO. 0015_V0_1_REOPENED = NO.**
**X4_IMPLEMENTATION_STARTED = NO. M7_STARTED = NO.**

---

## 15. Gate

### 15.1 Outcome

```
OUTCOME A  (evidence ingestion fully specified; execution binding not)
```

```
X4_EVIDENCE_CONTRACT               = FROZEN
X4_FULL_INTEGRATION_CONTRACT       = BLOCKED

READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION = NO
READY_FOR_X4_EXECUTION_INTEGRATION           = NO
```

`READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION` is **NO** even though the evidence contract is
frozen, because the gate's own condition — *"a useful Core-side consumer boundary is exact"* — is
**not met**. There is no Core-side consumer boundary at all: `CORE_EVIDENCE_CONSUMER =
NOT_ESTABLISHED` (§7.1), no injection point exists, and no Core-side ratification has been obtained
(Core was read-only in this phase). A frozen evidence contract with no consumer is a specified
library, not an authorised integration step.

The three conditions that would have to hold before that flag could become `YES`:

1. a Core-side consumer boundary that is **exact** — a named consumer, its input type, and its
   call site;
2. a Core-side ratification of the obligations in `X4_ACCEPTANCE_MATRIX.md` (one ADR, per RUL-1);
3. ~~a frozen answer to `OPEN-1`~~ — **satisfied at revision 3**: RUL-6 is frozen and
   `OPEN-1 = CLOSED` (§15.2).

Condition 3 is now met; conditions 1 and 2 are not. The flag therefore stays **`NO`**: RUL-6 closes
contract ambiguity only and does not establish a consumer boundary or a Core-side ratification.

### 15.2 RUL-6 — unresolved capability declaration (frozen; `OPEN-1` CLOSED)

```
RUL-6  = FROZEN
OPEN-1 = CLOSED
```

For a capability term outside the frozen ToolBridge vocabulary:

```
CASE A
  term appears in tools[].capabilities[].capability
  AND there is NO matching unmapped_capabilities[] entry keyed on
      (source_type, source_id, tool_id, capability)
  RESULT:  REJECT WHOLE SNAPSHOT
           diagnostic class X4_E_CAPABILITY_TERM_UNKNOWN

CASE B
  term appears in tools[].capabilities[].capability
  AND there IS a matching unmapped_capabilities[] entry on that exact key
  RESULT:  ACCEPT snapshot
           preserve the term as unresolved descriptive evidence
           emit an unresolved-capability warning
           NEVER index it as a known capability
           NEVER map it to a known capability
           NEVER infer from it
           NEVER use it for permission
           NEVER use it for execution
           NEVER read absence as evidence of capability absence
```

`OPEN-1` asked whether the reject rule applied to *any* descriptor term outside the vocabulary or
only to an **undeclared** one. RUL-6 answers it: the rule is the **declared** reading above. The
literal "all unknown descriptor terms reject" interpretation **does not remain open**.

The measured producer fact that forced the question is **preserved, not "cleaned up"**: in ToolBridge
v0.1 the same unknown term legitimately appears in `tools[].capabilities[]` **and** in
`unmapped_capabilities[]` simultaneously (§6.5.1). That dual representation is exactly why CASE B is
conforming — the declaration linkage is the conforming signal, and
`(source_type, source_id, tool_id, capability)` is the match key.

RUL-6 closes `OPEN-1` only. It does not unblock `X4_EXECUTION_BINDING`, and it does not establish
`CORE_EVIDENCE_CONSUMER`, `TOOL_IDENTITY_BINDING`, the pinning carrier, or the freshness carrier. It
also does not change `READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION = NO` (§15.1).

### 15.3 What would unfreeze or extend this contract

| Trigger | Required action |
|---|---|
| A new ToolBridge wire/schema version | New frozen X4 decision; the closed key set (RUL-3) rejects it until then |
| Any change to the eleven-term capability vocabulary | New frozen X4 decision (the vocabulary is frozen by D05) |
| A Core-side consumer or injection point | New frozen X4 decision; §7.1 and §8 must be re-derived, not patched |
| An identity binding proposal | New frozen X4 decision (§12.3) |
| A freshness carrier | New frozen decision binding it to a `snapshot_digest` (§9.1) |
| A Core contract making X4 evidence mandatory | Answer `CORE_QUESTION_PINNED_EVIDENCE_MANDATORY` (§11.3) |
