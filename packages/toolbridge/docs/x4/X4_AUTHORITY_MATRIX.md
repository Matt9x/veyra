# X4 AUTHORITY MATRIX — concern ownership at the ToolBridge → Veritas Core seam

> **STATUS (revision 3 — RUL-6 ratification, 2026-09-14)**
>
> ```
> X4_EVIDENCE_CONTRACT = FROZEN      (this matrix, for the evidence-ingestion scope)
> X4_EXECUTION_BINDING = BLOCKED
> X4_FULL_INTEGRATION_CONTRACT = BLOCKED
> OPEN-1 = CLOSED                    (RUL-6; X4_INTEGRATION_CONTRACT.md §15.2)
> RUL-6  = FROZEN
> ```
>
> Revision 3 ratifies operator ruling **RUL-6** (unresolved capability declaration) and closes
> `OPEN-1` (§2.5). It changes no previously frozen rule and establishes **none** of the gaps in §4:
> `CORE_EVIDENCE_CONSUMER`, `TOOL_IDENTITY_BINDING`, the pinning carrier and the freshness carrier
> all remain `NOT ESTABLISHED` / `BLOCKING`. Revision 1 was DRAFT. Revision 2 applied the earlier
> operator rulings (see `X4_INTEGRATION_CONTRACT.md`, "OPERATOR RULINGS") and fixed the gap
> accounting: revision 1 advertised "the two NOT ESTABLISHED rows" while three concerns were unowned
> and two more were unestablished inside rows that looked established. Every unowned or unestablished
> item is listed in §4. It does not amend ToolBridge v0.1 (frozen at
> `8d3dc272efa5dd16af1292987950b8c18c5bfe75`).
>
> Companion documents: `X4_INTEGRATION_CONTRACT.md`, `X4_ACCEPTANCE_MATRIX.md`,
> `X4_ADVERSARIAL_PLAN.md`.

Every row below is anchored to an artefact. Where an owner could not be established from
authoritative material, the row says `NOT ESTABLISHED` rather than guessing — and every such row is
repeated in §4.

Legend for the two permission columns:

- **TB?** — may ToolBridge perform or expose this? (`YES` / `NO` / `EVIDENCE ONLY`)
- **AD?** — may the X4 adapter perform or expose this? (`YES` / `NO` / `EVIDENCE ONLY`)
- `EVIDENCE ONLY` means the layer may carry the datum as inert evidence, but may not act on it,
  decide with it, or present it as an authority signal.

---

## 1. Concern matrix

| # | Concern | Authoritative owner | Input | Output | TB? | AD? | Fail-closed behaviour |
|---|---|---|---|---|---|---|---|
| 1 | Capability evidence | **ToolBridge** | source payloads, operator config | `ToolDescriptor` set | YES | EVIDENCE ONLY | Unknown capability ⇒ UNMAPPED evidence + source `PARTIAL`; never silently dropped, never inferred, never mapped to a known term. The adapter refuses a whole snapshot only when the term is **undeclared** (RUL-6 CASE A); a **declared** term is preserved unresolved (CASE B) |
| 2 | Discovery evidence | **ToolBridge** | source enumeration | `sources[]`, `probes[]` | YES | EVIDENCE ONLY | Source failure ⇒ `SOURCE_UNAVAILABLE` + `FAILED`/`SKIPPED`; never a fabricated tool |
| 3 | Schema normalization | **ToolBridge** | raw schema text/JSON | `SchemaBlock` | YES | EVIDENCE ONLY | Malformed ⇒ `INVALID` with `normalized = null`; never a synthesised schema |
| 4 | Availability evidence | **ToolBridge** | bounded metadata probes | `availability` | YES | EVIDENCE ONLY | Timeout / launch failure ⇒ `UNAVAILABLE`; never `AVAILABLE` |
| 5 | Provenance evidence | **ToolBridge** | canonicalised raw payloads | digests, sizes, `source_version` | YES | EVIDENCE ONLY | Absent source version ⇒ explicit `null`, never a sentinel |
| 6 | Deterministic snapshot production | **ToolBridge** | recorded evidence state | snapshot file + digest | YES | EVIDENCE ONLY | Same recorded evidence state ⇒ byte-identical file; the adapter must not perturb this |
| 7 | Snapshot acceptance (validate / reject) | **X4 adapter** | snapshot file bytes | accept, or structured refusal | NO | **YES** | Reject the whole snapshot on any structural defect; never partially accept. An out-of-vocabulary capability term that the snapshot does **not** declare is such a defect (RUL-6 CASE A) |
| 8 | Evidence translation to Core types | **X4 adapter** | accepted payload | the adapter's evidence model | NO | **YES** | Translate only; never reinterpret, never enrich, never fill gaps |
| 9 | Permission: allow / deny / policy | **`src/veritas/tools.py::ToolRuntime.authorize`** (`tools.py:100`) | tool name, args, `allow_writes`, `allow_commands`, repo root | `None` (no refusal) or `Observation(status=DENIED, error_class=…)` | NO | **NO** | Unknown name ⇒ `DENIED / INVALID_ARGUMENT` (`tools.py:145-146`); policy refusal ⇒ `DENIED / POLICY_DENIED` (`tools.py:147-150`) |
| 10 | Path confinement / scope | **`src/veritas/tools.py::_resolve_path`** (`tools.py:347-358`) | candidate path, repo root | resolved path or `PermissionError` | NO | **NO** | Escape or absolute path ⇒ refused |
| 11 | Sensitive-target denial | **`src/veritas/tools.py::_is_sensitive_path`** (`tools.py:802-810`) | path | boolean | NO | **NO** | `.env*`, `*.pem/.key/.p12/.pfx`, `secret/credential/password/token` ⇒ refused |
| 12 | Execution | **`src/veritas/tools.py::ToolRuntime`** (`tools.py:44`; entry `call`, `tools.py:283`) | `(name: str, args: dict)` | `Observation` | NO | **NO** | No approval token exists in code; the only gates are the four preconditions in rows 9–11 |
| 13 | Tool dispatch + audit | **`src/veritas/gateway.py::ToolGateway`** (`gateway.py:49`) | `(name, args)` | audit payload dict | NO | **NO** | Forwards to `runtime.call` (`gateway.py:65`); decides nothing |
| 14 | Actionability discipline (G7 read-only gate) | **`src/veritas/runner.py`** (`runner.py:422-452`) | observation history | `Observation(status=DENIED, error_class="ACTIONABILITY_GATE")` | NO | **NO** | Not a permission decision; a separate DENIED namespace |
| 15 | Task-side interpretation of evidence | **Veritas Core** — owner established; **consumer `NOT ESTABLISHED`** (§4.4) | TaskSpec, observations, evidence | Core's own reasoning state | NO | EVIDENCE ONLY | No tool-catalogue consumer exists in Core today; X4 must not create an injection point |
| 16 | Completion verification (PASS) | **`src/veritas/verifier.py::RuleVerifier.verify`** (`verifier.py:422`) | `TaskSpec`, `RunState`, `Observation` list, bound `EvidenceRecord` map | `VerificationReport` with `VerificationConclusion` | NO | **NO** | Missing semantic proof ⇒ Final Goal Gate `FAIL` ⇒ `REPAIR_REQUIRED` (`verifier.py:1135-1144`) |
| 17 | DONE / terminal truth | **`src/veritas/state.py::RunState.finish`** (`state.py:65`) | `verification_status` | `Phase.DONE` | NO | **NO** | Non-`PASS` ⇒ `StateTransitionError` (`state.py:68-69`) |
| 18 | Freshness of evidence | **NOT ESTABLISHED** (§4.1) | — | — | NO | **NO** | Adapter exposes none; must not derive it. Any future carrier MUST be bound to the exact `snapshot_digest` it describes and needs its own frozen decision (`X4_INTEGRATION_CONTRACT.md` §9.1) |
| 19 | Ranking / selection / recommendation | **NOT ESTABLISHED — and forbidden in X4 v0.1** (§4.2) | — | — | NO | **NO** | Only key-addressed lookup is permitted; anything ordering or proposing tools is out of scope and requires its own frozen decision |
| 20 | Tool identity binding (Core name ↔ ToolBridge `tool_id`) | **NOT ESTABLISHED** (§4.3) | — | — | NO | **NO** | No equivalence may be assumed or invented. `canonical_name == Core tool name` is **forbidden**, not merely unproven (`X4_INTEGRATION_CONTRACT.md` §12.3). `TOOL_IDENTITY_BINDING = BLOCKING` |
| 21 | Long-task snapshot pinning (task/session ↔ one pinned `snapshot_digest`) | **Veritas Core task/session layer** — rule frozen by X4; **carrier `NOT ESTABLISHED`** (§4.5) | evidence set + task lifetime | one pinned digest, or explicit unavailability | NO | EVIDENCE ONLY (supplies the digest to pin) | One digest pinned per task; silent replacement FORBIDDEN; on resume, same digest ⇒ reuse, different ⇒ no silent substitution, missing ⇒ explicit unavailability. Whether a task must FAIL is a Core-side question, not decided (`X4_INTEGRATION_CONTRACT.md` §11.3) |
| 22 | Descriptive hints (`effect_class_hint`, `determinism_hint`, `network_requirement`, `filesystem_scope_hint`) | **ToolBridge** (claims made by the source/operator) | source/operator declarations | inert descriptive claims | YES | EVIDENCE ONLY | Carried as claims only; MUST NOT affect permission, execution, ranking, selection, safety or trust (`AUTHORITY_BOUNDARIES.md` §3; `X4_ACCEPTANCE_MATRIX.md` V-24) |

---

## 2. Cross-checks performed

### 2.1 Authority agreement between the two projects

ToolBridge's ownership table assigns permission, execution and DONE to Veritas Core
(`AUTHORITY_BOUNDARIES.md`). Core assigns permission and execution to `ToolRuntime` and DONE to
`RunState.finish` after `RuleVerifier` PASS (`ARCHITECTURE-STATUS-MATRIX.md:43-45`;
`state.py:65-71`). The projects **agree**. No `X4_CONTRACT_CONFLICT` is declared.

### 2.2 Vocabulary correction carried from inspection

| Assumed in the phase brief | Actual in Core | Consequence for X4 |
|---|---|---|
| "Permission Gateway" is a distinct owner | No `PermissionGateway` type exists. `ToolGateway` decides nothing (`gateway.py:61-65`); `ToolRuntime.authorize()` decides (`tools.py:100`) | X4 names `ToolRuntime.authorize` as `PERMISSION_OWNER` |
| — | `gateway.py:63` hardcodes `permission_decision = "ALLOW"` | This field is a constant, present even on denials. X4 forbids reading it as a decision |
| "needs_approval" style three-valued decision | Not implemented anywhere. ADR-0012 is design-only; `plan_digest` is recorded (`store.py:82`) but never rechecked | X4 must not assume an approval token exists |

### 2.3 Adapter authority test

Question: does an adapter that only parses and validates an external capability snapshot require
any permission authority? **No — confirmed from artefacts.**

1. Permission inputs are exactly tool name, args, the two booleans, and path/sensitive rules
   (`tools.py:100-166`, `75-76`, `347-358`, `802-810`). Parsing a snapshot produces none of them.
2. Core's invariant I02 forbids extensions, skills or driver layers from deciding permission
   (`ARCHITECTURE-INVARIANTS.md:28-38`).
3. The sibling precedent declares no authority and is tested for it:
   `retrieval_policy_adapter.py:16-20` ("NO NEW AUTHORITY …") and
   `tests/test_retrieval_policy_adapter.py:369-387` (source-token assertions).
4. `DENIED` can only be produced by `ToolRuntime.authorize()` or the G7 runner gate. An adapter
   that emits no `Observation` is **structurally incapable** of participating in permission.

### 2.4 Adapter prohibition list (derived, not stylistic)

The X4 adapter MUST NOT:

- emit any `Observation`, and specifically not one with `status=DENIED` or
  `error_class ∈ {POLICY_DENIED, INVALID_ARGUMENT, ACTIONABILITY_GATE}`;
- register anything into `ToolRuntime._handlers` (`tools.py:85-94`) — that would widen the tool
  surface, and `docs/adr/0003-tool-contract.md:27` requires a schema, effect, policy and error
  contract for any new tool;
- supply or replace the input to `ToolRuntime.authorize()`;
- read, forward or cache `ToolGateway`'s literal `permission_decision`;
- mutate `TaskSpec`, budget, or any Core authority state;
- claim DONE, truth, or completion of any kind;
- index unresolved capability evidence, map it to a frozen term, or drop it;
- let any descriptive hint reach a permission, execution, ranking, selection, safety or trust
  decision;
- pin more than one `snapshot_digest` for a task, or substitute a pinned digest silently.

### 2.5 Capability-term conformance is ruled, not open (RUL-6)

`OPEN-1` (revision 2) asked whether an out-of-vocabulary capability term in
`tools[].capabilities[].capability` rejects the snapshot *always*, or only when the snapshot fails to
declare it in `unmapped_capabilities[]`. RUL-6 is the final ruling and closes it:

```
RUL-6  = FROZEN
OPEN-1 = CLOSED
```

| Case | Condition | Outcome | Owner |
|---|---|---|---|
| **CASE A** | term outside the eleven-term vocabulary **and** no matching `unmapped_capabilities[]` entry on `(source_type, source_id, tool_id, capability)` | reject the **whole** snapshot (`X4_E_CAPABILITY_TERM_UNKNOWN`) | the adapter (rejection); the vocabulary belongs to ToolBridge (D05) |
| **CASE B** | the same term **with** that matching entry | accept; preserve as **unresolved** descriptive evidence (`X4_W_CAPABILITY_UNRESOLVED`); never indexed, never mapped, never inferred from, never used for permission or execution, and its absence never read as capability absence | ToolBridge owns the vocabulary decision and the evidence; the adapter owns faithful translation |

The literal "any descriptor term outside the vocabulary ⇒ reject" reading is **not** the ruling and
**does not remain open**. It would have contradicted the frozen producer contract
(`AUTHORITY_BOUNDARIES.md` §4; `DOMAIN_MODEL.md` §5) and made CASE B unreachable.

**This is not a gap.** RUL-6 resolves a *contract ambiguity*; it does not resolve, weaken or
pre-empt any row of §4. Rows 15, 18, 19, 20 and 21 are untouched, and
`READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION` stays `NO`
(`X4_INTEGRATION_CONTRACT.md` §15.1).

Measured producer fact, preserved rather than normalised away: in ToolBridge v0.1 the same unknown
term legitimately appears in `tools[].capabilities[]` **and** in `unmapped_capabilities[]` at once,
which is exactly why CASE B is conforming (`X4_INTEGRATION_CONTRACT.md` §6.5.1).

---

## 3. Ownership of the seam artefact itself

| Artefact | Owner | Anchor |
|---|---|---|
| Snapshot file format | **ToolBridge** | D19; `ARCHITECTURE.md` §7 ("The seam is the file format frozen in SNAPSHOT_SPEC.md; nothing else"); `SNAPSHOT_SPEC.md` |
| Canonical JSON + digest algorithm | **ToolBridge** | `SNAPSHOT_SPEC.md` §2–§3; `canonical.py:91-123` |
| **Canonical X4 seam contract location** | **ToolBridge / project-0015 — `docs/x4/`** (operator ruling RUL-1) | `X4_INTEGRATION_CONTRACT.md` §13 |
| Core-side ratification of X4 | **project-0010 — one ADR / reference only, no duplicate** (RUL-1) | `X4_INTEGRATION_CONTRACT.md` §13; outstanding (Core read-only in this phase) |
| Snapshot acceptance rules | **X4** | `X4_ACCEPTANCE_MATRIX.md` |
| Adapter evidence model | **X4** | `X4_INTEGRATION_CONTRACT.md` §7 |

---

## 4. The NOT ESTABLISHED items (explicit gaps)

These are recorded as gaps rather than resolved, because resolving them would require inventing
semantics. Revision 1 said "the two NOT ESTABLISHED rows" and documented only rows 19 and 20 — it
omitted freshness (row 18) and did not disclose that rows 15 and 21 carry an unestablished element
inside an otherwise-established owner. All five are listed here.

### 4.1 Freshness of evidence (row 18)

```
FRESHNESS_SOURCE  = NONE
FRESHNESS_CARRIER = NOT AUTHORISED
```

The snapshot is time-free by construction (`DOMAIN_MODEL.md:111`; `SNAPSHOT_SPEC.md:8`;
`tests/test_m5_snapshot.py:413-439`). No layer owns freshness at this seam. `TEST_PLAN.md` risk A13
defers "X4-level freshness policy", and this contract keeps it deferred.

Any future freshness claim MUST be bound to the exact `snapshot_digest` it describes. Candidate
carriers — a Core-side evidence envelope, task/session metadata, or an execution-time reality check
— are listed in `X4_INTEGRATION_CONTRACT.md` §9.1 for completeness only; **no choice among them is
authorised**. Revision 1's requirement that a carrier be inserted into the snapshot payload is
withdrawn: it would have amended the v0.1 wire format.

### 4.2 Ranking / selection (row 19)

There is no selection logic for a tool catalogue in Core. Today the model proposes a tool via
`ActorDecision(kind=TOOL_CALL)` (`contracts.py:290-319`), the runner builds an `ExecutionPlan`
(`runner.py:409-416`), and `ToolRuntime` validates. X4 v0.1 therefore freezes **lookup only**.

The BLOCK condition ("Core requires ranking/selection to live in X4") is **not triggered**, because
Core requires nothing of the kind — and none may be added. The owner is `NOT ESTABLISHED` and the
concern is forbidden in X4 v0.1; that is a permanent prohibition, not a pending decision.

### 4.3 Tool identity binding (row 20)

```
TOOLBRIDGE_IDENTITY      = tool_id  (tb:{source_type}:{source_id}:{encoded_canonical_name})
CORE_EXECUTION_IDENTITY  = exact ToolRuntime handler name (8 names, tools.py:85-94)
EXISTING_BINDING_CONTRACT = NONE
TOOL_IDENTITY_BINDING     = BLOCKING
```

`tool_id` appears **nowhere** in Core's `src/`, and no Core module consumes a ToolBridge artefact.
No artefact establishes any mapping between the two identity spaces. X4 v0.1 therefore freezes that:

- the adapter performs lookup by `tool_id` only;
- the adapter MUST NOT assert, infer, or heuristically match a Core tool name to a `tool_id`;
- **`canonical_name == Core tool name` is FORBIDDEN** — string equality is an assumption, not a
  binding, and it would import ToolBridge's source identity into Core's tool authority;
- `canonical_name` may be carried as evidence but MUST NOT be treated as an equivalence claim;
- a binding decision, if ever needed, requires its own frozen decision.

This is the single largest gap between the frozen evidence plane and a usable Core integration. It
is a reason to keep execution binding blocked, not a reason to invent a mapping. Full analysis:
`X4_INTEGRATION_CONTRACT.md` §12.

### 4.4 Core evidence consumer (row 15)

```
CORE_EVIDENCE_CONSUMER = NOT_ESTABLISHED
```

Core's tool surface is two compile-time constants — `ToolRuntime._definitions` / `_handlers`
(`tools.py:47-56`, `85-94`) and `_TOOL_INVENTORY` (`context_compiler.py:349-358`) — keyed by exact
tool *name*. A search of Core's `src/` for `catalogue` / `catalog` / `external tool` /
`tool evidence` / `EvidenceSet` returns **no matches**. There is no injection point for an external
tool catalogue, and X4 must not create, sketch, or pre-shape one.

**The distinction that matters:**

| Question | Answer |
|---|---|
| Blocks the **evidence-model implementation**? | **No** — the evidence model is defined by the file contract alone and can be built and exercised against fixture files |
| Blocks **meaningful product integration**? | **Yes** — nothing in Core reads the evidence, so the adapter would have no caller and no observable effect |
| Authorises creating an injection point? | **No** — that is a Core-side design act needing its own frozen decision |

This is one of the two reasons `READY_FOR_X4_EVIDENCE_ADAPTER_IMPLEMENTATION = NO`
(`X4_INTEGRATION_CONTRACT.md` §15).

### 4.5 Long-task pinning carrier (row 21)

```
TASK_SNAPSHOT_PINNING  = FROZEN (X4 rule: exactly one snapshot_digest per task)
PINNING_CARRIER        = NOT ESTABLISHED
```

The *rule* is frozen by X4 (`X4_INTEGRATION_CONTRACT.md` §11): once a task consumes X4 evidence it
pins exactly one `snapshot_digest`; silent replacement is forbidden; on resume, the same digest may
be reused, a different snapshot must not be silently substituted, and a missing pinned set means X4
evidence is explicitly unavailable.

What is **not** established is **where the pin lives** — there is no Core contract naming a
task/session metadata carrier for it. That is a Core-side question.

Related Core-side question, deliberately left open rather than answered:

```
CORE_QUESTION_PINNED_EVIDENCE_MANDATORY = OPEN
  Does any Core contract make external capability evidence a precondition for task
  progress, task completion, or DONE?
  Inspection result: NO such contract found. Core's permission and DONE authority
  reference tool names and verification proof, not external evidence.
  Consequence: X4 does not declare whole-task failure on missing pinned evidence.
```

---

## 5. Fail-closed summary by owner

| Owner | Fail-closed property |
|---|---|
| ToolBridge | Guarded snapshot ⇒ export refused; bounds breached ⇒ diagnostic, never silent truncation; unknown capability ⇒ evidence, never inference, never mapped to a known term |
| X4 adapter | Any structural defect ⇒ whole-snapshot refusal; never partial acceptance; never gap-filling; absence of evidence is never converted into permission; unresolved evidence stays unresolved; no descriptive hint acquires authority. An out-of-vocabulary capability term is refused when **undeclared** (RUL-6 CASE A) and preserved as unresolved when **declared** (CASE B) |
| `ToolRuntime` | Unknown tool ⇒ `DENIED`; disallowed effect ⇒ `DENIED`; path escape ⇒ refused |
| `RuleVerifier` | Missing semantic proof ⇒ not `PASS` |
| `RunState` | Non-`PASS` ⇒ cannot reach `DONE` |
| Core task/session layer | One pinned `snapshot_digest` per task; no silent substitution; missing pinned evidence reported as explicitly unavailable (carrier not yet established) |

The composition is the important part: because the adapter can only ever *remove* tools from
Core's knowledge, and Core denies unknown tools by its own authority, **no adapter defect can
produce an execution that Core's own authority would have refused.**

**X4_ADAPTER_AUTHORITY = NONE.**
