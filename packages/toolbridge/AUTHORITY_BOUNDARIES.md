# AUTHORITY_BOUNDARIES — the non-negotiable constitution

## 1. Constitution

ToolBridge MAY: discover tools; inspect tool metadata, schemas, versions, compatibility;
normalize schemas; classify capabilities against the frozen vocabulary; probe availability
with bounded metadata probes; preserve provenance; emit deterministic snapshots.

ToolBridge MUST NOT: execute user tasks; approve tool execution; deny tool execution; decide
permissions; mutate TaskSpec or budgets; choose task strategy; plan task graphs; orchestrate
agents; declare evidence true; declare DONE; replace Veritas ToolRuntime (0010); replace the
Permission Gateway (0010); become a second runtime.

## 2. Authority ownership

| Authority | Owner |
|---|---|
| Permission authority | Veritas Core / project-0010 (ToolGateway) |
| Execution authority | Veritas Core / project-0010 (ToolRuntime) |
| DONE authority | Verifier / project-0010 |
| Capability evidence | ToolBridge / project-0015 (this project) |

ToolBridge output is **evidence for** decision-makers, never a decision.

## 3. Descriptive fields are not permissions

`effect_class_hint` (READ/WRITE/COMMAND/UNKNOWN), `determinism_hint`,
`network_requirement`, `filesystem_scope_hint` describe what a tool *claims* or what its
source reports. `effect_class_hint = WRITE` neither allows nor denies execution. Veritas
Core policy MUST treat these as unverified descriptive evidence only. Values echo 0010's
vocabulary for future readability; no code couples them.

## 4. Fail-open / fail-closed matrix

| Condition | Behavior | Resulting status | Snapshot continues? |
|---|---|---|---|
| Source unreachable | record failure | SOURCE_UNAVAILABLE, source section present-but-empty | YES |
| Probe timeout | terminate child, record | UNAVAILABLE + PROBE_TIMEOUT (never AVAILABLE) | YES |
| Probe partial success | record per-item outcome | DEGRADED | YES |
| No probe configured | no claim | UNKNOWN (default) | YES |
| Malformed schema | keep raw digest, no normalized claim | SCHEMA_INVALID / PARSE_FAILED | YES |
| Schema outside supported subset | raw preserved, keywords listed | SCHEMA_UNSUPPORTED or NORMALIZATION_LOSSY | YES |
| Source version missing | record absence explicitly; never infer it from version-probe stdout | `source_version = null` (the key stays present) | YES |
| Duplicate tool name in one source | exclude duplicate, keep first-canonical | DUPLICATE_ID, source DEGRADED | YES |
| Capability outside frozen vocabulary | record as UNMAPPED evidence, not indexed | UNMAPPED_CAPABILITY | YES |
| Secret-looking value in metadata | redact + flag; unredactable ⇒ exclude item | REDACTED / SECRET_GUARD | YES (export flagged) |
| Scale bound exceeded | truncate/mark, never silent | BOUND_EXCEEDED | YES |
| Config invalid / ambiguous source_id | abort before any scan | CONFIG_INVALID | NO (fail-closed, no snapshot) |
| Internal invariant violation | abort, no snapshot written | INTERNAL_INVARIANT | NO (fail-closed) |

Rule of thumb: evidence gaps degrade gracefully per tool/per source; config or internal
integrity failures abort the run. `PERMISSION_DENIED` is reserved for local config-file
access denial only — it is never a permission decision about tool execution.

## 5. Structural anti-authority guarantees (D20, closure A5)

The guarantee is enforced structurally, not by convention:

1. Public-export allowlist test (T5): `toolbridge.__all__` must equal the frozen allowed
   set; any new export requires a deliberate test change.
2. AST scan of public definitions: no public callable/class name or parameter name carries
   authority semantics (e.g. `execute_user_task`, `invoke_for_task`, `approve`, `deny`,
   `authorize`, `grant_permission`, `mutate_taskspec`, `plan`, `finish`, `done`,
   `*_taskspec`, `actor_decision`, `permission_decision`, `declare_truth`).
3. Protocol proof obligations as the surface grows (M1+): no public API accepts a
   TaskSpec/ActorDecision-like request and acts on it; no public API returns a permission
   decision; no public API can declare task completion; no public API can mutate external
   task authority.
4. Exemptions (must never fail the test): internal probe machinery that launches a bounded
   metadata process (subprocess runner, MCP `initialize` / `tools/list`, and the capability
   string constant `mcp.tool_invoke`) — internal, private, and not authority-bearing.

## 6. Anti-creep rule

If a change needs ToolBridge to choose, act, approve, execute, or judge, it belongs in 0010
(or a future X4 consumer), not here. The correct response is `SEMANTIC_CONTRACT_CONFLICT`,
not a convenient extension.
