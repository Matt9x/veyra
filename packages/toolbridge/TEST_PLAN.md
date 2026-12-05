# TEST_PLAN — Veritas ToolBridge v0.1

Discipline: a small number of discriminating tests; behavioural tests over source-string
tests; AST/public-export scans only for structural boundaries. No benchmark obsession.

## 1. M0 suite (implemented, `tests/test_m0_contracts.py`)

| ID | Proof |
|---|---|
| T1 | package imports; `toolbridge.__version__` == `PACKAGE_VERSION` |
| T2 | four version constants exact (`0.1.0`, `v0.1`, `v0.1`, `v0.1`) and independent |
| T3 | canonical JSON is insertion-order independent (same dict, two orders ⇒ same bytes) |
| T4 | digest rule: same semantic payload ⇒ same digest; digest computation ignores any pre-existing `snapshot_digest` field (non-self-referential); `verify` recomputes from payload and rejects tampered digests |
| T5 | authority surface lock: public-export allowlist + AST scan of public defs/params against forbidden authority semantics (AUTHORITY_BOUNDARIES §5) |
| T6 | sibling-dependency + hygiene lock: AST of package imports contains no `veritas*`/`skillforge`/`retrieval_policy` modules, no `subprocess`/`socket`/`sqlite3`/network/db imports, no `os.environ`/`getenv` access |
| T7 | frozen documents contain the five P0.1 corrections (marker assertions) |

## 2. Invariant tests (planned; mapped to milestones)

| ID | Invariant | Milestone |
|---|---|---|
| I01 | same source descriptor ⇒ same `tool_id` (and version/metadata changes do not move it) | M1 |
| I02 | enumeration order never changes canonical registry or snapshot order | M3 |
| I03 | malformed schema never becomes falsely NORMALIZED (INVALID/LOSSY/UNSUPPORTED explicit) | M2 |
| I04 | unavailable source / timed-out probe never reported AVAILABLE | M4 |
| I05 | timeout terminates the probe and cleans up the child process | M4 |
| I06 | secret values never appear in snapshot, RunReport, logs, or errors | M4 |
| I07 | normalization preserves provenance (raw digest + normalization_version survive) | M2 |
| I08 | same recorded evidence state ⇒ byte-identical snapshot (replay harness) | M5 |
| I09 | registry does not choose a "best" tool (no ranking API exists or compiles in) | M3 |
| I10 | ToolBridge cannot execute a user task or declare DONE (structural, T5 lineage) | M0/M6 |
| I11 | scale bounds are enforced by marking, never silent truncation/drop | M2/M5 |
| I12 | all pipes and serialized artifacts are UTF-8 regardless of platform codepage | M2/M4 |

## 3. Structural authority test contract (closure A5)

Mechanism: public-exports enumeration + AST inspection of public definitions + (as the
surface grows) protocol/typing inspection — never a repository-wide substring grep.

Proofs required as the API grows:
1. no public API accepts an ActorDecision/TaskSpec-like task request and executes it;
2. no public API returns a permission decision;
3. no public API can declare task completion;
4. no public API can mutate external task authority.

Forbidden semantics include (names are indicators, not the criterion): `execute_user_task`,
`invoke_for_task`, `approve`, `deny`, `authorize`, `grant_permission`, `mutate_taskspec`,
`plan`, `finish`, `done`, `*_taskspec`, `actor_decision`, `permission_decision`,
`declare_truth`. Explicit non-goals of the test: it MUST NOT fail because internal code
contains subprocess execution, a probe runner, MCP `initialize`/`tools/list`, or the
capability string `mcp.tool_invoke` — those are private, bounded metadata machinery.

## 4. Adversarial design review (A1–A15)

| # | Risk | v0.1 answer | Deferred |
|---|---|---|---|
| A1 | two sources expose the same tool name | `source_id` in `tool_id` makes cross-source collision impossible; intra-source duplicate ⇒ DUPLICATE_ID, deterministic survivor | namespace merge policies |
| A2 | schema changes but tool identity stays | identity excludes schema; SchemaBlock status updates; provenance records new raw digest | change-diff reporting |
| A3 | source reports invalid JSON Schema | INVALID status, raw digest kept, never advertised normalized | partial salvage |
| A4 | probe hangs forever | bounded timeout + process-group kill | adaptive timeouts |
| A5 | probe spawns grandchildren | allowlist limits probes to well-known version/handshake probes; residual risk documented; kill process group | job-object isolation per platform |
| A6 | metadata contains an API key | redaction scanner + never-copy-values rule + fail-closed export | secret-scan productization |
| A7 | MCP server lists thousands of tools | 1024/source bound, BOUND_EXCEEDED marking, source DEGRADED | pagination strategy |
| A8 | duplicate capabilities on one tool | set semantics + deterministic sort | binding precedence rules |
| A9 | tool order changes every run | canonical ordering everywhere (D07) | — |
| A10 | provider reports version inconsistently | VERSION_UNKNOWN recorded explicitly; never guessed | version reconciliation |
| A11 | raw schema too large | 256 KiB canonicalized-prefix digest + raw_truncated flag | external blob storage |
| A12 | normalized schema is lossy | LOSSY status + unsupported_keywords list + raw digest | richer subset |
| A13 | source disappears between discovery and later execution | snapshot is dated evidence; later consumers re-verify availability; SOURCE_UNAVAILABLE on next scan | X4-level freshness policy |
| A14 | malicious description attempts prompt injection | descriptions are bounded untrusted data; no interpretation channel; authority-free API (§3) | — |
| A15 | ToolBridge gradually becomes ToolRuntime | structural: authority-free public surface (T5), constitution, anti-creep rule (AUTHORITY_BOUNDARIES §6) | — |

## 5. Commands

```bash
python -m pytest -q        # from project root; M0 suite today, full suite at M6
```

VeritasBench evaluation hooks (discovery accuracy, normalization accuracy, probe
reliability) are noted for the future only — no 0011 integration in v0.1.
