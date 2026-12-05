# DECISIONS — Veritas ToolBridge v0.1 (frozen register)

Statuses: ACCEPTED / DEFERRED / BLOCKED. No undecided ambiguity enters implementation.
Changing a decision after freeze requires an explicit revision entry below.

| ID | Decision | Status |
|---|---|---|
| D01 | Python >=3.12, src layout `src/toolbridge/`; runtime dep pydantic>=2,<3 only; dev pytest; stdlib for all else (json/hashlib/hmac/subprocess/tomllib) | ACCEPTED |
| D02 | `tool_id = tb:{source_type}:{source_id}:{encoded_canonical_name}`; charset `[a-z0-9._-]` else RFC-3986 percent-encoding; restart- and version-stable; not machine-path-derived (A3); intra-source duplicate ⇒ DUPLICATE_ID with deterministic survivor | ACCEPTED |
| D03 | Source taxonomy: tagged union {MCP, CLI, NATIVE, PROVIDER}; one source → many tools; one tool → many capability bindings; adapters declare/discover, never invoke | ACCEPTED |
| D04 | Normalization = structural subset of JSON-Schema-like inputs; keyword outside subset ⇒ LOSSY (raw digest kept + `unsupported_keywords`); unparseable ⇒ INVALID; non-schema ⇒ UNSUPPORTED; never invent semantics | ACCEPTED |
| D05 | Closed 11-term capability vocabulary v0.1 (`fs.read, fs.write, git.inspect, git.modify, shell.execute, python.execute, node.execute, browser.navigate, search.web, net.http, mcp.tool_invoke`); flat; bindings = adapter defaults + operator map; no heuristics; unknown ⇒ UNMAPPED evidence | ACCEPTED |
| D06 | Availability: AVAILABLE/UNAVAILABLE/DEGRADED/UNKNOWN + reason codes; timeout ⇒ UNAVAILABLE+PROBE_TIMEOUT; default UNKNOWN; never fail-open | ACCEPTED |
| D07 | Deterministic ordering: sources by (source_type, source_id); tools by tool_id; everything else lexicographic; maps as sorted arrays; canonical JSON sort_keys | ACCEPTED |
| D08 | Snapshot: canonical JSON (A1 digest contract: payload excluding the snapshot_digest field, `"sha256:" + hex(sha256(canonical_payload_bytes))`, constant-time verify, never self-referential); time-free; semantic == byte equality over the recorded evidence state (A2) | ACCEPTED |
| D09 | No persistence: in-memory registry; TOML config (tomllib); outputs snapshot.json + runreport.json; no database | ACCEPTED |
| D10 | Raw evidence: snapshot stores raw_digest/raw_size/raw_truncated/raw_format ONLY (canonicalized-input digests per SNAPSHOT_SPEC §5), never inlines raw; RunReport may hold ≤256 KiB secret-scanned raw per item | ACCEPTED |
| D11 | Probes: allowlist-only built-ins; fixed argv; no shell; scrubbed env (NAMES allowlisted; VALUES pass directly from machine to child, never copied into evidence — A4); 5 s/30 s timeout; 64 KiB caps; process-group cleanup; forced UTF-8; no install/repair | ACCEPTED |
| D12 | Secrets: values MUST NEVER enter ToolDescriptor, Provenance, RegistrySnapshot, RunReport, logs, errors, exported raw evidence; env NAMES allowed; redaction = defence in depth; export fail-closed on unresolved SECRET_GUARD | ACCEPTED |
| D13 | Path privacy: snapshot has source_id + basename only — no full paths, no machine-path fingerprints; RunReport local-only may hold them; identity never path-derived (A3) | ACCEPTED |
| D14 | MCP v0.1: stdio discovery only (initialize → tools/list, one-shot per scan), operator-configured command, stdlib JSON-RPC client; invocation/HTTP/sessions/resources OUT | ACCEPTED |
| D15 | CLI v0.1: explicit declarative per-tool config + allowlisted version probes; no `--help` parsing of arbitrary binaries | ACCEPTED |
| D16 | Provider v0.1: interface frozen; config section accepted; scan yields NOT_IMPLEMENTED per source; zero concrete adapters | ACCEPTED |
| D17 | Four independent version tags (0.1.0 / v0.1 / v0.1 / v0.1) embedded in every snapshot; normalization_version bumps on any normalization-semantics change | ACCEPTED |
| D18 | Scale bounds: 64 sources; 1024 tools/source; 4096 total; 256 KiB schema; 8 192-char description; 64 KiB probe capture; 5/30 s timeout — breach ⇒ BOUND_EXCEEDED marking, never silent | ACCEPTED |
| D19 | X4 seam: future Core adapter consumes the snapshot FILE (tool_id, capabilities, availability, normalized schema, provenance digest); sketch only, zero code | DEFERRED |
| D20 | Non-authority: no public API executes tasks, returns permission decisions, mutates task authority, or declares DONE; enforced by public-export allowlist + AST structural test (T5), with explicit exemptions for internal bounded probe machinery and the `mcp.tool_invoke` capability string (A5) | ACCEPTED |

## P0.1 semantic closure (2026-09-14) — five issues, all CLOSED

| Issue | Resolution | Status |
|---|---|---|
| A1 snapshot digest self-reference | Digest computed over payload EXCLUDING the snapshot_digest field; verify pops → re-canonicalizes → recomputes → constant-time compare; INV-S1..S3 in SNAPSHOT_SPEC §3 | SNAPSHOT_SELF_HASH = CLOSED |
| A2 raw payload vs byte determinism | Snapshot = semantic/normalized/digest-evidence only (raw_digest/raw_size/raw_truncated/raw_format; canonicalized inputs; never inline raw); RunReport holds bounded sanitized raw. Determinism promise stated over the recorded evidence state (SNAPSHOT_SPEC §4) | RAW_VS_DETERMINISM = CLOSED |
| A3 machine path in semantic identity | No path hashes in snapshot identity; basename only; identity stays `tb:{source_type}:{source_id}:{encoded_canonical_name}`; full paths local-only in RunReport | PATH_VS_DETERMINISM = CLOSED |
| A4 "values are never read" overclaim | Corrected: values may pass directly from machine env to a child under probe policy; the frozen rule is that values MUST NEVER enter any evidence artifact (list in SECURITY §2); NAMES allowlisted; redaction = defence in depth | SECRET_ENV_CONTRACT = CLOSED |
| A5 naive grep authority test | Replaced by public-export allowlist + AST/protocol structural test with four proof obligations and explicit exemptions (internal probe runner, subprocess, MCP initialize/tools-list, `mcp.tool_invoke` string) | NON_AUTHORITY_TEST_CONTRACT = CLOSED |

## M2 implementation clarification (2026-09-14) — B1 size-bound mapping

**Label: implementation clarification — NOT an architecture redesign.**

D18 fixes the 256 KiB schema bound but does not name the normalization status for a breach.
M2 closes that gap operationally without touching any frozen M1 model:

| Condition | Mapping |
|---|---|
| canonicalized schema evidence > 256 KiB (`raw_truncated == True`) | `SchemaBlock.normalization_status = UNSUPPORTED`, `SchemaBlock.normalized = None`, `raw_truncated = True`, and the M2 result envelope carries an explicit `ErrorCode.BOUND_EXCEEDED` diagnostic |

Rules:

- `NormalizationStatus` remains the frozen four-value enum; `BOUND_EXCEEDED` is a
  **diagnostic**, not a fifth status.
- A deterministic truncated prefix is never normalized and then claimed NORMALIZED or LOSSY.
- `SchemaBlock` is unmodified. The version stamp lives in the M2-local result envelope
  (`toolbridge.normalization.NormalizationResult`), which is not exported from the root
  `toolbridge.__all__` allowlist.
- An unparseable declared-JSON payload cannot use the frozen `json` canonicalization, so its
  raw evidence is recorded with `raw_format = text`; a payload that parses but is not an
  object keeps `raw_format = json`.

D18 itself is unchanged.

## M3 implementation clarification (2026-09-14) — registry operational mappings

**Label: implementation clarification — NOT an architecture redesign.**

D05/D07 name the capability vocabulary and ordering; ARCHITECTURE §5 names the source-level
vocabulary `OK / PARTIAL / FAILED / SKIPPED`; API_SPEC §1 sketches the registry queries. M3
records the operational details those documents leave implicit. No frozen model is modified.

| Item | Mapping |
|---|---|
| `SourceStatus` | The four-value frozen vocabulary `OK / PARTIAL / FAILED / SKIPPED`, defined once in `toolbridge.registry`. Deliberately distinct from `AvailabilityStatus` (which is probe evidence, M4). |
| `source_status()` element | `SourceStatusRecord` = `{source_type, source_id, status, tool_count, issue_count, unmapped_count}` — the element must carry `(source_type, source_id)` to satisfy the API_SPEC "sorted by `(source_type, source_id)`" contract. |
| Duplicate survivor | Group by exact `tool_id`; sort candidates by existing canonical descriptor bytes; keep the lexicographically first. Input/enumeration order never decides. |
| Unknown capability | Never indexed, never added to the vocabulary; retained as `UnmappedCapability` evidence. Source becomes `PARTIAL`. Collected from **all** submitted candidates (not only the deterministic survivors), deduplicated by the semantic key `(source_type, source_id, tool_id, capability, binding_origin, evidence)` and lexicographically sorted — so an unknown capability carried only by a discarded duplicate stays visible, and resubmitting an identical descriptor does not multiply records. |
| Registered capability indexing | Uses ONLY the deterministic surviving descriptor. Loser capabilities are never merged into the survivor and the registered descriptor is never widened. |
| M4/M5 boundary | M3's structural boundary is scoped to `src/toolbridge/registry/`: the registry must not import `toolbridge.probes` / `toolbridge.sources` / `toolbridge.snapshot` / `toolbridge.cli`, nor expose public probe/discover/handshake/scan/snapshot/export APIs. It does NOT assert that those packages can never exist — M4 and M5 legitimately create them. |
| Non-`ToolDescriptor` candidate | `CONFIG_INVALID` fail-closed (API_SPEC §2: config/contract violations abort), not a recorded degradation. |
| Declared failed/skipped source | `failed_sources` and `skipped_sources` must be disjoint and must not also submit descriptors; a violation is `CONFIG_INVALID`. A declared-failed source emits `SOURCE_UNAVAILABLE` source-level evidence. |
| D18 source/total scan bounds | NOT enforced in M3. They remain with the scan/snapshot orchestration milestone; M3 owns duplicate containment only and never drops records for a locally invented capacity. |

The registry public surface is `toolbridge.registry` only; the root `toolbridge.__all__`
allowlist is unchanged.

## M4 implementation clarification (2026-09-14) — probe/MCP operational mappings

**Label: implementation clarification — NOT an architecture redesign.**

D11/D12/D14 and SECURITY §2/§4 fix the probe policy but leave several operational details
implicit. M4 records them. No frozen model, decision, or authority boundary is changed.

| Item | Mapping |
|---|---|
| SECRET_GUARD (SECURITY §2 vs §4) | **⚠ SUPERSEDED for the `incomplete` clause — see "M4 SECRET_GUARD classification correction" below, which is authoritative. Original text retained:** §4 says oversized output is "truncated + flagged"; §2 says binary/oversized content is "excluded with SECRET_GUARD". Both hold: **binary** ⇒ content withheld entirely (`excluded=True`); **oversized** ⇒ the redacted 64 KiB prefix is retained (so diagnostics survive) *and* SECRET_GUARD is raised because the discarded tail was never scanned; **incomplete** (no natural EOF, e.g. the child was terminated on timeout) ⇒ the redacted partial capture is retained and SECRET_GUARD is raised. M4 only *surfaces* this state; the export-time fail-closed decision belongs to M5. |
| Missing executable | DOMAIN_MODEL §6 maps "probe missing" to `UNKNOWN`; M4 uses `UNKNOWN + PROBE_MISSING` for an unresolved executable and `UNAVAILABLE + PROBE_FAILED` for any other launch/process failure. Never AVAILABLE, never auto-installed. |
| Probe success | **⚠ SUPERSEDED for the `complete` clause — see "M4 SECRET_GUARD classification correction" below, which is authoritative. Original text retained:** `AVAILABLE + PROBE_OK` requires a clean, complete, non-secret-guarded exit-0 run. Truncated/guarded captures or exit-0-with-no-output are `DEGRADED + PROBE_PARTIAL`. |
| MCP stdio framing | The published MCP stdio transport contract: JSON-RPC 2.0 messages delimited by newlines, UTF-8, never containing embedded newlines. Not a ToolBridge-invented protocol. Protocol frames decode strictly (a non-UTF-8 frame is a violation); probe captures decode with `errors="replace"`. |
| MCP minimum notification | `notifications/initialized` is sent because the MCP lifecycle requires it before the server serves requests. It is the only notification implemented. Client capabilities are advertised as `{}` — ToolBridge over-claims nothing. |
| MCP handshake budget | One overall bounded timeout covers the whole one-shot `initialize` → `tools/list` exchange (not per phase). |
| MCP pagination | Exactly one `tools/list` request. A returned `nextCursor` means the listing is partial: the run is `DEGRADED + PROBE_PARTIAL` and `next_cursor_present` is the explicit evidence. No new `ErrorCode` is invented for it (the M1 enum is frozen). |
| MCP malformed `inputSchema` | A non-object declared schema is routed through M2's declared-JSON path so the `INVALID` status comes from the normalization layer. M4 never re-implements normalization and never reinterprets a status. |
| MCP tool-count bound | D18's 1024 tools/source: entries are sorted by name and the first 1024 retained, with `BOUND_EXCEEDED` + DEGRADED. No fake identities, no silent drop. |
| Environment names | Exactly the frozen `PATH`, `SYSTEMROOT`, `HOME`. `PYTHONIOENCODING` / `PYTHONUTF8` are deliberately NOT injected: SECURITY §4 freezes an allowlist of machine-supplied names, and adding configuration values of our own would exceed it. ToolBridge forces UTF-8 on its own decode path; emitting UTF-8 is the child's responsibility (and is required of MCP servers by the protocol). |

**Superseded clauses in the table above (2026-09-14, operator-ruled).** Two clauses of this M4
clarification were later measured to be incorrect and are superseded by the
"M4 SECRET_GUARD classification correction" entry below, which is authoritative:

- *the `incomplete` clause of the SECRET_GUARD row* — an incomplete capture does **not** raise
  SECRET_GUARD. The guard vocabulary is `BINARY` / `OVERSIZED` only.
- *the `complete` clause of the Probe success row* — `complete` is diagnostic evidence and is
  not an availability input; the row now reads "clean, non-truncated, non-secret-guarded
  exit-0 run".

Everything else in this table stands unchanged, and the original wording is preserved above
verbatim as the historical record.

## M4 pre-commit adversarial closure (2026-09-14) — security/protocol corrections

**Label: implementation clarification — NOT an architecture redesign.**

Seven narrow corrections applied before commit. No frozen model, decision, or authority
boundary changed; D11/D12/D14 unchanged.

| Item | Mapping |
|---|---|
| **MCP_PROTOCOL_PROFILE** | `2025-06-18 handshake-era stdio discovery`. ToolBridge v0.1 implements **only** this profile. A different negotiated `protocolVersion` (or a missing one) fails closed: no descriptors, availability ≠ AVAILABLE, and `tools/list` is never issued. Supporting a newer revision (e.g. 2026-07-28) requires its own frozen decision; generic "supports current MCP" is NOT claimed. |
| Tools capability gate | Before `tools/list`, the server must advertise `capabilities.tools`. Absent ⇒ `tools/list` is never issued and the run is `DEGRADED + PROBE_PARTIAL` with `tools_capability_advertised=False`. Malformed (non-object) ⇒ `UNAVAILABLE + PROBE_FAILED`. |
| Version-probe argv binding | A built-in version probe's argv is inseparable from its `probe_id`: `version/git` ⇒ exactly `("git","--version")`, `version/python` ⇒ `("python","--version")`, `version/node` ⇒ `("node","--version")`. Any other argv is `CONFIG_INVALID` at construction. |
| `run_probe` surface | `run_probe` accepts **only** the built-in version probes and rejects `mcp/handshake` with `CONFIG_INVALID`. The operator-configured MCP argv is executable only through `toolbridge.sources.discover_mcp_tools`. There is no public arbitrary-command API. |
| Forwarded env values | Every environment value ToolBridge forwards to a child is treated as sensitive taint during capture sanitization and redacted by exact match under the `environment_value` pattern class. The collection is transient and is never stored in ProbeExecution, ProbeResult, McpDiscoveryResult, ToolDescriptor, Provenance, registry state, logs, or errors. Consequence: an allowlisted value that also appears as a path fragment is redacted from captured output (deliberately conservative). |
| Inbound MCP metadata | `title`, `description`, and the whole `inputSchema` structure are recursively redacted **before** `normalize_schema()` and `ToolDescriptor` construction. Any redaction ⇒ `metadata_redacted=True`, `probe_result.redacted=True`, and the run is `DEGRADED + PROBE_PARTIAL` — never a pristine full success. Redacted metadata stays untrusted inert data. |
| Tool-bound tiebreak | Retention order is `(canonical_name, canonical JSON bytes of the entry)`, applied to the complete validated candidate set, so equal names never fall back to server enumeration order. The evidence digest is taken over those entries in that deterministic order, per D07 ("every collection is sorted", "enumeration order cannot break replay"). |
| Working directory | Not caller-configurable. `ProbeSpec` has no `cwd` field and every probe and MCP server runs in the fixed neutral directory (SECURITY §4). |
| Capture reader | Cooperative: every read is preceded by a non-destructive availability probe (Windows `PeekNamedPipe`, POSIX `select`), so a reader never blocks indefinitely and is never abandoned. `os.set_blocking(False)` is deliberately NOT used — on Windows it sets `PIPE_NOWAIT` pipe-wide and hangs the child's own writes. Measured: 6 repeated timeouts leaked 12 threads before, 0 after. |

## M4 final pre-commit evidence closure (2026-09-14)

**Label: implementation clarification — NOT an architecture redesign.**

Three remaining corrections; no frozen model, decision, or authority boundary changed.

| Item | Mapping |
|---|---|
| Inbound metadata sanitisation (complete) | Recursive redaction covers mapping **values** *and* mapping **keys**, and receives the same transient `forwarded_values(child_env)` collection as capture sanitisation. No inbound MCP metadata string matching a frozen secret pattern or an exact forwarded environment value may enter ToolDescriptor, SchemaBlock, Provenance, McpDiscoveryResult, local diagnostics, `repr`, or `model_dump` unredacted. |
| Post-redaction key collision | Redaction can collapse two distinct keys into one (`token=A` and `token=B` → the same placeholder). This MUST NOT silently overwrite an entry. The whole tool entry is dropped with explicit evidence: `ErrorCode.PARSE_FAILED` + `metadata_key_collisions` (count) + DEGRADED + PROBE_PARTIAL. No new `ErrorCode` is added (the M1 enum is frozen). |
| Server identity | `serverInfo.name` and `serverInfo.version` pass through the same sanitiser **before** entering `McpDiscoveryResult.server_name` / `.server_version` and `Provenance.source_version`. Any redaction ⇒ `metadata_redacted=True`, `probe_result.redacted=True`, DEGRADED + PROBE_PARTIAL. `metadata_pattern_classes` records which classes matched. |
| Reported-count bound | D18's 1024 tools/source is enforced on the **reported** count, not only on the structurally valid subset: `reported_count > 1024` ⇒ `BOUND_EXCEEDED` + DEGRADED + PROBE_PARTIAL even if every extra entry is malformed. The retained valid subset is still capped at 1024. |
| Per-descriptor raw provenance | Each descriptor's `Provenance.raw_*` describes **that tool's own sanitized entry**, not the whole `tools/list` collection. This restores the frozen JSON raw-evidence contract (parse, canonicalize object keys, preserve array semantics) while keeping the required stability: same entry in any enumeration order ⇒ same digest; only that tool's own metadata change moves its digest; another tool's change does not. No source-wide listing digest is placed in a descriptor. If M5 needs a run/source-level digest, M5 defines it under its own frozen snapshot/runreport contract. |
| M3 R24 | Left frozen and unedited. ARCHITECTURE permits `registry ──► normalization` but does not require it; M5 composes sources/probes → registry → snapshot from the orchestration layer. Only an actual M5 dependency would justify reopening it. |

## M5 implementation clarification (2026-09-14) — snapshot / RunReport / CLI

**Label: implementation clarification — NOT an architecture redesign.**

D08/D09/D10/D12/D13/D17/D18/D20, SNAPSHOT_SPEC §1–§6, DOMAIN_MODEL §8/§9, API_SPEC
§1/§2/§3/§5 and AUTHORITY_BOUNDARIES §4 fix the snapshot product, but leave the M5-level
mappings below implicit. M5 records them. No frozen model, decision, or authority boundary is
changed; no M1–M4 source file is modified (the only touched M1–M4 file is an additive export in
`sources/__init__.py`).

| Item | Mapping |
|---|---|
| Public surface | M5's surface is `toolbridge.snapshot` + `toolbridge.cli` + `python -m toolbridge`. Root `toolbridge.__all__` stays exactly the five version constants (T5 and M4 `auth01` unchanged). API_SPEC §1's M5 entries are subpackage-level, not root exports. |
| `VERIFY_FAILED` | SNAPSHOT_SPEC §3 names the outcome but the frozen M1 `ErrorCode` has no such member, and M5 must not add one. `VerifyStatus{VERIFIED, VERIFY_FAILED}` and `VerificationResult` are M5-local (the M2 `NormalizationResult` precedent). An unparseable file maps to the existing `PARSE_FAILED`; a missing/malformed/mismatching digest carries no error code, just both digests. |
| `build_snapshot` signature | API_SPEC §1's `build_snapshot(registry)` cannot produce `probes[]`: a `CapabilityRegistry` owns no probe evidence. Frozen as `build_snapshot(registry, *, context: SnapshotBuildContext)`. |
| `SnapshotBuildContext` | `{sources: SnapshotSourceEvidence[], probes: SnapshotProbeEvidence[], orchestration_issues: RegistryIssue[], secret_guard_reasons: str[]}`. `SnapshotSourceEvidence` carries `config_label` and `declared_command_basename`; `SnapshotProbeEvidence` carries the M1 `ProbeResult` verbatim. It is not a second registry, a planner, a selector, or authority state. |
| Context invariants | Source keys are unique; every `registry.source_status()` key has exactly one context source (missing ⇒ `CONFIG_INVALID`); a probe must reference a declared source; a probe key is unique. `registry.source_status()` lists every source that owns a tool, so a context source with tools can never be unknown to the registry. A context MAY declare an extra source that owns **zero** tools — otherwise a configured-but-empty source (a healthy MCP server exposing nothing) could not be reported at all. |
| `secret_guard` derivation | `RegistrySnapshot.secret_guard` is derived (`bool(secret_guard_reasons)`) and never independently caller-controlled, so `secret_guard=false` with non-empty reasons is unrepresentable. Vocabulary frozen to `BINARY / OVERSIZED` (see the M4 classification correction below); `snapshot/` keeps them as plain strings and does not import `toolbridge.probes` (ARCHITECTURE §1). |
| Candidate vs exported | An in-memory candidate MAY carry an unresolved guard; an exported `snapshot.json` MUST have `secret_guard=false` and `secret_guard_reasons=[]`. `export_snapshot` refuses otherwise (`SnapshotExportRejected`, no new `ErrorCode`), creates or overwrites nothing, and the CLI exits 4 while still writing `runreport.json`. |
| Export gate | **ANY unresolved SECRET_GUARD blocks export.** `export_snapshot` normalizes the candidate first and reads the guard state from the resulting payload, so a guarded plain mapping is refused exactly like a guarded `RegistrySnapshot`; no input representation bypasses the invariant. The four states are exhaustive: `false + []` ⇒ eligible; `true + non-empty` ⇒ refused (`SnapshotExportRejected`, no new `ErrorCode`); `false + non-empty` and `true + empty` ⇒ `INTERNAL_INVARIANT`; a candidate carrying no guard state at all is structurally rejected too. `runreport.json` is still written when the export is refused (CLI exit 4). |
| D18 bounds | Enforced in M5, never by mutating the registry. Sources > 64 ⇒ `CONFIG_INVALID` (config layer). Tools/source > 1024 ⇒ retain the first 1024 by `tool_id` + one SOURCE-scoped `BOUND_EXCEEDED`. Then, over the per-source result, total > 4096 ⇒ retain the first 4096 by `tool_id`, and every source that actually loses a tool gets one SOURCE-scoped `BOUND_EXCEEDED`. No `GLOBAL` scope is invented. M4's own MCP bound is idempotent with this (same semantic issue, deduped). |
| Issue shape | Snapshot `issues[]` keeps exactly the M3 `RegistryIssue` semantic shape `{code, scope, source_type, source_id, tool_id}` — no count fields, no `GLOBAL` scope. Sorted and semantically deduped by `(scope, source_type, source_id, tool_id or "", code)`. Boundary arithmetic (`reported_total_tools`, `retained_total_tools`, per-source before/after) lives only in `runreport.boundary_summary`. |
| Final source projection | Snapshot `sources[]` is an M5 projection, never a copy of `SourceStatusRecord`: `tool_count` = final retained tools for that source, `issue_count` = final merged snapshot issues for that source, `unmapped_count` = emitted unmapped evidence for that source. Status: `FAILED` stays `FAILED`; `SKIPPED` stays `SKIPPED`; otherwise `PARTIAL` when the base status was `PARTIAL` or any issue/unmapped evidence exists or the bounds removed a tool; else `OK`. `source_count` = final emitted sources (a SKIPPED provider counts); `tool_count` = final retained tools. |
| RunReport shape | Local-only, so its shape is not frozen, but it must carry: run identity (`uuid4`, offset-aware `observed_at`, duration, four version constants, absolute config path), counts, `boundary_summary`, per-source records (including `resolved_command_path` and `declarations_path`), per-tool normalization statuses, bounded already-sanitized captures, and sanitized error strings. Excluded captures contribute no text. Encoded as canonical JSON plus one LF, written atomically. |
| Provider sources | Recorded as M3 `skipped_sources` ⇒ `SKIPPED`, `tool_count = 0`, present in `sources[]`, with a RunReport note containing `NOT_IMPLEMENTED`. Neither `SourceStatus.NOT_IMPLEMENTED` nor `ErrorCode.NOT_IMPLEMENTED` is added. |
| Version evidence | A version probe's stdout is never parsed into `Provenance.source_version` (A10 "never guessed"). `source_version` comes only from a source-owned declaration such as MCP `serverInfo.version`; a CLI/native descriptor records `source_version = None`. |
| `declared_command_basename` | CLI-only evidence (DOMAIN_MODEL §2). An MCP source records `None`; its resolved executable path stays in the RunReport. |
| Parallelism | `concurrent.futures.ThreadPoolExecutor` with `max_probes_in_flight` (default 4, capped at the 64-source bound); no `asyncio`. Results are reordered by `(source_type, source_id)` before any semantic assembly, so completion order cannot reach the snapshot. |
| `cli.py` as composition root | The scan orchestrator has no node in ARCHITECTURE §1's frozen map (M4's closure already conceded this). M5 declares `src/toolbridge/cli.py` the composition root, permitted to import every lower layer; every other layer keeps the one-way downward rule, and `registry/` is never made to orchestrate. `src/toolbridge/config.py` is a leaf: stdlib + `toolbridge.domain` only. |
| Declarative adapters | `sources/cli_source.py` and `sources/native_source.py` map operator declarations to M1/M2 evidence only. The `json:` prefix on `input_schema_text` is the caller stating the M2 input category explicitly; text without it is freeform evidence, never sniffed. Capabilities are always `OPERATOR_MAP` with a path-free config pointer as evidence; nothing is inferred from names. Operator-supplied text is sanitized by the composition root through the single existing redactor before domain entry. Descriptions are truncated at the D18 bound with an explicit RunReport note. |
| Config layer mirrors | `config.py` mirrors the frozen probe allowlist and the 30 s timeout ceiling rather than importing `toolbridge.probes` (M5 R7); a parity test asserts both still match the probe layer. |
| New wire sections | `secret_guard`, `secret_guard_reasons` (header) and `issues[]` (body) are additions to DOMAIN_MODEL §8's M0-era sketch. No snapshot had ever been emitted, so M5 is defining the v0.1 wire format for the first time, not changing it: `SNAPSHOT_SCHEMA_VERSION` stays `"v0.1"`. |

## M4 SECRET_GUARD classification correction (2026-09-14) — operator-ruled

**Label: narrow semantic correction of a measured defect — NOT an architecture redesign.**

The M5 work measured that `INCOMPLETE ⇒ SECRET_GUARD` was **not a stable security fact**. M4
set `SanitizedCapture.complete` from whether the cooperative reader observed a natural EOF
before its stop event; after `terminate_and_reap` the reader usually stops first. Measured on
this host: **25 identical successful MCP discoveries produced `secret_guard=True` in 6 of them
(24%)**, while availability, descriptor count and exit semantics were otherwise identical.

Because `McpDiscoveryResult.secret_guard = stderr.secret_guard`, that race reached M5's export
gate and made snapshot export eligibility — and, through `secret_guard_reasons`, the snapshot
bytes themselves — non-deterministic (D08/I08). An interim M5-side workaround (gating only on
`BINARY`/`OVERSIZED`) was rejected by the operator: D12 must not be weakened. The
classification is corrected at M4 instead.

| Item | Mapping |
|---|---|
| `SecretGuardReason` | Now exactly `BINARY` / `OVERSIZED` — the two states SECURITY §2 names ("binary, oversized"), i.e. content that cannot safely be represented because scanning cannot cover it. `INCOMPLETE` is removed from the guard vocabulary. |
| Incomplete capture | `complete=False`, `secret_guard=False`, `guard_reason=None`. The redacted partial capture is still retained for diagnostics, and the no-data case still reports `excluded=True`. |
| Capture completeness | Diagnostic evidence only. It stays visible through `SanitizedCapture.complete` and in the RunReport. It never sets `secret_guard`, never affects export eligibility, and never enters `SnapshotBuildContext.secret_guard_reasons`. |
| Availability | Unchanged in kind: a timed-out probe is still `UNAVAILABLE + PROBE_TIMEOUT`, and the `DEGRADED` branch is still driven by truncation / empty output. The M4 clarification's phrase "a clean, complete, non-secret-guarded exit-0 run" now reads "clean, non-truncated, non-secret-guarded exit-0 run": `complete` is deliberately NOT an availability input, because making it one would move the same race into the snapshot's availability evidence. The guard-free flags that remain (`exit_code`, `stdout_truncated`, `stderr_truncated`, `redacted`) are all deterministic. |
| M5 consequence | `SnapshotBuildContext.secret_guard_reasons` is the unresolved SECRET_GUARD set, and `export_snapshot` rejects on **any** guard. No exception, no gating subset, no determinism carve-out. |
| Not weakened | Secret scanning, binary exclusion, the oversized-tail guard, and the D12 never-copy-values rule are all unchanged. Nothing was relaxed to make the race go away — the misclassification was removed. |

## M6 closure — RESOLVED contract conflict: the `VERSION_UNKNOWN` marker (2026-09-14)

**Status: CLOSED by operator ruling — `A10_VERSION_UNKNOWN_RULING = KEEP_NULL`.** The history
of the discovery and both candidate resolutions are preserved below verbatim; the ruling and
its rationale follow them. No production code was changed, because the implementation already
behaved according to the ruling.

The M6 adversarial review (A10) found that two frozen contracts and one frozen implementation
clarification disagreed about how a missing source version is recorded. It is recorded here as
a resolved entry, because resolving it touched `snapshot.json` content and therefore the v0.1
wire freeze.

| Source | Tier | Said |
|---|---|---|
| `DOMAIN_MODEL.md` §7 | frozen domain contract | "Optional: `source_version` (**else the snapshot records `VERSION_UNKNOWN` explicitly**)" |
| `AUTHORITY_BOUNDARIES.md` §4 | frozen authority contract | "Source version missing \| record absence explicitly \| **VERSION_UNKNOWN** \| YES" |
| `DECISIONS.md` (M5 clarification, "Version evidence" row) | implementation clarification | "a CLI/native descriptor records **`source_version = None`**" |

Measured implementation state at HEAD `04eb3164`:

* `Provenance.source_version` is `str | None` and is emitted as JSON `null` when no source
  reports a version (verified through `build_snapshot`).
* `ErrorCode.VERSION_UNKNOWN` is **defined but produced nowhere in `src/`**.
* Three tests currently lock the `None` behaviour: `test_m4_mcp_discovery.py`
  (`test_missing_server_version_leaves_version_absent`), `test_m5_cli.py`
  (`test_cli_source_produces_operator_mapped_capabilities`).

The two candidate resolutions that were put to the operator:

1. **Conformance** — emit `source_version = "VERSION_UNKNOWN"` when a source reports none, so
   the two contracts hold and the otherwise-dead `ErrorCode.VERSION_UNKNOWN` becomes live.
2. **Keep `null`** — correct the wording of `DOMAIN_MODEL.md` §7 and
   `AUTHORITY_BOUNDARIES.md` §4, and record `ErrorCode.VERSION_UNKNOWN` as reserved-and-unused.

**Operator ruling: option 2 — KEEP_NULL.** Authoritative semantics for v0.1:

* `Provenance.source_version` represents a **version value explicitly reported by the source
  itself**. If the source declares a version, the field carries that exact sanitized string; if
  it does not, the field is `None` and the wire form is an explicit `"source_version": null`.
  The key stays present — absence is recorded, never represented by field omission.
* Version-probe stdout MUST NEVER be parsed or copied into `source_version`. A probe can
  establish availability only; it cannot invent source-owned version metadata.
* ToolBridge MUST NOT synthesize the literal sentinel `"VERSION_UNKNOWN"` into
  `source_version`. Rationale: `source_version` is source-owned data, and a ToolBridge-generated
  state marker would mix a state into the namespace of real source version strings — it would
  itself be invented metadata, which is exactly what A10 forbids.
* `ErrorCode.VERSION_UNKNOWN` stays in the frozen `ErrorCode` vocabulary, unchanged in name and
  order. Its v0.1 status is **RESERVED / UNEMITTED**: its existence does not require a producer,
  and a missing *optional* `source_version` is not itself an error.

Consequences: the M5 clarification row ("a CLI/native descriptor records `source_version = None`")
is now **authoritative** and no longer contradictory; `DOMAIN_MODEL.md` §7 and
`AUTHORITY_BOUNDARIES.md` §4 were corrected to the ruled semantics; the A10 evidence test in
`tests/test_m6_closure.py` was tightened to assert `source_version is None` and the presence of
the key.

## Cross-contract consistency check (post-closure)

Checked: D02, D07, D08, D10, D11, D12, D13, D17, D18, D20 against each other. Result: no
contradiction. Key couplings verified: D02 (no path in identity) ↔ D13 (no path in
snapshot); D08 digest over semantic payload ↔ D10 no-inline-raw (digests only, so
byte-equality survives raw volatility within the recorded-evidence-state definition); D11
pass-through env ↔ D12 evidence-model ban; D07 sorting ↔ D08 canonical bytes; D17 versions
↔ D08 (versions are inside the digested payload); D18 bounds ↔ D10 truncation flags;
D20/T5 ↔ D05 (`mcp.tool_invoke` is a capability string, not an API).

## Freeze gate

TOOLBRIDGE_V0_1_PLAN = **FROZEN** · P0_1_SEMANTIC_CLOSURE = PASS · READY_FOR_M0 = YES

## Revision log

- 2026-09-14: v0.1 plan frozen; P0.1 closures A1–A5 applied (this register, SNAPSHOT_SPEC,
  SECURITY, AUTHORITY_BOUNDARIES, DOMAIN_MODEL, TEST_PLAN, AGENTS.md).
- 2026-09-14: TB-M2 implemented. Implementation clarification added for the B1 size-bound
  mapping (above). D18 unchanged; `NormalizationStatus` unchanged; root `toolbridge.__all__`
  unchanged; no new dependency.
- 2026-09-14: TB-M3 implemented. Implementation clarification added for the registry
  operational mappings (above). D05/D07/D18 unchanged; `ToolId` and M2 normalization
  semantics unchanged; root `toolbridge.__all__` unchanged; no new dependency; no ranking or
  selection surface added.
- 2026-09-14: TB-M3 pre-commit adversarial closure — two narrow contract corrections:
  (1) the M4/M5 structural boundary is now M3-scoped (registry must not import or expose
  M4/M5 functionality; future `probes/`, `sources/`, `snapshot/`, `cli.py` are expected and
  permitted); (2) UNMAPPED evidence is collected from all submitted candidates with semantic
  dedupe, so unknown capabilities carried only by a discarded duplicate are no longer lost.
  Survivor selection, `ToolId`, the capability vocabulary, and the ranking boundary are
  unchanged.
- 2026-09-14: TB-M4 implemented. Implementation clarification added for the probe/MCP
  operational mappings (above). D11/D12/D14 unchanged; `ToolId`, M2 normalization, and M3
  registry semantics unchanged; root `toolbridge.__all__` unchanged; no new dependency.
  `subprocess` is confined to the private bounded metadata-probe machinery; there is no
  public arbitrary-command API and no `tools/call`.
- 2026-09-14: TB-M4 pre-commit adversarial closure. Seven corrections: version-probe argv
  bound to `probe_id`; `run_probe` refuses `mcp/handshake`; forwarded env values redacted as
  sensitive taint; inbound MCP metadata secret-scanned before domain entry; MCP version and
  tools-capability negotiation validated (profile = `2025-06-18 handshake-era stdio
  discovery`); deterministic tool-bound tiebreak; caller-configurable cwd removed; capture
  readers made cooperative (resource leak closed: 12 → 0 leaked threads over 6 timeouts).
  Root `toolbridge.__all__` unchanged; no new dependency.
- 2026-09-14: TB-M4 final pre-commit evidence closure. Three corrections: inbound metadata
  sanitisation completed (mapping keys as well as values, forwarded env values included,
  post-redaction key collisions fail/degrade the entry explicitly, serverInfo name/version
  sanitised); the 1024 tool bound enforced on the *reported* count; per-descriptor raw
  provenance restored (each descriptor digests its own sanitized entry, no source-wide
  listing digest). M3 R24 left frozen. Root `toolbridge.__all__` unchanged; no new
  dependency.
- 2026-09-14: TB-M5 implemented. Implementation clarification added for the snapshot /
  RunReport / CLI mappings (above). D08/D09/D10/D12/D13/D17/D18/D20 unchanged; `ErrorCode`,
  `NormalizationStatus`, `SchemaBlock`, `ProbeResult`, `ToolId`, M2 normalization, and M3
  registry semantics unchanged; root `toolbridge.__all__` unchanged; no new dependency
  (pydantic + stdlib only; `concurrent.futures` is stdlib and no `asyncio` is used anywhere).
  One context rule is disclosed in that table: a `SnapshotBuildContext` may declare a source
  that owns zero tools (operator-approved), so a configured-but-empty source is reportable.
- 2026-09-14: **M4 SECRET_GUARD classification correction** (operator-ruled, narrow). M5's
  measurement proved the committed `INCOMPLETE => SECRET_GUARD` mapping was a reader/
  termination race, not a security fact: 25 identical successful MCP discoveries produced
  `secret_guard=True` in 6 of them while availability, descriptor count and exit semantics
  were unchanged. An interim M5-side gating subset was **rejected** by the operator as a
  weakening of D12; the classification is corrected at M4 instead. `SecretGuardReason` is now
  exactly `BINARY` / `OVERSIZED`; an incomplete capture reports `complete=False`,
  `secret_guard=False`, `guard_reason=None`; capture completeness is diagnostic evidence in
  the RunReport and never enters `SnapshotBuildContext.secret_guard_reasons`. The M5 export
  gate returns to the simple frozen invariant — ANY unresolved SECRET_GUARD is refused — and
  `export_snapshot` now normalizes the candidate before reading the guard state, closing a
  mapping-representation bypass. Secret scanning, binary exclusion, the oversized-tail guard
  and the D12 never-copy-values rule are unchanged. Files touched: `probes/_process.py`,
  `snapshot/canonical.py`, `snapshot/builder.py`, `cli.py`, and the M4/M5 tests.
