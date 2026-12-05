# DOMAIN_MODEL — Veritas ToolBridge v0.1

All models are frozen (immutable) after construction. Serialization is canonical JSON
(SNAPSHOT_SPEC §2). Every type records `descriptor_schema_version="v0.1"` where applicable.

## 1. ToolId (identity, closure A3)

- **Construction**: `tool_id = "tb:" + source_type + ":" + source_id + ":" + encoded_canonical_name`.
- **Charset**: `source_id` and `canonical_name` must match `[a-z0-9._-]+`; any other
  character is percent-encoded (RFC 3986 unreserved set kept, everything else escaped,
  uppercase hex) — deterministic and reversible.
- **Stability**: stable across restarts and re-scans; stable across source version changes
  (version is metadata in Provenance, never part of identity).
- **What changes identity**: only a change of `source_type`, `source_id`, or the tool's
  `canonical_name`. **What does not**: description, schema, capabilities, availability,
  version, enumeration order, observed time, machine paths.
- **Not machine-path-derived** (A3): the executable path of a CLI tool is NEVER part of
  identity. Identity comes from the operator's stable configured `source_id`.
- **Collision semantics**: cross-source collisions are impossible by construction. A
  duplicate `canonical_name` within one source ⇒ `DUPLICATE_ID`: the duplicate is excluded,
  the source is marked DEGRADED, the event is recorded. Enumeration order never decides
  which id survives — the first canonical occurrence after sorting is deterministic.

## 2. ToolSource

Purpose: identify where a tool came from. Required: `source_type`, `source_id`.
Optional: `config_label` (operator's label), `declared_command_basename` (CLI only —
basename only, per A3). Invariants: `source_id` unique within a snapshot; charset per §1.
Equality: field equality. A resolved local absolute path is RunReport-only data.

## 3. ToolDescriptor

Required: `tool_id`, `canonical_name`, `source` (ToolSource), `descriptor_schema_version`.
Optional: `display_name`, `description` (≤8 192 chars, untrusted data), `input_schema`
(SchemaBlock), `output_schema` (SchemaBlock), `capabilities` (sorted list of
CapabilityBinding), `availability` (Availability), `effect_class_hint`
(READ/WRITE/COMMAND/UNKNOWN — descriptive only, see AUTHORITY_BOUNDARIES §3),
`determinism_hint`, `network_requirement`, `filesystem_scope_hint`, `provenance` (Provenance).

Invariants: `tool_id` matches §1 construction; capabilities sorted and unique;
description size bound enforced. Equality: canonical field equality.
Identity: exactly `tool_id`.

## 4. SchemaBlock and NormalizedToolSchema (D04, closure A2)

A `SchemaBlock` is the per-tool schema evidence pair:

- `normalization_status` ∈ `NORMALIZED | LOSSY | UNSUPPORTED | INVALID`
- `normalized` — present only when status ∈ {NORMALIZED, LOSSY}: the normalized subset
- `unsupported_keywords` — sorted list of keywords dropped from the normalized form (LOSSY)
- `raw_digest`, `raw_size`, `raw_truncated`, `raw_format` — digest evidence of the raw
  payload per the canonicalization contract (SNAPSHOT_SPEC §5). The snapshot does NOT
  inline the raw payload.

Supported subset (JSON-Schema-like inputs: MCP `inputSchema`, OpenAI function parameters):
`type, properties, required, items, enum, const, default, title, description,
additionalProperties`. A keyword outside this set ⇒ LOSSY (dropped from `normalized`,
preserved by digest, listed in `unsupported_keywords`). Unparseable ⇒ INVALID.
Non-schema text (CLI freeform) ⇒ UNSUPPORTED. **Normalization never invents semantics**:
no type guessing, no synthesized defaults, no silent keyword mapping.

Equality: canonical field equality. `output_schema` may be `DECLARED_ABSENT`
(source explicitly declares none) vs `UNKNOWN` (no declaration observed).

## 5. Capability and CapabilityBinding (D05)

Closed frozen vocabulary v0.1 (flat, dotted lowercase, no hierarchy):

`fs.read, fs.write, git.inspect, git.modify, shell.execute, python.execute, node.execute,
browser.navigate, search.web, net.http, mcp.tool_invoke`

`CapabilityBinding` = { `capability`, `binding_origin` ∈ {ADAPTER_DEFAULT, OPERATOR_MAP},
`evidence` (short provenance pointer) }. Invariants: capability must be in the vocabulary;
unknown names from sources are recorded as UNMAPPED evidence in the snapshot, never indexed;
no name heuristics ever. Note: `mcp.tool_invoke` is a capability *string constant* describing
MCP-exposed tools — it is not an API and carries no authority. Hierarchy/parent-child
semantics: none in v0.1 (deliberately; avoid ontology creep).

## 6. Availability and ProbeResult (D06)

`availability_status` ∈ `AVAILABLE | UNAVAILABLE | DEGRADED | UNKNOWN` (UNKNOWN is the
default when no probe is configured). `reason` ∈ {`PROBE_OK, PROBE_TIMEOUT, PROBE_FAILED,
PROBE_MISSING, PROBE_PARTIAL, NOT_PROBED`}. Mapping: timeout ⇒ UNAVAILABLE+PROBE_TIMEOUT
(never AVAILABLE); partial success ⇒ DEGRADED; probe missing/not configured ⇒ UNKNOWN.

`ProbeResult` (snapshot-safe part): `probe_id`, `availability_status`, `reason`,
`exit_code` (when a process ran), `stdout_truncated`, `stderr_truncated`, `redacted`
(bool). Timings, raw output, and full command lines with resolved paths are RunReport-only.

## 7. Provenance (closures A2/A3)

Required: `source_type`, `source_id`, `normalization_version`, `raw_digest` (per SchemaBlock
when raw existed). Optional: `source_version`, `raw_size`, `raw_truncated`, `raw_format`.
`source_version` is **optional source-owned provenance**: when the source itself declares a
version, the field carries that exact sanitized string; when the source does not declare one,
the serialized value is an explicit JSON `null` and the key is still present — absence is
recorded, never represented by omitting the field. ToolBridge never guesses or synthesizes a
version from probe output, and never writes a state marker such as `VERSION_UNKNOWN` into
`source_version`, which is reserved for real source-declared version strings (A10).
**No wall-clock fields** — `observed_at` is RunReport-only (A2/A3). Provenance must let a
reader answer "where did this information come from, in what form, at what normalization
semantics" without trusting the normalized view.

## 8. RegistrySnapshot

Header: `snapshot_schema_version`, `descriptor_schema_version`, `normalization_version`,
`toolbridge_version`, `source_count`, `tool_count`, `snapshot_digest`.
Body: `sources[]`, `tools[]`, `probes[]`, `unmapped_capabilities[]`, `issues[]` — all sorted
per D07.
The digest is computed and verified exactly per SNAPSHOT_SPEC §3 (non-self-referential).
The snapshot contains no timestamps, no run ids, no local paths, no raw payloads.

M5 clarification (the exact wire shapes are in SNAPSHOT_SPEC §7/§8):

- The header additionally carries `secret_guard` and `secret_guard_reasons`, derived as
  `secret_guard == bool(reasons)`; an in-memory candidate may be guarded, an exported file
  may not.
- The body additionally carries `issues[]` in the M3 `RegistryIssue` shape, so
  `DUPLICATE_ID` / `SOURCE_UNAVAILABLE` / `BOUND_EXCEEDED` evidence is visible in the
  artifact rather than only in the non-exported RunReport.
- `sources[]` is an M5 **projection**, not a copy of the registry's `SourceStatusRecord`:
  the D18 caps and the merged issues change `tool_count`, `issue_count` and `status`.
  `source_count` counts final emitted sources (a SKIPPED provider counts, with zero tools);
  `tool_count` counts final retained tools.
- No snapshot had ever been emitted before M5, so this completes the v0.1 wire format rather
  than changing it; `SNAPSHOT_SCHEMA_VERSION` stays `"v0.1"`.

## 9. RunReport (contrast)

Local-only diagnostics artifact: run id, wall-clock times, per-source/per-tool outcomes,
full error chains, resolved paths (including the resolved executable path and the resolved
native declarations path), bounded sanitized raw evidence (≤256 KiB/item, secret-scanned),
and the D18 `boundary_summary` (reported/retained totals and per-source before/after).
Explicitly NOT part of the snapshot contract and never exported as authoritative evidence.

Its shape is deliberately not frozen — it is a diagnostic, not a wire contract — but two
rules are absolute: environment/secret **values** never enter it, and a capture whose content
was excluded or whose tail was never scanned contributes no text. It is written as canonical
JSON plus one trailing LF.
