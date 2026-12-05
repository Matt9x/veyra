# API_SPEC — Veritas ToolBridge v0.1

Public surface is deliberately small. The M0 authority-surface allowlist test (T5) freezes
`toolbridge.__all__`; every addition below requires a deliberate allowlist + test update
(AUTHORITY_BOUNDARIES §5). Internal machinery (probe runner, MCP client) is private
(`_`-prefixed) and exempt from the authority scan by design.

## 1. Public API (targets by milestone; M0 implements none of these yet)

```python
# M3 — registry
class CapabilityRegistry:
    def all_tools(self) -> list[ToolDescriptor]: ...            # sorted by tool_id
    def tools_by_capability(self, capability: str) -> list[ToolDescriptor]: ...
    def capabilities_of(self, tool_id: str) -> list[str]: ...   # sorted
    def source_status(self) -> list[SourceStatus]: ...          # sorted by (source_type, source_id)
    # No ranking, no "best tool", no selection policy. Ever.

# M5 — snapshot
def build_snapshot(
    registry: CapabilityRegistry,
    *,
    context: SnapshotBuildContext,
) -> RegistrySnapshot: ...
def export_snapshot(snapshot: RegistrySnapshot, path: Path) -> str: ...   # returns digest
def verify_snapshot(path: Path) -> VerificationResult: ...    # recompute digest from payload

# M5 — orchestration (pure; no network beyond configured probes)
def scan(config: ToolBridgeConfig) -> ScanOutcome: ...        # registry + RunReport data
```

`build_snapshot` takes an explicit `SnapshotBuildContext` because a `CapabilityRegistry`
owns no source labels, no probe evidence, no orchestration issues, and no guard reasons:

```python
SnapshotBuildContext(
    sources=tuple[SnapshotSourceEvidence, ...],   # source_type, source_id,
                                                  # config_label, declared_command_basename
    probes=tuple[SnapshotProbeEvidence, ...],     # source_type, source_id, ProbeResult
    orchestration_issues=tuple[RegistryIssue, ...],
    secret_guard_reasons=tuple[str, ...],         # BINARY / OVERSIZED
)
```

The context is not a second registry, a planner, a selector, or authority state. Every
`registry.source_status()` key must be described exactly once (a missing one is
`CONFIG_INVALID`); a context may also declare a source that owns zero tools, so a
configured-but-empty source can still be reported.

`verify_snapshot` returns a structured `VerificationResult` (`ok`, `status ∈ {VERIFIED,
VERIFY_FAILED}`, optional `error_code`, both digests) rather than a bare boolean.
`VERIFY_FAILED` is an M5-local status, not an `ErrorCode`: the frozen M1 error vocabulary
has no such member and M5 does not add one.

The public surface is `toolbridge.snapshot` and `toolbridge.cli`. The root
`toolbridge.__all__` allowlist stays exactly the five version constants.

Nothing in this surface accepts a task request, returns a permission decision, mutates task
authority, or declares completion (AUTHORITY_BOUNDARIES §5).

## 2. Error model

Error codes (DOMAIN_MODEL / ARCHITECTURE §5) travel in structured records
(`tool_errors`, `source_errors`), never as exceptions across the registry boundary.
Containment: tool-level and source-level failures are recorded and the scan continues;
`CONFIG_INVALID` and `INTERNAL_INVARIANT` abort with no snapshot written.

## 3. Configuration (TOML, stdlib `tomllib`) — contract frozen here, parsed from M5

```toml
[scan]
max_probes_in_flight = 4          # bounded concurrency, default 4
probe_timeout_seconds = 5         # default 5, hard max 30

[privacy]
runreport_raw_bytes = 262144      # ≤256 KiB RunReport raw evidence cap

[source.mcp.filesystem-server]
command = ["uvx", "mcp-server-filesystem", "C:/data"]   # explicit operator config
# discovery only: initialize → tools/list, one-shot per scan

[source.cli.git]
command_basename = "git"          # resolution recorded in RunReport only
probe = "version/git"             # allowlist reference
[source.cli.git.tools.read_log]
description = "Read git history"
input_schema_text = "json:{...}"  # declared schema inline (declarative, not parsed --help)
capabilities = ["git.inspect"]    # explicit operator capability map

[source.native.host-tools]
declarations = "native/host_tools.json"   # declarative native tool set

[source.provider.anthropic]
# interface reserved — concrete adapter NOT_IMPLEMENTED in v0.1
# parsing this section yields NOT_IMPLEMENTED, never a silent skip
```

Rules: unknown source type ⇒ CONFIG_INVALID; duplicate `source_id` (globally, across source
types) ⇒ CONFIG_INVALID; more than 64 sources ⇒ CONFIG_INVALID; unknown probe reference ⇒
CONFIG_INVALID; a probe timeout outside `(0, 30]` ⇒ CONFIG_INVALID; provider sections accept
the shape but scan yields `NOT_IMPLEMENTED` per source (recorded, visible).

`input_schema_text` / `output_schema_text` carry an explicit M2 input category: a `json:`
prefix means "declared JSON" and the remainder is parsed as such. Text without the prefix is
freeform evidence and normalizes to `UNSUPPORTED` — it is never sniffed as a schema. A tool
with no declared schema records `null` (no declaration observed).

### Native declarations file (M5)

`[source.native.<id>].declarations` points at a JSON file, resolved relative to the config
file's directory:

```json
{"tools": [
  {"name": "host_echo", "display_name": null, "description": "Echo in-process",
   "input_schema": {"type": "object"}, "output_schema": null,
   "capabilities": ["fs.read"], "effect_class_hint": "READ"}
]}
```

Duplicate `name` values, a non-object root, or a missing/unreadable/unparseable file is
`CONFIG_INVALID` (no snapshot). The resolved absolute path is RunReport-only evidence and
never enters the snapshot.

### Declared CLI tool shape (M5)

```toml
[source.cli.git.tools.read_log]
display_name = "Read git history"          # optional
description = "Read git history"           # optional, truncated at the D18 bound
input_schema_text = "json:{...}"           # optional; see the category rule above
output_schema_text = "json:{...}"          # optional
capabilities = ["git.inspect"]             # optional; OPERATOR_MAP bindings
effect_class_hint = "READ"                 # optional, descriptive only
```

The TOML section key is the canonical tool name; redeclaring `name` (or `source_id`) inside
the section is `CONFIG_INVALID`. Capabilities are never inferred from names, descriptions,
schemas, or executable names — an unknown name stays visible as UNMAPPED evidence.

## 4. Probe allowlist (frozen built-ins, M4)

`version/git` → `git --version`; `version/python` → `python --version`;
`version/node` → `node --version`; `mcp/handshake` → MCP initialize + tools/list.
Config may reference built-ins only in v0.1; arbitrary commands are CONFIG_INVALID.
Probe mechanics (argv fixing, no shell, scrubbed env NAMES allowlist, 64 KiB caps,
timeout, process-group cleanup, forced UTF-8) are specified in SECURITY.md §4.

## 5. CLI entry (M5)

```bash
python -m toolbridge scan --config toolbridge.toml --out snapshot.json --report runreport.json
```

Exit codes: 0 = snapshot written; 2 = CONFIG_INVALID (no snapshot); 3 = internal invariant
(no snapshot); 4 = EXPORT_REJECTED — an unresolved SECRET_GUARD, so no snapshot is written
but `runreport.json` still is. `runreport.json` is local-only; handle it under the privacy
contract (SECURITY.md §3).

Both `--out` and `--report` are required. There is no `verify` subcommand in v0.1:
`verify_snapshot` is a library function under `toolbridge.snapshot`.
