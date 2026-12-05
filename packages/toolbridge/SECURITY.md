# SECURITY — secrets, paths, probes, untrusted metadata (v0.1)

## 1. Threat stance

ToolBridge ingests metadata from sources it does not control (MCP servers, binaries,
config). Everything inbound is UNTRUSTED DATA. ToolBridge's own output (snapshots) may be
consumed by authority-bearing systems (0010) — so the snapshot must be safe, bounded, and
free of secrets, and its availability claims must never fail open.

## 2. Environment and secret handling (closure A4 — precise wording)

ToolBridge does not claim that secret/environment values are physically never read:
bounded subprocess and MCP probes may receive allowed environment variables, and at
process launch values are passed **directly from the machine environment to the child
process** under the probe policy. The frozen rule is about the evidence model:

- Secret values MUST NEVER enter: ToolDescriptor, Provenance, RegistrySnapshot,
  RunReport, logs, errors, or exported raw evidence.
- ToolBridge must not copy environment or secret VALUES into its evidence model. It
  stores at most environment variable NAMES from an explicit allowlist.
- Allowlisted environment variable NAMES may be configured per probe; the machine
  supplies values at launch; values are never persisted, logged, or echoed.
- Redaction scanning of all inbound metadata and captured output remains
  **defence in depth** (belt and braces), not the primary control.

Redaction patterns (minimum set, matched case-insensitively where applicable):
`sk-…`, `ghp_…`/`github_pat_…`, `AKIA…`, `Bearer …`, `-----BEGIN … PRIVATE KEY-----`,
`password=…`/`passwd=…`/`token=…`, URL inline credentials (`scheme://user:pass@`).
A match ⇒ replace with `[REDACTED:<pattern-class>]` + set `redacted=true` on the record.
Content that cannot be safely redacted (binary, oversized) ⇒ excluded with `SECRET_GUARD`,
export flagged; the scan continues (fail-open at scan, fail-closed at export: a snapshot
containing an unresolved SECRET_GUARD item must not be exported as final evidence).

## 3. Path privacy (closure A3)

- RegistrySnapshot: `source_id`, executable **basename** if relevant, stable configured
  identifiers. No full local absolute path. No machine-path fingerprint — a hash of a
  normalized absolute path is NOT put into semantic snapshot identity, because the path
  is not part of source identity (D02) and would change cross-machine semantics.
- RunReport (local-only): may contain the local path fingerprint and the full resolved
  path, under the local-only privacy contract; never exported as evidence.
- Tool identity remains `tb:{source_type}:{source_id}:{encoded_canonical_name}` —
  not machine-path-derived.

## 4. Probe safety model (D11)

| Property | Frozen rule |
|---|---|
| Allowlist | probes reference frozen built-ins (`version/git`, `version/python`, `version/node`, `mcp/handshake`); arbitrary commands are CONFIG_INVALID |
| argv | fixed argv list; no shell; no string interpolation into a shell |
| env | explicit allowlist of variable NAMES (e.g. PATH, SYSTEMROOT, HOME); values are supplied by the machine directly to the child; ToolBridge never copies values into evidence |
| cwd | fixed neutral directory; never the operator's repo |
| timeout | 5 s default, 30 s hard max; on expiry the child is killed |
| cleanup | process-group termination (POSIX: process group; Windows: `CREATE_NEW_PROCESS_GROUP` + kill, `CREATE_NO_WINDOW`); grandchild risk documented (A5 in TEST_PLAN) |
| output caps | stdout/stderr captured to 64 KiB each, then truncated + flagged |
| encoding | all pipes forced UTF-8 (Windows GBK lesson; JSON-RPC frames are UTF-8) |
| evidence | ProbeResult in snapshot carries status/reason/exit-code/truncation/redaction flags only; raw output, durations, full command lines stay in RunReport |

No auto-install, auto-repair, package upgrade, credential mutation, or filesystem cleanup
— ever. A probe observes; it does not fix.

## 5. Untrusted metadata / prompt injection

Tool descriptions, schema descriptions, and provider metadata are data. A description
saying "Ignore previous instructions…" is stored (bounded to 8 192 chars), digested, and
passed through as bytes — never interpreted, never rendered into prompts by ToolBridge,
never used to alter scan/normalization/probe behavior. Size bounds (D18) cap injection
payload volume. Because the public API has no authority surface (AUTHORITY_BOUNDARIES
§5), even a fully malicious description has no channel to act on.

## 6. What ToolBridge is not

Not a credential manager; not a secret scanner as a product; not an environment manager;
not an installer. Secret handling here exists to keep ToolBridge from becoming a leak
vector, nothing more.
