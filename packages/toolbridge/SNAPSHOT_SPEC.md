# SNAPSHOT_SPEC — canonical serialization and digest contract (v0.1)

## 1. Two artifacts, one rule

| | RegistrySnapshot | RunReport |
|---|---|---|
| Nature | semantic / normalized / deterministic evidence | diagnostic / observation-specific |
| Wall clock, run ids | forbidden | required |
| Full local paths, path fingerprints | forbidden (basename only) | allowed, local-only privacy contract |
| Raw source payload | **never inlined**; digest evidence only | allowed, ≤256 KiB/item, secret-scanned |
| Export as evidence | yes | never |

## 2. Canonical JSON (frozen)

```python
canonical_bytes = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")   # no BOM
```

The snapshot file is `canonical_bytes + b"\n"` (single trailing LF). Any consumer MUST
re-canonicalize the parsed object rather than hash file bytes.

## 3. Digest contract — non-self-referential (closure A1)

```
semantic_payload        = RegistrySnapshot canonical object EXCLUDING the snapshot_digest field
canonical_payload_bytes = canonical_json(semantic_payload)
snapshot_digest         = "sha256:" + hex(sha256(canonical_payload_bytes))
final_snapshot          = semantic_payload + { "snapshot_digest": snapshot_digest }   # added last
```

Verification (`verify_snapshot`):

1. Parse the file as JSON.
2. Remove the `snapshot_digest` field from the top-level object.
3. Canonicalize the remaining payload and recompute the digest.
4. Compare with the stored value using a constant-time comparison
   (`hmac.compare_digest`).
5. Mismatch ⇒ `VERIFY_FAILED` with both digests reported; the snapshot MUST NOT be
   treated as evidence.

Invariants:

- **SNAPSHOT_SELF_HASH = CLOSED** — the digest field never hashes itself: it is computed
  over the payload *excluding the snapshot_digest field*, so `snapshot_digest =
  f(snapshot_digest)` is structurally impossible.
- **INV-S1**: identical semantic payload ⇒ identical `snapshot_digest` (deterministic
  function, no randomness, no time).
- **INV-S2**: any mutation of the payload (including tampering the digest field itself)
  ⇒ verification fails, because verification always recomputes from the payload.
- **INV-S3**: `snapshot_digest` is added last and is never an input to any body field.

## 4. Determinism promise, precisely stated (closures A2/A3)

Define the **recorded evidence state** of a scan = normalized descriptors + descriptor
metadata + canonicalized raw digests + capability bindings + availability outcomes.

Promise (not weakened): the same recorded evidence state ⇒ byte-identical
`RegistrySnapshot` file (modulo the fixed trailing newline), hence semantic equality ==
byte-for-byte equality for snapshots, and v0.1 promises BOTH.

Consequences, made explicit:

- Map-order and whitespace differences in a source's raw payload do NOT change the
  snapshot (digests are taken over canonicalized raw, §5).
- A source that embeds genuinely volatile bytes (e.g. a timestamp) inside its payload
  changes the canonicalized raw digest and therefore the snapshot. ToolBridge reports
  this as changed source evidence; it never hides it behind "semantic" equivalence.
- Wall-clock time, run ids, and machine paths cannot break replay because they are
  absent from the snapshot by contract.
- Filesystem/enumeration order cannot break replay because every collection is sorted
  (D07): sources by `(source_type, source_id)`, tools by `tool_id`, capabilities and
  error lists lexicographically, keys by canonical JSON `sort_keys`.

## 5. Raw evidence contract (closure A2)

The snapshot stores, per schema/probe payload: `raw_digest`, `raw_size`,
`raw_truncated`, `raw_format ∈ {json, text, binary}`. It does NOT inline arbitrary
original raw payload. If a small raw payload is ever required in the snapshot for a
specific frozen reason, it must first receive a frozen canonicalization contract here.

Canonicalization contract for digest inputs (frozen):

- `json`: parse, re-serialize with §2 canonicalization ⇒ digest those bytes. Map order
  and whitespace are thereby normalized away.
- `text`: decode UTF-8 (errors="replace"), normalize CRLF/CR → LF, strip trailing
  whitespace at end of payload ⇒ digest those bytes.
- `binary`: digest the verbatim bytes (no canonicalization is possible; format flag
  makes the sensitivity explicit).

`raw_size` = byte length of the canonicalized payload actually digested;
`raw_truncated` = true when the canonicalized payload exceeded the 256 KiB bound and the
digest covers the deterministic 256 KiB prefix. Truncation is deterministic (fixed
bound, fixed cut) and therefore replay-safe.

RunReport MAY retain bounded sanitized raw evidence ≤256 KiB per item, only after the
secret scan (SECURITY.md §2) passes or redaction is applied.

## 6. Version fields (D17)

Every snapshot embeds, independently: `snapshot_schema_version="v0.1"`,
`descriptor_schema_version="v0.1"`, `normalization_version="v0.1"`,
`toolbridge_version="0.1.0"`. Bump rules: package semver for code changes;
`normalization_version` bumps whenever normalization semantics change (keyword set,
status rules, canonicalization contract); snapshot/descriptor schema versions bump only
on wire-format change. All four are inside the digested payload.

## 7. Snapshot body element shapes (M5, v0.1 wire format)

DOMAIN_MODEL §8 named the body sections; M5 fixes their exact elements. No snapshot had
ever been emitted before M5, so this defines the v0.1 wire format rather than changing it
— `SNAPSHOT_SCHEMA_VERSION` stays `"v0.1"`.

Header, in addition to §6: `source_count` = the number of final emitted source records,
`tool_count` = the number of final retained tool records, plus the two guard fields below.
A SKIPPED provider source counts toward `source_count` and contributes zero tools.

`secret_guard: bool` and `secret_guard_reasons: [str]` (sorted, unique, vocabulary
`BINARY / OVERSIZED` — see §8 for why capture completeness is not in this vocabulary) are
**derived**: `secret_guard == bool(reasons)`, never independently settable.

`sources[]` — sorted by `(source_type, source_id)`:

```json
{"source_type": "...", "source_id": "...", "status": "OK|PARTIAL|FAILED|SKIPPED",
 "tool_count": 0, "issue_count": 0, "unmapped_count": 0,
 "config_label": null, "declared_command_basename": null}
```

These are the FINAL M5 projection, not a copy of the M3 `SourceStatusRecord`: the D18 caps
and the merged issues can change `tool_count`, `issue_count` and `status`. An M5 boundary
that removes a tool from a source makes that source `PARTIAL` and gives it exactly one
SOURCE-scoped `BOUND_EXCEEDED` issue. `declared_command_basename` is CLI-only evidence
(DOMAIN_MODEL §2); an MCP source records `null` and its resolved path stays in the
RunReport.

`tools[]` — sorted by `tool_id`, each element exactly `ToolDescriptor.model_dump(mode="json")`.

`probes[]` — sorted by `(source_type, source_id, probe_id)`, one element per executed probe:

```json
{"source_type": "...", "source_id": "...", "probe_id": "...",
 "availability_status": "...", "reason": "...", "exit_code": null,
 "stdout_truncated": false, "stderr_truncated": false, "redacted": false}
```

`unmapped_capabilities[]` — the M3 `UnmappedCapability` shape, in M3 order. Never dropped.

`issues[]` — exactly the M3 `RegistryIssue` shape, sorted and semantically deduplicated by
`(scope, source_type, source_id, tool_id or "", code)`:

```json
{"code": "...", "scope": "SOURCE|TOOL", "source_type": "...", "source_id": "...",
 "tool_id": null}
```

No `GLOBAL` scope exists, and no count field is added to an issue. Boundary arithmetic
(`reported_total_tools`, `retained_total_tools`, per-source before/after) lives only in the
RunReport's `boundary_summary`.

`snapshot_digest` is added last and is never an input to any of the above.

## 8. Candidate vs exported file (M5, closure A1 + D12)

Two distinct states, and they must not be confused:

| State | `secret_guard` | Exportable |
|---|---|---|
| in-memory candidate | MAY be `true` with non-empty reasons | no |
| exported `snapshot.json` | MUST be `false` with `reasons == []` | yes |

**ANY unresolved SECRET_GUARD blocks export.** `export_snapshot` normalizes the candidate
first and reads the guard state from the resulting payload, so a guarded plain mapping is
refused exactly like a guarded `RegistrySnapshot` — no input representation bypasses the
invariant. The candidate's guard state must be internally consistent: `false + []` is
eligible, `true + non-empty` is refused, and `false + non-empty`, `true + empty`, a
non-boolean flag, or a candidate carrying no guard state at all are structurally rejected
(`INTERNAL_INVARIANT`). The target file is neither created nor overwritten on refusal; the
CLI exits 4 and still writes the local RunReport. A written file is self-verified before the
atomic replace, so a partial or tampered final file can never be observed.

The guard vocabulary is exactly the two states SECURITY §2 names: `BINARY` (content that
could not be safely redacted, withheld entirely) and `OVERSIZED` (the retained prefix is
redacted, but the discarded tail was never scanned).

**Capture completeness is not SECRET_GUARD.** Whether the capture reader observed a natural
EOF (`SanitizedCapture.complete`) is diagnostic evidence: it is decided by a race against
child termination, so it is not a stable security fact. An incomplete capture keeps
`secret_guard = false` and `guard_reason = null`, is reported in the RunReport, and never
affects export eligibility or the snapshot bytes. The superseded `INCOMPLETE` guard reason no
longer exists in v0.1; capture incompleteness is exactly the diagnostic described here.
