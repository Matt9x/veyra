# IMPLEMENTATION_PLAN — Veritas ToolBridge v0.1

Conventions: tasks have IDs `TB-M<n>-<nnn>`; every milestone states goal / allowed scope /
expected files / tests / exit criteria / stop conditions / dependency on the prior
milestone. 26 tasks total. Universal stop conditions for every milestone: any invariant
red; any authority-surface creep; any non-frozen dependency request; any need to modify
0010–0014 ⇒ halt and report `SEMANTIC_CONTRACT_CONFLICT` (or `SCOPE_VIOLATION`).

## M0 — Constitution / Contracts  ✅ DONE (this run)

Goal: frozen docs + minimal executable skeleton + machine-checkable contracts. Allowed:
docs, package skeleton, version constants, structural tests, plain-dict canonical-JSON
fixture. Forbidden: real MCP discovery, CLI probing, subprocess execution, registry,
snapshot scanning, provider adapters, X4, Veritas integration.

| Task | Content | Status |
|---|---|---|
| TB-M0-001 | Frozen document set (12 docs) reflecting P0.1 closures A1–A5 | done |
| TB-M0-002 | Package skeleton: `pyproject.toml`, `src/toolbridge/{__init__,version}.py`, hygiene files, four version constants | done |
| TB-M0-003 | Machine-checkable authority constitution (T5) + canonical JSON/digest fixture (T3/T4) + hygiene tests (T1/T2/T6) + doc-marker tests (T7); `python -m pytest -q` green | done |

Files: `README.md, AGENTS.md, PRODUCT_CHARTER.md, AUTHORITY_BOUNDARIES.md,
ARCHITECTURE.md, DOMAIN_MODEL.md, API_SPEC.md, SNAPSHOT_SPEC.md, SECURITY.md,
TEST_PLAN.md, IMPLEMENTATION_PLAN.md, DECISIONS.md, .gitignore, .gitattributes,
pyproject.toml, src/toolbridge/*, tests/test_m0_contracts.py`.
Exit: T1–T7 green. Stop conditions honored: no subprocess/network/db/pydantic-model code.
Dependency: frozen plan (P0.1 PASS). Git baseline: deferred — flat `main` only, requires
explicit operator confirmation (workspace SOP).

## M1 — ToolDescriptor

Goal: deterministic identity + descriptor + provenance models. Files: `domain/models.py`,
`domain/errors.py`, `domain/toolid.py`, `domain/provenance.py`. Tests: I01 (+ round-trip).
Exit: descriptor round-trips canonically; identity contract (DOMAIN_MODEL §1) holds incl.
percent-encoding and DUPLICATE_ID policy unit tests. Dependency: M0.

| Task | Content |
|---|---|
| TB-M1-001 | pydantic frozen models: enums, error codes, ToolSource, ToolDescriptor |
| TB-M1-002 | tool_id construction, charset + percent-encoding, duplicate policy |
| TB-M1-003 | Provenance + canonicalized raw digest/size/truncation/format (A2 contract) |
| TB-M1-004 | canonical descriptor round-trip + schema_version embedding |

## M2 — Schema Normalization  ✅ DONE (this run)

Goal: heterogeneous schema ⇒ SchemaBlock with explicit status. Files:
`normalization/inspect.py`, `normalization/normalize.py`. Tests: I03, I07, I11(schema
bound), I12. Exit: supported-subset keywords normalize; unknown keyword ⇒ LOSSY with
`unsupported_keywords`; unparseable ⇒ INVALID; non-schema ⇒ UNSUPPORTED; nothing invented.
Dependency: M1.

| Task | Content | Status |
|---|---|---|
| TB-M2-001 | JSON detection/parse + supported-keyword inspector | done |
| TB-M2-002 | NormalizedToolSchema model + canonical re-serialization | done |
| TB-M2-003 | LOSSY / UNSUPPORTED / INVALID handling + raw digest preservation | done |
| TB-M2-004 | normalization_version stamping + status rule tests | done |

Files added: `src/toolbridge/normalization/{__init__,inspect,normalize}.py`,
`tests/test_m2_normalization.py` (N01–N27 + supporting cases). Exit evidence: `python -m
pytest -q` ⇒ 68 passed (23 pre-existing M0+M1 + 45 M2); root `toolbridge.__all__` unchanged;
no new dependency; no M1 model modified. The B1 size-bound mapping (oversized schema ⇒
UNSUPPORTED + `normalized=None` + `raw_truncated=True` + `BOUND_EXCEEDED` diagnostic) is
recorded as an implementation clarification in DECISIONS.md; `NormalizationStatus` stays a
four-value enum.

## M3 — Capability Registry  ✅ DONE (this run)

Goal: deterministic registry + closed vocabulary. Files: `registry/registry.py`,
`registry/vocabulary.py`. Tests: I02, I09. Exit: sorted deterministic queries; UNMAPPED
capability evidence; source-level failure containment (one broken source never blocks
others). Dependency: M1, M2.

| Task | Content | Status |
|---|---|---|
| TB-M3-001 | registry insert/dedupe + DUPLICATE_ID containment | done |
| TB-M3-002 | closed capability vocabulary + binding origins + UNMAPPED evidence | done |
| TB-M3-003 | deterministic queries + total ordering | done |
| TB-M3-004 | source/tool failure isolation records | done |

Files added: `src/toolbridge/registry/{__init__,vocabulary,registry}.py`,
`tests/test_m3_registry.py` (R01–R25 + supporting cases). Exit evidence: `python -m
pytest -q` ⇒ 98 passed (68 pre-existing M0–M2 + 30 M3); exhaustive 5040-permutation replay
yields one identical semantic registry state; root `toolbridge.__all__` unchanged; no new
dependency; no M1/M2 model modified; `normalization` is not imported by `registry`.
Identity is exactly `ToolDescriptor.tool_id`; the duplicate survivor is the
lexicographically first canonical descriptor bytes (input-order independent). Registered
capability indexing uses the survivor only, while UNMAPPED evidence is collected from **all**
submitted candidates and deduplicated by its semantic key — an unknown capability carried
only by a discarded duplicate stays visible and is never indexed. D18 source/total scan
bounds are deliberately NOT implemented here — they remain with the scan/snapshot
orchestration milestone; M3 adds no locally invented capacity limit. R25 is an M3-scoped
boundary (the registry must not import or expose M4/M5 functionality) and deliberately does
not assert that future `probes/`, `sources/`, `snapshot/`, or `cli.py` can never exist.

## M4 — Probe Layer  ✅ DONE (this run)

Goal: bounded, allowlisted availability probes incl. MCP discovery. Files:
`probes/spec.py`, `probes/runner.py`, `probes/redact.py`, `sources/mcp_discovery.py`.
Tests: I04, I05, I06, I12. Exit: timeout kills child (verified); output capped; UTF-8
forced; redaction defence-in-depth proven; MCP one-shot handshake against a stub server
in tests (no network beyond stdio pipes to a local child). Dependency: M1 (registry
independent; M3 optional for mapping).

| Task | Content | Status |
|---|---|---|
| TB-M4-001 | ProbeSpec + built-in allowlist enforcement (config ⇒ CONFIG_INVALID otherwise) | done |
| TB-M4-002 | bounded runner: timeout, caps, scrubbed-env NAMES, process-group cleanup, UTF-8, availability mapping (never fail-open) | done |
| TB-M4-003 | redaction scanner (SECURITY §2 pattern set) + SECRET_GUARD/export-flag rules | done |
| TB-M4-004 | MCP stdio discovery: initialize → tools/list, one-shot, UTF-8 frames, stub-server tests | done |

Files added: `src/toolbridge/probes/{__init__,spec,runner,redact,_process}.py`,
`src/toolbridge/sources/{__init__,mcp_discovery}.py`, `tests/test_m4_probes.py`,
`tests/test_m4_mcp_discovery.py`. Exit evidence: `python -m pytest -q` ⇒ 221 passed
(98 pre-existing M0–M3 + 123 M4); root `toolbridge.__all__` unchanged; no new dependency
(pydantic + stdlib only); no M1/M2/M3 model or semantics changed. The only public execution
entry point is `run_probe(ProbeSpec)`, which accepts only the frozen built-in *version*
probes; the operator-configured MCP argv is reachable only via `discover_mcp_tools`. MCP
framing is the published stdio contract (newline-delimited JSON-RPC 2.0, UTF-8) under the
single frozen profile `2025-06-18 handshake-era stdio discovery` — not an invented protocol,
and not a generic claim of support for every MCP revision. M4 owns `probes/` and `sources/`
only; the structural tests are scoped to those subtrees and do not assert that M5's packages
cannot exist. `snapshot/` and `cli.py` are NOT implemented.

Pre-commit adversarial closure (2026-09-14) corrected seven defects before commit:
version-probe argv bound to `probe_id`; `run_probe` refuses `mcp/handshake`; forwarded
environment values redacted as sensitive taint; inbound MCP metadata secret-scanned before
domain entry; MCP version and tools-capability negotiation validated; deterministic
tool-bound tiebreak; caller-configurable `cwd` removed; capture readers made cooperative
(measured resource leak closed: 12 → 0 abandoned threads over 6 timeouts).

Final pre-commit evidence closure (2026-09-14) completed three more: inbound metadata
sanitisation now covers mapping **keys** as well as values and includes the forwarded
environment values (post-redaction key collisions drop the entry explicitly via
`PARSE_FAILED` + `metadata_key_collisions`); `serverInfo.name`/`.version` are sanitised
before entering `McpDiscoveryResult` and `Provenance`; the 1024 tool bound is enforced on the
**reported** count (not only the structurally valid subset); and each descriptor's
`Provenance.raw_*` now digests **that tool's own sanitized entry** instead of a source-wide
listing digest. M3's committed `R24` was left frozen and unedited.

Final coverage pass (2026-09-14) closed two test-scope gaps found in M4 itself: the no-shell
structural scan now covers **both** M4 subtrees (`probes/` *and* `sources/`, previously only
`probes/`), and the POSIX branches of `peek_stream` / `signal_process_group` /
`spawn_bounded` are exercised through injected seams, satisfying the original M4 §19
requirement that "platform-specific behavior must remain deterministic and testable through
unit/stub seams". Both seam tests were proven live with a negative control that broke each
POSIX branch in turn (3 failures), then restored byte-identically.

## M5 — Snapshot  ✅ DONE (this run)

Goal: the v0.1 product output. Files: `snapshot/canonical.py`, `snapshot/builder.py`,
`snapshot/runreport.py`, `cli.py`. Tests: I08 (replay), I11. Exit: byte-identical replay
on same evidence state; `verify_snapshot` rejects tampering (INV-S2); CLI produces
snapshot.json + runreport.json from TOML. Dependency: M1–M4.

| Task | Content | Status |
|---|---|---|
| TB-M5-001 | canonical serializer + non-self-referential digest (A1) + verify_snapshot | done |
| TB-M5-002 | snapshot builder + RunReport split (A2/A3 field placement) | done |
| TB-M5-003 | CLI `scan` entry: TOML config ⇒ snapshot.json + runreport.json | done |
| TB-M5-004 | replay determinism harness (order-shuffled sources ⇒ identical bytes) | done |

Files added: `src/toolbridge/snapshot/{__init__,canonical,builder,runreport}.py`,
`src/toolbridge/{config,cli,__main__}.py`, `src/toolbridge/sources/{cli_source,native_source}.py`,
`tests/test_m5_snapshot.py`, `tests/test_m5_cli.py`. The only modified M1–M4 file is an
additive export in `src/toolbridge/sources/__init__.py`; no M1–M4 semantics changed and the
root `toolbridge.__all__` allowlist is unchanged.

Exit evidence: `python -m pytest -q` ⇒ 334 passed (221 pre-existing M0–M4 + 113 M5);
`git diff --check` clean; `python -m toolbridge scan --config … --out … --report …` writes a
verified snapshot plus a local report; two scans of the same evidence are byte-identical
while their `run_id` / `observed_at` differ; shuffling the declared source order and the
worker count does not move a byte.

M5 owns the D18 scan/snapshot boundaries that M3 deliberately left to it: sources > 64 is
`CONFIG_INVALID`; tools/source > 1024 and total > 4096 are enforced by marking (one
SOURCE-scoped `BOUND_EXCEEDED` per affected source, no `GLOBAL` scope, no silent drop) with
the arithmetic recorded only in the RunReport. `build_snapshot` takes an explicit
`SnapshotBuildContext` because a registry owns no probe evidence; the export gate rejects
**any** unresolved SECRET_GUARD and the CLI exits 4 without writing a snapshot.

Post-implementation reconciliation (operator-ruled): the M5 measurement showed M4's
`INCOMPLETE => SECRET_GUARD` mapping was not a stable security fact (25 identical successful
MCP discoveries produced the guard in 6), because capture completeness is decided by a race
against child termination. Rather than exempting it at the M5 gate, the classification was
corrected at M4: `SecretGuardReason` is now exactly `BINARY` / `OVERSIZED`, an incomplete
capture reports `complete=False` with `secret_guard=False` and `guard_reason=None`, and
capture completeness is diagnostic evidence only. `export_snapshot` also normalizes the
candidate before reading the guard state, so a guarded plain mapping cannot bypass the gate.
D12 is unchanged. See the M4 classification correction entry in DECISIONS.md.

`snapshot/` and `cli.py` are implemented; M6 has NOT started and X4 has NOT started.

## M6 — v0.1 Closure  ✅ DONE

Goal: adversarial hardening and freeze. Tests: I01–I12 complete. Exit: invariant suite
green; adversarial matrix A1–A15 answered with evidence; docs frozen; authority-surface +
dependency audits green. Dependency: M5.

| Task | Content | Status |
|---|---|---|
| TB-M6-001 | invariant suite I01–I12 completion + gap review | done |
| TB-M6-002 | adversarial review evidence for A1–A15 (TEST_PLAN §4) | done |
| TB-M6-003 | docs freeze + final audit (authority surface, stdlib-dependency audit, version stamp) | done |

**TB-M6-001 — gap review result.** Every invariant already had live evidence; the review found
three real gaps and filled them, and locked the whole I01–I12 map by symbol existence (a
renamed or deleted test now breaks the mapping loudly, not silently):

* **I06** — the invariant covers *logs and errors*, not only artifacts. Added
  `test_i06_cli_diagnostics_never_carry_a_secret_on_any_exit_path` (artifact paths plus the
  fail-closed config-error path on stderr).
* **I10** — the authority-surface proof now covers the **whole shipped package** (every public
  definition and parameter name in `src/toolbridge/**`), not only the top-level files M0 T5
  scans.
* **I12** — the invariant covers *pipes and serialized artifacts*. The pipe half was already
  proved; added `test_i12_serialized_artifacts_are_utf8_under_a_legacy_codepage`, which runs
  the CLI with `PYTHONIOENCODING=cp936` and proves the written snapshot/RunReport are still
  UTF-8, BOM-free, and verifiable.

**TB-M6-002 — adversarial matrix.** All fifteen items map to named evidence; items that had no
direct test now have one (A10 never-guessed, A13 source vanished, A15 anti-creep). Every
deferred residual is asserted to be documented verbatim in TEST_PLAN §4, and A5's grandchild
residual is asserted present in SECURITY.md.

* **A10 — RESOLVED: `KEEP_NULL`.** The M6 review found that `DOMAIN_MODEL.md` §7 and
  `AUTHORITY_BOUNDARIES.md` §4 normatively required a `VERSION_UNKNOWN` sentinel in
  `source_version` while the implementation (and the M5 clarification) recorded `None`.
  Operator ruling: `source_version` is optional source-owned data — a source-declared version
  is recorded verbatim, a missing one is explicit JSON `null` with the key still present, a
  version-probe's stdout is never parsed into it, and no ToolBridge sentinel is synthesized.
  `ErrorCode.VERSION_UNKNOWN` stays in the frozen vocabulary as **RESERVED / UNEMITTED**; a
  missing optional version is not an error. Both contracts were corrected and the conflict is
  closed in DECISIONS.md. No production code changed — the implementation already matched the
  ruling.

**TB-M6-003 — audits and freeze.** All green: version stamp (four frozen constants + root
`__all__`), stdlib-dependency audit (every import root in the package is stdlib or `pydantic`),
forbidden and sibling-import audit, environment-access audit (confined to `probes/spec.py`),
document presence/consistency, unfinished-marker scan, and a collection-time-disable gate.

New file: `tests/test_m6_closure.py` (21 tests). No production file changed by M6.

**TOOLBRIDGE v0.1 IS FROZEN.**

## Explicitly out of scope after M6

M7/X4 implementation, Veritas integration, provider adapter, MCP invocation — each
requires a new frozen decision entry before any work starts.
