# ARCHITECTURE — Veritas ToolBridge v0.1

## 1. Module map and dependency direction

```
            ┌────────────┐
            │   domain   │  dataclasses/pydantic models, enums, error codes, tool_id logic
            └─────▲──────┘
                  │
   ┌──────────────┼───────────────┬──────────────┐
   │              │               │              │
┌──┴───────┐ ┌────┴────────┐ ┌────▼─────┐ ┌──────▼─────┐
│ sources  │ │normalization│ │  probes  │ │  (nothing  │
│(adapters)│ │ (schemas)   │ │(bounded) │ │  else)     │
└──┬───────┘ └─────────────┘ └──────────┘ └────────────┘
   │        registry ──► domain, normalization, sources, probes
   │           │
   │        snapshot ──► registry, domain   (canonical serializer + RunReport)
   │           │
   └──────── cli ──► snapshot, registry (thin TOML-driven entry)
```

Dependency direction is strictly downward: `domain` depends on nothing; `registry` composes
the layers; `snapshot` serializes; `cli` orchestrates. No cycles. No imports from sibling
Veritas projects, ever.

## 2. Language and dependency policy (D01)

Python >=3.12 (family floor of 0010/0014; local 3.14 runs it). Src layout `src/toolbridge/`.
Runtime dependency: **pydantic v2 only** — justification: strict validation of untrusted
inbound metadata (charset rules, bounds, fail-closed scalar handling) is the safety core of
this project, and pydantic frozen models are the family-precedent contract style (0010, 0014).
Everything else is stdlib (`json`, `hashlib`, `hmac`, `subprocess`, `tomllib`, `argparse`,
`pathlib`). Dev dependency: pytest.

Deliberately excluded for v0.1: MCP SDK (a hand-rolled 2-method JSON-RPC client keeps the
surface and the encoding/timeout/cleanup controls explicit; revisit if MCP scope grows
beyond initialize/tools-list), jsonschema library (structural subset inspection only — we
never validate instances), database, web server, vector store, message bus, agent/LLM SDK.

## 3. Source model (D03)

Four source types, frozen as a tagged union `source_type ∈ {MCP, CLI, NATIVE, PROVIDER}`:

- What counts as a **source**: one configured, stable-identified provider of tool metadata
  (an MCP server, a CLI tool group, a native declaration set, a provider account). A source
  exposes **many tools**.
- What counts as a **tool**: one invocable unit named by its source (`canonical_name`),
  described by a schema. One tool may bind **many capabilities**.
- What counts as a **capability**: a term of the closed v0.1 vocabulary (DOMAIN_MODEL §5)
  bound to a tool by adapter default or explicit operator mapping — never inferred by name
  heuristics.

Adapters declare and discover; they never invoke. Boundaries:

| Type | v0.1 scope | Explicitly out |
|---|---|---|
| MCP | stdio discovery: one-shot `initialize` → `tools/list` per scan, server command from operator config, stdlib JSON-RPC client, forced UTF-8 pipes | invocation/call, HTTP/SSE, sessions, resources/prompts, sampling, reconnect |
| CLI | explicit declarative per-tool config (name/description/declared schema/probe ref) + allowlisted metadata probes (`--version`-class) | generic `--help` parsing of arbitrary binaries, auto-discovery, inference of executable semantics |
| NATIVE | tools declared in-process by the host (declarative dicts/declarations in v0.1) | conflating "native" with OS executables; import-time magic |
| PROVIDER | interface frozen only; config section parses → NOT_IMPLEMENTED | any concrete provider adapter |

Terminology freeze: **native** = registered by the host application in-process;
**executable** = an OS binary addressed by a CLI source. Never mixed.

## 4. Scale bounds (D18)

| Bound | Value | On breach |
|---|---|---|
| max sources per scan | 64 | CONFIG_INVALID |
| max tools per source | 1024 | BOUND_EXCEEDED marking, source DEGRADED |
| max total tools | 4096 | BOUND_EXCEEDED marking |
| max schema size per tool | 256 KiB | truncated + flagged, raw digest over canonicalized prefix |
| max description length | 8 192 chars | truncated + flagged |
| probe stdout/stderr capture | 64 KiB each | truncated + flagged |
| probe timeout | 5 s default, 30 s max | child killed, UNAVAILABLE + PROBE_TIMEOUT |

Breach handling is always "mark, never silently drop".

## 5. Error model

Codes: `SOURCE_UNAVAILABLE, PROBE_TIMEOUT, PROBE_FAILED, SCHEMA_UNSUPPORTED, SCHEMA_INVALID,
NORMALIZATION_LOSSY, VERSION_UNKNOWN, PERMISSION_DENIED (reserved: local config access only),
PARSE_FAILED, NAME_INVALID, DUPLICATE_ID, BOUND_EXCEEDED, CONFIG_INVALID, INTERNAL_INVARIANT`.

Failure containment levels: **tool-level** failures mark one tool and continue;
**source-level** failures mark one source (status OK / PARTIAL / FAILED / SKIPPED) and
continue; **snapshot-level** failures (CONFIG_INVALID, INTERNAL_INVARIANT) abort with no
snapshot written. One broken source never blocks discovery of the others.

## 6. Observability

The RunReport (local-only, never exported as evidence) answers: which sources were scanned,
which tools failed normalization and why, which probes timed out, observed_at and durations,
resolved executable paths, bounded secret-safe raw evidence (≤256 KiB per item).
No telemetry platform, event bus, or tracing backend.

## 7. X4 seam (designed, NOT implemented, D19)

Future handoff: a Veritas Core adapter reads the snapshot FILE (no import, no shared process)
and consumes `tool_id`, `capabilities`, `availability`, normalized schema, provenance digest.
ToolBridge passes no execution approval, no safety verdict, no DONE decision — the snapshot
contains no such concepts. The seam is the file format frozen in SNAPSHOT_SPEC.md; nothing else.

## 8. Relation to the Veritas planes

| Project | Relation in v0.1 |
|---|---|
| 0010 Veritas | none (zero modification, zero import). `effect_class_hint` vocabulary echoes its ToolDefinition effect classes for future readability only |
| 0011 VeritasBench | none; future evaluation hooks (discovery/normalization accuracy) noted in TEST_PLAN only |
| 0012 MemoryGraph | none; a snapshot could later be imported as provenance-tagged claims — deferred |
| 0013 SkillForge | none; its `required_tool_classes` is a future capability consumer — deferred |
| 0014 RetrievalPolicy | none; distinct plane (0014 retrieves evidence/context, 0015 describes tool capabilities) |
