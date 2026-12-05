# INTEGRATION-CONTRACT — Veritas seam (future, M6 only)

Status: frozen conceptually in v0.1. **No integration code exists in this
repository and none may be added during v0.1.**

Frozen invariant: **MEMORY_HAS_NO_TRUTH_AUTHORITY** — memory is context, not
truth; the engine never decides which claim is true and never feeds authority
of any kind into Veritas.

## Direction (one-way, read-only)

```
Memory Graph ──RetrievalBundle (read-only context projection)──▶
    Veritas Context Plane ──▶ Z1 / Z3
```

- The adapter (future, separate package) maps `RetrievalBundle` entries into
  context-plane items.
- The projection is one-way, read-only, and **lossless with respect to conflict
  and provenance information**: unresolved contradictions are projected as
  unresolved, never pre-resolved.
- `explain()` structured reason codes travel with each entry; prose (derived)
  may be included for human display only.

## Hard prohibitions (MUST, forever)

The memory engine and any adapter built on it:

- MUST NOT grant, deny, or influence tool permissions.
- MUST NOT alter TaskSpec.
- MUST NOT authorize or influence DONE.
- MUST NOT override or feed the Verifier.
- MUST NOT modify budgets.
- MUST NOT silently resolve contradictions into "truth".
- MUST NOT mutate external project files.

## Dependency rules (mechanically checked — G10/G12)

- No `import veritas*` (other than this package's own `veritas_memory_graph`)
  anywhere in `src/`, `tests/`, `benchmarks/`, `tools/`.
- No Veritas type (TaskSpec, Verifier, Gateway, AgentRunner, budget/permission/
  DONE authority types) appears in this package's API surface — enforced by an
  identifier scan over `src/veritas_memory_graph/`.
- The engine accepts and returns only memory-domain types.
- CI gate: `python tools/acceptance_scan.py` must exit 0.

## Failure containment

If a future adapter misbehaves, removing it must restore a fully functional
standalone memory engine. The engine therefore has no callbacks, no hooks, and
no knowledge of Veritas concepts.
