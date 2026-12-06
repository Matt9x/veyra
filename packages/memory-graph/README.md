# Veritas Memory Graph

A standalone, deterministic memory **relationship** engine: typed claims with
mandatory provenance, explicit relations, temporal validity, scope visibility,
pairwise conflict sets, and fully explained retrieval.

This is a standalone research/mechanism package (project-0012), with no Core
dependency or adapter inside this repository. Core already has an optional M6A
consumer (`memory_graph_adapter.py`, wired by `dailydriver.py`), default OFF through
`VERITAS_MEMORY_GRAPH`. When `VERITAS_RETRIEVAL_POLICY_X1` is also enabled, Core
routes that context through RetrievalPolicy. This describes the source seam and
defaults, not a live run or an enabled production graph. Nothing here may touch
Verifier, DONE, permissions, TaskSpec, or budgets.

## License

[MIT](LICENSE) · Copyright (c) 2026 Matt9x

## Frozen invariant

> **MEMORY_HAS_NO_TRUTH_AUTHORITY** — the engine stores, relates, ranks and
> explains claims. It never decides which claim is true. Unresolved
> contradictions are preserved and surfaced, never silently resolved.

## Design core

- **Claims** carry provenance (`source` + `source_ref`, mandatory), confidence
  (surfaced only — zero decision authority), one hierarchical scope, four time
  kinds, and a small stored lifecycle (`ACTIVE / SUPERSEDED / RETRACTED`;
  `EXPIRED` / `NOT_YET_VALID` are derived from the validity interval).
- **Relations** are explicit, typed edges — never inferred:
  `SUPPORTS`, `CONTRADICTS`, `SUPERSEDES`, `DERIVED_FROM`, `CAUSED_BY`.
- **Supersession is an explicit act.** Recency never auto-wins.
- **Conflicts are pairwise** (`CONTRADICTS` edges) and reported with resolution
  status; there is no winner selection anywhere.
- **Retrieval is deterministic:** FTS MATCH → scope filter → temporal/status
  filter → rank (`fts_rank` ASC — raw SQLite bm25, lower is better) → 1-hop
  relation-neighborhood attachment. Every result carries structured reason
  codes. Contradiction rivals are always attached; lexical rank cannot hide
  them.
- **Persistence:** one SQLite file (or `:memory:`) with FTS5. Two tables and one
  FTS virtual table. No server, no network, no vector store.

## Layout

```
src/veritas_memory_graph/   contracts, store, lifecycle, relations,
                            conflicts, retrieval, explain, graph facade
benchmarks/                 M01–M14 deterministic scenarios + metrics runner
tests/                      behavioral tests (stdlib unittest)
tools/acceptance_scan.py    G10/G12 authority + dependency scans
```

## Quick start

```python
from veritas_memory_graph import MemoryGraph

with MemoryGraph(":memory:") as mg:
    mg.remember("entry point is app.py", scope="project:alpha",
                source="file", source_ref="pyproject.toml", claim_id="mc_old")
    new, old = mg.supersede("mc_old", {"content": "entry point was moved to main.py",
                                      "scope": "project:alpha",
                                      "source": "tool", "source_ref": "mv app.py main.py"},
                            provenance={"source": "agent", "source_ref": "commit:abc123"})
    bundle = mg.retrieve("entry point", scope="project:alpha")
    for r in bundle.results:
        print(r.claim.id, [rc.code for rc in r.reason_codes])
```

## Running tests and benchmarks

```
python -m unittest discover -s tests -v          # behavioral tests
python benchmarks/runner.py                      # M01–M14 + six metrics
python benchmarks/runner.py --determinism-replay # byte-identical double run
python tools/acceptance_scan.py                  # G10 / G12 scans
```

Python >= 3.10, stdlib only. SQLite must have FTS5 (verified: 3.50.4).

## Docs

- `MEMORY-SEMANTICS.md` — the frozen semantic contract (authoritative)
- `ARCHITECTURE.md` — modules, dataflow, schema
- `INTEGRATION-CONTRACT.md` — the future Veritas seam and hard prohibitions
- `AGENTS.md` — working rules for coding agents in this repo
