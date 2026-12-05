# VERITAS MEMORY GRAPH — ARCHITECTURE (v0.1)

Status: frozen by the approved Implementation Plan + Plan Final Closure.
This document describes what IS implemented in M0–M4.

## 1. Stance

```
            callers (tests, benchmark runner, future adapter)
                               │  public API only
                               ▼
              ┌─────────────────────────────────────┐
              │      MemoryGraph facade (graph.py)  │
              └──┬────────┬─────────┬─────────┬─────┘
                 ▼        ▼         ▼         ▼
          lifecycle.py relations.py conflicts.py retrieval.py
                 │        │         │         │
                 └────────┴────┬────┴─────────┘
                               ▼
                  store.py  (SQLite + FTS5, one owned connection)
                  claims · relations · claims_fts
                  verify_invariants()

  ─ ─ ─ FUTURE / M6 ONLY — not in this codebase ─ ─ ─
  RetrievalBundle ──one-way projection──▶ Veritas Context Plane ──▶ Z1/Z3
  FORBIDDEN: anything → Verifier / DONE / permissions / TaskSpec / budgets
```

Frozen invariant: **MEMORY_HAS_NO_TRUTH_AUTHORITY**.

## 2. Modules

| Module | Responsibility |
|---|---|
| `contracts.py` | Enums, dataclasses, reason codes, typed errors, scope grammar, time normalization, provenance/metadata validation, ULID. Pure; no I/O. |
| `store.py` | The only SQL-touching module. Schema (claims, relations, claims_fts), external-content FTS triggers, connection ownership, `IntegrityError` translation at the store boundary. |
| `lifecycle.py` | `remember / get_claim / supersede / retract / expire / confirm / lineage`, `effective_status`, lifecycle validation. |
| `relations.py` | `relate()` — the five frozen edge types and every frozen constraint (self-loops, duplicates, canonical CONTRADICTS, exclusivity, single superseder, acyclicity). |
| `conflicts.py` | Pairwise `ConflictSet` construction, resolution status, `conflicts()`, `conflicts_for_claim()`. |
| `retrieval.py` | The frozen 5-stage pipeline and bundle assembly. |
| `explain.py` | Structured reason codes → `Explanation` (codes authoritative; prose derived). |
| `graph.py` | `MemoryGraph` facade: injectable clock, connection lifecycle, public API wiring. |

Import rule: only `store.py` executes SQL; every module may import `contracts.py`.

## 3. Persistence (Decision H + Final Closure 2B/4)

- One `sqlite3.Connection` per `MemoryGraph`, opened at construction with
  `check_same_thread=True`; `foreign_keys=ON`; WAL for file DBs.
- Instance contract: single-threaded, non-concurrent, no pool. `close()`
  explicit; context-manager supported; post-close operations raise
  `MemoryGraphClosedError`. `:memory:` survives arbitrarily many operations on
  one instance.
- Tables (only these three):

```sql
claims(id TEXT PRIMARY KEY, content, scope, source CHECK(enum),
       source_ref NOT NULL CHECK(length>0), confidence CHECK(0..1),
       status CHECK(ACTIVE|SUPERSEDED|RETRACTED), created_at, observed_at,
       last_confirmed_at, valid_from, valid_until, superseded_by,
       superseded_at, retracted_at, metadata JSON-text,
       CHECK(valid_from < valid_until when both present))
relations(kind CHECK(5 frozen types), src_id, dst_id, c_src, c_dst,
          confidence, provenance TEXT NOT NULL CHECK(length>0) [+ json_valid],
          created_at, UNIQUE(kind,c_src,c_dst), CHECK(src<>dst))
claims_fts  FTS5 external content on claims(rowid), tokenize='unicode61',
          kept in sync by AFTER INSERT/UPDATE/DELETE triggers.
```

- Defensive DB constraints back the domain layer; the store translates
  provenance-shaped `IntegrityError`s into `ProvenanceRequiredError` and all
  others into `StorageIntegrityError` (two-layer rule, Final Closure item 6).

## 4. Determinism

- Injectable `clock` (returns `YYYY-MM-DDTHH:MM:SSZ`); benchmarks pin it.
- Ranking sort key `(fts_rank ASC, scope_rank ASC, claim_id ASC)`;
  `fts_rank` is raw bm25 — lower is better; absolute values are not research
  evidence and are masked in frozen benchmark JSON.
- All serialized output is canonical JSON (`sort_keys=True`).
- Benchmarks use fixed caller-supplied claim ids.

## 5. Benchmark harness

`benchmarks/scenarios/mXX.py` each build a fresh in-memory graph with a fixed
stepped clock and fixed ids, run queries, and return a structured document;
`benchmarks/expected/mXX.json` is the frozen canonical JSON. `runner.py`
rebuilds, compares byte-for-byte, and computes the six approved metrics
(`metrics.py`). No model, no LLM, no network.
