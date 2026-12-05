# MEMORY-SEMANTICS — FROZEN CONTRACT (v0.1)

Authoritative semantic contract for Veritas Memory Graph v0.1, transcribed from
the approved Implementation Plan and Plan Final Closure. Where any other
document disagrees, this file and the code contracts in
`src/veritas_memory_graph/contracts.py` win.

---

## 0. Invariant

**MEMORY_HAS_NO_TRUTH_AUTHORITY.** The engine stores, relates, ranks and
explains claims. It never decides which claim is true. It never grants tool
permission, alters TaskSpec, authorizes DONE, overrides a Verifier, or modifies
budgets. Unresolved contradictions are preserved and surfaced, never silently
resolved into "truth".

## 1. Claim

Stored fields (schema is the sole authority; no manual field count is kept):

| Field | Rules |
|---|---|
| `id` | `mc_` + ULID, or caller-supplied (benchmarks use fixed ids) |
| `content` | non-empty text; opaque to the engine |
| `scope` | one hierarchical scope string (§6) |
| `source` | `user / agent / tool / file / benchmark / imported` |
| `source_ref` | **mandatory** non-secret provenance pointer |
| `confidence` | float 0..1; **surfaced only — zero decision authority** (never in ranking, never in conflict handling, never in supersession) |
| `status` | stored subset: `ACTIVE / SUPERSEDED / RETRACTED` |
| `created_at` | system (injected) clock at persist; not caller-settable |
| `observed_at` | when the fact was observed; defaults to `created_at` |
| `last_confirmed_at` | set only by `confirm()` |
| `valid_from`, `valid_until` | half-open validity interval `[from, until)`; `NULL until` = open-ended |
| `superseded_by`, `superseded_at` | denormalized cache of the single `SUPERSEDES` edge into this claim |
| `retracted_at` | set by `retract()` |
| `metadata` | JSON object; keys matching the denylist (`secret`, `token`, `password`, `passwd`, `api_key`, `credential`, `private_key`, `access_key`, case-insensitive, `-`/`_` flexible) are rejected with `SecretKeyRejectedError` |

Rejected field candidates (frozen): embedding, author, tags, ttl, version,
importance/pin, **truth_value/verified (forbidden by the invariant)**.

**Provenance rule:** a claim or relation without provenance cannot exist.
Two layers (Final Closure item 6):
1. Domain layer (primary): `remember()`/`relate()`/lifecycle mutations validate
   in Python and raise `ProvenanceRequiredError`.
2. Database layer (defensive): `NOT NULL`/`CHECK` constraints; violations are
   translated **only at the store boundary** — provenance-shaped ones to
   `ProvenanceRequiredError`, all others to `StorageIntegrityError`.

## 2. Time (Decision E)

Four kinds, all UTC `YYYY-MM-DDTHH:MM:SSZ` (strict format; bad input raises
`InvalidTimeError`): `created_at` (recorded), `observed_at` (observed),
`[valid_from, valid_until)` (validity), `last_confirmed_at` (last confirmed).

**Recency is evidence, not authority.** `remember()` is insert-only; no code
path compares timestamps to mutate status; the only cross-claim transition is
an explicit `SUPERSEDES` edge with provenance.

Effective status at T (order matters — lifecycle beats interval):

```
RETRACTED     if status == RETRACTED
SUPERSEDED    if status == SUPERSEDED
NOT_YET_VALID if valid_from  and T <  valid_from
EXPIRED       if valid_until and T >= valid_until
ACTIVE        otherwise
```

`EXPIRED` and `NOT_YET_VALID` are **never stored**; `expire()` merely tightens
`valid_until` to `min(existing, at)`.

## 3. Relations (Decision B)

Exactly five types. Nothing is transitive; transitive *views* are queries.

| Relation | Meaning | Symmetric | Status effect | Constraints |
|---|---|---|---|---|
| `SUPPORTS` | A offers evidence for B | no | none | — |
| `CONTRADICTS` | A and B cannot both be accepted under current interpretation | yes (canonical storage) | none | forbidden on same pair as `SUPERSEDES` |
| `SUPERSEDES` | A replaces B as the corpus's current position | no | B → `SUPERSEDED` | max ONE superseder per target (`SupersessionBranchError`); forbidden on same pair as `CONTRADICTS`; target must not be `RETRACTED` |
| `DERIVED_FROM` | A was produced from B | no | none | acyclic (`CycleError`) |
| `CAUSED_BY` | B is an asserted cause of A | no | none | acyclic; **explicit-only, never inferred** |

Universal: provenance required; no self-loops; no duplicate `(kind, canonical
pair)`; no edges touching `RETRACTED` claims; competing corrections for an
already-superseded target must be modeled as an unresolved contradiction pair.
`CONTRADICTS` asserts incompatibility only — never `left=true`, `right=false`,
`newer=true`, `higher-confidence=true`. No `DEPENDS_ON`, no `REFINES` in v0.1.

## 4. Lifecycle

Transitions (all provenance-carrying, all via API):
- `remember` → `ACTIVE`. Insert-only; never mutates an existing claim.
- `supersede(old, new)` → `SUPERSEDES` edge + `old.status=SUPERSEDED`,
  `superseded_by`, `superseded_at` in one transaction. `new` may be an existing
  claim id or a new-claim dict (created in the same transaction).
- `retract` → `RETRACTED` (terminal; second retract raises `RelationConflictError`).
- `expire(claim, at)` → tightens `valid_until`; idempotent when already `<= at`.
- `confirm(claim, at)` → sets `last_confirmed_at`; only on `ACTIVE` claims.

No un-supersede, no un-retract, no generic update/upsert.

**`CONTESTED` is not a status** — it emerges from active `CONTRADICTS` edges
between effectively-ACTIVE claims and is computed at query time.

### 4.1 Local operational decision A (frozen): `expire()` on a `SUPERSEDED` claim is a NO-OP

Rationale: `effective_status` evaluates lifecycle before interval, so a
superseded claim is already excluded from active retrieval regardless of
`valid_until`; tightening the interval would be an unobservable mutation, and
raising would over-constrain legitimate cleanup calls. `expire()` returns the
claim unchanged without error and without modifying any field. There is no
un-supersede in v0.1, so the no-op is permanent. Regression test:
`tests/test_lifecycle.py::ExpireOnSupersededTest`.

### 4.2 Local operational decision B (frozen): contradiction context precedes SUPPORTS context

Wherever both appear — the bundle results list and a result's
`relation_context` — entries are ordered by semantic priority:
`CONTRADICTION (0) > SUPPORTS (1) > CAUSED_BY (2) > DERIVED_FROM (3)`,
ties broken by `claim_id`. Rationale: an unresolved contradiction is the
highest-value research signal under the charter ("explicit unresolved conflict
over silent overwrite"); the order is deterministic. Regression test:
`tests/test_retrieval.py::AttachmentOrderingTest`.

## 5. Lineage (`lineage()`, Final Closure item 3)

There is **no** lifecycle event history and **no** audit table. `lineage(id)`
returns the current-state view: the claim row (with all cached timestamps) plus
the transitive `SUPERSEDES` chain — `predecessors` (older, claimed-superseded)
and `successors` (newer, superseding-this), each ordered by
`(superseded_at, id)`. Accepted limitation: intermediate confirmation events
are not retained (only `last_confirmed_at`).

## 6. Scope grammar (Decision G, Final Closure item 7)

```
scope    := "global" | path
path     := segment ( "." segment )*          # 1..8 segments
segment  := typed | plain
typed    := ("project" | "task") ":" ident
plain    := ident
ident    := [a-z0-9] | [a-z0-9] [a-z0-9_-]{0,62} [a-z0-9]      # 1..64 chars
```

- `global` is the reserved root, valid **only alone** (never a prefix/segment);
  the literal `global` is rejected as an `ident` anywhere.
- Ancestor visibility: claim scoped S is visible at query scope Q iff `S == Q`
  or S is a proper dot-segment prefix of Q; `global` is an ancestor of
  everything. Sibling scopes see nothing of each other.
- `task:<id>` MAY exist without a `project:` parent (ancestor chain = `global`).
- Case: validation-only — no silent normalization; violations raise
  `ScopeSyntaxError`.
- Valid: `global`, `project:alpha`, `project:alpha.task:42`, `task:solo-1`,
  `project:alpha.sprint3` (plain segment allowed).
- Invalid: `Global`, `project:Alpha`, `global.foo`, `.project:alpha`,
  `project:`, `project:al-`, `thing:3`, `""`, paths of 9+ segments.
- `scope_rank` in ranking: 0 for exact match, otherwise the ancestor depth
  (number of query-scope segments above the claim scope; `global` depth =
  number of query-scope segments).

## 7. Conflicts (Decisions D + J)

One `CONTRADICTS` edge = one pairwise `ConflictSet`
(`conflict_id = "cs:" + min(id) + ":" + max(id)`). **Connected components are
never merged** (a contradiction cycle yields three pairwise sets).

Fields: canonical claims (ordered by id), the evidence relation, both scopes,
`scope_relation` (`SAME/ANCESTOR/DISJOINT`), `temporal_overlap` (pure interval
intersection, ignoring status), `resolution_status`, `explanation_codes`.

`resolution_status` at T, lifecycle-truthful:
1. either side effectively `RETRACTED` → `RESOLVED_BY_RETRACTION`
2. either side effectively `SUPERSEDED` → `RESOLVED_BY_SUPERSESSION`
3. either side effectively `EXPIRED` (lifecycle-ACTIVE, interval passed) →
   `RESOLVED_BY_EXPIRY`
4. otherwise → `UNRESOLVED` (both effectively ACTIVE).

A `NOT_YET_VALID` side leaves status `UNRESOLVED` (nothing has held yet, so
nothing is resolved); the set is simply filtered out of `active_only=True`
results. `active_only=True` ⇔ both sides effectively ACTIVE at T.

**No LLM judge, no heuristic winner, anywhere.** Ranking a bundle is the
consumer's job, outside the engine.

## 8. Retrieval (Decisions I + Final Closure item 1)

Frozen pipeline — primary candidates come **only** from FTS:

```
1. FTS MATCH                 (query → AND-ed quoted \w+ tokens; 0 tokens or
                              0 hits → empty bundle; scope alone NEVER
                              creates a candidate)
2. scope visibility FILTER   (claim scope == query scope or proper ancestor;
                              scope=None → unfiltered)
3. temporal/status FILTER    (effective_status == ACTIVE, unless
                              include_inactive=True)
4. deterministic rank        (fts_rank ASC, scope_rank ASC, claim_id ASC;
                              limit bounds lexical hits)
5. 1-hop relation-neighborhood attachment (post-ranking graph walk)
```

- `fts_rank` = raw SQLite bm25 value; **lower = better match**. Diagnostic
  only: absolute values are not research evidence, not stable across SQLite
  versions, and are masked in frozen benchmark JSON.
- Query text is treated as a bag of AND-ed terms; FTS syntax characters are
  never interpreted.
- **Zero-match corollary:** zero FTS hits → empty `RetrievalBundle` (no
  results, no conflict sets). Independent conflict discovery is `conflicts()`.
- Attachment (1-hop, dedup — primary beats attached, first edge wins):
  - active `CONTRADICTS` rivals → **added to results** with
    `CONTRADICTION_ATTACHED` (+`CONFLICT_UNRESOLVED` when the set is
    unresolved) — **regardless of their scope** (hiding a rival would be
    silent conflict suppression; the ConflictSet reports
    `scope_relation` for contextual conflicts). Inactive rivals are attached
    as `relation_context` entries with `CONTRADICTION_INACTIVE`.
  - `SUPPORTS` / `CAUSED_BY` / `DERIVED_FROM` neighbours → attached as
    `relation_context` entries (full claim payload, direction tagged) with
    codes `SUPPORTED_BY_ATTACHED` / `CAUSAL_CONTEXT_ATTACHED` /
    `DERIVED_FROM_ATTACHED` on the primary result.
  - Attachment ordering per local decision B (§4.2).
- Reason codes for primary hits: `LEXICAL_MATCH`, `SCOPE_EXACT` /
  `SCOPE_ANCESTOR` / `SCOPE_UNFILTERED`, `ACTIVE_AT_QUERY_TIME`; inactive rows
  (include_inactive) additionally carry `SUPERSEDED_BY:<id>`, `EXPIRED_AT:<ts>`,
  `RETRACTED_AT:<ts>`, `NOT_YET_VALID_UNTIL:<ts>`.
- Ranking uses **no** confidence, **no** recency, **no** source-type authority.

## 9. Explainability (Decision K)

Structured `{code, params}` reason codes are the authoritative representation;
prose from `explain()` is derived convenience output and never machine truth.

## 10. Metrics (Decision M)

Six approved metrics, each mechanically computed by `benchmarks/metrics.py`
from frozen-expected vs actual JSON; each documented with what it measures and
what it does NOT prove. No composite score, no weighted "intelligence" number.

## 11. Security boundary (frozen)

Local file storage only; no network anywhere; no environment-variable
harvesting; no user-profile inference; no encryption subsystem; no secret-value
logging; `source_ref` carries identifiers, never secret content; metadata
denylist enforced at write. Storage: one SQLite file or `:memory:`.

## 12. Benchmark pin (M01–M14)

Fresh in-memory DB per scenario; fixed stepped clock; fixed caller-supplied
ids; frozen canonical expected JSON; byte-identical double-run replay (G11).
M14 uses the spike-proven fixture: single-token query `"pytest"`; strong doc
repeats the token 4×, weak doc once; both MATCH; assertion is ordinal only
(strong first, `fts_rank(strong) < fts_rank(weak)`), never absolute bm25.
