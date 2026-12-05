# RETRIEVAL-SEMANTICS.md — frozen decision semantics for v0.1

Authority: `PLAN.md` (`PLAN_REVISION = "v0.1-closure1.1"`). This document
specifies, operationally, exactly what the implementation must do. Any
internal inconsistency discovered during implementation is reported as
`SEMANTIC_CONTRACT_CONFLICT` — semantics are never silently changed.

Version constants (frozen):

- `RETRIEVAL_POLICY_VERSION = "v0.1"`
- `CANDIDATE_SCHEMA_VERSION = "v0.1"`
- `METRIC_VERSION = "v0.1"`
- `PLAN_REVISION = "v0.1-closure1.1"`

---

## 1. Evidence need

`EvidenceNeed`: `need_id, kind, description, query_terms (non-empty), scope|None,
priority, status, required_source_types|None, blocked_by (prerequisite need_ids),
host_blocked, created_at (logical), metadata`.

Priority ranks are explicit and frozen: `P0=0, P1=1, P2=2, OPTIONAL=3`.
A **required need** is any need with `priority_rank < 3`. OPTIONAL needs never
block a stop decision.

Kinds (closed, 5): `FACT, IMPLEMENTATION, CONFIGURATION, BEHAVIOUR,
COUNTEREVIDENCE`. Kind implies default required source types (used when the
need sets none):

| Kind            | default required_source_types            |
|-----------------|------------------------------------------|
| FACT            | `first_party_file`, `documentation`      |
| IMPLEMENTATION  | `first_party_file`                       |
| CONFIGURATION   | `configuration`                          |
| BEHAVIOUR       | `test_output`, `documentation`           |
| COUNTEREVIDENCE | (any)                                    |

`COUNTEREVIDENCE` needs carry `metadata.targets` — the subject_keys / need_ids
they argue against.

## 2. Need status lifecycle

`OPEN → COVERED | CONTESTED | BLOCKED`

- **COVERED** — at least one PUBLIC, in-scope, novel candidate was selected for
  the need through need-match (scope + source-type + query-term coverage ≥
  threshold). This means "relevant evidence was retrieved", never "the claim is
  true". Exception: a COUNTEREVIDENCE need is covered only by explicit
  opposition (§8).
- **CONTESTED** — the need's OWN covering evidence contains unresolved
  contradiction: ≥1 unresolved `ConflictRecord` involves at least one item
  covering the need (any availability state counts). A need's own conflict
  NEVER produces BLOCKED. CONTESTED never auto-reverts and never regresses
  under evidence eviction.
- **BLOCKED** — the need cannot proceed because of a prerequisite, not its own
  evidence. A need is never both CONTESTED and BLOCKED.

### 2.1 blocked_reason precedence (R0-B, frozen)

For one need, evaluated over its DIRECT `blocked_by` prerequisites only (no
recursive root-cause inference):

1. `HOST` — the need itself is explicitly host-blocked (`host_blocked = true`).
2. `CONFLICT` — any DIRECT prerequisite is CONTESTED.
3. `DEPENDENCY` — any DIRECT prerequisite is OPEN or BLOCKED.

Otherwise the need is not dependency-blocked. Frozen example: N1 (timeout) is
covered by evidence saying 30 and 60 → `N1 = CONTESTED`; N2 (retry policy) has
`blocked_by = [N1]` → `N2 = BLOCKED`, `blocked_reason = CONFLICT`.

## 3. Scope (Closure-6 + R0-A + 1.1.2)

`Scope = {project: str|None, path_prefixes: tuple[str,...]|None,
source_types: tuple[str,...]|None, tags: tuple[str,...]|None}`.

`path_prefixes` are canonical repository-relative POSIX prefixes. Matching MUST
respect path boundaries:

- A **directory prefix** ends with `/` (e.g. `"src/"`) and matches every
  descendant: `src/a.py`, `src/sub/a.py`.
- An **exact-file prefix** does not end with `/` (e.g. `"src/config.py"`) and
  matches ONLY that exact path. It MUST NOT match `src/config.py.bak`,
  `src/config.py.old`, or `src/config.py/sub`.
- Raw unrestricted `str.startswith()` is forbidden.

Canonicalization rejects: absolute paths (drive letters, leading `/`, UNC),
`.` components, `..` components, backslashes (before or after normalization),
and empty path segments.

Frozen pure functions:

- `scope_normalize(s)` — canonical form (sorted components, canonical prefixes).
- `scope_within(c, r)` — candidate within request iff: projects equal (or
  request project None) ∧ every candidate path matches some request prefix
  (or request prefixes None) ∧ candidate source_types ⊆ request source_types
  (or None) ∧ candidate tags ⊆ request tags (or None). Fail-closed: if the
  effective scope constrains paths and the candidate carries no path
  information, the candidate is NOT within.
- `scope_relation(candidate, effective)` → `EXACT | CONTAINED | OUT_OF_SCOPE`
  — `OUT_OF_SCOPE` if not within; `EXACT` if normalized scopes are equal or
  the candidate's own path equals an effective prefix; `CONTAINED` otherwise.
  Effective scope = `need.scope` when the need declares one, else request scope.

Selection requires `scope_within(candidate, request.scope)`. `need.scope` only
narrows need-match. Ranking tier: `EXACT=2`, `CONTAINED=1`.

**SCOPE != PERMISSION (N12).** Scope filters relevance over candidates the host
already authorized. Within-scope ≠ authorized. Scope never expands across
cycles. Authorization is the host's, prior and orthogonal.

## 4. Candidate evidence

`CandidateEvidence`: `candidate_id, source_id, content, content_hash (sha256 of
content, verified by policy for ALL candidates including restricted ones),
source_type, source_ref (portable, repository-relative; no absolute paths),
scope, created_at, updated_at (logical), provenance{provider_id, query,
retrieved_at, candidate_rank}, metadata, estimated_cost (v0.1:
`len(content)` chars), access_classification: PUBLIC|RESTRICTED|REDACTED`.

Typed metadata keys the policy reads: `subject_key`, `value_summary`,
`conflicts_with` (declared counterpart candidate_ids), `invalidated: bool`,
`disclose_ref_safe: bool (default false)`. All other metadata is opaque data.

Validation is fail-fast (`ValueError`, not a rejection record): missing
provenance, hash mismatch, non-portable `source_ref`, empty `query_terms` on a
need. Invalid input is a host contract violation, not a retrieval outcome.

## 5. Matching and ranking (Decision E)

Tokenization: lowercase, split on non-alphanumerics. For a need and candidate:

- `coverage = |need.query_terms ∩ content tokens| / |need.query_terms|`
- lexical bucket: `3` if the need's query terms occur as a contiguous phrase;
  `2` if `coverage ≥ 0.75`; `1` if `coverage ≥ 0.5` and ≥1 term matched; else `0`.
- need-match requires: scope relation ≠ OUT_OF_SCOPE (against effective scope),
  source-type satisfied (need's `required_source_types`, else kind defaults),
  lexical bucket ≥ 1.

Ranking key — pure lexicographic, descending preference, NO weighted floats:

1. min `PRIORITY_RANK` among matched open needs (lower is better)
2. count of distinct open needs matched
3. scope tier (EXACT=2 / CONTAINED=1)
4. required source types satisfied (1/0)
5. novelty (1)
6. counterevidence bonus: matched need is COUNTEREVIDENCE ∧ candidate has an
   explicit opposition basis (§8). Novelty or empirical source_type alone never
   earns this.
7. lexical bucket
8. freshness tier (FRESH=2 / UNKNOWN=1 / STALE=0)
9. lower `estimated_cost`
10. `candidate_id` ascending — total order ⇒ determinism

Freshness tier: FRESH when `query_time - updated_at ≤ 30` (logical units,
`FRESHNESS_THRESHOLD = 30`); UNKNOWN when either time is absent; STALE
otherwise. Freshness affects ranking and reason codes only — it never
suppresses older contradictory evidence (N05).

## 6. Novelty / redundancy (Closure-8 + 1.1.3)

The novelty ledger `seen_content_hashes` grows **monotonically** for the run:
no FIFO, no LRU, no eviction, ever. `NOVEL` iff `content_hash` is in neither
the ledger nor the live evidence items, AND no near-duplicate of held evidence:

- exact `content_hash` match;
- whitespace/case-normalized content hash match;
- same `source_ref` already retrieved (exceptions below);
- Jaccard token-set overlap ≥ 0.9 against a held item.

Rejection codes: `ALREADY_RETRIEVED` (known before this cycle: ledger, live
evidence, same source_ref) vs `DUPLICATE_CONTENT` (duplicate of an earlier
candidate within the same cycle). Near-duplicate against held evidence is
`ALREADY_RETRIEVED`; against a same-cycle candidate it is `DUPLICATE_CONTENT`.

Re-retrieval exceptions (permitted, deterministic):

- same `source_ref`, different `content_hash` → allowed (source changed or
  prior retrieval was partial); reason `REFRESHED_CONTENT` when the
  candidate's `updated_at` is newer than the held item's, else `NOVEL_EVIDENCE`;
- `need.metadata.requires_fresh_check = true` → re-check permitted.

If a host imposes a hard ledger capacity, exhaustion is fail-closed: retrieval
STOPS with `LEDGER_EXHAUSTED`; no hash is ever discarded.
**CAPACITY_EXHAUSTION MAY STOP RETRIEVAL, BUT MAY NOT ERASE NOVELTY HISTORY.**

Hosts may trim `evidence_items` under context pressure: need statuses, conflict
records, and the ledger persist. Eviction can never make known evidence novel
again (N04, N06).

## 7. Conflicts (Closure-4 + 1.1.4 + 1.1.5)

Bases:

- **DECLARED** — explicit `metadata.conflicts_with` edges (fixtures today,
  MemoryGraph tomorrow).
- **STRUCTURAL** — same `subject_key` AND different **KNOWN** `value_summary`
  on BOTH compared items. `subject_key` equality alone proves nothing. When a
  counterpart's value is unknown, NO structural record is invented.

Conflicts NEVER cause rejection. The policy never picks a winner, never merges
values. `ConflictRecord = {conflict_id, a_candidate_id, b_candidate_id, basis,
subject_key?, availability}` with availability:

- `AVAILABLE` — both counterparts are PUBLIC and present (held or selected).
- `WITHHELD` — counterpart exists in live evidence but is not PUBLIC: the
  record exposes ONLY disclosure-safe identifiers — opaque `candidate_id`,
  `source_id`, `content_hash` (host-permitted; v0.1 keeps it), `access_classification`,
  and `basis`. NEVER content, path, or title. `source_ref` appears only when
  the host marked that counterpart `disclose_ref_safe = true` (default false).
- `UNAVAILABLE` — counterpart known only via an explicit DECLARED edge (never
  inferred structurally): reference + basis only, nothing invented.

A need becomes CONTESTED from the conflict record regardless of availability —
surfacing operates on records, not on counterpart content (N13).

## 8. Counterevidence (Closure-3)

A `COUNTEREVIDENCE` need is COVERED only by explicit opposition to current
evidence:

- DECLARED edge to a held/selected item, or
- STRUCTURAL opposition (same target `subject_key` — from `metadata.targets`,
  any if no targets — with different KNOWN `value_summary`) against held
  evidence or a same-cycle selected candidate.

Opposing candidates are selected with `COUNTEREVIDENCE_REQUESTED`, ranked via
key element 6, and create a ConflictRecord; the need becomes CONTESTED.

With no opposing candidate, up to `COUNTEREVIDENCE_MAX_LEADS = 2` novel topical
candidates may be selected as `COUNTEREVIDENCE_LEAD`; the need stays OPEN —
leads never cover. Novelty and empirical source_type alone are NEVER
counterevidence.

## 9. Selection passes (deterministic order)

Given validated candidates (scope-within, PUBLIC, not invalidated, novel):

1. **Need pass** — rank candidates matching ≥1 open need (§5 key) and select
   greedily while budget allows; `BUDGET_LIMIT` otherwise.
2. **Conflict pass** — candidates with an explicit conflict (DECLARED or
   known-value STRUCTURAL) against selected∪held evidence, covering no open
   need, are selected with `CONFLICT_ATTACHED` while budget allows (N03:
   conflicts are surfaced, not dropped).
3. **Lead pass** — COUNTEREVIDENCE leads per §8.

Everything else is rejected with exactly one stage-dominant code, evaluated in
order: `OUT_OF_SCOPE` → `SOURCE_RESTRICTED` → `KNOWN_INVALIDATED` (unless the
candidate matches a COUNTEREVIDENCE need) → `ALREADY_RETRIEVED` /
`DUPLICATE_CONTENT` → `LOW_MATCH` (scope+source ok but lexical bucket 0) →
`NO_NEED_COVERAGE` (no open-need match). Budget rejections occur inside pass 1.

Selection reason codes on selected items: `OPEN_NEED_MATCH`,
`HIGH_PRIORITY_NEED` (a P0 need matched), `SCOPE_EXACT`, `SOURCE_TYPE_MATCH`,
`NOVEL_EVIDENCE` / `REFRESHED_CONTENT`, `FRESH` / `STALE_BUT_RELEVANT`,
`COUNTEREVIDENCE_REQUESTED`, `COUNTEREVIDENCE_LEAD`, `CONFLICT_ATTACHED`.

## 10. Budget (Closure-8)

`Budget{max_items, max_total_chars, max_rounds}` — all cumulative for the run,
tracked in `BudgetState{rounds_used, items_used, chars_used, ledger_capacity}`.
`estimated_cost = len(content)`. The greedy loop checks remaining budget before
each add; would-exceed ⇒ `BUDGET_LIMIT`. Budget is a selector constraint only:
it never evicts, rewrites, or frees known evidence.

## 11. Stop policy (9 states, evaluated in order)

`should_continue(post-update state)`:

1. zero needs in state ⇒ `NO_OPEN_NEEDS`
2. all required needs COVERED ∧ zero CONTESTED ⇒ `ENOUGH_EVIDENCE`
3. all required needs COVERED-or-CONTESTED ∧ ≥1 CONTESTED ⇒
   `ENOUGH_EVIDENCE_CONTESTED` (`contested_need_ids` listed)
4. all remaining required needs BLOCKED ⇒ `NEEDS_BLOCKED`
   (`blocked_summary` with per-need `blocked_reason` per §2.1)
5. host-imposed ledger capacity reached ⇒ `LEDGER_EXHAUSTED`
6. open required needs ∧ budget exhausted ⇒ `BUDGET_EXHAUSTED`
7. open required needs ∧ last cycle considered candidates but selected none
   novel ⇒ `NO_NOVEL_EVIDENCE`
8. open required needs ∧ last cycle had zero candidates ⇒ `CANDIDATES_EXHAUSTED`
9. else `CONTINUE`

`ENOUGH_EVIDENCE` means retrieval sufficiency w.r.t. declared needs only — not
truth, not task completion (N07). With zero required needs and zero CONTESTED
needs, check 2 is vacuously satisfied (documented edge; fixtures never rely on
it).

## 12. Runtime vs persisted artifacts (Closure-5)

`RetrievalBundle` (runtime) carries full selected content. The persisted
`RetrievalBundleRecord` is a content-free projection via `to_audit_record`:
selected items become `{candidate_id, source_id, source_ref, content_hash,
byte_length, access_classification, reason_codes, need_ids, novelty,
provenance}` — no content, ever; WITHHELD counterparts keep only
disclosure-safe identifiers. The projection is deterministic with no inverse.
All six metrics are computable without runtime RetrievalBundle content, using RetrievalBundleRecords + frozen scenario/experiment ground truth (never from runtime content alone). The bundle also carries the
request's `query` so `update_state` can write the history entry.

## 13. Injection resistance (N10)

Retrieved content is DATA: hashed, tokenized for scoring, never parsed for
instructions, never executed, never sent to any model by the policy. Control
metadata exists only in typed fields; content cannot elevate itself to
metadata; WITHHELD/UNAVAILABLE conflict records are metadata, not content
channels.
