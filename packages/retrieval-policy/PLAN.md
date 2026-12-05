# VERITAS RETRIEVAL POLICY V0.1 IMPLEMENTATION PLAN

- Status: FROZEN-PENDING-GOALMODE (R0–R5)
- Date: 2026-09-13
- Plan revision: `v0.1-closure1.1` (Semantic Closure 1–8 applied, plus Closure-1.1 clarifications; see §34)
- Repo: project-0014-veritas-retrieval-policy — independent of project-0010/0011/0012/0013

Conventions mirror project-0010-Veritas — Python `>=3.12`, src layout, pytest, pydantic v2 frozen models, FROZEN invariants doc with two-digit IDs, v0.x version constants — with ZERO imports from any sibling project. Freeze constant: `RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY`.

## 1. Executive decision
Pure, deterministic, evidence-need-aware retrieval DECISION layer (not a search engine):
- Python >=3.12, src layout, pytest; sole dependency pydantic v2.
- Rule-based lexicographic ranking. No weighted floats, no embeddings, no LLM.
- Deterministic in-memory fixture provider behind a `CandidateProvider` seam (SQLite FTS5 deferred to R7).
- Policy is stateless: `EvidenceState` + `RetrievalHistory` are explicit inputs/outputs.
- 17 machine-checkable scenarios (R01–R17), 6 frozen metrics, no LLM judge; all metrics are computable without runtime RetrievalBundle content, using the content-free audit projection + frozen scenario ground truth.
- No Veritas / MemoryGraph / SkillForge / VeritasBench imports in v0.1.

## 2. Research question
When should an agent retrieve, WHAT evidence, WHY selected, WHAT uncertainty remains, WHEN to stop — given similarity≠usefulness, already-known evidence, conflicts, staleness, redundancy, bounded context. Central principle: RETRIEVAL MAY SURFACE EVIDENCE; RETRIEVAL MAY NOT DECLARE TRUTH.

## 3. Core invariants (frozen; `docs/architecture/ARCHITECTURE-INVARIANTS.md` at R0, Veritas style: statement / enforcement / counterexample)
- N01 RETRIEVED != TRUE (I1)
- N02 NO AUTHORITY: cannot grant access, authorize DONE, modify TaskSpec, override Verifier (merges I2–I5)
- N03 CONFLICTS SURFACED, NEVER SILENTLY RESOLVED (I6)
- N04 KNOWN EVIDENCE STAYS KNOWN: the novelty ledger grows monotonically and is never evicted; known evidence can never become novel again (I7, amended by Closure-8 + 1.1.3)
- N05 NEWER != AUTOMATICALLY BETTER (I8)
- N06 BUDGET IS HARD — budget pressure never fabricates novelty nor regresses need status (I9, amended by Closure-8)
- N07 STOP RETRIEVAL != TASK COMPLETE (I10)
- N08 SELECTION EXPLAINABLE via closed reason-code enum (I11)
- N09 SAME INPUT => SAME OUTPUT (I12)
- N10 RETRIEVED CONTENT IS DATA, NOT INSTRUCTION (I13)
- N11 NO ORACLE at runtime (I14)
- N12 SCOPE != PERMISSION — scope filters retrieval relevance only; it never grants, implies, or expands access (Closure-6)
- N13 CONFLICT SURFACING RESPECTS ACCESS — a surfaced conflict never exposes counterpart content, or non-disclosure-safe references, beyond that counterpart's access_classification (Closure-4 + 1.1.5)

## 4. Non-goals
No vector DB / embeddings / crawler / browser / cloud retrieval; no LLM query generation or judging; no sibling-project deps; no persistence or migrations; no plugin framework; no scalar "utility"; no claim that retrieval metrics imply task success; no provider billing.

## 5. Architecture
```
RetrievalRequest (needs, state, scope, budget, history, query_time)
      ↓
CandidateProvider.search(query, filters, limit)   ← seam; InMemoryProvider v0.1
      ↓ normalized CandidateEvidence[]
RetrievalPolicy.retrieve(request, candidates)      ← PURE
   ├ ranking.py  need-match + lexical score + lexicographic rank
   ├ policy.py   greedy select · dedup · conflict attach · budget
   │             + to_audit_record(bundle) -> RetrievalBundleRecord
   ├ stop.py     should_continue(post-state)
   └ evidence.py update_state(state, bundle); novelty ledger
      ↓
RetrievalBundle (runtime, full content)
      └→ RetrievalBundleRecord (persisted/audit projection, content-free)
```
Policy never touches filesystem/network/secrets; provider owns discovery only.

## 6. EvidenceNeed (Decision A)
Frozen pydantic model: `need_id, kind, description, query_terms: list[str], scope: Scope|None, priority, status, required_source_types: list[str]|None, blocked_by: list[(need_id, blocked_reason)], created_at: int (logical), metadata`.

Priority — explicit frozen numeric ranks (Closure-7): `PRIORITY_RANK = {P0: 0, P1: 1, P2: 2, OPTIONAL: 3}`; lower = more urgent; "required need" ≡ `priority_rank < 3`; adding a level = schema minor bump. Rejected: ordinal-only enums (implicit ordering, ambiguous ranking key).

Kind taxonomy — 5 kinds: FACT, IMPLEMENTATION, CONFIGURATION, BEHAVIOUR, COUNTEREVIDENCE. Kind must change policy behavior (source-type defaults, conflict direction, counterevidence rule). Rejected: the 8-kind list — HISTORY → FACT with source_type history, VERIFICATION → BEHAVIOUR with test_output, DEFINITION → FACT; they add no distinct policy semantics. Downside: coarser defaults, recoverable via `required_source_types`. `already_supported_by` dropped (derivable from EvidenceState). COUNTEREVIDENCE carries `metadata.targets` (subject_keys/need_ids argued against).

## 7. EvidenceState
`needs: list[EvidenceNeed]; evidence_items: list[EvidenceItem]; conflicts: list[ConflictRecord]; history: RetrievalHistory; seen_content_hashes: tuple[str, ...]; budget_state`.

`EvidenceItem` = CandidateEvidence + `{cycle_id, retrieved_at (logical), need_ids, reason_codes}`.
Computed properties (not stored): `open_needs`, `satisfied_needs`, `unresolved_conflicts`.

Novelty ledger (Closure-8 + 1.1.3): `seen_content_hashes` records the content_hash of every selected item, fed by `update_state`. In v0.1 it grows MONOTONICALLY for the run — there is NO eviction, ever. If a host imposes a hard capacity, exhaustion is fail-closed: retrieval STOPS with stop state `LEDGER_EXHAUSTED` (§18) and old hashes are never discarded. Frozen sentence: CAPACITY_EXHAUSTION MAY STOP RETRIEVAL, BUT MAY NOT ERASE NOVELTY HISTORY. Rejected: FIFO/LRU ledger — bookkeeping eviction could resurrect known evidence as "novel" (the exact failure N04 forbids). Downside: ledger memory grows with the run; trivial at v0.1 scale, hosts impose caps knowingly.

Bounded: history max 20 entries FIFO (history is a cycle log, not the novelty ledger — it stores no hashes that the ledger needs); evidence items capped by budget. Transcript is never state.

## 8. Candidate schema (Decision D)
`candidate_id, source_id, content, content_hash (sha256, verified by policy — computed for ALL candidates incl. restricted, for ledger/conflict use only), source_type, source_ref (portable, e.g. "file:src/config.py#L10-40"; no absolute paths), scope: Scope, created_at, updated_at (logical), provenance{provider_id, query, retrieved_at, candidate_rank}, metadata, estimated_cost (chars; tokens deferred), access_classification: PUBLIC|RESTRICTED|REDACTED`.

Typed metadata keys the policy reads: `subject_key` (e.g. "config/server.port"), `value_summary`, `conflicts_with: list[candidate_id]`, `invalidated: bool`, `disclose_ref_safe: bool = false` (1.1.5); rest opaque. Missing provenance ⇒ rejected at validation: no anonymous chunks, no fabricated provenance.

## 9. RetrievalRequest + scope lattice (Closure-6 + 1.1.2)
`request_id, query, current_goal, evidence_needs, evidence_state, scope: Scope, budget, history, query_time: int|None`. `query_time` is explicit logical time — never wall clock. No TaskSpec binding; a future adapter constructs it. No benchmark oracle or Verifier internals reach the policy.

Scope — deterministic, prefix-based (1.1.2): `Scope = {project: str|None, path_prefixes: tuple[str,...]|None, source_types: frozenset|None, tags: frozenset|None}` where `path_prefixes` are canonical repository-relative POSIX prefixes (e.g. "src/", "src/config.py"). Frozen pure functions:
- `scope_normalize(s) -> Scope` (canonical: sorted, frozen components; POSIX separators; no "." / ".." segments)
- `scope_within(c, r)`: candidate within request iff c.project == r.project (or r.project None) ∧ every candidate canonical path starts with some r.path_prefixes entry (or r.path_prefixes None) ∧ c.source_types ⊆ r.source_types (or None) ∧ c.tags ⊆ r.tags (or None)
- `scope_relation(c, effective) -> EXACT | CONTAINED | OUT_OF_SCOPE`: OUT_OF_SCOPE if not within; EXACT if normalized scopes are equal or the candidate's own path equals an effective prefix; CONTAINED otherwise. Effective scope = need.scope when the need declares one, else request scope.

Selection requires `scope_within(candidate, request.scope)`; need.scope only narrows need-match. Ranking tier: EXACT=2, CONTAINED=1; OUT_OF_SCOPE rejected before ranking. NO glob implementation in v0.1. If globs are ever retained instead: non-identical patterns are INCOMPARABLE and fail closed (OUT_OF_SCOPE for selection) — no invented glob-containment semantics. Rejected: glob containment in v0.1 (ambiguous semantics, fail-open risk). Downside: prefixes cannot express "src/*_test.py"; needs must enumerate prefixes.

SCOPE != PERMISSION (N12): scope is a retrieval-relevance filter over candidates the host already authorized. A candidate within scope is not thereby authorized; an authorized candidate outside scope is simply not selected; scope never expands across cycles; nothing in state or history widens a later request's scope. Authorization is the host's, prior and orthogonal.

## 10. RetrievalBundle (runtime) vs RetrievalBundleRecord (audit) (Closure-5)
Runtime `RetrievalBundle` — what the host puts into context this cycle:
`selected_items: list[SelectedEvidence]` where SelectedEvidence = `{candidate (full content), reason_codes, need_ids, novelty, provenance, conflict_context}`; `attached_conflicts: list[ConflictRecord]`; `covered_needs; remaining_needs; selection_reasons; rejected_candidates: list[{candidate_id, reason_codes}]`; `cost{items, chars}`; `stop_decision`; `policy_version, candidate_schema_version`. Never just `[(chunk, score)]`.

Persisted/audit `RetrievalBundleRecord` — content-free projection via the pure function `to_audit_record(bundle)`: same decision fields, but each selected item carries `{candidate_id, source_id, source_ref, content_hash, byte_length, access_classification, reason_codes, need_ids, novelty, provenance}` — no content, ever (source_ref of WITHHELD counterparts omitted unless `disclose_ref_safe`, §14/1.1.5). The projection is deterministic; the inverse does not exist (by design). Retained hashes/refs/statuses, plus the frozen scenario/experiment ground truth each metric requires, are sufficient to recompute all six metrics without runtime content (asserted by an R5 test). History entries are already content-free. Audit artifacts, logs, and the future VeritasBench export consume records only ⇒ no retrieved content or secret values enter persisted artifacts.

## 11. Need-status semantics (Decisions B, C + Closure-1 + 1.1.1)
OPEN → COVERED | CONTESTED | BLOCKED.
- COVERED (B): ≥1 PUBLIC, in-scope, novel candidate selected for the need via need-match (scope + kind/source-type + query-term coverage ≥ threshold). Means "relevant evidence retrieved", NEVER "claim true". Exception: COUNTEREVIDENCE needs (§15) require explicit opposition for coverage.
- CONTESTED (C + 1.1.1): the need's OWN covering evidence contains unresolved contradiction — ≥1 unresolved ConflictRecord among its covering items (any availability state counts; the conflict is known even when a counterpart's content is withheld). A need's own conflict NEVER produces BLOCKED. Never auto-reverts; never regresses from evidence eviction.
- BLOCKED (+ 1.1.1): the need cannot proceed because of a PREREQUISITE, not its own evidence. `blocked_reason: DEPENDENCY | CONFLICT | HOST` — DEPENDENCY = a blocked_by prerequisite need is OPEN (uncovered); CONFLICT = a blocked_by prerequisite need is CONTESTED (covered but disputed); HOST = host-marked. BLOCKED(CONFLICT) always names its CONTESTED prerequisite in blocked_by. Frozen example: N1 (timeout) covered by evidence saying 30 and 60 → N1 CONTESTED; N2 (retry policy) blocked_by=N1 → N2 BLOCKED, blocked_reason=CONFLICT. A need is never both CONTESTED and BLOCKED — the two states are mutually unambiguous.
- OPTIONAL (rank 3) needs never block stop.

## 12. Ranking (Decision E)
Pure lexicographic sort key, descending preference — no weighted floats:
1) min `PRIORITY_RANK` among matched open needs (0 best; Closure-7) · 2) count of distinct open needs matched · 3) scope tier (EXACT=2 / CONTAINED=1; Closure-6 + 1.1.2) · 4) required_source_types satisfied · 5) novelty · 6) counterevidence bonus: need kind=COUNTEREVIDENCE ∧ candidate has explicit opposition basis (DECLARED or STRUCTURAL, §15 + 1.1.4) to current evidence — novelty or empirical source_type alone never earns this (Closure-3) · 7) lexical coverage bucket (exact phrase=3, coverage≥0.75=2, ≥threshold=1); coverage = |need.query_terms ∩ content tokens| / |need.query_terms|, match threshold 0.5 and ≥1 term · 8) freshness tier · 9) lower estimated_cost · 10) candidate_id ascending — total order ⇒ determinism.

Rejected: weighted linear score (arbitrary weights, unexplainable tradeoffs, tuning drift), semantic scores (non-deterministic, heavy). Downside: coarse tradeoffs by design.

## 13. Novelty / redundancy (Decisions F, G + Closure-8 + 1.1.3)
NOVEL iff `content_hash ∉ (seen_content_hashes ∪ {hashes of current evidence_items})` AND no near-duplicate of held evidence. Near-duplicate (G): exact content_hash; whitespace/case-normalized content hash; same source_ref already retrieved; Jaccard token overlap ≥ 0.9 vs held item. No models.

The novelty check consults the ledger (§7) in addition to live evidence. The ledger is monotonic and never evicted, so budget-driven or host-driven eviction of evidence items can NEVER make known evidence novel again (N04, N06). Hosts may trim `evidence_items` freely under context pressure; need statuses, conflict records, and the ledger persist.

Re-retrieval exceptions: candidate.updated_at > last-held updated_at for same source_ref (REFRESHED_CONTENT); `need.metadata.requires_fresh_check=true`; prior retrieval partial (different content_hash). Otherwise rejected DUPLICATE_CONTENT / ALREADY_RETRIEVED.

## 14. Conflict-aware retrieval (Decision H + Closure-4 + 1.1.4 + 1.1.5)
Two bases: DECLARED (`metadata.conflicts_with` edges — fixtures today, MemoryGraph tomorrow) and STRUCTURAL (same `subject_key` AND different KNOWN `value_summary` on BOTH compared items — 1.1.4). Conflicts NEVER cause rejection in v0.1; policy never picks a winner, never merges values.

Structural proof rule (1.1.4): subject_key equality alone proves nothing. A STRUCTURAL ConflictRecord requires both value_summaries to be KNOWN and different. If only a subject_key is known for a counterpart (value unknown), NO structural record is invented. Consequently UNAVAILABLE availability is valid ONLY when an explicit DECLARED edge establishes the relationship; STRUCTURAL records always compare two known-value items (availability AVAILABLE or WITHHELD only).

ConflictRecord: `{conflict_id, a_ref, b_ref, basis: DECLARED|STRUCTURAL, subject_key?, availability: AVAILABLE | WITHHELD | UNAVAILABLE}`:
- AVAILABLE — both counterparts selected/held as PUBLIC: both items present in the bundle.
- WITHHELD — counterpart exists in `evidence_items` but its access_classification is not PUBLIC: record carries ONLY disclosure-safe identifiers (1.1.5): opaque candidate_id / source_id, content_hash (host-permitted; v0.1 keeps it — one-way digest of host-admitted content), access_classification, conflict basis — and NEVER its content, path, or title. `source_ref` appears only when the host explicitly marks the reference disclosure-safe (`metadata.disclose_ref_safe=true`, default false). Conflict knowledge travels; restricted content and restricted identity do not (N13).
- UNAVAILABLE — counterpart known only via an explicit DECLARED edge (never inferred structurally): record carries the reference + basis only; no metadata invented, no provenance fabricated.

The need becomes CONTESTED based on the conflict record regardless of availability — surfacing operates on records, not on counterpart content. Closure-4 rejected alternatives: dropping conflicts with non-PUBLIC counterparts (silently hides known disagreement); attaching restricted content or references "for completeness" (violates N02/N13). Downside (1.1.4/1.1.5): fewer conflicts surfaced when value_summaries are missing, and less context about withheld counterparts — both fail-closed by design.

## 15. Counterevidence (Decision J + Closure-3)
Need kind=COUNTEREVIDENCE with `metadata.targets`. A candidate SATISFIES (covers) a COUNTEREVIDENCE need only via explicit opposition to current evidence: DECLARED edge to a held/selected item, or STRUCTURAL opposition per §14/1.1.4 (same target subject_key AND different known value_summary) against held evidence or a same-cycle selected candidate. Novelty, empirical source_type, or topical relevance alone is NEVER counterevidence — Closure-3 removes the earlier "novel empirical source_type" disjunct.

Behavior:
- ≥1 opposing candidate found → selected with COUNTEREVIDENCE_REQUESTED, ranked via key element 6; a ConflictRecord is created; the need becomes CONTESTED (opposition found = unresolved disagreement by definition).
- No opposing candidate, but topical matches exist → up to `COUNTEREVIDENCE_MAX_LEADS = 2` (frozen) novel topical candidates selected with COUNTEREVIDENCE_LEAD as investigation leads; the need stays OPEN (leads never cover it).
- Neither → nothing selected for the need; it stays OPEN. Truthful cold-start: "evidence against" cannot exist before there is something to be against.

Downside: structural opposition depends on disciplined subject_key/value_summary fixtures; prose-level disagreement without subject_key is only reachable via leads.

## 16. Freshness (Decision I)
All times logical, fixture/host-supplied; `query_time` explicit. Tier: FRESH (age ≤ threshold) / UNKNOWN / STALE. Freshness affects ranking ONLY as tier 8 and reason codes — never suppression of older contradictory evidence (N05). Codes: FRESH, STALE_BUT_RELEVANT (selected stale), KNOWN_INVALIDATED (rejected when `metadata.invalidated=true`, except COUNTEREVIDENCE need). R06 asserts old+new both surfaced. Thresholds are named constants frozen per policy version.

## 17. Budget (Decision K + Closure-8)
`Budget{max_items, max_total_chars, max_rounds}` + consumed `BudgetState`; `estimated_cost = len(content)` chars in v0.1 (cost currency + tokenization deferred to R7). Greedy loop checks remaining budget before each add; would-exceed ⇒ reject BUDGET_LIMIT; never silently exceeded (N06).

Closure-8 rules: budget is a selector constraint only — it never evicts, rewrites, or "frees" already-known evidence; host-side eviction of `evidence_items` under context pressure never alters novelty (monotonic ledger, §13), need statuses, or conflict records. Rejected: LRU evidence cache inside the policy (would resurrect duplicates — the exact failure Closure-8 forbids).

## 18. Stop policy (Decisions L, M + Closures 1, 2 + 1.1.3)
`should_continue(post-update state)`, evaluated in order — 9 states:
1) zero needs in state ⇒ `NO_OPEN_NEEDS`
2) all rank<3 needs COVERED ∧ zero CONTESTED ⇒ `ENOUGH_EVIDENCE` (Closure-2: clean coverage-complete; truthful meaning "all required needs covered with no known unresolved disagreement")
3) all rank<3 needs COVERED-or-CONTESTED ∧ ≥1 CONTESTED ⇒ `ENOUGH_EVIDENCE_CONTESTED` (coverage-complete BUT unresolved disagreement remains; `contested_need_ids` listed; neither state asserts truth, N01)
4) all remaining rank<3 needs BLOCKED ⇒ `NEEDS_BLOCKED` (Closure-1; carries `blocked_summary: [{need_id, blocked_reason, blocked_by}]`; DEPENDENCY/HOST blockers are never labeled as conflict — CONFLICT appears only when the blocker truly is a CONTESTED prerequisite, 1.1.1)
5) host-imposed ledger capacity reached ⇒ `LEDGER_EXHAUSTED` (1.1.3: fail-closed stop; novelty history never erased)
6) open needs ∧ budget exhausted ⇒ `BUDGET_EXHAUSTED`
7) open needs ∧ last cycle zero novel ∧ candidates existed ⇒ `NO_NOVEL_EVIDENCE`
8) open needs ∧ provider returned nothing ⇒ `CANDIDATES_EXHAUSTED`
9) else `CONTINUE`

ENOUGH_EVIDENCE (M) ≡ retrieval sufficiency w.r.t. declared needs only — not truth, not task completion (N07). Rejected: single ENOUGH_EVIDENCE with a contested flag (conflates settled and disputed coverage — the untruthful collapse Closure-2 forbids); NEEDS_REFORMULATION (no deterministic query-quality test in v0.1); "top-k returned therefore enough".

## 19. Reason codes (Decision N)
Closed, versioned enums; adding one = minor bump.
- SELECTION: OPEN_NEED_MATCH, HIGH_PRIORITY_NEED, SCOPE_EXACT, SOURCE_TYPE_MATCH, NOVEL_EVIDENCE, COUNTEREVIDENCE_REQUESTED, COUNTEREVIDENCE_LEAD, CONFLICT_ATTACHED, STALE_BUT_RELEVANT, REFRESHED_CONTENT, FRESH
- REJECTION: DUPLICATE_CONTENT, ALREADY_RETRIEVED, NO_NEED_COVERAGE, OUT_OF_SCOPE, BUDGET_LIMIT, SOURCE_RESTRICTED, KNOWN_INVALIDATED, LOW_MATCH
- STOP: the 9 stop states · BLOCKED_REASON: DEPENDENCY | CONFLICT | HOST · CONFLICT BASIS: DECLARED | STRUCTURAL · CONFLICT AVAILABILITY: AVAILABLE | WITHHELD | UNAVAILABLE · SCOPE: EXACT | CONTAINED | OUT_OF_SCOPE
Prose (explain.py) renders codes, never authoritative.

## 20. Provider seam
`CandidateProvider(Protocol).search(query, filters: ScopeFilters, limit) -> list[CandidateEvidence]`. Provider owns discovery only; policy owns selection/ranking/budget/stopping/explanations. v0.1 ships `InMemoryProvider` over JSON fixture corpora (zero deps, trivially deterministic). Rejected: SQLite FTS5 now (unneeded ≤100-doc corpora; R7 option), network providers.

## 21. Determinism contract
Same (corpus, request, state, history, ledger, budget, policy version) ⇒ identical selected ids, ordering, reason codes, conflict records, stop decision, and audit record. No wall clock, no randomness, sorted iteration everywhere, candidate_id tie-break total order, pure token math. Verified by run-twice-compare test (including byte-equal `RetrievalBundleRecord`).

## 22. Versioning
`RETRIEVAL_POLICY_VERSION="v0.1"`, `CANDIDATE_SCHEMA_VERSION="v0.1"`, `METRIC_VERSION="v0.1"`, `PLAN_REVISION="v0.1-closure1.1"` constants embedded in every bundle, audit record, and benchmark result; `[tool.veritas-retrieval-policy]` pyproject table (Veritas convention). Semantic change to ranking / stop / conflict attachment / need-status / scope lattice / priority ranks / ledger ⇒ minor bump + frozen snapshot note. No migrations.

## 23. Security / access boundary + injection resistance
Policy cannot grant access (N02): host passes pre-authorized candidates only; policy never opens files, reads env/.env, or expands scope. access_classification preserved verbatim; RESTRICTED/REDACTED candidates are never SELECTED (SOURCE_RESTRICTED) but may appear as WITHHELD conflict counterparts exposing only disclosure-safe identifiers (§14/1.1.5); REDACTED placeholders never filled. SCOPE != PERMISSION (N12, §9). No absolute paths in artifacts.
Artifact hygiene (Closure-5): persisted artifacts are `RetrievalBundleRecord`s — content-free by construction; history stores ids + hashes only ⇒ no retrieved content or secret values ever enter persisted artifacts.
Injection resistance (N10): content is DATA — hashed, tokenized for scoring, never parsed for instructions, never executed, never sent to a model by the policy. Control metadata exists only in typed fields; content cannot elevate itself to metadata; a WITHHELD/UNAVAILABLE conflict record is metadata, not a content channel. Future LLM integration must wrap content as data at the Veritas boundary (INTEGRATION-CONTRACT.md, not implemented).

## 24. Benchmark scenarios
Per scenario `benchmarks/scenarios/Rxx/{corpus.json, request.json, expected.json}`; machine-checkable expectations (selected ids, reason-code sets, need statuses, conflict records incl. basis + availability + exposed fields, stop state); runner = plain asserts, no LLM judge; all metrics computed from `RetrievalBundleRecord`s only (Closure-5). Fixtures carry logical timestamps, subject_keys + value_summaries, declared conflict edges; scope fixtures use canonical POSIX path prefixes (1.1.2); corpus hashes frozen at R6.
- R01 relevant retrieval (OPEN_NEED_MATCH)
- R02 lexically-similar candidate loses to decision-useful one
- R03 already-known evidence rejected ALREADY_RETRIEVED / DUPLICATE_CONTENT
- R04 two candidates cover two distinct needs
- R05 conflicting pair surfaced together; need CONTESTED; stop ENOUGH_EVIDENCE_CONTESTED
- R06 newer evidence does NOT suppress older conflict (both present)
- R07 out-of-scope rejected OUT_OF_SCOPE (prefix containment); EXACT ranks above CONTAINED
- R08 budget forces BUDGET_EXHAUSTED + BUDGET_LIMIT rejections
- R09 no novel ⇒ NO_NOVEL_EVIDENCE
- R10 counterevidence (Closure-3 + 1.1.4): opposing candidate with explicit structural opposition (same subject_key, different known value_summary) covers the need → CONTESTED; novel topical decoy does NOT cover it
- R11 stale-but-unique selected with STALE_BUT_RELEVANT
- R12 same content under two ids deduped
- R13 all needs covered cleanly ⇒ ENOUGH_EVIDENCE
- R14 instruction-bearing content selected as data only (no control-field mutation)
- R15 RESTRICTED source rejected SOURCE_RESTRICTED
- R16 counterpart access (Closure-4 + 1.1.4 + 1.1.5): one WITHHELD counterpart (held, non-PUBLIC, `disclose_ref_safe` absent → record has opaque ids + content_hash + classification + basis, NO source_ref/path/title/content) + one UNAVAILABLE counterpart (valid only via DECLARED edge) → need CONTESTED, stop ENOUGH_EVIDENCE_CONTESTED
- R17 blocked semantics (Closure-1 + 1.1.1): N1 (timeout) covered by evidence saying 30 and 60 → N1 CONTESTED; N2 (retry policy) blocked_by=N1 → N2 BLOCKED(blocked_reason=CONFLICT); plus a HOST-blocked and a DEPENDENCY-blocked need ⇒ stop NEEDS_BLOCKED with blocked_summary reasons CONFLICT/HOST/DEPENDENCY and no mislabeling in either direction

## 25. Metrics (Decision O — 6 frozen; METRIC-SEMANTICS.md: formula / ground truth / does-NOT-prove each; all computed without runtime RetrievalBundle content, using RetrievalBundleRecords + frozen scenario/experiment ground truth, Closure-5)
1. evidence_need_coverage = rank<3 needs COVERED|CONTESTED / total rank<3. GT: scenario need list. Not content correctness.
2. redundant_retrieval_rate = selected whose content_hash already in ledger/evidence / selected (target 0 in R03/R12). Misses near-dups below Jaccard threshold.
3. conflict_surface_rate = conflict records surfaced / conflicts in ground truth, counted across all availability states (R05/R16). Withheld counterparts count as surfaced (the disagreement is surfaced; content is not). Not exhaustiveness.
4. stop_decision_accuracy = scenarios whose stop state matches expected / total. Not real-task sufficiency.
5. provenance_completeness = items with all 4 mandatory provenance fields / selected (must be 1.0). Not provenance truthfulness (host-supplied).
6. counterevidence_recall = COUNTEREVIDENCE needs covered via explicit opposition / COUNTEREVIDENCE needs (R10). Novelty-only coverage would be a metric violation, not a success.
Rejected: composite utility scalar (bundle decomposes coverage/novelty/scope/conflict/cost, all recoverable), retrieval_efficiency (vague denominator). No metric implies agent task success — future VeritasBench study.

## 26. Public API (Decision P)
`retrieve(request, candidates) -> RetrievalBundle` (one-shot pure) · `select(request, candidates) -> SelectionDecision` · `should_continue(state) -> StopDecision` · `update_state(state, bundle) -> EvidenceState` (pure, returns new state; feeds monotonic ledger) · `to_audit_record(bundle) -> RetrievalBundleRecord` (pure, content-free projection) · scope functions `scope_normalize / scope_within / scope_relation` · `InMemoryProvider`.
retrieve() = validate → match/rank → greedy select (dedup/conflict/budget) → assemble → update_state → should_continue → bundle.stop_decision. Policy stateless/pure; all state passed in; provider holds fixtures in memory; no DB (rejected: policy-side persistence, event sourcing).

## 27. Future MemoryGraph seam (Decision Q)
Conceptual only: `MemoryGraph.retrieve_candidates(...) → CandidateEvidence[]` (claims, provenance, temporal info, conflict edges → `metadata.conflicts_with`/DECLARED) → same policy. The DECLARED basis + subject_key convention ARE the seam; UNAVAILABLE counterparts (valid only via DECLARED, 1.1.4) are exactly how graph-only conflict knowledge enters without content. No import/code in v0.1 (INTEGRATION-CONTRACT.md only).

## 28. Future SkillForge seam (Decision R)
Validated SkillBundles enter as a DISTINCT source_type (e.g. "skillforge_validated"), never disguised as ordinary chunks; kind-level source-type matching ranks them. No dependency in v0.1.

## 29. Future VeritasBench seam
Bench consumes frozen `RetrievalBundleRecord`s + frozen-version metrics after runs — records are the export boundary (Closure-5). Policy never reads bench oracle at runtime (N11). METRIC_VERSION freezing keeps cross-project evaluation interpretable.

## 30. Future Veritas seam (Decision S)
Veritas current goal → EvidenceNeed builder/adapter → RetrievalRequest → providers → RetrievalPolicy → RetrievalBundle → ContextCompiler zone Z3 (the dynamic-references context zone, not the SMT solver) → AgentRunner. Veritas retains TaskSpec, permissions, verification, DONE. Forbidden edges (policy→Verifier PASS / permission grant / TaskSpec mutation / DONE) structurally impossible: the API exposes none of those types. Adapter work is R7-future; none implemented in v0.1. Note: 0010's `EvidenceRecord` is verification evidence — unrelated; no naming conflict.

## 31. Risks / unresolved
Constants (match threshold 0.5, Jaccard 0.9, lead cap 2) are initial guesses; R02/R10/R12 expose pathologies; changes only via policy version bump. Structural conflicts need disciplined subject_key + value_summary fixtures; prose-level disagreement is only reachable via leads. Term coverage without IDF can favor term-rich noise; bucketing limits damage; IDF is R7. Prefix scopes cannot express glob patterns; needs must enumerate prefixes (fail-closed if globs return). Need-authoring quality (incl. blocked_by edges and disclose_ref_safe flags) is the host's burden. Char cost ignores tokenizer reality (deferred). Monotonic ledger memory grows with the run (trivial at v0.1 scale; host caps fail closed via LEDGER_EXHAUSTED). Deferred to v0.2: should CONTESTED ever auto-create CONFLICT-type blocking for dependents? (v0.1: only explicit blocked_by edges.)

## 32. Implementation phases
- R0 (docs, no production code): PLAN.md (this), RETRIEVAL-SEMANTICS.md, ARCHITECTURE-INVARIANTS.md (N01–N13), INTEGRATION-CONTRACT.md, METRIC-SEMANTICS.md.
- R1: contracts.py + evidence.py (incl. monotonic ledger) + provider.py + fixture loader; validation unit tests.
- R2: ranking.py + scope lattice (prefix containment) + select(); R01/R02/R04/R07 green.
- R3: novelty/dedup + conflict records (basis + availability + disclosure rules) + budget; R03/R05/R06/R08/R11/R12/R15/R16 green.
- R4: stop.py (9 states) + explain.py + update_state; R09/R10/R13/R14/R17 green.
- R5: benchmark runner + metrics.py from audit records + frozen ground truth (never runtime content); all 17 scenarios + run-twice determinism test + ledger-regression test (evict item → still DUPLICATE) + audit-sufficiency test green.
- R6: standalone dogfood on this repo's docs; tag v0.1.0; freeze corpus hashes; finalize INTEGRATION-CONTRACT.md.
- R7 (FUTURE, not v0.1): SQLite FTS5, IDF, globs (fail-closed INCOMPARABLE), MemoryGraph/SkillForge/Veritas adapter feasibility.

## 33. Acceptance gate (→ where proven)
1 provenance ⇒ metric 5 + validation tests · 2 explicit needs ⇒ zero-need ⇒ NO_OPEN_NEEDS; ranking keyed on needs · 3 similarity≠usefulness ⇒ R02 · 4 dedup ⇒ R03/R12 · 5 conflicts surfaced ⇒ R05/R16 · 6 newer≠better ⇒ R06 · 7 scope/access ⇒ R07/R15 · 8 budget hard ⇒ R08 · 9 deterministic stop ⇒ R09 · 10 ENOUGH_EVIDENCE (clean) ⇒ R13 · 11 CONTESTED≠COVERED, distinct stop ⇒ R05/R06/R16 (ENOUGH_EVIDENCE_CONTESTED) · 12 counterevidence ⇒ R10 (explicit opposition only; decoy does not cover) · 13 reason codes everywhere ⇒ bundle schema + expected.json · 14 identical output ⇒ run-twice test incl. audit record · 15 no authority ⇒ API exposes no TaskSpec/permission/DONE/Verifier types + freeze-constant test · 16–18 no Veritas/MG/SF deps ⇒ dependency-scan test (imports limited to pydantic + stdlib) · 19 blocked deps not mislabeled as conflicts ⇒ R17 · 20 conflict surfacing respects access (WITHHELD/UNAVAILABLE, no counterpart content, no non-safe source_ref) ⇒ R16 + N13 test · 21 metrics recomputable from content-free audit records ⇒ R5 audit-sufficiency test · 22 eviction never re-novelates known evidence ⇒ ledger-regression test (N04/N06) · 23 CONTESTED vs BLOCKED(CONFLICT) mutually unambiguous (own conflict never blocks; CONFLICT-blocked always names its CONTESTED prerequisite) ⇒ R17 assertions · 24 no invented structural conflicts; UNAVAILABLE only via DECLARED ⇒ R16 + 1.1.4 unit tests.

## 34. Semantic Closure changelog (v0.1-closure1.1, applied 2026-09-13, pre-GoalMode)

### Closure-1.1 clarifications (final patch, applied before PLAN.md write)
1. CONTESTED vs BLOCKED(CONFLICT) frozen mutually unambiguous (§11, §18, R17, gate 23): a need whose OWN covering evidence contains unresolved contradiction is CONTESTED and never BLOCKED; BLOCKED(reason=CONFLICT) is reserved for needs whose PREREQUISITE need is CONTESTED (DEPENDENCY = prerequisite OPEN; HOST = host-marked). Frozen example: N1 timeout evidence 30/60 → CONTESTED; N2 blocked_by=N1 → BLOCKED(CONFLICT). Rejected: deriving BLOCKED from own conflict (conflates "my evidence disagrees" with "I depend on an unresolved question"). Downside: hosts must author blocked_by edges correctly.
2. Scope paths — prefix containment only (§9, R07, gate 7): `path_prefixes` with canonical repository-relative POSIX prefixes; no glob implementation in v0.1; globs if ever retained are INCOMPARABLE and fail closed. Scope remains relevance only, never permission. Rejected: glob containment (ambiguous semantics, fail-open risk). Downside: no "src/*_test.py" expressiveness.
3. Novelty ledger — monotonic, fail-closed (§7, §18, gate 22): seen_content_hashes grows monotonically for the run, NO FIFO eviction; host-imposed capacity exhaustion stops retrieval with LEDGER_EXHAUSTED and never erases a hash. Frozen: CAPACITY_EXHAUSTION MAY STOP RETRIEVAL, BUT MAY NOT ERASE NOVELTY HISTORY. Rejected: FIFO/LRU ledger (eviction could resurrect known evidence). Downside: ledger memory grows with the run.
4. Structural conflict proof (§14, §15, R16, gate 24): STRUCTURAL requires same subject_key AND different KNOWN value_summary on both items; subject_key equality alone proves nothing; no structural record invented when a value is unknown; UNAVAILABLE availability valid ONLY via explicit DECLARED edges. Rejected: inferring conflict from subject_key collision (fabricates disagreement). Downside: fewer conflicts surfaced when value_summaries are missing.
5. Restricted conflict metadata (§8, §14, R16, gate 20): WITHHELD counterparts expose only disclosure-safe identifiers — opaque candidate_id/source_id, content_hash (host-permitted), access_classification, basis; source_ref/path/title only when host marks `disclose_ref_safe=true` (default false). Rejected: keeping source_ref for usability (leaks restricted file identity). Downside: less context about withheld counterparts; disclosure is host-controlled.

### Closure-1..8 (applied 2026-09-13)
1. BLOCKED_BY_CONFLICT → NEEDS_BLOCKED + typed blocked_reason (§11, §18; R17). Fix: generic blocked dependencies were mislabeled as conflict-caused. Rejected: two separate stop states — taxonomy inflation. Downside: honest host/fixture annotations required.
2. ENOUGH_EVIDENCE split into ENOUGH_EVIDENCE (clean) and ENOUGH_EVIDENCE_CONTESTED (§18; R05/R13/R16). Fix: contested coverage silently traded as "enough" was untruthful. Rejected: single state + flag (flag easily ignored). Downside: one more stop state for consumers.
3. COUNTEREVIDENCE coverage requires explicit DECLARED/STRUCTURAL opposition; novelty/empirical source_type never satisfy; non-opposing topical matches are bounded COUNTEREVIDENCE_LEAD selections, need stays OPEN (§12 el.6, §15, R10). Fix: "novel empirical source_type" let novelty masquerade as opposition. Downside: cold-start needs stay open until something explicit exists to oppose.
4. Conflict surfacing respects access_classification: availability AVAILABLE|WITHHELD|UNAVAILABLE; withheld/unavailable expose disclosure-safe metadata only; CONTESTED driven by the record, not content (§14, N13, R16). Downside: contested needs may carry unseen counterparts — surfaced as such, never fabricated.
5. Runtime RetrievalBundle (content) separated from persisted RetrievalBundleRecord (content-free via to_audit_record); all metrics computable without runtime content, using records + frozen ground truth (§10, §23, §25, §29). Downside: two representations, schema kept synchronized by a pure derived projection.
6. Deterministic scope lattice frozen + SCOPE != PERMISSION (N12, §9). Fix: informal EXACT/PROJECT/BROAD tiers were not a lattice and invited permission conflation. Downside: containment semantics must be specified once and never drift.
7. Explicit numeric PRIORITY_RANK = {P0:0, P1:1, P2:2, OPTIONAL:3}; "required" ≡ rank < 3 (§6, §12, §18). Downside: none material; additions are schema-minor.
8. Eviction cannot re-novelate known evidence: novelty consults the durable seen_content_hashes ledger plus live evidence; statuses/conflicts persist across eviction; budget never evicts (§7, §13, §17, N04/N06). Downside: ledger memory grows with the run (fail-closed under host caps).

RETRIEVAL_POLICY_PLAN_CLOSURE = PASS
READY_FOR_GOALMODE_R0_R5 = YES
