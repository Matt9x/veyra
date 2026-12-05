# INTEGRATION-CONTRACT — veritas-retrieval-policy v0.1

This document records every boundary between the retrieval policy and the
outside world. Nothing here is implemented in v0.1 beyond the provider seam;
the rest is a frozen conceptual contract for future phases (R7+).

## 1. The provider seam (implemented in v0.1)

```python
class CandidateProvider(Protocol):
    def search(self, query: str, filters: ScopeFilters, limit: int | None,
               query_time: int | None) -> list[CandidateEvidence]: ...
```

- The provider owns **candidate discovery only**: locating, normalizing,
  hashing, and stamping provenance (`provider_id`, `query`, `retrieved_at`,
  `candidate_rank`) on `CandidateEvidence`.
- The policy owns selection, ranking, evidence-need coverage, novelty,
  conflict attachment, budget, stopping, and explanations.
- v0.1 ships `InMemoryProvider` over JSON fixture corpora. It performs no text
  ranking (lexical scoring is policy-side, deterministic).
- The host is responsible for authorization: only candidates the host is
  allowed to retrieve may be handed to provider or policy. The policy never
  opens files, reads environment, or expands scope.

## 2. The policy's own boundaries (implemented and enforced)

- `retrieve(request, candidates)` and friends are pure: no filesystem, no
  network, no clock, no randomness.
- The policy cannot grant access, authorize DONE, mutate TaskSpec, or override
  any verifier. No such type appears in its API.
- Persisted artifacts are `RetrievalBundleRecord`s — content-free by
  construction (`to_audit_record`).
- Retrieved content is data (N10). A future host that feeds bundle content to
  an LLM MUST wrap it as data at that boundary; the policy will never do so
  itself.

## 3. Future Veritas seam (R7+, NOT in v0.1)

```
Veritas current goal
  → EvidenceNeed builder / adapter        (Veritas side)
  → RetrievalRequest                      (this project's contract)
  → CandidateProvider(s)                  (host-configured, pre-authorized)
  → RetrievalPolicy → RetrievalBundle
  → ContextCompiler zone Z3               (Veritas dynamic-references zone)
  → AgentRunner
```

Veritas permanently owns: TaskSpec, tool permissions, provider/model
execution, verification, DONE authority. The retrieval policy owns only
retrieval decision semantics. Forbidden edges — policy → Verifier PASS,
policy → permission grant, policy → TaskSpec mutation, policy → DONE — are
structurally impossible: the API exposes none of those types.

Note: project-0010's `EvidenceRecord` is verification evidence, unrelated to
`CandidateEvidence` here. No name collisions exist (0010 has no retrieval
terms).

## 4. Future MemoryGraph seam (R7+, NOT in v0.1)

```
MemoryGraph.retrieve_candidates(...) → CandidateEvidence[]
  (claims + provenance + temporal info; conflict edges map to
   metadata.conflicts_with → DECLARED basis)
  → RetrievalPolicy → RetrievalBundle
```

The DECLARED conflict basis and the `subject_key`/`value_summary` convention
ARE the seam. Graph-only conflict knowledge enters as `UNAVAILABLE`
counterparts — valid only via explicit DECLARED edges (1.1.4). No import, no
code in v0.1.

## 5. Future SkillForge seam (R7+, NOT in v0.1)

Validated SkillBundles would enter as a DISTINCT `source_type`
(e.g. `"skillforge_validated"`), never disguised as ordinary document chunks;
kind-level source-type matching ranks them. No dependency in v0.1.

## 6. Future VeritasBench seam (R7+, NOT in v0.1)

VeritasBench consumes frozen `RetrievalBundleRecord`s and frozen-version
metrics AFTER runs. Records are the export boundary (content-free). The policy
never reads benchmark oracle truth at runtime (N11). `METRIC_VERSION` freezing
keeps cross-project evaluation interpretable.

## 7. Dependency isolation (enforced by tests)

Allowed runtime dependency: pydantic v2 + Python stdlib. Forbidden: any
`veritas*` sibling import, any model/provider SDK, any network library, any
database, any plugin framework. Structural AST tests enforce this.
