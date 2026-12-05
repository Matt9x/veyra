"""CandidateProvider seam + deterministic in-memory fixture provider.

The provider owns candidate discovery only. In v0.1 the InMemoryProvider does
no text ranking (lexical scoring is policy-side) and never touches the
filesystem: corpora are constructed by the host / benchmark runner and passed
in. `candidate_from_fixture` is a pure dict-to-model builder (hash computed
here, re-verified by the policy).
"""

from __future__ import annotations

from typing import Protocol, Sequence

from .contracts import (
    AccessClassification,
    CandidateEvidence,
    CandidateProvenance,
    Scope,
    _Frozen,
    compute_content_hash,
)
from .ranking import scope_within


class ScopeFilters(_Frozen):
    scope: Scope | None = None
    source_types: tuple[str, ...] | None = None


class CandidateProvider(Protocol):
    def search(
        self,
        query: str,
        filters: ScopeFilters,
        limit: int | None,
        query_time: int | None,
    ) -> list[CandidateEvidence]: ...


class InMemoryProvider:
    provider_id = "inmemory-fixture"

    def __init__(self, corpus: Sequence[CandidateEvidence]):
        self._corpus: tuple[CandidateEvidence, ...] = tuple(corpus)

    def search(
        self,
        query: str,
        filters: ScopeFilters,
        limit: int | None,
        query_time: int | None,
    ) -> list[CandidateEvidence]:
        out: list[CandidateEvidence] = []
        rank = 0
        for candidate in self._corpus:
            if filters.scope is not None and not scope_within(candidate.scope, filters.scope):
                continue
            if filters.source_types is not None and candidate.source_type not in filters.source_types:
                continue
            out.append(
                candidate.model_copy(
                    update={
                        "provenance": CandidateProvenance(
                            provider_id=self.provider_id,
                            query=query,
                            retrieved_at=query_time,
                            candidate_rank=rank,
                        )
                    }
                )
            )
            rank += 1
            if limit is not None and len(out) >= limit:
                break
        return out


def candidate_from_fixture(data: dict) -> CandidateEvidence:
    data = dict(data)
    content = data["content"]
    data.setdefault("content_hash", compute_content_hash(content))
    data.setdefault("source_id", data["candidate_id"])
    data["scope"] = Scope(**(data.get("scope") or {}))
    data.setdefault("access_classification", AccessClassification.PUBLIC)
    return CandidateEvidence(**data)
