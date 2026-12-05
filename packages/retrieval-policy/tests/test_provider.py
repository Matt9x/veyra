"""R1: InMemoryProvider behaviour — deterministic order, scope/source filters,
limit, provenance stamping, fixture building with computed hash."""

from veritas_retrieval_policy import (
    CandidateProvenance,
    InMemoryProvider,
    Scope,
    ScopeFilters,
    compute_content_hash,
)
from veritas_retrieval_policy.provider import candidate_from_fixture


def build_corpus():
    return [
        candidate_from_fixture(
            {
                "candidate_id": "c1",
                "content": "alpha beta",
                "source_type": "first_party_file",
                "source_ref": "src/a.py",
                "scope": {"path_prefixes": ["src/a.py"]},
            }
        ),
        candidate_from_fixture(
            {
                "candidate_id": "c2",
                "content": "gamma",
                "source_type": "configuration",
                "source_ref": "config/settings.ini",
                "scope": {"path_prefixes": ["config/settings.ini"]},
            }
        ),
    ]


class TestInMemoryProvider:
    def test_returns_all_in_corpus_order(self):
        provider = InMemoryProvider(build_corpus())
        out = provider.search("q", ScopeFilters(), None, 10)
        assert [c.candidate_id for c in out] == ["c1", "c2"]

    def test_provenance_stamped(self):
        out = InMemoryProvider(build_corpus()).search("my query", ScopeFilters(), None, 42)
        assert out[0].provenance == CandidateProvenance(
            provider_id="inmemory-fixture", query="my query", retrieved_at=42, candidate_rank=0
        )
        assert out[1].provenance.candidate_rank == 1

    def test_scope_filter(self):
        provider = InMemoryProvider(build_corpus())
        out = provider.search("q", ScopeFilters(scope=Scope(path_prefixes=("config/",))), None, 1)
        assert [c.candidate_id for c in out] == ["c2"]

    def test_source_type_filter(self):
        provider = InMemoryProvider(build_corpus())
        out = provider.search("q", ScopeFilters(source_types=("configuration",)), None, 1)
        assert [c.candidate_id for c in out] == ["c2"]

    def test_limit(self):
        provider = InMemoryProvider(build_corpus())
        out = provider.search("q", ScopeFilters(), 1, 1)
        assert [c.candidate_id for c in out] == ["c1"]

    def test_deterministic_across_calls(self):
        provider = InMemoryProvider(build_corpus())
        first = [c.model_dump() for c in provider.search("q", ScopeFilters(), None, 7)]
        second = [c.model_dump() for c in provider.search("q", ScopeFilters(), None, 7)]
        assert first == second


class TestFixtureBuilding:
    def test_hash_computed_when_absent(self):
        c = candidate_from_fixture({"candidate_id": "x", "content": "abc", "source_type": "t", "source_ref": "a.md"})
        assert c.content_hash == compute_content_hash("abc")

    def test_hash_respected_when_present(self):
        h = compute_content_hash("abc")
        c = candidate_from_fixture({"candidate_id": "x", "content": "abc", "content_hash": h, "source_type": "t", "source_ref": "a.md"})
        assert c.content_hash == h
