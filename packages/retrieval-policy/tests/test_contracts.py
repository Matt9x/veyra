"""R1: contract validation — hashes, provenance, portability, path boundaries,
conflict-record locks (STRUCTURAL/UNAVAILABLE/WITHHELD)."""

import pytest
from pydantic import ValidationError

from veritas_retrieval_policy import (
    AccessClassification,
    ConflictAvailability,
    ConflictBasis,
    ConflictRecord,
    CandidateEvidence,
    CandidateProvenance,
    EvidenceNeed,
    EvidenceState,
    Scope,
    WithheldCounterpart,
    compute_content_hash,
    path_matches_prefix,
)


def make_candidate(**overrides):
    base = dict(
        candidate_id="c1",
        source_id="s1",
        content="hello world",
        content_hash=compute_content_hash("hello world"),
        source_type="first_party_file",
        source_ref="src/a.py",
        scope=Scope(path_prefixes=("src/a.py",)),
        provenance=CandidateProvenance(provider_id="provider", query="query"),
    )
    base.update(overrides)
    return CandidateEvidence(**base)


class TestCandidateValidation:
    def test_hash_mismatch_rejected(self):
        with pytest.raises(ValidationError, match="content_hash mismatch"):
            make_candidate(content_hash="0" * 64)

    def test_hash_verified_when_correct(self):
        assert make_candidate().content_hash == compute_content_hash("hello world")

    def test_provenance_required(self):
        with pytest.raises(ValidationError):
            make_candidate(provenance=CandidateProvenance(provider_id="", query="q"))
        with pytest.raises(ValidationError):
            make_candidate(provenance=CandidateProvenance(provider_id="p", query=""))

    def test_effective_cost_defaults_to_chars(self):
        assert make_candidate().effective_cost == len("hello world")
        assert make_candidate(estimated_cost=3).effective_cost == 3


class TestSourceRefPortability:
    @pytest.mark.parametrize(
        "ref",
        [
            "C:\\evil\\path.py",
            "/abs/path.py",
            "//unc/share.py",
            "../escape.py",
            "src/./x.py",
            "src/../x.py",
            "src\\\\x.py",
            "src//double.py",
            "",
        ],
    )
    def test_non_portable_source_ref_rejected(self, ref):
        with pytest.raises((ValidationError, ValueError)):
            make_candidate(source_ref=ref)

    def test_portable_source_ref_accepted(self):
        assert make_candidate(source_ref="src/sub/deep/a.py").source_ref == "src/sub/deep/a.py"


class TestPathBoundarySemantics:
    """R0-A: directory prefixes match descendants; exact-file prefixes match
    only the identical path. Never raw unrestricted startswith."""

    def test_directory_prefix_matches_descendants(self):
        assert path_matches_prefix("src/a.py", "src/")
        assert path_matches_prefix("src/sub/a.py", "src/")

    def test_directory_prefix_does_not_match_sibling_file(self):
        assert not path_matches_prefix("src", "src/")

    def test_exact_file_prefix_matches_only_itself(self):
        assert path_matches_prefix("src/config.py", "src/config.py")

    @pytest.mark.parametrize("path", ["src/config.py.bak", "src/config.py.old", "src/config.py/sub"])
    def test_exact_file_prefix_rejects_variants(self, path):
        assert not path_matches_prefix(path, "src/config.py")

    def test_canonicalization_rejects_dot_components(self):
        with pytest.raises(ValueError):
            Scope(path_prefixes=("src/./x.py",))
        with pytest.raises(ValueError):
            Scope(path_prefixes=("src/../x.py",))


class TestScopeCanonicalization:
    def test_prefixes_sorted(self):
        scope = Scope(path_prefixes=("b/", "a/"))
        assert scope.path_prefixes == ("a/", "b/")

    def test_source_types_deduped_sorted(self):
        scope = Scope(source_types=("b", "a", "b"))
        assert scope.source_types == ("a", "b")


class TestNeedValidation:
    def test_query_terms_required(self):
        with pytest.raises(ValidationError):
            EvidenceNeed(need_id="n1", kind="FACT", description="d", query_terms=())

    def test_default_status_open(self):
        need = EvidenceNeed(need_id="n1", kind="FACT", description="d", query_terms=("x",))
        assert need.status.value == "OPEN"


class TestConflictRecordLocks:
    """Adversarial E: UNAVAILABLE requires DECLARED. 1.1.4/1.1.5 locks."""

    def test_unavailable_requires_declared(self):
        with pytest.raises(ValidationError):
            ConflictRecord(
                conflict_id="cf-001-000",
                a_candidate_id="a",
                b_candidate_id="ghost",
                basis=ConflictBasis.STRUCTURAL,
                availability=ConflictAvailability.UNAVAILABLE,
                cycle_id=1,
            )

    def test_unavailable_with_declared_ok(self):
        record = ConflictRecord(
            conflict_id="cf-001-000",
            a_candidate_id="a",
            b_candidate_id="ghost",
            basis=ConflictBasis.DECLARED,
            availability=ConflictAvailability.UNAVAILABLE,
            cycle_id=1,
        )
        assert record.availability is ConflictAvailability.UNAVAILABLE

    def test_withheld_requires_counterpart_metadata(self):
        with pytest.raises(ValidationError):
            ConflictRecord(
                conflict_id="cf-001-000",
                a_candidate_id="a",
                b_candidate_id="b",
                basis=ConflictBasis.STRUCTURAL,
                availability=ConflictAvailability.WITHHELD,
                cycle_id=1,
            )

    def test_withheld_metadata_only_on_withheld(self):
        withheld = WithheldCounterpart(
            candidate_id="b",
            source_id="sb",
            content_hash=compute_content_hash("x"),
            access_classification=AccessClassification.RESTRICTED,
        )
        with pytest.raises(ValidationError):
            ConflictRecord(
                conflict_id="cf-001-000",
                a_candidate_id="a",
                b_candidate_id="b",
                basis=ConflictBasis.STRUCTURAL,
                availability=ConflictAvailability.AVAILABLE,
                withheld=withheld,
                cycle_id=1,
            )

    def test_state_defaults(self):
        state = EvidenceState()
        assert state.needs == ()
        assert state.seen_content_hashes == ()
