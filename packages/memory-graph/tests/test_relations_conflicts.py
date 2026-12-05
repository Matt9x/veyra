"""Relation constraint tests: positive + negative for every frozen rule,
plus pairwise ConflictSet semantics (M04/M11 machinery)."""

import unittest

from veritas_memory_graph import contracts as C
from veritas_memory_graph.contracts import (
    CycleError,
    ProvenanceRequiredError,
    RelationConflictError,
    RelationKind,
    SupersessionBranchError,
    UnknownClaimError,
)

from common import make_graph

PROV = {"source": "agent", "source_ref": "fixture"}


class RelateTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)
        for cid, content in (("mc_a", "alpha claim"), ("mc_b", "beta claim"),
                             ("mc_c", "gamma claim")):
            self.mg.remember(content, "global", "user", f"r:{cid}", claim_id=cid)

    def test_supports_positive(self):
        rel = self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_b", provenance=PROV)
        self.assertEqual(rel.kind, RelationKind.SUPPORTS)
        self.assertEqual(rel.src_id, "mc_a")
        self.assertTrue(self.mg.verify_invariants().ok)

    def test_self_edge_rejected(self):
        with self.assertRaises(RelationConflictError):
            self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_a", provenance=PROV)

    def test_duplicate_edge_rejected(self):
        self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_b", provenance=PROV)
        with self.assertRaises(RelationConflictError):
            self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_b", provenance=PROV)

    def test_unknown_claim_rejected(self):
        with self.assertRaises(UnknownClaimError):
            self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_missing",
                           provenance=PROV)

    def test_provenance_required(self):
        with self.assertRaises(ProvenanceRequiredError):
            self.mg.relate("mc_a", RelationKind.SUPPORTS, "mc_b",
                           provenance={"source": "agent", "source_ref": ""})

    def test_unknown_kind_rejected(self):
        with self.assertRaises(RelationConflictError):
            self.mg.relate("mc_a", "DEPENDS_ON", "mc_b", provenance=PROV)

    def test_retracted_endpoint_rejected(self):
        self.mg.retract("mc_b", provenance={"source": "user", "source_ref": "u"})
        for kind in RelationKind:
            with self.subTest(kind=kind):
                with self.assertRaises(RelationConflictError):
                    self.mg.relate("mc_a", kind, "mc_b", provenance=PROV)


class ContradictsTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)
        for cid in ("mc_a", "mc_b", "mc_c"):
            self.mg.remember(f"claim {cid}", "global", "user", f"r:{cid}",
                             claim_id=cid)

    def test_symmetric_duplicate_rejected(self):
        """CONTRADICTS is symmetric: reverse-direction insert is a duplicate."""
        self.mg.relate("mc_a", RelationKind.CONTRADICTS, "mc_b", provenance=PROV)
        with self.assertRaises(RelationConflictError):
            self.mg.relate("mc_b", RelationKind.CONTRADICTS, "mc_a", provenance=PROV)
        # exactly one canonical edge stored
        rows = self.mg._store.all_relations(RelationKind.CONTRADICTS.value)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["c_src"], row["c_dst"]), ("mc_a", "mc_b"))

    def test_exclusive_with_supersedes(self):
        self.mg.relate("mc_a", RelationKind.CONTRADICTS, "mc_b", provenance=PROV)
        with self.assertRaises(RelationConflictError):
            self.mg.supersede("mc_b", "mc_a", provenance=PROV)

    def test_exclusive_with_supersedes_reverse_direction(self):
        """SUPERSEDES edge in either direction blocks CONTRADICTS."""
        self.mg.supersede("mc_a", "mc_b", provenance=PROV)
        with self.assertRaises(RelationConflictError):
            self.mg.relate("mc_b", RelationKind.CONTRADICTS, "mc_a", provenance=PROV)

    def test_no_status_effect(self):
        self.mg.relate("mc_a", RelationKind.CONTRADICTS, "mc_b", provenance=PROV)
        self.assertEqual(self.mg.get_claim("mc_a").status.value, "ACTIVE")
        self.assertEqual(self.mg.get_claim("mc_b").status.value, "ACTIVE")


class SupersedesViaRelateTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)
        self.mg.remember("old", "global", "file", "f1", claim_id="mc_old")
        self.mg.remember("new", "global", "file", "f2", claim_id="mc_new")

    def test_relate_supersedes_applies_lifecycle(self):
        self.mg.relate("mc_new", RelationKind.SUPERSEDES, "mc_old", provenance=PROV)
        old = self.mg.get_claim("mc_old")
        self.assertEqual(old.status.value, "SUPERSEDED")
        self.assertEqual(old.superseded_by, "mc_new")
        self.assertTrue(self.mg.verify_invariants().ok)

    def test_branch_forbidden(self):
        self.mg.remember("alt", "global", "file", "f3", claim_id="mc_alt")
        self.mg.relate("mc_new", RelationKind.SUPERSEDES, "mc_old", provenance=PROV)
        with self.assertRaises(SupersessionBranchError):
            self.mg.relate("mc_alt", RelationKind.SUPERSEDES, "mc_old",
                           provenance=PROV)


class AcyclicTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)
        for cid in ("mc_a", "mc_b", "mc_c"):
            self.mg.remember(f"claim {cid}", "global", "user", f"r:{cid}",
                             claim_id=cid)

    def test_derived_from_chain_ok(self):
        self.mg.relate("mc_a", RelationKind.DERIVED_FROM, "mc_b", provenance=PROV)
        self.mg.relate("mc_b", RelationKind.DERIVED_FROM, "mc_c", provenance=PROV)
        self.assertTrue(self.mg.verify_invariants().ok)

    def test_derived_from_direct_cycle_rejected(self):
        self.mg.relate("mc_a", RelationKind.DERIVED_FROM, "mc_b", provenance=PROV)
        with self.assertRaises(CycleError):
            self.mg.relate("mc_b", RelationKind.DERIVED_FROM, "mc_a", provenance=PROV)

    def test_derived_from_transitive_cycle_rejected(self):
        self.mg.relate("mc_a", RelationKind.DERIVED_FROM, "mc_b", provenance=PROV)
        self.mg.relate("mc_b", RelationKind.DERIVED_FROM, "mc_c", provenance=PROV)
        with self.assertRaises(CycleError):
            self.mg.relate("mc_c", RelationKind.DERIVED_FROM, "mc_a", provenance=PROV)

    def test_caused_by_cycle_rejected(self):
        self.mg.relate("mc_a", RelationKind.CAUSED_BY, "mc_b", provenance=PROV)
        with self.assertRaises(CycleError):
            self.mg.relate("mc_b", RelationKind.CAUSED_BY, "mc_a", provenance=PROV)

    def test_provenance_chain_order(self):
        self.mg.relate("mc_a", RelationKind.DERIVED_FROM, "mc_b", provenance=PROV)
        self.mg.relate("mc_b", RelationKind.DERIVED_FROM, "mc_c", provenance=PROV)
        chain = self.mg.provenance_chain("mc_a")
        self.assertEqual([c.id for c in chain], ["mc_a", "mc_b", "mc_c"])


class ConflictsTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)

    def _contradicting_pair(self):
        self.mg.remember("api timeout is 30 seconds", "project:p", "file",
                         "cfg.toml", claim_id="mc_t30")
        self.mg.remember("api timeout is 60 seconds", "project:p", "file",
                         "cfg.toml", claim_id="mc_t60")
        self.mg.relate("mc_t30", RelationKind.CONTRADICTS, "mc_t60",
                       provenance=PROV)

    def test_unresolved_conflict_set(self):
        self._contradicting_pair()
        sets = self.mg.conflicts()
        self.assertEqual(len(sets), 1)
        cs = sets[0]
        self.assertEqual(cs.resolution_status, C.ResolutionStatus.UNRESOLVED)
        self.assertTrue(cs.temporal_overlap)
        self.assertEqual(cs.scope_relation, C.ScopeRelation.SAME)
        self.assertEqual([c.id for c in cs.claims], ["mc_t30", "mc_t60"])
        self.assertEqual(cs.conflict_id, "cs:mc_t30:mc_t60")

    def test_resolved_by_supersession(self):
        self._contradicting_pair()
        self.mg.remember("api timeout is 45 seconds", "project:p", "file",
                         "cfg.toml", claim_id="mc_t45")
        self.mg.supersede("mc_t60", "mc_t45", provenance=PROV)
        self.assertEqual(self.mg.conflicts(), [])  # active_only default
        all_sets = self.mg.conflicts(active_only=False)
        self.assertEqual(len(all_sets), 1)
        self.assertEqual(all_sets[0].resolution_status,
                         C.ResolutionStatus.RESOLVED_BY_SUPERSESSION)

    def test_resolved_by_retraction_and_expiry(self):
        self._contradicting_pair()
        self.mg.retract("mc_t60", provenance={"source": "user", "source_ref": "u"})
        self.assertEqual(self.mg.conflicts(active_only=False)[0].resolution_status,
                         C.ResolutionStatus.RESOLVED_BY_RETRACTION)
        self.mg.remember("api timeout is 90 seconds", "project:p", "file",
                         "cfg2.toml", claim_id="mc_t90")
        self.mg.relate("mc_t30", RelationKind.CONTRADICTS, "mc_t90", provenance=PROV)
        self.mg.expire("mc_t90", "2026-02-01T00:00:00Z",
                       provenance={"source": "user", "source_ref": "u"})
        at_late = "2026-03-01T00:00:00Z"
        sets = self.mg.conflicts(active_only=False, at_time=at_late)
        by_id = {s.conflict_id: s for s in sets}
        self.assertEqual(by_id["cs:mc_t30:mc_t90"].resolution_status,
                         C.ResolutionStatus.RESOLVED_BY_EXPIRY)

    def test_scope_filter_and_scope_relation(self):
        self.mg.remember("uses pytest", "project:a", "user", "u1", claim_id="mc_a")
        self.mg.remember("uses unittest", "project:b", "user", "u2", claim_id="mc_b")
        self.mg.relate("mc_a", RelationKind.CONTRADICTS, "mc_b", provenance=PROV)
        self.assertEqual(len(self.mg.conflicts(scope="project:a")), 1)
        self.assertEqual(len(self.mg.conflicts(scope="project:z")), 0)
        cs = self.mg.conflicts()[0]
        self.assertEqual(cs.scope_relation, C.ScopeRelation.DISJOINT)

    def test_cycle_yields_three_pairwise_sets(self):
        """M11 machinery: no component merging."""
        for cid in ("mc_x", "mc_y", "mc_z"):
            self.mg.remember(f"claim {cid}", "global", "user", f"r:{cid}",
                             claim_id=cid)
        for a, b in (("mc_x", "mc_y"), ("mc_y", "mc_z"), ("mc_z", "mc_x")):
            self.mg.relate(a, RelationKind.CONTRADICTS, b, provenance=PROV)
        sets = self.mg.conflicts()
        self.assertEqual(len(sets), 3)
        self.assertEqual({s.conflict_id for s in sets},
                         {"cs:mc_x:mc_y", "cs:mc_y:mc_z", "cs:mc_x:mc_z"})
        self.assertTrue(self.mg.verify_invariants().ok)

    def test_conflicts_for_claim(self):
        self._contradicting_pair()
        sets = self.mg.conflicts_for_claim("mc_t30")
        self.assertEqual(len(sets), 1)
        self.assertEqual(self.mg.conflicts_for_claim("mc_t60")[0].conflict_id,
                         "cs:mc_t30:mc_t60")


if __name__ == "__main__":
    unittest.main()
