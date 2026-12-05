"""Retrieval pipeline tests: frozen 5-stage semantics, M10 contradiction
surfacing, M14 ranking direction, zero-match behavior, decision B ordering
(AttachmentOrderingTest), confidence zero-effect, determinism."""

import json
import unittest

from veritas_memory_graph import contracts as C
from veritas_memory_graph.contracts import RelationKind, ReasonCode
from veritas_memory_graph.retrieval import build_fts_query

from common import make_graph

PROV = {"source": "agent", "source_ref": "fixture"}


def codes(result):
    return [r.code for r in result.reason_codes]


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)

    def test_fts_query_builder_and_never_interprets_syntax(self):
        self.assertEqual(build_fts_query('pytest OR "hack"'),
                         '"pytest" "OR" "hack"')
        self.assertIsNone(build_fts_query("!!! ..."))

    def test_basic_recall_and_reason_codes(self):
        self.mg.remember("the project uses pytest framework", "project:alpha",
                         "file", "pyproject.toml", claim_id="mc_1")
        bundle = self.mg.retrieve("pytest framework", scope="project:alpha")
        self.assertEqual([r.claim.id for r in bundle.results], ["mc_1"])
        r = bundle.results[0]
        self.assertEqual(r.scope_match, "EXACT")
        self.assertIsNone(r.attached_via)
        self.assertEqual(codes(r), [ReasonCode.LEXICAL_MATCH,
                                    ReasonCode.SCOPE_EXACT,
                                    ReasonCode.ACTIVE_AT_QUERY_TIME])
        self.assertIsNotNone(r.fts_rank)

    def test_zero_lexical_match_empty_bundle_even_with_visible_claims(self):
        """M13 / G13: scope alone never creates a candidate."""
        for cid in ("mc_1", "mc_2", "mc_3"):
            self.mg.remember(f"claim {cid} about builds", "project:alpha",
                             "file", "f", claim_id=cid)
        bundle = self.mg.retrieve("zzzunmatchable", scope="project:alpha")
        self.assertEqual(bundle.results, ())
        self.assertEqual(bundle.conflict_sets, ())

    def test_scope_filtering_sibling_invisible(self):
        self.mg.remember("alpha uses sqlite", "project:alpha", "file", "f",
                         claim_id="mc_a")
        self.mg.remember("beta uses postgres", "project:beta", "file", "f",
                         claim_id="mc_b")
        bundle = self.mg.retrieve("uses", scope="project:alpha")
        self.assertEqual([r.claim.id for r in bundle.results], ["mc_a"])

    def test_ancestor_visibility_and_ranking(self):
        self.mg.remember("all repos use git", "global", "user", "handbook",
                         claim_id="mc_g")
        self.mg.remember("alpha uses git submodules", "project:alpha", "file",
                         "cfg", claim_id="mc_p")
        bundle = self.mg.retrieve("git", scope="project:alpha")
        self.assertEqual([r.claim.id for r in bundle.results], ["mc_p", "mc_g"])
        self.assertEqual(bundle.results[0].scope_match, "EXACT")
        self.assertEqual(bundle.results[1].scope_match, "ANCESTOR:global")
        self.assertEqual(bundle.results[1].reason_codes[1].code,
                         ReasonCode.SCOPE_ANCESTOR)

    def test_temporal_filtering(self):
        self.mg.remember("feature flag beta enabled", "global", "tool", "flags",
                         claim_id="mc_v",
                         valid_from="2026-02-01T00:00:00Z",
                         valid_until="2026-04-01T00:00:00Z")
        early = self.mg.retrieve("feature flag", at_time="2026-01-15T00:00:00Z")
        self.assertEqual(early.results, ())
        mid = self.mg.retrieve("feature flag", at_time="2026-03-01T00:00:00Z")
        self.assertEqual([r.claim.id for r in mid.results], ["mc_v"])
        late = self.mg.retrieve("feature flag", at_time="2026-05-01T00:00:00Z")
        self.assertEqual(late.results, ())
        late_inactive = self.mg.retrieve("feature flag",
                                         at_time="2026-05-01T00:00:00Z",
                                         include_inactive=True)
        r = late_inactive.results[0]
        self.assertEqual(r.temporal_status, C.EffectiveStatus.EXPIRED)
        self.assertIn(ReasonCode.EXPIRED_AT, codes(r))
        self.assertEqual(r.reason_codes[-1].params["ts"],
                         "2026-04-01T00:00:00Z")

    def test_include_inactive_superseded_reason(self):
        self.mg.remember("entry point is app.py", "project:alpha", "file",
                         "repo", claim_id="mc_old")
        self.mg.supersede("mc_old",
                          {"content": "entry point moved to main.py",
                           "scope": "project:alpha", "source": "tool",
                           "source_ref": "mv", "claim_id": "mc_new"},
                          provenance=PROV)
        active = self.mg.retrieve("entry point", scope="project:alpha")
        self.assertEqual([r.claim.id for r in active.results], ["mc_new"])
        inactive = self.mg.retrieve("entry point", scope="project:alpha",
                                    include_inactive=True)
        ids = [r.claim.id for r in inactive.results]
        self.assertIn("mc_old", ids)
        old = next(r for r in inactive.results if r.claim.id == "mc_old")
        self.assertIn(ReasonCode.SUPERSEDED_BY, codes(old))
        superseded_code = next(rc for rc in old.reason_codes
                               if rc.code == ReasonCode.SUPERSEDED_BY)
        self.assertEqual(superseded_code.params, {"id": "mc_new"})

    def test_limit_bounds_lexical_hits(self):
        for i in range(5):
            self.mg.remember(f"widget number {i}", "global", "user", "u",
                             claim_id=f"mc_w{i}")
        bundle = self.mg.retrieve("widget number", limit=3)
        self.assertEqual(len(bundle.results), 3)


class M10ContradictionSurfacingTest(unittest.TestCase):
    def setUp(self):
        self.mg = make_graph()
        self.addCleanup(self.mg.close)
        self.mg.remember("the project uses pytest framework", "project:p",
                         "file", "pyproject.toml", claim_id="mc_pytest")
        self.mg.remember("the project uses unittest framework", "project:p",
                         "file", "legacy notes", claim_id="mc_unittest")
        self.mg.relate("mc_pytest", RelationKind.CONTRADICTS, "mc_unittest",
                       provenance=PROV)

    def test_querying_one_side_surfaces_both(self):
        """M10 / G8: lexical rank cannot suppress the rival."""
        bundle = self.mg.retrieve("pytest", scope="project:p")
        ids = [r.claim.id for r in bundle.results]
        self.assertEqual(ids, ["mc_pytest", "mc_unittest"])
        primary, rival = bundle.results
        self.assertIsNone(primary.attached_via)
        self.assertEqual(rival.attached_via, "CONTRADICTION_ATTACHED")
        self.assertIn(ReasonCode.CONTRADICTION_ATTACHED, codes(rival))
        self.assertIn(ReasonCode.CONFLICT_UNRESOLVED, codes(primary))
        self.assertEqual(len(bundle.conflict_sets), 1)
        cs = bundle.conflict_sets[0]
        self.assertEqual(cs.resolution_status, C.ResolutionStatus.UNRESOLVED)
        self.assertEqual(primary.conflicts, (cs.conflict_id,))
        self.assertEqual(rival.conflicts, (cs.conflict_id,))

    def test_both_sides_lexically_matched_no_duplicate(self):
        bundle = self.mg.retrieve("framework", scope="project:p")
        ids = [r.claim.id for r in bundle.results]
        self.assertEqual(sorted(ids), ["mc_pytest", "mc_unittest"])
        for r in bundle.results:
            self.assertIsNone(r.attached_via)  # both primary, no attached dup
        self.assertEqual(len(bundle.conflict_sets), 1)


class AttachmentOrderingTest(unittest.TestCase):
    """Frozen local decision B: contradiction context precedes SUPPORTS."""

    def test_active_rival_attached_after_primary(self):
        with make_graph() as mg:
            mg.remember("main claim about timeout", "global", "file", "f",
                        claim_id="mc_main")
            # rival shares NO lexical token with the query below
            mg.remember("requests must wait at most thirty seconds", "global",
                        "file", "g", claim_id="mc_rival")
            mg.remember("supporting evidence", "global", "file", "h",
                        claim_id="mc_support")
            mg.relate("mc_main", RelationKind.CONTRADICTS, "mc_rival",
                      provenance=PROV)
            mg.relate("mc_support", RelationKind.SUPPORTS, "mc_main",
                      provenance=PROV)
            bundle = mg.retrieve("timeout", scope="global")
            ids = [r.claim.id for r in bundle.results]
            # primary first; active rival attached after it; supporter is
            # context only, never a primary hit
            self.assertEqual(ids, ["mc_main", "mc_rival"])
            main = bundle.results[0]
            self.assertEqual([rc.claim.id for rc in main.relation_context],
                             ["mc_support"])
            rival = bundle.results[1]
            self.assertEqual(rival.attached_via, "CONTRADICTION_ATTACHED")
            self.assertIn(ReasonCode.SUPPORTED_BY_ATTACHED, codes(main))
            self.assertIn(ReasonCode.CONFLICT_UNRESOLVED, codes(main))

    def test_inactive_rival_precedes_supporter_in_context(self):
        """Decision B inside relation_context: CONTRADICTION (0) < SUPPORTS (1)
        < CAUSED_BY (2) < DERIVED_FROM (3), ties by claim id."""
        with make_graph() as mg:
            mg.remember("main claim about timeout", "global", "file", "f",
                        claim_id="mc_main")
            mg.remember("rival timeout statement", "global", "file", "g",
                        claim_id="mc_rival")
            mg.remember("supporting evidence", "global", "file", "h",
                        claim_id="mc_support")
            mg.relate("mc_main", RelationKind.CONTRADICTS, "mc_rival",
                      provenance=PROV)
            mg.relate("mc_support", RelationKind.SUPPORTS, "mc_main",
                      provenance=PROV)
            # make the rival inactive WITHOUT a SUPERSEDES edge from mc_main
            mg.supersede("mc_rival",
                         {"content": "rival replacement", "scope": "global",
                          "source": "tool", "source_ref": "i",
                          "claim_id": "mc_rival2"},
                         provenance=PROV)
            bundle = mg.retrieve("timeout", scope="global")
            self.assertEqual([r.claim.id for r in bundle.results], ["mc_main"])
            main = bundle.results[0]
            order = [(rc.kind, rc.claim.id) for rc in main.relation_context]
            self.assertEqual(order, [
                (C.RelationKind.CONTRADICTS, "mc_rival"),
                (C.RelationKind.SUPPORTS, "mc_support"),
            ])
            self.assertIn(ReasonCode.CONTRADICTION_INACTIVE, codes(main))

    def test_supporter_and_cause_and_lineage_context(self):
        with make_graph() as mg:
            mg.remember("deploy failed", "global", "tool", "ci", claim_id="mc_eff")
            mg.remember("env var was missing", "global", "tool", "ci",
                        claim_id="mc_cause")
            mg.remember("derived summary of deploy failure", "global",
                        "agent", "summarizer", claim_id="mc_deriv")
            mg.relate("mc_eff", RelationKind.CAUSED_BY, "mc_cause",
                      provenance=PROV)
            mg.relate("mc_deriv", RelationKind.DERIVED_FROM, "mc_eff",
                      provenance=PROV)
            bundle = mg.retrieve("deploy failed", scope="global")
            main = bundle.results[0]
            kinds = [rc.kind for rc in main.relation_context]
            self.assertIn(C.RelationKind.CAUSED_BY, kinds)
            self.assertIn(C.RelationKind.DERIVED_FROM, kinds)
            # decision B: CAUSED_BY (2) precedes DERIVED_FROM (3)
            self.assertEqual(kinds.index(C.RelationKind.CAUSED_BY),
                             kinds.index(C.RelationKind.DERIVED_FROM) - 1)
            self.assertIn(ReasonCode.CAUSAL_CONTEXT_ATTACHED, codes(main))
            self.assertIn(ReasonCode.DERIVED_FROM_ATTACHED, codes(main))
            cause_ctx = next(rc for rc in main.relation_context
                             if rc.kind == C.RelationKind.CAUSED_BY)
            self.assertEqual(cause_ctx.direction, "TO_CAUSE")
            self.assertEqual(cause_ctx.claim.id, "mc_cause")


class M14RankingTest(unittest.TestCase):
    """Spike-proven fixture: both docs MATCH the same single-token query;
    the denser occurrence ranks FIRST. Ordinal assertions only — never
    absolute bm25 values."""

    def test_strong_match_precedes_weak(self):
        with make_graph() as mg:
            mg.remember("pytest pytest pytest pytest is the configured test "
                        "runner for this repository", "global", "file",
                        "pyproject.toml", claim_id="mc_strong")
            mg.remember("pytest runs the tests", "global", "file", "notes.md",
                        claim_id="mc_weak")
            bundle = mg.retrieve("pytest", scope="global")
            ids = [r.claim.id for r in bundle.results]
            self.assertEqual(ids, ["mc_strong", "mc_weak"])
            self.assertLess(bundle.results[0].fts_rank,
                            bundle.results[1].fts_rank)


class DeterminismAndConfidenceTest(unittest.TestCase):
    def test_confidence_has_zero_ranking_effect(self):
        """Same content, different confidence -> identical bundle except the
        confidence field on the claim itself."""
        outputs = []
        for conf in (0.1, 0.9):
            with make_graph() as mg:
                mg.remember("same content about widgets", "global", "file", "f",
                            claim_id="mc_a", confidence=conf)
                mg.remember("same content about widgets two", "global", "file",
                            "g", claim_id="mc_b", confidence=conf)
                b = mg.retrieve("widgets", scope="global")
                out = json.dumps([r.to_dict() for r in b.results],
                                 sort_keys=True)
                outputs.append(out.replace(str(conf), "CONF"))
        self.assertEqual(outputs[0], outputs[1])

    def test_identical_inputs_byte_identical_bundles(self):
        def build_and_query():
            with make_graph() as mg:
                mg.remember("entry point is app.py", "project:alpha", "file",
                            "repo", claim_id="mc_old")
                mg.remember("uses pytest", "project:alpha", "file", "cfg",
                            claim_id="mc_py")
                mg.remember("uses unittest", "project:alpha", "file", "old",
                            claim_id="mc_un")
                mg.relate("mc_py", RelationKind.CONTRADICTS, "mc_un",
                          provenance=PROV)
                return json.dumps(mg.retrieve("entry point uses",
                                              scope="project:alpha").to_dict(),
                                  sort_keys=True)
        self.assertEqual(build_and_query(), build_and_query())


class ExplainTest(unittest.TestCase):
    def test_explain_result_prose_is_derived_from_codes(self):
        with make_graph() as mg:
            mg.remember("uses pytest", "global", "file", "cfg", claim_id="mc_1")
            bundle = mg.retrieve("pytest", scope="global")
            exp = mg.explain(bundle.results[0])
            self.assertEqual(exp.target, "retrieval_result")
            self.assertFalse(exp.authoritative)
            self.assertEqual([r.code for r in exp.structured],
                             [r.code for r in bundle.results[0].reason_codes])
            self.assertIn("LEXICAL_MATCH", exp.prose)
            self.assertIn("active at query time", exp.prose)

    def test_explain_conflict(self):
        with make_graph() as mg:
            mg.remember("timeout 30", "global", "file", "a", claim_id="mc_30")
            mg.remember("timeout 60", "global", "file", "b", claim_id="mc_60")
            mg.relate("mc_30", RelationKind.CONTRADICTS, "mc_60", provenance=PROV)
            cs = mg.conflicts()[0]
            exp = mg.explain(cs)
            self.assertEqual(exp.target, "conflict_set")
            self.assertIn("UNRESOLVED", exp.prose)
            self.assertIn("does not decide which is true", exp.prose)


if __name__ == "__main__":
    unittest.main()
