"""X1 -- MemoryGraph -> RetrievalPolicy -> RetrievalBundle -> Z3 seam locks.

Deliberately narrow (no new framework, no re-testing of the sibling suites):

T1  X1 OFF preserves the accepted M6A baseline (gate wiring + real store)
T2  real seeded MemoryGraph evidence reaches the REAL RetrievalPolicy
T3  the real RetrievalBundle renders into the existing ContextCompiler Z3
T4  no double injection: each claim appears through exactly one path
T5  determinism: identical inputs -> identical lines, policy record and Z3
T6  no authority surface in the X1 module; failures never fall back to
    direct injection

Real-package tests are skipped when the frozen v0.1 source trees are not
reachable (VERITAS_MEMORY_GRAPH_SRC / VERITAS_RETRIEVAL_POLICY_SRC override
the default sibling-project paths).
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from veritas.context_compiler import ContextCompiler
from veritas.memory_graph_adapter import (
    FEATURE_FLAG as MG_FLAG,
    MG_OK,
    MemoryGraphBackend,
    RecallOutcome,
)
from veritas.retrieval_policy_adapter import (
    FEATURE_FLAG as X1_FLAG,
    MG_X1_OK,
    X1_POLICY_ERROR,
    X1_POLICY_UNAVAILABLE,
    RetrievalPolicyRoutingBackend,
    _build_candidates,
    _entries_from_clusters,
    _raw_claims,
    x1_enabled,
)
from veritas.state import RunState

from tests.test_context_compiler import make_spec, zone_of
from tests.test_memory_graph_adapter import (
    MG_SRC,
    _mg_available,
    _bundle,
    _conflict,
    _result,
)

_NO_STORE = Path("/nonexistent-veritas-retrieval-policy-store")

# ---------------------------------------------------------------------------
# sibling availability
# ---------------------------------------------------------------------------


def _rp_src() -> Path:
    """Locate the sibling RetrievalPolicy v0.1 source tree (same walk-up rule
    as the MemoryGraph locator; ``VERITAS_RETRIEVAL_POLICY_SRC`` overrides)."""
    override = os.environ.get("VERITAS_RETRIEVAL_POLICY_SRC")
    if override:
        return Path(override)
    relative = Path("project-0014-veritas-retrieval-policy") / "src"
    for ancestor in Path(__file__).resolve().parents:
        candidate = ancestor / relative
        if (candidate / "veritas_retrieval_policy" / "__init__.py").is_file():
            return candidate
    return Path(__file__).resolve().parents[2] / relative


RP_SRC = _rp_src()


def _rp_available() -> bool:
    return (RP_SRC / "veritas_retrieval_policy" / "__init__.py").is_file()


def _both_available() -> bool:
    return _mg_available() and _rp_available()


def setUpModule() -> None:  # noqa: N802 - unittest API
    for src, pkg in ((MG_SRC, "veritas_memory_graph"), (RP_SRC, "veritas_retrieval_policy")):
        if (src / pkg / "__init__.py").is_file() and str(src) not in sys.path:
            sys.path.insert(0, str(src))


# ---------------------------------------------------------------------------
# synthetic M6A-outcome helpers (aggregation via the ACCEPTED M6A code)
# ---------------------------------------------------------------------------


def _mg_ok_outcome(bundles: list[dict]) -> RecallOutcome:
    backend = MemoryGraphBackend(graph_path=_NO_STORE, scopes=["global"], enabled=False)
    clusters, conflict_sets = backend._aggregate(bundles)
    return RecallOutcome(
        diagnostic=MG_OK,
        lines=[],
        detail={"bundles": bundles, "clusters": clusters, "conflict_sets": conflict_sets},
    )


class _FakeInner:
    def __init__(self, outcome: RecallOutcome) -> None:
        self.outcome = outcome
        self.diagnostics: list[dict] = []
        self.closed = False

    def recall(self, query: str) -> RecallOutcome:
        return self.outcome

    def close(self) -> None:
        self.closed = True


def _routed(bundles: list[dict], query: str = "alpha config timeout"):
    inner = _FakeInner(_mg_ok_outcome(bundles))
    wrapper = RetrievalPolicyRoutingBackend(inner)
    return wrapper.recall(query), inner


# ---------------------------------------------------------------------------
# T1 -- gate wiring
# ---------------------------------------------------------------------------


class X1GateTests(unittest.TestCase):
    def test_x1_flag_default_off_with_m6a_truthy_tokens(self) -> None:
        self.assertFalse(x1_enabled({}))
        for token in ("1", "true", "yes", "on"):
            self.assertTrue(x1_enabled({X1_FLAG: token}), token)
        for token in ("", "0", "off", "maybe"):
            self.assertFalse(x1_enabled({X1_FLAG: token}), token)

    def test_dailydriver_routes_only_when_memory_graph_and_x1_are_both_on(self) -> None:
        from veritas.dailydriver import VeritasApp

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            base = Path(tmp)
            app = VeritasApp(base / "repo", meta_root=base / "meta")
            self.addCleanup(app.close)

            def flags(**enabled: str) -> mock._patch_dict:
                env = {k: v for k, v in os.environ.items() if k not in (MG_FLAG, X1_FLAG)}
                env.update({name: "1" for name in enabled.values()})
                return mock.patch.dict(os.environ, env, clear=True)

            with flags(MG=MG_FLAG, X1=X1_FLAG):
                routed = app._memory_graph_backend("task-x")
                self.assertIsInstance(routed, RetrievalPolicyRoutingBackend)
                self.assertIsInstance(routed._backend, MemoryGraphBackend)
            with flags(MG=MG_FLAG):
                plain = app._memory_graph_backend("task-y")
                self.assertIsInstance(plain, MemoryGraphBackend)
                self.assertNotIsInstance(plain, RetrievalPolicyRoutingBackend)
            # X1 alone injects nothing: no MemoryGraph evidence, no seam
            with flags(X1=X1_FLAG):
                self.assertIsNone(app._memory_graph_backend("task-z"))


# ---------------------------------------------------------------------------
# unit routing semantics (real policy module, synthetic M6A outcome)
# ---------------------------------------------------------------------------


@unittest.skipUnless(_rp_available(), "veritas_retrieval_policy v0.1 source not reachable")
class X1RoutingUnitTests(unittest.TestCase):
    def test_unresolved_rival_is_attached_and_contested_evidence_stays_atomic(self) -> None:
        bundles = [
            _bundle(
                "global",
                [
                    _result("c1", content="alpha config timeout is 30", conflicts=("cf-001",)),
                    _result("c2", content="totally unrelated pancakes", conflicts=("cf-001",)),
                ],
                [_conflict("cf-001", "c1", "c2")],
            )
        ]
        outcome, _ = _routed(bundles)
        self.assertEqual(outcome.diagnostic, MG_X1_OK)
        policy = outcome.detail["policy"]
        # the non-matching rival is attached by the policy's OWN conflict pass
        self.assertEqual(sorted(policy["selected"]), ["c1", "c2"])
        joined = "\n".join(outcome.lines)
        self.assertEqual(joined.count("claim=c1"), 1)
        self.assertEqual(joined.count("claim=c2"), 1)
        self.assertIn("state=UNRESOLVED", joined)

    def test_resolved_conflict_does_not_force_attachment(self) -> None:
        bundles = [
            _bundle(
                "global",
                [
                    _result("c1", content="alpha config timeout is 30", conflicts=("cf-001",)),
                    _result("c2", content="totally unrelated pancakes", conflicts=("cf-001",)),
                ],
                [_conflict("cf-001", "c1", "c2", status="RESOLVED")],
            )
        ]
        outcome, _ = _routed(bundles)
        self.assertEqual(outcome.diagnostic, MG_X1_OK)
        policy = outcome.detail["policy"]
        self.assertEqual(policy["selected"], ["c1"])
        self.assertEqual(policy["rejected"]["c2"], ["LOW_MATCH"])
        self.assertNotIn("claim=c2", "\n".join(outcome.lines))

    def test_mapping_preserves_mg_fields_and_never_invents_a_path(self) -> None:
        import veritas_retrieval_policy as rp

        result = _result("c1", content="alpha", scope="task:t1")
        result["claim"]["source_ref"] = "C:\\abs\\path.py"  # non-portable ref
        bundles = [_bundle("global", [result])]
        backend = MemoryGraphBackend(graph_path=_NO_STORE, scopes=["global"], enabled=False)
        clusters, _ = backend._aggregate(bundles)
        entries, order = _entries_from_clusters(clusters)
        candidates = _build_candidates(rp, entries, order, _raw_claims(bundles), {}, "q")
        candidate = candidates[0]
        self.assertEqual(candidate.candidate_id, "c1")
        self.assertEqual(candidate.content, "alpha")
        self.assertEqual(candidate.content_hash, rp.compute_content_hash("alpha"))
        self.assertEqual(candidate.source_type, "file")
        self.assertEqual(candidate.provenance.provider_id, "memory_graph")
        self.assertEqual(candidate.metadata["mg_scope"], "task:t1")
        self.assertEqual(candidate.metadata["mg_temporal_status"], "ACTIVE")
        self.assertEqual(candidate.metadata["mg_confidence"], 0.5)
        # non-portable ref falls back to MG's own sentinel, raw ref preserved
        self.assertEqual(candidate.source_ref, "unknown")
        self.assertEqual(candidate.metadata["mg_source_ref_raw"], "C:\\abs\\path.py")

    def test_policy_failure_is_contained_and_never_falls_back_to_direct_injection(self) -> None:
        bundles = [_bundle("global", [_result("c1", content="alpha config timeout")])]
        inner_outcome = _mg_ok_outcome(bundles)
        inner_outcome.lines = ["[MG claim=c1 scope=global] direct M6A line"]
        with mock.patch("veritas_retrieval_policy.retrieve", side_effect=RuntimeError("boom")):
            wrapper = RetrievalPolicyRoutingBackend(_FakeInner(inner_outcome))
            outcome = wrapper.recall("alpha config timeout")
        self.assertEqual(outcome.diagnostic, X1_POLICY_ERROR)
        self.assertEqual(outcome.lines, [])

    def test_missing_policy_package_is_diagnosed_and_never_direct_injected(self) -> None:
        bundles = [_bundle("global", [_result("c1", content="alpha config timeout")])]
        inner_outcome = _mg_ok_outcome(bundles)
        inner_outcome.lines = ["[MG claim=c1 scope=global] direct M6A line"]
        with mock.patch.dict(sys.modules, {"veritas_retrieval_policy": None}):
            wrapper = RetrievalPolicyRoutingBackend(_FakeInner(inner_outcome))
            outcome = wrapper.recall("alpha config timeout")
        self.assertEqual(outcome.diagnostic, X1_POLICY_UNAVAILABLE)
        self.assertEqual(outcome.lines, [])


# ---------------------------------------------------------------------------
# real seam: seeded MemoryGraph store -> real policy -> real Z3
# ---------------------------------------------------------------------------


@unittest.skipUnless(_both_available(), "frozen v0.1 sibling sources not reachable")
class X1RealSeamTests(unittest.TestCase):
    def _seeded_store(self, tmp: str):
        from veritas_memory_graph import MemoryGraph, RelationKind, Source

        path = Path(tmp) / "graph.sqlite3"
        graph = MemoryGraph(str(path))
        a = graph.remember("alpha config timeout", "global", Source.FILE, "a.txt", confidence=0.5)
        b = graph.remember("beta config timeout", "global", Source.FILE, "b.txt", confidence=0.5)
        graph.relate(
            a.id, RelationKind.CONTRADICTS, b.id,
            provenance={"source": "agent", "source_ref": "seed"},
        )
        graph.close()
        return path, a.id, b.id, path.read_bytes()

    def _routed_recall(self, path: Path, query: str = "alpha config timeout"):
        backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
        wrapper = RetrievalPolicyRoutingBackend(backend)
        try:
            return wrapper.recall(query)
        finally:
            backend.close()

    # T2 ------------------------------------------------------------------
    def test_real_memorygraph_evidence_reaches_the_real_retrievalpolicy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path, a_id, b_id, before = self._seeded_store(tmp)
            outcome = self._routed_recall(path)
            self.assertEqual(outcome.diagnostic, MG_X1_OK)
            policy = outcome.detail["policy"]
            self.assertEqual(policy["policy_version"], "v0.1")
            self.assertTrue(policy["request_id"].startswith("mg-x1-"))
            self.assertIn("stop", policy)
            # both sides of the real unresolved contradiction were selected by
            # the real policy (best match + its own conflict attachment pass)
            self.assertEqual(sorted(policy["selected"]), sorted([a_id, b_id]))
            self.assertEqual(path.read_bytes(), before, "read must not mutate the graph")

    # T3 + T4 --------------------------------------------------------------
    def test_real_bundle_renders_into_z3_with_no_double_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path, a_id, b_id, _ = self._seeded_store(tmp)
            lines = self._routed_recall(path).lines
            joined = "\n".join(lines)
            self.assertIn(f"claim={a_id}", joined)
            self.assertIn(f"claim={b_id}", joined)
            self.assertIn("state=UNRESOLVED", joined)
            # T4: each claim enters Z3 through exactly one insertion
            self.assertEqual(joined.count(f"claim={a_id}"), 1)
            self.assertEqual(joined.count(f"claim={b_id}"), 1)

            compiler = ContextCompiler()
            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            compiled = compiler.compile(spec, state, [], recalls=lines)
            z3 = zone_of(compiled.text, "Z3")
            self.assertIn(a_id, z3)
            self.assertIn(b_id, z3)
            # the prefix is untouched: recalls live after the cacheable prefix
            baseline = compiler.compile(spec, state, [])
            self.assertEqual(compiled.prefix_hash, baseline.prefix_hash)
            self.assertEqual(zone_of(baseline.text, "Z0"), zone_of(compiled.text, "Z0"))
            self.assertEqual(zone_of(baseline.text, "Z1"), zone_of(compiled.text, "Z1"))

    # T1 ------------------------------------------------------------------
    def test_x1_off_keeps_the_accepted_m6a_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path, _, _, before = self._seeded_store(tmp)
            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            try:
                first = backend.recall("alpha config timeout")
                second = backend.recall("alpha config timeout")
            finally:
                backend.close()
            # the M6A path itself is unchanged: MG_OK, rendered lines, deterministic
            self.assertEqual(first.diagnostic, MG_OK)
            self.assertTrue(first.lines)
            self.assertEqual(first.lines, second.lines)
            self.assertTrue(first.lines[0].startswith("[MG claim="))
            self.assertEqual(path.read_bytes(), before)

    # T5 ------------------------------------------------------------------
    def test_identical_inputs_produce_identical_lines_policy_record_and_z3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path, _, _, _ = self._seeded_store(tmp)
            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            wrapper = RetrievalPolicyRoutingBackend(backend)
            try:
                first = wrapper.recall("alpha config timeout")
                second = wrapper.recall("alpha config timeout")
            finally:
                backend.close()
            self.assertEqual(first.lines, second.lines)
            self.assertEqual(first.detail["policy"], second.detail["policy"])
            compiler = ContextCompiler()
            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            one = compiler.compile(spec, state, [], recalls=first.lines)
            two = compiler.compile(spec, state, [], recalls=second.lines)
            self.assertEqual(zone_of(one.text, "Z3"), zone_of(two.text, "Z3"))


# ---------------------------------------------------------------------------
# T6 -- authority
# ---------------------------------------------------------------------------


class X1AuthorityTests(unittest.TestCase):
    def test_x1_module_declares_no_authority_surface(self) -> None:
        import veritas.retrieval_policy_adapter as module

        source = Path(module.__file__).read_text(encoding="utf-8")
        # the renderer guard imports the frozen token list instead of spelling
        # it out; the module must not contain task/permission/completion
        # authority surface either
        for token in (
            "TaskSpec",
            "allow_commands",
            "mark_done",
            "is_done",
            "winner=",
            "truth=",
            "selected=",
            "preferred=",
            "authoritative=",
        ):
            self.assertNotIn(token, source, token)


if __name__ == "__main__":
    unittest.main()
