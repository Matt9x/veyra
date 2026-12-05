"""H-PRE HP9 locks -- request lineage, cache telemetry, cost ledger.

These pin the observability contract: a request's identity is durable and
secret-free, a prefix change is explained locally instead of guessed, cache
counters are recorded as *observed* facts, and a cost that cannot be known is
reported as ``None`` rather than invented.
"""

import json
import tempfile
import unittest
from pathlib import Path

from veritas.context import ContextBuilder
from veritas.contracts import ActorDecision, Criterion, ProviderPricing, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.session_intel import (
    LINEAGE_INITIAL,
    LINEAGE_MODEL_CHANGED,
    LINEAGE_RESUME,
    LINEAGE_Z1_CHANGED,
    LINEAGE_Z0_CHANGED,
    SecretLeakError,
    SessionIntelligence,
    classify_prefix_lineage,
    guard_no_secrets,
)
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def make_spec(request: str = "fix the bug in src/app.py and prove it") -> TaskSpec:
    return TaskSpec(
        task_id="task-hpre",
        repo_root=".",
        request=request,
        allowed_paths=["src"],
        success_conditions=[Criterion(criterion_id="C1", description="fixed", evidence_method="run_tests")],
    )


def compile_with(builder: ContextBuilder, *, hot_memories=None, actionability=None, observations=None):
    spec = make_spec()
    state = RunState(run_id="r", task_id="task-hpre")
    text = builder.build(spec, state, observations or [], hot_memories=hot_memories, actionability=actionability)
    return text, builder.last_compiled


class PrefixHashStabilityTests(unittest.TestCase):
    """HP9: stable inputs keep the prefix; volatile regions do not move it."""

    def test_same_stable_request_keeps_the_same_prefix_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            builder = ContextBuilder(workspace_root=Path(directory))
            _, first = compile_with(builder)
            _, second = compile_with(builder)
            self.assertEqual(first.prefix_hash, second.prefix_hash)
            self.assertEqual(first.zone_hashes["Z0"], second.zone_hashes["Z0"])
            self.assertEqual(first.zone_hashes["Z1"], second.zone_hashes["Z1"])

    def test_z4_change_does_not_move_the_prefix_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            builder = ContextBuilder(workspace_root=Path(directory))
            _, quiet = compile_with(builder, actionability={"read_only_streak": 0, "tools_since_last_progress": 0})
            _, noisy = compile_with(builder, actionability={"read_only_streak": 9, "tools_since_last_progress": 9})
            self.assertEqual(quiet.prefix_hash, noisy.prefix_hash)
            self.assertEqual(quiet.cache_epoch, noisy.cache_epoch)
            # the volatile region really did change -- otherwise the lock is vacuous
            self.assertNotEqual(quiet.zone_hashes["Z4"], noisy.zone_hashes["Z4"])

    def test_z1_change_moves_the_prefix_hash_with_a_declared_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            builder = ContextBuilder(workspace_root=Path(directory))
            _, before = compile_with(builder, hot_memories=None)
            _, after = compile_with(builder, hot_memories=["L1: the repo pins python 3.12"])
            self.assertNotEqual(before.prefix_hash, after.prefix_hash)
            self.assertEqual(before.cache_epoch, 1)
            self.assertEqual(after.cache_epoch, 2)
            self.assertTrue(any("Z1" in reason for reason in after.epoch_reasons), after.epoch_reasons)

    def test_resume_with_identical_frozen_prefix_keeps_prefix_identity(self):
        # A resumed process recompiles the SAME frozen L1 snapshot; the prefix
        # identity must survive the process boundary.
        with tempfile.TemporaryDirectory() as directory:
            frozen = ["L1: python 3.12", "L1: tests run with pytest"]
            first_process = ContextBuilder(workspace_root=Path(directory))
            _, before = compile_with(first_process, hot_memories=frozen)
            resumed_process = ContextBuilder(workspace_root=Path(directory))
            _, after = compile_with(resumed_process, hot_memories=frozen)
            self.assertEqual(before.prefix_hash, after.prefix_hash)
            self.assertEqual(before.cache_epoch, after.cache_epoch)


class LineageTests(unittest.TestCase):
    """HP9: identity changes are named locally, never guessed from the provider."""

    def header(self, **overrides):
        base = dict(
            request_id="req",
            task_id="t",
            run_id="r",
            provider="deepseek",
            model="deepseek-v4-flash",
            request_index=0,
            session_generation=1,
            resume_generation=0,
            system_prompt_hash="sp",
            tool_schema_hash="ts",
            z0_hash="z0",
            z1_hash="z1",
            prefix_hash="pf",
            cache_epoch=1,
            compaction_generation=0,
        )
        base.update(overrides)
        from veritas.session_intel import RequestHeader

        return RequestHeader(**base)

    def test_first_request_is_initial(self):
        lineage = classify_prefix_lineage(None, self.header())
        self.assertTrue(lineage["changed"])
        self.assertEqual(lineage["reason"], LINEAGE_INITIAL)

    def test_unchanged_request_is_not_an_invalidation(self):
        lineage = classify_prefix_lineage(self.header(), self.header())
        self.assertFalse(lineage["changed"])
        self.assertIsNone(lineage["reason"])

    def test_model_change_changes_the_lineage(self):
        lineage = classify_prefix_lineage(self.header(), self.header(model="deepseek-v4-pro"))
        self.assertTrue(lineage["changed"])
        self.assertEqual(lineage["reason"], LINEAGE_MODEL_CHANGED)

    def test_z0_change_is_reported_before_the_coarser_prefix_move(self):
        lineage = classify_prefix_lineage(self.header(), self.header(z0_hash="z0b", prefix_hash="pfb"))
        self.assertEqual(lineage["reason"], LINEAGE_Z0_CHANGED)

    def test_z1_change_is_reported(self):
        lineage = classify_prefix_lineage(self.header(), self.header(z1_hash="z1b", prefix_hash="pfb"))
        self.assertEqual(lineage["reason"], LINEAGE_Z1_CHANGED)

    def test_resume_is_a_declared_reason(self):
        lineage = classify_prefix_lineage(self.header(), self.header(resume_generation=1))
        self.assertEqual(lineage["reason"], LINEAGE_RESUME)

    def test_prefix_move_without_a_known_cause_is_unknown_not_guessed(self):
        lineage = classify_prefix_lineage(self.header(), self.header(prefix_hash="pfb"))
        self.assertEqual(lineage["reason"], "UNKNOWN")


class CacheTelemetryTests(unittest.TestCase):
    """HP2: cache counters are recorded, never promised."""

    def build(self, pricing=None) -> SessionIntelligence:
        return SessionIntelligence(
            provider="deepseek",
            model="deepseek-v4-flash",
            task_id="t",
            run_id="r",
            system_prompt_hash="sp",
            tool_schema_hash="ts",
            pricing=pricing,
        )

    def test_cache_hit_ratio_and_aggregate(self):
        intel = self.build()
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        intel.record_usage({"input_tokens": 1000, "cached_input_tokens": 800, "input_tokens_net": 200, "output_tokens": 50})
        intel.record_usage({"input_tokens": 500, "cached_input_tokens": 0, "input_tokens_net": 500, "output_tokens": 25})
        summary = intel.task_summary()
        self.assertEqual(summary["gross_input_tokens"], 1500)
        self.assertEqual(summary["cached_input_tokens"], 800)
        self.assertEqual(summary["uncached_input_tokens"], 700)
        self.assertEqual(summary["mean_cache_hit_ratio"], 0.4)
        self.assertEqual(summary["min_cache_hit_ratio"], 0.0)
        # HP2 honesty: stability is never claimed to imply a provider cache hit
        self.assertFalse(summary["prefix_stability_implies_cache_hit"])

    def test_unknown_provider_fields_do_not_become_zero(self):
        intel = self.build()
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        record = intel.record_usage({"input_tokens": 100, "output_tokens": 10})
        self.assertIsNone(record["cached_input_tokens"])
        self.assertIsNone(record["cache_hit_ratio"])

    def test_prefix_invalidations_are_counted_with_reasons(self):
        intel = self.build()
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p1", cache_epoch=1, compaction_generation=0)
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p1", cache_epoch=1, compaction_generation=0)
        intel.next_header(z0_hash="a", z1_hash="b2", prefix_hash="p2", cache_epoch=2, compaction_generation=0)
        summary = intel.task_summary()
        self.assertEqual(summary["prefix_invalidations"], 2)
        self.assertEqual(summary["invalidation_reasons"], {"Z1_CHANGED": 1, "initial": 1})


class CostLedgerTests(unittest.TestCase):
    """HP3: pricing comes from config; an unknown price is None, never a guess."""

    def build(self, pricing) -> SessionIntelligence:
        return SessionIntelligence(
            provider="deepseek",
            model="deepseek-v4-flash",
            task_id="t",
            run_id="r",
            system_prompt_hash="sp",
            tool_schema_hash="ts",
            pricing=pricing,
        )

    USAGE = {"input_tokens": 1_000_000, "cached_input_tokens": 800_000, "input_tokens_net": 200_000, "output_tokens": 100_000}

    def test_no_pricing_yields_null_cost(self):
        intel = self.build(None)
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        self.assertIsNone(intel.record_usage(dict(self.USAGE))["estimated_cost"])
        self.assertIsNone(intel.task_summary()["cost_per_task"])

    def test_partial_pricing_yields_null_cost(self):
        intel = self.build(ProviderPricing(input_per_million=1.0, output_per_million=None))
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        self.assertIsNone(intel.record_usage(dict(self.USAGE))["estimated_cost"])

    def test_complete_pricing_is_computed_from_cached_and_uncached_rates(self):
        intel = self.build(ProviderPricing(input_per_million=2.0, cached_input_per_million=0.5, output_per_million=8.0))
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        # 0.2M uncached * 2.0  +  0.8M cached * 0.5  +  0.1M out * 8.0
        self.assertAlmostEqual(intel.record_usage(dict(self.USAGE))["estimated_cost"], 0.4 + 0.4 + 0.8, places=8)

    def test_cost_per_verified_done_only_exists_for_a_verified_done(self):
        intel = self.build(ProviderPricing(input_per_million=1.0, cached_input_per_million=1.0, output_per_million=1.0))
        intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        intel.record_usage(dict(self.USAGE))
        self.assertIsNotNone(intel.task_summary(verified_done=False)["cost_per_task"])
        self.assertIsNone(intel.task_summary(verified_done=False)["cost_per_verified_done"])
        self.assertIsNotNone(intel.task_summary(verified_done=True)["cost_per_verified_done"])


class SecretSafetyTests(unittest.TestCase):
    """HP1: the durable header never carries credential material."""

    def test_guard_refuses_a_payload_containing_a_known_secret(self):
        import os

        os.environ["VERITAS_TEST_FAKE_API_KEY"] = "sk-ARCHIVEFIXTUREARCHIV1532"
        try:
            with self.assertRaises(SecretLeakError):
                guard_no_secrets({"leak": "sk-ARCHIVEFIXTUREARCHIV1532"})
        finally:
            del os.environ["VERITAS_TEST_FAKE_API_KEY"]

    def test_header_contains_only_identifiers_hashes_and_counters(self):
        intel = SessionIntelligence(
            provider="deepseek",
            model="deepseek-v4-flash",
            task_id="t",
            run_id="r",
            system_prompt_hash="sp",
            tool_schema_hash="ts",
        )
        header, _ = intel.next_header(z0_hash="a", z1_hash="b", prefix_hash="p", cache_epoch=1, compaction_generation=0)
        payload = header.model_dump(mode="json")
        self.assertEqual(
            sorted(payload),
            sorted(
                [
                    "request_id",
                    "task_id",
                    "run_id",
                    "provider",
                    "model",
                    "request_index",
                    "session_generation",
                    "resume_generation",
                    "system_prompt_hash",
                    "tool_schema_hash",
                    "z0_hash",
                    "z1_hash",
                    "prefix_hash",
                    "cache_epoch",
                    "compaction_generation",
                ]
            ),
        )
        self.assertNotIn("api_key", json.dumps(payload).lower())


class RunnerWiringTests(unittest.TestCase):
    """HP1: the loop records a durable header before every provider call."""

    def test_request_headers_are_persisted_and_the_summary_reaches_metrics(self):
        class _OneShotProvider:
            provider_id = "fixture"
            model_id = "hpre-fixture"
            pricing = None

            @property
            def manifest(self):
                return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

            def decide_response(self, context):
                return ProviderResponse(
                    decision=ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="done"),
                    usage={"prompt_tokens": 100, "completion_tokens": 10, "prompt_cache_hit_tokens": 80},
                )

        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="hpre-wiring",
                repo_root=str(root),
                request="read the readme",
                success_conditions=[Criterion(criterion_id="C1", description="read", evidence_method="read_file")],
            )
            store = StateStore(root / "state.sqlite3")
            provider = _OneShotProvider()
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                result = runner.run(spec)
                events = store.events(result.run_id)
            finally:
                store.close()

        headers = [event for event in events if event["event_type"] == "REQUEST_HEADER"]
        requests = result.metrics["model_requests"]
        self.assertGreater(requests, 0)
        self.assertEqual(len(headers), requests)
        first = headers[0]["payload"]
        self.assertEqual(first["lineage"]["reason"], LINEAGE_INITIAL)
        self.assertEqual(first["header"]["provider"], "fixture")
        # every later request is byte-identical in the prefix (nothing changed),
        # so no request after the first is an invalidation
        self.assertTrue(all(not entry["payload"]["lineage"]["changed"] for entry in headers[1:]))
        summary = result.metrics["session_intelligence"]
        self.assertEqual(summary["requests"], requests)
        self.assertEqual(summary["cached_input_tokens"], 80 * requests)
        self.assertEqual(summary["uncached_input_tokens"], 20 * requests)
        self.assertEqual(summary["mean_cache_hit_ratio"], 0.8)
        self.assertIsNone(summary["estimated_cost_total"])


if __name__ == "__main__":
    unittest.main()
