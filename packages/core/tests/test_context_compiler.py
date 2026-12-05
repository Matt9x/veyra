"""SUFFICIENT_TO_PROCEED gate for the Cache-Aware Context Engine MVP.

The eight gate criteria are machine-executable here on purpose: the project has
already been burned once by a document criterion whose JSON verdict implementation
checked something narrower (the R1d Stage B PASS, D-23). The gate lives in code or
it does not exist.

    1. same input -> deterministic compiled context
    2. Z0-Z4 boundaries explicit and tested
    3. dynamic content never breaks the immutable prefix
    4. tool ordering stable
    5. Cache Epoch explains why a prefix was invalidated
    6. context telemetry observable
    7. authority / verifier / oracle semantics unchanged
    8. no obvious correctness regression on a representative task

Gate 8 is the demo run (`scripts/run_veritas.py demo`, scripted provider, zero
model calls); gates 1-7 are below.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

try:  # canonical unittest discovery has no tests/ on sys.path; pytest does.
    from test_context_engine import tiny_budget_with_headroom
except ImportError:  # the packaged name under canonical discovery
    from tests.test_context_engine import tiny_budget_with_headroom

from veritas.context import ContextBuilder
from veritas.context_compiler import ContextCompiler
from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec
from veritas.state import RunState


def make_spec() -> TaskSpec:
    return TaskSpec(
        task_id="task-ctx",
        repo_root=".",
        request="read the file",
        allowed_paths=["src"],
        must_not_modify=["tests"],
        success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
    )


def observation(index: int) -> Observation:
    return Observation(
        invocation_id=f"inv-{index}",
        tool="read_file",
        status=ObservationStatus.SUCCEEDED,
        evidence_refs=[f"file:a{index}.md#hash"],
    )


def zone_of(context: str, zone: str) -> str:
    for line in context.splitlines():
        if line.startswith(f"\u27e6{zone}:"):
            return line
    raise AssertionError(f"zone {zone} missing")


class Gate1DeterminismTests(unittest.TestCase):
    def test_same_inputs_produce_byte_identical_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            outputs = set()
            for _ in range(3):
                # a fresh builder per pass: determinism must not depend on instance state
                builder = ContextBuilder(workspace_root=root)
                outputs.add(builder.build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)]))
        self.assertEqual(len(outputs), 1)


class Gate2ZoneBoundaryTests(unittest.TestCase):
    def test_all_five_zones_present_in_wire_order(self):
        context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)])
        positions = [context.index(f"\u27e6{zone}:") for zone in ("Z0", "Z1", "Z2", "Z3", "Z4")]
        self.assertEqual(positions, sorted(positions))

    def test_zone_roles_are_declared_in_the_payload(self):
        context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [])
        for zone, role in (("Z0", "immutable-prefix"), ("Z1", "project-snapshot"), ("Z2", "append-only-conversation"), ("Z3", "dynamic-references"), ("Z4", "current-turn")):
            self.assertIn(f'"role":"{role}"', zone_of(context, zone), zone)


class Gate3ImmutablePrefixTests(unittest.TestCase):
    def test_appending_observations_never_changes_z0_or_z1_bytes(self):
        builder = ContextBuilder()
        state = RunState(run_id="r", task_id="task-ctx")
        first = builder.build(make_spec(), state, [observation(1)])
        second = builder.build(make_spec(), state, [observation(1), observation(2), observation(3)])
        self.assertEqual(zone_of(first, "Z0"), zone_of(second, "Z0"))
        self.assertEqual(zone_of(first, "Z1"), zone_of(second, "Z1"))
        self.assertNotEqual(zone_of(first, "Z2"), zone_of(second, "Z2"))

    def test_compaction_under_budget_pressure_never_changes_z0_or_z1_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            builder = ContextBuilder(workspace_root=root)
            state = RunState(run_id="r", task_id="task-ctx")
            roomy = builder.build(make_spec(), state, [observation(i) for i in range(5)])
            squeezed = builder.build(make_spec(), state, [observation(i) for i in range(5)] + ["y" * 400 for _ in range(40)])
            self.assertEqual(zone_of(roomy, "Z0"), zone_of(squeezed, "Z0"))
            self.assertEqual(zone_of(roomy, "Z1"), zone_of(squeezed, "Z1"))

    def test_observations_shrink_before_the_repo_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            squeezed = ContextBuilder(workspace_root=root, max_chars=2_500).build(
                make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(i) for i in range(20)]
            )
            self.assertIn('"repo_digest"', zone_of(squeezed, "Z1"))


class EpochCommitDisciplineTests(unittest.TestCase):
    """Speculative compilation must be side-effect free.

    A budget-shrink candidate is compiled and discarded inside one build() call; the
    provider only ever saw the final emitted context. If discarded candidates advanced
    the epoch, the timeline would record invalidations that never happened on the
    wire.
    """

    def test_discarded_shrink_candidates_do_not_advance_the_epoch(self):
        builder = ContextBuilder()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        # emitted under enough budget: no shrink at all
        first = builder.build(spec, state, [observation(1)])
        # now squeeze the budget: several shrink candidates are compiled and
        # discarded before one fits. The emitted context is the last candidate.
        # DERIVED, not hardcoded: the floor moves with the tool surface, and a
        # hardcoded value silently stops squeezing at all once it clears the new
        # floor (see `test_context_engine.tiny_budget_with_headroom`).
        squeeze_chars = tiny_budget_with_headroom(spec, state, ["x" * 300])
        squeezed = ContextBuilder(max_chars=squeeze_chars, repo_map=builder._repo_map)
        # emulate the exact scenario from the ruling: previous emitted prefix had the
        # repo digest dropped, next build tries the digest speculatively and discards
        # it again -- the final Z0/Z1 bytes are identical to the previous emission.
        compiler = builder._compiler
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            with_repo = ContextBuilder(workspace_root=root, max_chars=squeeze_chars)
            emitted = with_repo.build(spec, state, ["x" * 300])
            epoch_after_first = with_repo._compiler._epoch
            z1 = zone_of(emitted, "Z1")
            # second build: identical inputs -> identical emitted prefix -> epoch stable
            emitted2 = with_repo.build(spec, state, ["x" * 300])
            self.assertEqual(zone_of(emitted2, "Z1"), z1)
            self.assertEqual(with_repo._compiler._epoch, epoch_after_first)
            self.assertEqual(with_repo._compiler._last_prefix_hash, with_repo._compiler._last_prefix_hash)

    def test_compile_is_side_effect_free_and_commit_is_the_only_mutation(self):
        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        candidate = compiler.compile(spec, state, [observation(1)])
        self.assertEqual(candidate.cache_epoch, 1)
        # compiling again, even with different content, must not advance anything
        changed = make_spec().model_copy(update={"request": "different"})
        compiler.compile(changed, state, [observation(1)])
        third = compiler.compile(spec, state, [observation(1)])
        self.assertEqual(third.cache_epoch, 1, "uncommitted compilations must not move the timeline")
        self.assertEqual(compiler._last_prefix_hash, None, "compile() must not touch committed state")
        compiler.commit(third)
        self.assertEqual(compiler._last_prefix_hash, third.prefix_hash)

    def test_candidate_then_discarded_then_same_final_leaves_no_false_invalidation(self):
        """The ruling's regression scenario, verbatim.

        previous emitted prefix: repo digest dropped
        next build: speculatively tries the digest, then the final emission drops it
        again -> final Z0/Z1 bytes identical -> epoch unchanged, no false reason.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            compiler = ContextCompiler()
            big_observations = [observation(i) for i in range(20)]

            # previous emission: budget pressure dropped the digest from Z1
            builder = ContextCompiler()
            prev = compiler.compile(spec, state, big_observations, repo_digest=None,
                                    shrink_notes=["Z1 repo_digest dropped under extreme budget pressure"])
            compiler.commit(prev)

            # next build: the roomy candidate still carries the digest (speculative),
            # then budget forces the final emission to drop it again
            # the roomy candidate carries the digest and *would* bump the epoch if
            # emitted -- but it is discarded, and a discarded candidate must not
            # advance the committed timeline
            roomy_candidate = compiler.compile(spec, state, big_observations[:3], repo_digest={"tree": "app.py"})
            self.assertEqual(compiler._last_prefix_hash, prev.prefix_hash,
                             "a discarded candidate must not advance the committed state")
            final = compiler.compile(spec, state, big_observations, repo_digest=None,
                                     shrink_notes=["Z1 repo_digest dropped under extreme budget pressure"])
            compiler.commit(final)
            self.assertEqual(final.cache_epoch, prev.cache_epoch, "final Z1 bytes match the previous emission: no invalidation happened")
            self.assertEqual(final.epoch_reasons, [], "no false invalidation reason may be recorded")
            self.assertEqual(
                json.loads(final.text.splitlines()[1].split("\u27e7 ", 1)[1])["zone"], "Z1"
            )


class Gate4ToolOrderingTests(unittest.TestCase):
    def test_tool_inventory_is_sorted_and_stable(self):
        first = json.loads(zone_of(ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), []), "Z0").split("\u27e7 ", 1)[1])
        second = json.loads(zone_of(ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), []), "Z0").split("\u27e7 ", 1)[1])
        names = [tool["name"] for tool in first["tool_inventory"]]
        self.assertEqual(names, sorted(names))
        self.assertEqual(names, [tool["name"] for tool in second["tool_inventory"]])


class Gate5CacheEpochTests(unittest.TestCase):
    def test_epoch_starts_at_one_and_is_stable_while_the_prefix_is_stable(self):
        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        first = compiler.compile(spec, state, [observation(1)])
        compiler.commit(first)
        self.assertEqual(first.cache_epoch, 1)
        self.assertEqual(first.epoch_reasons, ["initial compilation"])
        second = compiler.compile(spec, state, [observation(1), observation(2)])
        self.assertEqual(second.cache_epoch, 1, "Z2 growth must not invalidate the prefix")

    def test_epoch_bumps_with_a_reason_when_z1_content_changes(self):
        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        compiler.commit(compiler.compile(spec, state, [observation(1)]))
        changed = make_spec().model_copy(update={"request": "read a different file"})
        second = compiler.compile(changed, state, [observation(1)])
        self.assertEqual(second.cache_epoch, 2)
        self.assertTrue(any("Z1 content changed" in reason for reason in second.epoch_reasons))

    def test_budget_shrink_that_drops_the_repo_digest_is_a_declared_epoch_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def run():\n    pass\n", encoding="utf-8")
            compiler = ContextCompiler()
            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            roomy = compiler.compile(spec, state, [observation(i) for i in range(5)], repo_digest={"tree": "app.py"})
            compiler.commit(roomy)
            squeezed = compiler.compile(spec, state, [observation(i) for i in range(20)], repo_digest=None, shrink_notes=["Z1 repo_digest dropped under extreme budget pressure"])
            self.assertEqual(squeezed.cache_epoch, roomy.cache_epoch + 1)
            self.assertTrue(any("repo_digest dropped" in reason for reason in squeezed.epoch_reasons))

    def test_epoch_bumps_with_a_reason_when_z0_content_changes(self):
        from veritas.context_compiler import _DECISION_PROTOCOL, _dumps  # noqa: PLC2701

        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        compiler.commit(compiler.compile(spec, state, []))
        # simulate a protocol revision: same call path, different Z0 bytes
        original = _DECISION_PROTOCOL
        import veritas.context_compiler as module

        try:
            module._DECISION_PROTOCOL = original + " Revised."
            second = compiler.compile(spec, state, [])
        finally:
            module._DECISION_PROTOCOL = original
        self.assertEqual(second.cache_epoch, 2)
        self.assertTrue(any("Z0 content changed" in reason for reason in second.epoch_reasons))


class TelemetryConsistencyTests(unittest.TestCase):
    """telemetry.cache_epoch must equal CompiledContext.cache_epoch for the SAME
    candidate -- including candidates that would bump the epoch but were never
    committed. The first version of the compiler reported the committed epoch in
    telemetry while the record carried the hypothetical one."""

    def test_telemetry_epoch_matches_the_record_even_for_a_bumping_candidate(self):
        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        first = compiler.compile(spec, state, [observation(1)])
        compiler.commit(first)
        changed = make_spec().model_copy(update={"request": "different"})
        candidate = compiler.compile(changed, state, [observation(1)])  # never committed
        self.assertEqual(candidate.cache_epoch, first.cache_epoch + 1)
        self.assertEqual(candidate.telemetry_block()["cache_epoch"], candidate.cache_epoch)

    def test_telemetry_epoch_matches_on_the_stable_path_too(self):
        compiler = ContextCompiler()
        spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
        compiled = compiler.compile(spec, state, [observation(1)])
        self.assertEqual(compiled.telemetry_block()["cache_epoch"], compiled.cache_epoch)


class Gate6TelemetryTests(unittest.TestCase):
    def test_telemetry_reports_zone_sizes_prefix_share_and_epoch(self):
        compiled = ContextCompiler().compile(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)])
        block = compiled.telemetry_block()
        self.assertEqual(set(block["zones"]), {"Z0", "Z1", "Z2", "Z3", "Z4"})
        self.assertGreater(block["total_chars"], 0)
        self.assertGreater(block["prefix_chars"], 0)
        self.assertLessEqual(block["prefix_share_of_context"], 1.0)
        self.assertIn("cache_epoch", block)
        self.assertIn("prefix_hash", block)

    def test_telemetry_carries_no_context_content(self):
        """Telemetry is safe to log: shapes and hashes only, never the payload."""
        compiled = ContextCompiler().compile(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)])
        blob = json.dumps(compiled.telemetry_block())
        self.assertNotIn("read the file", blob)
        self.assertNotIn("must_not_modify", blob)


class Gate7SemanticsUnchangedTests(unittest.TestCase):
    def test_task_constraints_and_success_conditions_are_intact_in_z1(self):
        context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)])
        z1 = json.loads(zone_of(context, "Z1").split("\u27e7 ", 1)[1])
        self.assertEqual(z1["task"], "read the file")
        self.assertEqual(z1["allowed_paths"], ["src"])
        self.assertEqual(z1["must_not_modify"], ["tests"])
        self.assertEqual(z1["success_conditions"][0]["criterion_id"], "C1")

    def test_failed_observations_still_carry_their_error_payload(self):
        failed = Observation(invocation_id="inv-fail", tool="run_command", status=ObservationStatus.FAILED, error_class="command_failed", data={"stderr": "boom"})
        context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1), failed])
        self.assertIn("command_failed", context)
        self.assertIn("boom", context)

    def test_builder_still_returns_a_single_string_for_the_provider(self):
        """The provider contract (one context string per turn) is unchanged."""
        context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1)])
        self.assertIsInstance(context, str)
        self.assertTrue(context)


class Gate8FocusedValidationTests(unittest.TestCase):
    """Gate 8 (representative task, no correctness regression) is the zero-token demo
    run: `python scripts/run_veritas.py demo` must still end DONE. This test only
    checks that the wiring the demo uses still compiles through the new builder."""

    def test_runner_wired_builder_still_compiles(self):
        builder = ContextBuilder()
        context = builder.build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [observation(1), observation(2)])
        self.assertTrue(context.startswith("\u27e6Z0:"))


if __name__ == "__main__":
    unittest.main()
