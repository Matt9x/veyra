"""ADR-0052 / G6-B: the token meter wired into the runner's step boundary.

Round 1 (G6-A) delivered `token_meter.py` and `ContextBuilder.build`'s
`max_chars_override`, and its own evidence doc records the boundary plainly:
*"the metering is in place, but the loop does not actually use it yet."* This
module pins the wiring.

What is an ASSERTION and what is a MEASUREMENT here:

* The five required behaviours (anchor basis, honest degradation, a tightened
  override, end-to-end compaction with unchanged terminal semantics, and Z0/Z1
  byte conservation) are **measured** by running the real `AgentRunner` against a
  scripted provider. Nothing is asserted about a mock of the call site.
* `CHARS_PER_TOKEN = 4` remains an assertion lifted from DSH and is NOT
  re-validated here; `tests/test_adr0052_token_meter.py` already pins that
  boundary. No test below claims the estimate is *accurate* -- only that it is
  *labelled*.
* `compaction_generation` is read as a **call counter**, per the round-1
  correction in the G6 evidence doc section 5. No test here treats it as a census
  of distinct compactions.

The negative controls actually run during development are recorded in the G6-B
report, not asserted here -- but each test below is written so that removing the
behaviour it covers makes it fail (see the paired halves in
`PressureOverrideTests`, which cannot pass by accident in either direction).
"""

import tempfile
import unittest
from pathlib import Path

from veritas import token_meter as tm
from veritas.context import ContextBuilder
from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class ScriptedActor:
    """Decision schedule player that reports provider usage on every call.

    `usage` is stamped on EVERY response, which is what makes the anchor's
    provenance observable: the reading at request N must cite request N-1.
    """

    provider_id = "fixture"
    model_id = "adr0052-wiring"

    def __init__(self, decisions, usage=None):
        self.decisions = list(decisions)
        self.calls = 0
        self.usage = usage

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        if self.usage is None:
            return ProviderResponse(decision=decision)
        return ProviderResponse(decision=decision, usage=dict(self.usage))


def read(path: str = "README.md") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def finish(ref: str = "file:README.md") -> ActorDecision:
    return ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": [ref]}, rationale="done")


def make_spec(root: str) -> TaskSpec:
    return TaskSpec(
        task_id="task-adr0052-wiring",
        repo_root=root,
        request="read the file",
        success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
    )


def run_scripted(tmp: str, decisions, usage=None, on_event=None, max_chars: int | None = None):
    """Run the real loop against a scripted provider; return (result, runner)."""
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        store = StateStore(root / "state.sqlite3")
        provider = ScriptedActor(decisions, usage=usage)
        builder = ContextBuilder(workspace_root=str(root)) if max_chars is None else ContextBuilder(
            workspace_root=str(root), max_chars=max_chars
        )
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(provider),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
                context_builder=builder,
                on_event=on_event,
            )
            # UPG9.2 relaxation: this file measures context-pressure wiring,
            # not repetition discipline; its scripted providers repeat
            # identical reads by construction. The doom-loop gate's own
            # behaviour is covered by tests/test_upg9_doom_loop.py.
            runner._doom_loop_threshold = 1_000_000
            return runner.run(make_spec(str(root))), runner
        finally:
            store.close()


def measure_floor(spec: TaskSpec) -> int:
    """Smallest `max_chars` at which the ladder still produces a context.

    Binary-searched, never hardcoded: the floor is emergent from the Z0 tool
    inventory and the Z1 repo digest, so a literal would rot. Copied in shape from
    `tests/test_adr0052_token_meter.py` and deliberately not imported from it -- a
    test module importing another test module is what makes collection fragile here.
    """
    low, high = 1, 262_144
    while low < high:
        mid = (low + high) // 2
        try:
            ContextBuilder(max_chars=mid).build(spec, RunState(run_id="r", task_id="t"), [])
            high = mid
        except ValueError:
            low = mid + 1
    return low


class AnchorBasisTests(unittest.TestCase):
    """Delivery 1 and 2: the reading is labelled, and the anchor is the PREVIOUS turn."""

    _USAGE = {"input_tokens": 5_000, "output_tokens": 10}

    def test_basis_is_provider_usage_once_an_anchor_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), read(), finish()], usage=self._USAGE)
        readings = result.metrics["context_pressure"]
        # Turn 1 has no predecessor, so it cannot be provider_usage; turns 2+ must be.
        self.assertEqual(readings[0]["basis"], "estimated")
        self.assertEqual([r["basis"] for r in readings[1:]], ["provider_usage"] * (len(readings) - 1))

    def test_anchor_is_exactly_the_immediately_preceding_request(self):
        """The design claim, pinned EXACTLY -- not merely "some earlier request".

        TWO index spaces meet here, and the constant below is their measured
        difference, not a guess:

        * `request_index` in a reading is `state.model_requests`, which is
          incremented BEFORE the event is emitted, so it is **1-based**;
        * `anchor_request_index` is the `session_intel` usage record's
          `request_index`, taken from `RequestHeader.request_index` =
          `len(self._headers)`, which is **0-based**.

        The usage record visible at the step boundary is therefore the one written
        by the PREVIOUS turn, whose 0-based header index is `request_index - 2`
        (measured, not assumed -- see the G6-B report). The relation is exact.

        An `assertLess` here would be vacuous: with the anchor mislabelled by +1 it
        still passes once three or more turns have run. That weakness was found by a
        negative control and is why this asserts equality. Anchoring to this request,
        to the first request, or to any other earlier request now all fail.
        """
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), read(), read(), finish()], usage=self._USAGE)
        readings = result.metrics["context_pressure"]
        anchored = [r for r in readings if r["basis"] == "provider_usage"]
        self.assertTrue(anchored, "no reading was anchored at all")
        self.assertEqual(
            [r["anchor_request_index"] for r in anchored],
            [0, 1, 2],
            "the anchor sequence must walk the preceding requests in order",
        )
        for reading in anchored:
            self.assertEqual(
                reading["anchor_request_index"],
                reading["request_index"] - 2,
                "the anchor must be the immediately preceding request's usage record",
            )
        # The first turn has no predecessor at all, so it can never be anchored.
        self.assertEqual(readings[0]["basis"], "estimated")
        self.assertIsNone(readings[0]["anchor_request_index"])

    def test_the_reading_channel_is_labelled_and_never_a_bare_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), finish()], usage=self._USAGE)
        for reading in result.metrics["context_pressure"]:
            self.assertIsInstance(reading, dict)
            self.assertIn("basis", reading)
            self.assertIn(reading["basis"], ("provider_usage", "estimated"))
            self.assertIn("anchor_request_index", reading)
            self.assertIsInstance(reading["tokens"], int)

    def test_the_provider_reading_is_published_on_the_observation_feed(self):
        """`on_event` is the existing observation surface; no new EventKind is added."""
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            run_scripted(tmp, [read(), read(), finish()], usage=self._USAGE, on_event=lambda k, p: events.append((k, p)))
        published = [p for k, p in events if k == "context_pressure"]
        self.assertEqual(len(published), 3)
        # the label travels WITH the number onto the feed
        self.assertEqual(published[-1]["basis"], "provider_usage")

    def test_typed_event_vocabulary_is_not_widened(self):
        """The closed set is a deliberate gate: wiring must not move it.

        UPG9.2 (Round 2) widened it deliberately and BY NAME: the two
        doom-loop repetition verdicts (DOOM_LOOP_TRIGGERED / DOOM_LOOP_ADVISORY),
        neither authority-bearing. Any further widening must name itself here.
        """
        from veritas.events import EventKind

        self.assertEqual(len(EventKind), 25)


class HonestDegradationTests(unittest.TestCase):
    """Delivery 1: no anchor -> `estimated`, never a crash and never a zero."""

    def test_no_usage_records_degrades_to_estimated_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), read(), finish()], usage=None)
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual({r["basis"] for r in result.metrics["context_pressure"]}, {"estimated"})

    def test_unknown_usage_is_unavailable_not_zero(self):
        from veritas.provider import UNKNOWN_USAGE

        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(
                tmp, [read(), read(), finish()], usage={"input_tokens": UNKNOWN_USAGE, "output_tokens": 1}
            )
        self.assertEqual({r["basis"] for r in result.metrics["context_pressure"]}, {"estimated"})
        self.assertEqual({r["anchor_request_index"] for r in result.metrics["context_pressure"]}, {None})

    def test_a_provider_reading_below_the_local_estimate_does_not_win(self):
        """The `>=` discipline: a smaller provider number is a different question.

        With no usage reported at all the run still produces readings, so the
        comparison that matters is the one inside `anchor_from_usage`. Here the
        provider always reports 1 token, which cannot beat any local estimate.
        """
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), read(), finish()], usage={"input_tokens": 1, "output_tokens": 1})
        self.assertEqual({r["basis"] for r in result.metrics["context_pressure"]}, {"estimated"})

    def test_no_usage_never_fabricates_an_anchor_identity(self):
        """No usage at all -> no anchor index anywhere, and never a 0 reading.

        This is the invariant a fabricated anchor breaks: a plausible-looking
        `{"input_tokens": 0, "request_index": 0}` stand-in for "no usage" would
        publish an anchor identity for a request that reported nothing. The
        `basis` label alone does NOT catch it, because a 0-token anchor is still
        rejected by the `>=` rule and the reading stays `estimated` -- so the
        fabricated identity is the thing that has to be asserted directly.

        It also pins "never a zero": once a context has been rendered, the local
        estimate must be non-zero, because reading a non-empty prompt as 0 tokens is
        the failure mode `token_meter`'s module docstring calls its single most
        consequential rule.
        """
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), read(), finish()], usage=None)
        readings = result.metrics["context_pressure"]
        self.assertEqual(result.terminal_status, "DONE")
        for reading in readings:
            self.assertIsNone(
                reading["anchor_request_index"],
                "an anchor identity was published for a run that reported no usage",
            )
        # Turn 1 legitimately has no measurement yet; every later turn rendered a
        # context and must therefore report a non-zero estimate.
        self.assertTrue(readings[1:], "the scripted run produced no later turns")
        for reading in readings[1:]:
            self.assertGreater(reading["tokens"], 0, "a rendered context was read as zero tokens")

    def test_an_estimated_path_does_not_freeze_context_growth(self):
        """The REAL criterion for the self-referential decision -- growth, not plumbing.

        `test_no_anchor_never_tightens_the_ceiling` only proves that no override was
        passed. It does NOT prove the consequence that made the decision necessary.
        This test measures the consequence directly: under the `estimated` path the
        rendered context must keep GROWING across turns.

        If an `estimated` reading (the previous turn's rendered size) were fed to
        `effective_max_chars`, the ceiling would collapse to that same size, the next
        render would be clamped at or below it, and growth would stop -- while the
        outer loop still looked like compaction doing its job. A run that grows is
        therefore the falsifier for that trap.

        The declared ceiling is deliberately huge so the DECLARED budget cannot be
        what stops growth: only the self-reference could.

        FALSIFIABILITY (measured, not argued -- see the G6-B report). Feeding an
        `estimated` reading to `effective_max_chars` does NOT by itself break this
        test, because the clamped build raises and `_build_under_pressure` reverts to
        the declared ceiling. The freeze only appears once BOTH are done: force the
        ceiling to the previous render's size AND remove the revert. Under that pair
        this test fails with `ValueError: context budget is too small for TaskSpec
        constraints`. So this assertion is a real falsifier, and the revert guard is
        load-bearing rather than decorative.
        """
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            builder = _RecordingBuilder(workspace_root=str(root), max_chars=200_000)
            sizes: list[int] = []
            original_build = builder.build

            def recording_build(*args, **kwargs):
                result = original_build(*args, **kwargs)
                sizes.append(builder.last_compiled.telemetry["total_chars"])
                return result

            builder.build = recording_build
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor([read() for _ in range(6)] + [finish()], usage=None)),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                    context_builder=builder,
                )
                # UPG9.2 relaxation: the six identical scripted reads are the
                # point of this pressure test; see run_scripted.
                runner._doom_loop_threshold = 1_000_000
                result = runner.run(make_spec(str(root)))
            finally:
                store.close()

        self.assertEqual(result.terminal_status, "DONE")
        self.assertGreaterEqual(len(sizes), 4, "the scripted run rendered too few contexts to show a trend")
        self.assertGreater(
            sizes[-1],
            sizes[0],
            f"the rendered context did not grow ({sizes}); an estimated reading was allowed to cap it",
        )
        self.assertGreater(max(sizes), sizes[0])

    def test_first_turn_reports_no_pressure_rather_than_zero_pressure(self):
        """A 0 would read as "the budget is zero" and refuse to build anything."""
        with tempfile.TemporaryDirectory() as tmp:
            result, _ = run_scripted(tmp, [read(), finish()], usage={"input_tokens": 5_000, "output_tokens": 1})
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(result.metrics["context_pressure"][0]["tokens"], 0)
        self.assertEqual(result.metrics["context_pressure"][0]["basis"], "estimated")
        self.assertEqual(result.metrics["context_pressure"][0]["anchor_request_index"], None)


class _RecordingBuilder(ContextBuilder):
    """A real ContextBuilder that also records the override it was handed.

    Subclassing (rather than mocking) keeps every ladder guarantee intact: the
    recorded call still produced the context the run actually used.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.overrides: list[int | None] = []

    def build(self, *args, **kwargs):
        self.overrides.append(kwargs.get("max_chars_override"))
        return super().build(*args, **kwargs)


class PressureOverrideTests(unittest.TestCase):
    """Delivery 3: pressure reaches `build`, and only ever tightens.

    The two halves are a controlled pair. The "tightened" half alone would pass
    against an override that is always the declared ceiling; the "not tightened"
    half alone would pass against an override that is never passed at all.
    """

    def _run(self, tmp: str, usage):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            builder = _RecordingBuilder(workspace_root=str(root))
            provider = ScriptedActor([read(), read(), finish()], usage=usage)
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                    context_builder=builder,
                )
                return runner.run(make_spec(str(root))), builder
            finally:
                store.close()

    def test_pressure_reaches_build_as_a_tightened_override(self):
        # 5000 tokens -> 20000 chars, strictly below the 30000 declared ceiling.
        with tempfile.TemporaryDirectory() as tmp:
            result, builder = self._run(tmp, {"input_tokens": 5_000, "output_tokens": 1})
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(builder.overrides[0], None, "turn 1 has no anchor and must not tighten")
        self.assertEqual(builder.overrides[1], 20_000)
        self.assertLess(builder.overrides[1], builder.max_chars)

    def test_a_reading_at_or_above_the_declared_ceiling_does_not_tighten(self):
        """40000 tokens -> 160000 chars > 30000 declared: min() keeps the declared ceiling."""
        with tempfile.TemporaryDirectory() as tmp:
            result, builder = self._run(tmp, {"input_tokens": 40_000, "output_tokens": 1})
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(builder.overrides[1], builder.max_chars)

    def test_an_override_is_never_above_the_declared_ceiling(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, builder = self._run(tmp, {"input_tokens": 40_000, "output_tokens": 1})
        for override in builder.overrides:
            if override is not None:
                self.assertLessEqual(override, builder.max_chars)


class EndToEndSemanticsTests(unittest.TestCase):
    """Delivery 4 and 5: the rail is live, and it moves nothing but the ceiling.

    The control arm is a run in which the SAME provider usage is reported, but the
    resulting override is inert (it lands at or above the declared ceiling, so
    `min()` keeps the declared value). That is the only honest way to isolate the
    rail: removing the usage payload instead would change `provider_usage`
    telemetry for a reason that has nothing to do with this feature.
    """

    _DECLARED = 100_000
    #: 40000 tokens -> 160000 chars, above the 100000 declared ceiling -> inert.
    _INERT_USAGE = {"input_tokens": 40_000, "output_tokens": 1}
    #: 1200 tokens -> 4800 chars: strictly below the declared ceiling AND below the
    #: ~6.4k chars this fixture's layout actually reaches, so the ladder must fire.
    #: A reading that merely sits "below the ceiling" is not enough -- it has to be
    #: below the LAYOUT, or the override changes nothing and the test is vacuous.
    #: 1200 also clears the adoption floor (early turns render ~2.1k chars = ~523
    #: tokens), so the anchor is actually adopted rather than dropped by `>=`.
    _FIRING_USAGE = {"input_tokens": 1_200, "output_tokens": 1}

    @classmethod
    def _run(cls, fixture_scope: DisposableFixtureScope, usage, *, decisions=None, tag: str = "x"):
        root = fixture_scope.root
        store = StateStore(root / f"state-{tag}.sqlite3")
        builder = ContextBuilder(workspace_root=str(root), max_chars=cls._DECLARED)
        provider = ScriptedActor(decisions or [read(), read(), finish()], usage=usage)
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(provider),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
                context_builder=builder,
            )
            # UPG9.2 relaxation: see run_scripted -- this file measures
            # context-pressure wiring, not repetition discipline.
            runner._doom_loop_threshold = 1_000_000
            return runner.run(make_spec(str(root))), builder
        finally:
            store.close()

    def test_terminal_status_and_summary_are_identical_wired_and_unwired(self):
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            wired, _ = self._run(fixture_scope, self._FIRING_USAGE, tag="wired")
            control, _ = self._run(fixture_scope, self._INERT_USAGE, tag="control")
        self.assertEqual(wired.terminal_status, control.terminal_status)
        self.assertEqual(wired.summary, control.summary)
        self.assertEqual(wired.terminal_status, "DONE")

    def test_usage_totals_merge_identically_wired_and_unwired(self):
        """The override must not change what usage is recorded or summed.

        Both arms report a payload every turn, so the merged totals must agree in
        every field except the one that legitimately differs: the token VALUES the
        fixture reports. The merge SHAPE and request count must be identical.
        """
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            wired, _ = self._run(fixture_scope, self._FIRING_USAGE, tag="wired")
            control, _ = self._run(fixture_scope, self._INERT_USAGE, tag="control")
        wired_totals = wired.metrics["provider_usage"]
        control_totals = control.metrics["provider_usage"]
        self.assertEqual(set(wired_totals), set(control_totals))
        # Same number of provider turns in both arms -> the rail changed no control flow.
        self.assertEqual(wired.metrics["model_requests"], control.metrics["model_requests"])
        self.assertEqual(wired_totals.get("output_tokens"), control_totals.get("output_tokens"))

    def test_pressure_over_a_ceiling_makes_the_ladder_compact_earlier(self):
        """Delivery 4: the wiring is LIVE, not decorative.

        Both arms use the SAME roomy declared ceiling, so any compaction in the
        wired arm can only have come from the rail. The control half is required:
        if it also compacted, the pair would prove nothing about the wiring.
        """
        decisions = [read() for _ in range(6)] + [finish()]
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            control_result, control = self._run(fixture_scope, self._INERT_USAGE, decisions=decisions, tag="control")
            wired_result, wired = self._run(fixture_scope, self._FIRING_USAGE, decisions=decisions, tag="wired")

        self.assertEqual(control.compaction_generation, 0, "the control arm compacted, so the pair proves nothing")
        self.assertGreater(wired.compaction_generation, 0, "the pressure rail never reached the ladder")
        self.assertEqual(wired_result.terminal_status, "DONE")

    def test_no_anchor_never_tightens_the_ceiling(self):
        """The self-referential trap this wiring must avoid.

        If an `estimated` reading (the previous turn's rendered size) were allowed
        to drive the ceiling, every turn would clamp the next context to roughly its
        own size and the conversation could never grow -- which looks like healthy
        compaction and is in fact a runaway. The override must be absent whenever the
        reading is not provider-backed.
        """
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            builder = _RecordingBuilder(workspace_root=str(root), max_chars=self._DECLARED)
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor([read() for _ in range(6)] + [finish()], usage=None)),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                    context_builder=builder,
                )
                # UPG9.2 relaxation: the six identical scripted reads are the
                # point of this pressure test; see run_scripted.
                runner._doom_loop_threshold = 1_000_000
                result = runner.run(make_spec(str(root)))
            finally:
                store.close()

        self.assertEqual(result.metrics["context_pressure_reverts"], 0)
        self.assertEqual(builder.overrides, [None] * len(builder.overrides), "an unanchored turn tightened the ceiling")
        self.assertEqual(result.terminal_status, "DONE")

    def test_z0_and_z1_bytes_are_conserved_under_pressure(self):
        """Delivery 5: constraint conservation holds under the rail.

        Z0/Z1 carry the TaskSpec constraints, so the rail may only start the ladder
        earlier -- it must never move those zones. Measured on ONE fixed
        (spec, state, observations) input while sweeping the override, because
        comparing two whole RUNS compares different turn histories (the round-1
        evidence doc already records that `build` is not idempotent across calls,
        so two runs can legitimately end on different layouts).

        The sweep is derived from the module under test, and it must include at
        least one override that actually fires the ladder -- otherwise "Z0/Z1 did
        not move" is vacuous.
        """
        spec = make_spec(".")
        state = RunState(run_id="r", task_id=spec.task_id)
        observations = [{"tool": "read_file", "data": {"content": "z" * 200}} for _ in range(6)]

        def zones(override):
            builder = ContextBuilder(max_chars=self._DECLARED)
            builder.build(spec, state, observations, max_chars_override=override)
            return dict(builder.last_compiled.zone_hashes), builder.compaction_generation

        baseline_zones, baseline_gen = zones(None)
        self.assertEqual(baseline_gen, 0, "the declared ceiling already compacts; pick a roomier one")

        fired = False
        for override in (None, 50_000, 20_000, 8_000, 4_000, 3_000):
            hashes, generation = zones(override)
            self.assertEqual(hashes["Z0"], baseline_zones["Z0"], f"Z0 moved at override={override}")
            self.assertEqual(hashes["Z1"], baseline_zones["Z1"], f"Z1 moved at override={override}")
            fired = fired or generation > 0
        self.assertTrue(fired, "no override in the sweep reached the ladder, so conservation was never exercised")

    def test_the_pressure_rail_is_never_needed_to_keep_the_run_alive(self):
        """The hazard guard's HONEST status: unreachable under this anchoring.

        The smallest override this wiring can produce is derived from an actual
        successful build (the previous turn's real `total_chars`), so by ceiling
        division it is always at or above the irreducible floor. That claim is
        MEASURED here rather than asserted: every override the loop produced must
        be a buildable ceiling, and the guard must never have had to fire.
        """
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            builder = _RecordingBuilder(workspace_root=str(root))
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor([read(), read(), finish()], usage={"input_tokens": 20_000, "output_tokens": 1})),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                    context_builder=builder,
                )
                result = runner.run(make_spec(str(root)))
            finally:
                store.close()

        floor = measure_floor(make_spec(str(root)))
        self.assertEqual(result.metrics["context_pressure_reverts"], 0)
        tightened = [o for o in builder.overrides if o is not None]
        self.assertTrue(tightened, "no override was ever passed, so this measures nothing")
        for override in tightened:
            self.assertGreaterEqual(
                override,
                floor,
                "an override below the irreducible floor would make build() refuse",
            )


if __name__ == "__main__":
    unittest.main()
