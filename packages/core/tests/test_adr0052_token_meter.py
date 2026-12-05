"""ADR-0052 / G6: token metering and early shrink (Option B).

Every assertion here is written to be *falsifiable*: the module docstring of
`veritas.token_meter` states three honesty rules, and each rule has at least one
test below that fails if the rule is removed. The negative controls actually run
during development are recorded in the G6 report, not asserted here.

What is an ASSERTION and what is a MEASUREMENT:

* `CHARS_PER_TOKEN = 4` is an assertion lifted from DSH. `test_heuristic_constant_is_
  labelled_an_assertion` pins the value so a future edit has to be deliberate; it does
  NOT claim the constant is accurate. There is no calibration test, because there is
  no calibration evidence.
* `max_chars_override` is a pure plumbing change: its tests measure the ladder's
  existing behaviour under a lower ceiling, and compare against the same layout at
  the declared ceiling. Both halves are needed -- a test that only asserted
  "generation does not move" would pass against an override that is ignored entirely.
"""

import unittest

from veritas.contracts import Criterion, TaskSpec
from veritas.context import ContextBuilder
from veritas.provider import UNKNOWN_USAGE, normalize_usage
from veritas.state import RunState
from veritas import token_meter as tm


def make_spec() -> TaskSpec:
    return TaskSpec(
        task_id="task-adr0052",
        repo_root=".",
        request="read the file",
        allowed_paths=["src"],
        must_not_modify=["tests"],
        success_conditions=[Criterion(criterion_id="C1", description="file read", evidence_method="read_file")],
    )


def make_state() -> RunState:
    return RunState(run_id="r", task_id="task-adr0052")


def measure_floor(spec: TaskSpec, state: RunState, observations: list) -> int:
    """Smallest `max_chars` at which the ladder still produces a context.

    Binary-searched rather than hardcoded, because the floor depends on the Z0 tool
    inventory and would rot as tools are added. Copied in shape from
    `tests/test_context_engine.py`, deliberately not imported from it: a test module
    importing another test module is what makes collection fragile in this repo.
    """
    low, high = 1, 32_768
    while low < high:
        mid = (low + high) // 2
        try:
            ContextBuilder(max_chars=mid).build(spec, state, observations)
            high = mid
        except ValueError:
            low = mid + 1
    return low


class EstimateCarriesItsBasisTests(unittest.TestCase):
    """Honesty rule 1 and the "no bare int interface" requirement."""

    def test_heuristic_constant_is_labelled_an_assertion(self):
        self.assertEqual(tm.CHARS_PER_TOKEN, 4)
        self.assertEqual(tm.BLOCK_OVERHEAD, 4)
        self.assertEqual(tm.MESSAGE_OVERHEAD, 4)

    def test_module_does_not_expose_a_bare_int_estimator(self):
        """A public estimator returning a plain int would let the label be dropped."""
        for name in ("estimate_text", "estimate_payload", "estimate_messages"):
            result = getattr(tm, name)(*(("abcd",) if name == "estimate_text" else ({"a": 1},)))
            self.assertIsInstance(result, tm.TokenEstimate, name)
            self.assertIsInstance(result.tokens, int)
            self.assertNotIsInstance(result, int)

    def test_estimate_text_never_reports_zero_for_non_empty_input(self):
        """0 for a non-empty payload is the same class of bug as an UNKNOWN anchor read as 0."""
        self.assertEqual(tm.estimate_text("a").tokens, 1)
        self.assertEqual(tm.estimate_text("abcd").tokens, 1)
        self.assertEqual(tm.estimate_text("abcde").tokens, 2)
        self.assertEqual(tm.estimate_text("").tokens, 0)

    def test_payload_estimate_charges_block_and_message_overhead(self):
        """Overhead is charged, not decorative: dropping it must move this number."""
        text = tm.estimate_text("abcd").tokens
        self.assertEqual(tm.estimate_payload("abcd", blocks=1).tokens, text + tm.BLOCK_OVERHEAD)
        self.assertEqual(
            tm.estimate_payload("abcd", blocks=1, framed_messages=1).tokens,
            text + tm.BLOCK_OVERHEAD + tm.MESSAGE_OVERHEAD,
        )

    def test_estimate_is_frozen_and_json_projectable(self):
        estimate = tm.estimate_text("abcd")
        with self.assertRaises(Exception):
            estimate.tokens = 99  # type: ignore[misc]
        self.assertEqual(
            estimate.as_dict(),
            {"tokens": 1, "basis": "estimated", "anchor_request_index": None},
        )


class AnchorAdoptionTests(unittest.TestCase):
    """Honesty rule 2: provider usage wins only when it is >= the local estimate."""

    def test_provider_usage_wins_when_it_is_at_least_the_estimate(self):
        local = tm.estimate_text("x" * 400)  # 100 tokens
        adopted = tm.anchor_from_usage(
            {"input_tokens": 500}, request_index=7, local_estimate=local,
        )
        self.assertEqual(adopted.basis, "provider_usage")
        self.assertEqual(adopted.tokens, 500)
        self.assertEqual(adopted.anchor_request_index, 7)
        self.assertTrue(adopted.is_provider_measured)

    def test_equality_is_enough(self):
        """DSH uses >=, not >: an equal reading is still a provider measurement."""
        local = tm.estimate_text("x" * 400)
        adopted = tm.anchor_from_usage({"input_tokens": local.tokens}, request_index=1, local_estimate=local)
        self.assertEqual(adopted.basis, "provider_usage")

    def test_provider_usage_below_the_estimate_is_rejected(self):
        """A smaller provider number is a different question, not a better answer."""
        local = tm.estimate_text("x" * 400)
        kept = tm.anchor_from_usage({"input_tokens": 1}, request_index=7, local_estimate=local)
        self.assertEqual(kept.basis, "estimated")
        self.assertEqual(kept.tokens, local.tokens)
        self.assertIsNone(kept.anchor_request_index)
        self.assertFalse(kept.is_provider_measured)

    def test_envelope_mismatch_makes_the_anchor_unusable(self):
        """DSH: optionalHeaderEquals(anchor.header, header) -- different header, no reuse."""
        local = tm.estimate_text("x" * 400)
        kept = tm.anchor_from_usage(
            {"input_tokens": 500},
            request_index=7,
            local_estimate=local,
            envelope={"model": "b"},
            anchor_envelope={"model": "a"},
        )
        self.assertEqual(kept.basis, "estimated")
        self.assertIsNone(kept.anchor_request_index)
        matching = tm.anchor_from_usage(
            {"input_tokens": 500},
            request_index=7,
            local_estimate=local,
            envelope={"model": "a"},
            anchor_envelope={"model": "a"},
        )
        self.assertEqual(matching.basis, "provider_usage")

    def test_unknown_request_index_makes_the_anchor_unusable(self):
        local = tm.estimate_text("x" * 400)
        kept = tm.anchor_from_usage({"input_tokens": 500}, request_index=None, local_estimate=local)
        self.assertEqual(kept.basis, "estimated")
        self.assertIsNone(kept.anchor_request_index)

    def test_provider_usage_estimate_cannot_be_constructed_without_an_anchor(self):
        with self.assertRaises(ValueError):
            tm.TokenEstimate(tokens=10, basis="provider_usage", anchor_request_index=None)


class NoDoubleCountingTests(unittest.TestCase):
    """Honesty rule 3: input_tokens is GROSS; adding cached on top is a ~40x error."""

    def test_full_cache_hit_does_not_double_count(self):
        """cached == input: pressure must equal input, never 2*input."""
        usage = normalize_usage({"prompt_tokens": 1_000, "prompt_cache_hit_tokens": 1_000})
        self.assertEqual(usage["input_tokens"], 1_000)
        pressure = tm.pressure_prompt_tokens(usage)
        self.assertEqual(pressure, 1_000)
        self.assertNotEqual(pressure, 2_000)

    def test_cached_field_is_never_added_even_when_larger(self):
        """Adversarial counterpart: a cached value bigger than input stays ignored."""
        usage = normalize_usage({"prompt_tokens": 100, "cache_read_input_tokens": 9_999})
        self.assertEqual(tm.pressure_prompt_tokens(usage), 100)

    def test_anchor_uses_the_gross_value_under_a_full_cache_hit(self):
        """End to end: the adopted anchor is the gross input, not input + cached."""
        usage = normalize_usage({"prompt_tokens": 5_000, "prompt_cache_hit_tokens": 5_000})
        local = tm.estimate_text("x" * 400)
        adopted = tm.anchor_from_usage(usage, request_index=3, local_estimate=local)
        self.assertEqual(adopted.tokens, 5_000)
        self.assertNotEqual(adopted.tokens, 10_000)


class UnknownUsageIsImmuneTests(unittest.TestCase):
    """Missing / UNKNOWN usage -> anchor UNAVAILABLE, never 0. Zero disables compaction."""

    def test_missing_usage_yields_no_anchor_and_no_zero(self):
        self.assertIsNone(tm.pressure_prompt_tokens(None))
        self.assertIsNone(tm.pressure_prompt_tokens({}))
        local = tm.estimate_text("x" * 400)
        kept = tm.anchor_from_usage(None, request_index=2, local_estimate=local)
        self.assertEqual(kept.basis, "estimated")
        self.assertIsNone(kept.anchor_request_index)
        # The decisive part: the fallback is the local estimate, NOT 0.
        self.assertEqual(kept.tokens, local.tokens)
        self.assertGreater(kept.tokens, 0)

    def test_unknown_sentinel_from_the_provider_module_is_not_zero(self):
        """Built through normalize_usage so the real sentinel is exercised."""
        usage = normalize_usage({"completion_tokens": 5})
        self.assertEqual(usage["input_tokens"], UNKNOWN_USAGE)
        self.assertIsNone(tm.pressure_prompt_tokens(usage))
        self.assertNotEqual(tm.pressure_prompt_tokens(usage), 0)

    def test_unusable_usage_never_lowers_the_estimate(self):
        """The regression this guards: a 0 here silently switches compaction off."""
        local = tm.estimate_text("y" * 4_000)
        self.assertGreater(local.tokens, 0)
        for bad in (None, {}, {"input_tokens": UNKNOWN_USAGE}):
            kept = tm.anchor_from_usage(bad, request_index=4, local_estimate=local)
            self.assertGreater(kept.tokens, 0, bad)
            self.assertEqual(kept.tokens, local.tokens, bad)
            self.assertIsNone(kept.anchor_request_index, bad)


class EffectiveMaxCharsTests(unittest.TestCase):
    """Option B: the token reading is a second READING of max_chars, never a second authority."""

    def test_no_pressure_returns_the_declared_ceiling(self):
        self.assertEqual(tm.effective_max_chars(30_000, None), 30_000)

    def test_pressure_can_only_tighten(self):
        self.assertEqual(tm.effective_max_chars(30_000, 1_000), 4_000)
        # A huge reading must not raise the ceiling above the declared budget.
        self.assertEqual(tm.effective_max_chars(30_000, 10_000_000), 30_000)

    def test_negative_pressure_is_rejected_rather_than_ignored(self):
        with self.assertRaises(ValueError):
            tm.effective_max_chars(30_000, -1)


class LadderLivenessTests(unittest.TestCase):
    """Delivery 2: an override may start the ladder earlier and must do nothing else.

    The two halves are a controlled pair. Half A alone would pass against an override
    that is silently ignored (the bug this is meant to catch); half B alone would pass
    against an override that compacts unconditionally. Both are required.
    """

    def setUp(self):
        self.spec = make_spec()
        self.state = make_state()
        # Long observations: the layout must actually exceed the ceiling, otherwise
        # "override changed something" is vacuous.
        self.observations = ["obs-" + ("z" * 900) for _ in range(8)]

    def test_liveness_baseline_does_not_compact_within_the_declared_ceiling(self):
        """Half A: roomy ceiling -> no compaction at all (metering is inert by default)."""
        builder = ContextBuilder(max_chars=1_000_000)
        builder.build(self.spec, self.state, self.observations)
        self.assertEqual(builder.compaction_generation, 0)

    def test_liveness_override_compacts_earlier_and_bumps_generation(self):
        """Half B: a tight ceiling derived from a token reading must compact."""
        builder = ContextBuilder(max_chars=1_000_000)
        # Derive the override the way a caller would: a token reading x chars/token.
        override = tm.effective_max_chars(1_000_000, 1_000)  # -> 4_000 chars
        self.assertLess(override, 1_000_000)
        builder.build(self.spec, self.state, self.observations, max_chars_override=override)
        self.assertGreater(builder.compaction_generation, 0)

    def test_override_reaches_the_same_verdict_as_an_equal_declared_ceiling(self):
        """The override is plumbing, not policy: it must match max_chars=<same value>."""
        observations = ["obs-" + ("z" * 900) for _ in range(8)]
        override = tm.effective_max_chars(1_000_000, 1_000)

        via_override = ContextBuilder(max_chars=1_000_000)
        text_override = via_override.build(
            self.spec, self.state, observations, max_chars_override=override,
        )

        via_declared = ContextBuilder(max_chars=override)
        text_declared = via_declared.build(self.spec, self.state, observations)

        self.assertEqual(text_override, text_declared)
        self.assertEqual(via_override.compaction_generation, via_declared.compaction_generation)

    def test_an_override_at_or_above_the_declared_ceiling_is_inert(self):
        """min() guards the ceiling: a larger override cannot buy more room."""
        baseline = ContextBuilder(max_chars=1_000_000)
        baseline.build(self.spec, self.state, self.observations)
        with_override = ContextBuilder(max_chars=1_000_000)
        with_override.build(self.spec, self.state, self.observations, max_chars_override=5_000_000)
        self.assertEqual(with_override.compaction_generation, baseline.compaction_generation)
        self.assertEqual(with_override.compaction_generation, 0)

    def test_non_positive_override_is_rejected(self):
        builder = ContextBuilder(max_chars=1_000_000)
        with self.assertRaises(ValueError):
            builder.build(self.spec, self.state, self.observations, max_chars_override=0)

    def test_reentry_is_not_latched_and_this_is_the_pre_existing_behaviour(self):
        """No latch is added on purpose (G6 step-boundary finding) -- but MEASURED.

        Two `build()` calls at the same override model the two `continue` paths in the
        runner loop, which re-enter `build()` after the request counter already
        advanced. Each such call compacts again: `shrink_notes` is a per-call local
        (context.py:145) and the ladder is re-evaluated from the ORIGINAL layout every
        time, so the first pass's compaction is not remembered as a water mark.

        This is recorded as an OBSERVED FACT, not as a desired design. It is
        pre-existing: the second half of this test reproduces the same 1 -> 2 step on
        a plain declared `max_chars` with no override anywhere, so the behaviour is
        neither introduced nor worsened by the override. Asserting the opposite here
        (that re-entry is idempotent) fails against unmodified HEAD.
        """
        override = tm.effective_max_chars(1_000_000, 1_000)
        builder = ContextBuilder(max_chars=1_000_000)
        builder.build(self.spec, self.state, self.observations, max_chars_override=override)
        after_first = builder.compaction_generation
        self.assertEqual(after_first, 1)
        builder.build(self.spec, self.state, self.observations, max_chars_override=override)
        self.assertEqual(builder.compaction_generation, after_first + 1)

        # Control: identical increment with the ceiling passed the ordinary way.
        declared = ContextBuilder(max_chars=override)
        declared.build(self.spec, self.state, self.observations)
        first_declared = declared.compaction_generation
        declared.build(self.spec, self.state, self.observations)
        self.assertEqual(declared.compaction_generation, first_declared + 1)
        self.assertEqual(builder.compaction_generation, declared.compaction_generation)

    def test_compaction_generation_is_a_call_counter_not_a_census(self):
        """Rule 4 in the token_meter docstring, pinned by behaviour rather than prose.

        Two calls under the SAME pressure yield the SAME emitted bytes but a counter
        of 2. Downstream code that treats the counter as "distinct compactions" --
        e.g. as an alarm or a cache-epoch trigger -- would over-count.
        """
        override = tm.effective_max_chars(1_000_000, 1_000)
        builder = ContextBuilder(max_chars=1_000_000)
        first = builder.build(self.spec, self.state, self.observations, max_chars_override=override)
        second = builder.build(self.spec, self.state, self.observations, max_chars_override=override)
        # Same bytes emitted ...
        self.assertEqual(first, second)
        # ... but two counted compaction events, not one.
        self.assertEqual(builder.compaction_generation, 2)


class ConstraintInvariantTests(unittest.TestCase):
    """Delivery 2: token pressure may start the ladder earlier; it may never shrink
    Z0/Z1 or swallow the terminal ValueError. Guaranteed by construction, checked here."""

    def _zone_bytes(self, context: str, zone: str) -> str:
        for line in context.splitlines():
            if line.startswith("\u27e6" + zone + ":"):
                return line
        raise AssertionError("zone " + zone + " not found")

    def test_z0_and_z1_bytes_are_identical_under_token_pressure(self):
        spec, state = make_spec(), make_state()
        observations = ["o-" + ("q" * 1_200) for _ in range(10)]
        roomy = ContextBuilder(max_chars=1_000_000)
        text_roomy = roomy.build(spec, state, observations)
        self.assertEqual(roomy.compaction_generation, 0)

        # Derived the way a caller would, from a token reading. Chosen from the
        # MEASURED success region (the floor here is ~1_807 chars), not guessed: an
        # override below the floor raises the terminal ValueError instead of shrinking,
        # which would make this test an accidental assertion about the floor.
        override = tm.effective_max_chars(1_000_000, 1_000)  # -> 4_000 chars
        squeezed = ContextBuilder(max_chars=1_000_000)
        squeezed.build(spec, state, observations, max_chars_override=override)
        self.assertEqual(squeezed.compaction_generation, 1)

        # Z0/Z1 are the cached prefix; Z2 is what pressure is allowed to touch.
        for zone in ("Z0", "Z1", "Z3", "Z4"):
            self.assertEqual(
                self._zone_bytes(squeezed.last_compiled.text, zone),
                self._zone_bytes(text_roomy, zone),
                zone,
            )
        # Non-vacuity: Z2 really did shrink, so the equalities above are not the
        # trivial result of the override having been ignored.
        self.assertLess(
            len(self._zone_bytes(squeezed.last_compiled.text, "Z2")),
            len(self._zone_bytes(text_roomy, "Z2")),
        )

    def test_impossible_override_still_raises_the_exact_valueerror(self):
        """The terminal refusal is untouched -- verbatim, via assertRaisesRegex."""
        spec, state = make_spec(), make_state()
        floor = measure_floor(spec, state, [])
        with self.assertRaisesRegex(
            ValueError, "^context budget is too small for TaskSpec constraints$",
        ):
            ContextBuilder(max_chars=1_000_000).build(
                spec, state, [], max_chars_override=max(1, floor - 1),
            )

    def test_override_cannot_rescue_the_refusal_into_a_silent_success(self):
        """The mirror case: the same too-small budget with no observations must refuse
        whether the ceiling arrives as max_chars or as an override."""
        spec, state = make_spec(), make_state()
        floor = measure_floor(spec, state, [])
        tiny = max(1, floor - 1)
        with self.assertRaisesRegex(ValueError, "context budget is too small"):
            ContextBuilder(max_chars=tiny).build(spec, state, [])
        with self.assertRaisesRegex(ValueError, "context budget is too small"):
            ContextBuilder(max_chars=1_000_000).build(spec, state, [], max_chars_override=tiny)

    def test_refusal_commits_nothing(self):
        """`last_compiled` must not describe bytes the provider never saw."""
        spec, state = make_spec(), make_state()
        floor = measure_floor(spec, state, [])
        builder = ContextBuilder(max_chars=1_000_000)
        with self.assertRaises(ValueError):
            builder.build(spec, state, [], max_chars_override=max(1, floor - 1))
        self.assertIsNone(builder.last_compiled)
        self.assertEqual(builder.compaction_generation, 0)

    def test_task_spec_constraints_are_still_present_after_token_triggered_shrink(self):
        """The ladder may drop observations; it may never drop the constraints."""
        spec, state = make_spec(), make_state()
        observations = ["o-" + ("q" * 1_200) for _ in range(10)]
        override = tm.effective_max_chars(1_000_000, 1_000)  # -> 4_000 chars
        builder = ContextBuilder(max_chars=1_000_000)
        text = builder.build(spec, state, observations, max_chars_override=override)
        self.assertEqual(builder.compaction_generation, 1)
        self.assertIn("read the file", text)
        self.assertIn("src", text)
        self.assertIn("tests", text)


if __name__ == "__main__":
    unittest.main()
