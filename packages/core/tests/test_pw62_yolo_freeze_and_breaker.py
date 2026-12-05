"""PW-6.2: YOLO import freeze and the consecutive-denial breaker.

Two Hermes mechanisms, both scoped to the RUN, neither adding authority:

1. **YOLO import freeze.** A run started under the permissive posture
   (``approval_policy="never"`` -- the operator pre-declared that no asking
   happens) freezes the set of tools it may reach AT START. A tool that
   becomes available mid-run (registry grows, an extension enables, a
   profile is widened) is NOT reachable inside that run: the frozen set is
   the ceiling. The freeze can only SHRINK what the run may do, never
   expand it -- and it never survives into a new run (a new run refreezes
   from the current posture).
2. **Consecutive-denial breaker.** Three consecutive refusals with the same
   signature escalate to a human instead of letting the model burn the run
   on one blocked request. The breaker is driven by the DENIAL LEDGER (not
   the execution budget -- PW-3.4b keeps those separate), resets on any
   allowed call, and names its own class in the refusal.

Neither mechanism grants permission: the freeze only removes reachable
tools, and the breaker only stops a repetition.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.denial_breaker import (
    DENIAL_BREAKER_THRESHOLD,
    ConsecutiveDenialBreaker,
)
from veritas.yolo_freeze import YoloFrozenSet, freeze_for_run


class DenialBreakerTests(unittest.TestCase):
    def test_threshold_is_three(self):
        self.assertEqual(DENIAL_BREAKER_THRESHOLD, 3)

    def test_three_consecutive_identical_denials_trip(self):
        breaker = ConsecutiveDenialBreaker()
        self.assertFalse(breaker.record_denial("read_file|POLICY_DENIED"))
        self.assertFalse(breaker.record_denial("read_file|POLICY_DENIED"))
        self.assertTrue(breaker.record_denial("read_file|POLICY_DENIED"))
        self.assertTrue(breaker.tripped)

    def test_an_allowed_call_resets_the_streak(self):
        breaker = ConsecutiveDenialBreaker()
        breaker.record_denial("s")
        breaker.record_denial("s")
        breaker.record_allow()
        self.assertFalse(breaker.record_denial("s"), "the streak restarted at one")
        self.assertFalse(breaker.record_denial("s"))

    def test_a_different_signature_restarts_the_streak(self):
        breaker = ConsecutiveDenialBreaker()
        breaker.record_denial("a")
        breaker.record_denial("a")
        self.assertFalse(breaker.record_denial("b"), "a different denial is not the same repetition")
        self.assertEqual(breaker.streak, 1)

    def test_tripped_breaker_stays_tripped_until_explicitly_reset(self):
        breaker = ConsecutiveDenialBreaker()
        for _ in range(3):
            breaker.record_denial("s")
        breaker.record_allow()
        self.assertTrue(breaker.tripped, "a human reset, not a model call, clears a trip")


class YoloFreezeTests(unittest.TestCase):
    def _frozen(self, tools: set[str]) -> YoloFrozenSet:
        return freeze_for_run(tools=tools, approval_policy="never")

    def test_permissive_run_freezes_the_start_set(self):
        frozen = self._frozen({"read_file", "search"})
        self.assertTrue(frozen.active)
        self.assertTrue(frozen.allows("read_file"))
        self.assertFalse(frozen.allows("run_command"), "a tool absent at start stays unreachable")

    def test_a_tool_added_mid_run_is_refused(self):
        frozen = self._frozen({"read_file"})
        self.assertFalse(frozen.allows("search"), "the frozen set is the ceiling; it cannot grow")

    def test_asking_posture_is_not_frozen(self):
        frozen = freeze_for_run(tools={"read_file"}, approval_policy="ask")
        self.assertFalse(frozen.active, "the freeze belongs to the permissive posture only")

    def test_freeze_never_adds_a_tool(self):
        frozen = self._frozen({"read_file"})
        self.assertEqual(frozen.frozen_tools, frozenset({"read_file"}))
        self.assertFalse(frozen.allows("apply_patch"))

    def test_a_new_run_refreezes(self):
        first = self._frozen({"read_file"})
        second = freeze_for_run(tools={"read_file", "search"}, approval_policy="never")
        self.assertIsNot(first, second)
        self.assertTrue(second.allows("search"), "a new run takes the posture it starts under")


if __name__ == "__main__":
    unittest.main()
