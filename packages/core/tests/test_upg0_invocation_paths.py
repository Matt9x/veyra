"""UPG0 — every invocation path enters the SAME four-phase lifecycle record.

Plan §9 UPG0 bullet 4: "SDK callbacks, verification plan, obligation requests, jobs and
ordinary tools all enter the invocation lifecycle". §5.1 states the ordering:

    descriptor/schema validation -> Core intent record and budget admission -> Core authorisation
    -> durable execution_started -> Runtime execution -> raw output/artifact
    -> Core effect settlement / evidence admission -> model backfill and presentation projection

The lifecycle is `ToolSettlement` (settlement.py): INTENT_RECORDED -> DENIED | EXECUTING ->
settled. Its transitions are guarded, so "the record was written" is checkable rather than
asserted.

This module tests the CONTRACT that makes those paths uniform, plus the two properties that
matter when they are not:

  * a settlement cannot settle what was never started, and cannot start what was never
    authorised -- so a path that skips a phase fails loudly instead of recording a
    plausible-looking success;
  * an UNKNOWN effect is never auto-replayed (plan §6.1 / A10), which is the property the
    UPG0 effect-classification fix exists to protect.

What this module deliberately does NOT claim: it is a contract test over the lifecycle and
its guards, not an end-to-end run of the actor loop. The end-to-end coverage of each path
lives in the runner tests that exercise it. Asserting otherwise here would be the
"static test standing in for real reachability" the plan warns about.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.crash_inject import CrashPoint
from veritas.settlement import (
    ACTION_MARK_UNKNOWN,
    ACTION_ASK_HUMAN,
    SETTLEMENT_APPLIED,
    SETTLEMENT_NOT_APPLIED,
    SETTLEMENT_OUTCOME_UNKNOWN,
    EffectClass,
    RecoveryPolicy,
    ReplayRefused,
    SettlementError,
    SettlementState,
    ToolSettlement,
    assert_replay_allowed,
    classify_effect,
    decide_after_crash,
    policy_for,
    settlement_outcome_for,
)
from veritas.contracts import Observation, ObservationStatus, SideEffectOutcome
from veritas.tools import ToolRuntime

#: The five paths §9 UPG0 bullet 4 names, with a representative tool for each. The tool
#: determines the effect class, so the table also pins that the paths do not share a
#: single default class.
INVOCATION_PATHS = (
    ("ordinary tool (read)", "read_file"),
    ("ordinary tool (write)", "apply_patch"),
    ("verification plan", "run_tests"),
    ("SDK callback from run_code", "read_file"),
    ("job", "job_start"),
)


def unsettled(effect_class):
    """A record that is mid-flight: authorised, executing, not yet settled (the C9 state)."""
    record = ToolSettlement(invocation_id="inv-c9", tool="t", effect_class=effect_class, args_digest="d")
    record.record_authorization("ALLOW")
    record.record_execution_started()
    return record


def settle(tool, *, decision="ALLOW", outcome=SETTLEMENT_APPLIED):
    """Drive one call through the four phases, the way the runner does."""
    effect = classify_effect(
        ToolRuntime.declared_effect_class(tool),
        command_idempotency=ToolRuntime.declared_idempotency(tool),
    )
    record = ToolSettlement(invocation_id="inv-1", tool=tool, effect_class=effect, args_digest="d")
    record.record_authorization(decision)
    # An ALLOW leaves the record at INTENT_RECORDED: authorisation is a decision, not a
    # start. Only a DENY moves it straight to a terminal state. The runner's next phase
    # is what starts execution, so this helper does the same.
    if record.state is SettlementState.INTENT_RECORDED:
        record.record_execution_started()
        record.record_settlement(outcome)
    return record


class TestEveryPathUsesTheSameLifecycle(unittest.TestCase):
    """All five paths must produce a settlement in a terminal state."""

    def test_every_named_path_completes_the_four_phases(self):
        for label, tool in INVOCATION_PATHS:
            with self.subTest(path=label, tool=tool):
                record = settle(tool)
                self.assertTrue(record.settled, "%s did not reach a terminal state" % label)
                self.assertTrue(record.executed)
                self.assertEqual(record.outcome, SETTLEMENT_APPLIED)

    def test_every_path_records_a_recovery_policy(self):
        """The policy is derived from the class, so every path has one -- including UNKNOWN."""
        for label, tool in INVOCATION_PATHS:
            with self.subTest(path=label, tool=tool):
                record = settle(tool)
                self.assertIsInstance(record.policy, RecoveryPolicy)

    def test_the_paths_do_not_all_share_one_default_effect_class(self):
        """If every path resolved to one class, the classification would not be per-tool."""
        classes = {
            classify_effect(ToolRuntime.declared_effect_class(tool), command_idempotency=ToolRuntime.declared_idempotency(tool))
            for _, tool in INVOCATION_PATHS
        }
        self.assertGreater(len(classes), 1, "the paths collapsed onto a single effect class: %r" % classes)


class TestTheLifecyclePhasesCannotBeSkipped(unittest.TestCase):
    """The ordering is enforced, so a path that skips a phase is refused rather than recorded."""

    def test_execution_cannot_start_before_an_authorisation_decision(self):
        record = ToolSettlement(invocation_id="i", tool="read_file", effect_class=EffectClass.PURE_READ)
        with self.assertRaises(SettlementError):
            record.record_execution_started()

    def test_settlement_cannot_happen_before_execution_started(self):
        record = ToolSettlement(invocation_id="i", tool="read_file", effect_class=EffectClass.PURE_READ)
        record.record_authorization("ALLOW")
        with self.assertRaises(SettlementError):
            record.record_settlement(SETTLEMENT_APPLIED)

    def test_a_denied_call_is_terminal_and_never_executes(self):
        record = settle("apply_patch", decision="DENY")
        self.assertTrue(record.settled)
        self.assertFalse(record.executed)
        self.assertEqual(record.outcome, SETTLEMENT_NOT_APPLIED)

    def test_an_unknown_settlement_outcome_is_refused(self):
        record = ToolSettlement(invocation_id="i", tool="read_file", effect_class=EffectClass.PURE_READ)
        record.record_authorization("ALLOW")
        record.record_execution_started()
        with self.assertRaises(SettlementError):
            record.record_settlement("PROBABLY_FINE")


class TestAnUnknownEffectIsNeverReplayed(unittest.TestCase):
    """§6.1 / A10: the property the effect-classification fix exists to protect."""

    def test_every_non_retry_safe_class_refuses_automatic_replay(self):
        """C9 is the boundary that matters: the effect landed, its outcome is unproven."""
        for effect in EffectClass:
            with self.subTest(effect=effect.value):
                record = unsettled(effect)
                decision = decide_after_crash(record, CrashPoint.C9)
                if policy_for(effect) is RecoveryPolicy.RETRY_SAFE:
                    self.assertTrue(decision.auto_replay_allowed, "a read may be repeated")
                    continue
                self.assertFalse(
                    decision.auto_replay_allowed,
                    "%s must not permit automatic replay" % effect.value,
                )
                with self.assertRaises(ReplayRefused, msg="%s must refuse the replay" % effect.value):
                    assert_replay_allowed(record, CrashPoint.C9)

    def test_an_unknown_effect_requires_a_human(self):
        effect = classify_effect(
            ToolRuntime.declared_effect_class("run_code"),
            command_idempotency=ToolRuntime.declared_idempotency("run_code"),
        )
        self.assertIs(effect, EffectClass.UNKNOWN)
        self.assertIs(policy_for(effect), RecoveryPolicy.REQUIRE_HUMAN)
        decision = decide_after_crash(unsettled(effect), CrashPoint.C9)
        self.assertTrue(decision.requires_human)
        self.assertEqual(decision.action, ACTION_ASK_HUMAN)

    def test_the_destructive_paths_are_not_retry_safe(self):
        for tool in ("delete_path", "move_path", "job_start", "job_kill"):
            with self.subTest(tool=tool):
                record = settle(tool)
                self.assertIsNot(
                    record.policy, RecoveryPolicy.RETRY_SAFE,
                    "%s must not be retry-safe; a replayed destructive effect is the defect" % tool,
                )


class TestTheRecordedOutcomeMatchesTheObservation(unittest.TestCase):
    """Settlement reads the observation, and an unproven effect stays UNKNOWN."""

    def test_a_successful_observation_settles_as_applied(self):
        observed = Observation(
            invocation_id="i", tool="apply_patch", status=ObservationStatus.SUCCEEDED,
            side_effect_outcome=SideEffectOutcome.APPLIED,
        )
        outcome, _reason = settlement_outcome_for(EffectClass.RECONCILABLE_WRITE, observed)
        self.assertEqual(outcome, SETTLEMENT_APPLIED)

    def test_an_unproven_effect_settles_as_unknown_not_as_failure(self):
        """UNKNOWN is a third answer: not applied, not refused, and not replayable."""
        observed = Observation(
            invocation_id="i", tool="apply_patch", status=ObservationStatus.OUTCOME_UNKNOWN,
            side_effect_outcome=SideEffectOutcome.UNKNOWN,
        )
        outcome, _reason = settlement_outcome_for(EffectClass.RECONCILABLE_WRITE, observed)
        self.assertEqual(outcome, SETTLEMENT_OUTCOME_UNKNOWN)


if __name__ == "__main__":
    unittest.main()
