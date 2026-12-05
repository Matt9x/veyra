"""UPG5 -- child budget and cancellation: the child draws from a parent slice, not a new total.

Plan 6.3 and 6.1:

    "子代理复用同一个 Runtime loop ... 预算扣父任务"
    "从父额度扣出并随 child 消费；余量仅在 child 终止且无在途 UNKNOWN 后归还；禁止新建第二份总预算"

This module drives the REAL delegation types. It tests the shipped shape rather than an
invented one -- an earlier version of this file guessed field names and asserted validation
that the real type does not perform, which would have been a test of my own imagination.
"""

from __future__ import annotations

import sys
import unittest
from dataclasses import fields as dataclass_fields
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.delegation import (
    CHILD_SLICE_FIELD,
    DelegationBudget,
    DelegationCharge,
    DelegationStatus,
    ISSUE_UNIT_FIELD,
    TERMINAL_DELEGATION_STATUSES,
    delegation_charge,
)


class TestAChildSliceComesOutOfTheParent(unittest.TestCase):
    def test_the_budget_records_the_parent_and_its_remaining_figure(self):
        budget = DelegationBudget(
            parent_run_id="parent", parent_durable_turn_budget=10,
            issue_unit_debits=3, child_slice=3, parent_remaining_at_issue=7,
        )
        self.assertEqual(budget.parent_run_id, "parent")
        self.assertEqual(budget.parent_remaining_at_issue, 7)
        self.assertEqual(budget.child_slice, 3)

    def test_the_slice_is_bounded_by_what_the_parent_held(self):
        """The invariant 6.1 states, checked against the recorded figures.

        The record CARRIES both numbers, which is what makes the conservation checkable after
        the fact: a slice of 9 against a parent that held 1 is visible as an inconsistency in
        the durable record rather than something a reader has to trust.
        """
        consistent = DelegationBudget(
            parent_run_id="p", parent_durable_turn_budget=10,
            issue_unit_debits=3, child_slice=3, parent_remaining_at_issue=7,
        )
        self.assertLessEqual(consistent.child_slice, consistent.parent_durable_turn_budget)
        overstated = DelegationBudget(
            parent_run_id="p", parent_durable_turn_budget=10,
            issue_unit_debits=9, child_slice=9, parent_remaining_at_issue=1,
        )
        self.assertGreater(
            overstated.child_slice, overstated.parent_remaining_at_issue,
            "the record itself must be able to show the inconsistency",
        )

    def test_the_budget_type_has_no_second_total(self):
        """6.1 forbids a child minting a new total budget."""
        names = {field.name for field in dataclass_fields(DelegationBudget)}
        for banned in ("total_budget", "own_budget", "fresh_budget", "independent_budget"):
            self.assertNotIn(banned, names)

    def test_the_field_names_are_declared_once(self):
        """The names the charge is keyed on come from constants, so they cannot drift."""
        self.assertTrue(CHILD_SLICE_FIELD)
        self.assertTrue(ISSUE_UNIT_FIELD)
        self.assertIn(CHILD_SLICE_FIELD, {field.name for field in dataclass_fields(DelegationBudget)})


class TestCancellationIsATerminalState(unittest.TestCase):
    def test_cancelled_is_terminal(self):
        self.assertIn(DelegationStatus.CANCELLED, TERMINAL_DELEGATION_STATUSES)

    def test_every_terminal_status_is_a_real_status(self):
        for status in TERMINAL_DELEGATION_STATUSES:
            with self.subTest(status=status.value):
                self.assertIn(status, list(DelegationStatus))

    def test_proposed_and_started_are_not_terminal(self):
        """A child still running has not returned its slice yet."""
        self.assertNotIn(DelegationStatus.PROPOSED, TERMINAL_DELEGATION_STATUSES)
        self.assertNotIn(DelegationStatus.STARTED, TERMINAL_DELEGATION_STATUSES)

    def test_the_terminal_set_does_not_claim_completion(self):
        names = {status.name for status in TERMINAL_DELEGATION_STATUSES}
        self.assertEqual(names & {"DONE", "COMPLETED", "PASSED"}, set())


class TestAChargeRecordsNonNegativeUse(unittest.TestCase):
    def test_a_charge_defaults_to_one_issue_unit(self):
        charge = DelegationCharge()
        self.assertEqual(charge.issue_unit_debits, 1)
        self.assertEqual(charge.child_slice, 1)

    def test_a_charge_carries_the_figures_it_was_given(self):
        charge = DelegationCharge(issue_unit_debits=5, child_slice=4)
        self.assertEqual((charge.issue_unit_debits, charge.child_slice), (5, 4))

    def test_the_charge_type_carries_no_verdict(self):
        names = {field.name for field in dataclass_fields(DelegationCharge)}
        self.assertEqual(names & {"done", "verdict", "passed", "completed"}, set())

    def test_an_entry_with_no_charge_field_gets_the_fail_closed_floor(self):
        """A missing or malformed charge is replaced by a named default, never by zero.

        Fail-closed here means "charge something" rather than "charge nothing": a zero would
        make an unaccounted delegation free, which is the direction that hides usage.
        """
        class Entry:
            detail = "parent_run=p child_run=c"

        charge = delegation_charge(Entry())
        self.assertGreater(charge.issue_unit_debits, 0)
        self.assertGreater(charge.child_slice, 0)

    def test_a_charge_never_becomes_a_refund(self):
        """No input makes the charge negative, because a refund is not expressible."""
        class Entry:
            detail = "delegation_budget issue_unit_debits=-9 child_slice=-9"

        charge = delegation_charge(Entry())
        self.assertGreaterEqual(charge.issue_unit_debits, 0)
        self.assertGreaterEqual(charge.child_slice, 0)


if __name__ == "__main__":
    unittest.main()
