"""UPG1 — budget reservations, settlement and execution-owner leases (plan 6.1, 4.4, A10-A12).

Plan 6.1 states the budget contract and two named acceptance cases:

    "验收包含 '已知超限后停新派发' 和 '结算 ack 丢失后仍只扣一次' 两例"

Both are tests below, because a rule about double-charging that has never been asked to
refuse a second charge is a comment. The other clauses are the ones a plausible-looking
implementation gets wrong: refunding an unproven dispatch with zero, keeping a real
overrun out of the ledger, or letting a child mint a second total budget.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.authority import (
    ActionClass,
    BoundedResource,
    BudgetBounds,
    BudgetLedger,
    BudgetRefusal,
    BudgetReservation,
    ChildBudgetSlice,
    ExecutionOwnerRegistry,
    LeaseRefusal,
    MigrationState,
    UsageMeasurement,
    UsageSettlement,
)


def bounds(**overrides):
    base = {"requests": 10, "tool_calls": 20, "output_bytes": 1000, "tokens": 500, "wall_seconds": 60}
    base.update(overrides)
    return BudgetBounds(**base)


def reservation(key="key-1", *, name="res-1", revision=1, limit=None, parent=None):
    return BudgetReservation(
        reservation_id=name,
        idempotency_key=key,
        task_id="task-1",
        run_id="run-1",
        parent_reservation_id=parent,
        authority_revision=revision,
        action_class=ActionClass.TOOL_CALL,
        bounds=limit or bounds(),
        expires_at="2026-10-12T16:00:00Z",
    )


class TestAReservationMustBeBounded(unittest.TestCase):
    """Plan 6.1: no finite upper bound -> refused. Every bound is required."""

    def test_every_bound_is_required(self):
        for missing in ("requests", "tool_calls", "output_bytes", "tokens", "wall_seconds"):
            with self.subTest(missing=missing):
                payload = {"requests": 1, "tool_calls": 1, "output_bytes": 1, "tokens": 1, "wall_seconds": 1}
                del payload[missing]
                with self.assertRaises(Exception):
                    BudgetBounds(**payload)

    def test_a_negative_bound_is_refused(self):
        with self.assertRaises(Exception):
            bounds(requests=-1)


class TestIdempotentReservation(unittest.TestCase):
    """Plan 6.1: an identical replay reuses; different content under one key is refused."""

    def test_the_same_key_and_content_is_reused_not_double_recorded(self):
        ledger = BudgetLedger()
        first, err = ledger.reserve(reservation())
        self.assertIsNone(err)
        second, err = ledger.reserve(reservation(name="res-1-different-id"))
        self.assertIsNone(err)
        self.assertIs(second, first, "an identical replay must reuse the reservation, not add one")
        self.assertEqual(len(ledger.reservations()), 1)

    def test_the_same_key_with_different_content_is_refused(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation())
        _other, err = ledger.reserve(reservation(limit=bounds(requests=99)))
        self.assertEqual(err, BudgetRefusal.IDEMPOTENCY_CONFLICT)
        self.assertEqual(len(ledger.reservations()), 1)


class TestSettlementHappensAtMostOnce(unittest.TestCase):
    """The named acceptance case: a lost settlement ack must still charge once."""

    def test_a_lost_ack_replayed_identically_does_not_charge_twice(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation())
        settlement = UsageSettlement(
            reservation_id="res-1", dispatch_started=True,
            actual=UsageMeasurement(tokens=42),
            usage_source="provider-reported", outcome_certainty="known",
        )
        first, err = ledger.settle(settlement)
        self.assertIsNone(err)
        second, err = ledger.settle(settlement)
        self.assertIsNone(err, "an identical replay is a no-op, not a conflict")
        self.assertIs(second, first)

    def test_a_conflicting_settlement_for_the_same_reservation_is_refused(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation())
        ledger.settle(UsageSettlement(reservation_id="res-1", dispatch_started=True, actual=UsageMeasurement(tokens=1)))
        _conflict, err = ledger.settle(
            UsageSettlement(reservation_id="res-1", dispatch_started=True, actual=UsageMeasurement(tokens=2))
        )
        self.assertEqual(err, BudgetRefusal.SETTLEMENT_CONFLICT)

    def test_an_undispatched_reservation_may_be_released(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation())
        recorded, err = ledger.settle(UsageSettlement(reservation_id="res-1", dispatch_started=False, released=True))
        self.assertIsNone(err)
        self.assertTrue(recorded.released)

    def test_a_dispatched_unknown_outcome_is_not_released_and_not_zeroed(self):
        """Plan 6.1: a dispatched call whose result was lost keeps its reservation as UNKNOWN."""
        ledger = BudgetLedger()
        ledger.reserve(reservation())
        recorded, err = ledger.settle(
            UsageSettlement(
                reservation_id="res-1", dispatch_started=True, released=True,
                outcome_certainty="unknown", terminal_kind="STREAM_INTERRUPTED",
            )
        )
        self.assertIsNone(err)
        self.assertFalse(recorded.released, "a dispatched call whose result was lost must NOT be refunded")
        self.assertEqual(recorded.outcome_certainty, "unknown")
        self.assertIsNone(recorded.actual, "an unknown consumption is not a zero consumption")


class TestAKnownOverrunStopsNewDispatch(unittest.TestCase):
    """The named acceptance case: a known overrun stops new dispatch."""

    def test_an_actual_over_the_bound_is_kept_and_marks_the_ledger_overrun(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=100)))
        recorded, err = ledger.settle_actual("res-1", UsageMeasurement(tokens=500))
        self.assertIsNone(err)
        self.assertTrue(recorded.overrun, "the real usage must be kept and marked, not truncated")
        self.assertTrue(ledger.halted)

    def test_no_new_reservation_is_accepted_once_halted(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=1)))
        ledger.settle_actual("res-1", UsageMeasurement(tokens=999))
        _late, err = ledger.reserve(reservation(key="key-2", name="res-2"))
        self.assertEqual(err, BudgetRefusal.OVERRUN, "a known overrun must stop new dispatch")

    def test_an_overrun_is_not_downgraded_to_unknown(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=1)))
        recorded, _ = ledger.settle_actual("res-1", UsageMeasurement(tokens=2))
        self.assertEqual(recorded.outcome_certainty, "known")
        self.assertTrue(recorded.overrun)


class TestAChildSliceIsNotASecondBudget(unittest.TestCase):
    """Plan 6.1: a second total budget is forbidden; a slice comes out of the parent."""

    def test_a_slice_may_not_exceed_the_parent_bound(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=100)))
        oversized = ChildBudgetSlice(
            child_session_id="child-1", parent_reservation_id="res-1",
            bounds=bounds(tokens=500), capability_subset=["read_file"], depth=1,
        )
        _slice, err = ledger.allocate_child("res-1", oversized)
        self.assertEqual(err, BudgetRefusal.UNBOUNDED, "a child slice must come out of the parent")

    def test_a_slice_within_the_parent_bound_is_allocated(self):
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=100)))
        ok = ChildBudgetSlice(
            child_session_id="child-1", parent_reservation_id="res-1",
            bounds=bounds(tokens=50), capability_subset=["read_file"], depth=1,
        )
        allocated, err = ledger.allocate_child("res-1", ok)
        self.assertIsNone(err)
        self.assertEqual(allocated.bounds.tokens, 50)

    def test_delegation_beyond_the_baseline_depth_is_refused(self):
        """Plan 6.3 caps delegation depth at 1; a grandchild slice is not available."""
        ledger = BudgetLedger()
        ledger.reserve(reservation(limit=bounds(tokens=100)))
        deep = ChildBudgetSlice(
            child_session_id="grandchild", parent_reservation_id="res-1",
            bounds=bounds(tokens=10), capability_subset=["read_file"], depth=2,
        )
        _slice, err = ledger.allocate_child("res-1", deep)
        self.assertEqual(err, BudgetRefusal.OVERRUN)

    def test_allocating_against_an_unknown_parent_is_refused(self):
        ledger = BudgetLedger()
        child = ChildBudgetSlice(child_session_id="c", parent_reservation_id="nope", bounds=bounds(tokens=1))
        _slice, err = ledger.allocate_child("nope", child)
        self.assertEqual(err, BudgetRefusal.RESERVATION_UNKNOWN)


class TestStaleAuthorityCannotReserve(unittest.TestCase):
    def test_a_reservation_against_a_stale_authority_revision_is_refused(self):
        ledger = BudgetLedger()
        _res, err = ledger.reserve(reservation(revision=1), current_authority_revision=2)
        self.assertEqual(err, BudgetRefusal.AUTHORITY_STALE)


class TestExecutionOwnerLease(unittest.TestCase):
    """Plan 6.1: Core issues by CAS; an old epoch cannot keep writing or reopen a loop."""

    def test_a_second_holder_cannot_take_a_live_lease(self):
        registry = ExecutionOwnerRegistry()
        registry.acquire(workspace_id="ws", task_id="t", holder="window-1", engine_generation=1, expires_at="later")
        _lease, err = registry.acquire(
            workspace_id="ws", task_id="t", holder="window-2", engine_generation=1, expires_at="later"
        )
        self.assertEqual(err, LeaseRefusal.HELD_BY_ANOTHER_HOLDER)

    def test_a_stale_epoch_cannot_keep_writing(self):
        registry = ExecutionOwnerRegistry()
        first, _ = registry.acquire(workspace_id="ws", task_id="t", holder="h", engine_generation=1, expires_at="later")
        second, _ = registry.acquire(workspace_id="ws", task_id="t", holder="h", engine_generation=2, expires_at="later")
        self.assertGreater(second.epoch, first.epoch)
        ok, err = registry.verify(workspace_id="ws", task_id="t", holder="h", epoch=first.epoch)
        self.assertFalse(ok)
        self.assertEqual(err, LeaseRefusal.STALE_EPOCH, "an old epoch must not continue to write")

    def test_the_current_epoch_verifies(self):
        registry = ExecutionOwnerRegistry()
        lease, _ = registry.acquire(workspace_id="ws", task_id="t", holder="h", engine_generation=1, expires_at="later")
        ok, err = registry.verify(workspace_id="ws", task_id="t", holder="h", epoch=lease.epoch)
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_switching_to_native_requires_a_proven_drain(self):
        """UPG7: a state claim is not a drain."""
        registry = ExecutionOwnerRegistry()
        registry.acquire(
            workspace_id="ws", task_id="t", holder="h", engine_generation=1, expires_at="later",
            migration_state=MigrationState.LEGACY_ACCEPTING,
        )
        _lease, err = registry.begin_migration(
            workspace_id="ws", task_id="t", target=MigrationState.NATIVE_ACCEPTING
        )
        self.assertEqual(err, LeaseRefusal.NOT_DRAINED)

    def test_the_path_through_drained_then_native_is_allowed(self):
        registry = ExecutionOwnerRegistry()
        registry.acquire(
            workspace_id="ws", task_id="t", holder="h", engine_generation=1, expires_at="later",
            migration_state=MigrationState.LEGACY_ACCEPTING,
        )
        registry.begin_migration(workspace_id="ws", task_id="t", target=MigrationState.QUIESCING)
        registry.begin_migration(workspace_id="ws", task_id="t", target=MigrationState.DRAINED)
        lease, err = registry.begin_migration(workspace_id="ws", task_id="t", target=MigrationState.NATIVE_ACCEPTING)
        self.assertIsNone(err)
        self.assertEqual(lease.migration_state, MigrationState.NATIVE_ACCEPTING)

    def test_a_workspace_task_pair_is_one_canonical_key(self):
        registry = ExecutionOwnerRegistry()
        registry.acquire(workspace_id="ws", task_id="t", holder="h", engine_generation=1, expires_at="later")
        registry.acquire(workspace_id="ws", task_id="other", holder="h2", engine_generation=1, expires_at="later")
        self.assertIsNotNone(registry.lease_for(workspace_id="ws", task_id="t"))
        self.assertIsNotNone(registry.lease_for(workspace_id="ws", task_id="other"))


if __name__ == "__main__":
    unittest.main()
