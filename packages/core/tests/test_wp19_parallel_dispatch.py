"""WP19 (OPT20): the per-call parallel dispatcher, default-off.

The acceptance scenarios from the work package, against the dispatcher:

1. SUBMISSION-ORDER BACKFILL — results come back indexed by submission
   position regardless of completion order (slow first call, fast rest).
2. FIRST/MIDDLE/LAST FAILURE — a raising call becomes a typed FAILED outcome;
   its neighbours still EXECUTE and are still reported.
3. CANCEL BEFORE THE BATCH — nothing executes; every call is
   CANCELLED_BEFORE.
4. CANCEL DURING — calls not yet started become CANCELLED_DURING; in-flight
   calls complete and are collected (never abandoned).
5. WORKER CEILING — clamped to [1, 4] like the gate.
6. SINGLE-THREADED AUTHORITY/STORE — the dispatcher performs no store/event/
   budget IO by construction; the settlement layer stays serial ( asserted by
   a serial-consumer test that replays outcomes in submission order).
7. GATE COUPLING — a batch the gate refuses never reaches the dispatcher
   (tested through parallel_gate itself); the dispatcher ships inert
   (nothing in the product calls it — the runner seam remains the documented
   default-off integration gate).
"""

from __future__ import annotations

import threading
import time
import unittest

from veritas.parallel_dispatch import (
    TypedOutcomeStatus,
    dispatch_parallel,
    worker_limit,
)
from veritas.parallel_gate import MAX_WORKERS_CEILING, ParallelGateConfig, parallel_gate
from veritas.runner import ExecutionPlan


def plan(tool: str = "read_file", scope: list[str] | None = None) -> ExecutionPlan:
    return ExecutionPlan(
        invocation_id="inv-x", tool=tool, version="v0.1", args={}, cwd=".",
        resolved_resources=[], effect_class="read", timeout_s=60,
        environment_profile="default", policy_version="v0.1", baseline_ref="task_start",
        concurrent_safe=True, resource_scope=scope or [],
    )


class SubmissionOrderTests(unittest.TestCase):
    def test_backfill_is_in_submission_order_not_completion_order(self):
        gate = threading.Event()
        order: list[str] = []

        def slow():
            gate.wait(2)
            order.append("first")
            return "first-value"

        def fast():
            order.append("second")
            return "second-value"

        outcomes = dispatch_parallel([("p1", slow), ("p2", fast)], max_workers=2)
        gate.set()
        self.assertEqual([o.plan_id for o in outcomes], ["p1", "p2"])
        self.assertEqual(outcomes[0].value, "first-value")
        self.assertEqual(outcomes[1].value, "second-value")
        # the second call actually completed first
        self.assertEqual(order, ["second", "first"])

    def test_outcomes_are_typed_and_serializable(self):
        outcomes = dispatch_parallel([("p1", lambda: 7)], max_workers=1)
        self.assertEqual(outcomes[0].status, TypedOutcomeStatus.EXECUTED)
        self.assertEqual(outcomes[0].as_dict()["value"], 7)


class FailureIsolationTests(unittest.TestCase):
    def test_first_middle_and_last_failure_never_hides_neighbours(self):
        for failing_index in (0, 1, 2):
            calls = [
                (
                    f"p{i}",
                    (lambda i=i: (_ for _ in ()).throw(ValueError(f"boom {i}")))
                    if i == failing_index
                    else (lambda i=i: f"ok {i}"),
                )
                for i in range(3)
            ]
            outcomes = dispatch_parallel(calls, max_workers=3)
            self.assertEqual(len(outcomes), 3)
            failed = outcomes[failing_index]
            self.assertEqual(failed.status, TypedOutcomeStatus.FAILED, failing_index)
            self.assertEqual(failed.error_class, "ValueError")
            for i, outcome in enumerate(outcomes):
                if i != failing_index:
                    self.assertEqual(outcome.status, TypedOutcomeStatus.EXECUTED, (failing_index, i))
                    self.assertEqual(outcome.value, f"ok {i}")

    def test_outcomes_are_independent_objects(self):
        outcomes = dispatch_parallel(
            [("p1", lambda: {"capture": 1}), ("p2", lambda: {"capture": 2})], max_workers=2
        )
        # no shared last_capture pollution: each outcome holds its own value
        self.assertEqual(outcomes[0].value, {"capture": 1})
        self.assertEqual(outcomes[1].value, {"capture": 2})


class CancelTests(unittest.TestCase):
    def test_cancel_before_the_batch_executes_nothing(self):
        executed: list[str] = []

        def call(name):
            executed.append(name)
            return name

        outcomes = dispatch_parallel(
            [("p1", lambda: call("p1")), ("p2", lambda: call("p2"))],
            max_workers=2,
            cancel_check=lambda: True,
        )
        self.assertEqual(executed, [])
        self.assertEqual({o.status for o in outcomes}, {TypedOutcomeStatus.CANCELLED_BEFORE})

    def test_cancel_during_lets_in_flight_calls_finish_and_types_the_rest(self):
        started = threading.Event()
        proceed = threading.Event()
        latch = {"on": False}

        def in_flight():
            started.set()
            proceed.wait(2)
            return "in-flight-value"

        outcomes: list = []

        def cancelled_after_start() -> bool:
            # a one-way latch: once the in-flight call has started, the cancel
            # stays on for every later check (deterministic under any ordering)
            if started.is_set():
                latch["on"] = True
            return latch["on"]

        def runner():
            outcomes.extend(dispatch_parallel(
                [("p1", in_flight), ("p2", lambda: "never")],
                max_workers=1,  # serialized so p2 is still pending when p1 starts
                cancel_check=cancelled_after_start,
            ))

        thread = threading.Thread(target=runner)
        thread.start()
        deadline = time.monotonic() + 2
        while not started.is_set() and time.monotonic() < deadline:
            time.sleep(0.01)
        proceed.set()
        thread.join(3)
        self.assertFalse(thread.is_alive(), "dispatcher must collect, not abandon, in-flight calls")
        by_id = {o.plan_id: o for o in outcomes}
        self.assertEqual(by_id["p1"].status, TypedOutcomeStatus.EXECUTED)
        self.assertEqual(by_id["p1"].value, "in-flight-value")
        self.assertEqual(by_id["p2"].status, TypedOutcomeStatus.CANCELLED_DURING)


class WorkerCeilingTests(unittest.TestCase):
    def test_worker_limit_clamps(self):
        self.assertEqual(worker_limit(0), 1)
        self.assertEqual(worker_limit(2), 2)
        self.assertEqual(worker_limit(99), MAX_WORKERS_CEILING)


class SerialSettlementTests(unittest.TestCase):
    def test_settlement_layer_replays_outcomes_serially_in_submission_order(self):
        """The authority/store stays single-threaded: the parallel part is only
        the call segment; settlement replays serially over the outcomes."""
        store_writes: list[str] = []
        lock = threading.Lock()

        def settled_call(name):
            # the call itself does NOT touch the store
            return f"value-{name}"

        outcomes = dispatch_parallel(
            [(f"p{i}", (lambda n=i: settled_call(f"p{n}"))) for i in range(4)],
            max_workers=4,
        )
        # serial settlement: one thread, submission order
        for outcome in outcomes:
            with lock:
                store_writes.append(f"{outcome.plan_id}:{outcome.value}")
        self.assertEqual(
            store_writes,
            ["p0:value-p0", "p1:value-p1", "p2:value-p2", "p3:value-p3"],
        )


class GateCouplingTests(unittest.TestCase):
    def test_gate_refused_batches_never_reach_the_dispatcher(self):
        # a mutating tool in the batch: the gate refuses, so there is no
        # parallel dispatch at all
        plans = [plan(tool="apply_patch", scope=["a"]), plan(scope=["b"])]
        batch, rest = parallel_gate(plans, ParallelGateConfig(enabled=True))
        self.assertEqual((batch, rest), ([], plans))

    def test_eligible_batch_flows_through_gate_then_dispatcher(self):
        plans = [plan(scope=["src/a.txt"]), plan(scope=["docs/b.txt"])]
        batch, rest = parallel_gate(plans, ParallelGateConfig(enabled=True))
        self.assertEqual(len(batch), 2)
        outcomes = dispatch_parallel(
            [(p.invocation_id + str(i), (lambda i=i: f"ran {i}")) for i, p in enumerate(batch)],
            max_workers=2,
        )
        self.assertEqual([o.status for o in outcomes], [TypedOutcomeStatus.EXECUTED] * 2)

    def test_dispatcher_ships_inert_no_product_call_site(self):
        # the runner does not call dispatch_parallel yet: the C6-C9 interleaving
        # review is the documented integration gate, so the default stays off.
        import inspect

        from veritas import runner

        source = inspect.getsource(runner)
        self.assertNotIn("dispatch_parallel", source)


if __name__ == "__main__":
    unittest.main()
