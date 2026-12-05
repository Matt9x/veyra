"""UPG11.1 (ADR-0069): the read-only parallel gate and ordered execution.

The contract under test: a batch goes through ONLY when it is enabled, has at
least two calls, every call is a whitelisted pure read that declares itself
concurrent-safe, and every declared resource scope is pairwise disjoint.
Otherwise the whole batch stays serial. Concurrent execution collects results
in submission order -- the property that lets the UNCHANGED serial settlement
produce byte-identical outcomes.
"""

from __future__ import annotations

import threading
import time
import unittest

from veritas.parallel_gate import (
    MAX_WORKERS_CEILING,
    PARALLEL_READ_ONLY_TOOLS,
    ParallelGateConfig,
    gather_in_submission_order,
    parallel_gate,
    worker_limit,
)


def plan(tool="read_file", *, concurrent_safe=True, effect_class="read", scope=(), index=0):
    """A minimal duck-typed stand-in for ExecutionPlan."""
    from veritas.contracts import ExecutionPlan

    return ExecutionPlan(
        invocation_id=f"inv-{index}",
        tool=tool,
        effect_class=effect_class,
        concurrent_safe=concurrent_safe,
        resource_scope=list(scope),
    )


class ParallelGateTests(unittest.TestCase):
    ENABLED = ParallelGateConfig(enabled=True)

    def test_whitelist_is_the_v1_read_surface(self):
        self.assertEqual(
            PARALLEL_READ_ONLY_TOOLS,
            frozenset({"list_files", "read_file", "search", "list_tree", "git_status", "git_diff"}),
        )

    def test_disabled_or_single_call_is_never_a_batch(self):
        plans = [plan(scope=["a"]), plan(scope=["b"])]
        self.assertEqual(parallel_gate(plans), ([], plans))
        self.assertEqual(parallel_gate(plans[:1], self.ENABLED), ([], plans[:1]))

    def test_non_whitelisted_tool_forces_serial(self):
        plans = [plan("run_command"), plan("run_command")]
        self.assertEqual(parallel_gate(plans, self.ENABLED), ([], plans))

    def test_unsafe_or_non_read_call_forces_serial(self):
        unsafe = [plan(), plan(concurrent_safe=False)]
        self.assertEqual(parallel_gate(unsafe, self.ENABLED), ([], unsafe))
        command_class = [plan(effect_class="command"), plan(effect_class="command")]
        self.assertEqual(parallel_gate(command_class, self.ENABLED), ([], command_class))

    def test_declared_scope_overlap_forces_serial(self):
        overlapping = [plan(scope=["src/"]), plan(scope=["src/other"])]
        self.assertEqual(parallel_gate(overlapping, self.ENABLED), ([], overlapping))

    def test_disjoint_scopes_go_through(self):
        disjoint = [plan(scope=["src/"]), plan(scope=["docs/"])]
        batch, rest = parallel_gate(disjoint, self.ENABLED)
        self.assertEqual(batch, disjoint)
        self.assertEqual(rest, [])

    def test_empty_scope_is_conservative_serial(self):
        # WP18 unified semantics: a call that cannot NAME its resources cannot
        # prove disjointness, so an empty scope keeps the batch serial. The
        # pre-WP18 reading ("an absent claim is not a hidden overlap") admitted
        # exactly the calls whose resources nobody had derived.
        unscoped = [plan(), plan()]
        batch, rest = parallel_gate(unscoped, self.ENABLED)
        self.assertEqual(batch, [])
        self.assertEqual(rest, unscoped)

    def test_gate_is_pure(self):
        plans = [plan(scope=["a"]), plan(scope=["b"])]
        before = [p.model_dump() for p in plans]
        parallel_gate(plans, self.ENABLED)
        self.assertEqual([p.model_dump() for p in plans], before)


class WorkerLimitTests(unittest.TestCase):
    def test_clamped_to_ceiling(self):
        self.assertEqual(worker_limit(ParallelGateConfig(max_workers=64)), MAX_WORKERS_CEILING)
        self.assertEqual(worker_limit(ParallelGateConfig(max_workers=1)), 1)
        self.assertEqual(worker_limit(ParallelGateConfig(max_workers=0)), 1)


class OrderedExecutionTests(unittest.TestCase):
    def test_results_come_back_in_submission_order(self):
        barrier = threading.Barrier(3, timeout=5)

        def make(delay: float, value: int):
            def call():
                time.sleep(delay)
                barrier.wait()
                return value

            return call

        # the LAST submission finishes FIRST; order must still be submission order
        calls = [make(0.05, 0), make(0.03, 1), make(0.0, 2)]
        results = gather_in_submission_order(calls, max_workers=3)
        self.assertEqual(results, [0, 1, 2])

    def test_empty_submission_is_empty_result(self):
        self.assertEqual(gather_in_submission_order([], max_workers=2), [])

    def test_serial_path_produces_the_same_order(self):
        # the equivalence property A26 rests on: the serial settle order equals
        # the parallel collect order, so settlement never sees a difference
        calls = [lambda value=i: value for i in range(5)]
        parallel = gather_in_submission_order(calls, max_workers=4)
        serial = [call() for call in calls]
        self.assertEqual(parallel, serial)


if __name__ == "__main__":
    unittest.main()
