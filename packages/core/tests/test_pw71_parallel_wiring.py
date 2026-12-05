"""PW-7.1: the read-only parallel gate wired into the runner (PARALLEL_READS, OFF).

Contract:

1. Flag ships OFF; the runner's default gate config is disabled, so every
   existing run is byte-identical (the gate returns "all serial").
2. With the flag ON and a multi-call turn whose every call is a whitelisted
   pure read with a disjoint declared scope, the gate returns the whole
   batch as parallel-eligible.
3. Any write, any non-whitelisted tool, any empty scope, any overlap, or a
   single call -> the whole batch stays serial (no partial parallelism).
4. The gate is a PURE function: no IO, no clock, and it never mutates the
   plans it is handed.
5. Execution order never changes settlement order: results are collected in
   submission order, so the serial settlement pipeline sees the same order
   it would have seen without the gate.
"""
from __future__ import annotations

import unittest
from dataclasses import dataclass, field

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.parallel_gate import (
    PARALLEL_READ_ONLY_TOOLS,
    ParallelGateConfig,
    gather_in_submission_order,
    parallel_gate,
)


@dataclass
class _Plan:
    tool: str
    effect_class: str = "read"
    concurrent_safe: bool = True
    resource_scope: list[str] = field(default_factory=list)


class FlagTests(unittest.TestCase):
    def test_parallel_reads_ships_off(self):
        spec = flag_by_name("PARALLEL_READS")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_PARALLEL_READS": "1"}))


class GateAdmissionTests(unittest.TestCase):
    def _gate(self, plans, *, enabled=True):
        return parallel_gate(plans, ParallelGateConfig(enabled=enabled))

    def test_disabled_gate_keeps_everything_serial(self):
        plans = [_Plan("read_file", resource_scope=["a.md"]),
                 _Plan("read_file", resource_scope=["b.md"])]
        batch, rest = self._gate(plans, enabled=False)
        self.assertEqual(batch, [])
        self.assertEqual(rest, plans)

    def test_disjoint_pure_reads_form_one_batch(self):
        plans = [_Plan("read_file", resource_scope=["a.md"]),
                 _Plan("search", resource_scope=["src/"])]
        batch, rest = self._gate(plans)
        self.assertEqual(batch, plans)
        self.assertEqual(rest, [])

    def test_a_write_keeps_the_whole_batch_serial(self):
        plans = [_Plan("read_file", resource_scope=["a.md"]),
                 _Plan("apply_patch", effect_class="write", resource_scope=["b.md"])]
        batch, rest = self._gate(plans)
        self.assertEqual(batch, [])
        self.assertEqual(rest, plans)

    def test_an_empty_scope_keeps_the_batch_serial(self):
        plans = [_Plan("read_file", resource_scope=[]),
                 _Plan("read_file", resource_scope=["b.md"])]
        batch, rest = self._gate(plans)
        self.assertEqual(batch, [])

    def test_overlapping_scopes_keep_the_batch_serial(self):
        plans = [_Plan("read_file", resource_scope=["src/"]),
                 _Plan("search", resource_scope=["src/app.py"])]
        batch, rest = self._gate(plans)
        self.assertEqual(batch, [], "a prefix overlap is a conflict")

    def test_windows_case_and_separator_aliases_conflict(self):
        plans = [_Plan("read_file", resource_scope=["SRC\\App.py"]),
                 _Plan("read_file", resource_scope=["src/app.py"])]
        batch, _ = self._gate(plans)
        self.assertEqual(batch, [], "case/separator aliases denote the same resource")

    def test_single_call_is_never_a_batch(self):
        batch, rest = self._gate([_Plan("read_file", resource_scope=["a.md"])])
        self.assertEqual(batch, [])
        self.assertEqual(len(rest), 1)

    def test_delegate_subagent_is_never_parallel(self):
        self.assertNotIn("delegate_subagent", PARALLEL_READ_ONLY_TOOLS)
        plans = [_Plan("read_file", resource_scope=["a.md"]),
                 _Plan("delegate_subagent", resource_scope=["b.md"])]
        batch, _ = self._gate(plans)
        self.assertEqual(batch, [])

    def test_the_gate_never_mutates_its_inputs(self):
        plans = [_Plan("read_file", resource_scope=["a.md"]),
                 _Plan("read_file", resource_scope=["b.md"])]
        snapshot = [(p.tool, p.effect_class, list(p.resource_scope)) for p in plans]
        self._gate(plans)
        self.assertEqual([(p.tool, p.effect_class, list(p.resource_scope)) for p in plans], snapshot)


class SubmissionOrderTests(unittest.TestCase):
    def test_results_come_back_in_submission_order(self):
        # the later call finishes first; the list must still be ordered
        calls = [lambda: (__import__("time").sleep(0.05), "first")[1],
                 lambda: "second"]
        results = gather_in_submission_order(calls, max_workers=2)
        self.assertEqual(results, ["first", "second"])

    def test_worker_ceiling(self):
        results = gather_in_submission_order([lambda i=i: i for i in range(8)], max_workers=99)
        self.assertEqual(results, list(range(8)))


if __name__ == "__main__":
    unittest.main()
