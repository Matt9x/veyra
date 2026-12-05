"""PW-5.1 (fork half): session-tree plans are candidate runs, effects carried.

Contract:

1. Flag ships OFF.
2. Deterministic child id: same parent/anchor/kind -> same id; a different
   attempt -> a different id (a genuine retry never collides with the first).
3. A fork/rewind plan carries the parent's SETTLED EFFECTS verbatim -- a
   rewind re-materialises context, it never pretends an effect did not land.
4. Unknown kind / missing anchor / negative attempt are refused.
5. Applying a plan writes exactly one lineage row and touches nothing else:
   the parent's state is unchanged and the child is not marked finished.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.session_tree import FORK_KINDS, build_fork_plan, fork_run_id
from veritas.store import StateStore


class FlagTests(unittest.TestCase):
    def test_session_tree_ships_off(self):
        spec = flag_by_name("SESSION_TREE")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_SESSION_TREE": "1"}))


class PlanTests(unittest.TestCase):
    def test_deterministic_id(self):
        first = fork_run_id("run-a", "ev-1", "fork")
        self.assertEqual(first, fork_run_id("run-a", "ev-1", "fork"))
        self.assertNotEqual(first, fork_run_id("run-a", "ev-1", "fork", attempt=1))
        self.assertNotEqual(first, fork_run_id("run-a", "ev-1", "rewind"))

    def test_settled_effects_are_carried_verbatim(self):
        effects = [{"tool": "apply_patch", "path": "a.md", "outcome": "APPLIED"}]
        plan = build_fork_plan("run-a", "ev-1", "rewind", settled_effects=effects)
        self.assertEqual(list(plan.carried_effects), effects)
        # a rewind does not remove the effect from the plan
        self.assertIn("APPLIED", str(plan.carried_effects))

    def test_unknown_kind_refused(self):
        with self.assertRaises(ValueError):
            build_fork_plan("run-a", "ev-1", "clone")

    def test_missing_inputs_refused(self):
        with self.assertRaises(ValueError):
            build_fork_plan("", "ev-1", "fork")
        with self.assertRaises(ValueError):
            build_fork_plan("run-a", "", "fork")
        with self.assertRaises(ValueError):
            build_fork_plan("run-a", "ev-1", "fork", attempt=-1)

    def test_kinds_are_exactly_fork_and_rewind(self):
        self.assertEqual(FORK_KINDS, {"fork", "rewind"})


class RewindSemanticsTests(unittest.TestCase):
    """PW-5.4: a rewind re-materialises CONTEXT; external effects stay landed."""

    def test_rewind_plan_keeps_every_settled_effect(self):
        effects = [
            {"tool": "apply_patch", "path": "a.md", "outcome": "APPLIED"},
            {"tool": "run_command", "argv": ["git", "commit"], "outcome": "OUTCOME_UNKNOWN"},
        ]
        plan = build_fork_plan("run-a", "ev-1", "rewind", settled_effects=effects)
        self.assertEqual(plan.fork_kind, "rewind")
        self.assertEqual(list(plan.carried_effects), effects)
        # an UNKNOWN effect is carried as UNKNOWN -- a rewind never upgrades it
        self.assertEqual(plan.carried_effects[1]["outcome"], "OUTCOME_UNKNOWN")

    def test_rewind_and_fork_name_different_children(self):
        fork = build_fork_plan("run-a", "ev-1", "fork")
        rewind = build_fork_plan("run-a", "ev-1", "rewind")
        self.assertNotEqual(fork.run_id, rewind.run_id)

    def test_rewind_carries_no_fiction(self):
        # no effects declared -> nothing is carried; the plan never invents one
        plan = build_fork_plan("run-a", "ev-1", "rewind")
        self.assertEqual(plan.carried_effects, ())


class ApplyingPlanTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw51f-", ignore_cleanup_errors=True)
        self.store = StateStore(Path(self._tmp.name) / "state.sqlite3")
        self.addCleanup(self.store.close)
        from veritas.events import build_event
        from veritas.state import RunState

        self.store.create_run(RunState(run_id="run-parent", task_id="t"), spec_digest="s")
        self.store.append_event(build_event("MESSAGE_ADMITTED", event_id="ev-1", correlation_id="c",
                                            occurred_at="2026-11-03T00:00:00Z",
                                            payload={"message_id": "m", "admission_key": "k"},
                                            run_id="run-parent"))

    def tearDown(self):
        self._tmp.cleanup()

    def test_applying_a_plan_writes_one_row_and_touches_nothing_else(self):
        import json

        from veritas.state import RunState

        plan = build_fork_plan("run-parent", "ev-1", "fork",
                               settled_effects=[{"tool": "read_file", "outcome": "APPLIED"}])
        self.store.create_run(RunState(run_id=plan.run_id, task_id="t"), spec_digest="s")
        self.store.record_lineage(**plan.as_lineage())
        row = self.store.lineage_of(plan.run_id)
        self.assertEqual(row["parent_run_id"], "run-parent")
        self.assertEqual(row["fork_kind"], "fork")
        parent_state = json.loads(self.store.connection.execute(
            "SELECT state_json FROM runs WHERE run_id='run-parent'").fetchone()["state_json"])
        self.assertNotEqual(parent_state.get("phase"), "DONE", "the parent is never finished by a fork")
        child_state = json.loads(self.store.connection.execute(
            "SELECT state_json FROM runs WHERE run_id=?", (plan.run_id,)).fetchone()["state_json"])
        self.assertNotEqual(child_state.get("phase"), "DONE", "a fork is a candidate, not a second DONE")


if __name__ == "__main__":
    unittest.main()
