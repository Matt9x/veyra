"""UPG10.1: in-history system updates keep the cached prefix stable.

The contract under test: a whitelisted field queued via ``queue_update``
stops rendering into the cached Z1 prefix and rides as a Z2 system_update
entry (with its content hash and reason) instead -- so a prompt-ish change
no longer buys a full prefix-cache invalidation. The explicit Z1-rewrite
path keeps its declared cache-epoch semantics untouched.
"""

from __future__ import annotations

import json
import unittest

from veritas.context_compiler import IN_HISTORY_FIELDS, ContextCompiler, _dumps, _hash
from veritas.contracts import Criterion, TaskSpec
from veritas.state import RunState


def make_spec(request: str = "read the file") -> TaskSpec:
    return TaskSpec(
        task_id="task-upg10",
        repo_root="/tmp",
        request=request,
        success_conditions=[Criterion(criterion_id="C1", description="done", evidence_method="read_file")],
    )


def zone_text(compiled, zone: str) -> dict:
    marker = f"⟦{zone}:"
    for line in compiled.text.split("\n"):
        if line.startswith(marker):
            return json.loads(line.split("⟧ ", 1)[1])
    raise AssertionError(f"zone {zone} not found in compiled text")


class InHistoryUpdateTests(unittest.TestCase):
    def test_whitelist_is_the_contract(self):
        self.assertEqual(
            IN_HISTORY_FIELDS, frozenset({"hot_memories", "skills_index", "instruction_snapshot"})
        )

    def test_non_whitelisted_field_is_refused(self):
        compiler = ContextCompiler()
        with self.assertRaises(ValueError):
            compiler.queue_update("tool_inventory", ["x"], "why")

    def test_queued_field_leaves_z1_and_rides_in_z2_with_hash_and_reason(self):
        compiler = ContextCompiler()
        state = RunState(run_id="run-upg", task_id="task-upg")
        baseline = compiler.compile(make_spec(), state, [], hot_memories=["before"])
        compiler.commit(baseline)

        compiler.queue_update("hot_memories", ["after"], "memory refreshed by the recall pass")
        transition = compiler.compile(make_spec(), state, [], hot_memories=["before"])

        # Z1 lost the field. The MIGRATION itself is a declared Z1 change: it
        # buys exactly ONE epoch bump; every later content update rides for free.
        z1_after = zone_text(transition, "Z1")
        self.assertNotIn("hot_memories", z1_after)
        self.assertEqual(transition.cache_epoch, baseline.cache_epoch + 1)
        self.assertIn("Z1 content changed", transition.epoch_reasons)

        # Z2 carries the update, newest last, with content hash and reason
        entries = zone_text(transition, "Z2")["entries"]
        update = [entry for entry in entries if entry.get("type") == "system_update"]
        self.assertEqual(len(update), 1)
        self.assertEqual(update[0]["field"], "hot_memories")
        self.assertEqual(update[0]["reason"], "memory refreshed by the recall pass")
        self.assertEqual(update[0]["content"], ["after"])
        self.assertEqual(update[0]["content_hash"], _hash(_dumps(["after"])))

        # telemetry names what was delivered in-history
        self.assertEqual(transition.telemetry["system_updates"], {"count": 1, "fields": ["hot_memories"]})

        # AFTER the migration, content updates are prefix-stable: no Z1 bytes,
        # no epoch bump -- the whole point of the in-history path.
        z1_transition = zone_text(transition, "Z1")
        compiler.commit(transition)
        compiler.queue_update("hot_memories", ["after-2"], "second refresh")
        stable = compiler.compile(make_spec(), state, [])
        self.assertEqual(zone_text(stable, "Z1"), z1_transition)
        self.assertEqual(stable.prefix_hash, transition.prefix_hash)
        self.assertEqual(stable.cache_epoch, transition.cache_epoch)
        stable_updates = [
            entry for entry in zone_text(stable, "Z2")["entries"] if entry.get("type") == "system_update"
        ]
        self.assertEqual(stable_updates[0]["content"], ["after-2"])

    def test_requeueing_a_field_replaces_its_content(self):
        compiler = ContextCompiler()
        state = RunState(run_id="run-upg", task_id="task-upg")
        compiler.queue_update("hot_memories", ["v1"], "first")
        first = compiler.compile(make_spec(), state, [])
        compiler.commit(first)
        compiler.queue_update("hot_memories", ["v2"], "second")
        second = compiler.compile(make_spec(), state, [])
        entries = zone_text(second, "Z2")["entries"]
        updates = [entry for entry in entries if entry.get("type") == "system_update"]
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0]["content"], ["v2"])
        self.assertEqual(updates[0]["content_hash"], _hash(_dumps(["v2"])))
        # the re-delivery did not touch the cached prefix
        self.assertEqual(second.prefix_hash, first.prefix_hash)
        self.assertEqual(second.cache_epoch, first.cache_epoch)

    def test_direct_z1_change_still_bumps_the_epoch(self):
        compiler = ContextCompiler()
        state = RunState(run_id="run-upg", task_id="task-upg")
        baseline = compiler.compile(make_spec(), state, [], hot_memories=["before"])
        compiler.commit(baseline)
        changed = compiler.compile(make_spec(), state, [], hot_memories=["changed directly"])
        self.assertEqual(changed.cache_epoch, baseline.cache_epoch + 1)
        self.assertIn("Z1 content changed", changed.epoch_reasons)
        self.assertEqual(
            [entry for entry in zone_text(changed, "Z2")["entries"] if entry.get("type") == "system_update"],
            [],
        )


if __name__ == "__main__":
    unittest.main()
