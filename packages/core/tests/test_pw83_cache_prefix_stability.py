"""PW-8.3: the cache-stability facts, asserted offline (before any marker).

The plan requires the prefix bytes to be proven stable BEFORE a provider
marker is ever applied -- a marker on an unstable prefix buys nothing and
hides the instability. These assertions are the Core half of that proof:

1. The cached prefix (Z0 + Z1) is byte-identical across two compiles with
   the same inputs (the same task, the same repo digest).
2. A Z2-only change (a new observation) does NOT move the prefix hash and
   does NOT bump the cache epoch: Z2 lives after the cacheable prefix.
3. A Z1 change (hot memories / repo digest) DOES move the prefix hash and
   bumps the epoch with a named reason -- a declared change, never a silent
   rewrite.
4. In-history updates (UPG10.1) ride Z2 and therefore leave the prefix
   untouched, which is exactly the mechanism that makes a prompt update
   cache-safe.
5. The telemetry exposes `prefix_chars` and the zone hashes the caller needs
   to record the baseline (model id + tool schema fingerprint belong to the
   Runtime's baseline_key, not here).
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.context_compiler import ContextCompiler
from veritas.contracts import Budget, Criterion, Observation, ObservationStatus, TaskSpec
from veritas.state import RunState


def _spec(root: Path) -> TaskSpec:
    return TaskSpec(
        task_id="t", repo_root=str(root), request="r",
        success_conditions=[Criterion(criterion_id="C", description="d",
                                      evidence_method="observation", evidence_paths=["a.md"])],
        budget=Budget(),
    )


def _observation(invocation_id: str, text: str) -> Observation:
    return Observation(invocation_id=invocation_id, tool="read_file",
                       status=ObservationStatus.SUCCEEDED, data={"stdout": text}, evidence_refs=[])


class PrefixStabilityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw83-")
        self.root = Path(self._tmp.name)
        self.spec = _spec(self.root)
        self.state = RunState(run_id="r", task_id="t")

    def tearDown(self):
        self._tmp.cleanup()

    def test_same_inputs_give_byte_identical_prefix(self):
        first = ContextCompiler()
        second = ContextCompiler()
        a = first.compile(self.spec, self.state, [], repo_digest={"digest": "abc"})
        b = second.compile(self.spec, self.state, [], repo_digest={"digest": "abc"})
        self.assertEqual(a.prefix_hash, b.prefix_hash)
        self.assertEqual(a.telemetry["prefix_chars"], b.telemetry["prefix_chars"])

    def test_z2_change_does_not_move_the_prefix(self):
        compiler = ContextCompiler()
        before = compiler.compile(self.spec, self.state, [])
        after = compiler.compile(self.spec, self.state, [_observation("inv-1", "new observation")])
        self.assertEqual(before.prefix_hash, after.prefix_hash,
                         "Z2 lives after the cacheable prefix")
        self.assertEqual(after.cache_epoch, before.cache_epoch,
                         "a Z2 change must not bump the cache epoch")

    def test_z1_change_moves_the_prefix_and_names_the_reason(self):
        compiler = ContextCompiler()
        before = compiler.compile(self.spec, self.state, [], repo_digest={"digest": "abc"})
        compiler.commit(before)
        after = compiler.compile(self.spec, self.state, [], repo_digest={"digest": "def"})
        self.assertNotEqual(before.prefix_hash, after.prefix_hash)
        self.assertGreater(after.cache_epoch, before.cache_epoch)
        self.assertTrue(any("Z1" in reason for reason in after.epoch_reasons),
                        f"the epoch must name the zone: {after.epoch_reasons}")

    def test_in_history_updates_leave_the_prefix_untouched(self):
        compiler = ContextCompiler()
        before = compiler.compile(self.spec, self.state, [])
        compiler.commit(before)
        compiler.queue_update("hot_memories", [{"note": "new"}], "operator update")
        after = compiler.compile(self.spec, self.state, [])
        self.assertEqual(before.prefix_hash, after.prefix_hash,
                         "in-history content rides Z2; the prefix must not move")
        self.assertIn("system_update", after.text)

    def test_telemetry_carries_the_baseline_facts(self):
        compiled = ContextCompiler().compile(self.spec, self.state, [], repo_digest={"digest": "abc"})
        self.assertIn("prefix_chars", compiled.telemetry)
        self.assertIn("Z0", compiled.telemetry["zones"])
        self.assertIn("Z1", compiled.telemetry["zones"])
        self.assertIn("hash", compiled.telemetry["zones"]["Z0"])


if __name__ == "__main__":
    unittest.main()
