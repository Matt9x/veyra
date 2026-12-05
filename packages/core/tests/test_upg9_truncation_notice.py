"""UPG9.3: the truncation marker is a recovery protocol, not a full stop.

The contract under test: an oversized output keeps head/tail, states how much
was kept of how much IN TRUE BYTES, and tells the model how to reach the full
text -- an artifact id when a record exists, an explicit "full text
unavailable" when it does not (never a pointer nobody could read). The
machine facts ride in ``data["output_truncation"]``; an untruncated
observation grows no key at all.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.tools import ToolRuntime


def make_runtime(root, **overrides) -> ToolRuntime:
    defaults = dict(max_output_chars=200, max_read_lines=50, max_read_bytes=64)
    defaults.update(overrides)
    return ToolRuntime(Path(root), **defaults)


class LimitOutputContract(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.runtime = make_runtime(self._tmp.name)

    def test_untruncated_output_reports_true_totals_and_no_flag(self):
        text, truncated, kept, total = self.runtime._limit_output("short")
        self.assertFalse(truncated)
        self.assertEqual(text, "short")
        self.assertEqual(kept, len("short".encode("utf-8")))
        self.assertEqual(total, kept)

    def test_marker_states_kept_and_total_bytes_with_no_pointer(self):
        value = "x" * 1000
        text, truncated, kept, total = self.runtime._limit_output(value, 100)
        self.assertTrue(truncated)
        self.assertIn("...[truncated: showing head/tail;", text)
        self.assertIn(f"kept {kept} of {total} bytes", text)
        self.assertIn("full text unavailable", text)
        # head half + tail half of an ASCII payload: 50 + 50 bytes shown of 1000
        self.assertEqual(kept, 100)
        self.assertEqual(total, len(value.encode("utf-8")))
        self.assertNotIn("artifact", text)

    def test_artifact_pointer_names_the_readback(self):
        text, truncated, _, _ = self.runtime._limit_output("y" * 500, 50, artifact_id="art-123")
        self.assertTrue(truncated)
        self.assertIn("full output artifact art-123; request paginated readback (range)", text)
        self.assertNotIn("full text unavailable", text)

    def test_multibyte_content_reports_bytes_not_chars(self):
        value = "汉" * 300  # 3 UTF-8 bytes per char
        _, _, kept, total = self.runtime._limit_output(value, 60)
        self.assertEqual(total, 900)
        self.assertGreater(total, 60 * 3 - 3)  # byte budget cut, char budget named the limit
        self.assertLess(kept, total)

    def test_escape_is_idempotent(self):
        text, truncated, kept, total = self.runtime._limit_output("z" * 400, 40)
        self.assertTrue(truncated)
        again, again_truncated, _, _ = self.runtime._limit_output(text, 10_000)
        self.assertFalse(again_truncated)
        self.assertEqual(again, text)
        # idempotence: re-measuring a truncated text never stacks a second marker
        self.assertEqual(text.count("[truncated"), 1)


class ObservationTruncationFacts(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "big.txt").write_text("line\n" * 500, encoding="utf-8")

    def test_read_file_reports_line_unit_facts_when_byte_budget_clips(self):
        runtime = make_runtime(str(self.root), max_read_lines=500, max_read_bytes=64)
        # runtime line cap high enough that the BYTE budget, not the line cap,
        # does the clipping: 500 lines of 5 bytes each, 12 fit in 64 bytes.
        observation = runtime.call("read_file", {"path": "big.txt", "max_lines": 500})
        meta = observation.data.get("output_truncation")
        self.assertIsNotNone(meta, "a clipped read must carry its truncation facts")
        self.assertTrue(meta["truncated"])
        self.assertEqual(meta["kept_lines"], 12)  # 12 five-byte lines fit in 64 bytes
        self.assertEqual(meta["total_lines"], 500)
        self.assertIsNone(meta["artifact_id"])

    def test_untruncated_read_carries_no_truncation_key(self):
        (self.root / "small.txt").write_text("tiny\n", encoding="utf-8")
        runtime = make_runtime(str(self.root), max_read_bytes=65536)
        observation = runtime.call("read_file", {"path": "small.txt", "max_lines": 50})
        self.assertNotIn("output_truncation", observation.data)
        self.assertFalse(observation.truncated)

    def test_command_output_reports_byte_unit_facts(self):
        runtime = make_runtime(str(self.root), allow_commands=True, max_command_output_bytes=128)
        observation = runtime.call(
            "run_command",
            {"argv": ["python", "-c", "print('x' * 4000)"], "timeout_s": 30},
        )
        meta = observation.data.get("output_truncation")
        self.assertIsNotNone(meta)
        self.assertTrue(meta["truncated"])
        self.assertIn("truncated: showing head/tail", observation.data["stdout"])
        self.assertEqual(meta["total_bytes"], 4001)  # 4000 x's + newline
        self.assertIsNone(meta["artifact_id"])

    def test_untruncated_command_carries_no_truncation_key(self):
        runtime = make_runtime(str(self.root), allow_commands=True, max_command_output_bytes=65536)
        observation = runtime.call(
            "run_command",
            {"argv": ["python", "-c", "print('small')"], "timeout_s": 30},
        )
        self.assertNotIn("output_truncation", observation.data)

    def test_timed_out_command_stdout_is_a_string_not_a_pair(self):
        """Regression guard: the TIMEOUT branch once placed the raw
        ``(text, truncated)`` tuple into data["stdout"], which serialized as a
        JSON array. The unpacked string is the contract."""
        runtime = make_runtime(str(self.root), allow_commands=True, max_command_timeout_s=300)
        observation = runtime.call(
            "run_command",
            {"argv": ["python", "-c", "import time; time.sleep(2); print('late')"], "timeout_s": 1},
        )
        self.assertEqual(observation.error_class, "TIMEOUT")
        self.assertIsInstance(observation.data["stdout"], str)
        self.assertIsInstance(observation.data["stderr"], str)


if __name__ == "__main__":
    unittest.main()
