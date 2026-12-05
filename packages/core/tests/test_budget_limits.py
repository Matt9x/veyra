import json
import sys
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import Budget
from veritas.tools import ToolRuntime, tool_limits


class BudgetInitialValuesTests(unittest.TestCase):
    def test_defaults_match_the_frozen_spec_values(self):
        budget = Budget()
        self.assertEqual(budget.max_tool_calls, 60)
        self.assertEqual(budget.max_model_requests, 80)
        self.assertEqual(budget.max_elapsed_s, 1800)
        self.assertEqual(budget.max_repair_cycles, 3)
        self.assertEqual(budget.max_consecutive_format_errors, 5)
        self.assertEqual(budget.max_same_failure_without_new_evidence, 2)

    def test_output_and_timeout_ceilings_match_the_frozen_spec_values(self):
        budget = Budget()
        self.assertEqual(budget.max_read_lines, 400)
        self.assertEqual(budget.max_read_bytes, 65_536)
        self.assertEqual(budget.max_search_matches, 200)
        self.assertEqual(budget.max_command_output_bytes, 262_144)
        self.assertEqual(budget.max_diff_output_bytes, 2_097_152)
        self.assertEqual(budget.max_command_timeout_s, 300)

    def test_config_default_json_stays_in_sync_with_the_contract(self):
        config = json.loads((Path(__file__).parents[1] / "config" / "default.json").read_text(encoding="utf-8"))
        budget = Budget().model_dump()
        self.assertEqual(config["limits"], budget)


class ToolCeilingTests(unittest.TestCase):
    def test_read_file_clamps_requested_lines_to_the_ceiling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "big.py").write_text("\n".join(f"line = {index}" for index in range(1000)), encoding="utf-8")
            runtime = ToolRuntime(root, max_read_lines=50)
            observation = runtime.call("read_file", {"path": "big.py", "max_lines": 900})
            self.assertEqual(observation.status, "SUCCEEDED")
            self.assertTrue(observation.truncated)
            self.assertLessEqual(observation.data["end_line"] - observation.data["start_line"] + 1, 50)

    def test_read_file_clamps_output_to_the_byte_ceiling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "wide.py").write_text("\n".join("x" * 200 for _ in range(500)), encoding="utf-8")
            runtime = ToolRuntime(root, max_read_bytes=1024)
            observation = runtime.call("read_file", {"path": "wide.py"})
            self.assertTrue(observation.truncated)
            self.assertLessEqual(len(observation.data["text"].encode("utf-8")), 2048)

    def test_search_clamps_matches_to_the_ceiling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("\n".join("hit" for _ in range(500)), encoding="utf-8")
            runtime = ToolRuntime(root, max_search_matches=25)
            observation = runtime.call("search", {"query": "hit", "max_matches": 400})
            self.assertEqual(len(observation.data["matches"]), 25)

    def test_command_timeout_is_clamped_to_the_ceiling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = ToolRuntime(root, allow_commands=True, max_command_timeout_s=1)
            observation = runtime.call(
                "run_command",
                {"argv": [sys.executable, "-c", "import time; time.sleep(5)"], "timeout_s": 300},
            )
            self.assertEqual(observation.error_class, "TIMEOUT")

    def test_tool_limits_projects_the_budget(self):
        limits = tool_limits(Budget())
        self.assertEqual(limits["max_command_timeout_s"], 300)
        self.assertEqual(limits["max_diff_output_bytes"], 2_097_152)
        self.assertEqual(limits["max_search_matches"], 200)


if __name__ == "__main__":
    unittest.main()
