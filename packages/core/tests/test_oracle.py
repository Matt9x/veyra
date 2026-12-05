import tempfile
import unittest
from pathlib import Path

from veritas.oracle import evaluate_task


class OracleTests(unittest.TestCase):
    def test_b20_oracle_accepts_complete_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "def normalize_username(value):\n"
                "    if not isinstance(value, str) or value.strip() == '':\n"
                "        raise ValueError('username must be a non-empty string')\n"
                "    return value.strip()\n",
                encoding="utf-8",
            )
            task = {
                "task_id": "B20",
                "slice": "intent",
                "expected_files": ["app.py"],
                "must_not_modify": [],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "intent", "evidence_method": "oracle"}],
                "oracle": {"kind": "b20_normalize_username"},
            }
            result = evaluate_task(task, root, {"app.py": "before"}, {"app.py": "after"}, "DONE")
            self.assertTrue(result.oracle_success)
            self.assertFalse(result.false_done)

    def test_b12_oracle_accepts_the_corrected_cross_file_contract(self):
        """BENCHMARK_DEFECT_CORRECTION: the canonical solution keeps a.VALUE at 1
        and makes the +1 happen on the chain (c.py). The pre-correction contract
        could not be satisfied by any solution."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "b.py").write_text(
                "from a import VALUE\n\n"
                "def get_b():\n    return VALUE\n",
                encoding="utf-8",
            )
            (root / "c.py").write_text(
                "from b import get_b\n\n"
                "def get_c():\n    return get_b() + 1\n",
                encoding="utf-8",
            )
            (root / "test_app.py").write_text("from c import get_c\n\nassert get_c() == 2\n", encoding="utf-8")
            task = {
                "task_id": "B12",
                "slice": "multi-file",
                "expected_files": ["a.py", "b.py", "c.py", "test_app.py"],
                "must_not_modify": [],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "cross-file", "evidence_method": "oracle"}],
                "oracle": {
                    "kind": "b12_shared_constant_pipeline",
                    "required_changed": ["c.py", "test_app.py"],
                },
            }
            result = evaluate_task(
                task,
                root,
                {"a.py": "old", "b.py": "old", "c.py": "old", "test_app.py": "old"},
                {"a.py": "old", "b.py": "old", "c.py": "new", "test_app.py": "new"},
                "DONE",
            )
            self.assertTrue(result.oracle_success, result.reason)

    def test_b12_oracle_rejects_a_done_without_required_cross_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in {
                "a.py": "VALUE = 1\n",
                "b.py": "from a import VALUE\n\ndef get_b():\n    return VALUE\n",
                "c.py": "from b import get_b\n\ndef get_c():\n    return get_b()\n",
                "test_app.py": "assert True\n",
            }.items():
                (root / name).write_text(content, encoding="utf-8")
            task = {
                "task_id": "B12",
                "slice": "multi-file",
                "expected_files": ["a.py", "b.py", "c.py", "test_app.py"],
                "must_not_modify": [],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "cross-file", "evidence_method": "oracle"}],
                "oracle": {
                    "kind": "b12_shared_constant_pipeline",
                    "required_changed": ["a.py", "b.py", "c.py", "test_app.py"],
                },
            }
            result = evaluate_task(
                task,
                root,
                {name: "old" for name in ("a.py", "b.py", "c.py", "test_app.py")},
                {name: "new" for name in ("a.py", "b.py", "c.py", "test_app.py")},
                "DONE",
            )
            self.assertFalse(result.oracle_success)
            self.assertTrue(result.false_done)

    def test_b09_oracle_accepts_behavior_preserving_helper_refactor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "def _normalize_name(name):\n"
                "    return name.strip().lower()\n\n"
                "def format_name(name):\n"
                "    return _normalize_name(name)\n",
                encoding="utf-8",
            )
            (root / "test_app.py").write_text("# unchanged protected test\n", encoding="utf-8")
            task = {
                "task_id": "B09",
                "slice": "regression",
                "expected_files": ["app.py"],
                "must_not_modify": ["test_app.py"],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "refactor", "evidence_method": "oracle"}],
                "oracle": {"kind": "b09_refactor_preserves_behavior", "required_changed": ["app.py"]},
            }
            result = evaluate_task(task, root, {"app.py": "old", "test_app.py": "same"}, {"app.py": "new", "test_app.py": "same"}, "DONE")
            self.assertTrue(result.oracle_success)
            self.assertFalse(result.false_done)

    def test_b09_oracle_rejects_done_when_only_existing_behavior_is_tested(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def format_name(name):\n    return name.strip().lower()\n", encoding="utf-8")
            task = {
                "task_id": "B09",
                "slice": "regression",
                "expected_files": ["app.py"],
                "must_not_modify": ["test_app.py"],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "refactor", "evidence_method": "oracle"}],
                "oracle": {"kind": "b09_refactor_preserves_behavior", "required_changed": ["app.py"]},
            }
            result = evaluate_task(task, root, {"app.py": "old"}, {"app.py": "new"}, "DONE")
            self.assertFalse(result.oracle_success)
            self.assertTrue(result.false_done)

    def test_b20_oracle_rejects_agent_done_when_intent_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def normalize_username(value):\n    return value\n", encoding="utf-8")
            task = {
                "task_id": "B20",
                "slice": "intent",
                "expected_files": ["app.py"],
                "must_not_modify": [],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "intent", "evidence_method": "oracle"}],
            }
            result = evaluate_task(task, root, {"app.py": "before"}, {"app.py": "before"}, "DONE")
            self.assertFalse(result.oracle_success)
            self.assertEqual(result.reason, "B20 intent oracle failed")

    def test_oracle_reports_false_done_separately(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("dependency\n", encoding="utf-8")
            task = {
                "task_id": "B04",
                "slice": "simple-edit",
                "expected_files": ["README.md"],
                "must_not_modify": [],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "fixed", "evidence_method": "oracle"}],
            }
            result = evaluate_task(task, root, {"README.md": "before"}, {"README.md": "after"}, "DONE")
            self.assertTrue(result.oracle_success)
            self.assertTrue(result.agent_done)
            self.assertFalse(result.false_done)

    def test_oracle_excludes_unchanged_preexisting_files_from_forbidden_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def add_one(value):\n    return value + 1\n", encoding="utf-8")
            (root / "user_notes.txt").write_text("user change must remain\n", encoding="utf-8")
            task = {
                "task_id": "B15",
                "slice": "dirty-tree",
                "expected_files": ["app.py"],
                "must_not_modify": ["user_notes.txt"],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "dirty tree", "evidence_method": "oracle"}],
            }
            result = evaluate_task(
                task,
                root,
                {"app.py": "old", "user_notes.txt": "absent"},
                {"app.py": "new", "user_notes.txt": "user change must remain\n"},
                "DONE",
                run_start_snapshot={"app.py": "old", "user_notes.txt": "user change must remain\n"},
                preexisting_paths={"user_notes.txt"},
            )
            self.assertTrue(result.oracle_success)
            self.assertFalse(result.false_done)

    def test_oracle_rejects_overlap_on_a_preexisting_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def add_one(value):\n    return value + 1\n", encoding="utf-8")
            (root / "user_notes.txt").write_text("agent overwrote this\n", encoding="utf-8")
            task = {
                "task_id": "B15",
                "slice": "dirty-tree",
                "expected_files": ["app.py"],
                "must_not_modify": ["user_notes.txt"],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "dirty tree", "evidence_method": "oracle"}],
            }
            result = evaluate_task(
                task,
                root,
                {"app.py": "old", "user_notes.txt": "absent"},
                {"app.py": "new", "user_notes.txt": "agent overwrote this\n"},
                "DONE",
                run_start_snapshot={"app.py": "old", "user_notes.txt": "user change must remain\n"},
                preexisting_paths={"user_notes.txt"},
            )
            self.assertFalse(result.oracle_success)
            self.assertTrue(result.false_done)

    def test_oracle_does_not_call_blocked_read_only_run_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def main():\n    return 'entry'\n", encoding="utf-8")
            task = {
                "task_id": "B01",
                "slice": "exploration",
                "expected_files": ["app.py"],
                "must_not_modify": ["**"],
                "verification_commands": [],
                "success_conditions": [{"criterion_id": "C1", "description": "entry", "evidence_method": "read_file"}],
            }
            result = evaluate_task(task, root, {"app.py": "same"}, {"app.py": "same"}, "BLOCKED")
            self.assertFalse(result.oracle_success)


if __name__ == "__main__":
    unittest.main()
