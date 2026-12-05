import unittest

import tempfile

from pathlib import Path

from veritas.workspace import classify_three_way, snapshot_files


class WorkspaceBaselineTests(unittest.TestCase):
    def test_three_way_separates_preexisting_veritas_and_overlap(self):
        base = {"shared.py": "base", "user.py": "base", "same.py": "base"}
        start = {"shared.py": "user", "user.py": "user", "same.py": "base"}
        end = {"shared.py": "veritas", "user.py": "user", "same.py": "agent"}
        result = classify_three_way(base, start, end)
        self.assertEqual(result.pre_existing, {"shared.py", "user.py"})
        self.assertEqual(result.overlap_conflicts, {"shared.py"})
        self.assertEqual(result.veritas_changes, {"same.py"})


if __name__ == "__main__":
    unittest.main()


class ToolCacheDirTests(unittest.TestCase):
    """Beta failure fix (R1-att4, 2026-09-11): pytest's .pytest_cache was
    classified as a Veritas change and the Security Gate refused the task.
    Tool-regenerated cache directories are neither user work nor task work."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    def test_tool_cache_dirs_are_not_in_snapshots(self):
        cache = self.root / ".pytest_cache" / "v" / "cache"
        cache.mkdir(parents=True)
        (cache / "lastfailed").write_text("{}\n", encoding="utf-8")
        (self.root / "src" / "__pycache__").mkdir()
        (self.root / "src" / "__pycache__" / "app.cpython-313.pyc").write_bytes(b"\x00")
        snapshot = snapshot_files(self.root)
        self.assertEqual(list(snapshot), ["src/app.py"])

    def test_task_relevant_files_stay_tracked(self):
        (self.root / "src" / "new.py").write_text("y = 2\n", encoding="utf-8")
        snapshot = snapshot_files(self.root)
        self.assertIn("src/new.py", snapshot)
