"""WP21 (OPT22): search is bounded, prefiltered, and cancellable.

Under test:

1. MATCH EQUIVALENCE -- on corpora where every file is under the byte cap
   and nothing is sensitive, the new bounded search returns the SAME matches
   (path, line, text, content_hash) as the pre-WP21 semantics: the change is
   about WORK, not RESULTS.

2. SENSITIVE PREFILTER -- sensitive files/directories are skipped BEFORE any
   read: their content never enters the scan stats.

3. EXCLUDED DIRECTORY PREFILTER -- dependency caches and VCS internals are
   never descended into.

4. SCAN BOUNDS -- the walker touches at most MAX_SEARCH_SCAN_FILES files; an
   oversized file is SKIPPED and counted, never partially hashed.

5. CANCELLATION -- a cancel check stops the scan between files, and the
   observation reports it.

6. MEASUREMENT -- the stats block reports scanned files/bytes so the
   10k/100k-corpus harness (scripts/wp21_search_benchmark.py) can compare
   old-vs-new work on a fixed corpus.
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from veritas.tools import SEARCH_EXCLUDED_DIRS, ToolRuntime


class EquivalenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "src").mkdir()
        (self.root / "docs").mkdir()
        self.files = {
            "src/sample.py": "alpha = 1\nbeta = 2\ngamma beta = 3\n",
            "src/other.py": "nothing here\n",
            "docs/readme.md": "beta appears here too\nand beta again\n",
        }
        for relative, content in self.files.items():
            (self.root / relative).write_text(content, encoding="utf-8")
        self.runtime = ToolRuntime(self.root)

    def test_matches_match_the_pre_wp21_semantics(self):
        result = self.runtime.call("search", {"query": "beta"})
        self.assertEqual(result.status.value, "SUCCEEDED")
        by_path = {match["path"]: match for match in result.data["matches"]}
        self.assertEqual(
            [(m["path"], m["line"]) for m in result.data["matches"]],
            [("docs/readme.md", 1), ("docs/readme.md", 2), ("src/sample.py", 2), ("src/sample.py", 3)],
        )
        expected_hash = hashlib.sha256((self.root / "src/sample.py").read_bytes()).hexdigest()
        self.assertEqual(by_path["src/sample.py"]["content_hash"], expected_hash)
        self.assertEqual(by_path["docs/readme.md"]["content_hash"],
                         hashlib.sha256((self.root / "docs/readme.md").read_bytes()).hexdigest())

    def test_order_is_deterministic_across_runs(self):
        first = self.runtime.call("search", {"query": "beta"}).data["matches"]
        second = self.runtime.call("search", {"query": "beta"}).data["matches"]
        self.assertEqual(first, second)


class PrefilterTests(unittest.TestCase):
    def test_sensitive_files_are_skipped_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("needle here\n", encoding="utf-8")
            (root / "credentials.txt").write_text("needle in secret\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            result = runtime.call("search", {"query": "needle"})
            paths = [match["path"] for match in result.data["matches"]]
            self.assertEqual(paths, ["app.py"])
            stats = result.data["search_stats"]
            self.assertEqual(stats["skipped_sensitive"], 1)
            self.assertEqual(stats["files_scanned"], 1)  # the sensitive file was never scanned

    def test_excluded_directories_are_never_descended(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("needle\n", encoding="utf-8")
            for excluded in ("__pycache__", ".git", "node_modules"):
                directory = root / excluded
                directory.mkdir()
                (directory / "x.py").write_text("needle\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            result = runtime.call("search", {"query": "needle"})
            paths = [match["path"] for match in result.data["matches"]]
            self.assertEqual(paths, ["app.py"])
            self.assertEqual(result.data["search_stats"]["skipped_sensitive"], 3)
            # the overlap between the walker's excluded set and the repo map's
            # excluded set is pinned (both engines must agree on what not to enter)
            from veritas.repomap import EXCLUDED_DIRS

            self.assertTrue(SEARCH_EXCLUDED_DIRS.issubset(EXCLUDED_DIRS | {"venv"}))

    def test_sensitive_directory_never_descended(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("needle\n", encoding="utf-8")
            secret_dir = root / "secret-keys"
            secret_dir.mkdir()
            (secret_dir / "deep.py").write_text("needle\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            result = runtime.call("search", {"query": "needle"})
            paths = [match["path"] for match in result.data["matches"]]
            self.assertEqual(paths, ["app.py"])


class BoundTests(unittest.TestCase):
    def test_scan_file_cap_truncates_the_walk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(30):
                (root / f"file_{i:02d}.py").write_text("needle\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            # clamp the instance ceiling below the corpus size
            runtime.MAX_SEARCH_SCAN_FILES = 10
            result = runtime.call("search", {"query": "needle", "max_matches": 100})
            self.assertLessEqual(len(result.data["matches"]), 10)
            stats = result.data["search_stats"]
            self.assertLessEqual(stats["files_scanned"], 10)
            self.assertEqual(stats["scan_truncated"], 1)

    def test_oversized_file_is_skipped_and_counted_never_partially_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "small.py").write_text("needle\n", encoding="utf-8")
            big = root / "big.py"
            big.write_text("needle\n" * 300_000, encoding="utf-8")  # > 1 MiB
            runtime = ToolRuntime(root)
            result = runtime.call("search", {"query": "needle"})
            paths = [match["path"] for match in result.data["matches"]]
            self.assertEqual(paths, ["small.py"])
            self.assertEqual(result.data["search_stats"]["skipped_oversized"], 1)

    def test_stats_report_scanned_files_and_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("needle\n", encoding="utf-8")
            (root / "b.py").write_text("nothing\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            result = runtime.call("search", {"query": "needle"})
            stats = result.data["search_stats"]
            self.assertEqual(stats["files_scanned"], 2)
            # true bytes on disk (Windows writes CRLF)
            self.assertEqual(stats["bytes_read"],
                             (root / "a.py").stat().st_size + (root / "b.py").stat().st_size)


class CancelTests(unittest.TestCase):
    def test_cancel_check_stops_the_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(20):
                (root / f"file_{i:02d}.py").write_text("needle\n", encoding="utf-8")
            calls = {"n": 0}

            def cancel() -> bool:
                calls["n"] += 1
                return calls["n"] > 2

            runtime = ToolRuntime(root, search_cancel_check=cancel)
            result = runtime.call("search", {"query": "needle", "max_matches": 100})
            self.assertEqual(result.data["search_stats"]["cancelled"], 1)
            self.assertLess(len(result.data["matches"]), 20)


if __name__ == "__main__":
    unittest.main()
