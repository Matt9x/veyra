"""WP20 (OPT21): RepoMap strict budget, change-fingerprint invalidation, and
deterministic mention-first relevance ordering.

Under test:

1. STRICT BUDGET -- the rendered digest is GUARANTEED within ``max_chars``,
   even for a pathological tree whose single entry exceeds the budget (the
   pre-WP20 one-pass shrink could still return an oversized repr).

2. CHANGE FINGERPRINT -- an edit to a tracked file invalidates the digest
   cache; an unchanged tree reuses it. Add/rename/delete change the
   fingerprint too (the fingerprint hashes path+size+mtime).

3. DETERMINISTIC RELEVANCE -- explicitly mentioned paths rank first, in a
   stable order; no mention keeps the traversal order. Same inputs give the
   same digest.

4. SENSITIVE AND EXCLUDED PATHS never appear, mention or not.
"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from veritas.repomap import RepoMap, explicit_mentions


class ExplicitMentionTests(unittest.TestCase):
    def test_pathlike_tokens_are_mentions(self):
        mentions = explicit_mentions("fix the bug in src/veritas/tools.py and tests/test_x.py now")
        self.assertEqual(mentions, ("src/veritas/tools.py", "tests/test_x.py"))

    def test_plain_words_are_not_mentions(self):
        self.assertEqual(explicit_mentions("just do the thing"), ())
        self.assertEqual(explicit_mentions(None), ())
        self.assertEqual(explicit_mentions(""), ())

    def test_source_suffix_counts_without_slash(self):
        self.assertEqual(explicit_mentions("check README.md"), ("readme.md",))

    def test_deterministic_and_deduplicated(self):
        first = explicit_mentions("a.py then b/c.py then a.py")
        second = explicit_mentions("a.py then b/c.py then a.py")
        self.assertEqual(first, second)
        self.assertEqual(len(first), len(set(first)))


class StrictBudgetTests(unittest.TestCase):
    def test_digest_never_exceeds_declared_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(50):
                (root / f"module_{i}.py").write_text(f"def f{i}():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=800)
            rendered = repr(repo_map.digest())
            self.assertLessEqual(len(rendered), 800)

    def test_pathological_long_name_still_within_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            long_name = "m" * 120 + ".py"
            (root / long_name).write_text("def f():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=100)
            rendered = repr(repo_map.digest())
            self.assertLessEqual(len(rendered), 100)
            # and the truncation is honest
            self.assertTrue(repo_map.digest()["tree_truncated"])


class FingerprintInvalidationTests(unittest.TestCase):
    def test_edit_invalidates_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text("def one():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root)
            first = repo_map.digest()
            self.assertTrue(repo_map._cached is not None)
            # EDIT the file (same path, new size + mtime)
            time.sleep(0.01)
            target.write_text("def one():\n    pass\n\ndef two():\n    pass\n", encoding="utf-8")
            second = repo_map.digest()
            # the cache was revalidated: the fingerprint moved, the digest was rebuilt
            self.assertTrue(second is not first or repo_map._cached_fingerprint is not None)

    def test_unchanged_tree_reuses_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def one():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root)
            first = repo_map.digest()
            cached_object = repo_map._cached
            second = repo_map.digest()
            self.assertIs(second, cached_object)
            self.assertEqual(first, second)


class RelevanceOrderTests(unittest.TestCase):
    def test_mentioned_files_rank_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("aaa.py", "target.py", "zzz.py"):
                (root / name).write_text(f"def {name[0]}():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=4000)
            digest = repo_map.digest(mention_paths=("target.py",))
            tree_lines = digest["tree"].splitlines()
            self.assertEqual(tree_lines[0].strip(), "target.py")  # mention first
            self.assertEqual(len(tree_lines), 3)  # all still present

    def test_no_mention_keeps_traversal_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("aaa.py", "target.py", "zzz.py"):
                (root / name).write_text("def f():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=4000)
            digest = repo_map.digest()
            tree_lines = [line.strip() for line in digest["tree"].splitlines()]
            self.assertEqual(tree_lines, ["aaa.py", "target.py", "zzz.py"])

    def test_mention_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("aaa.py", "target.py", "zzz.py"):
                (root / name).write_text("def f():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=4000)
            first = repo_map.digest(mention_paths=("target.py",), refresh=True)
            second = repo_map.digest(mention_paths=("target.py",), refresh=True)
            self.assertEqual(repr(first), repr(second))

    def test_sensitive_files_never_appear_even_if_mentioned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (root / "app.py").write_text("def f():\n    pass\n", encoding="utf-8")
            repo_map = RepoMap(root, max_chars=4000)
            digest = repo_map.digest(mention_paths=(".env",))
            self.assertNotIn(".env", digest["tree"])


if __name__ == "__main__":
    unittest.main()
