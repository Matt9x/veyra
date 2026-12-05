"""UPG3 - aliases resolve to ONE behaviour, not to two that agree today.

`search` and `list_files` are the manifest older spellings of `grep` and `list_tree`. That
happened because the manifest was written from the plan prose before it knew the production
catalogue ids, and it left two vocabularies for the same tools -- which is the drift section 5.1
names, pointing the other way.

The fix is NOT to delete the older names: an existing caller written against `search` must keep
working. The fix is to make both names resolve to the **same adapter instance**, so the two cannot
drift into subtly different searches. A second adapter with the same arguments would pass a
"both are declared" test and still be free to diverge; sharing the instance makes divergence
unrepresentable.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tools import ToolInvocation
from zonghe_runtime.runtime.workspace_tool_family import workspace_adapters, workspace_registry


class TestTheAliasPairsShareOneAdapter(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        self.adapters = workspace_adapters(self.root)

    def test_search_and_grep_are_the_same_object(self):
        self.assertIs(self.adapters["search"], self.adapters["grep"])

    def test_list_files_and_list_tree_are_the_same_object(self):
        self.assertIs(self.adapters["list_files"], self.adapters["list_tree"])

    def test_an_alias_is_not_merely_equal_it_is_identical(self):
        """Two equal adapters would pass an equality check and still be free to diverge."""
        self.assertIsNot(self.adapters["grep"], self.adapters["read_file"])


class TestAnAliasReturnsTheSameResult(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        (self.root / "a.py").write_text("def alpha(): pass\n", encoding="utf-8")
        (self.root / "b.txt").write_text("nothing here\n", encoding="utf-8")
        self.adapters = workspace_adapters(self.root)

    def _invoke(self, tool_id: str, **args) -> object:
        return self.adapters[tool_id].invoke(
            ToolInvocation(
                attempt_id="a1", tool_id=tool_id, args_digest="d", args=args
            )
        )

    def test_search_and_grep_return_identical_payloads(self):
        grep = self._invoke("grep", pattern="alpha")
        search = self._invoke("search", pattern="alpha")

        self.assertEqual(grep.payload, search.payload)
        self.assertEqual(grep.failed, search.failed)

    def test_list_files_and_list_tree_return_identical_payloads(self):
        tree = self._invoke("list_tree", path=".")
        files = self._invoke("list_files", path=".")

        self.assertEqual(tree.payload, files.payload)

    def test_an_alias_is_still_a_real_search(self):
        """The alias must produce hits, not an empty payload that would pass an equality check."""
        search = self._invoke("search", pattern="alpha")

        self.assertFalse(search.failed)
        self.assertIn("a.py", search.payload)


class TestTheAliasesAreRegisteredAndGraded(unittest.TestCase):
    def test_every_alias_is_in_the_registry_with_the_same_class(self):
        registry, adapters = workspace_registry(Path(mkdtemp()))

        for alias, canonical in (("search", "grep"), ("list_files", "list_tree")):
            with self.subTest(alias=alias):
                self.assertIn(alias, registry.declared_ids())
                self.assertEqual(
                    registry.get(alias).effect_class.value,
                    registry.get(canonical).effect_class.value,
                )

    def test_every_alias_has_an_adapter_and_a_declaration(self):
        registry, adapters = workspace_registry(Path(mkdtemp()))

        self.assertEqual(sorted(registry.declared_ids()), sorted(adapters))

    def test_the_manifest_still_declares_both_spellings(self):
        """Deleting the older name would break a caller written against it."""
        declared = set(build_catalog().tool_ids())

        for name in ("grep", "search", "list_tree", "list_files"):
            with self.subTest(name=name):
                self.assertIn(name, declared)


if __name__ == "__main__":
    unittest.main()
