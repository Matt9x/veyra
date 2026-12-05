"""WP18 (OPT20): the Runtime half of the unified parallel resource semantics.

Under test:

1. THE MIRROR HOLDS -- the Runtime decision function answers the shared
   matrix with the Core-agreed outcomes (the cross-stack check at
   ``harness-research/.../verification/wp18-cross-stack-check.py`` runs both
   stacks in one process; this file pins the Runtime side).

2. SCOPE DERIVATION -- scopes come from the ACTUAL resolved arguments, never
   from a guessed model string; unknown/unnameable yields an EMPTY scope,
   which is conservative-serial.

3. NO DISPATCHER SHIPS -- this module unifies semantics only; parallelism
   itself stays WP19's default-off work.
"""

from __future__ import annotations

from zonghe_runtime.runtime.parallel_scope import (
    batch_parallel_safe,
    derive_resource_scope,
    normalize_scope_entry,
    scopes_conflict,
)


class TestMirrorDecision:
    DECISION_MATRIX = [
        (["read_file", "read_file"], [{"a.txt"}, {"b.txt"}], True),
        (["list_files", "list_files"], [{"SRC/"}, {"src/other/"}], False),
        (["list_files", "list_files"], [{"src\\"}, {"src/other"}], False),
        (["list_files", "list_files"], [{"src/./"}, {"src/x/../src/other/"}], False),
        (["read_file", "read_file"], [{"src/a.txt"}, {"src/"}], False),
        (["read_file", "read_file"], [{"src/a.txt"}, {"docs/b.txt"}], True),
        (["list_files", "list_files"], [{"src"}, {"src/"}], False),
    ]

    def test_matrix(self):
        import pytest

        for tool_ids, scopes, expected in self.DECISION_MATRIX:
            assert batch_parallel_safe([set(s) for s in scopes], tool_ids=list(tool_ids)) is expected

    def test_normalization_identity(self):
        assert normalize_scope_entry("SRC\\Other/./x/../y") == "src/other/y"
        assert normalize_scope_entry("src/") == "src"

    def test_conflict_pairs(self):
        assert scopes_conflict({"SRC/"}, {"src/other/"})
        assert not scopes_conflict({"src/a.txt"}, {"docs/b.txt"})

    def test_empty_scope_is_serial(self):
        assert not batch_parallel_safe([set(), {"a"}], tool_ids=["read_file", "read_file"])

    def test_unknown_tool_is_serial(self):
        assert not batch_parallel_safe([{"a"}, {"b"}], tool_ids=["run_command", "read_file"])

    def test_single_call_is_never_a_batch(self):
        assert not batch_parallel_safe([{"a"}], tool_ids=["read_file"])

    def test_no_dispatcher_ships(self):
        import zonghe_runtime.runtime.parallel_scope as module

        assert not any(name.startswith("dispatch") for name in dir(module))


class TestScopeDerivation:
    def test_read_file_derives_the_file(self):
        assert derive_resource_scope("read_file", {"path": "src/a.txt"}) == {"src/a.txt"}

    def test_directory_reads_derive_the_rooted_prefix(self):
        assert derive_resource_scope("list_files", {"path": "src"}) == {"src/"}
        assert derive_resource_scope("search", {"path": "."}) == {"."}

    def test_git_reads_derive_the_metadata_scope(self):
        assert derive_resource_scope("git_status", {}) == {".git"}
        assert derive_resource_scope("git_diff", None) == {".git"}

    def test_unknown_or_unnameable_is_empty(self):
        assert derive_resource_scope("run_command", {"argv": ["x"]}) == set()
        assert derive_resource_scope("read_file", {}) == set()
        assert derive_resource_scope("read_file", {"path": 5}) == set()
