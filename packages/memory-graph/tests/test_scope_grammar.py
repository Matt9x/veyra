"""Scope grammar table tests (frozen formal grammar, Final Closure item 7)."""

import unittest

from veritas_memory_graph.contracts import (
    ScopeSyntaxError,
    scope_ancestor_depth,
    scope_is_ancestor_or_self,
    scope_relation,
    scope_segments,
    validate_scope,
    ScopeRelation,
)

VALID = [
    "global",
    "project:alpha",
    "project:alpha.task:42",
    "task:solo-1",
    "project:alpha.sprint3",
    "a",
    "a" * 64,
]

INVALID = [
    "",                                   # empty
    "Global",                             # case (root)
    "project:Alpha",                      # case (identifier)
    "global.foo",                         # global not composable
    ".project:alpha",                     # leading dot
    "project:alpha.",                     # trailing dot
    "project:al..pha",                    # empty segment
    "project:",                           # empty identifier
    "project:al-",                        # trailing dash
    "-al",                                # leading dash
    "thing:3",                            # unknown type keyword
    "stage:3",                            # unknown type keyword
    "project:global",                     # 'global' as identifier
    "task:global",
    "a.b.c.d.e.f.g.h.i",                  # 9 segments
]

VISIBILITY = [
    # (claim_scope, query_scope, visible)
    ("global", "project:alpha", True),
    ("global", None, True),
    ("project:alpha", "project:alpha", True),
    ("project:alpha", "project:alpha.task:42", True),
    ("project:alpha", "project:beta", False),
    ("project:alpha.task:42", "project:alpha", False),  # child never visible upward
    ("project:alph", "project:alpha", False),  # prefix must be dot-segment
]


class ScopeGrammarTest(unittest.TestCase):
    def test_valid_scopes(self):
        for scope in VALID:
            with self.subTest(scope=scope):
                self.assertEqual(validate_scope(scope), scope)

    def test_invalid_scopes(self):
        for scope in INVALID:
            with self.subTest(scope=scope):
                with self.assertRaises(ScopeSyntaxError):
                    validate_scope(scope)

    def test_no_normalization(self):
        with self.assertRaises(ScopeSyntaxError):
            validate_scope("Project:Alpha")

    def test_visibility_table(self):
        for claim_scope, query_scope, visible in VISIBILITY:
            with self.subTest(claim=claim_scope, query=query_scope):
                self.assertEqual(
                    scope_is_ancestor_or_self(claim_scope, query_scope), visible
                )

    def test_segments(self):
        self.assertEqual(scope_segments("global"), ())
        self.assertEqual(
            scope_segments("project:alpha.task:42"), ("project:alpha", "task:42")
        )

    def test_scope_relation(self):
        self.assertEqual(scope_relation("project:a", "project:a"), ScopeRelation.SAME)
        self.assertEqual(
            scope_relation("project:a", "project:a.task:1"), ScopeRelation.ANCESTOR
        )
        self.assertEqual(
            scope_relation("project:a", "project:b"), ScopeRelation.DISJOINT
        )

    def test_ancestor_depth(self):
        self.assertEqual(scope_ancestor_depth("project:alpha", "project:alpha"), 0)
        self.assertEqual(
            scope_ancestor_depth("project:alpha", "project:alpha.task:42"), 1
        )
        self.assertEqual(
            scope_ancestor_depth("global", "project:alpha.task:42"), 2
        )
        self.assertEqual(scope_ancestor_depth("project:a", None), 0)


if __name__ == "__main__":
    unittest.main()
