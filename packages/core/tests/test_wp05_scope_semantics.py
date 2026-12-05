"""WP05 (OPT08/OPT09): the Core-side result-semantics adjudication.

The contract under test (this IS the Core semantics decision the work
package requires): a KNOWN_NEGATIVE is earned only by an authorized,
side-effect-free PURE READ with a closed case name; ``not_found`` is never a
success and never a permission widening; a refused scope leaks no existence.
"""

from __future__ import annotations

import unittest

from veritas.scope_feedback import (
    KNOWN_NEGATIVE_CASES,
    ResultSemantics,
    can_classify_known_negative,
    narrow_scope_hint,
)


class AdjudicationTests(unittest.TestCase):
    def test_authorized_pure_read_not_found_is_a_known_negative(self):
        verdict = can_classify_known_negative(
            case="not_found", effect_class="PURE_READ", authorized=True, side_effect_occurred=False)
        self.assertIs(verdict, ResultSemantics.KNOWN_NEGATIVE)

    def test_closed_case_vocabulary(self):
        self.assertEqual(KNOWN_NEGATIVE_CASES, frozenset({"not_found", "not_a_file"}))

    def test_unauthorized_read_is_refused_not_started_not_known(self):
        verdict = can_classify_known_negative(
            case="not_found", effect_class="PURE_READ", authorized=False, side_effect_occurred=False)
        self.assertIs(verdict, ResultSemantics.REFUSED_NOT_STARTED)

    def test_authorized_write_is_never_a_known_negative(self):
        verdict = can_classify_known_negative(
            case="not_found", effect_class="RECONCILABLE_WRITE", authorized=True, side_effect_occurred=True)
        self.assertIs(verdict, ResultSemantics.UNKNOWN)

    def test_unknown_case_stays_unknown(self):
        verdict = can_classify_known_negative(
            case="permission_denied_mid_read", effect_class="PURE_READ", authorized=True, side_effect_occurred=False)
        self.assertIs(verdict, ResultSemantics.UNKNOWN)

    def test_vocabulary_is_closed(self):
        self.assertEqual(
            {value.value for value in ResultSemantics},
            {"KNOWN_NEGATIVE", "REFUSED_NOT_STARTED", "PARTIAL_CAPTURE", "UNKNOWN"},
        )


class NarrowHintTests(unittest.TestCase):
    def test_hint_projects_only_the_authority(self):
        hint = narrow_scope_hint(allowed_paths=("hello.py",), must_not_modify=("secrets/",))
        self.assertEqual(hint["allowed_paths"], ["hello.py"])
        self.assertEqual(hint["must_not_modify"], ["secrets/"])
        self.assertIn("existence is not reported", hint["note"])

    def test_hint_is_deterministic_and_sorted(self):
        first = narrow_scope_hint(allowed_paths=("b.py", "a.py"), must_not_modify=())
        second = narrow_scope_hint(allowed_paths=("a.py", "b.py"), must_not_modify=())
        self.assertEqual(first, second)

    def test_hint_never_widens_scope(self):
        hint = narrow_scope_hint(allowed_paths=(), must_not_modify=())
        self.assertEqual(hint["allowed_paths"], [])


if __name__ == "__main__":
    unittest.main()
