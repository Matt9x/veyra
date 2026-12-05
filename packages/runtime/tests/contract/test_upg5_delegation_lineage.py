"""UPG5 -- delegation lineage: a child cannot forge the parent completion or widen its scope.

Plan 6.3 and 9 UPG5:

    "子代理复用同一个 Runtime loop，默认 READ-only、深度 1、最多 3 并发，预算扣父任务；
     结果作为非权威观察回传。"
    exit: "子代理不能伪造父任务完成或提升权限"

This module drives the REAL delegation types (runtime.delegation), so it tests the shipped
contract rather than a copy of it. Three rules matter and each is asserted against the code:

  1. **The scope can only deny.** effective_authorization intersects the scope with Core
     authorization, so no scope turns a denial into an allowance.
  2. **READ-only means effect semantics.** A delegated action must be a child-allowed effect;
     a READ permission is not a PURE_READ effect, and the two axes stay separate.
  3. **A result is material, never a verdict.** Verdict-shaped field names are refused at
     construction, so a child saying "DONE" cannot launder itself into a typed field.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.delegation import (
    CHILD_ALLOWED_EFFECT_CLASSES,
    DelegationIdentity,
    DelegationRefused,
    DelegationRole,
    DelegationScope,
    DelegationStatus,
    ONE_ACTIVE_CHILD,
    assert_no_verdict_fields,
    effective_authorization,
)
from zonghe_runtime.runtime.effect_class import EffectClass


def scope(**overrides):
    payload = dict(allowed_tool_ids=("read_file", "search"), allowed_paths=("src/*",), max_actions=5)
    payload.update(overrides)
    return DelegationScope(**payload)


class TestTheChildIsReadOnlyByConstruction(unittest.TestCase):
    def test_only_pure_read_effects_are_child_allowed(self):
        """Rule 2: READ-only is an EFFECT rule, not a tool-name rule."""
        self.assertEqual(set(CHILD_ALLOWED_EFFECT_CLASSES), {EffectClass.PURE_READ})

    def test_a_write_effect_is_refused(self):
        for effect in (EffectClass.RECONCILABLE_WRITE, EffectClass.NON_IDEMPOTENT_COMMAND, EffectClass.UNKNOWN):
            with self.subTest(effect=effect.value):
                permitted, _reason = scope().permits(tool_id="read_file", effect_class=effect, resource="src/a.py")
                self.assertFalse(permitted, f"{effect.value} must not be delegated")

    def test_the_child_role_is_read_only(self):
        self.assertEqual([role.value for role in DelegationRole], ["READ_ONLY_RESEARCH"])

    def test_one_active_child_is_the_policy(self):
        """The baseline holds a single active child per parent (6.3 caps concurrency at 3)."""
        self.assertIsNotNone(ONE_ACTIVE_CHILD)


class TestTheScopeCanOnlyDeny(unittest.TestCase):
    def test_a_tool_outside_the_scope_is_denied(self):
        permitted, reason = scope().permits(tool_id="apply_patch", effect_class=EffectClass.PURE_READ, resource="src/a.py")
        self.assertFalse(permitted)
        self.assertTrue(reason, "a refusal must say why")

    def test_a_path_outside_the_scope_is_denied(self):
        permitted, _reason = scope().permits(tool_id="read_file", effect_class=EffectClass.PURE_READ, resource="secret/a.py")
        self.assertFalse(permitted)

    def test_an_allowed_read_inside_the_scope_is_permitted(self):
        permitted, _reason = scope().permits(tool_id="read_file", effect_class=EffectClass.PURE_READ, resource="src/a.py")
        self.assertTrue(permitted)

    def test_the_scope_cannot_turn_a_core_denial_into_an_allowance(self):
        """The conjunction is the property: both sides must agree."""
        allowed, _reason = effective_authorization(
            scope=scope(), core_authorized=False,
            tool_id="read_file", effect_class=EffectClass.PURE_READ, resource="src/a.py",
        )
        self.assertFalse(allowed, "a scope must never widen what Core denied")

    def test_both_sides_must_allow(self):
        allowed, _reason = effective_authorization(
            scope=scope(), core_authorized=True,
            tool_id="read_file", effect_class=EffectClass.PURE_READ, resource="src/a.py",
        )
        self.assertTrue(allowed)
        denied_by_scope, _reason = effective_authorization(
            scope=scope(), core_authorized=True,
            tool_id="run_code", effect_class=EffectClass.PURE_READ, resource="src/a.py",
        )
        self.assertFalse(denied_by_scope, "Core allowing does not override the scope")

    def test_a_denial_names_its_reason(self):
        _allowed, reason = effective_authorization(
            scope=scope(), core_authorized=False,
            tool_id="read_file", effect_class=EffectClass.PURE_READ, resource="src/a.py",
        )
        self.assertTrue(reason)


class TestAResultCannotCarryAVerdict(unittest.TestCase):
    def test_verdict_shaped_field_names_are_refused(self):
        """Rule 3: a child saying DONE must not be able to type it into a field."""
        for name in ("done", "passed", "completed", "criterion_satisfied", "core_accepted", "verified"):
            with self.subTest(field=name):
                with self.assertRaises(DelegationRefused):
                    assert_no_verdict_fields({"material": "x", name: True})

    def test_a_material_only_payload_is_accepted(self):
        assert_no_verdict_fields({"material": "the module reads as follows", "observations": ["a"]})

    def test_the_lifecycle_vocabulary_avoids_completion_language(self):
        self.assertEqual(
            {status.value for status in DelegationStatus},
            {"PROPOSED", "STARTED", "RETURNED", "BLOCKED", "FAILED", "CANCELLED"},
        )
        # RETURNED states what happened (material came back) without claiming the task did.
        self.assertIn(DelegationStatus.RETURNED, DelegationStatus)
        for banned in ("DONE", "COMPLETED", "PASSED"):
            self.assertNotIn(banned, {status.name for status in DelegationStatus})


class TestTheIdentityRecordsItsLineage(unittest.TestCase):
    def test_an_identity_names_both_runs_and_the_authority_it_was_issued_under(self):
        identity = DelegationIdentity(
            delegation_id="d1", parent_run_id="parent", child_run_id="child",
            source_term_id="t1", issued_under_authority_epoch=3, task_authority_revision=2,
            scope_digest="sha256:x", parent_fork_seq=7,
        )
        self.assertEqual(identity.parent_run_id, "parent")
        self.assertEqual(identity.child_run_id, "child")
        self.assertEqual(identity.issued_under_authority_epoch, 3)
        self.assertEqual(identity.parent_fork_seq, 7, "lineage is anchored in the parent stream")

    def test_the_scope_digest_travels_with_the_identity(self):
        identity = DelegationIdentity(
            delegation_id="d1", parent_run_id="p", child_run_id="c", source_term_id="t",
            issued_under_authority_epoch=1, task_authority_revision=1,
            scope_digest="sha256:scope", parent_fork_seq=0,
        )
        self.assertEqual(identity.scope_digest, "sha256:scope")


if __name__ == "__main__":
    unittest.main()
