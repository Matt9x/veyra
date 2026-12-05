"""Draft schema 4: a user-authored content assertion becomes authority only after confirmation.

This is the Core half of the semantic-anchor closure. The Runtime half is
`tests/contract/test_foundation_semantic_anchor_draft.py` in project-0017.
The admitted TaskAuthority schema stays 3; only the draft *input* schema grows.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.authority import (
    AdmissionRefusal,
    DraftField,
    DraftOrigin,
    DraftState,
    HumanConfirmation,
    TASK_AUTHORITY_SCHEMA_VERSION,
    TASK_DRAFT_SCHEMA_VERSION,
    TaskDraft,
    admit_task,
    canonical_digest,
)

ASSERTION = {
    "assertion_id": "IA-1",
    "criterion_ids": ["C1"],
    "kind": "forbidden_text",
    "params": {"path": "src/a.py", "pattern": "old"},
    "description": "the old text is gone",
}
CRITERION = {
    "criterion_id": "C1",
    "description": "tests pass",
    "evidence_method": "run_tests",
    "evidence_paths": ["src/a.py"],
}


def field(value, origin=DraftOrigin.USER, source="user wrote this"):
    return DraftField(value=value, origin=origin, source_text=source)


def draft(*, schema_version=TASK_DRAFT_SCHEMA_VERSION, assertions=None,
          conditions=None, allowed=("src",)):
    return TaskDraft(
        draft_id="draft-1",
        schema_version=schema_version,
        user_intent="repair src/a.py",
        request=field("repair src/a.py"),
        success_conditions=conditions if conditions is not None else [field(CRITERION)],
        allowed_paths=[field(path) for path in allowed],
        intent_assertions=assertions if assertions is not None else [],
    )


def confirmation(target, digest=None, *, human=True):
    return HumanConfirmation(
        confirmation_id="conf-1",
        draft_digest=digest if digest is not None else target.digest(),
        confirmed_by="owner",
        confirmed_by_user=human,
    )


class TestAssertionAdmission(unittest.TestCase):
    def test_a_user_assertion_with_confirmation_is_preserved_in_the_spec(self):
        target = draft(assertions=[field(ASSERTION)])
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.schema_version, TASK_AUTHORITY_SCHEMA_VERSION)
        self.assertEqual(
            [item.model_dump(mode="json") for item in outcome.authority.spec.intent_assertions],
            [ASSERTION],
        )

    def test_an_assertion_without_confirmation_stays_a_candidate(self):
        outcome = admit_task(draft(assertions=[field(ASSERTION)]), task_id="t")
        self.assertEqual(outcome.state, DraftState.PENDING_CONFIRMATION)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_MISSING)
        self.assertIsNone(outcome.authority)

    def test_a_model_origin_assertion_also_needs_confirmation(self):
        target = draft(assertions=[field(ASSERTION, DraftOrigin.MODEL)])
        pending = admit_task(target, task_id="t")
        self.assertEqual(pending.state, DraftState.PENDING_CONFIRMATION)
        admitted = admit_task(target, confirmation(target), task_id="t")
        self.assertTrue(admitted.admitted)

    def test_schema_3_cannot_carry_an_assertion(self):
        outcome = admit_task(draft(schema_version=3, assertions=[field(ASSERTION)]), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.UNKNOWN_SCHEMA)

    def test_a_plain_schema_3_draft_keeps_its_old_confirmation_digest(self):
        target = draft(schema_version=3)
        payload = target.model_dump(mode="json")
        payload.pop("intent_assertions")
        # Schema 5 added must_not_modify; a schema-3 draft never carried either field.
        payload.pop("must_not_modify")
        old_style = canonical_digest(payload)
        outcome = admit_task(target, confirmation(target, old_style), task_id="t")
        self.assertTrue(outcome.admitted, "the empty new field must not change a schema-3 digest")

    def test_schema_4_without_assertions_is_admitted(self):
        outcome = admit_task(draft(), task_id="t")
        self.assertTrue(outcome.admitted)
        self.assertEqual(outcome.authority.spec.intent_assertions, [])

    def test_a_stale_confirmation_is_refused(self):
        outcome = admit_task(draft(assertions=[field(ASSERTION)]),
                             confirmation(draft(), "sha256:" + "0" * 64), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)

    def test_a_non_human_confirmation_is_refused(self):
        target = draft(assertions=[field(ASSERTION)])
        outcome = admit_task(target, confirmation(target, human=False), task_id="t")
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_NOT_HUMAN)


class TestAssertionValidation(unittest.TestCase):
    def refused(self, assertions, *, allowed=("src",), conditions=None):
        target = draft(assertions=assertions, allowed=allowed, conditions=conditions)
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.ASSERTION_INVALID)
        return outcome.reason

    def test_unknown_criterion_is_refused(self):
        self.assertIn("unknown criterion", self.refused(
            [field({**ASSERTION, "criterion_ids": ["MISSING"]})]))

    def test_human_review_cannot_be_an_anchor(self):
        conditions = [field({**CRITERION, "evidence_method": "human_review"})]
        self.assertIn("human-review", self.refused([field(ASSERTION)], conditions=conditions))

    def test_path_outside_allowed_scope_is_refused(self):
        self.refused([field({**ASSERTION, "params": {"path": "other/a.py", "pattern": "old"}})])

    def test_path_not_in_criterion_evidence_is_refused(self):
        self.refused([field({**ASSERTION, "params": {"path": "src/b.py", "pattern": "old"}})])

    def test_rooted_and_drive_paths_are_refused(self):
        self.refused([field({**ASSERTION, "params": {"path": "/outside.txt", "pattern": "old"}})],
                     allowed=(".",))
        self.refused([field({**ASSERTION, "params": {"path": "C:/outside.txt", "pattern": "old"}})],
                     allowed=(".",))

    def test_duplicate_assertion_id_is_refused(self):
        self.assertIn("duplicate assertion_id", self.refused([field(ASSERTION), field(ASSERTION)]))

    def test_unknown_assertion_field_is_refused(self):
        self.refused([field({**ASSERTION, "extra": True})])

    def test_assertion_without_source_text_is_refused(self):
        outcome = self.refused([field(ASSERTION, source="")])
        self.assertIn("source text", outcome)


class TestDurableV4Admission(unittest.TestCase):
    """The real Core SQLite store: v4 authority persists, v3 still reads, nothing else moves."""

    def setUp(self):
        from veritas.durable_authority import AuthorityRefused, DurableAuthorityStore
        self.Refused = AuthorityRefused
        self.Store = DurableAuthorityStore
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "authority.sqlite"
        self.store = self.Store(self.path)

    @staticmethod
    def budget():
        return dict(requests=10, tool_calls=10, tokens=10000, output_bytes=10000, wall_seconds=100)

    def admit(self, target, confirmed=None):
        return self.store.admit_host_draft(
            draft=target, confirmation=confirmed, task_id="t", workspace_id="ws",
            budget=self.budget(), capabilities=["read"])

    def test_v4_assertion_survives_restart_with_authority_schema_3(self):
        target = draft(assertions=[field(ASSERTION)])
        self.admit(target, confirmation(target))
        view = self.Store(self.path).view("t")
        self.assertEqual(view["authority"]["schema_version"], TASK_AUTHORITY_SCHEMA_VERSION)
        self.assertEqual(view["authority"]["spec"]["intent_assertions"], [ASSERTION])
        self.assertEqual(view["authority"]["confirmation_id"], "conf-1")

    def test_v4_without_confirmation_is_not_persisted(self):
        with self.assertRaises(self.Refused) as error:
            self.admit(draft(assertions=[field(ASSERTION)]))
        self.assertEqual(error.exception.code, AdmissionRefusal.CONFIRMATION_MISSING.value)
        with self.assertRaises(self.Refused):
            self.store.view("t")

    def test_v3_old_draft_still_persists(self):
        target = draft(schema_version=3)
        self.admit(target, confirmation(target))
        view = self.Store(self.path).view("t")
        self.assertEqual(view["authority"]["schema_version"], TASK_AUTHORITY_SCHEMA_VERSION)
        self.assertEqual(view["authority"]["spec"]["intent_assertions"], [])

    def test_v3_with_assertion_is_not_persisted(self):
        target = draft(schema_version=3, assertions=[field(ASSERTION)])
        with self.assertRaises(self.Refused) as error:
            self.admit(target, confirmation(target))
        self.assertEqual(error.exception.code, AdmissionRefusal.UNKNOWN_SCHEMA.value)


if __name__ == "__main__":
    unittest.main()
