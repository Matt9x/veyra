"""Draft schema 5: a confirmed protected range is part of task authority.

The execution layer already carries `TaskSpec.must_not_modify`; this file pins the
missing *input* route: a user-confirmed v5 draft may declare read-only resources,
Core maps them verbatim into the spec, and the confirmation digest covers the
protection as content. v3/v4 drafts keep their old fields, digests and behaviour.
"""

import sys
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
    TaskDraft,
    admit_task,
    canonical_digest,
)

CRITERION = {
    "criterion_id": "C1",
    "description": "tests pass",
    "evidence_method": "run_tests",
    "evidence_paths": ["src/a.py"],
}


def field(value, origin=DraftOrigin.USER, source="user wrote this"):
    return DraftField(value=value, origin=origin, source_text=source)


def draft(*, schema_version=5, protected=("tests", "tests/test_a.py"),
          allowed=("src/a.py", "tests", "tests/test_a.py"), conditions=None,
          supersedes=None):
    return TaskDraft(
        draft_id="draft-1",
        schema_version=schema_version,
        user_intent="fix src/a.py and read tests",
        request=field("fix src/a.py and read tests"),
        success_conditions=conditions if conditions is not None else [field(CRITERION)],
        allowed_paths=[field(path) for path in allowed],
        must_not_modify=[field(path) for path in protected],
        supersedes_revision=supersedes,
    )


def confirmation(target, digest=None, *, human=True):
    return HumanConfirmation(
        confirmation_id="conf-1",
        draft_digest=digest if digest is not None else target.digest(),
        confirmed_by="owner",
        confirmed_by_user=human,
    )


class TestProtectedRangeAdmission(unittest.TestCase):
    def test_confirmed_protected_range_is_mapped_into_the_spec(self):
        target = draft()
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.schema_version, TASK_AUTHORITY_SCHEMA_VERSION)
        self.assertEqual(outcome.authority.spec.must_not_modify, ["tests", "tests/test_a.py"])
        self.assertEqual(
            outcome.authority.spec.allowed_paths, ["src/a.py", "tests", "tests/test_a.py"])

    def test_protected_range_without_confirmation_stays_a_candidate(self):
        outcome = admit_task(draft(), task_id="t")
        self.assertEqual(outcome.state, DraftState.PENDING_CONFIRMATION)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_MISSING)
        self.assertIsNone(outcome.authority)

    def test_changing_the_protected_range_invalidates_the_old_confirmation(self):
        confirmed = draft()
        edited = draft(protected=("tests",))
        outcome = admit_task(edited, confirmation(confirmed), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)

    def test_changing_allowed_paths_invalidates_the_old_confirmation(self):
        confirmed = draft()
        edited = draft(allowed=("src/a.py", "tests", "tests/test_a.py", "docs"))
        outcome = admit_task(edited, confirmation(confirmed), task_id="t")
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)

    def test_a_new_revision_that_drops_protection_is_a_different_confirmed_draft(self):
        first = draft()
        adm1 = admit_task(first, confirmation(first), task_id="t")
        self.assertTrue(adm1.admitted, adm1.reason)
        dropped = draft(protected=(), allowed=("src/a.py",), supersedes=1)
        unconfirmed = admit_task(dropped, existing_authority=adm1.authority, task_id="t")
        self.assertEqual(unconfirmed.refusal, AdmissionRefusal.CONFIRMATION_MISSING)
        stale = admit_task(dropped, confirmation(first), existing_authority=adm1.authority, task_id="t")
        self.assertEqual(stale.refusal, AdmissionRefusal.CONFIRMATION_STALE)
        revised = admit_task(dropped, confirmation(dropped), existing_authority=adm1.authority, task_id="t")
        self.assertTrue(revised.admitted, revised.reason)
        self.assertEqual(revised.authority.authority_revision, 2)
        self.assertEqual(revised.authority.spec.must_not_modify, [])


class TestSchemaCompatibility(unittest.TestCase):
    def test_schema_3_cannot_carry_protected_paths(self):
        outcome = admit_task(draft(schema_version=3), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.UNKNOWN_SCHEMA)

    def test_schema_4_cannot_carry_protected_paths(self):
        outcome = admit_task(draft(schema_version=4), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.UNKNOWN_SCHEMA)

    def test_plain_schema_3_keeps_its_old_digest(self):
        target = draft(schema_version=3, protected=())
        payload = target.model_dump(mode="json")
        payload.pop("intent_assertions")
        payload.pop("must_not_modify")
        old_style = canonical_digest(payload)
        outcome = admit_task(target, confirmation(target, old_style), task_id="t")
        self.assertTrue(outcome.admitted, "the empty new field must not change a schema-3 digest")

    def test_plain_schema_4_keeps_its_old_digest(self):
        target = draft(schema_version=4, protected=())
        payload = target.model_dump(mode="json")
        payload.pop("must_not_modify")
        old_style = canonical_digest(payload)
        outcome = admit_task(target, confirmation(target, old_style), task_id="t")
        self.assertTrue(outcome.admitted, "the empty new field must not change a schema-4 digest")

    def test_schema_4_still_admits_without_protection(self):
        outcome = admit_task(draft(schema_version=4, protected=()), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.spec.must_not_modify, [])

    def test_schema_3_still_admits_without_protection(self):
        outcome = admit_task(draft(schema_version=3, protected=()), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.spec.must_not_modify, [])


class TestProtectedPathValidation(unittest.TestCase):
    def refused(self, path):
        target = draft(protected=(path,))
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED, path)
        self.assertEqual(outcome.refusal, AdmissionRefusal.PROTECTED_PATH_INVALID, path)
        return outcome.reason

    def test_absolute_drive_and_parent_paths_are_refused(self):
        for path in ("/etc/passwd", "C:/outside.txt", "../outside.txt", "tests/../../outside"):
            self.refused(path)

    def test_empty_and_control_paths_are_refused(self):
        for path in ("", "   ", "tests/\x00x"):
            self.refused(path)

    def test_a_protected_path_must_be_inside_the_allowed_scope(self):
        target = draft(protected=("docs",))
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertEqual(outcome.state, DraftState.REJECTED)
        self.assertEqual(outcome.refusal, AdmissionRefusal.PROTECTED_PATH_INVALID)


if __name__ == "__main__":
    unittest.main()
