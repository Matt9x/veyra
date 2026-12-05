"""UPG1 — human confirmation: what a user's answer does and does not authorise.

Plan: section 4.3 (the draft/confirmation decision table), 4.2 (approval binds to the action,
not to the conversation), and the UPG1 exit condition "model-forged confirmation / criteria /
DONE are all refused".

The plan draws three distinctions this module pins down, because each is a place where a
plausible implementation silently widens authority:

  1. A clarification answer resumes the EXISTING goal; it is not a new permission
     (section 4.2: "answer a waiting clarification -> resume the original task").
  2. Confirming a draft does not grant Git-write, delete, egress or arbitrary commands
     (section 4.3.3).
  3. A confirmation is bound to the draft the user actually saw, so editing the draft
     afterwards invalidates it rather than transferring it.

The confirmation object itself lives in veritas.authority; this module tests its trust
boundary and its interaction with the question book, which is the surface a UI actually
drives.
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
    TaskDraft,
    admit_task,
)
from veritas.questions import QuestionBook, QuestionError, QuestionState


def user_field(value):
    return DraftField(value=value, origin=DraftOrigin.USER)


def model_field(value):
    return DraftField(value=value, origin=DraftOrigin.MODEL)


def draft(conditions=None, intent="fix the parser"):
    return TaskDraft(
        draft_id="draft-1",
        user_intent=intent,
        request=user_field(intent),
        success_conditions=conditions if conditions is not None else [
            user_field({"criterion_id": "C1", "description": "tests pass"})
        ],
        allowed_paths=[user_field("src")],
    )


def confirmation(target, *, human=True, actor="owner", question_id=None):
    return HumanConfirmation(
        confirmation_id="conf-1",
        draft_digest=target.digest(),
        confirmed_by=actor,
        confirmed_by_user=human,
        question_id=question_id,
    )


class TestConfirmationNamesTheHuman(unittest.TestCase):
    """A confirmation that does not identify a confirming actor is not a confirmation."""

    def test_claiming_a_human_without_naming_one_is_rejected_at_construction(self):
        with self.assertRaises(Exception):
            HumanConfirmation(
                confirmation_id="c", draft_digest="sha256:x",
                confirmed_by="", confirmed_by_user=True,
            )

    def test_a_model_confirmation_is_refused_at_admission(self):
        target = draft(conditions=[model_field({"criterion_id": "C1", "description": "model said so"})])
        outcome = admit_task(target, confirmation(target, human=False), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_NOT_HUMAN)

    def test_a_human_confirmation_admits_a_model_proposed_condition(self):
        target = draft(conditions=[model_field({"criterion_id": "C1", "description": "model said so"})])
        outcome = admit_task(target, confirmation(target), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.confirmation_id, "conf-1")


class TestConfirmationBindsToTheExactDraft(unittest.TestCase):
    """Section 4.3 table: a criterion change makes the old proof invalid."""

    def test_a_confirmation_for_one_draft_does_not_admit_another(self):
        first = draft(conditions=[model_field({"criterion_id": "C1", "description": "a"})])
        second = draft(conditions=[model_field({"criterion_id": "C1", "description": "b"})])
        outcome = admit_task(second, confirmation(first), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)

    def test_widening_the_goal_after_confirmation_is_refused(self):
        original = draft(conditions=[model_field({"criterion_id": "C1", "description": "a"})])
        granted = confirmation(original)
        widened = draft(
            conditions=[model_field({"criterion_id": "C1", "description": "a"}), user_field({"criterion_id": "C2", "description": "and also ship it"})],
            intent="fix the parser and also publish it",
        )
        outcome = admit_task(widened, granted, task_id="t")
        self.assertFalse(outcome.admitted, "a widened goal must not inherit the old confirmation")
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)


class TestConfirmingADraftGrantsNoCapability(unittest.TestCase):
    """Section 4.3.3, stated as an executable assertion."""

    def test_the_admitted_spec_keeps_the_users_declared_paths(self):
        target = draft()
        admitted = admit_task(target, task_id="t").authority
        self.assertEqual(admitted.spec.allowed_paths, ["src"])

    def test_the_authority_object_has_no_permission_shaped_field(self):
        forbidden = {
            "permissions", "capabilities", "allow_git", "allow_delete", "allow_network",
            "allow_shell", "grant", "elevated", "bypass",
        }
        self.assertEqual(set(type(admit_task(draft(), task_id="t").authority).model_fields) & forbidden, set())

    def test_a_confirmation_carries_no_capability_of_its_own(self):
        forbidden = {"permissions", "capabilities", "allow_git", "allow_shell", "scope"}
        self.assertEqual(set(HumanConfirmation.model_fields) & forbidden, set())


class TestAClarificationAnswerResumesTheExistingGoal(unittest.TestCase):
    """Section 4.2: answering a waiting question resumes the task; it is not new authority."""

    def test_a_question_can_be_answered_and_stops_being_open(self):
        book = QuestionBook()
        question = book.raise_question("s1", "which file did you mean?")
        self.assertEqual(question.state, QuestionState.OPEN)
        book.answer_question("s1", question.question_id, "m1", "src/a.py")
        self.assertEqual(book.get(question.question_id).state, QuestionState.ANSWERED)

    def test_the_same_client_message_and_content_returns_the_original_receipt(self):
        """A retry of the answer that landed is idempotent: same receipt, applied once."""
        book = QuestionBook()
        question = book.raise_question("s1", "which file?")
        first = book.answer_question("s1", question.question_id, "m1", "src/a.py")
        replay = book.answer_question("s1", question.question_id, "m1", "src/a.py")
        self.assertEqual(first.message_id, replay.message_id, "a replay must return the original receipt")

    def test_a_different_answer_for_the_same_message_is_refused(self):
        """Same request id, different content: the plan refuses this rather than choosing."""
        book = QuestionBook()
        question = book.raise_question("s1", "which file?")
        book.answer_question("s1", question.question_id, "m1", "src/a.py")
        with self.assertRaises(QuestionError):
            book.answer_question("s1", question.question_id, "m1", "src/b.py")

    def test_a_confirmation_may_cite_the_question_it_answers(self):
        """Section 4.3 table: a clarification is associated with its question_id."""
        target = draft(conditions=[model_field({"criterion_id": "C1", "description": "model-proposed"})])
        outcome = admit_task(target, confirmation(target, question_id="q-7"), task_id="t")
        self.assertTrue(outcome.admitted)
        recorded = HumanConfirmation(
            confirmation_id="conf-1", draft_digest=target.digest(),
            confirmed_by="owner", confirmed_by_user=True, question_id="q-7",
        )
        self.assertEqual(recorded.question_id, "q-7")


class TestDraftOriginIsRecordedNotInferred(unittest.TestCase):
    """Section 4.3.1: the source of each field is recorded as given."""

    def test_each_condition_keeps_its_own_origin(self):
        mixed = draft(conditions=[
            user_field({"criterion_id": "C1", "description": "user asked for this"}),
            model_field({"criterion_id": "C2", "description": "the model suggested this"}),
        ])
        origins = [field.origin for field in mixed.success_conditions]
        self.assertEqual(origins, [DraftOrigin.USER, DraftOrigin.MODEL])

    def test_a_mixed_draft_still_requires_confirmation(self):
        """One model-proposed condition is enough to require it; the user part is not a blanket."""
        mixed = draft(conditions=[
            user_field({"criterion_id": "C1", "description": "user asked for this"}),
            model_field({"criterion_id": "C2", "description": "the model suggested this"}),
        ])
        outcome = admit_task(mixed, task_id="t")
        self.assertEqual(outcome.state, DraftState.PENDING_CONFIRMATION)
        self.assertEqual(outcome.pending_criterion_count, 1)

    def test_a_template_mapped_field_does_not_require_confirmation(self):
        """Section 4.3: a mechanically mapped condition may auto-form a draft."""
        target = draft(conditions=[
            DraftField(value={"criterion_id": "C1", "description": "run the stated command"}, origin=DraftOrigin.TRUSTED_TEMPLATE)
        ])
        outcome = admit_task(target, task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)


if __name__ == "__main__":
    unittest.main()
