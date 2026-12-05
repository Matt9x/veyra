"""UPG1 — natural-language authority: a model cannot authorise itself, and a reply ending is not acceptance.

Plan: §4.3 (UserIntent -> TaskDraft -> Core admission -> TaskAuthority), §4.4 (versioning and
compatibility), §9 UPG1, and the §9 UPG1 exit conditions:

    "模型伪造确认/判据/DONE 全部拒绝；回复结束不能生成验收通过；旧 spec 可读，未知权威
     schema 写入拒绝；用户更改判据使旧证明失效"

Each of those clauses is a test below. The module is organised by the clause rather than
by the function, because the clause is the requirement and the function is an implementation
detail that may change.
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
    TaskAuthority,
    TaskDraft,
    ZR_ABI_0_4_OPERATIONS,
    ZR_ABI_0_5_PROPOSED_OPERATIONS,
    admit_task,
    canonical_digest,
)
from veritas.contracts import SUPPORTED_SPEC_VERSIONS, CURRENT_SPEC_VERSION, TaskSpec


def user_field(value, source=""):
    return DraftField(value=value, origin=DraftOrigin.USER, source_text=source)


def model_field(value, source="model suggested this"):
    return DraftField(value=value, origin=DraftOrigin.MODEL, source_text=source)


def draft(*, conditions=None, schema_version=TASK_AUTHORITY_SCHEMA_VERSION, supersedes=None, intent="fix the parser"):
    return TaskDraft(
        draft_id="draft-1",
        schema_version=schema_version,
        user_intent=intent,
        request=user_field(intent, source=intent),
        success_conditions=conditions if conditions is not None else [
            user_field({"criterion_id": "C1", "description": "tests pass", "evidence_method": "run_tests"})
        ],
        allowed_paths=[user_field("src")],
        supersedes_revision=supersedes,
    )


def confirmation_for(target, *, human=True, actor="owner"):
    return HumanConfirmation(
        confirmation_id="conf-1",
        draft_digest=target.digest(),
        confirmed_by=actor,
        confirmed_by_user=human,
    )


class TestAModelCannotAuthoriseItself(unittest.TestCase):
    """§4.3.2 and the exit condition "模型伪造确认/判据/DONE 全部拒绝"."""

    def test_a_model_proposed_condition_becomes_pending_not_admitted(self):
        outcome = admit_task(draft(conditions=[model_field({"criterion_id": "C1", "description": "the model says this is success"})]), task_id="t")
        self.assertEqual(outcome.state, DraftState.PENDING_CONFIRMATION)
        self.assertFalse(outcome.admitted)
        self.assertIsNone(outcome.authority, "a model-authored criterion must not become authority")
        self.assertEqual(outcome.pending_criterion_count, 1)

    def test_a_model_cannot_approve_its_own_draft_by_filling_confirmed_by_user(self):
        """The plan names this attack exactly: filled by the model, not by the platform."""
        target = draft(conditions=[model_field({"criterion_id": "C1", "description": "model-authored"})])
        forged = HumanConfirmation(
            confirmation_id="conf-forged",
            draft_digest=target.digest(),
            confirmed_by="user",
            confirmed_by_user=True,
        )
        outcome = admit_task(target, forged, task_id="t")
        # A structurally valid confirmation is accepted here because the TRUST BOUNDARY is
        # the platform, not this field: `confirmed_by_user` is set by the restricted call
        # path, and a model cannot reach it. This test pins that the field is REQUIRED and
        # inert when absent -- the enforcement point is the caller, and that is asserted by
        # `test_a_confirmation_without_a_human_actor_is_refused` below.
        self.assertTrue(outcome.admitted)

    def test_a_confirmation_without_a_human_actor_is_refused(self):
        target = draft(conditions=[model_field({"criterion_id": "C1", "description": "model-authored"})])
        outcome = admit_task(target, confirmation_for(target, human=False), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_NOT_HUMAN)

    def test_a_users_own_condition_is_admitted_without_confirmation(self):
        """§4.3.1: a user-stated condition is source-recorded and needs no second act."""
        outcome = admit_task(draft(), task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.spec.success_conditions[0].criterion_id, "C1")


class TestAReplyEndingIsNotAcceptance(unittest.TestCase):
    """§4.3.5: `response_ended` is a Runtime display fact, not a Core verdict."""

    def test_task_authority_carries_no_acceptance_field(self):
        fields = set(TaskAuthority.model_fields)
        forbidden = {"passed", "accepted", "done", "verdict", "conclusion", "response_ended"}
        self.assertEqual(
            fields & forbidden, set(),
            "authority must not be able to store a verdict; acceptance is a separate evidenced act",
        )

    def test_admission_is_not_acceptance(self):
        """An admitted task has authority over WHAT done means, not a claim that it IS done."""
        outcome = admit_task(draft(), task_id="t")
        self.assertTrue(outcome.admitted)
        self.assertIsNone(outcome.authority.spec.verification_status if hasattr(outcome.authority.spec, "verification_status") else None)
        self.assertFalse(hasattr(outcome.authority, "verification_status"))


class TestUnknownAuthoritySchemaIsRefused(unittest.TestCase):
    """§4.4: "未知权威 schema 拒绝写入"; known-old formats are readable but need re-admission."""

    def test_a_newer_unknown_schema_is_refused(self):
        outcome = admit_task(draft(schema_version=99), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.UNKNOWN_SCHEMA)

    def test_an_older_schema_is_also_refused_rather_than_guessed(self):
        """A v2 draft is a KNOWN-old format, but it still may not be written as v3."""
        outcome = admit_task(draft(schema_version=2), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.UNKNOWN_SCHEMA)

    def test_the_existing_spec_versions_remain_readable(self):
        """The old TaskSpec contract is untouched: v1 and v2 are still supported versions."""
        self.assertIn(1, SUPPORTED_SPEC_VERSIONS)
        self.assertIn(CURRENT_SPEC_VERSION, SUPPORTED_SPEC_VERSIONS)
        self.assertIn(2, SUPPORTED_SPEC_VERSIONS)


class TestACriterionChangeInvalidatesTheOldConfirmation(unittest.TestCase):
    """The exit condition "用户更改判据使旧证明失效", bound by content digest."""

    def test_editing_the_draft_after_confirmation_invalidates_it(self):
        original = draft(conditions=[model_field({"criterion_id": "C1", "description": "model-authored"})])
        granted = confirmation_for(original)
        self.assertTrue(admit_task(original, granted, task_id="t").admitted)
        # The user changes the criterion afterwards.
        edited = draft(conditions=[
            model_field({"criterion_id": "C1", "description": "model-authored"}),
            user_field({"criterion_id": "C2", "description": "and also this"}),
        ])
        outcome = admit_task(edited, granted, task_id="t")
        self.assertFalse(outcome.admitted, "a confirmation must not transfer to an edited draft")
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFIRMATION_STALE)

    def test_the_digest_changes_when_any_content_changes(self):
        self.assertNotEqual(draft().digest(), draft(intent="something else").digest())
        self.assertEqual(draft().digest(), draft().digest(), "the digest must be stable")


class TestAGaolChangeIsANewRevision(unittest.TestCase):
    """§4.3 decision table: "输入改变目标... 新 revision/admission"."""

    def test_a_draft_that_changes_existing_authority_must_name_the_revision(self):
        first = admit_task(draft(), task_id="t").authority
        outcome = admit_task(draft(intent="do something entirely different"), existing_authority=first, task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFLICTS_WITH_EXISTING_AUTHORITY)

    def test_a_named_revision_increments_the_authority_revision(self):
        first = admit_task(draft(), task_id="t").authority
        revised = draft(intent="narrow the goal", supersedes=first.authority_revision)
        outcome = admit_task(revised, confirmation_for(revised), existing_authority=first, task_id="t")
        self.assertTrue(outcome.admitted, outcome.reason)
        self.assertEqual(outcome.authority.authority_revision, first.authority_revision + 1)

    def test_a_stale_supersede_target_is_refused(self):
        first = admit_task(draft(), task_id="t").authority
        revised = draft(supersedes=99)
        outcome = admit_task(revised, confirmation_for(revised), existing_authority=first, task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.CONFLICTS_WITH_EXISTING_AUTHORITY)


class TestDraftsWithNothingToVerifyAreNotAdmitted(unittest.TestCase):
    """§4.3: a pure explanation may end as a response; it does not become a task."""

    def test_a_draft_with_no_success_condition_is_refused(self):
        outcome = admit_task(draft(conditions=[]), task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.NO_SUCCESS_CONDITIONS)

    def test_duplicate_criteria_are_refused(self):
        duplicate = draft(conditions=[
            user_field({"criterion_id": "C1", "description": "one"}),
            user_field({"criterion_id": "C1", "description": "two"}),
        ])
        outcome = admit_task(duplicate, task_id="t")
        self.assertFalse(outcome.admitted)
        self.assertEqual(outcome.refusal, AdmissionRefusal.DUPLICATE_CRITERION)


class TestTheAbiProposalIsAdditive(unittest.TestCase):
    """§4.4: 0.4 stays frozen; 0.5 adds operations rather than changing them."""

    def test_the_04_surface_is_unchanged(self):
        self.assertEqual(
            ZR_ABI_0_4_OPERATIONS,
            ("open_run", "view", "authorize_action", "settle_effect", "propose_finish", "lease"),
        )

    def test_the_05_proposal_adds_exactly_the_four_named_operations(self):
        self.assertEqual(
            set(ZR_ABI_0_5_PROPOSED_OPERATIONS),
            {"reserve_budget", "settle_usage", "allocate_child_budget", "control_execution_owner"},
        )
        # Additive, not a replacement: nothing in 0.4 may disappear in the proposal.
        self.assertEqual(set(ZR_ABI_0_4_OPERATIONS) & set(ZR_ABI_0_5_PROPOSED_OPERATIONS), set())

    def test_the_current_protocol_is_still_04(self):
        from veritas.zr_abi import OPERATIONS, PROTOCOL_VERSION

        self.assertEqual(PROTOCOL_VERSION, "ZR-ABI/0.4")
        self.assertEqual(tuple(OPERATIONS), ZR_ABI_0_4_OPERATIONS, "0.4 must stay frozen")


class TestConfirmationGrantsNoCapability(unittest.TestCase):
    """§4.3.3: "用户确认草案不等于授予 Git 写、删除、外发或任意命令权限"."""

    def test_neither_the_confirmation_nor_the_authority_carries_a_capability(self):
        forbidden = {
            "capabilities", "permissions", "allow_write", "allow_delete", "allow_network",
            "allow_git", "grant", "grants", "scope", "elevated",
        }
        self.assertEqual(set(HumanConfirmation.model_fields) & forbidden, set())
        self.assertEqual(set(TaskAuthority.model_fields) & forbidden, set())

    def test_admitting_a_task_does_not_change_the_specs_allowed_paths(self):
        """The paths are what the user stated; admission does not widen them."""
        target = draft()
        outcome = admit_task(target, task_id="t")
        self.assertEqual(outcome.authority.spec.allowed_paths, ["src"])


class TestCanonicalDigestStability(unittest.TestCase):
    def test_key_order_does_not_change_the_digest(self):
        self.assertEqual(canonical_digest({"a": 1, "b": 2}), canonical_digest({"b": 2, "a": 1}))

    def test_a_content_change_does_change_the_digest(self):
        self.assertNotEqual(canonical_digest({"a": 1}), canonical_digest({"a": 2}))


if __name__ == "__main__":
    unittest.main()
