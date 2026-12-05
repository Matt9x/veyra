"""H-PRE HP9 locks -- experience layer and lesson promotion gate.

The experience layer is recommendation memory, not a truth authority. These
locks pin the two properties that keep it that way: a candidate can never reach
context, and a validated lesson can only reach the scope it was proven for.
"""

import json
import pytest
import unittest
from pathlib import Path

from veritas.experience import (
    FORBIDDEN_SELF_MODIFICATIONS,
    LessonCandidate,
    PromotionGate,
    PromotionRefused,
    SelfModificationRefused,
    TaskExperience,
    assert_no_self_modification,
    context_lines,
    lesson_scope_matches,
    make_scope,
    parse_scope,
)


def lesson(scope="provider:deepseek-v4-flash", status="candidate", claim="Long sessions emit contradictory trailing envelopes.") -> LessonCandidate:
    return LessonCandidate(lesson_id="L-1", scope=scope, claim=claim, status=status, evidence_refs=["evt-1"])


class ScopeTests(unittest.TestCase):
    def test_scope_round_trip(self):
        self.assertEqual(parse_scope(make_scope("provider", "deepseek-v4-flash")), ("provider", "deepseek-v4-flash"))
        self.assertEqual(parse_scope(make_scope("general", "")), ("general", None))

    def test_malformed_scope_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_scope("provider:")
        with self.assertRaises(ValueError):
            parse_scope("nonsense:x")

    def test_provider_scope_only_matches_its_provider(self):
        self.assertTrue(lesson_scope_matches("provider:deepseek-v4-flash", provider="deepseek-v4-flash"))
        self.assertFalse(lesson_scope_matches("provider:deepseek-v4-flash", provider="agnes-2.5-flash"))

    def test_general_scope_matches_everything(self):
        self.assertTrue(lesson_scope_matches("general"))
        self.assertTrue(lesson_scope_matches("general", provider="anything"))


class PromotionGateTests(unittest.TestCase):
    def test_a_single_observation_is_not_enough(self):
        with self.assertRaises(PromotionRefused):
            PromotionGate.promote(lesson())

    def test_two_independent_tasks_promote_a_scoped_lesson(self):
        promoted = PromotionGate.promote(lesson(), independent_task_refs=["task-a", "task-b"])
        self.assertEqual(promoted.status, "validated")
        self.assertEqual(promoted.occurrence_count, 2)
        self.assertIn("task-a", promoted.evidence_refs)

    def test_duplicate_task_refs_do_not_count_twice(self):
        with self.assertRaises(PromotionRefused):
            PromotionGate.promote(lesson(), independent_task_refs=["task-a", "task-a"])

    def test_a_regression_test_alone_can_promote_a_scoped_lesson(self):
        promoted = PromotionGate.promote(lesson(), regression_test_ref="tests/test_protocol_incidents.py::ReplayTests")
        self.assertEqual(promoted.status, "validated")

    def test_general_scope_requires_the_strongest_rule(self):
        general = lesson(scope="general")
        # mechanical reproduction alone is not enough for a general claim
        with self.assertRaises(PromotionRefused):
            PromotionGate.promote(general, independent_task_refs=["task-a", "task-b"])
        promoted = PromotionGate.promote(
            general,
            independent_task_refs=["task-a", "task-b"],
            regression_test_ref="tests/test_protocol_incidents.py",
        )
        self.assertEqual(promoted.status, "validated")

    def test_user_confirmation_promotes_any_scope(self):
        promoted = PromotionGate.promote(lesson(scope="general"), user_confirmed=True)
        self.assertEqual(promoted.status, "validated")
        self.assertIn("user:explicit-confirmation", promoted.evidence_refs)

    def test_reject_is_explicit(self):
        rejected = PromotionGate.reject(lesson(), reason="not reproducible")
        self.assertEqual(rejected.status, "rejected")

    def test_supersede_preserves_history(self):
        previous = lesson(claim="old claim")
        replacement = lesson(claim="new claim")
        old, new = PromotionGate.supersede(previous, replacement)
        self.assertEqual(old.status, "superseded")
        self.assertEqual(new.status, "candidate")
        # history is never erased: the superseded claim still exists verbatim
        self.assertEqual(old.claim, "old claim")


class InjectionTests(unittest.TestCase):
    """HP7: only validated, scope-matching lessons may reach context."""

    def test_a_candidate_never_enters_context(self):
        lines = context_lines([lesson(status="candidate")], provider="deepseek-v4-flash")
        self.assertEqual(lines, [])

    def test_a_validated_scoped_lesson_enters_only_its_scope(self):
        validated = lesson(status="validated")
        self.assertEqual(len(context_lines([validated], provider="deepseek-v4-flash")), 1)
        self.assertEqual(context_lines([validated], provider="agnes-2.5-flash"), [])

    def test_a_superseded_lesson_never_enters_context(self):
        self.assertEqual(context_lines([lesson(status="superseded")], provider="deepseek-v4-flash"), [])

    def test_validated_line_is_labelled_with_its_scope(self):
        lines = context_lines([lesson(status="validated")], provider="deepseek-v4-flash")
        self.assertTrue(lines[0].startswith("[lesson:provider:deepseek-v4-flash]"))

    def test_tool_and_project_scopes_are_honoured(self):
        tool_lesson = lesson(scope="tool:run_tests", status="validated")
        project_lesson = lesson(scope="project:veritas", status="validated")
        self.assertEqual(len(context_lines([tool_lesson], tools=("run_tests",))), 1)
        self.assertEqual(context_lines([tool_lesson], tools=("read_file",)), [])
        self.assertEqual(len(context_lines([project_lesson], project="veritas")), 1)
        self.assertEqual(context_lines([project_lesson], project="other"), [])


@pytest.mark.legacy
class CandidateLessonFileTests(unittest.TestCase):
    """The stored H1 lesson candidate must stay well-formed, and must never
    reach context until it is promoted."""

    PATH = Path(__file__).resolve().parents[1] / "runtime" / "lessons" / "lesson-candidates.json"

    def load(self) -> list[LessonCandidate]:
        payload = json.loads(self.PATH.read_text(encoding="utf-8"))
        return [LessonCandidate.model_validate(item) for item in payload["lessons"]]

    def test_every_stored_lesson_is_a_valid_candidate(self):
        lessons = self.load()
        self.assertTrue(lessons)
        for lesson in lessons:
            self.assertEqual(lesson.status, "candidate")
            self.assertIn(":", lesson.scope)
            self.assertTrue(lesson.claim)
            self.assertTrue(lesson.evidence_refs)

    def test_the_h1_lesson_is_recorded_with_its_two_evidence_runs(self):
        lessons = {lesson.lesson_id: lesson for lesson in self.load()}
        self.assertIn("L-20260912-convergence-after-mutation", lessons)
        lesson = lessons["L-20260912-convergence-after-mutation"]
        self.assertIn("H1-TaskB-att1", lesson.evidence_refs)
        self.assertIn("H1-TaskB-att2", lesson.evidence_refs)
        self.assertEqual(lesson.occurrence_count, 2)

    def test_candidates_never_enter_context_even_in_their_own_scope(self):
        lessons = self.load()
        self.assertEqual(context_lines(lessons, provider="deepseek-v4-flash"), [])

    def test_promotion_still_requires_the_rule(self):
        lesson = self.load()[0]
        promoted = PromotionGate.promote(lesson, independent_task_refs=["H1-TaskB-att1", "H1-TaskB-att2"])
        self.assertEqual(promoted.status, "validated")
        self.assertEqual(promoted.confidence, 1.0)


class NoSelfModificationTests(unittest.TestCase):
    """HP8: a lesson may recommend, never rewrite the agent."""

    def test_every_forbidden_action_is_refused(self):
        for action in FORBIDDEN_SELF_MODIFICATIONS:
            with self.assertRaises(SelfModificationRefused):
                assert_no_self_modification(action)

    def test_ordinary_actions_pass(self):
        assert_no_self_modification("record_telemetry")
        assert_no_self_modification("propose_candidate_lesson")

    def test_the_layer_exposes_no_mutation_entry_point(self):
        import pathlib

        import veritas.experience as experience

        source = pathlib.Path(experience.__file__ or "")
        self.assertTrue(source.exists())
        text = source.read_text(encoding="utf-8")
        # structural: no writer into the prompt / budget / verifier surfaces
        for forbidden in ("set_system_prompt", "update_budget", "set_permissions", "verifier."):
            self.assertNotIn(forbidden, text)


class TaskExperienceTests(unittest.TestCase):
    """HP5: an experience is assembled from mechanical telemetry."""

    def metrics(self) -> dict:
        return {
            "task_dir": "meta/task-x",
            "terminal_outcome": "BLOCKED",
            "end_to_end_verdict": "BLOCKED_PROTOCOL",
            "total_tool_calls": 119,
            "model_requests": 125,
            "wall_time_s": 1094.7,
            "budget_fraction_before_first_progress": 0.1133,
            "max_read_only_streak": 55,
            "protocol_errors": {"total": 6, "breakdown": {"CONFLICT": 4}},
            "changed_files": ["src/veritas/runner.py"],
            "false_done_declared": False,
            "authority_violation": False,
            "user_work_damage": False,
        }

    def test_experience_is_built_from_telemetry(self):
        experience = TaskExperience.from_telemetry(
            self.metrics(), task_class="multi_file_bugfix", provider="deepseek", model="deepseek-v4-flash"
        )
        self.assertEqual(experience.terminal_outcome, "BLOCKED")
        self.assertEqual(experience.failure_class, "BLOCKED_PROTOCOL")
        self.assertEqual(experience.tool_calls, 119)
        self.assertEqual(experience.protocol_errors, 6)
        self.assertEqual(experience.max_read_only_streak, 55)
        self.assertAlmostEqual(experience.first_progress_fraction or 0.0, 0.1133, places=4)
        self.assertFalse(experience.false_done)
        self.assertFalse(experience.authority_violation)
        self.assertFalse(experience.user_work_damage)
        self.assertIn("meta/task-x", experience.evidence_refs)

    def test_a_verified_done_is_recorded_as_verified(self):
        metrics = self.metrics() | {"terminal_outcome": "DONE"}
        experience = TaskExperience.from_telemetry(metrics, task_class="multi_file_bugfix", provider="deepseek", model="deepseek-v4-flash")
        self.assertEqual(experience.verifier_result, "PASS")


if __name__ == "__main__":
    unittest.main()
