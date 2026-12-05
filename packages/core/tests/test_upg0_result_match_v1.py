"""ResultMatchV1 — plan §5.1.1, driven by the frozen fixtures in docs/upgrade/contracts/.

The plan requires positive AND negative fixtures to be fixed on disk, so a later
change to the matcher has to face the examples that were agreed rather than a test
that was edited alongside it. This module loads every fixture and asserts the
declared expectation, then adds the rejection and boundary cases the plan states in
prose (unknown keys, empty lists, bad pointers, oversized fields).

Before this module, `result_match` was a field nothing read: `VerificationCheck`
declared it and no code consumed it, so a check could carry conditions that were
never evaluated and still be reported as matched.
"""

import json
import pytest
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from veritas.result_match_binding import admit_fresh_matcher, HostMatcherAdmission

def bound_matcher(raw):
    return admit_fresh_matcher(raw, host=HostMatcherAdmission(actor_id='test-host', origin='trusted_template', decision_id='fixture')) if raw else {}

from veritas.contracts import (
    Criterion,
    Observation,
    ObservationStatus,
    TaskSpec,
    VerificationCheck,
)
from veritas.result_match import (
    ResultMatchSpecError,
    evaluate_result_match,
    parse_result_match,
)
from veritas.state import RunState
from veritas.verifier import RuleVerifier, evaluate_check

FIXTURES = REPO_ROOT / "docs" / "upgrade" / "contracts" / "fixtures" / "result-match-v1"


def load_fixtures():
    if not FIXTURES.is_dir():
        return []
    return sorted(FIXTURES.glob("*.json"))


def observation_for(fixture):
    fact = fixture["fact"]
    argv = fixture["check"]["argv"]
    return Observation(
        invocation_id="inv-fixture",
        tool="run_tests",
        status=ObservationStatus.SUCCEEDED if fact["exit_code"] == 0 else ObservationStatus.FAILED,
        exit_code=fact["exit_code"],
        # A fixture declaring `complete: false` models a clipped capture, which is
        # what `truncated` records on a real observation.
        truncated=not fact.get("complete", True),
        data={
            "results": [
                {
                    "argv": argv,
                    "status": "SUCCEEDED" if fact["exit_code"] == 0 else "FAILED",
                    "exit_code": fact["exit_code"],
                    "data": {"stdout": fact["stdout"], "stderr": fact["stderr"]},
                }
            ]
        },
    )


def check_for(fixture):
    return VerificationCheck(
        check_id="chk-fixture",
        criterion_ids=["crit-1"],
        argv=list(fixture["check"]["argv"]),
        expected_exit=fixture["check"]["expected_exit"],
        result_match=bound_matcher(fixture["check"].get("result_match") or {}),
    )


class TestFrozenFixtures(unittest.TestCase):
    """Every on-disk fixture, positive and negative, must hold."""

    @pytest.mark.legacy
    def test_every_fixture_matches_its_declared_expectation(self):
        fixtures = load_fixtures()
        self.assertTrue(fixtures, "no fixtures found under %s" % FIXTURES)
        for path in fixtures:
            fixture = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(fixture=path.name):
                check = check_for(fixture)
                observed = observation_for(fixture)
                reason = evaluate_check(check, observed, True)
                if fixture["expected"]["satisfied"]:
                    self.assertIsNone(reason, "%s should satisfy; got %r" % (path.name, reason))
                else:
                    self.assertIsNotNone(reason, "%s should NOT satisfy" % path.name)
                    if fixture["expected"].get("unproven"):
                        self.assertIn("unproven", reason, "%s should be unproven; got %r" % (path.name, reason))


class TestPlansWorkedExample(unittest.TestCase):
    """§5.1.1 states one example in full; both directions are asserted here."""

    MATCH = {"stdout_contains": ["rejected"], "stdout_json_equals": [{"pointer": "/valid", "value": False}]}

    def test_exit_one_with_rejected_and_valid_false_is_satisfied(self):
        check = VerificationCheck(check_id="c", criterion_ids=["crit-1"], argv=["python", "-m", "app"], expected_exit=1, result_match=bound_matcher(self.MATCH))
        stdout = '{"status":"rejected","valid":false}'
        observed = Observation(
            invocation_id="i", tool="run_tests", status=ObservationStatus.FAILED, exit_code=1,
            data={"results": [{"argv": ["python", "-m", "app"], "status": "FAILED", "exit_code": 1,
                               "data": {"stdout": stdout, "stderr": ""}}]},
        )
        outcome = evaluate_result_match(parse_result_match(self.MATCH), stdout=stdout, stderr="", complete=True)
        self.assertTrue(outcome.matched)
        self.assertIsNone(evaluate_check(check, observed, True))

    def test_the_three_ways_the_plan_says_it_must_not_match(self):
        spec = parse_result_match(self.MATCH)
        # 1. valid is true -- the pointer value differs
        self.assertFalse(evaluate_result_match(spec, stdout='{"status":"rejected","valid":true}', stderr="", complete=True).matched)
        # 2. valid is 0 -- a number is not the boolean false
        self.assertFalse(evaluate_result_match(spec, stdout='{"status":"rejected","valid":0}', stderr="", complete=True).matched)
        # 3. only a prefix was captured -- not proof
        prefix = evaluate_result_match(spec, stdout='{"status":"rej', stderr="", complete=False)
        self.assertFalse(prefix.matched)
        self.assertIsNotNone(prefix.unproven_reason)


class TestAdmissionRefusesMalformedDocuments(unittest.TestCase):
    """§5.1.1: these are refused at admission, never silently ignored."""

    def test_an_unknown_key_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_containz": ["x"]})

    def test_an_empty_list_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_contains": []})

    def test_a_non_string_needle_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_contains": [123]})

    def test_an_empty_needle_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_contains": [""]})

    def test_a_bad_pointer_is_refused(self):
        for pointer in ["valid", "/a~2b", "#/valid"]:
            with self.subTest(pointer=pointer):
                with self.assertRaises(ResultMatchSpecError):
                    parse_result_match({"stdout_json_equals": [{"pointer": pointer, "value": 1}]})

    def test_an_extra_object_field_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_json_equals": [{"pointer": "/a", "value": 1, "tolerance": 0.1}]})

    def test_more_than_eight_needles_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_contains": ["n%d" % i for i in range(9)]})

    def test_an_oversized_needle_is_refused(self):
        with self.assertRaises(ResultMatchSpecError):
            parse_result_match({"stdout_contains": ["x" * 4097]})

    def test_an_empty_or_absent_document_is_the_legacy_no_condition_reading(self):
        for raw in (None, {}, ):
            with self.subTest(raw=raw):
                spec = parse_result_match(raw)
                self.assertFalse(spec.has_stream_conditions)


class TestUnprovenIsNotAMismatch(unittest.TestCase):
    """§5.1.1: partial capture, bad UTF-8 and oversized streams are unproven, not False."""

    def test_invalid_utf8_is_unproven_rather_than_a_mismatch(self):
        spec = parse_result_match({"stdout_contains": ["rejected"]})
        outcome = evaluate_result_match(spec, stdout=b"\xff\xfe", stderr=b"", complete=True)
        self.assertFalse(outcome.matched)
        self.assertIn("UTF-8", outcome.unproven_reason or "")

    def test_an_oversized_stream_is_refused_rather_than_searched(self):
        spec = parse_result_match({"stdout_contains": ["rejected"]})
        outcome = evaluate_result_match(spec, stdout=b"x" * (8 * 1024 * 1024 + 1), stderr=b"", complete=True)
        self.assertFalse(outcome.matched)
        self.assertIn("not searched", outcome.unproven_reason or "")

    def test_a_missing_stream_is_unproven(self):
        spec = parse_result_match({"stdout_contains": ["rejected"]})
        outcome = evaluate_result_match(spec, stdout=None, stderr=b"", complete=True)
        self.assertFalse(outcome.matched)
        self.assertIsNotNone(outcome.unproven_reason)


class TestTheMatcherIsReachableFromTheRealGate(unittest.TestCase):
    """§10.3: the condition must be able to change a real gate verdict."""

    def _report(self, result_match, stdout):
        check = VerificationCheck(
            check_id="V01", criterion_ids=["crit-1"], argv=["python", "-m", "app"],
            expected_exit=1, result_match=bound_matcher(result_match),
        )
        observed = Observation(
            invocation_id="inv-1", tool="run_tests", status=ObservationStatus.FAILED, exit_code=1,
            data={"results": [{"argv": ["python", "-m", "app"], "status": "FAILED", "exit_code": 1,
                              "data": {"stdout": stdout, "stderr": ""}}]},
        )
        spec = TaskSpec(
            task_id="task-rm", spec_version=1, repo_root=".", request="match the declared conditions",
            allowed_paths=["."],
            success_conditions=[Criterion(criterion_id="crit-1", description="holds", evidence_method="run_tests")],
            verification_plan=[check],
        )
        state = RunState(run_id="run-rm", task_id="task-rm")
        return RuleVerifier().verify(spec, state, [observed], {}, artifact_ref="workspace")

    def test_a_satisfied_result_match_passes_the_tests_gate(self):
        report = self._report(self.MATCH_JSON, '{"status":"rejected","valid":false}')
        gate = next(g for g in report.gates if g.gate == "Tests Gate")
        self.assertEqual(gate.status, "PASS", "got %s: %s" % (gate.status, gate.reason))

    def test_an_unsatisfied_result_match_fails_the_tests_gate(self):
        report = self._report(self.MATCH_JSON, '{"status":"rejected","valid":true}')
        gate = next(g for g in report.gates if g.gate == "Tests Gate")
        self.assertNotEqual(gate.status, "PASS", "a wrong pointer value must not pass the gate")

    MATCH_JSON = {"stdout_contains": ["rejected"], "stdout_json_equals": [{"pointer": "/valid", "value": False}]}


if __name__ == "__main__":
    unittest.main()
