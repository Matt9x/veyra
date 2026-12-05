"""ADR-0036 -- the four directions an evidence admissibility model has to hold.

Why these tests exist
---------------------
The defect was not "no freshness rule": ``EvidenceRecord.fresh`` existed, defaulted to
True, and was read by exactly one of the eleven gates. The pre-fix counterfactual
measurement (``outputs/ADR-0036-MEASUREMENT-BASELINE-2026-09-20.md``, tree ``da38875``)
showed a report concluding ``PASS`` on proof captured under a superseded ``spec_version``
while that proof still declared itself fresh. A rule stated in prose is a rule that has
not been measured yet, so each clause of the decision is tested in both directions here:
the world that must be refused, and the near-identical world that must still be accepted.

Those near-identical controls are the point. A test that only asserts refusal proves
nothing -- a gate that refuses everything also refuses the proposal under review, and
that failure mode looks like safety for exactly as long as nobody runs a real task.

Two things are deliberately absent from this file
------------------------------------------------
No assertion that depends on the real wall clock: every age is measured against a fixed
instant that is handed to both the record and ``verify()``, because a verdict that reads
``datetime.now()`` internally is a suite that passes on Tuesday and fails on Wednesday.
And no re-implementation of the predicates -- the refusal cases go through
``RuleVerifier``, the path a real ``DONE`` travels, so a gate that stopped consuming
admissible evidence would show up here rather than hide in a unit test.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import ValidationError

from veritas.contracts import (
    CURRENT_SPEC_VERSION,
    SUPPORTED_SPEC_VERSIONS,
    Criterion,
    EvidenceRecord,
    EvidenceVolatility,
    Observation,
    ObservationStatus,
    TaskSpec,
    VerificationConclusion,
)
from veritas.evidence_validity import (
    EvidenceContext,
    assess,
    authority_fingerprint,
    partition,
)
from veritas.state import RunState
from veritas import verifier as verifier_module
from veritas.verifier import RuleVerifier

RUN_ID = "run-adr0036"
ARTIFACT = "workspace"
OBSERVATION_ID = "inv-read"
TASK_ID = "task-adr0036"
#: A digest with no relationship to this machine, standing in for "the environment moved".
DRIFTED_FINGERPRINT = "0" * 64
#: Every age in this file is measured against this instant, on both sides of the
#: comparison, so no test can drift with the time of day it happens to run at.
ANCHOR = datetime(2026, 9, 20, 12, 0, tzinfo=timezone.utc)
#: The version this build can still load but must not mix with its own evidence.
SUPERSEDED = min(SUPPORTED_SPEC_VERSIONS)


def spec(root: Path, **updates) -> TaskSpec:
    payload = {
        "task_id": TASK_ID,
        "repo_root": str(root),
        "request": "read README and prove it",
        "success_conditions": [
            Criterion(criterion_id="C1", description="README was read", evidence_method="read_file")
        ],
    }
    payload.update(updates)
    return TaskSpec(**payload)


def record(
    locator: str = "inv:read-README",
    *,
    content_hash: str | None = None,
    spec_version: int = CURRENT_SPEC_VERSION,
    volatility: EvidenceVolatility | None = None,
    observed_at: datetime | None = None,
    max_age_s: int | None = None,
    anchor: datetime = ANCHOR,
) -> EvidenceRecord:
    """One record with every binding named, never defaulted.

    The defaults are the *current, matching* bindings, so a test reads as a claim about
    the single axis it varies -- and the rest of the world has to be admissible for that
    refusal to mean anything.
    """
    context = EvidenceContext(spec_version=spec_version, env_fingerprint=authority_fingerprint(), now=anchor)
    payload = {
        "evidence_id": "ev-adr0036",
        "run_id": RUN_ID,
        "source": "read_file",
        "locator": locator,
        "artifact_ref": ARTIFACT,
        "criterion_id": "C1",
        "invocation_id": OBSERVATION_ID,
        "content_hash": content_hash,
        **context.bindings(locator, content_hash),
    }
    if volatility is not None:
        payload["volatility"] = volatility
    if observed_at is not None:
        payload["observed_at"] = observed_at.isoformat()
    if max_age_s is not None:
        payload["max_age_s"] = max_age_s
    return EvidenceRecord(**payload)


def judgement(
    root: Path,
    evidence: list[EvidenceRecord],
    *,
    now: datetime = ANCHOR,
    env_fingerprint: str | None = None,
    spec_version: int = CURRENT_SPEC_VERSION,
):
    """Put one proposal through the real verifier, with the clock handed in."""
    observation = Observation(
        invocation_id=OBSERVATION_ID,
        tool="read_file",
        status=ObservationStatus.SUCCEEDED,
        data={"path": "README.md"},
    )
    state = RunState(run_id=RUN_ID, task_id=TASK_ID, phase="VERIFYING")
    return RuleVerifier(workspace_root=root).verify(
        spec(root, spec_version=spec_version),
        state,
        [observation],
        {"C1": evidence},
        artifact_ref=ARTIFACT,
        now=now,
        env_fingerprint=env_fingerprint,
    )


def context_for(record: EvidenceRecord, **overrides) -> EvidenceContext:
    payload = {"spec_version": record.spec_version, "env_fingerprint": record.env_fingerprint, "now": ANCHOR}
    payload.update(overrides)
    return EvidenceContext(**payload)


def gate(report, name: str):
    for item in report.gates:
        if item.gate == name:
            return item
    raise AssertionError(f"no gate {name} in {[item.gate for item in report.gates]}")


class StaleSpecTests(unittest.TestCase):
    """Control 1: proof gathered under a superseded spec cannot carry the new meaning."""

    def test_current_evidence_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            report = judgement(Path(directory), [record()])
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertEqual(gate(report, "Evidence Gate").status, "PASS")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_well_formed_evidence_from_an_older_spec_is_refused(self):
        """Same run, same artifact, same invocation, same content -- only the spec moved.

        Nothing else about this record is weak, which is what makes the refusal a
        statement about the spec binding rather than about the evidence's shape.
        """
        with tempfile.TemporaryDirectory() as directory:
            report = judgement(Path(directory), [record(spec_version=SUPERSEDED)])
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertEqual(gate(report, "Evidence Gate").status, "FAIL")
            self.assertIn(f"spec_version {SUPERSEDED}", gate(report, "Intent Gate").reason)
            self.assertNotIn(report.conclusion, (VerificationConclusion.PASS, VerificationConclusion.PASS_WITH_WARNINGS))
            # The refusal is named, not folded into "missing criterion evidence": never
            # gathered and gathered-then-refused are different faults with different
            # repairs, and the old model could only report the first one.
            self.assertIn("evidence-inadmissible:C1", report.blocking_items)
            self.assertNotIn("C1", report.blocking_items)


class EnvironmentDriftTests(unittest.TestCase):
    """Control 2: evidence recorded on another machine says nothing about this one."""

    def test_matching_fingerprint_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            report = judgement(Path(directory), [record()])
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_drifted_fingerprint_refuses_the_record(self):
        with tempfile.TemporaryDirectory() as directory:
            report = judgement(Path(directory), [record()], env_fingerprint=DRIFTED_FINGERPRINT)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("different environment fingerprint", gate(report, "Intent Gate").reason)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)
            verdict = assess(record(), context_for(record(), env_fingerprint=DRIFTED_FINGERPRINT))
            self.assertFalse(verdict.environment_compatible)
            self.assertTrue(verdict.scope_valid, "the record is well formed; only the machine moved")

    def test_drift_refuses_even_evidence_that_claims_to_be_content_addressed(self):
        """A mislabelled volatility must not become a way around the environment check.

        The classification is the producer's claim; the fingerprint comparison is not. A
        record that says "I am immutable" while naming a machine that is no longer here is
        refused anyway, because refusing is the only direction that cannot flatter the
        proposal under review.
        """
        immutable = record(locator="file:README.md", content_hash="a" * 64)
        self.assertEqual(immutable.volatility, EvidenceVolatility.CONTENT_ADDRESSED)
        verdict = assess(immutable, context_for(immutable, env_fingerprint=DRIFTED_FINGERPRINT))
        self.assertTrue(verdict.scope_valid)
        self.assertTrue(verdict.freshness_valid, "content-addressed proof has no clock to fail")
        self.assertFalse(verdict.admissible)


class VolatileExpiryTests(unittest.TestCase):
    """Control 3: a volatile observation past its bound asks for new evidence."""

    def test_expired_volatile_evidence_lowers_coverage_and_requests_more_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inside = record(volatility=EvidenceVolatility.VOLATILE_EXTERNAL, observed_at=ANCHOR - timedelta(seconds=30), max_age_s=60)
            self.assertEqual(judgement(root, [inside]).conclusion, VerificationConclusion.PASS)

            outside = record(volatility=EvidenceVolatility.VOLATILE_EXTERNAL, observed_at=ANCHOR - timedelta(hours=2), max_age_s=60)
            report = judgement(root, [outside])
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("volatile_external evidence is 7200s old, past its 60s bound", gate(report, "Intent Gate").reason)
            # Not REPAIR_REQUIRED: nothing about the change is wrong. The proof has to be
            # gathered again, and the runner's answer to that is to wait for input rather
            # than to block the run.
            self.assertEqual(report.conclusion, VerificationConclusion.MORE_EVIDENCE_REQUIRED)
            self.assertIn("evidence-inadmissible", report.coverage.blocking_checks)
            self.assertNotIn("C1", report.blocking_items, "an expired record is not a gap")

    def test_environment_bound_evidence_is_refused_by_the_fingerprint_and_not_the_clock(self):
        """§4's row for this class: 「时间是否影响 = 否」, trigger = fingerprint change.

        Recorded as a test because it is also the model's known cost (D-6): a year-old
        environment observation stays admissible while the digest is unchanged, so the
        digest is the whole defence. If the clock ever starts aging this class again, this
        test says so out loud instead of the ADR quietly drifting.
        """
        year_old = record(observed_at=ANCHOR - timedelta(days=365))
        self.assertEqual(year_old.volatility, EvidenceVolatility.ENVIRONMENT_BOUND)
        verdict = assess(year_old, context_for(year_old, now=ANCHOR + timedelta(days=400)))
        self.assertTrue(verdict.freshness_valid)
        self.assertFalse(assess(year_old, context_for(year_old, env_fingerprint=DRIFTED_FINGERPRINT)).admissible)

    def test_volatile_evidence_without_a_timestamp_is_refused_not_assumed_current(self):
        """The fail-open default was half the original defect; a second one is not allowed."""
        with self.assertRaises(ValidationError):
            EvidenceRecord(
                evidence_id="ev-adr0036",
                run_id=RUN_ID,
                source="read_file",
                locator="inv:read-README",
                artifact_ref=ARTIFACT,
                criterion_id="C1",
                invocation_id=OBSERVATION_ID,
                volatility=EvidenceVolatility.VOLATILE_EXTERNAL,
                spec_version=CURRENT_SPEC_VERSION,
                env_fingerprint=authority_fingerprint(),
            )


class ContentAddressedImmunityTests(unittest.TestCase):
    """Control 4: a hash does not rot because a year went by."""

    def _anchored(self, root: Path) -> EvidenceRecord:
        """A record whose hash really matches the artifact on disk.

        The file has to exist with that content, because the verifier checks it: a
        fabricated hash would produce an evidence-drift warning, and then this test would
        be measuring the Final Goal Gate's hash comparison instead of the clock.
        """
        (root / "README.md").write_text("veritas\n", encoding="utf-8")
        digest = hashlib.sha256((root / "README.md").read_bytes()).hexdigest()
        return record(locator="file:README.md", content_hash=digest, observed_at=ANCHOR - timedelta(days=365))

    def test_immutable_evidence_survives_an_arbitrary_amount_of_elapsed_time(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            anchored = self._anchored(root)
            self.assertEqual(anchored.volatility, EvidenceVolatility.CONTENT_ADDRESSED)
            self.assertEqual(anchored.observed_at, (ANCHOR - timedelta(days=365)).isoformat())
            report = judgement(root, [anchored], now=ANCHOR + timedelta(days=400))
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertEqual([], report.warnings, "an unexpired record must not add a disclosure either")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_the_same_record_declared_volatile_does_expire(self):
        """The immunity follows the volatility class, not the record's shape.

        Without this control the test above could be satisfied by a module that ignores
        the clock for everything -- the same bug wearing the opposite sign.
        """
        otherwise_identical = record(
            locator="file:README.md",
            content_hash="a" * 64,
            volatility=EvidenceVolatility.VOLATILE_EXTERNAL,
            observed_at=ANCHOR - timedelta(days=365),
            max_age_s=3600,
        )
        verdict = assess(otherwise_identical, context_for(otherwise_identical, now=ANCHOR + timedelta(days=400)))
        self.assertTrue(verdict.spec_compatible)
        self.assertFalse(verdict.freshness_valid)
        self.assertIn("past its 3600s bound", verdict.rejection)


class HistoricalMigrationTests(unittest.TestCase):
    """The v1 path: readable history, and re-observation as the only promotion."""

    def test_older_spec_records_are_labelled_historical_and_stay_visible(self):
        stale = record(spec_version=SUPERSEDED)
        admitted = partition({"C1": [stale]}, context_for(stale, spec_version=CURRENT_SPEC_VERSION))
        self.assertEqual(admitted.admissible["C1"], [])
        self.assertEqual(admitted.historical, ["C1/ev-adr0036"])
        self.assertIn("needs re-observation", admitted.refusal_report[0])

    def test_re_observation_is_the_promotion_path_and_nothing_short_of_it(self):
        """A record stamped under the current spec is accepted; the old one is not moved.

        There is deliberately no API that rewrites ``spec_version``, and this asserts the
        absence rather than trusting it: promoting a record by editing a field is exactly
        the "migration" that would leave the defect in place behind a changed default.
        """
        stale = record(spec_version=SUPERSEDED)
        context = context_for(stale, spec_version=CURRENT_SPEC_VERSION)
        self.assertFalse(assess(stale, context).admissible)
        self.assertTrue(assess(record(), context).admissible)
        module = __import__("veritas.evidence_validity", fromlist=["x"])
        promotions = [name for name in vars(module) if name.startswith(("migrate", "promote", "upgrade", "bump"))]
        self.assertEqual([], promotions)

    def test_a_v1_task_still_verifies_against_its_own_evidence(self):
        """What is refused is the mismatch, never the age of the number.

        A v1 spec is internally consistent and loadable, so its own v1 evidence is
        admissible against it -- otherwise a version bump would silently invalidate every
        archived task that has not been re-run, which is strictness that reads as safety.
        """
        with tempfile.TemporaryDirectory() as directory:
            report = judgement(Path(directory), [record(spec_version=SUPERSEDED)], spec_version=SUPERSEDED)
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)


class DisplayLayerSeparationTests(unittest.TestCase):
    """ADR-0028 decision 7: a display TTL never extends authority, and vice versa."""

    def test_the_authority_module_imports_nothing_from_the_display_layer(self):
        """Structural, because the behavioural version of this fails only slowly.

        ``ProjectionFreshness`` and ``DEFAULT_PROJECTION_TTL_S`` govern how long a drawing
        may stand. If the authority evaluation ever read them, a repaint interval would
        decide whether a proof counts.
        """
        source = inspect.getsource(__import__("veritas.evidence_validity", fromlist=["x"]))
        imported: list[str] = []
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        forbidden = [name for name in imported if any(part in name for part in ("desktop", "projection", "tui", "gui"))]
        self.assertEqual([], forbidden, f"authority must not depend on display: {forbidden}")

    def test_the_display_ttl_does_not_reach_the_evidence_bound(self):
        """An evidence bound is declared per record; a repaint budget is a module constant.

        §9 forbids a global ``max_age`` on the authority side partly because the display
        layer already has one: if the two ever shared a number, a UI refresh interval would
        start deciding which proof counts -- and an evidence bound would start changing how
        often the desktop repaints.
        """
        from veritas.desktop import projections_v2

        module = __import__("veritas.evidence_validity", fromlist=["x"])
        self.assertEqual(30, projections_v2.DEFAULT_PROJECTION_TTL_S)
        shared_numbers = [name for name in vars(module) if "TTL" in name.upper() or "MAX_AGE" in name.upper()]
        self.assertEqual([], shared_numbers)

    def test_evidence_carries_no_drawing_clock(self):
        """The two layers stay tellable apart by their fields, not just their imports."""
        self.assertFalse(
            {"ttl_s", "captured_at", "freshness", "fresh"} & set(EvidenceRecord.model_fields),
            "evidence must not carry a display's clock, nor a claim about its own trust",
        )
        self.assertTrue({"volatility", "spec_version", "env_fingerprint", "observed_at"} <= set(EvidenceRecord.model_fields))


class OneCentralDecisionTests(unittest.TestCase):
    """「不要让 11 道 gate 各自复制 freshness 判断」is a structural requirement.

    Behavioural tests cannot see a second copy of the rule appearing in a ninth gate: both
    copies can answer correctly on every fixture while disagreeing on a case nobody thought
    to write. The pre-fix state was exactly that -- a freshness question asked by one gate
    and not asked by ten -- so this asserts the shape instead of trusting a code review:
    the verifier asks the central evaluation once, and no gate reaches past it into the
    bindings that evaluation alone interprets.
    """

    #: The bindings the central evaluation owns. A gate reading one of these is a gate
    #: re-deciding admissibility by hand.
    OWNED_BINDINGS = {
        "volatility", "observed_at", "max_age_s", "env_fingerprint",
        "scope_valid", "spec_compatible", "environment_compatible", "freshness_valid",
    }

    @staticmethod
    def calls(source: str) -> list[str]:
        return [
            node.func.id
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in {"partition", "assess"}
        ]

    @staticmethod
    def bindings_read(source: str) -> set[str]:
        return {node.attr for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Attribute)}

    def test_the_verifier_asks_the_central_question_once(self):
        self.assertEqual(["partition"], self.calls(inspect.getsource(verifier_module)),
                         "admissibility must be decided once, upstream of every gate")

    def test_no_gate_re_reads_the_bindings_the_evaluation_owns(self):
        self.assertEqual(set(), self.bindings_read(inspect.getsource(verifier_module)) & self.OWNED_BINDINGS)

    def test_the_guard_would_notice_a_second_copy(self):
        """Reverse control: an absence assertion that cannot fail is not a guard.

        A ninth gate is made to ask the same question by hand -- reading the volatility and
        the timestamp, and re-calling the partition helper -- and both assertions above have
        to flip on nothing but that edit.
        """
        mutated = inspect.getsource(verifier_module).replace(
            "    def _syntax_gate(",
            "    def _duplicated_probe(self, record):\n"
            "        return partition(record) and (record.volatility, record.observed_at)\n\n"
            "    def _syntax_gate(",
            1,
        )
        self.assertNotIn("def _duplicated_probe", inspect.getsource(verifier_module))
        self.assertIn("def _duplicated_probe", mutated)
        self.assertEqual(["partition", "partition"], self.calls(mutated))
        self.assertEqual({"observed_at", "volatility"}, self.bindings_read(mutated) & self.OWNED_BINDINGS)


if __name__ == "__main__":
    unittest.main()
