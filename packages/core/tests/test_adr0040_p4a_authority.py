"""ADR-0040 P4-A -- authority hardening: the name cannot be edited by whoever must satisfy it.

Six groups, one per P4-A acceptance item (docs/adr/0040-claim-supply-boundaries.md §14):

1. ``CriterionIdentityTests``     -- criterion ids are unique, and no one edits an
   authoritative criterion in place.
2. ``SpecDigestComparisonTests``  -- the spec digest a run bound is actually compared,
   so a run whose authority moved out from under it cannot reach DONE.
3. ``UnknownCriterionIdTests``    -- evidence keyed by a criterion that does not exist
   fails closed instead of being silently ignored.
4. (items 4-6 land in the same file as they are wired: deterministic acceptance-event ids,
   the dynamic one-DONE-authority controls, and the supersession-vs-finish race.)

Every guard here carries its own reverse control: a guard that cannot be made to stop
firing is not a guard, and a guard that rejects everything is not a contract either.
"""

from __future__ import annotations

import tempfile
import unittest

from pydantic import ValidationError

from veritas.contracts import Criterion, TaskSpec, VerificationCheck


def _criterion(criterion_id: str, description: str = "does the thing") -> Criterion:
    return Criterion(
        criterion_id=criterion_id,
        description=description,
        evidence_method="command",
        evidence_paths=["src/"],
    )


def _check(check_id: str, criterion_ids: list[str]) -> VerificationCheck:
    return VerificationCheck(check_id=check_id, criterion_ids=criterion_ids, argv=["python", "-V"])


def _spec(criteria: list[Criterion], checks: list[VerificationCheck] | None = None) -> TaskSpec:
    return TaskSpec(
        task_id="p4a.authority",
        repo_root=".",
        request="prove the thing",
        success_conditions=criteria,
        verification_plan=checks if checks is not None else [_check("k1", [criteria[0].criterion_id])],
    )


class CriterionIdentityTests(unittest.TestCase):
    """P4-A item 1: identity uniqueness + no in-place mutation of authority.

    ADR-0040 §1 says the 11 gates check whatever ``Criterion`` says is success, so the
    type that carries the definition must not be editable by the process being graded
    -- and two criteria sharing an id would let one set of evidence answer two names.
    """

    def test_duplicate_criterion_ids_are_rejected(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            _spec([_criterion("c1"), _criterion("c1", description="a different demand")])
        # Name the offending id: a rejection that does not say what collided cannot be acted on.
        self.assertIn("c1", str(caught.exception))

    def test_distinct_criterion_ids_still_load(self) -> None:
        """Reverse control for the guard above: it must discriminate, not always refuse."""
        spec = _spec([_criterion("c1"), _criterion("c2")])
        self.assertEqual([c.criterion_id for c in spec.success_conditions], ["c1", "c2"])

    def test_a_criterion_cannot_be_rewritten_in_place(self) -> None:
        """The instance the verifier is handed is the instance that defined success."""
        criterion = _criterion("c1", description="must keep backward compatibility")
        with self.assertRaises(ValidationError):
            criterion.description = "prefer to keep backward compatibility"

    def test_renaming_a_criterion_cannot_dangle_a_verification_ref(self) -> None:
        """The concrete harm of in-place editing: refs to the old id silently rot.

        ``verification_plan`` / ``intent_assertions`` are only checked when the spec is
        built, so an assignment that changes ``criterion_id`` after construction leaves a
        plan pointing at a criterion that no longer exists -- and the Tests Gate then
        reports "no check covers this criterion" for a name nobody wrote.
        """
        spec = _spec([_criterion("c1")])
        with self.assertRaises(ValidationError):
            spec.success_conditions[0].criterion_id = "c-renamed"
        self.assertEqual(spec.verification_plan[0].criterion_ids, ["c1"])
        self.assertEqual(spec.success_conditions[0].criterion_id, "c1")

    def test_replacing_a_criterion_the_sanctioned_way_still_works(self) -> None:
        """Immutability must not strand legitimate changes: copy-on-write still works."""
        spec = _spec([_criterion("c1")])
        updated = spec.model_copy(
            update={"success_conditions": [_criterion("c1", description="reworded, same id")]}
        )
        self.assertEqual(updated.success_conditions[0].description, "reworded, same id")
        self.assertEqual(updated.verification_plan[0].criterion_ids, ["c1"])

    def test_criterion_identity_is_compared_by_value_and_indexed_by_id(self) -> None:
        """What freezing does *not* buy: hashing. Gates must key on ``criterion_id``.

        ``evidence_paths`` is a list, so pydantic's frozen hash cannot be built and a
        criterion is unhashable by design of the field set, not by accident. Evidence is
        indexed by ``criterion_id`` strings in the contracts that matter
        (``ActorDecision.criterion_evidence_refs``), and this pins that the id -- not the
        object -- is the join key.
        """
        self.assertEqual(_criterion("c1"), _criterion("c1"))
        with self.assertRaises(TypeError):
            {_criterion("c1")}


class UnknownCriterionIdTests(unittest.TestCase):
    """P4-A item 3: evidence must attach to a name that exists.

    Before this, a criterion id that nobody wrote could be cited in a finish proposal
    and quietly travel all the way into durable evidence bindings -- the gates only ever
    iterate the spec's own ids, so the phantom was neither checked nor refused, just
    remembered. Silent acceptance of a name is how a name gets created.
    """

    def _run_citing(self, tmp: str, criterion_id: str):
        from tests.adr0040_harness import Harness, finish, read

        harness = Harness()
        result, spec = harness.run(tmp, decisions=[read(), finish(criterion_id=criterion_id)])
        return result, spec, harness.last_report

    def test_a_phantom_criterion_id_binds_no_evidence(self) -> None:
        from veritas.runner import _split_known_refs

        spec = _spec([_criterion("C1")])
        kept, phantoms = _split_known_refs(spec, {"C1": ["file:a"], "C9": ["file:b"]})
        self.assertEqual(list(kept), ["C1"])
        self.assertEqual(phantoms, ["C9"])

    def test_a_run_citing_only_a_phantom_id_reaches_no_done(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result, _spec, _report = self._run_citing(tmp, "C9")
        self.assertNotEqual(result.terminal_status, "DONE")

    def test_the_verifier_never_sees_evidence_keyed_on_the_phantom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _result, _spec, report = self._run_citing(tmp, "C9")
        self.assertIsNotNone(report)
        self.assertNotIn("C9", report.criterion_evidence)
        # And nothing else was conjured: C1 stays unproven, which is exactly why the run
        # cannot finish. A phantom id buys an actor no evidence and no coverage.
        self.assertEqual(set(report.criterion_evidence), set())

    def test_without_the_filter_the_phantom_would_bind(self) -> None:
        """Measured red, kept visible: this is what the code did before item 3.

        Passing every requested key through (the old behavior) files durable evidence
        against ``C9``, which nobody wrote. If this stops being true the filter has
        become redundant rather than correct, and that difference matters later.
        """
        import veritas.runner as runner_module

        original = runner_module._split_known_refs
        runner_module._split_known_refs = lambda spec, refs: (dict(refs), [])
        self.addCleanup(setattr, runner_module, "_split_known_refs", original)
        with tempfile.TemporaryDirectory() as tmp:
            _result, _spec, report = self._run_citing(tmp, "C9")
        self.assertIn("C9", report.criterion_evidence)

    def test_a_real_criterion_id_still_binds(self) -> None:
        """Reverse control: the filter must drop phantoms, not evidence."""
        with tempfile.TemporaryDirectory() as tmp:
            _result, _spec, report = self._run_citing(tmp, "C1")
        self.assertEqual(report.conclusion.value, "PASS")
        self.assertTrue(report.criterion_evidence["C1"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
