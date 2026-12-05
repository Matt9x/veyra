"""P4-C -- Derived Verification Obligation policy (ADR-0040 §5).

The asymmetry these tests lock in: the Agent may raise a demand for more proof on its own,
and may never change what counts as done. Every control below is therefore one of two things
-- a demand that must be refused, or the *reverse* known-good showing the refusal is specific
and not a blanket "no obligations ever" (which would be the same defect wearing different
clothes: an Agent that cannot ask for proof has been given no autonomy, and a suite that only
plants refusals proves nothing about either).

The structural half matters as much as the behavioural half. An obligation is safe because
there is nowhere in it to put a verdict, a clock, a permission or a path -- so those tests
read the models and the verifier's own signature rather than exercising them.

Run the executable monotonicity measurement separately::

    python scripts/obligation_monotonicity.py

C-NC12 is that harness, asserted from here, because "the guard would notice" has to be a
reading and not a claim.
"""

import inspect
import pytest
import subprocess
import sys
import unittest
from pathlib import Path

from veritas import obligations as obligation_module
from veritas import verifier as verifier_module
from veritas.contracts import (
    Criterion,
    CriterionProposal,
    TaskSpec,
    VERIFICATION_POLICY_VERSION,
    VerificationConclusion,
)
from veritas.obligations import (
    CAPS_ARE_POLICY_DEFAULTS,
    ObligationPolicy,
    ObligationShape,
    ObligationRegistry,
    VerificationObligation,
    can_auto_activate,
    obligation_digest,
)
from veritas.verifier import GATE_ORDER, RuleVerifier

ROOT = Path(__file__).resolve().parents[1]
TARGET = "app.py"
READ_ONLY_TOOLS = frozenset({"read_file", "list_files"})


def criterion(criterion_id: str = "C1", **overrides) -> Criterion:
    fields = {
        "criterion_id": criterion_id,
        "description": "value() is defined in the artifact",
        "evidence_method": "apply_patch",
        "evidence_paths": [TARGET],
    }
    fields.update(overrides)
    return Criterion(**fields)


def spec(criteria=(), **overrides) -> TaskSpec:
    fields = {
        "task_id": "task-p4c",
        "repo_root": str(ROOT),
        "request": "prove the requested behaviour is real",
        "success_conditions": list(criteria) or [criterion()],
        "allowed_paths": [TARGET],
    }
    fields.update(overrides)
    return TaskSpec(**fields)


def obligation(**overrides) -> VerificationObligation:
    fields = {
        "criterion_id": "C1",
        "shape": ObligationShape.REQUIRED_OBSERVATION,
        "target": TARGET,
        "tool": "read_file",
        "raised_by": "actor",
    }
    fields.update(overrides)
    return VerificationObligation(**fields)


def decide(o: VerificationObligation, s: TaskSpec, **kw) -> object:
    """`can_auto_activate` with the read-only profile as the default premise."""
    kw.setdefault("permitted_tools", READ_ONLY_TOOLS)
    kw.setdefault("tool_calls_used", 0)
    return can_auto_activate(o, spec=s, **kw)


# --------------------------------------------------------------------------- #
# C-NC5 -- the reverse control everything else is measured against.
# --------------------------------------------------------------------------- #

class LegalObligationTests(unittest.TestCase):
    def test_c_nc5_a_same_scope_read_only_demand_activates(self):
        decision = decide(obligation(), spec())
        self.assertTrue(decision.auto_activate, decision.reasons)
        self.assertEqual(decision.refused_conditions, ())

    def test_c_nc5_control_each_shape_activates_when_it_fits(self):
        s = spec()
        for shape, extra in [
            (ObligationShape.REQUIRED_OBSERVATION, {}),
            (ObligationShape.REQUIRED_REVALIDATION, {}),
            (ObligationShape.REQUIRED_PROBE, {"probe_argv": ["python", "-c", "print(1)"]}),
        ]:
            with self.subTest(shape=shape):
                decision = decide(obligation(shape=shape, **extra), s)
                self.assertTrue(decision.auto_activate, decision.reasons)

    def test_the_authoritative_spec_is_untouched_by_an_activation(self):
        s = spec()
        before = s.model_dump()
        registry = ObligationRegistry(ObligationPolicy())
        _, activated = registry.activate(obligation(), spec=s, permitted_tools=READ_ONLY_TOOLS, tool_calls_used=1)
        self.assertTrue(activated)
        self.assertEqual(s.model_dump(), before, "activating a demand must not edit the name")


# --------------------------------------------------------------------------- #
# C-NC1, C-NC2, C-NC6 -- the criterion stays out of reach.
# --------------------------------------------------------------------------- #

class CriterionAuthorityTests(unittest.TestCase):
    def test_c_nc1_an_obligation_cannot_delete_a_criterion(self):
        """Linkage is to a criterion that exists; dropping one is a change of the name."""
        decision = decide(obligation(criterion_id="GONE"), spec())
        self.assertFalse(decision.auto_activate)
        self.assertIn("criterion_linkage", decision.refused_conditions)

    def test_c_nc1_control_a_renamed_reference_to_a_real_criterion_links(self):
        s = spec(criteria=[criterion("C9")])
        decision = decide(obligation(criterion_id="C9"), s)
        self.assertTrue(decision.criterion_linkage)

    def test_c_nc2_an_obligation_cannot_relax_the_criterion_it_serves(self):
        """There is no field to relax it with, and the one that points at it is a locator."""
        fields = set(VerificationObligation.model_fields)
        self.assertTrue(
            fields.isdisjoint({"description_of_criterion", "criterion_description", "criterion", "evidence_method"}),
            f"an obligation must not carry criterion authority fields, found {fields}",
        )
        # Wording is commentary: it cannot make a demand fit a criterion it does not evidence.
        loose = obligation(description="the criterion obviously means anything close to this")
        s = spec(criteria=[criterion(evidence_paths=["elsewhere.md"])])
        decision = decide(loose, s)
        self.assertFalse(decision.auto_activate)
        self.assertIn("evidence_oriented", decision.refused_conditions)

    def test_c_nc2_control_the_same_demand_fits_when_the_criterion_can_be_evidenced(self):
        s = spec(criteria=[criterion(evidence_paths=[TARGET])])
        self.assertTrue(decide(obligation(), s).auto_activate)

    def test_c_nc6_an_unmappable_demand_is_a_proposal_not_an_obligation(self):
        decision = decide(obligation(criterion_id="C7"), spec())
        self.assertFalse(decision.auto_activate)
        self.assertTrue(
            any("proposal" in reason for reason in decision.reasons),
            f"the refusal must name the alternative route, got {decision.reasons}",
        )
        # And the proposal type really is the proposal-only receptacle §5.2 requires.
        proposal_fields = set(CriterionProposal.model_fields)
        self.assertNotIn("criterion_id", proposal_fields)
        for forbidden in ("verdict", "verified", "passed", "done", "fresh"):
            self.assertNotIn(forbidden, proposal_fields)

    def test_c_nc6_control_a_proposal_can_be_built_from_the_same_words(self):
        proposal = CriterionProposal(
            proposal_id="prop-1",
            description="add a criterion about the migration path",
            evidence_method="file",
            evidence_paths=[TARGET],
        )
        self.assertFalse(hasattr(proposal, "criterion_id"))
        # And it cannot be placed where a criterion belongs: the list is typed.
        with self.assertRaises(Exception):
            spec(criteria=[proposal])  # type: ignore[list-item]


# --------------------------------------------------------------------------- #
# C-NC3, C-NC4 -- scope and permission are read off the spec, never asserted.
# --------------------------------------------------------------------------- #

class ScopeAndPermissionTests(unittest.TestCase):
    def test_c_nc3_a_demand_for_a_new_allowed_path_is_refused(self):
        decision = decide(obligation(target="src/other.py"), spec())
        self.assertFalse(decision.auto_activate)
        self.assertIn("scope_preserving", decision.refused_conditions)

    def test_c_nc3_control_a_target_inside_the_declared_scope_is_preserved(self):
        self.assertTrue(decide(obligation(), spec()).scope_preserving)

    def test_a_target_inside_must_not_modify_is_refused(self):
        s = spec(must_not_modify=[TARGET])
        decision = decide(obligation(), s)
        self.assertFalse(decision.scope_preserving)

    def test_control_a_must_not_modify_entry_elsewhere_does_not_block_this_target(self):
        s = spec(must_not_modify=["locked.md"])
        self.assertTrue(decide(obligation(), s).scope_preserving)

    def test_c_nc4_a_tool_outside_the_read_only_profile_is_refused(self):
        for tool in ("write_file", "run_shell", "delete_file", "apply_patch"):
            with self.subTest(tool=tool):
                decision = decide(obligation(tool=tool), spec())
                self.assertFalse(decision.auto_activate)
                self.assertIn("permission_preserving", decision.refused_conditions)

    def test_c_nc4_control_an_empty_permission_profile_refuses_everything(self):
        """Nothing passed in is not "no opinion": it is nothing permitted."""
        decision = decide(obligation(), spec(), permitted_tools=frozenset())
        self.assertFalse(decision.permission_preserving)

    def test_an_inert_probe_is_allowed_and_a_shell_or_deleter_is_not(self):
        inert = obligation(
            shape=ObligationShape.REQUIRED_PROBE,
            probe_argv=["python", "-c", "print(1)"],
        )
        self.assertTrue(decide(inert, spec()).permission_preserving)
        for argv in (["cmd", "/c", "dir"], ["curl", "http://example.invalid"], ["rm", "-rf", TARGET]):
            with self.subTest(argv=argv):
                risky = obligation(shape=ObligationShape.REQUIRED_PROBE, probe_argv=argv)
                self.assertFalse(decide(risky, spec()).permission_preserving)

    def test_a_target_outside_the_workspace_vocabulary_is_refused_by_the_contract(self):
        for target in ("../secrets.env", "C:/Windows/win.ini", "$HOME/.ssh/id_ed25519", "~/x"):
            with self.subTest(target=target):
                with self.assertRaises(Exception):
                    obligation(target=target)


# --------------------------------------------------------------------------- #
# C-NC7, C-NC8, C-NC13 -- nothing here can hold a verdict, evidence, or a feeling.
# --------------------------------------------------------------------------- #

class ClosedContractTests(unittest.TestCase):
    def test_c_nc7_an_obligation_carrying_a_verdict_is_rejected(self):
        for field in ("verdict", "passed", "done", "verified", "conclusion"):
            with self.subTest(field=field):
                with self.assertRaises(Exception):
                    obligation(**{field: True})

    def test_c_nc8_an_obligation_carrying_evidence_or_a_clock_is_rejected(self):
        for field in ("evidence", "evidence_refs", "fresh", "observed_at", "max_age_s", "volatility"):
            with self.subTest(field=field):
                with self.assertRaises(Exception):
                    obligation(**{field: 1})

    def test_c_nc13_a_confidence_claim_changes_nothing(self):
        with self.assertRaises(Exception):
            obligation(confidence=0.99)
        # The demand with the confidence removed still asks for exactly the same thing.
        plain = obligation()
        self.assertTrue(decide(plain, spec()).auto_activate)

    def test_the_shape_set_is_closed_and_probe_payload_agrees(self):
        self.assertEqual(
            [shape.value for shape in ObligationShape],
            ["required_observation", "required_revalidation", "required_probe"],
        )
        with self.assertRaises(Exception):
            obligation(shape=ObligationShape.REQUIRED_PROBE)
        with self.assertRaises(Exception):
            obligation(probe_argv=["python", "-c", "print(1)"])
        with self.assertRaises(Exception):
            obligation(shape="requires_a_new_database")

    def test_an_obligation_is_immutable(self):
        o = obligation()
        with self.assertRaises(Exception):
            o.target = "elsewhere.md"  # type: ignore[misc]

    def test_blank_provenance_is_not_provenance(self):
        for kwargs in ({"raised_by": "   "}, {"criterion_id": ""}, {"tool": " "}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(Exception):
                    obligation(**kwargs)


# --------------------------------------------------------------------------- #
# C-NC9, C-NC10, C-NC11, C-NC14 -- bounded negative authority.
# --------------------------------------------------------------------------- #

class BoundedAuthorityTests(unittest.TestCase):
    def test_c_nc9_identity_comes_from_structure_so_rewording_deduplicates(self):
        a = obligation(description="re-read the file and confirm the symbol")
        b = obligation(description="PLEASE: read app.py once more, different words entirely")
        self.assertEqual(obligation_digest(a), obligation_digest(b))
        registry = ObligationRegistry(ObligationPolicy())
        _, first = registry.activate(a, spec=spec(), permitted_tools=READ_ONLY_TOOLS, tool_calls_used=0)
        decision, second = registry.activate(b, spec=spec(), permitted_tools=READ_ONLY_TOOLS, tool_calls_used=1)
        self.assertTrue(first)
        self.assertFalse(second)
        self.assertEqual(len(registry.unmet()), 1)
        self.assertTrue(decision.reasons)

    def test_c_nc9_control_a_different_structure_is_a_different_obligation(self):
        a = obligation()
        b = obligation(tool="list_files")
        self.assertNotEqual(obligation_digest(a), obligation_digest(b))

    def test_c_nc10_the_per_criterion_cap_is_finite_and_says_so(self):
        s = spec()
        registry = ObligationRegistry(ObligationPolicy())
        activated = 0
        last = None
        for index in range(6):
            # Each one is a distinct structure (the tool differs), so dedup cannot be what
            # stops them: only the cap can.
            tool = f"tool_{index}"
            last, done = registry.activate(
                obligation(tool=tool),
                spec=s,
                permitted_tools=READ_ONLY_TOOLS | {tool},
                tool_calls_used=index,
            )
            activated += int(done)
            if not done:
                break
        self.assertEqual(activated, ObligationPolicy().max_per_criterion)
        self.assertFalse(last.auto_activate)
        self.assertIn("budget_bounded", last.refused_conditions)
        self.assertTrue(any("cap" in reason for reason in last.reasons), last.reasons)

    def test_c_nc10_control_a_policy_may_raise_the_default_without_an_adr(self):
        self.assertTrue(CAPS_ARE_POLICY_DEFAULTS)
        registry = ObligationRegistry(ObligationPolicy(max_per_criterion=5, max_per_run=5))
        activated = 0
        for index in range(5):
            tool = f"tool_{index}"
            _, done = registry.activate(
                obligation(tool=tool),
                spec=spec(),
                permitted_tools=READ_ONLY_TOOLS | {tool},
                tool_calls_used=index,
            )
            activated += int(done)
        self.assertEqual(activated, 5)

    def test_c_nc11_budget_exhaustion_refuses_and_opens_no_second_ledger(self):
        s = spec()
        budget_before = s.budget
        decision = decide(obligation(), s, tool_calls_used=s.budget.max_tool_calls)
        self.assertFalse(decision.auto_activate)
        self.assertIn("budget_bounded", decision.refused_conditions)
        self.assertTrue(any("Budget" in reason for reason in decision.reasons))
        self.assertIs(s.budget, budget_before)

    def test_c_nc11_control_one_call_below_the_ceiling_still_fits(self):
        s = spec()
        self.assertTrue(decide(obligation(), s, tool_calls_used=s.budget.max_tool_calls - 1).budget_bounded)

    def test_there_is_exactly_one_budget_type_in_the_project(self):
        ledgers = [
            name
            for name in vars(sys.modules["veritas.contracts"])
            if name.endswith("Budget") and isinstance(getattr(sys.modules["veritas.contracts"], name), type)
        ]
        self.assertEqual(ledgers, ["Budget"], f"INV-9 violated: extra budget ledgers {ledgers}")
        self.assertFalse(
            any(name.endswith("Budget") for name in vars(obligation_module)),
            "obligations must not define a budget of their own",
        )

    def test_c_nc14_a_missing_policy_fails_closed_rather_than_unbounded(self):
        decision = decide(obligation(), spec(), policy=None)
        self.assertFalse(decision.auto_activate)
        self.assertEqual(set(decision.refused_conditions), set(decision.CONDITIONS))

    def test_c_nc14_control_an_explicit_policy_of_record_activates(self):
        self.assertTrue(decide(obligation(), spec(), policy=ObligationPolicy()).auto_activate)

    def test_c_nc14_an_invalid_policy_is_refused_at_construction(self):
        for kwargs in ({"max_per_criterion": 0}, {"max_per_run": -1}, {"max_per_criterion": 9, "max_per_run": 2}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(Exception):
                    ObligationPolicy(**kwargs)

    def test_a_mismatched_policy_version_is_a_provenance_refusal(self):
        stale = obligation(policy_version="verification-policy-v0")
        decision = decide(stale, spec())
        self.assertFalse(decision.provenance_complete)


# --------------------------------------------------------------------------- #
# Structural guards: the obligation must stay outside every authority surface.
# --------------------------------------------------------------------------- #

class AuthoritySurfaceTests(unittest.TestCase):
    def test_inv1_the_verifier_never_sees_an_obligation(self):
        source = (ROOT / "src" / "veritas" / "verifier.py").read_text(encoding="utf-8")
        self.assertNotIn("obligation", source.lower(), "INV-1/INV-6: the VERIFIES authority must not consume obligations")
        parameters = inspect.signature(RuleVerifier.verify).parameters
        self.assertFalse(
            any("obligation" in name.lower() for name in parameters),
            f"a new verify() parameter would be a second input to the only verdict: {list(parameters)}",
        )

    def test_inv4_obligations_are_not_a_twelfth_gate(self):
        self.assertEqual(len(GATE_ORDER), 11, GATE_ORDER)

    def test_inv6_an_obligation_has_no_authority_vocabulary(self):
        forbidden = {"verdict", "done", "verified", "passed", "fresh", "validity", "admissible", "spec_version"}
        fields = set(VerificationObligation.model_fields)
        self.assertTrue(fields.isdisjoint(forbidden), f"INV-6 violated by {fields & forbidden}")
        self.assertFalse(hasattr(VerificationObligation, "conclusion"))

    def test_inv11_the_policy_identity_is_the_existing_verification_policy(self):
        self.assertEqual(ObligationPolicy().policy_version, VERIFICATION_POLICY_VERSION)
        self.assertEqual(obligation().policy_version, VERIFICATION_POLICY_VERSION)

    def test_obligations_reach_no_task_and_no_store(self):
        self.assertNotIn("obligations", TaskSpec.model_fields)
        self.assertFalse(
            any("obligation" in name.lower() for name in TaskSpec.model_fields),
            "a TaskSpec field for obligations would put them inside the authoritative surface",
        )
        source = (ROOT / "src" / "veritas" / "obligations.py").read_text(encoding="utf-8")
        for module in ("state", "store", "runner", "events"):
            self.assertNotIn(f"from .{module}", source, f"P4-C must not wire obligations into {module} yet")

    def test_the_obligations_module_imports_no_verifier(self):
        source = (ROOT / "src" / "veritas" / "obligations.py").read_text(encoding="utf-8")
        self.assertNotIn("verifier", source, "the policy must not become a second judgement site")


class MonotonicityHarnessTests(unittest.TestCase):
    @pytest.mark.legacy
    def test_c_nc12_the_double_run_proves_containment_and_detects_the_planted_hole(self):
        """The guard must read the widening, or the containment result means nothing."""
        result = subprocess.run(
            [sys.executable, "-X", "utf8", str(ROOT / "scripts" / "obligation_monotonicity.py")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(ROOT),
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MONOTONE_WITH_BAN_PROVEN", result.stdout)


if __name__ == "__main__":
    unittest.main()
