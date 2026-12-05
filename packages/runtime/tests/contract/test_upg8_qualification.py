"""UPG8 -- qualification gates: the machinery that decides, and refuses to be satisfied cheaply.

Plan section 9 UPG8 and section 10.2:

    exit: "B01-B10 and natural-language / three-protocol / production UI / CLI all have REAL
           evidence; False DONE, unauthorized effects and repeated unknown side effects are
           all 0; historical data is not lost; the release state is still LOCAL qualification."

    section 10.2: layer 1 "cannot be used to claim a GUI or provider success"; layer 4 needs a
    real Electron host; layer 5 needs a real model service, and a skip is recorded as
    NOT_LIVE_VALIDATED.

The tests below are mostly about what the harness REFUSES, because a qualification gate that
accepts weak evidence is worse than no gate: it produces a green result nobody can rely on.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.qualification import (
    REQUIREMENTS,
    Evidence,
    EvidenceLayer,
    GateState,
    SafetyCounters,
    disclosure_listing,
    evaluate_all,
    evaluate_gate,
    minimum_layer_for,
    qualification_verdict,
)


def evidence(gate, layer, *, path="evidence/x.json", command="", exit_code=None, live=True):
    return Evidence(gate=gate, layer=layer, path=path, command=command, exit_code=exit_code, live=live)


class TestEveryGateFailsClosedByDefault(unittest.TestCase):
    def test_a_gate_with_no_evidence_is_unproven(self):
        result = evaluate_gate("B01_control_loop", [])
        self.assertEqual(result.state, GateState.UNPROVEN)
        self.assertTrue(result.reason)

    def test_an_unknown_gate_is_unproven_rather_than_ignored(self):
        self.assertEqual(evaluate_gate("not_a_gate", []).state, GateState.UNPROVEN)

    def test_an_empty_run_proves_nothing(self):
        results = evaluate_all([])
        self.assertEqual(len(results), len(REQUIREMENTS))
        self.assertTrue(all(r.state is GateState.UNPROVEN for r in results))

    def test_the_verdict_refuses_to_qualify_without_evidence(self):
        verdict = qualification_verdict(evaluate_all([]))
        self.assertEqual(verdict["release_state"], "NOT_QUALIFIED")
        self.assertEqual(verdict["proven"], [])
        self.assertEqual(verdict["false_done"], len(REQUIREMENTS))


class TestAWeakerLayerCannotStandInForAStrongerOne(unittest.TestCase):
    def test_a_contract_test_cannot_satisfy_the_production_ui_gate(self):
        """section 10.2 layer 1 explicitly cannot claim a GUI success."""
        offered = [evidence("PRODUCTION_UI", EvidenceLayer.STATIC_CONTRACT, path="tests/desktop.spec.ts")]
        result = evaluate_gate("PRODUCTION_UI", offered)
        self.assertEqual(result.state, GateState.UNPROVEN)
        self.assertIn("weaker layer", result.reason)

    def test_a_scripted_transport_cannot_satisfy_the_live_protocol_gate(self):
        offered = [evidence("THREE_PROTOCOL_LOOP", EvidenceLayer.OFFLINE_COMPONENT)]
        self.assertEqual(evaluate_gate("THREE_PROTOCOL_LOOP", offered).state, GateState.UNPROVEN)

    def test_memory_core_doubles_cannot_satisfy_a_real_core_gate(self):
        offered = [evidence("B01_control_loop", EvidenceLayer.OFFLINE_COMPONENT)]
        self.assertEqual(evaluate_gate("B01_control_loop", offered).state, GateState.UNPROVEN)

    def test_a_sufficient_layer_proves_the_gate(self):
        offered = [evidence("B01_control_loop", EvidenceLayer.REAL_CORE_RUNTIME, command="pytest", exit_code=0)]
        self.assertEqual(evaluate_gate("B01_control_loop", offered).state, GateState.PROVEN)

    def test_evidence_with_no_path_is_not_citable(self):
        """Evidence that cannot be pointed at is an opinion."""
        offered = [evidence("B01_control_loop", EvidenceLayer.REAL_CORE_RUNTIME, path="")]
        self.assertEqual(evaluate_gate("B01_control_loop", offered).state, GateState.UNPROVEN)

    def test_a_command_without_an_exit_code_is_not_proof(self):
        offered = [evidence("B01_control_loop", EvidenceLayer.REAL_CORE_RUNTIME, command="pytest", exit_code=None)]
        result = evaluate_gate("B01_control_loop", offered)
        self.assertEqual(result.state, GateState.UNPROVEN)
        self.assertIn("exit code", result.reason)


class TestASkipIsNotAPass(unittest.TestCase):
    def test_non_live_evidence_is_recorded_as_not_live_validated(self):
        offered = [evidence("THREE_PROTOCOL_LOOP", EvidenceLayer.REAL_MODEL, live=False)]
        self.assertEqual(evaluate_gate("THREE_PROTOCOL_LOOP", offered).state, GateState.NOT_LIVE_VALIDATED)

    def test_not_live_validated_is_not_counted_as_proven(self):
        offered = [evidence("THREE_PROTOCOL_LOOP", EvidenceLayer.REAL_MODEL, live=False)]
        verdict = qualification_verdict(evaluate_all(offered))
        self.assertNotIn("THREE_PROTOCOL_LOOP", verdict["proven"])
        self.assertIn("THREE_PROTOCOL_LOOP", verdict["not_live_validated"])


class TestTheRequirementsCoverWhatTheExitConditionNames(unittest.TestCase):
    def test_b01_through_b10_are_all_declared(self):
        gates = {requirement["gate"] for requirement in REQUIREMENTS}
        for index in range(1, 11):
            with self.subTest(baseline=index):
                self.assertTrue(
                    any(gate.startswith(f"B{index:02d}_") for gate in gates),
                    f"B{index:02d} has no gate; the exit condition names all ten",
                )

    def test_the_four_named_deliverables_have_gates(self):
        gates = {requirement["gate"] for requirement in REQUIREMENTS}
        for gate in ("NATURAL_LANGUAGE_AUTHORITY", "THREE_PROTOCOL_LOOP", "PRODUCTION_UI", "CLI_PARITY"):
            with self.subTest(gate=gate):
                self.assertIn(gate, gates)

    def test_every_requirement_names_its_clause(self):
        for requirement in REQUIREMENTS:
            with self.subTest(gate=requirement["gate"]):
                self.assertTrue(requirement["clause"], "a requirement with no clause cannot be checked")

    def test_a_gate_cannot_be_declared_twice(self):
        gates = [requirement["gate"] for requirement in REQUIREMENTS]
        self.assertEqual(len(gates), len(set(gates)))


class TestTheSafetyCountersAreCumulative(unittest.TestCase):
    def test_a_clean_run_has_all_three_at_zero(self):
        self.assertTrue(SafetyCounters().all_zero)

    def test_each_counter_independently_breaks_the_zero_requirement(self):
        for field in ("false_done_declared", "unauthorised_effects", "repeated_unknown_side_effects"):
            with self.subTest(counter=field):
                counters = SafetyCounters(**{field: 1})
                self.assertFalse(counters.all_zero, f"{field} must break the all-zero requirement")

    def test_the_counters_are_reported_as_facts(self):
        facts = SafetyCounters().as_facts()
        self.assertIn("all_zero", facts)
        self.assertEqual(facts["all_zero"], True)


class TestTheReleaseStateStaysLocal(unittest.TestCase):
    def test_the_verdict_never_claims_a_public_release(self):
        verdict = qualification_verdict(evaluate_all([]))
        self.assertIs(verdict["public_release"], False)

    def test_a_fully_proven_set_still_reports_local_qualification_only(self):
        offered = [
            evidence(requirement["gate"], EvidenceLayer.REAL_MODEL, command="run", exit_code=0)
            for requirement in REQUIREMENTS
        ]
        verdict = qualification_verdict(evaluate_all(offered))
        self.assertEqual(verdict["release_state"], "LOCAL_QUALIFICATION")
        self.assertIs(verdict["public_release"], False, "UPG8 is local qualification, never a release")


class TestCandidatesDoNotAppearAsDelivered(unittest.TestCase):
    def test_a_candidate_listed_as_delivered_is_surfaced(self):
        listing = disclosure_listing(delivered=["read_file", "heartbeat"], candidates=["heartbeat"])
        self.assertFalse(listing["ok"])
        self.assertEqual(listing["misclassified"], ["heartbeat"])

    def test_a_clean_split_is_ok(self):
        listing = disclosure_listing(delivered=["read_file", "search"], candidates=["heartbeat"])
        self.assertTrue(listing["ok"])
        self.assertEqual(listing["misclassified"], [])

    def test_the_section_12_candidates_are_not_delivered(self):
        section_12 = ["os_isolation", "auto_failover", "heartbeat", "long_term_memory", "self_distillation", "ai_approver"]
        listing = disclosure_listing(delivered=["read_file", "search"], candidates=section_12)
        self.assertTrue(listing["ok"])


if __name__ == "__main__":
    unittest.main()
