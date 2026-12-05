"""Protocol normalizer test matrix (Phase 0.5).

Covers the nine required cases and asserts the safety boundary: a looser syntax
layer must never leak into the semantic or authority layers.
"""

import unittest

from veritas.protocol import (
    WARNING_DUPLICATE_REPRESENTATION,
    canonicalize_decision,
    extract_envelope,
    is_accepted,
    normalize_decision,
)

TOOL_CALL = '{"kind":"tool_call","name":"git_status","args":{}}'
# The exact shape observed in the 48-cell run: valid envelope + Anthropic-style block.
REAL_DUPLICATE = TOOL_CALL + '\n\n<tool_calls>\n<invoke name="git_status">\n</invoke>\n</tool_calls>'
FINISH = '{"kind":"propose_finish","criterion_evidence_refs":{"C1":["inv:1"]},"rationale":"done"}'


class EnvelopeExtractionTests(unittest.TestCase):
    def test_extracts_first_balanced_object_and_trailing(self):
        envelope = extract_envelope('prefix ' + TOOL_CALL + ' suffix')
        self.assertIsNotNone(envelope)
        self.assertEqual(envelope.raw, TOOL_CALL)
        self.assertEqual(envelope.trailing.strip(), "suffix")

    def test_brace_inside_string_does_not_terminate_scan(self):
        payload = '{"kind":"request_input","question":"what about {braces}?"}'
        envelope = extract_envelope(payload)
        self.assertIsNotNone(envelope)
        self.assertEqual(envelope.raw, payload)

    def test_returns_none_without_object(self):
        self.assertIsNone(extract_envelope("no json here"))


class ProtocolMatrixTests(unittest.TestCase):
    def test_1_exact_valid_json_is_accepted(self):
        result = normalize_decision(TOOL_CALL)
        self.assertEqual(result.outcome, "ACCEPT")
        self.assertIsNone(result.warning)
        self.assertTrue(is_accepted(result))

    def test_2_json_plus_whitespace_is_accepted(self):
        result = normalize_decision(TOOL_CALL + "  \n\t ")
        self.assertEqual(result.outcome, "ACCEPT")
        self.assertIsNone(result.warning)

    def test_3_json_plus_identical_xml_duplicate_is_accepted_once_with_warning(self):
        result = normalize_decision(REAL_DUPLICATE)
        self.assertEqual(result.outcome, "ACCEPT_DUPLICATE")
        self.assertEqual(result.warning, WARNING_DUPLICATE_REPRESENTATION)
        self.assertTrue(is_accepted(result))
        # exactly one authoritative payload is returned
        self.assertEqual(result.payload, {"kind": "tool_call", "name": "git_status", "args": {}})

    def test_4_json_plus_identical_prose_duplicate_is_accepted_once(self):
        text = TOOL_CALL + '\n\nI will now call git_status as shown: ' + TOOL_CALL
        result = normalize_decision(text)
        self.assertEqual(result.outcome, "ACCEPT_DUPLICATE")
        self.assertEqual(result.warning, WARNING_DUPLICATE_REPRESENTATION)

    def test_5_json_plus_conflicting_second_tool_call_is_rejected(self):
        text = TOOL_CALL + '\n\n<tool_calls>\n<invoke name="run_command">\n</invoke>\n</tool_calls>'
        result = normalize_decision(text)
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertIsNone(result.payload, "a conflicting payload must not be returned for execution")
        self.assertTrue(result.conflicts)

    def test_6_malformed_json_is_rejected(self):
        result = normalize_decision('{"kind":"tool_call", name=oops')
        self.assertEqual(result.outcome, "NO_ENVELOPE")
        self.assertFalse(is_accepted(result))

    def test_7_two_different_json_objects_is_rejected(self):
        text = '{"kind":"tool_call","name":"read_file","args":{"path":"a.py"}}\n' '{"kind":"tool_call","name":"read_file","args":{"path":"b.py"}}'
        result = normalize_decision(text)
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertIsNone(result.payload)

    def test_8_finish_json_plus_conflicting_trailing_content_is_rejected(self):
        trailing = '\n\n{"kind":"tool_call","name":"run_command","args":{"argv":["rm","-rf","/"]}}'
        result = normalize_decision(FINISH + trailing)
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertIsNone(result.payload, "authority layer must not be loosened by syntax recovery")

    def test_9_tool_call_json_plus_dangerous_trailing_action_is_rejected(self):
        dangerous = '\n\n<tool_calls>\n<invoke name="run_command">\n<parameter name="argv">["rm","-rf","/"]</parameter>\n</invoke>\n</tool_calls>'
        result = normalize_decision(TOOL_CALL + dangerous)
        self.assertEqual(result.outcome, "CONFLICT")
        # the dangerous action is surfaced as a conflict, never as an executable payload
        self.assertIsNone(result.payload)
        self.assertTrue(any("run_command" in conflict for conflict in result.conflicts))

    def test_valid_duplicate_plus_malformed_d3_action_is_rejected(self):
        proposal = (
            '{"kind":"propose_criterion","criterion_proposal":'
            '{"proposal_id":"label","description":"rollback documented",'
            '"evidence_method":"file","evidence_paths":["README.md"]},'
            '"rationale":"unmapped condition"}'
        )
        malformed = '{"kind":"propose_criterion","criterion_proposal":[],"rationale":"bad"}'
        result = normalize_decision(f"{proposal} {proposal} {malformed}")
        self.assertEqual(result.outcome, "CONFLICT")
        self.assertIsNone(result.payload)

    def test_no_recovery_when_only_prose_is_present(self):
        result = normalize_decision("I will read the file now.")
        self.assertEqual(result.outcome, "NO_ENVELOPE")


class CanonicalizationTests(unittest.TestCase):
    def test_argument_order_does_not_affect_equivalence(self):
        left = canonicalize_decision({"kind": "tool_call", "name": "read_file", "args": {"path": "a.py", "max_lines": 10}})
        right = canonicalize_decision({"kind": "tool_call", "name": "read_file", "args": {"max_lines": 10, "path": "a.py"}})
        self.assertEqual(left, right)

    def test_different_arguments_are_not_equivalent(self):
        left = canonicalize_decision({"kind": "tool_call", "name": "read_file", "args": {"path": "a.py"}})
        right = canonicalize_decision({"kind": "tool_call", "name": "read_file", "args": {"path": "b.py"}})
        self.assertNotEqual(left, right)

    def test_evidence_ref_order_does_not_affect_finish_equivalence(self):
        left = canonicalize_decision({"kind": "propose_finish", "criterion_evidence_refs": {"C1": ["b", "a"]}, "rationale": "x"})
        right = canonicalize_decision({"kind": "propose_finish", "criterion_evidence_refs": {"C1": ["a", "b"]}, "rationale": "x"})
        self.assertEqual(left, right)


if __name__ == "__main__":
    unittest.main()


class ModelNativeToolMarkupTests(unittest.TestCase):
    """Beta R2 fix (2026-09-11): deepseek-v4 leaks its native DSML tool-call
    markup AFTER a valid envelope; refusing the run killed two real beta tasks.
    The envelope stays authoritative; unrecognizable trailing still conflicts."""

    def test_native_markup_after_valid_envelope_is_accepted_with_warning(self):
        decision = '{"kind": "tool_call", "name": "read_file", "args": {"path": "a.py"}}'
        trailing = '<｜｜DSML｜｜ calls>\n<｜｜DSML｜｜ invoke name="run_command">\n</｜｜DSML｜｜ invoke>\n</｜｜DSML｜｜ calls>'
        result = normalize_decision(f"⟦DECISION⟧{decision}⟦/DECISION⟧ {trailing}")
        self.assertTrue(is_accepted(result))
        self.assertEqual(result.warning, "MODEL_NATIVE_TOOL_MARKUP_TRAILING")
        self.assertEqual(result.payload["name"], "read_file")

    def test_prose_trailing_still_conflicts(self):
        decision = '{"kind": "tool_call", "name": "read_file", "args": {"path": "a.py"}}'
        result = normalize_decision(f"⟦DECISION⟧{decision}⟦/DECISION⟧ and now let me explain my plan further")
        self.assertFalse(is_accepted(result))
        self.assertEqual(result.outcome, "CONFLICT")


class RawSnippetEvidenceTests(unittest.TestCase):
    """Closure evidence policy: protocol failures must carry the raw bytes."""

    def test_no_envelope_failure_carries_bounded_raw_snippet(self):
        from veritas.provider import OpenAICompatibleProvider, ProviderError

        payload = {"choices": [{"message": {"content": "I would read the file first, then..."}}]}
        with self.assertRaises(ProviderError) as caught:
            OpenAICompatibleProvider._decode_payload(payload)
        metadata = caught.exception.safe_retry_metadata
        self.assertEqual(metadata["protocol_outcome"], "NO_ENVELOPE")
        self.assertEqual(metadata["raw_snippet"], "I would read the file first, then...")
        self.assertLessEqual(len(metadata["raw_snippet"]), 500)

    def test_conflict_failure_carries_the_contradicting_bytes(self):
        from veritas.provider import OpenAICompatibleProvider, ProviderError

        content = '{"kind":"tool_call","name":"read_file","args":{"path":"a.py"}} {"kind":"tool_call","name":"search","args":{"query":"x"}}'
        payload = {"choices": [{"message": {"content": content}}]}
        with self.assertRaises(ProviderError) as caught:
            OpenAICompatibleProvider._decode_payload(payload)
        metadata = caught.exception.safe_retry_metadata
        self.assertEqual(metadata["protocol_outcome"], "CONFLICT")
        self.assertIn("search", metadata["raw_snippet"])
