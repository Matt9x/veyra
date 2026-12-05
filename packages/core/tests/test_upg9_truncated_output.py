"""UPG9.1 (ADR-0066): a known truncation invalidates the whole tool batch.

The contract under test: when the finish reason says the output was cut off
by a limit (Chat-Completions ``length``/``content_filter``), NO call from
that turn is executable -- even when its streamed argument JSON looks
complete, because it may have been cut into a seemingly-valid form. Every
assembled call becomes an authoritative BATCH_TRUNCATED refusal in wire
order; the known partial text stays presentation-only; the runner consumes
the turn as an honest block with PROVIDER_TURN_TRUNCATED and can never reach
DONE from it.
"""

from __future__ import annotations

import unittest

from veritas.contracts import CallRefusalReason, TurnOutcome
from veritas.provider_v2 import (
    TRUNCATION_FINISH_REASONS,
    WARNING_TRUNCATED_FINISH,
    ProviderTurnV2,
)

_ENVELOPE_WITH_CALL = {
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "partial answer before the cut",
                "tool_calls": [
                    {
                        "id": "call-1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": '{"path": "a.py"}'},
                    },
                    {
                        "id": "call-2",
                        "type": "function",
                        "function": {"name": "search", "arguments": '{"query": "doom"}'},
                    },
                ],
            },
            "finish_reason": "length",
        }
    ]
}


class TruncatedBatchInvalidation(unittest.TestCase):
    def test_length_refuses_every_call_with_batch_truncated(self):
        turn = ProviderTurnV2.from_payload("req-1", _ENVELOPE_WITH_CALL)
        self.assertIs(turn.outcome, TurnOutcome.TRUNCATED_OUTPUT)
        self.assertEqual(turn.proposed_calls, [])
        self.assertEqual(
            [refusal.name for refusal in turn.refused_calls],
            ["read_file", "search"],
        )
        self.assertEqual(
            {refusal.reason for refusal in turn.refused_calls},
            {CallRefusalReason.BATCH_TRUNCATED},
        )
        # wire order preserved, each refusal carries the wire index
        self.assertEqual([refusal.index for refusal in turn.refused_calls], [0, 1])
        self.assertIn(WARNING_TRUNCATED_FINISH, turn.protocol_warnings)
        # the known partial text stays presentation-only
        self.assertEqual(turn.assembled_message, "partial answer before the cut")
        self.assertEqual(turn.finish_reason, "length")

    def test_truncated_turn_never_carries_a_decision(self):
        envelope = {
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "propose_finish-ish"},
                    "finish_reason": "length",
                }
            ]
        }
        turn = ProviderTurnV2.from_payload("req-2", envelope)
        self.assertIs(turn.outcome, TurnOutcome.TRUNCATED_OUTPUT)
        self.assertIsNone(turn.carried_decision)

    def test_content_filter_gets_the_same_treatment(self):
        envelope = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call-1",
                                "type": "function",
                                "function": {"name": "apply_patch", "arguments": "{}"},
                            }
                        ],
                    },
                    "finish_reason": "content_filter",
                }
            ]
        }
        turn = ProviderTurnV2.from_payload("req-3", envelope)
        self.assertIs(turn.outcome, TurnOutcome.TRUNCATED_OUTPUT)
        self.assertEqual(turn.proposed_calls, [])
        self.assertEqual(
            {refusal.reason for refusal in turn.refused_calls},
            {CallRefusalReason.BATCH_TRUNCATED},
        )

    def test_unknown_finish_is_unchanged(self):
        envelope = {
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call-1",
                                "type": "function",
                                "function": {"name": "read_file", "arguments": "{}"},
                            }
                        ],
                    },
                    "finish_reason": "stop",
                }
            ]
        }
        turn = ProviderTurnV2.from_payload("req-4", envelope)
        self.assertIs(turn.outcome, TurnOutcome.ASSEMBLED)
        self.assertEqual([call.name for call in turn.proposed_calls], ["read_file"])
        self.assertEqual(turn.refused_calls, [])

    def test_vocabulary_is_the_core_wire_set(self):
        # The Core adapter speaks Chat-Completions; the Runtime adapters map
        # their own vocabularies onto the same outcome (ADR-0066).
        self.assertEqual(TRUNCATION_FINISH_REASONS, frozenset({"length", "content_filter"}))


if __name__ == "__main__":
    unittest.main()
