"""UPG2 — three wire protocols must yield the SAME canonical action and result.

Plan §9 UPG2 exit condition:

    "三协议同一脚本得到相同规范动作/结果"
    "半截响应不能写文件"

The equivalence is the point: §4.4 keeps the provider wire axis separate from the Zonghe
contract, and §5.3 says the kernel must not parse vendor fields. So the same logical turn,
expressed in three different wire vocabularies, must decode to one identical neutral turn.

Each protocol's events below are written in its OWN real shape -- deltas split across chunks,
content blocks, output items -- because the equivalence would be trivial and worthless if all
three were fed the same shape.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.protocols import (
    CandidateCall,
    NeutralTurn,
    ProviderWireError,
    Termination,
    UsageFacts,
    WireProtocol,
    classify_termination,
    decode,
    decode_anthropic_messages,
    decode_chat_completions,
    decode_openai_responses,
)

ARGS = {"path": "README.md"}
ARGS_TEXT = json.dumps(ARGS)


def chat_tool_call_turn(*, finish="tool_calls", argument_chunks=None, terminal_seen=True):
    """A Chat Completions tool call, with its arguments split across chunks as a real stream does."""
    chunks = argument_chunks or [ARGS_TEXT[:8], ARGS_TEXT[8:]]
    events = [
        {"choices": [{"index": 0, "delta": {"content": "Reading "}, "finish_reason": None}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1", "function": {"name": "read_file", "arguments": ""}}]}, "finish_reason": None}]},
    ]
    for chunk in chunks:
        events.append({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": chunk}}]}, "finish_reason": None}]})
    events.append({"choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": {"prompt_tokens": 11, "completion_tokens": 3}})
    return decode_chat_completions(events, terminal_seen=terminal_seen)


def anthropic_tool_call_turn(*, stop="tool_use", argument_chunks=None, terminal_seen=True):
    """An Anthropic tool_use content block, delivered as content_block events."""
    chunks = argument_chunks or [ARGS_TEXT[:8], ARGS_TEXT[8:]]
    events = [
        {"type": "message_start", "message": {"usage": {"input_tokens": 11, "output_tokens": 3}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Reading "}},
        {"type": "content_block_stop", "index": 0},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "call_1", "name": "read_file", "input": {}}},
    ]
    for chunk in chunks:
        events.append({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": chunk}})
    events.append({"type": "content_block_stop", "index": 1})
    events.append({"type": "message_delta", "delta": {"stop_reason": stop}, "usage": {"output_tokens": 3}})
    events.append({"type": "message_stop"})
    return decode_anthropic_messages(events, terminal_seen=terminal_seen)


def responses_tool_call_turn(*, status="tool_calls", argument_chunks=None, terminal_seen=True):
    """An OpenAI Responses function_call, delivered as output_item events."""
    chunks = argument_chunks or [ARGS_TEXT[:8], ARGS_TEXT[8:]]
    events = [
        {"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "call_id": "call_1", "name": "read_file", "arguments": ""}},
        {"type": "response.output_text.delta", "delta": "Reading "},
    ]
    for chunk in chunks:
        events.append({"type": "response.function_call_arguments.delta", "output_index": 0, "delta": chunk})
    events.append({"type": "response.function_call_arguments.done", "output_index": 0, "arguments": ARGS_TEXT})
    events.append({"type": "response.completed", "response": {"status": status, "usage": {"input_tokens": 11, "output_tokens": 3}}})
    return decode_openai_responses(events, terminal_seen=terminal_seen)


ALL_THREE = (
    (WireProtocol.CHAT_COMPLETIONS, chat_tool_call_turn),
    (WireProtocol.ANTHROPIC_MESSAGES, anthropic_tool_call_turn),
    (WireProtocol.OPENAI_RESPONSES, responses_tool_call_turn),
)


class TestTheThreeProtocolsAgree(unittest.TestCase):
    """The exit condition: the same logical turn decodes identically in all three."""

    def test_all_three_produce_the_same_canonical_action(self):
        turns = {protocol: builder() for protocol, builder in ALL_THREE}
        actions = {
            protocol: [(call.name, call.arguments, call.arguments_digest) for call in turn.executable_calls]
            for protocol, turn in turns.items()
        }
        first = actions[WireProtocol.CHAT_COMPLETIONS]
        self.assertTrue(first, "the fixture must produce an executable call or it proves nothing")
        for protocol, value in actions.items():
            with self.subTest(protocol=protocol.value):
                self.assertEqual(value, first, f"{protocol.value} decoded to a different canonical action")

    def test_all_three_produce_the_same_text_and_termination(self):
        turns = {protocol: builder() for protocol, builder in ALL_THREE}
        for protocol, turn in turns.items():
            with self.subTest(protocol=protocol.value):
                self.assertEqual(turn.termination, Termination.TOOL_CALL)
                self.assertEqual(turn.text, "Reading ")

    def test_all_three_report_equivalent_usage(self):
        turns = {protocol: builder() for protocol, builder in ALL_THREE}
        for protocol, turn in turns.items():
            with self.subTest(protocol=protocol.value):
                self.assertEqual(turn.usage.prompt_tokens, 11)
                self.assertEqual(turn.usage.completion_tokens, 3)
                self.assertTrue(turn.usage.reported)

    def test_the_arguments_digest_is_protocol_independent(self):
        """A digest that varied by protocol would make duplicate detection protocol-specific."""
        digests = {builder().executable_calls[0].arguments_digest for _, builder in ALL_THREE}
        self.assertEqual(len(digests), 1, f"the same call digested differently per protocol: {digests}")

    def test_the_generic_entry_point_matches_the_specific_decoders(self):
        self.assertEqual(decode("chat_completions", []).protocol, WireProtocol.CHAT_COMPLETIONS)
        self.assertEqual(decode("anthropic_messages", []).protocol, WireProtocol.ANTHROPIC_MESSAGES)
        self.assertEqual(decode("openai_responses", []).protocol, WireProtocol.OPENAI_RESPONSES)


class TestATruncatedTurnIsNeverExecutable(unittest.TestCase):
    """§5.3's per-protocol gates, and §9 UPG2's "半截响应不能写文件".""" 

    def test_chat_completions_length_exposes_no_call(self):
        turn = chat_tool_call_turn(finish="length")
        self.assertEqual(turn.executable_calls, ())
        self.assertEqual(turn.termination, Termination.OUTPUT_TRUNCATED)

    def test_chat_completions_content_filter_exposes_no_call(self):
        turn = chat_tool_call_turn(finish="content_filter")
        self.assertEqual(turn.executable_calls, ())
        self.assertEqual(turn.termination, Termination.REFUSED_BY_PROVIDER)

    def test_anthropic_max_tokens_exposes_no_call(self):
        turn = anthropic_tool_call_turn(stop="max_tokens")
        self.assertEqual(turn.executable_calls, ())
        self.assertEqual(turn.termination, Termination.OUTPUT_TRUNCATED)

    def test_responses_incomplete_exposes_no_call(self):
        turn = responses_tool_call_turn(status="incomplete")
        self.assertEqual(turn.executable_calls, ())
        self.assertEqual(turn.termination, Termination.OUTPUT_TRUNCATED)

    def test_responses_failed_exposes_no_call(self):
        turn = responses_tool_call_turn(status="failed")
        self.assertEqual(turn.executable_calls, ())
        self.assertEqual(turn.termination, Termination.REFUSED_BY_PROVIDER)

    def test_an_interrupted_stream_exposes_no_call_in_any_protocol(self):
        for protocol, builder in ALL_THREE:
            with self.subTest(protocol=protocol.value):
                turn = builder(terminal_seen=False)
                self.assertEqual(turn.executable_calls, ())
                self.assertEqual(turn.termination, Termination.STREAM_INTERRUPTED)

    def test_a_single_arguments_done_is_not_a_complete_response(self):
        """§5.3: "不把单个 arguments.done 当作整响应成功".

        The arguments finish, then the response is incomplete. Decoding on the arguments event
        alone would execute a turn the provider said was cut short.
        """
        events = [
            {"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "call_id": "call_1", "name": "read_file", "arguments": ""}},
            {"type": "response.function_call_arguments.delta", "output_index": 0, "delta": ARGS_TEXT},
            {"type": "response.function_call_arguments.done", "output_index": 0, "arguments": ARGS_TEXT},
            {"type": "response.incomplete", "response": {"status": "incomplete"}},
        ]
        turn = decode_openai_responses(events)
        self.assertEqual(turn.executable_calls, (), "arguments.done must not stand in for a complete response")
        self.assertEqual(turn.termination, Termination.OUTPUT_TRUNCATED)

    def test_responses_requires_the_done_event_before_executing(self):
        """A call whose arguments never completed is refused even when status says completed."""
        events = [
            {"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "call_id": "call_1", "name": "read_file", "arguments": ""}},
            {"type": "response.function_call_arguments.delta", "output_index": 0, "delta": ARGS_TEXT},
            {"type": "response.completed", "response": {"status": "tool_calls"}},
        ]
        self.assertEqual(decode_openai_responses(events).executable_calls, ())

    def test_an_incomplete_anthropic_block_is_refused(self):
        """§5.3: "未完成块显式拒绝".""" 
        events = [
            {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "call_1", "name": "", "input": {}}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": ARGS_TEXT}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
        ]
        self.assertEqual(decode_anthropic_messages(events).executable_calls, ())

    def test_partial_argument_json_is_never_repaired(self):
        """Trimming a trailing brace would invent a call the model never made."""
        with self.assertRaises(ProviderWireError):
            chat_tool_call_turn(argument_chunks=['{"path": "READ'])

    def test_partial_json_is_refused_in_anthropic_too(self):
        with self.assertRaises(ProviderWireError):
            anthropic_tool_call_turn(argument_chunks=['{"path": "READ'])


class TestAnUnrecognisedWireReasonIsNotExecutable(unittest.TestCase):
    """A spelling this build has never been taught is not evidence that a call is complete."""

    def test_an_unknown_reason_is_stream_interrupted(self):
        for protocol, _ in ALL_THREE:
            with self.subTest(protocol=protocol.value):
                termination, reason = classify_termination(protocol, "something_new_from_a_vendor")
                self.assertEqual(termination, Termination.STREAM_INTERRUPTED)
                self.assertEqual(reason, "something_new_from_a_vendor")

    def test_a_missing_reason_is_named_not_empty(self):
        for protocol, _ in ALL_THREE:
            with self.subTest(protocol=protocol.value):
                termination, reason = classify_termination(protocol, None)
                self.assertEqual(termination, Termination.STREAM_INTERRUPTED)
                self.assertEqual(reason, "NO_TERMINAL_REASON")

    def test_only_tool_call_terminations_are_executable(self):
        from zonghe_runtime.runtime.protocols import EXECUTABLE_TERMINATIONS

        self.assertEqual(EXECUTABLE_TERMINATIONS, frozenset({Termination.TOOL_CALL}))


class TestNeutralTurnCannotRepresentAContradiction(unittest.TestCase):
    """The type itself must not be able to hold "truncated AND executable".""" 

    def test_executable_calls_is_empty_whenever_termination_is_not_executable(self):
        for termination in Termination:
            if termination is Termination.TOOL_CALL:
                continue
            with self.subTest(termination=termination.value):
                turn = NeutralTurn(
                    protocol=WireProtocol.CHAT_COMPLETIONS,
                    termination=termination,
                    calls=(CandidateCall(call_id="c", name="read_file", arguments=ARGS, arguments_digest="d"),),
                )
                self.assertEqual(
                    turn.executable_calls, (),
                    "a non-executable termination must not expose calls, whatever the field holds",
                )

    def test_a_tool_call_termination_exposes_its_calls(self):
        turn = NeutralTurn(
            protocol=WireProtocol.CHAT_COMPLETIONS,
            termination=Termination.TOOL_CALL,
            calls=(CandidateCall(call_id="c", name="read_file", arguments=ARGS, arguments_digest="d"),),
        )
        self.assertEqual(len(turn.executable_calls), 1)

    def test_usage_absence_is_not_a_zero(self):
        turn = decode_chat_completions([{"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}])
        self.assertFalse(turn.usage.reported, "unreported usage must stay UNKNOWN, not become 0")


if __name__ == "__main__":
    unittest.main()
