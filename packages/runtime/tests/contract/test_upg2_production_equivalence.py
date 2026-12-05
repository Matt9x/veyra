"""UPG2 -- the production decode path and the neutral decoder agree.

The UPG2 execution report named the gap precisely: protocols.py is a PURE DECODE CONTRACT, and the
production adapter never routed through it. Nothing asserted that the adapter's own streaming
assembler and the neutral decoder make the SAME decision on the same wire -- which means the two
could drift, and the drift would be a tool call the contract refuses but production executes.

This test drives ONE logical turn through both paths and compares what came out. The assembler
path is the real production one: StreamAssembler fed real SSE lines, then re-materialised as the
payload _decode reads. The neutral path is decode_chat_completions on the same chunks.

A drift here is exactly the bug that would put a half-decoded tool call into a Proposal: the
contract's refusal vocabulary -- terminal classification, partial-argument refusal, usage merge --
is only load-bearing if the production path honours it.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.openai_compatible import StreamAssembler
from zonghe_runtime.runtime.protocols import decode_chat_completions


ARGS = {"path": "README.md"}
ARGS_TEXT = json.dumps(ARGS)


def sse_events(argument_chunks = None):
    # The same logical turn as the equivalence fixture in test_upg2_provider_equivalence, in the
    # chunk shape a real stream delivers: content first, then a tool call whose arguments arrive
    # split across two chunks.
    chunks = argument_chunks or [ARGS_TEXT[:8], ARGS_TEXT[8:]]
    events = [
        {"choices": [{"index": 0, "delta": {"content": "Reading "}, "finish_reason": None}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_1", "function": {"name": "read_file", "arguments": ""}}]}, "finish_reason": None}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": chunks[0]}}]}, "finish_reason": None}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": chunks[1]}}]}, "finish_reason": None}]},
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    ]
    return events


def sse_lines_without_terminal(events):
    # Both terminal forms are dropped: the [DONE] marker AND the finish_reason chunk. Either
    # one alone is a terminal, so dropping only the first leaves a stream that terminated --
    # which is the fixture mistake the first version of this test made, and why it kept
    # reporting terminal_seen=True on a stream I meant to interrupt.
    return sse_lines(events)[:-2]


def sse_lines(events):
    """The wire spelling of those events: one data line per chunk, then the terminal marker."""
    lines = []
    for event in events:
        lines.append(b"data: " + json.dumps(event).encode("utf-8") + b"\r\n")
    lines.append(b"data: [DONE]\r\n")
    return lines


def production_view(argument_chunks = None):
    """The production path: SSE lines -> StreamAssembler -> the payload _decode reads."""
    assembler = StreamAssembler()
    for line in sse_lines(sse_events(argument_chunks)):
        assembler.feed_line(line)
    assembled = assembler.finish()
    message = {"role": "assistant", "content": assembled.content}
    if assembled.tool_calls:
        message["tool_calls"] = assembled.tool_calls
    payload = {"choices": [{"index": 0, "message": message, "finish_reason": assembled.finish_reason}]}
    if assembled.usage.any_reported:
        payload["usage"] = assembled.usage
    return payload, assembled


def neutral_view(argument_chunks = None):
    """The contract path: the same chunk events through the neutral decoder."""
    return decode_chat_completions(sse_events(argument_chunks), terminal_seen=True)


class TestTheProductionPathAndTheContractAgree(unittest.TestCase):

    def test_both_paths_see_the_same_terminal(self):
        payload, assembled = production_view()
        turn = neutral_view()
        # The assembler's finish_reason and the contract's termination must classify the same:
        self.assertEqual(assembled.finish_reason, "tool_calls")
        self.assertEqual(turn.termination.name, "TOOL_CALL")

    def test_both_paths_see_the_same_tool_call(self):
        # The drift this test exists to catch: a tool call the contract refuses but production
        # executes, or the reverse. Name and arguments must match exactly.
        payload, assembled = production_view()
        turn = neutral_view()
        wire_call = assembled.tool_calls[0]["function"]
        self.assertEqual(wire_call["name"], "read_file")
        self.assertEqual(json.loads(wire_call["arguments"]), ARGS)
        self.assertEqual(len(turn.calls), 1)
        candidate = turn.calls[0]
        self.assertEqual(candidate.name, "read_file")
        self.assertEqual(candidate.arguments, ARGS)

    def test_both_paths_see_the_same_text(self):
        payload, assembled = production_view()
        turn = neutral_view()
        self.assertEqual(assembled.content, "Reading ")
        self.assertEqual(turn.text, "Reading ")

    def test_split_arguments_reassemble_identically_on_both_paths(self):
        # Arguments split across chunks are concatenated per index; a wrong order produces
        # valid-looking JSON saying something the model never said.
        for cut in (1, 5, 12, len(ARGS_TEXT) - 1):
            with self.subTest(cut=cut):
                payload, assembled = production_view([ARGS_TEXT[:cut], ARGS_TEXT[cut:]])
                turn = neutral_view([ARGS_TEXT[:cut], ARGS_TEXT[cut:]])
                wire_arguments = json.loads(assembled.tool_calls[0]["function"]["arguments"])
                self.assertEqual(wire_arguments, ARGS)
                self.assertEqual(turn.calls[0].name, "read_file")
                self.assertEqual(turn.calls[0].arguments, ARGS)


class TestTheInterruptedStreamRefusesOnBothPaths(unittest.TestCase):
    """Section 24: no proposal from a stream that never terminated. Both must refuse."""

    def test_a_stream_without_its_terminal_is_refused_by_the_assembler(self):
        assembler = StreamAssembler()
        # Drop BOTH terminal forms: the [DONE] marker and the finish_reason chunk. Either one
        # alone is a terminal, so a fixture dropping only the first would still terminate.
        for line in sse_lines_without_terminal(sse_events()):
            assembler.feed_line(line)
        assembled = assembler.finish()
        self.assertFalse(assembled.terminal_seen)

    def test_an_untold_terminal_is_not_executable_by_the_contract(self):
        # The decoder fed the same chunks but terminal_seen=False. The contract's refusal is at
        # the EXECUTION boundary: calls may record what arrived, but executable_calls is empty
        # for a non-executable termination, so nothing can be dispatched from it.
        turn = decode_chat_completions(sse_events(), terminal_seen=False)
        self.assertTrue(turn.interrupted)
        self.assertEqual(len(turn.executable_calls), 0)
        self.assertEqual(len(turn.calls), 1, "what arrived is still visible for the record")


if __name__ == "__main__":
    unittest.main()
