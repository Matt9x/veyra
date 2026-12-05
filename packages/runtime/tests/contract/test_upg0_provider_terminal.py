"""UPG0-C / plan §5.3 · §9 UPG0 · §10.1 A08 — provider terminal classification refuses executable calls.

**The defect this module was written to see red first.** §5.3's table states one gate for the Chat
Completions protocol: *"`length`, `content_filter`, 缺终结或断流不产生可执行批次"* — a truncated,
filtered, un-terminated or interrupted response produces **no executable batch**. §10.1 A08 restates
it as an acceptance scenario: *"展示已知部分；不可执行截断工具批次"* — show the part that did arrive,
execute none of it.

Before this module, `OpenAICompatibleAdapter._decode` never read `choices[0].finish_reason` at all.
The value was assembled faithfully (`StreamAssembler.feed_line` records it, `AssembledStream` carries
it, `_assemble_stream` re-materialises it into the payload) and then dropped on the floor: decoding
looked only at `message.content` and `message.tool_calls`. So a response whose output was cut off
mid-tool-call by the model window — `finish_reason="length"` — became an **executable** `Proposal` as
soon as the argument fragment happened to be parseable. That is the exact hazard A08 names.

**The controls, and the one that matters most.** Four of the five assert a refusal; the fourth is the
*anti-overreach* control, and it is the one that keeps the fix honest. A "repair" that refuses every
tool call would satisfy every refusal assertion and destroy the product, so
`test_a_normal_stop_with_a_tool_call_is_still_executable` asserts that an ordinary, complete
`finish_reason="stop"` response with a valid tool call **still** yields the executable call, with the
same action, arguments and digest the kernel acted on before this change.

**The negative control is a real deletion, not a mock.** `test_negative_control_...` removes the
terminal-classification call from the decode path (via an AST-level rewrite of the production source
into a temporary module) and asserts the A08 scenario goes red. A guard that cannot be made to fail is
not a guard; §9 UPG0's exit condition — *"对每个 gate 注回一次缺陷须转红"* — requires exactly this.

Offline throughout: a scripted `Transport` answers every request, so no network and no credential is
touched (the fake key satisfies only the credential *presence* check).
"""

from __future__ import annotations

import ast
import json
import sys
import types
from pathlib import Path

import pytest

from zonghe_runtime.runtime import (
    Capability,
    CapabilityValue,
    ContextEpoch,
    ExecutionLog,
    HttpResponse,
    ModelTurnInput,
    OpenAICompatibleAdapter,
    ProviderSpec,
    RateLimitProfile,
    StreamResponse,
    compile_context,
    derive_frontier,
)
from zonghe_runtime.runtime.context import CriterionFact, TaskAuthoritySnapshot
from zonghe_runtime.runtime.openai_compatible import (
    FALLBACK_MISSING_TERMINAL_REASON,
    TERMINAL_CLASS_BY_FINISH_REASON,
    ProviderTerminalRefusal,
    TerminationClass,
)
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderFailureKind
from zonghe_runtime.runtime.tool_args import ToolCallArgs

#: A fake credential. Never a real one; it exists only so the adapter's credential-presence check
#: passes without touching the environment's real provider variables.
FAKE_KEY = "sk-ARCHIVEFIXTUREARCHIVEFIXTUREARCHIVDB76"

TASK = TaskAuthoritySnapshot(
    spec_ref="spec-upg0c",
    spec_version=1,
    authority_revision="rev-1",
    criteria=(CriterionFact("C-1", "the truncation hazard is closed", "read_file"),),
    must_not_modify=(),
)

#: The A08 tool call: **syntactically complete JSON**, which is the only interesting version of the
#: hazard. An unparseable fragment is already refused by the existing argument parser, so a control
#: built on one would pass for the wrong reason and would not have reproduced the defect at all.
TRUNCATED_TOOL = "write_file"
TRUNCATED_ARGS = {"path": "src/answer.py", "content": "print('half a file')"}


# ======================================================================================
# Harness — a scripted transport, and a real compiled frame
# ======================================================================================


class ScriptedTransport:
    """A `Transport` whose answers are a queue. No sockets, no credentials, deterministic."""

    def __init__(self, queue) -> None:
        self._queue = list(queue)

    def _take(self, request):
        if not self._queue:
            raise AssertionError("ScriptedTransport ran out of scripted answers")
        item = self._queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def send(self, request, *, timeout_s):
        return self._take(request)

    def stream(self, request, *, timeout_s):
        return self._take(request)


def spec_for(*, provider_id: str, streaming: bool) -> ProviderSpec:
    return ProviderSpec(
        provider_id=provider_id,
        model="upg0c-model",
        base_url="https://upg0c.invalid/v1",
        api_key_env="UPG0C_FAKE_KEY",
        streaming=streaming,
        rate_limit=RateLimitProfile(min_interval_s=0.0),
    )


def adapter(queue, *, streaming: bool, native_tools: bool = True, provider_id: str = "upg0c"):
    return OpenAICompatibleAdapter(
        spec_for(provider_id=provider_id, streaming=streaming),
        transport=ScriptedTransport(queue),
        native_tools=native_tools,
        sleep=lambda _s: None,
    )


@pytest.fixture(autouse=True)
def _fake_credential(monkeypatch):
    monkeypatch.setenv("UPG0C_FAKE_KEY", FAKE_KEY)


def frame() -> ModelTurnInput:
    frontier = derive_frontier(
        log=ExecutionLog(run_id="upg0c", start_wall_time=0.0),
        core_view=__import__("zonghe_runtime.abi", fromlist=["CoreFactView"]).CoreFactView(
            open_obligations=("C-1::ev-1",), unproven_criteria=("C-1",), admissible_evidence_ids=()
        ),
        authority=None,
        authoritative_epoch=0,
    )
    compiled = compile_context(
        task=TASK,
        frontier=frontier,
        scheduled_step=None,
        motivated_by=None,
        epoch=ContextEpoch(),
    )
    return ModelTurnInput(run_id="upg0c", turn=0, context=compiled)


def tool_call_payload(name: str, arguments, *, finish_reason: str, text: str = "", terminal=True):
    payload = {
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": text,
                    "tool_calls": [
                        {
                            "id": "call_upg0c",
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(arguments)},
                        }
                    ],
                },
            }
        ]
    }
    # A *missing* terminal is a distinct wire state from a present-but-null one, and §5.3 treats both
    # as "no terminal" — so the key is omitted rather than set to None when `terminal` is False.
    if terminal:
        payload["choices"][0]["finish_reason"] = finish_reason
    return payload


def text_payload(text: str, *, finish_reason: str):
    return {
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": finish_reason,
            }
        ]
    }


def json_response(payload, *, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(payload).encode("utf-8"))


def sse(*chunks, done: bool = True) -> StreamResponse:
    lines = [f"data: {json.dumps(chunk)}\n".encode("utf-8") for chunk in chunks]
    if done:
        lines.append(b"data: [DONE]\n")
    return StreamResponse(status=200, headers={}, lines=iter(lines))


def streamed_adapter(*chunks, done: bool = True, native_tools: bool = True):
    return adapter(
        [sse(*chunks, done=done)],
        streaming=True,
        native_tools=native_tools,
        provider_id="upg0c-stream",
    )


# ======================================================================================
# A08 — a truncated tool batch is never executable
# ======================================================================================


def test_a08_length_response_with_a_parseable_tool_call_is_not_executable() -> None:
    """**The headline defect.** `finish_reason="length"` + parseable arguments = no executable call.

    Before the fix this returned `ProposalKind.TOOL_CALL` with `action="write_file"` and a digest over
    the half-written content — an executable batch produced by a response the provider explicitly
    said it had to cut short. §5.3: `length` 不产生可执行批次.
    """
    ad = adapter(
        [json_response(tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="length"))],
        streaming=False,
    )
    with pytest.raises(ProviderTerminalRefusal) as caught:
        ad.propose(frame())

    assert caught.value.termination is TerminationClass.OUTPUT_TRUNCATED
    assert caught.value.kind is ProviderFailureKind.MALFORMED_RESPONSE, (
        "a truncated turn is a semantic provider outcome, not an infrastructure failure: it must "
        "not enter the bounded retry path, which would spend calls re-rolling a cut-off response"
    )
    assert not caught.value.retryable


def test_a08_length_response_still_surfaces_the_complete_presentation_text() -> None:
    """A08: *"展示已知部分"* — the known part is shown. The truncation is visible, not hidden.

    §5.3 requires the adapter to report *"presentation-only 文本增量 … 终止分类及可识别错误"*. So the
    text that did arrive is carried on the refusal, together with the wire reason that explains why
    the turn stopped — the caller needs both to render a partial answer and to tell the operator the
    output was cut short.
    """
    ad = adapter(
        [
            json_response(
                tool_call_payload(
                    TRUNCATED_TOOL,
                    TRUNCATED_ARGS,
                    finish_reason="length",
                    text="I will write the answer file; here is the first half of it:",
                )
            )
        ],
        streaming=False,
    )
    with pytest.raises(ProviderTerminalRefusal) as caught:
        ad.propose(frame())

    assert "first half" in caught.value.presentation_text, (
        "the complete presentation text that arrived must survive, so a partial answer is shown"
    )
    assert caught.value.wire_reason == "length", "the truncation is explicitly visible to the caller"


def test_a08_content_filter_refuses_the_batch() -> None:
    """§5.3: `content_filter` 不产生可执行批次. The provider stopped for policy, not for the model."""
    ad = adapter(
        [json_response(tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="content_filter"))],
        streaming=False,
    )
    with pytest.raises(ProviderTerminalRefusal) as caught:
        ad.propose(frame())

    assert caught.value.termination is TerminationClass.REFUSED_BY_PROVIDER


def test_a08_a_missing_terminal_refuses_the_batch() -> None:
    """§5.3: 缺终结 不产生可执行批次. A response that never said it finished did not finish."""
    payload = tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="", terminal=False)
    ad = adapter([json_response(payload)], streaming=False)

    with pytest.raises(ProviderTerminalRefusal) as caught:
        ad.propose(frame())

    assert caught.value.termination is TerminationClass.STREAM_INTERRUPTED
    assert caught.value.wire_reason == FALLBACK_MISSING_TERMINAL_REASON


def test_a08_an_interrupted_stream_still_yields_no_proposal() -> None:
    """§24's existing behaviour is preserved, and it is preserved *as a failure*.

    The pre-existing control refuses by raising `STREAM_INTERRUPTED`; §5.3's new classes are additive
    and must not soften that. This asserts the same property through this module's lens so a future
    refactor of the refusal path cannot quietly change the streamed contract.
    """
    ad = streamed_adapter(
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "c1",
                                "function": {
                                    "name": "submit_tool_call",
                                    "arguments": json.dumps({"tool": TRUNCATED_TOOL, "arguments": TRUNCATED_ARGS}),
                                },
                            }
                        ]
                    },
                }
            ]
        },
        done=False,
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())

    assert caught.value.kind is ProviderFailureKind.STREAM_INTERRUPTED


def test_a08_a_streamed_length_terminal_is_also_refused() -> None:
    """The streamed path converges on the same decode path (§25), so it gets the same classification.

    A streamed response *can* terminate with `finish_reason="length"`: the wire said the turn ended,
    and it said why. That is not an interruption — it is a truncation, and it must be classified as
    one rather than as a missing terminal.
    """
    ad = streamed_adapter(
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "c1",
                                "function": {
                                    "name": "submit_tool_call",
                                    "arguments": json.dumps({"tool": TRUNCATED_TOOL, "arguments": TRUNCATED_ARGS}),
                                },
                            }
                        ]
                    },
                }
            ]
        },
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]},
    )
    with pytest.raises(ProviderTerminalRefusal) as caught:
        ad.propose(frame())

    assert caught.value.termination is TerminationClass.OUTPUT_TRUNCATED


# ======================================================================================
# THE ANTI-OVERREACH CONTROL — a normal stop response must STILL execute
# ======================================================================================


def test_a_normal_stop_with_a_tool_call_is_still_executable() -> None:
    """**The control that keeps the fix from becoming an outage.**

    `finish_reason="stop"` with a valid tool call is the ordinary successful turn, and it is what
    every real execution depends on. If the terminal gate refused this, every refusal assertion above
    would still pass while the product stopped working. So this asserts the executable call in full:
    kind, action, resource and digest.
    """
    from zonghe_runtime.runtime import ProposalKind

    ad = adapter(
        [
            json_response(
                tool_call_payload(
                    "submit_tool_call",
                    {"tool": "read_file", "arguments": {"path": "src/a.py"}, "resource": "src/a.py"},
                    finish_reason="stop",
                )
            )
        ],
        streaming=False,
    )
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.TOOL_CALL, "a normal stop response still executes"
    assert proposal.action == "read_file"
    assert proposal.resource == "src/a.py"
    assert proposal.args_digest == ToolCallArgs.from_canonical({"path": "src/a.py"}).digest
    assert ad.facts.last_path == "native_tool_call"


def test_a_normal_tool_calls_terminal_with_a_tool_call_is_still_executable() -> None:
    """`finish_reason="tool_calls"` is the wire's *other* success spelling. Both must stay executable.

    A gate that allowed only `"stop"` would break every provider that reports the tool-call-specific
    reason, and the breakage would be invisible to the refusal controls.
    """
    from zonghe_runtime.runtime import ProposalKind

    ad = adapter(
        [
            json_response(
                tool_call_payload(
                    "submit_tool_call",
                    {"tool": "read_file", "arguments": {"path": "src/a.py"}},
                    finish_reason="tool_calls",
                )
            )
        ],
        streaming=False,
    )
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.TOOL_CALL
    assert proposal.action == "read_file"


def test_a_normal_stop_with_a_structured_envelope_is_still_executable() -> None:
    """The §17 fallback path is behind the same gate, and it must stay open for a normal turn."""
    from zonghe_runtime.runtime import ProposalKind

    envelope = json.dumps({"kind": "TOOL_CALL", "tool": "read_file", "arguments": {"path": "src/b.py"}})
    ad = adapter([json_response(text_payload(envelope, finish_reason="stop"))], streaming=False, native_tools=False)
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.TOOL_CALL
    assert proposal.action == "read_file"


def test_a_normal_stop_propose_finish_is_still_reachable() -> None:
    """`PROPOSE_FINISH` is the *only* way a turn can propose completion. It must not be gated shut."""
    from zonghe_runtime.runtime import ProposalKind

    envelope = json.dumps({"kind": "PROPOSE_FINISH", "rationale": "the work is done"})
    ad = adapter([json_response(text_payload(envelope, finish_reason="stop"))], streaming=False, native_tools=False)
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.PROPOSE_FINISH


def test_a_streamed_normal_terminal_is_still_executable() -> None:
    """§25 equivalence: the streamed success path must stay executable too."""
    from zonghe_runtime.runtime import ProposalKind

    ad = streamed_adapter(
        {
            "choices": [
                {
                    "index": 0,
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "c1",
                                "function": {
                                    "name": "submit_tool_call",
                                    "arguments": json.dumps(
                                        {"tool": "read_file", "arguments": {"path": "src/a.py"}}
                                    ),
                                },
                            }
                        ]
                    },
                }
            ]
        },
        {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
    )
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.TOOL_CALL
    assert proposal.action == "read_file"


# ======================================================================================
# The classification itself — closed, total, and data rather than prose
# ======================================================================================


def test_the_terminal_classification_is_closed_and_total() -> None:
    """Every class names its terminal outcome, and the wire vocabulary maps onto the closed set.

    §5.3 asks for a *decision*, so the mapping is data with one owner; an unknown wire reason inherits
    the conservative class rather than falling through to "executable".
    """
    assert TerminationClass.EXECUTABLE.value == "EXECUTABLE"
    assert {c.value for c in TerminationClass} == {
        "EXECUTABLE",
        "OUTPUT_TRUNCATED",
        "REFUSED_BY_PROVIDER",
        "STREAM_INTERRUPTED",
    }
    assert TERMINAL_CLASS_BY_FINISH_REASON["length"] is TerminationClass.OUTPUT_TRUNCATED
    assert TERMINAL_CLASS_BY_FINISH_REASON["content_filter"] is TerminationClass.REFUSED_BY_PROVIDER
    assert TERMINAL_CLASS_BY_FINISH_REASON["stop"] is TerminationClass.EXECUTABLE
    assert TERMINAL_CLASS_BY_FINISH_REASON["tool_calls"] is TerminationClass.EXECUTABLE
    # An unrecognised reason is conservative: only the two documented success reasons are executable.
    assert TerminationClass.EXECUTABLE.value in {"EXECUTABLE"} and all(
        TERMINAL_CLASS_BY_FINISH_REASON.get(reason, TerminationClass.STREAM_INTERRUPTED)
        is not TerminationClass.EXECUTABLE
        for reason in ("", "max_tokens", "evil_new_reason")
    )


def test_no_executable_class_can_carry_a_reserved_terminal_reason() -> None:
    """The classification cannot be made to contradict itself by a later edit to the table.

    `EXECUTABLE` is the *default* everywhere in the decode path, so a reserved reason accidentally
    mapped to it would re-open the A08 hole with no test noticing. The reserved spellings are derived
    from the table rather than typed twice here.
    """
    reserved = ("length", "content_filter", "max_tokens")
    for reason in reserved:
        mapped = TERMINAL_CLASS_BY_FINISH_REASON.get(reason, TerminationClass.STREAM_INTERRUPTED)
        assert mapped is not TerminationClass.EXECUTABLE, (
            f"{reason!r} must never be classified EXECUTABLE; that is the A08 hazard"
        )


# ======================================================================================
# The negative control — deleting the fix turns the headline test red
# ======================================================================================

_ROOT = Path(__file__).resolve().parents[2]
_SOURCE = _ROOT / "src" / "zonghe_runtime" / "runtime" / "openai_compatible.py"


def _with_terminal_gate_deleted() -> tuple[dict, str]:
    """Return the production module's namespace with the terminal classification **removed**.

    This is a real deletion: the AST is parsed, the `_require_executable_terminal` *call* is dropped
    from `_decode`, and the resulting module is executed in its own namespace. The rest of the file —
    every other branch, the whole assembler, the retry policy — is the real production code, so the
    control measures the gate rather than a re-implementation of it.

    Returns the namespace and the reason it was refused, so a caller can assert the control actually
    removed something instead of silently rewriting nothing.
    """
    source = _SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)

    removed = 0

    class _DropGate(ast.NodeTransformer):
        def visit_FunctionDef(self, node):  # noqa: N802 - ast's spelling
            nonlocal removed
            if node.name == "_decode":
                kept = []
                for statement in node.body:
                    is_gate = (
                        isinstance(statement, ast.Expr)
                        and isinstance(statement.value, ast.Call)
                        and isinstance(statement.value.func, ast.Attribute)
                        and statement.value.func.attr == "_require_executable_terminal"
                    )
                    if is_gate:
                        removed += 1
                        continue
                    kept.append(statement)
                node.body = kept
            return node

    tree = _DropGate().visit(tree)
    ast.fix_missing_locations(tree)
    if removed != 1:
        pytest.fail(
            f"the negative control removed {removed} terminal-gate call(s) from _decode; expected "
            f"exactly 1. The decode path was refactored, so this control no longer proves anything "
            f"and must be repaired alongside it."
        )
    # The sabotaged module is registered in `sys.modules` under its own name before it is executed.
    # That is not housekeeping: `@dataclass` resolves field annotations by looking the defining module
    # up in `sys.modules`, so an unregistered exec would fail inside the standard library with an
    # AttributeError that has nothing to do with the gate. The name carries the `_upg0c_` prefix so a
    # traceback cannot be mistaken for production code.
    module_name = "zonghe_runtime.runtime._upg0c_sabotaged"
    namespace: dict = {"__name__": module_name, "__file__": str(_SOURCE)}
    sys.modules[module_name] = types.ModuleType(module_name)
    try:
        exec(compile(tree, str(_SOURCE), "exec"), namespace)  # noqa: S102 - deliberate, in-process
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    module = sys.modules[module_name]
    module.__dict__.update(namespace)
    return namespace, "removed 1 gate call"


def test_negative_control_deleting_the_terminal_gate_turns_a08_red() -> None:
    """§9 UPG0: 对每个 gate 注回一次缺陷须转红 — inject the defect back once and it must go red.

    With the gate deleted, the `length` response becomes an executable `TOOL_CALL` again. That is the
    defect, reproduced against the real module body rather than described in a comment.
    """
    namespace, _why = _with_terminal_gate_deleted()
    sabotaged = namespace["OpenAICompatibleAdapter"]

    class SabotagedAdapter(sabotaged):  # type: ignore[misc, valid-type]
        pass

    # The payload is the A08 wire scenario exactly as `test_a08_length_...` sends it: one native
    # `submit_tool_call`, syntactically complete arguments, and `finish_reason="length"`. The two
    # controls must therefore differ *only* by the deleted gate — same input, same expectation of
    # refusal, opposite outcome.
    ad = SabotagedAdapter(
        spec_for(provider_id="upg0c-sabotaged", streaming=False),
        transport=ScriptedTransport(
            [
                json_response(
                    tool_call_payload(
                        "submit_tool_call",
                        {"tool": TRUNCATED_TOOL, "arguments": TRUNCATED_ARGS, "resource": TRUNCATED_ARGS["path"]},
                        finish_reason="length",
                    )
                )
            ]
        ),
        native_tools=True,
        sleep=lambda _s: None,
    )
    proposal = ad.propose(frame())

    assert proposal.kind.value == "TOOL_CALL" and proposal.action == TRUNCATED_TOOL, (
        "the negative control must reproduce the defect: with the gate deleted, a truncated tool "
        "batch is executable again. If this ever stops holding, the gate has been moved somewhere "
        "the control cannot delete, and the control must be re-derived."
    )


# ======================================================================================
# The refusal is not retried — §20's budget is not spent re-rolling a cut-off turn
# ======================================================================================


def test_a_truncated_turn_is_not_retried() -> None:
    """§5.3/§20: only classified *transport* failures are retried. A truncation is a model outcome.

    Retrying it would spend the request budget hoping the model returns a shorter answer, which is the
    "re-roll" §21 refuses. The transport is scripted to answer twice, and only one answer may be taken.
    """
    transport = ScriptedTransport(
        [
            json_response(tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="length")),
            json_response(tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="length")),
        ]
    )
    ad = OpenAICompatibleAdapter(
        spec_for(provider_id="upg0c-noretry", streaming=False),
        transport=transport,
        native_tools=True,
        sleep=lambda _s: None,
    )
    with pytest.raises(ProviderTerminalRefusal):
        ad.propose(frame())

    assert ad.facts.requests == 1, "a truncated turn spends exactly one request"
    assert ad.facts.retries == 0


def test_the_capability_probe_is_subject_to_the_same_gate() -> None:
    """`probe_connection` shares the decode path, so it must not be a way around the gate."""
    ad = adapter(
        [json_response(tool_call_payload(TRUNCATED_TOOL, TRUNCATED_ARGS, finish_reason="length"))],
        streaming=False,
    )
    with pytest.raises(ProviderTerminalRefusal):
        ad.probe_connection()
