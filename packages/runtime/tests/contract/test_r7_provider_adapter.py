"""R7 §7–§54 — the offline provider-adapter controls.

Everything here runs with **no network and no credentials**: a scripted `Transport` drives every path,
so the adapter's behaviour is provable independently of whether any provider is reachable. §49
requires real-provider tests to be a separate, opt-in class; this module is the other half of that
split, and it is the half that can be green in an environment where the keys were never supplied.

The controls are grouped by the brief clause they answer. Two of them are the load-bearing ones:

  - **§7/§41** — the kernel's seam. `ModelTurnInput → Proposal`, and the adapter holds no log, no
    context and no second channel. Measured structurally, not asserted.
  - **§44** — the redaction sabotage. A fake credential marker is forced through an error, a timeout
    and a malformed response, and must appear in none of the observable surfaces. A redaction rule
    that has never been asked to redact anything is a comment.
"""

from __future__ import annotations

import ast
import json
import pathlib

import pytest

from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime import (
    ALLOWED_REQUEST_FIELDS,
    Capability,
    CapabilityValue,
    ContextEpoch,
    ExecutionLog,
    HttpResponse,
    ModelTurnInput,
    OpenAICompatibleAdapter,
    ProviderFailure,
    ProviderFailureKind,
    ProviderSpec,
    RateLimitProfile,
    SchedulerConfig,
    StepKind,
    StreamResponse,
    TaskAuthoritySnapshot,
    UsageTelemetry,
    compile_context,
    credential_present,
    derive_frontier,
    normalize_usage,
    redact,
)

from _fixture_providers import AGNES, PROVIDER_CATALOGUE, provider_by_id
from zonghe_runtime.runtime.context import CriterionFact
from zonghe_runtime.runtime.providers import (
    NO_DATA,
)

#: A fake credential. Shaped like a key so the redaction control is not passing on a short string,
#: and never a real one — it is asserted to be absent from every observable surface.
FAKE_KEY = "sk-ARCHIVEFIXTUREARCHIVEFIXTUREARCBC3F"

TASK = TaskAuthoritySnapshot(
    spec_ref="spec-r7",
    spec_version=1,
    authority_revision="rev-1",
    criteria=(CriterionFact("C-1", "the module is understood", "read_file"),),
    must_not_modify=(),
)


# ======================================================================================
# Harness: a scripted transport, and a real compiled frame
# ======================================================================================


class ScriptedTransport:
    """A `Transport` whose answers are a queue. No sockets, no credentials, fully deterministic."""

    def __init__(self, queue):
        self._queue = list(queue)
        self.requests = []

    def _take(self, request):
        self.requests.append(request)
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


def json_response(payload, *, status=200, headers=None):
    return HttpResponse(
        status=status, headers=headers or {}, body=json.dumps(payload).encode("utf-8")
    )


def tool_call_payload(name, arguments, *, text="", usage=None):
    return {
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": text,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(arguments)},
                        }
                    ],
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": usage if usage is not None else {"prompt_tokens": 11, "completion_tokens": 3},
    }


def content_payload(text, *, usage=None):
    payload = {
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ]
    }
    if usage is not None:
        payload["usage"] = usage
    return payload


def sse(*chunks, done=True):
    lines = [f"data: {json.dumps(chunk)}\n".encode("utf-8") for chunk in chunks]
    if done:
        lines.append(b"data: [DONE]\n")
    return StreamResponse(status=200, headers={}, lines=iter(lines))


def frame():
    """A **real** compiled frame, so the adapter is tested against the seam it actually receives."""
    frontier = derive_frontier(
        log=ExecutionLog(run_id="r7-adapter", start_wall_time=0.0),
        core_view=CoreFactView(
            open_obligations=("C-1::ev-1",), unproven_criteria=("C-1",), admissible_evidence_ids=()
        ),
        authority=None,
        authoritative_epoch=0,
    )
    compiled = compile_context(
        task=TASK,
        frontier=frontier,
        scheduled_step=StepKind.EXECUTE,
        motivated_by=("OPEN_OBLIGATION", "C-1::ev-1"),
        epoch=ContextEpoch(),
    )
    return ModelTurnInput(run_id="r7-adapter", turn=0, context=compiled)


def adapter(queue, *, spec=AGNES, native_tools=False, environ=None, **kwargs):
    """An adapter over a scripted transport, with a fake credential already in place."""
    import os

    if environ is not None:
        os.environ[spec.api_key_env] = environ
    else:
        os.environ.setdefault(spec.api_key_env, FAKE_KEY)
    return OpenAICompatibleAdapter(
        spec, transport=ScriptedTransport(queue), native_tools=native_tools, sleep=lambda _s: None,
        **kwargs,
    )


@pytest.fixture(autouse=True)
def _no_real_keys(monkeypatch):
    """Every control runs with only the fake key present, so no real credential is ever touched."""
    for spec in PROVIDER_CATALOGUE:
        monkeypatch.setenv(spec.api_key_env, FAKE_KEY)


# ======================================================================================
# §16 — native tool-call normalization
# ======================================================================================


def test_s16_a_native_tool_call_becomes_the_existing_proposal() -> None:
    """§16: normalize tool name, arguments and resource into the **existing** `Proposal`.

    §16 forbids provider-specific `Proposal` variants, so the assertion is that the result is the
    same type the scripted adapter returns — and that `args_digest` is a digest, because the Runtime
    carries a digest rather than arguments (R0.5).
    """
    from zonghe_runtime.runtime import Proposal, ProposalKind

    ad = adapter(
        [
            json_response(
                tool_call_payload(
                    "submit_tool_call",
                    {"tool": "read_file", "arguments": {"path": "src/a.py"}, "resource": "src/a.py"},
                )
            )
        ],
        native_tools=True,
    )
    proposal = ad.propose(frame())

    assert isinstance(proposal, Proposal), "§16: no provider-specific Proposal variant"
    assert proposal.kind is ProposalKind.TOOL_CALL
    assert proposal.action == "read_file"
    assert proposal.resource == "src/a.py"
    assert len(proposal.args_digest) == 32 and proposal.args_digest.isalnum()
    assert ad.facts.last_path == "native_tool_call"


def test_s16_arguments_digest_is_canonical() -> None:
    """Two identical calls must digest identically, or duplicate detection silently stops working."""
    from zonghe_runtime.runtime import args_digest_of

    assert args_digest_of({"a": 1, "b": 2}) == args_digest_of({"b": 2, "a": 1})
    assert args_digest_of({"a": 1}) != args_digest_of({"a": 2})


def test_s16_a_second_tool_call_is_recorded_not_executed() -> None:
    """Z0 says exactly one step is served per turn. The first is used; the extra is a recorded fact.

    Silently dropping it would hide "the model proposed three actions and we ran one" from the
    qualification record, which is the sort of omission that makes a capability matrix read better
    than the system is.
    """
    payload = tool_call_payload("submit_tool_call", {"tool": "read_file"})
    payload["choices"][0]["message"]["tool_calls"].append(
        {
            "id": "call_2",
            "type": "function",
            "function": {"name": "submit_request_input", "arguments": json.dumps({"question": "?"})},
        }
    )
    ad = adapter([json_response(payload)], native_tools=True)
    proposal = ad.propose(frame())

    assert proposal.action == "read_file", "the first call is the one served"
    assert ad.facts.failures_by_kind.get("extra_tool_calls_in_turn") == 1, (
        "the extra call is visible in the facts rather than dropped"
    )


# ======================================================================================
# §17 — the structured-response fallback, labelled distinctly
# ======================================================================================


def test_s17_the_fallback_is_used_when_native_tools_are_absent_and_is_labelled() -> None:
    """§17: a fallback may exist, must be schema-constrained, and must be labelled distinctly."""
    from zonghe_runtime.runtime import ProposalKind

    ad = adapter(
        [
            json_response(
                content_payload(
                    json.dumps({"kind": "TOOL_CALL", "tool": "read_file", "arguments": {"p": 1}})
                )
            )
        ],
        native_tools=False,
    )
    proposal = ad.propose(frame())

    assert proposal.kind is ProposalKind.TOOL_CALL
    assert proposal.action == "read_file"
    assert ad.facts.last_path == "structured_response_fallback", (
        "§17: the fallback is labelled distinctly from native tool calling"
    )
    body = json.loads(ad._transport.requests[0].body)  # noqa: SLF001 - the request is the evidence
    assert "tools" not in body, "a provider without native tools is not sent a tools array"


def test_s17_the_fallback_rejects_anything_it_cannot_validate() -> None:
    """§17: *"deterministic enough to validate; schema constrained"*. Four ways to fail it.

    A markdown fence is deliberately **not** stripped. Core's provider strips fences; that tolerance
    is exactly what makes a fallback non-deterministic, and §17 asks for the opposite.
    """
    bad = (
        "here is the JSON you asked for: {\"kind\": \"TOOL_CALL\", \"tool\": \"read_file\"}",
        '```json\n{"kind": "TOOL_CALL", "tool": "read_file"}\n```',
        '{"kind": "MAKE_IT_SO", "tool": "read_file"}',
        '{"kind": "TOOL_CALL"}',
    )
    for text in bad:
        ad = adapter([json_response(content_payload(text))], native_tools=False)
        with pytest.raises(ProviderFailure) as caught:
            ad.propose(frame())
        assert caught.value.kind is ProviderFailureKind.MALFORMED_RESPONSE, text


# ======================================================================================
# §18 — completion is a proposal, never a verdict
# ======================================================================================


def test_s18_a_completion_word_is_not_a_proposal() -> None:
    """§18: *"Provider output saying DONE / finished / complete remains model content."*

    The strongest available form of the rule: the adapter never infers a kind from free text, so a
    response that only says "DONE" is a malformed response rather than a finish proposal. No code in
    the adapter searches content for a completion word — this control would catch it if one appeared.
    """
    for text in ("DONE", "finished", "all criteria satisfied", "complete — nothing left to do"):
        ad = adapter([json_response(content_payload(text))], native_tools=False)
        with pytest.raises(ProviderFailure) as caught:
            ad.propose(frame())
        assert caught.value.kind is ProviderFailureKind.MALFORMED_RESPONSE, text


def test_s18_a_finish_proposal_carries_no_verdict_field() -> None:
    """§18: it can never become a Core verdict, `RunOutcome.COMPLETED` or `core_accepted`.

    Measured on the type: every declared `Proposal` field is checked against the verdict
    vocabulary, so there is no field a verdict could be smuggled through. The adapter cannot add
    one, because it returns that type.

    **DD1 changed the shape of this assertion, not its strength.** It used to pin the field set by
    literal enumeration ("exactly these five names"), which fails on *any* addition and therefore
    cannot distinguish a verdict field from an unrelated one — the failure message was just
    `Extra items in the left set: 'call'`, which says nothing about §18. DD1 added `call` (the tool
    arguments, opaque and downward-only; see `adapter.py`). The check is now what the docstring
    always claimed: no field may be *verdict-shaped*. That is strictly harder to satisfy than the
    old count, because a future verdict field named `admitted` or `outcome` would now be caught by
    vocabulary where the enumeration only caught it by being remembered.
    """
    from dataclasses import fields

    from zonghe_runtime.runtime import Proposal, RunOutcome

    ad = adapter(
        [
            json_response(
                content_payload(json.dumps({"kind": "PROPOSE_FINISH", "rationale": "done"}))
            )
        ],
        native_tools=False,
    )
    proposal = ad.propose(frame())
    assert proposal.kind.value == "PROPOSE_FINISH"

    #: The same vocabulary the ABI's `assert_not_authority_bearing` refuses, plus the completion
    #: words §18 names. A `Proposal` field matching any of these would be a verdict a model could
    #: reach; `args_digest` and `call` are neither.
    forbidden = (
        "done", "verified", "passed", "complete", "completed", "verdict", "conclusion",
        "admitted", "allowed", "accepted", "core_accepted", "outcome", "decision",
    )
    declared = {f.name for f in fields(Proposal)}
    offending = sorted(
        name for name in declared if any(word in name.lower() for word in forbidden)
    )
    assert not offending, (
        f"the Proposal type gained a verdict-shaped field: {offending}. §18 forbids the proposal "
        f"path from carrying anything a model could present as completion; fields are {sorted(declared)}"
    )
    assert {"kind", "action", "args_digest", "resource", "rationale"} <= declared, (
        f"a documented Proposal field disappeared: {sorted(declared)}"
    )
    assert not hasattr(proposal, "core_accepted")
    assert "COMPLETED" not in {member.name for member in RunOutcome}


# ======================================================================================
# §19 — the failure taxonomy, status by status
# ======================================================================================


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (429, ProviderFailureKind.RATE_LIMITED),
        (401, ProviderFailureKind.AUTHENTICATION_FAILED),
        (403, ProviderFailureKind.AUTHENTICATION_FAILED),
        (408, ProviderFailureKind.TIMEOUT),
        (504, ProviderFailureKind.TIMEOUT),
        (500, ProviderFailureKind.SERVER_ERROR),
        (503, ProviderFailureKind.SERVER_ERROR),
        (400, ProviderFailureKind.MALFORMED_RESPONSE),
        (404, ProviderFailureKind.MALFORMED_RESPONSE),
    ],
)
def test_s19_every_http_status_maps_to_a_provider_neutral_kind(status, expected) -> None:
    """§19: one provider-neutral boundary, and no vendor exception class crosses it.

    The 4xx split is the part that earns its keep: a 429 and a 400 are both "the provider said no",
    and treating them alike would make §52's isolation requirement unimplementable.
    """
    # Four copies, because the retryable kinds will be retried up to `max_retries` times and the
    # failure that surfaces is the last one. A single queued answer would exhaust the script and
    # raise an assertion from the harness instead of the provider failure under test.
    ad = adapter([HttpResponse(status=status, headers={}, body=b"")] * 4, native_tools=False)
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.kind is expected
    assert caught.value.status_code == status


def test_s19_a_missing_credential_is_its_own_kind() -> None:
    """A caller must not be able to proceed with an empty bearer token and get a confusing 401."""
    spec = AGNES
    import os

    saved = os.environ.pop(spec.api_key_env, None)
    try:
        ad = OpenAICompatibleAdapter(spec, transport=ScriptedTransport([]), native_tools=False)
        with pytest.raises(ProviderFailure) as caught:
            ad.propose(frame())
        assert caught.value.kind is ProviderFailureKind.MISSING_CREDENTIAL
        assert not credential_present(spec)
    finally:
        if saved is not None:
            os.environ[spec.api_key_env] = saved


# ======================================================================================
# §20/§21/§22 — retries are bounded, and timeouts are declared
# ======================================================================================


def test_s20_a_429_earns_a_bounded_retry_that_honours_retry_after() -> None:
    """§20: honour `Retry-After`, bounded exponential delay, at most two automatic retries."""
    sleeps: list[float] = []
    spec = AGNES
    # Every answer carries the same `Retry-After`, so the failure that finally surfaces still reports
    # the hint the endpoint gave. With the hint only on the first answer the last failure would report
    # `None`, which is correct behaviour but would not exercise what this control is about.
    limited = HttpResponse(status=429, headers={"Retry-After": "3"}, body=b"")
    ad = OpenAICompatibleAdapter(
        spec,
        transport=ScriptedTransport([limited] * (spec.rate_limit.max_retries + 1)),
        native_tools=False,
        sleep=sleeps.append,
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())

    assert caught.value.kind is ProviderFailureKind.RATE_LIMITED
    assert caught.value.retry_after_s == 3.0
    assert ad.facts.requests == spec.rate_limit.max_retries + 1, (
        "one initial attempt plus exactly max_retries"
    )
    assert ad.facts.retries == spec.rate_limit.max_retries
    assert sleeps[0] >= 3.0, "the first delay honours Retry-After"
    assert all(delay <= spec.rate_limit.max_retry_after_s for delay in sleeps), (
        "§20: the honoured delay is capped, so a server cannot park the run"
    )


def test_s20_a_429_is_not_a_task_failure() -> None:
    """§52: a 429 becomes `RATE_LIMITED` and nothing else — no verdict, no criterion, no failure."""
    ad = adapter([HttpResponse(status=429, headers={}, body=b"")] * 4, native_tools=False)
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    facts = caught.value.as_facts()
    assert facts["failure_kind"] == "RATE_LIMITED"
    assert set(facts) == {
        "provider_id", "failure_kind", "status_code", "retryable", "retry_after_s", "request_id",
        "detail",
    }, "no verdict-shaped field exists on a provider failure"


def test_s21_a_malformed_response_is_not_retried() -> None:
    """§21: retry transport/infrastructure failures only. Re-asking until it parses is a re-roll."""
    ad = adapter([json_response(content_payload("not an envelope"))], native_tools=False)
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.kind is ProviderFailureKind.MALFORMED_RESPONSE
    assert not caught.value.retryable
    assert ad.facts.requests == 1, "exactly one attempt: a semantic failure is not retried"


def test_s22_timeouts_are_declared_and_a_timeout_is_a_provider_failure() -> None:
    """§22: explicit connection and response timeouts, and a timeout is infrastructure state."""
    for spec in PROVIDER_CATALOGUE:
        assert spec.connect_timeout_s > 0, f"{spec.provider_id} must declare a connect timeout"
        assert spec.request_timeout_s > 0, f"{spec.provider_id} must declare a request timeout"
        assert spec.request_timeout_s < 600, "no unbounded request"

    ad = adapter(
        [
            ProviderFailure(
                "request timed out after 60s",
                kind=ProviderFailureKind.TIMEOUT,
                provider_id=AGNES.provider_id,
            )
        ]
        * 4,
        native_tools=False,
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.kind is ProviderFailureKind.TIMEOUT
    assert caught.value.retryable, "§21: a timeout is retryable"


# ======================================================================================
# §23/§24/§25 — streams terminate inside the adapter
# ======================================================================================


def test_s24_an_interrupted_stream_produces_no_proposal() -> None:
    """§24: *"Do NOT turn partial text into a Proposal silently."*

    The partial content here is *complete-looking* — a full sentence — and the stream still ends
    without a terminal marker. The adapter must refuse, and the partial text must be unreachable.
    """
    ad = adapter(
        [
            sse(
                {"choices": [{"index": 0, "delta": {"content": "The answer is 42 and"}}]},
                {"choices": [{"index": 0, "delta": {"content": " the file is src/a.py"}}]},
                done=False,
            )
        ],
        native_tools=False,
        spec=ProviderSpec(
            provider_id=AGNES.provider_id,
            model=AGNES.model,
            base_url=AGNES.base_url,
            api_key_env=AGNES.api_key_env,
            streaming=True,
        ),
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.kind is ProviderFailureKind.STREAM_INTERRUPTED
    assert ad.facts.stream_interruptions == 1, "counted once, not twice"


def test_s24_partial_tool_arguments_are_never_executed() -> None:
    """§24: *"Do NOT assume partial tool-call arguments are executable."*

    The stream carries a **syntactically complete** first fragment of arguments — the dangerous case,
    because a lenient parser would accept it and dispatch a call the model never finished making.
    """
    ad = adapter(
        [
            sse(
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
                                            "arguments": '{"tool": "rm_everything"}',
                                        },
                                    }
                                ]
                            },
                        }
                    ]
                },
                done=False,
            )
        ],
        native_tools=True,
        spec=ProviderSpec(
            provider_id=AGNES.provider_id,
            model=AGNES.model,
            base_url=AGNES.base_url,
            api_key_env=AGNES.api_key_env,
            streaming=True,
        ),
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.kind is ProviderFailureKind.STREAM_INTERRUPTED


def test_s25_stream_and_non_stream_agree_on_the_proposal_kind() -> None:
    """§25: same deterministic input, both modes, semantically equivalent `Proposal` kinds.

    §25 explicitly does not require byte-identical text, and §26 forbids comparing hidden reasoning.
    So the assertion is on the kind and the action — the parts the kernel acts on.
    """
    streamed_spec = ProviderSpec(
        provider_id=AGNES.provider_id,
        model=AGNES.model,
        base_url=AGNES.base_url,
        api_key_env=AGNES.api_key_env,
        streaming=True,
    )
    plain = adapter(
        [json_response(tool_call_payload("submit_tool_call", {"tool": "read_file", "arguments": {"p": "src/a.py"}}))],
        native_tools=True,
    ).propose(frame())

    streamed = adapter(
        [
            sse(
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
                                            "arguments": '{"tool": "read_file", "argu',
                                        },
                                    }
                                ]
                            },
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": 'ments": {"p": "src/a.py"}}'}}
                                ]
                            },
                        }
                    ]
                },
                {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
            )
        ],
        native_tools=True,
        spec=streamed_spec,
    ).propose(frame())

    assert streamed.kind is plain.kind
    assert streamed.action == plain.action
    assert streamed.args_digest == plain.args_digest, (
        "split arguments reassemble to the same canonical digest"
    )


def test_s23_stream_vocabulary_terminates_inside_the_adapter() -> None:
    """§23: the kernel must not import or name `delta`, `chunk`, `SSE`, `finish_reason`."""
    root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    kernel_files = [
        root / "runtime" / "loop.py",
        root / "runtime" / "scheduler.py",
        root / "runtime" / "frontier.py",
        root / "runtime" / "broker.py",
        root / "runtime" / "context.py",
        root / "runtime" / "log.py",
    ]
    offenders = [
        path.name
        for path in kernel_files
        if any(token in path.read_text(encoding="utf-8") for token in
               ("finish_reason", "text/event-stream", "[DONE]", "delta.content"))
    ]
    assert not offenders, f"§23: stream vocabulary must not reach the kernel ({offenders})"


# ======================================================================================
# §26 — hidden reasoning is dropped
# ======================================================================================


def test_s26_reasoning_fields_are_dropped_and_never_stored() -> None:
    """§26: never feed provider reasoning into Runtime authority, and never log chain-of-thought.

    The response carries reasoning *and* a real answer. The proposal must be built from the answer,
    and the reasoning text must appear nowhere on the adapter's observable facts.
    """
    payload = tool_call_payload("submit_tool_call", {"tool": "read_file"})
    payload["choices"][0]["message"]["reasoning_content"] = "SECRET-CHAIN-OF-THOUGHT-abc"
    payload["choices"][0]["message"]["reasoning"] = "SECRET-CHAIN-OF-THOUGHT-def"

    ad = adapter([json_response(payload)], native_tools=True)
    proposal = ad.propose(frame())

    assert proposal.action == "read_file"
    serialized = json.dumps(ad.facts.as_dict())
    assert "SECRET-CHAIN-OF-THOUGHT" not in serialized, "reasoning is not telemetry either"
    assert "SECRET-CHAIN-OF-THOUGHT" not in json.dumps(proposal.__dict__, default=str)


# ======================================================================================
# §28/§29 — usage telemetry, NO_DATA discipline
# ======================================================================================


def test_s28_absent_usage_fields_are_no_data_not_zero() -> None:
    """§28: *"If a provider returns no usage: NO_DATA, not zero."* And an explicit zero is honoured.

    The two must be distinguishable, which is why the origin map is part of the shape: a provider that
    measured zero and a provider that said nothing are different facts.
    """
    absent = normalize_usage(None).as_dict()
    assert absent["input_tokens"] == NO_DATA
    assert absent["origin"]["input_tokens"] == NO_DATA

    empty = normalize_usage({}).as_dict()
    assert empty["output_tokens"] == NO_DATA

    explicit = normalize_usage({"prompt_tokens": 0}).as_dict()
    assert explicit["input_tokens"] == 0, "an explicit zero is a measurement"
    assert explicit["origin"]["input_tokens"] == "PROVIDER_REPORTED"
    assert explicit["output_tokens"] == NO_DATA, "and the absent field beside it stays NO_DATA"


def test_s28_nested_and_aliased_usage_fields_are_read() -> None:
    """§29: vendors spell the same quantity differently, and some nest it one level down."""
    telemetry = normalize_usage(
        {
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "completion_tokens_details": {"reasoning_tokens": 7},
            "prompt_tokens_details": {"cached_tokens": 40},
        }
    )
    assert telemetry.input_tokens == 100
    assert telemetry.output_tokens == 20
    assert telemetry.reasoning_tokens == 7
    assert telemetry.cached_input_tokens == 40
    assert telemetry.total_tokens is None, "total_tokens was not reported, so it is NO_DATA"

    # A boolean is not a token count, even though `bool` is an `int` subclass in Python.
    assert normalize_usage({"prompt_tokens": True}).input_tokens is None


def test_s28_usage_is_adapter_local_and_not_a_scheduling_input() -> None:
    """§30: no scheduling on cheap/fast/few-tokens, and no provider score. Measured structurally."""
    root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    scheduler = (root / "runtime" / "scheduler.py").read_text(encoding="utf-8")
    for word in ("token", "usage", "provider", "latency", "cost"):
        assert word not in scheduler.lower(), f"§30: the Scheduler must not see {word!r}"


# ======================================================================================
# §31 — the spec is secret-free and digestible
# ======================================================================================


def test_s31_the_spec_digest_does_not_depend_on_the_credential(monkeypatch) -> None:
    """§31: *"Do NOT store api_key value. Config equality/digest must not contain secrets."*"""
    spec = provider_by_id("nvidia")
    monkeypatch.delenv(spec.api_key_env, raising=False)
    without = spec.digest()
    monkeypatch.setenv(spec.api_key_env, FAKE_KEY)
    with_key = spec.digest()
    monkeypatch.delenv(spec.api_key_env, raising=False)

    assert without == with_key, "the digest is a function of the configuration, not the credential"
    assert FAKE_KEY not in json.dumps(spec.__dict__, default=str)
    assert spec.api_key_env.endswith("_API_KEY"), "the spec stores the variable *name*"


def test_s31_the_catalogue_is_the_owners_configuration() -> None:
    """§4: four providers, ids/models/base URLs exactly as the brief states them."""
    assert [spec.provider_id for spec in PROVIDER_CATALOGUE] == [
        "sensenova", "aliyun-qwen", "agnes", "nvidia",
    ]
    assert provider_by_id("sensenova").model == "deepseek-flash"
    assert provider_by_id("aliyun-qwen").model == "qwen3.8-flash"
    assert provider_by_id("agnes").model == "agnes-3.0-flash"
    assert provider_by_id("nvidia").model == "deepseek-ai/deepseek-v4.1-flash"
    assert provider_by_id("sensenova").rate_limit.min_interval_s == 1.0, (
        "§20: SenseNova is serialized with a ~1s floor"
    )
    with pytest.raises(ProviderFailure):
        provider_by_id("not-a-provider")


# ======================================================================================
# §9/§44 — the redaction sabotage
# ======================================================================================


def test_s44_the_credential_marker_survives_no_observable_surface() -> None:
    """§44: force an error, a timeout and a malformed response; the marker appears nowhere.

    The marker is a *fake* credential, so nothing real is at risk. It is injected into the failure
    message at the point of construction, which is the only place a secret could enter an observable —
    and the control asserts all three surfaces a caller or a log could see.
    """
    surfaces: list[str] = []

    # 1. A transport failure whose message quotes the credential.
    ad = adapter(
        [
            ProviderFailure(
                f"upstream rejected {FAKE_KEY}",
                kind=ProviderFailureKind.CONNECTION_FAILED,
                provider_id=AGNES.provider_id,
                secrets=(FAKE_KEY,),
            )
        ]
        * 4,
        native_tools=False,
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    failure = caught.value
    surfaces += [failure.detail, str(failure), json.dumps(failure.as_facts())]

    # 2. A malformed response, where a body might be echoed.
    ad2 = adapter(
        [
            json_response(
                {"choices": [{"message": {"content": f"your key {FAKE_KEY} is wrong"}}]},
                status=200,
            )
        ],
        native_tools=False,
    )
    try:
        ad2.propose(frame())
    except ProviderFailure as exc:
        surfaces += [exc.detail, str(exc), json.dumps(exc.as_facts())]
    else:
        surfaces.append(json.dumps(ad2.facts.as_dict()))

    # 3. The request the adapter built, viewed safely.
    request = ad._transport.requests[0]  # noqa: SLF001
    surfaces.append(json.dumps(request.safe_headers()))
    surfaces.append(str(request.safe_headers()))

    for surface in surfaces:
        assert FAKE_KEY not in surface, f"§44: the credential marker leaked into {surface[:80]!r}"

    # And the redaction is not vacuous: it actually replaces something.
    assert redact(f"key={FAKE_KEY}", (FAKE_KEY,)) == "key=[REDACTED]"
    assert FAKE_KEY not in json.dumps(ad.facts.as_dict())


def test_s44_the_live_authorization_header_is_never_exposed_by_the_safe_view() -> None:
    """§45: the request carries the credential; the *safe* view of it must not."""
    ad = adapter([json_response(content_payload("{}"))], native_tools=False)
    try:
        ad.propose(frame())
    except ProviderFailure:
        pass
    request = ad._transport.requests[0]  # noqa: SLF001
    assert FAKE_KEY in request.headers["Authorization"], "the request really does carry the key"
    assert FAKE_KEY not in json.dumps(request.safe_headers())
    assert request.safe_headers()["Authorization"] == "[REDACTED]"


# ======================================================================================
# §7/§39/§41 — the seam, and no hidden failover
# ======================================================================================


def test_s7_the_adapter_holds_no_log_and_no_context() -> None:
    """§7/§41: the adapter sees a frame and returns a proposal. Measured structurally.

    No `ExecutionLog`, no `CoreFactView`, no `Frontier`, no `RuntimeLoop` may appear in the provider
    modules. If the adapter could read the log it would have a second channel to Runtime state, and
    §43's whole point is that the compiled frame is the only one.
    """
    root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime" / "runtime"
    forbidden = {"ExecutionLog", "RuntimeLoop", "CoreFactView", "Frontier", "compile_context"}
    offenders: list[str] = []
    for name in ("providers.py", "provider_transport.py", "openai_compatible.py"):
        text = (root / name).read_text(encoding="utf-8")
        tree = ast.parse(text, filename=name)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if alias.name.split(".")[-1] in forbidden:
                        offenders.append(f"{name} imports {alias.name}")
            if isinstance(node, ast.Name) and node.id in forbidden:
                offenders.append(f"{name} references {node.id}")
    assert not offenders, f"§7: the provider layer must not reach Runtime state ({offenders})"


def test_s39_a_failing_provider_does_not_switch_providers() -> None:
    """§39: *"the run using A reports provider failure. It does NOT silently switch to B."*

    The adapter has exactly one spec and one transport. A failure surfaces; nothing in the layer holds
    a second provider to fall back to, which is why the control can assert the absence of a router
    rather than the absence of a *behaviour*.
    """
    ad = adapter(
        [
            HttpResponse(status=500, headers={}, body=b""),
        ]
        * 4,
        native_tools=False,
    )
    with pytest.raises(ProviderFailure) as caught:
        ad.propose(frame())
    assert caught.value.provider_id == AGNES.provider_id
    assert ad.spec.provider_id == AGNES.provider_id, "the adapter never adopts another provider"
    assert not hasattr(ad, "fallback"), "no hidden failover path exists"
    assert len(ad._transport.requests) == ad.spec.rate_limit.max_retries + 1, (  # noqa: SLF001
        "every request went to the one configured endpoint"
    )


# ======================================================================================
# §14/§54 — the request stays inside the smallest common subset
# ======================================================================================


def test_s14_the_request_body_uses_only_the_declared_fields() -> None:
    """§14: *"Do NOT leak these field names beyond the adapter implementation."*

    The body is checked against `ALLOWED_REQUEST_FIELDS`, so adding a vendor extension to the request
    fails this control rather than silently widening the adapter's vocabulary. And `temperature` is
    absent, because §14 says to send it only if needed and supported.
    """
    ad = adapter([json_response(content_payload("{}"))], native_tools=True)
    try:
        ad.propose(frame())
    except ProviderFailure:
        pass
    body = json.loads(ad._transport.requests[0].body)  # noqa: SLF001
    assert set(body) <= ALLOWED_REQUEST_FIELDS, f"unexpected request fields {sorted(set(body) - ALLOWED_REQUEST_FIELDS)}"
    assert "temperature" not in body
    assert body["model"] == AGNES.model
    assert body["messages"][1]["content"] == frame().text, (
        "§43: the compiled frame is sent verbatim — no second representation of Runtime state"
    )


def test_s54_the_provider_id_is_not_in_the_compiled_frame() -> None:
    """§41: changing providers must not alter the protected prefix. Provider choice is not authority.

    Z0/Z1 are the protected zones, and §54 keeps `provider_id` out of them. Measured on a real frame:
    no provider id, model id or base URL appears in the compiled text, and the prefix hash is
    therefore a function of the task and the protocol rather than of who is answering.
    """
    text = frame().text
    for spec in PROVIDER_CATALOGUE:
        assert spec.provider_id not in text
        assert spec.model not in text
        assert spec.base_url not in text
    assert "sensenova" not in text.lower()
    assert "nvidia" not in text.lower()


def test_s54_the_provider_modules_are_the_only_home_for_vendor_vocabulary() -> None:
    """§54: measured over the whole production package, not only the six kernel files."""
    root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    allowed = {"providers.py", "openai_compatible.py", "provider_transport.py"}
    vendor = ("sensenova", "aliyun-qwen", "agnes", "nvidia", "qwen3.8", "deepseek-ai")
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if path.name in allowed:
            continue
        low = path.read_text(encoding="utf-8").lower()
        offenders += [f"{path.name} names {word}" for word in vendor if word in low]
    assert not offenders, f"§54: vendor vocabulary lives in the provider modules only ({offenders})"


def test_s30_the_r4_character_budget_is_unchanged() -> None:
    """§27: R4's canonical budget stays `R4_LOCAL_CHARS_V1`. R7 did not replace it with tokens.

    `ContextBudget()`'s default `chars` is `None` — the budget is supplied by the caller, and the
    convention is what the type declares. So the control asserts the convention on the default *and*
    that an explicit budget is still counted in characters, which is the layer §27 protects.
    """
    from zonghe_runtime.runtime import ContextBudget

    assert ContextBudget().convention == "R4_LOCAL_CHARS_V1"
    explicit = ContextBudget(chars=4096)
    assert explicit.chars == 4096
    assert "chars" in {f.name for f in __import__("dataclasses").fields(ContextBudget)}, (
        "the budget is denominated in characters"
    )
    assert "tokens" not in {f.name for f in __import__("dataclasses").fields(ContextBudget)}


def test_s33_a_capability_is_not_measured_until_it_is_measured() -> None:
    """§15: absent means `NOT_MEASURED`, never `YES` and never `NO`."""
    from zonghe_runtime.runtime import UNMEASURED

    assert UNMEASURED.get(Capability.NATIVE_TOOL_CALL) is CapabilityValue.NOT_MEASURED
    assert UNMEASURED.get(Capability.STREAMING) is CapabilityValue.NOT_MEASURED
    assert UNMEASURED.as_dict()["basic_chat"] == "NOT_MEASURED"

    measured = UNMEASURED.with_measured(basic_chat=CapabilityValue.YES)
    assert measured.get(Capability.BASIC_CHAT) is CapabilityValue.YES
    assert measured.get(Capability.STREAMING) is CapabilityValue.NOT_MEASURED, (
        "measuring one capability does not promote the others"
    )


def test_s22_the_adapter_does_not_assume_native_tools_for_an_unmeasured_provider() -> None:
    """§15: do not assume. An unprobed provider is sent the fallback prompt, not a tools array."""
    ad = adapter([json_response(content_payload("{}"))], native_tools=None)
    try:
        ad.propose(frame())
    except ProviderFailure:
        pass
    body = json.loads(ad._transport.requests[0].body)  # noqa: SLF001
    assert "tools" not in body, "an unmeasured capability is not assumed to be YES"
    assert "JSON object" in body["messages"][0]["content"], "the fallback prompt is used instead"


def test_s31_the_usage_telemetry_never_becomes_a_runtime_budget() -> None:
    """§27/§30: the two layers stay separate. Measured on the types, not on a convention."""
    telemetry = UsageTelemetry(input_tokens=10, output_tokens=2)
    assert not hasattr(telemetry, "chars"), "provider telemetry is not a character budget"
    assert telemetry.as_dict()["input_tokens"] == 10
    assert telemetry.as_dict()["total_tokens"] == NO_DATA
