"""Layer 1 -- schema contract tests for `zonghe-model-request/1`.

These assert the *frozen contract*, not this implementation preferences. Each refusal is checked
to be a **typed** MC1 failure rather than a bare `ValueError`, so callers can act on the reason
without parsing English.

Privacy: no assertion message contains prompt content. Where a test proves a refusal, it checks
the error *code* and *field path*, never the offending value.
"""

from __future__ import annotations

import copy

import pytest

from conftest import TOOL_ALPHA, TOOL_BETA, make_request

from zonghe_model_cache import (
    InvalidCanonicalRequest,
    IncompatibleContractEpoch,
    UnsupportedModelVisibleField,
    validate_request,
)


def test_green_minimal_request_validates() -> None:
    request = make_request()
    assert validate_request(request) == request


def test_green_stream_request_validates() -> None:
    assert validate_request(make_request(stream=True))["stream"] is True


def test_green_tool_bearing_request_validates() -> None:
    request = make_request(tools=[TOOL_ALPHA], tool_choice="auto")
    assert validate_request(request)["tool_choice"] == "auto"


def test_validation_returns_a_copy_not_the_caller_object() -> None:
    """A caller must not be able to mutate validated state after the fact."""
    request = make_request()
    validated = validate_request(request)
    request["provider_id"] = "mutated"
    assert validated["provider_id"] == "sensenova"


# -- R1-A: `stream` is REQUIRED and defined ---------------------------------------------


def test_red_missing_stream() -> None:
    """MC1-N1: removing `stream` is a schema refusal."""
    request = make_request()
    del request["stream"]
    with pytest.raises(InvalidCanonicalRequest) as excinfo:
        validate_request(request)
    assert excinfo.value.code == "INVALID_CANONICAL_REQUEST"


def test_red_stream_wrong_type() -> None:
    request = make_request()
    request["stream"] = "true"
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# -- unknown / contract-absent fields ---------------------------------------------------


def test_red_unknown_field() -> None:
    """MC1-N2: any unknown request field is refused, never ignored."""
    request = make_request()
    request["cache_hint"] = "please"
    with pytest.raises(InvalidCanonicalRequest) as excinfo:
        validate_request(request)
    assert excinfo.value.field_path == "/cache_hint"


@pytest.mark.parametrize(
    "field",
    [
        "temperature",
        "top_p",
        "seed",
        "stop",
        "max_tokens",
        "response_format",
        "reasoning_effort",
        "parallel_tool_calls",
        "attachments",
        "user",
        "metadata",
    ],
)
def test_red_contract_absent_field_uses_specific_vocabulary(field: str) -> None:
    """A field the contract names as absent gets the epoch-review refusal, not a generic one.

    This is the vocabulary the Runtime compatibility guard also produces, so an operator sees one
    consistent reason whether the field appeared in a test fixture or in a live Runtime body.
    """
    request = make_request()
    request[field] = 1
    with pytest.raises(UnsupportedModelVisibleField) as excinfo:
        validate_request(request)
    assert excinfo.value.code == "UNSUPPORTED_MODEL_VISIBLE_FIELD"
    assert "CACHE_EPOCH_REVIEW_REQUIRED" in excinfo.value.message
    assert excinfo.value.field_path == f"/{field}"


# -- R1-C: message cardinality and order ------------------------------------------------


def test_red_third_message() -> None:
    """MC1-N17: a third message is a schema refusal, not merely a different digest."""
    request = make_request()
    request["messages"].append({"role": "user", "content": "again"})
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_red_single_message() -> None:
    request = make_request()
    request["messages"] = [{"role": "system", "content": "s"}]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


@pytest.mark.parametrize(
    "roles",
    [
        ("user", "system"),
        ("system", "system"),
        ("user", "user"),
        ("system", "assistant"),
        ("developer", "user"),
    ],
)
def test_red_wrong_message_roles(roles: tuple[str, str]) -> None:
    """MC1-N18: the frozen epoch-1 shape is exactly [system, user]."""
    request = make_request()
    request["messages"][0]["role"] = roles[0]
    request["messages"][1]["role"] = roles[1]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_red_assistant_history_is_refused() -> None:
    """No assistant history exists in epoch 1; expansion is CACHE_EPOCH_BUMP_REQUIRED."""
    request = make_request()
    request["messages"] = [
        {"role": "system", "content": "s"},
        {"role": "assistant", "content": "a"},
    ]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_red_tool_result_message_is_refused() -> None:
    request = make_request()
    request["messages"][1] = {"role": "tool", "content": "result"}
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_red_message_with_extra_field() -> None:
    request = make_request()
    request["messages"][0]["name"] = "x"
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# -- workspace namespace shape ----------------------------------------------------------


@pytest.mark.parametrize(
    "namespace",
    [
        "ws-" + "a" * 16,           # MC1-N26: the superseded 64-bit form
        "ws-" + "A" * 32,           # uppercase hex is not the frozen form
        "ws_" + "a" * 32,           # wrong prefix separator
        "C:/ws/alpha",              # MC1-N25: a raw path is never a namespace
        "ws-" + "g" * 32,           # non-hex
        "",
        "ws-" + "a" * 31,
        "ws-" + "a" * 33,
    ],
)
def test_red_malformed_namespace(namespace: str) -> None:
    """MC1-N25 / MC1-N26: only `ws-` + exactly 32 lowercase hex chars is representable."""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(namespace=namespace))


def test_red_missing_namespace() -> None:
    request = make_request()
    del request["workspace_namespace"]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# -- R1-H: epoch ------------------------------------------------------------------------


def test_red_epoch_two() -> None:
    """MC1-N19: a future epoch is refused, never reinterpreted under epoch 1."""
    with pytest.raises(IncompatibleContractEpoch) as excinfo:
        validate_request(make_request(epoch=2))
    assert excinfo.value.code == "INCOMPATIBLE_CONTRACT_EPOCH"
    assert excinfo.value.field_path == "/cache_contract_epoch"


@pytest.mark.parametrize("epoch", [0, -1, 99])
def test_red_other_epochs(epoch: int) -> None:
    with pytest.raises(IncompatibleContractEpoch):
        validate_request(make_request(epoch=epoch))


def test_red_float_epoch() -> None:
    """A non-integer epoch is not an epoch; the schema refuses it."""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(epoch=1.0))


def test_red_bool_epoch_is_not_integer_one() -> None:
    """`True == 1` in Python; the frozen schema requires an integer, and `bool` is not one."""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(epoch=True))


# -- provider / model identity ----------------------------------------------------------


@pytest.mark.parametrize("field", ["provider_id", "model_id"])
def test_red_empty_identity_string(field: str) -> None:
    request = make_request()
    request[field] = ""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


@pytest.mark.parametrize("field", ["provider_id", "model_id"])
def test_red_missing_identity_string(field: str) -> None:
    request = make_request()
    del request[field]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# -- tools ------------------------------------------------------------------------------


def test_red_tools_without_tool_choice() -> None:
    """MC1-N15: the Runtime invariant tools <=> tool_choice is frozen in the schema."""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[TOOL_ALPHA]))


def test_red_tool_choice_without_tools() -> None:
    """MC1-N16."""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tool_choice="auto"))


def test_red_empty_tools_array() -> None:
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[], tool_choice="auto"))


def test_red_tool_missing_description() -> None:
    broken = copy.deepcopy(TOOL_ALPHA)
    del broken["function"]["description"]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_tool_missing_parameters() -> None:
    broken = copy.deepcopy(TOOL_ALPHA)
    del broken["function"]["parameters"]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_tool_wrong_type_discriminator() -> None:
    broken = copy.deepcopy(TOOL_ALPHA)
    broken["type"] = "code_interpreter"
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_tool_unknown_declaration_field() -> None:
    broken = copy.deepcopy(TOOL_ALPHA)
    broken["function"]["strict"] = True
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_empty_tool_name() -> None:
    broken = copy.deepcopy(TOOL_ALPHA)
    broken["function"]["name"] = ""
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_float_in_tool_parameters() -> None:
    """MC1-N14 / R1-G: the V1 tool value domain is recursively integer-only."""
    broken = copy.deepcopy(TOOL_ALPHA)
    broken["function"]["parameters"]["properties"]["path"]["maxLength"] = 1.5
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_red_float_deep_in_tool_parameters() -> None:
    """The restriction is recursive, not just top-level."""
    broken = copy.deepcopy(TOOL_ALPHA)
    broken["function"]["parameters"]["properties"]["path"]["enum"] = [{"deep": {"n": 2.5}}]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[broken], tool_choice="auto"))


def test_green_integer_in_tool_parameters() -> None:
    """Integer values are inside the frozen domain and must be accepted."""
    ok = copy.deepcopy(TOOL_ALPHA)
    ok["function"]["parameters"]["properties"]["path"]["minLength"] = 1
    request = make_request(tools=[ok], tool_choice="auto")
    assert validate_request(request)["tools"][0]["function"]["parameters"]["properties"]["path"][
        "minLength"
    ] == 1


def test_green_tools_preserve_array_order() -> None:
    request = make_request(tools=[TOOL_BETA, TOOL_ALPHA], tool_choice="auto")
    names = [t["function"]["name"] for t in validate_request(request)["tools"]]
    assert names == ["beta", "alpha"], "tools array order must be preserved, never sorted"


def test_red_non_mapping_request() -> None:
    for candidate in ([], "request", 3, None):
        with pytest.raises(InvalidCanonicalRequest):
            validate_request(candidate)


def test_red_non_json_python_value() -> None:
    request = make_request()
    request["messages"][0]["content"] = {"not", "a", "json", "value"}
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_deeply_nested_request_is_a_typed_refusal() -> None:
    """A request too deep for the validator must still fail inside the typed vocabulary.

    `jsonschema` recurses while validating the recursive `toolValue` definition and exhausts the
    stack at roughly 200 levels of nesting, before any keyword can refuse. That must surface as
    `INVALID_CANONICAL_REQUEST`, not as a bare `RecursionError`.
    """
    deep: object = 1
    for _ in range(400):
        deep = {"x": deep}
    tool = {
        "type": "function",
        "function": {"name": "n", "description": "d", "parameters": {"x": deep}},
    }
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[tool], tool_choice="auto"))


def test_no_prompt_bytes_in_refusal_messages() -> None:
    """Privacy: a refusal must never echo the offending content.

    The planted secret is synthetic. If it ever appears in the exception text, the failure path
    has become a prompt-content leak.
    """
    secret = 'ARCHIVE-FIXTURE-SYNTHETIC-CONTENT'
    request = make_request(system=secret)
    request["unknown_field"] = secret
    with pytest.raises(InvalidCanonicalRequest) as excinfo:
        validate_request(request)
    assert secret not in excinfo.value.message
    assert secret not in str(excinfo.value.field_path)
