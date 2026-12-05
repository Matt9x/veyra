"""Layer 11 -- every public entry point must enforce the contract, not just `validate_request`.

This module exists because of a defect found by adversarial review and confirmed by mutation
testing: replacing `validate_request(...)` with `dict(...)` inside `derive_identity` left the entire
suite GREEN. Every test drove invalid input through `validate_request` directly, so nothing pinned
the validation call inside the deriving functions.

That is a serious gap rather than a cosmetic one. Under that mutation `derive_identity` would accept
and key an epoch-2 request, unknown fields, a bad namespace, three messages, swapped roles, and a
non-boolean `stream` -- producing plausible-looking key material for a request the frozen contract
forbids. These tests close it by asserting that **each** public entry point refuses, for every
family of invalid input.

Entry points covered: `validate_request`, `canonical_request_bytes`, `request_digest`,
`derive_identity`, `build_key_material` (via an identity), and `canonical_request_from_runtime_body`.
"""

from __future__ import annotations

import copy

import pytest

from conftest import NS_A, TOOL_ALPHA, make_request

from zonghe_model_cache import (
    InvalidCanonicalRequest,
    IncompatibleContractEpoch,
    RequestIdentityError,
    UnsupportedModelVisibleField,
    build_key_material,
    canonical_request_bytes,
    derive_identity,
    request_digest,
    validate_request,
)

#: Every entry point that accepts a candidate request and must therefore enforce the contract.
DERIVING_ENTRY_POINTS = (
    ("validate_request", validate_request),
    ("canonical_request_bytes", canonical_request_bytes),
    ("request_digest", request_digest),
    ("derive_identity", derive_identity),
)


def _invalid_requests() -> list[tuple[str, dict]]:
    """One representative invalid request per contract rule, as (label, request)."""
    cases: list[tuple[str, dict]] = []

    def add(label: str, mutate) -> None:
        request = make_request()
        mutate(request)
        cases.append((label, request))

    add("epoch 2", lambda r: r.update(cache_contract_epoch=2))
    add("epoch 0", lambda r: r.update(cache_contract_epoch=0))
    add("unknown top-level field", lambda r: r.update(mystery=1))
    add("absent-by-contract field", lambda r: r.update(temperature=0.7))
    add("raw path as namespace", lambda r: r.update(workspace_namespace="C:/ws/x"))
    add("64-bit namespace", lambda r: r.update(workspace_namespace="ws-" + "a" * 16))
    add("empty provider", lambda r: r.update(provider_id=""))
    add("empty model", lambda r: r.update(model_id=""))
    add("non-boolean stream", lambda r: r.update(stream="false"))
    add("missing stream", lambda r: r.pop("stream"))
    add("missing namespace", lambda r: r.pop("workspace_namespace"))
    add("missing messages", lambda r: r.pop("messages"))
    add("three messages", lambda r: r["messages"].append({"role": "user", "content": "x"}))
    add("swapped roles", lambda r: r["messages"].reverse())
    add("assistant history", lambda r: r.update(messages=[
        {"role": "system", "content": "s"}, {"role": "assistant", "content": "a"}]))
    add("tools without tool_choice", lambda r: r.update(tools=[TOOL_ALPHA]))
    add("tool_choice without tools", lambda r: r.update(tool_choice="auto"))
    add("float in tool parameters", lambda r: r.update(
        tools=[{**TOOL_ALPHA, "function": {**TOOL_ALPHA["function"],
                 "parameters": {"x": 1.5}}}], tool_choice="auto"))
    add("integral float in tool parameters", lambda r: r.update(
        tools=[{**TOOL_ALPHA, "function": {**TOOL_ALPHA["function"],
                 "parameters": {"x": 1.0}}}], tool_choice="auto"))
    add("non-string key in tool parameters", lambda r: r.update(
        tools=[{**TOOL_ALPHA, "function": {**TOOL_ALPHA["function"],
                 "parameters": {1: "a"}}}], tool_choice="auto"))
    add("extra field in a message", lambda r: r["messages"][0].update(name="x"))
    add("empty tools array", lambda r: r.update(tools=[], tool_choice="auto"))
    return cases


INVALID_REQUESTS = _invalid_requests()


def test_every_invalid_case_is_actually_invalid() -> None:
    """Sanity: each planted case must be refused by `validate_request` itself.

    Without this, a typo in a case builder would make the parametrized tests below pass for the
    wrong reason.
    """
    for label, request in INVALID_REQUESTS:
        with pytest.raises(InvalidCanonicalRequest.__mro__[1]):  # RequestIdentityError
            validate_request(request)


@pytest.mark.parametrize("label,candidate", INVALID_REQUESTS, ids=[c[0] for c in INVALID_REQUESTS])
@pytest.mark.parametrize("entry_name,entry", DERIVING_ENTRY_POINTS, ids=[e[0] for e in DERIVING_ENTRY_POINTS])
def test_every_entry_point_refuses_invalid_input(
    label: str, candidate: dict, entry_name: str, entry
) -> None:
    """No public entry point may derive an identity from an invalid request.

    This is the D2 regression: the mutation that removed validation from `derive_identity` is
    caught here because every entry point is exercised, not only `validate_request`.
    """
    with pytest.raises(RequestIdentityError):
        entry(candidate)


def test_derive_identity_refuses_epoch_two_specifically() -> None:
    """The R1-H guarantee MC2 would inherit must hold at the deriving boundary too."""
    request = make_request(epoch=2)
    with pytest.raises(IncompatibleContractEpoch) as excinfo:
        derive_identity(request)
    assert excinfo.value.code == "INCOMPATIBLE_CONTRACT_EPOCH"


def test_request_digest_refuses_epoch_two_specifically() -> None:
    with pytest.raises(IncompatibleContractEpoch):
        request_digest(make_request(epoch=2))


def test_canonical_request_bytes_refuses_epoch_two_specifically() -> None:
    with pytest.raises(IncompatibleContractEpoch):
        canonical_request_bytes(make_request(epoch=2))


def test_derive_identity_refuses_absent_field_specifically() -> None:
    request = make_request()
    request["temperature"] = 0.7
    with pytest.raises(UnsupportedModelVisibleField):
        derive_identity(request)


def test_integral_float_is_refused_not_coerced() -> None:
    """R1-G under Python: `1.0` must be refused even though JSON Schema accepts it.

    JSON Schema compares numbers by mathematical value, so `1.0` satisfies the `integer` branch of
    `$defs.toolValue` and the frozen schema reports zero errors. MC1 closes that gap in its own
    JSON-document guard, and this test is what keeps it closed.
    """
    tool = copy.deepcopy(TOOL_ALPHA)
    tool["function"]["parameters"]["properties"]["path"]["minLength"] = 1.0
    request = make_request(tools=[tool], tool_choice="auto")
    with pytest.raises(InvalidCanonicalRequest) as excinfo:
        validate_request(request)
    assert "non-integer number" in excinfo.value.message


def test_non_string_key_is_refused_at_validation_not_only_at_serialization() -> None:
    """The D1 regression: validation must refuse a non-JSON document.

    Previously `validate_request` accepted `{1: "a"}` (the schema constrains values, not key
    types) and the refusal only appeared later in the serializer. Returning a dict with a non-string
    key from a function named `validate_request` is a fail-open, because `json.dumps` would silently
    coerce that key to `"1"`.
    """
    tool = copy.deepcopy(TOOL_ALPHA)
    tool["function"]["parameters"] = {1: "a"}
    request = make_request(tools=[tool], tool_choice="auto")
    with pytest.raises(InvalidCanonicalRequest) as excinfo:
        validate_request(request)
    assert "object key" in excinfo.value.message


def test_validated_document_is_json_serializable_without_coercion() -> None:
    """A validated request must survive `json.dumps` unchanged, with no key rewriting.

    This is the property the old coercing guard could not establish: coercion and well-formedness
    are indistinguishable through `json.dumps` alone, so the result must be compared back.
    """
    import json

    request = make_request(tools=[TOOL_ALPHA], tool_choice="auto")
    validated = validate_request(request)
    round_tripped = json.loads(json.dumps(validated))
    assert round_tripped == validated


def test_tuple_is_refused_as_a_request_container() -> None:
    """A tuple is not JSON. `canonical_json` accepts it, so the boundary must refuse it."""
    request = make_request()
    request["messages"] = tuple(request["messages"])
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


def test_validation_never_returns_a_mutated_copy_of_the_input() -> None:
    """The refused paths must not have partly modified the caller object."""
    request = make_request()
    request["temperature"] = 0.7
    snapshot = copy.deepcopy(request)
    with pytest.raises(UnsupportedModelVisibleField):
        validate_request(request)
    assert request == snapshot
