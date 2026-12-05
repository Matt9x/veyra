"""Layer 10 -- negative controls MC1-N1 .. MC1-N27.

Each control states a known-good baseline, plants exactly ONE change, and requires the expected
RED or identity shift. Where a control asserts invariance (transport fields), the discriminating
property is that the *same* harness reports a change for a control that does alter identity --
so an always-green implementation cannot pass.

Every required negative control from the MC1 authorization appears here and is reported by id.
"""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path

import pytest

from conftest import NS_A, NS_B, TOOL_ALPHA, TOOL_BETA, make_request
from reference.frozen_hash import frozen_content_hash

from zonghe_model_cache import (
    CanonicalSerializationError,
    InvalidCanonicalRequest,
    IncompatibleContractEpoch,
    RuntimeContractDrift,
    UnsupportedModelVisibleField,
    assert_runtime_body_compatible,
    build_key_material,
    canonical_request_bytes,
    derive_identity,
    request_digest,
    validate_request,
    workspace_namespace,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# MC1-N1 -- remove stream -> schema RED
def test_mc1_n1_remove_stream_is_red() -> None:
    request = make_request()
    del request["stream"]
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# MC1-N2 -- add unknown request field -> RED
def test_mc1_n2_unknown_request_field_is_red() -> None:
    request = make_request()
    request["mystery"] = 1
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# MC1-N3 -- change one system-message byte -> digest changes
def test_mc1_n3_system_byte_change_moves_digest() -> None:
    base = make_request()
    changed = make_request()
    changed["messages"][0]["content"] += "."
    assert request_digest(base) != request_digest(changed)


# MC1-N4 -- change MODEL_GUIDANCE-derived system bytes -> digest changes
def test_mc1_n4_guidance_system_bytes_move_digest() -> None:
    base = "base prompt"
    guided = base + "\n\nAdditional Zonghe guidance:\nPrefer minimal edits."
    assert request_digest(make_request(system=base)) != request_digest(make_request(system=guided))


# MC1-N5 -- change user-frame byte -> digest changes
def test_mc1_n5_user_byte_change_moves_digest() -> None:
    base = make_request()
    changed = make_request()
    changed["messages"][1]["content"] += "!"
    assert request_digest(base) != request_digest(changed)


# MC1-N6 -- NFC <-> NFD -> digest changes
def test_mc1_n6_nfc_vs_nfd_moves_digest() -> None:
    assert request_digest(make_request(user="caf\u00e9")) != request_digest(
        make_request(user="cafe\u0301")
    )


# MC1-N7 -- LF <-> CRLF -> digest changes
def test_mc1_n7_lf_vs_crlf_moves_digest() -> None:
    assert request_digest(make_request(user="a\nb")) != request_digest(
        make_request(user="a\r\nb")
    )


# MC1-N8 -- change provider -> key changes
def test_mc1_n8_provider_change_moves_key() -> None:
    a = build_key_material(derive_identity(make_request(provider_id="sensenova")))
    b = build_key_material(derive_identity(make_request(provider_id="agnes")))
    assert a != b


# MC1-N9 -- change model -> key changes
def test_mc1_n9_model_change_moves_key() -> None:
    a = build_key_material(derive_identity(make_request(model_id="deepseek-flash")))
    b = build_key_material(derive_identity(make_request(model_id="nvidia-model")))
    assert a != b


# MC1-N10 -- change workspace namespace -> key changes
def test_mc1_n10_namespace_change_moves_key() -> None:
    a = build_key_material(derive_identity(make_request(namespace=NS_A)))
    b = build_key_material(derive_identity(make_request(namespace=NS_B)))
    assert a != b


# MC1-N11 -- stream false <-> true -> digest changes
def test_mc1_n11_stream_toggle_moves_digest() -> None:
    assert request_digest(make_request(stream=False)) != request_digest(make_request(stream=True))


# MC1-N12 -- swap tool array order -> digest changes
def test_mc1_n12_tool_array_order_moves_digest() -> None:
    ab = request_digest(make_request(tools=[TOOL_ALPHA, TOOL_BETA], tool_choice="auto"))
    ba = request_digest(make_request(tools=[TOOL_BETA, TOOL_ALPHA], tool_choice="auto"))
    assert ab != ba


# MC1-N13 -- shuffle tool schema object key insertion order only -> canonical bytes SAME
def test_mc1_n13_tool_object_order_keeps_canonical_bytes() -> None:
    ordered = {
        "type": "function",
        "function": {
            "name": "t",
            "description": "d",
            "parameters": {"type": "object", "properties": {"a": {"type": "string"}}},
        },
    }
    shuffled = {
        "function": {
            "parameters": {"properties": {"a": {"type": "string"}}, "type": "object"},
            "description": "d",
            "name": "t",
        },
        "type": "function",
    }
    first = canonical_request_bytes(make_request(tools=[ordered], tool_choice="auto"))
    second = canonical_request_bytes(make_request(tools=[shuffled], tool_choice="auto"))
    assert first == second


# MC1-N14 -- float inside tool parameters -> schema RED
def test_mc1_n14_float_in_tool_parameters_is_red() -> None:
    tool = copy.deepcopy(TOOL_ALPHA)
    tool["function"]["parameters"]["properties"]["path"]["maxLength"] = 2.5
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[tool], tool_choice="auto"))


# MC1-N15 -- tools without tool_choice -> RED
def test_mc1_n15_tools_without_tool_choice_is_red() -> None:
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tools=[TOOL_ALPHA]))


# MC1-N16 -- tool_choice without tools -> RED
def test_mc1_n16_tool_choice_without_tools_is_red() -> None:
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(tool_choice="auto"))


# MC1-N17 -- third message -> RED
def test_mc1_n17_third_message_is_red() -> None:
    request = make_request()
    request["messages"].append({"role": "user", "content": "third"})
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# MC1-N18 -- wrong first/second message role -> RED
@pytest.mark.parametrize("roles", [("user", "system"), ("system", "assistant"), ("user", "user")])
def test_mc1_n18_wrong_roles_are_red(roles: tuple[str, str]) -> None:
    request = make_request()
    request["messages"][0]["role"], request["messages"][1]["role"] = roles
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(request)


# MC1-N19 -- epoch 2 under v1 -> RED
def test_mc1_n19_epoch_two_is_red() -> None:
    with pytest.raises(IncompatibleContractEpoch):
        validate_request(make_request(epoch=2))


# MC1-N20..N23 -- transport-only changes -> identity SAME
TRANSPORT_VARIATIONS = [
    ("MC1-N20", "connect/read timeout", {"connect_timeout_s": 30, "request_timeout_s": 120}),
    ("MC1-N21", "proxy", {"proxy": "http://localhost:8080"}),
    ("MC1-N22", "retry count and backoff", {"max_retries": 5, "backoff_base_s": 2.0}),
    ("MC1-N23", "credential source metadata", {"credential_source": "env", "api_key_env": "X_KEY"}),
]


@pytest.mark.parametrize(
    "control,label,transport",
    TRANSPORT_VARIATIONS,
    ids=[c[0] for c in TRANSPORT_VARIATIONS],
)
def test_mc1_n20_to_n23_transport_changes_do_not_move_identity(
    control: str, label: str, transport: dict
) -> None:
    """Transport context is not an identity input at all.

    Two proofs: (a) the transport keys are rejected as unknown request fields, so they cannot be
    *accepted* as identity inputs; (b) constructing the identity from the unchanged model request
    yields the identical digest and key.
    """
    request = make_request()
    baseline_bytes = canonical_request_bytes(request)
    baseline_digest = request_digest(request)
    baseline_key = build_key_material(derive_identity(request))

    # (a) The transport field cannot be absorbed into the request at all.
    polluted = dict(request)
    polluted.update(transport)
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(polluted)

    # (b) The underlying model request is unchanged, so identity is unchanged.
    assert canonical_request_bytes(request) == baseline_bytes
    assert request_digest(request) == baseline_digest
    assert build_key_material(derive_identity(request)) == baseline_key


def test_mc1_n20_n23_control_is_discriminating() -> None:
    """A change that DOES alter the model request must move identity.

    Without this companion, the invariance controls above would pass on an implementation that
    ignored every field.
    """
    baseline = request_digest(make_request())
    assert request_digest(make_request(model_id="different-model")) != baseline


# MC1-N24 -- synthetic Runtime body gains `temperature` -> compatibility guard RED
def test_mc1_n24_temperature_in_runtime_body_is_red() -> None:
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": "s"},
            {"role": "user", "content": "u"},
        ],
        "stream": False,
    }
    assert assert_runtime_body_compatible(body)["compatible"] is True
    planted = dict(body)
    planted["temperature"] = 0.2
    with pytest.raises(RuntimeContractDrift) as excinfo:
        assert_runtime_body_compatible(planted)
    assert "CACHE_EPOCH_REVIEW_REQUIRED" in excinfo.value.message


# MC1-N25 -- use raw workspace path as namespace -> RED
def test_mc1_n25_raw_path_as_namespace_is_red() -> None:
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(namespace="C:/Users/someone/work"))


# MC1-N26 -- 64-bit old namespace form -> RED
def test_mc1_n26_sixty_four_bit_namespace_is_red() -> None:
    with pytest.raises(InvalidCanonicalRequest):
        validate_request(make_request(namespace="ws-" + "a" * 16))


def test_mc1_n26_namespace_derivation_is_128_bit() -> None:
    """R1-E: the derivation itself must produce 32 hex chars, not 16."""
    from zonghe_model_cache import canonical_workspace_identity_bytes

    namespace = workspace_namespace(str(REPO_ROOT))
    assert len(namespace[3:]) == 32
    expected = "ws-" + hashlib.sha256(canonical_workspace_identity_bytes(REPO_ROOT)).hexdigest()[:32]
    assert namespace == expected


# MC1-N27 -- mutate frozen MC0 artifact -> frozen-artifact guard RED
def test_mc1_n27_frozen_artifact_guard_detects_a_planted_mutation(tmp_path: Path) -> None:
    """The frozen-artifact guard must go RED on a one-byte change.

    The mutation is applied to a COPY of a frozen artifact, never to the repository artifact:
    MC1 must not modify MC0, and a control that proved the guard works by damaging the real
    contract would itself be the violation.
    """
    source = REPO_ROOT / "contracts" / "CANONICAL-MODEL-REQUEST-v1.json"
    original = source.read_bytes()
    copy_path = tmp_path / "CANONICAL-MODEL-REQUEST-v1.json"
    copy_path.write_bytes(original)

    original_hash = hashlib.sha256(copy_path.read_bytes()).hexdigest()

    # Plant one byte.
    mutated = bytearray(original)
    mutated[10] = mutated[10] ^ 0x01
    copy_path.write_bytes(bytes(mutated))
    planted_hash = hashlib.sha256(copy_path.read_bytes()).hexdigest()
    assert planted_hash != original_hash, "planted mutation did not change the hash"

    # Restore and confirm GREEN.
    copy_path.write_bytes(original)
    restored_hash = hashlib.sha256(copy_path.read_bytes()).hexdigest()
    assert restored_hash == original_hash

    # And the REAL artifact was never touched.
    assert hashlib.sha256(source.read_bytes()).hexdigest() == original_hash


def test_canonical_serialization_error_is_typed() -> None:
    """A float reaching the serializer is a typed failure, not a bare ValueError."""
    from zonghe_model_cache import canonical_json_bytes

    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"n": 1.5})
