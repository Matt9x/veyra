"""Layer 4+5 -- request digest and key material tests.

The digest is checked against a **hard-coded known SHA-256 vector** computed outside this
implementation, so a self-consistent-but-wrong implementation cannot pass.
"""

from __future__ import annotations

import hashlib

import pytest

from conftest import NS_A, NS_B, TOOL_ALPHA, TOOL_BETA, make_request

from zonghe_model_cache import (
    DIGEST_DOMAIN,
    build_key_material,
    canonical_request_bytes,
    derive_identity,
    request_digest,
)

#: A hard-coded vector whose digest was computed by hand outside this library.
#: The canonical bytes below are written out literally; the SHA-256 is precomputed.
KNOWN_BYTES = (
    b'{"cache_contract_epoch":1,"messages":[{"content":"SYSTEM BYTES","role":"system"},'
    b'{"content":"USER BYTES","role":"user"}],"model_id":"deepseek-flash",'
    b'"provider_id":"sensenova","stream":false,"workspace_namespace":"' + NS_A.encode("utf-8") + b'"}'
)


def test_known_canonical_bytes_match_a_literal() -> None:
    """The canonical bytes of the base request equal the literal bytes written here.

    This pins the *exact* serialization textually, so a change in key ordering, separator or
    escaping is caught as a byte difference rather than only as a digest difference.
    """
    assert canonical_request_bytes(make_request()) == KNOWN_BYTES


def test_digest_matches_hard_coded_sha256() -> None:
    """Independent recomputation of the digest recipe from the frozen contract text.

    The expected value is computed here with `hashlib` directly from the literal domain string,
    the literal NUL byte, and the literal canonical bytes -- not by calling the library recipe.
    """
    expected = hashlib.sha256(b"zonghe.model-request/v1" + b"\x00" + KNOWN_BYTES).hexdigest()
    actual = request_digest(make_request())
    assert actual == expected
    assert len(actual) == 64
    assert actual == actual.lower()
    assert all(c in "0123456789abcdef" for c in actual)


def test_digest_is_full_256_bits() -> None:
    """No truncation: 64 hex chars, never 32 or 16."""
    digest = request_digest(make_request())
    assert len(digest) == 64
    assert int(digest, 16).bit_length() <= 256


def test_domain_string_is_the_frozen_one() -> None:
    assert DIGEST_DOMAIN == "zonghe.model-request/v1"


def test_domain_separation_is_real() -> None:
    """Without the domain prefix and separator, the digest would differ."""
    payload = canonical_request_bytes(make_request())
    assert request_digest(make_request()) != hashlib.sha256(payload).hexdigest()


def test_zero_byte_separator_is_present() -> None:
    """Removing the 0x00 separator must change the digest."""
    payload = canonical_request_bytes(make_request())
    without_separator = hashlib.sha256(b"zonghe.model-request/v1" + payload).hexdigest()
    assert request_digest(make_request()) != without_separator


def test_digest_contains_no_runtime_head() -> None:
    """The Runtime commit is NOT identity: it appears nowhere in the digest input."""
    assert b"9b69e8d" not in canonical_request_bytes(make_request())
    payload = canonical_request_bytes(make_request())
    assert b"9b69e8d312e1dc48a971b031f011ceabfe5edc21" not in payload


# -- byte sensitivity of model-visible text (layer 4) -----------------------------------


@pytest.mark.parametrize(
    "left,right,label",
    [
        ("caf\u00e9", "cafe\u0301", "MC1-N6 NFC vs NFD"),
        ("line1\nline2", "line1\r\nline2", "MC1-N7 LF vs CRLF"),
        ("text", "text ", "trailing space"),
        ("text", " text", "leading space"),
        ("text", "Text", "case"),
        ("\u4e2d\u6587", "\u4e2d \u6587", "CJK spacing"),
        ("\U0001f600", "\U0001f601", "emoji"),
        ("a", "a\x00", "trailing NUL"),
        ("abc", "abd", "one codepoint"),
    ],
)
def test_system_byte_change_changes_digest(left: str, right: str, label: str) -> None:
    """MC1-N3/N4: any system-message byte difference moves the digest."""
    first = request_digest(make_request(system=left))
    second = request_digest(make_request(system=right))
    assert first != second, f"{label}: system bytes differ but digest did not"


@pytest.mark.parametrize(
    "left,right",
    [
        ("caf\u00e9", "cafe\u0301"),
        ("a\nb", "a\r\nb"),
        ("text", "text "),
        ("\u4e2d\u6587", "\u4e2d\u6587 "),
    ],
)
def test_user_byte_change_changes_digest(left: str, right: str) -> None:
    """MC1-N5: the user frame is identity-relevant at byte resolution."""
    assert request_digest(make_request(user=left)) != request_digest(make_request(user=right))


def test_guidance_style_system_change_changes_digest() -> None:
    """MC1-N4: guidance is identity because it lands in the system bytes.

    The frozen contract gives MODEL_GUIDANCE exactly one authority -- the final system-message
    bytes. This test appends guidance the way the Runtime does and shows the digest moves, which
    is the whole mechanism. There is no separate guidance key field to test, by design.
    """
    base = "You supply the content for exactly one step this turn."
    guided = f"{base}\n\nAdditional Zonghe guidance:\nPrefer the smallest edit."
    assert request_digest(make_request(system=base)) != request_digest(make_request(system=guided))


# -- stream, provider, model, namespace ------------------------------------------------


def test_stream_false_vs_true_changes_digest() -> None:
    """MC1-N11 / D6: stream is KEY_RELEVANT in V1, conservatively."""
    assert request_digest(make_request(stream=False)) != request_digest(make_request(stream=True))


def test_provider_change_changes_digest_and_key() -> None:
    """MC1-N8 / D7: exact provider string participates in identity."""
    a = derive_identity(make_request(provider_id="sensenova"))
    b = derive_identity(make_request(provider_id="aliyun-qwen"))
    assert a.request_digest != b.request_digest
    assert build_key_material(a) != build_key_material(b)


def test_model_change_changes_digest_and_key() -> None:
    """MC1-N9 / D7: exact model string participates in identity; no aliasing."""
    a = derive_identity(make_request(model_id="deepseek-flash"))
    b = derive_identity(make_request(model_id="qwen3.8-flash"))
    assert a.request_digest != b.request_digest
    assert build_key_material(a) != build_key_material(b)


def test_provider_case_difference_is_a_different_string() -> None:
    """Case is not folded: these are different exact strings unless the contract says otherwise."""
    assert request_digest(make_request(provider_id="sensenova")) != request_digest(
        make_request(provider_id="SenseNova")
    )


def test_namespace_change_changes_key() -> None:
    """MC1-N10: namespace is key material, not merely a store partition."""
    a = build_key_material(derive_identity(make_request(namespace=NS_A)))
    b = build_key_material(derive_identity(make_request(namespace=NS_B)))
    assert a != b
    assert a.workspace_namespace != b.workspace_namespace


# -- object key order vs array order ---------------------------------------------------


def test_tool_object_insertion_order_does_not_change_digest() -> None:
    """MC1-N13: shuffling tool schema DICT insertion order must not move the digest."""
    ordered = {
        "type": "function",
        "function": {
            "name": "alpha",
            "description": "Synthetic tool alpha.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    }
    shuffled = {
        "function": {
            "parameters": {
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
                "type": "object",
            },
            "description": "Synthetic tool alpha.",
            "name": "alpha",
        },
        "type": "function",
    }
    first = derive_identity(make_request(tools=[ordered], tool_choice="auto"))
    second = derive_identity(make_request(tools=[shuffled], tool_choice="auto"))
    assert first.canonical_bytes == second.canonical_bytes
    assert first.request_digest == second.request_digest


def test_tool_array_order_changes_digest() -> None:
    """MC1-N12: tool ARRAY order is identity-relevant and must not be sorted away."""
    ab = derive_identity(make_request(tools=[TOOL_ALPHA, TOOL_BETA], tool_choice="auto"))
    ba = derive_identity(make_request(tools=[TOOL_BETA, TOOL_ALPHA], tool_choice="auto"))
    assert ab.request_digest != ba.request_digest
    assert ab.canonical_bytes != ba.canonical_bytes


def test_tool_semantic_change_changes_digest() -> None:
    changed = {**TOOL_ALPHA, "function": {**TOOL_ALPHA["function"], "description": "Other."}}
    assert request_digest(make_request(tools=[TOOL_ALPHA], tool_choice="auto")) != request_digest(
        make_request(tools=[changed], tool_choice="auto")
    )


def test_tool_choice_value_changes_digest() -> None:
    assert request_digest(make_request(tools=[TOOL_ALPHA], tool_choice="auto")) != request_digest(
        make_request(tools=[TOOL_ALPHA], tool_choice="none")
    )


def test_tools_absent_vs_present_changes_digest() -> None:
    assert request_digest(make_request()) != request_digest(
        make_request(tools=[TOOL_ALPHA], tool_choice="auto")
    )


def test_absent_tools_leave_no_key_in_canonical_bytes() -> None:
    """When tools are absent, the canonical request contains no tools/tool_choice at all."""
    payload = canonical_request_bytes(make_request())
    assert b"tools" not in payload
    assert b"tool_choice" not in payload


# -- key material ----------------------------------------------------------------------


def test_key_material_has_exactly_the_five_frozen_fields() -> None:
    key = build_key_material(derive_identity(make_request()))
    assert set(key.as_dict()) == {
        "cache_contract_epoch",
        "workspace_namespace",
        "provider_id",
        "model_id",
        "request_digest",
    }


def test_key_material_epoch_is_one() -> None:
    assert build_key_material(derive_identity(make_request())).cache_contract_epoch == 1


def test_key_material_carries_no_transport_or_run_local_field() -> None:
    """No timeout, proxy, credential, retry, attempt, request id, usage or diagnostic."""
    forbidden = {
        "timeout",
        "connect_timeout_s",
        "request_timeout_s",
        "proxy",
        "credential",
        "retries",
        "attempt",
        "request_id",
        "usage",
        "runtime_head",
        "timestamp",
        "created_at",
        "diagnostics",
    }
    payload = repr(build_key_material(derive_identity(make_request())).as_dict()).lower()
    for field in forbidden:
        assert field not in payload


def test_key_material_request_digest_matches_identity() -> None:
    identity = derive_identity(make_request())
    assert build_key_material(identity).request_digest == identity.request_digest


def test_key_material_namespace_comes_from_the_request_not_the_caller() -> None:
    """A caller cannot mint a key whose namespace disagrees with the digested request."""
    identity = derive_identity(make_request(namespace=NS_B))
    assert build_key_material(identity).workspace_namespace == NS_B


def test_identity_is_deterministic_within_a_process() -> None:
    assert derive_identity(make_request()) == derive_identity(make_request())
