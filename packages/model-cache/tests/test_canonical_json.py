"""Layer 2 -- `zonghe-canonical-json/1` profile tests.

Each frozen rule from the MC0 contract §3 is asserted independently, so a regression names the
rule it broke rather than only a digest mismatch.
"""

from __future__ import annotations

import json

import pytest

from zonghe_model_cache import CanonicalSerializationError, canonical_json_bytes, canonical_json_text


def test_output_is_bytes() -> None:
    """Canonical output is BYTES, not str -- the contract says so explicitly."""
    assert isinstance(canonical_json_bytes({"a": 1}), bytes)


def test_no_insignificant_whitespace() -> None:
    assert canonical_json_text({"a": 1, "b": [1, 2]}) == '{"a":1,"b":[1,2]}'


def test_object_keys_sorted_by_codepoint() -> None:
    assert canonical_json_text({"b": 1, "a": 2, "C": 3}) == '{"C":3,"a":2,"b":1}'


def test_codepoint_order_is_not_locale_order() -> None:
    """Uppercase sorts before lowercase by codepoint; a locale collation would differ."""
    text = canonical_json_text({"a": 1, "Z": 2})
    assert text.index("Z") < text.index("a")


def test_non_ascii_keys_sort_by_codepoint() -> None:
    text = canonical_json_text({"z": 1, "\u4e2d": 2, "\u00e9": 3})
    assert text == '{"z":1,"\u00e9":3,"\u4e2d":2}'


def test_array_order_preserved_never_sorted() -> None:
    assert canonical_json_text([3, 1, 2]) == "[3,1,2]"


def test_booleans_and_null() -> None:
    assert canonical_json_text({"t": True, "f": False, "n": None}) == '{"f":false,"n":null,"t":true}'


def test_bool_is_not_rendered_as_int() -> None:
    """`True` is a `bool`, and Python would happily print it as 1 if identity were checked late."""
    assert canonical_json_text([True, False]) == "[true,false]"


def test_integers_render_without_decimal_point() -> None:
    assert canonical_json_text({"n": 7}) == '{"n":7}'


@pytest.mark.parametrize("bad", [1.0, 0.5, -2.25, 1e10, float("inf")])
def test_floats_are_refused(bad: float) -> None:
    """The V1 numeric domain is integers only; there is no float canonicalization to get wrong."""
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"n": bad})


def test_nan_is_refused() -> None:
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"n": float("nan")})


def test_float_deep_in_structure_is_refused() -> None:
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"a": [{"b": [1, 2, 3.5]}]})


def test_non_string_key_is_refused() -> None:
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({1: "a"})


def test_unsupported_type_is_refused() -> None:
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"a": object()})


def test_non_ascii_preserved_as_utf8_not_escaped() -> None:
    """Non-ASCII is emitted literally, then UTF-8 encoded -- never \\u-escaped."""
    encoded = canonical_json_bytes({"k": "\u4e2d\u6587"})
    assert "\u4e2d\u6587".encode("utf-8") in encoded
    assert b"\\u4e2d" not in encoded


def test_emoji_preserved() -> None:
    encoded = canonical_json_bytes({"k": "\U0001f600"})
    assert encoded.decode("utf-8").endswith("\U0001f600\"}")
    assert b"\\ud83d" not in encoded.lower()


def test_minimal_escaping_quotes_and_backslash() -> None:
    assert canonical_json_text('a"b') == '"a\\"b"'
    assert canonical_json_text("a\\b") == '"a\\\\b"'


def test_short_control_escapes() -> None:
    assert canonical_json_text("a\nb") == '"a\\nb"'
    assert canonical_json_text("a\tb") == '"a\\tb"'
    assert canonical_json_text("a\rb") == '"a\\rb"'
    assert canonical_json_text("a\bb") == '"a\\bb"'
    assert canonical_json_text("a\fb") == '"a\\fb"'


def test_other_control_chars_use_u_form() -> None:
    assert canonical_json_text("\x01") == '"\\u0001"'


def test_forward_slash_is_not_escaped() -> None:
    """Escaping `/` would not be minimal."""
    assert canonical_json_text("a/b") == '"a/b"'


def test_del_is_not_escaped() -> None:
    """DEL is not a C0 control; the contract asks for minimal escaping."""
    assert canonical_json_text("\x7f") == '"\x7f"'


def test_no_content_normalization() -> None:
    """`strip`, case folding and Unicode normalization must not happen here."""
    assert canonical_json_text("  a  ") == '"  a  "'
    assert canonical_json_text("A") != canonical_json_text("a")
    assert canonical_json_text("\u00e9") != canonical_json_text("e\u0301")


def test_newlines_are_not_normalized() -> None:
    assert canonical_json_text("a\r\nb") != canonical_json_text("a\nb")


def test_matches_json_dumps_for_the_v1_value_space() -> None:
    """An independent oracle for the values v1 actually uses.

    `json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)` is a different
    implementation with the same intended behaviour over this domain. Agreement is evidence the
    explicit walker is not merely self-consistent. It is NOT the definition of the profile --
    the frozen profile text is -- and it would diverge on the float/duplicate-key edges this
    profile refuses outright.
    """
    sample = {
        "z": [1, 2, {"b": True, "a": None}],
        "\u4e2d": "\u6587",
        "quote\"": "back\\slash",
        "nl": "line1\nline2",
        "n": -17,
    }
    expected = json.dumps(sample, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert canonical_json_text(sample) == expected


def test_object_insertion_order_does_not_affect_bytes() -> None:
    """MC1-N13: shuffling Python dict insertion order must not move a single byte."""
    first = {"alpha": 1, "beta": 2, "gamma": {"x": 1, "y": 2}}
    second = {"gamma": {"y": 2, "x": 1}, "beta": 2, "alpha": 1}
    assert canonical_json_bytes(first) == canonical_json_bytes(second)


def test_duplicate_keys_impossible_after_parse() -> None:
    """A JSON text with duplicate keys is refused by the strict decode in request_identity."""
    from zonghe_model_cache import InvalidCanonicalRequest, decode_canonical_request

    with pytest.raises(InvalidCanonicalRequest):
        decode_canonical_request('{"a":1,"a":2}')


def test_lone_surrogate_is_a_typed_refusal() -> None:
    """A lone surrogate has no UTF-8 representation, and the refusal must be TYPED.

    A Python `str` can hold an unpaired surrogate while JSON Schema still sees an ordinary
    `string`, so validation alone lets it through. The encode step is therefore the only place
    this can be caught, and it must not leak a bare `UnicodeEncodeError` past the failure
    vocabulary.
    """
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes({"k": "\ud800"})


def test_lone_surrogate_in_a_request_is_typed() -> None:
    """The same property end to end: a request must fail with a typed identity error."""
    import hashlib

    from zonghe_model_cache import RequestIdentityError, derive_identity

    namespace = "ws-" + hashlib.sha256(b"C:/ws/a").hexdigest()[:32]
    request = {
        "cache_contract_epoch": 1,
        "workspace_namespace": namespace,
        "provider_id": "p",
        "model_id": "m",
        "messages": [
            {"role": "system", "content": "\ud800"},
            {"role": "user", "content": "u"},
        ],
        "stream": False,
    }
    with pytest.raises(RequestIdentityError) as excinfo:
        derive_identity(request)
    assert excinfo.value.code == "CANONICAL_SERIALIZATION_ERROR"


def test_deeply_nested_value_is_a_typed_refusal() -> None:
    """The recursive walker must not leak an untyped `RecursionError`.

    The frozen tool value domain is recursive with no depth bound, so an adversarially deep
    document is reachable. The refusal is typed like any other serialization failure; MC1 does
    not add a depth limit the contract does not state.
    """
    deep: object = 1
    for _ in range(2000):
        deep = {"x": deep}
    with pytest.raises(CanonicalSerializationError):
        canonical_json_bytes(deep)


def test_serializing_twice_is_identical() -> None:
    payload = {"b": [1, {"d": "\u4e2d"}], "a": True}
    assert canonical_json_bytes(payload) == canonical_json_bytes(payload)
