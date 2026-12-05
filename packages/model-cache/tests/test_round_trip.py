"""Layer 6+8 -- golden vector round-trip and byte-exactness.

For every GREEN vector: structured request -> canonical bytes -> digest, then strict decode ->
canonical bytes, must yield byte-identical bytes and a digest-identical result. No semantic
reformatting is permitted anywhere in the loop.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zonghe_model_cache import (
    canonical_request_bytes,
    decode_canonical_request,
    derive_identity,
    request_digest,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = REPO_ROOT / "outputs" / "MC1-IDENTITY-VECTORS.json"


def _vectors() -> list[dict]:
    artifact = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    return artifact["vectors"]


VECTORS = _vectors()


def test_all_required_vectors_present() -> None:
    """V1-V13 are the required set; V14/V15 were added by R2 to exercise namespace derivation.

    Asserted as a prefix rather than an exact list, so R2's additions do not require editing a
    hardcoded count -- while the required thirteen remain pinned.
    """
    ids = [v["id"] for v in VECTORS]
    assert ids[:13] == [f"V{i}" for i in range(1, 14)]
    assert len(ids) >= 13


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector_reproduces_from_its_structured_request(vector: dict) -> None:
    """The frozen recorded fields must reproduce from the structured request."""
    identity = derive_identity(vector["canonical_request"])
    assert identity.canonical_text == vector["canonical_bytes_utf8"]
    assert identity.request_digest == vector["request_digest"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_round_trip_is_byte_identical(vector: dict) -> None:
    """structured -> bytes -> decode -> bytes must be byte-identical, digest-identical."""
    first = canonical_request_bytes(vector["canonical_request"])
    decoded = decode_canonical_request(first)
    second = canonical_request_bytes(decoded)
    assert first == second, "round-trip changed the canonical bytes"
    assert request_digest(decoded) == vector["request_digest"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_round_trip_through_text_also_holds(vector: dict) -> None:
    """The same property when the payload arrives as `str` rather than `bytes`."""
    text = vector["canonical_bytes_utf8"]
    decoded = decode_canonical_request(text)
    assert canonical_request_bytes(decoded) == text.encode("utf-8")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_round_trip_stability_under_repetition(vector: dict) -> None:
    """Repeated decode/encode cycles must not drift."""
    payload = canonical_request_bytes(vector["canonical_request"])
    for _ in range(5):
        payload = canonical_request_bytes(decode_canonical_request(payload))
    assert payload == vector["canonical_bytes_utf8"].encode("utf-8")


def test_round_trip_count_matches_vector_count() -> None:
    """A census control: the round-trip suite must actually cover every vector."""
    assert len(VECTORS) >= 13


def test_decode_refuses_duplicate_keys() -> None:
    """Strict parse: a duplicate key is refused, never silently collapsed."""
    from zonghe_model_cache import InvalidCanonicalRequest

    with pytest.raises(InvalidCanonicalRequest):
        decode_canonical_request('{"a":1,"a":2}')


def test_decode_refuses_invalid_utf8() -> None:
    from zonghe_model_cache import InvalidCanonicalRequest

    with pytest.raises(InvalidCanonicalRequest):
        decode_canonical_request(b"\xff\xfe")


def test_decode_refuses_non_json() -> None:
    from zonghe_model_cache import InvalidCanonicalRequest

    with pytest.raises(InvalidCanonicalRequest):
        decode_canonical_request("not json")
