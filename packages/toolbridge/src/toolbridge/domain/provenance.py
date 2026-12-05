"""Canonical raw-evidence digests and provenance exports for TB-M1."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .models import (
    MAX_RAW_EVIDENCE_BYTES,
    Provenance,
    RawEvidence,
    RawFormat,
)


def _raw_format(value: RawFormat | str) -> RawFormat:
    if isinstance(value, RawFormat):
        return value
    return RawFormat(value)


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonicalize_raw_payload(
    raw: bytes | str | Any,
    raw_format: RawFormat | str,
) -> bytes:
    """Canonicalize raw evidence before applying the fixed digest bound.

    JSON is parsed and emitted canonically; text is decoded as UTF-8 with
    replacement, has CRLF/CR converted to LF, and loses final whitespace;
    binary input is copied byte-for-byte.
    """

    fmt = _raw_format(raw_format)
    if fmt is RawFormat.JSON:
        if isinstance(raw, bytes):
            value = json.loads(raw.decode("utf-8"))
        elif isinstance(raw, str):
            value = json.loads(raw)
        else:
            value = raw
        return _canonical_json_bytes(value)

    if fmt is RawFormat.TEXT:
        if isinstance(raw, bytes):
            text = raw.decode("utf-8", errors="replace")
        elif isinstance(raw, str):
            text = raw
        else:
            raise TypeError("text raw evidence must be bytes or str")
        return text.replace("\r\n", "\n").replace("\r", "\n").rstrip().encode(
            "utf-8"
        )

    if fmt is RawFormat.BINARY:
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise TypeError("binary raw evidence must be bytes-like")
        return bytes(raw)

    raise ValueError(f"unsupported raw format: {raw_format!r}")


def build_raw_evidence(
    raw: bytes | str | Any,
    raw_format: RawFormat | str,
) -> RawEvidence:
    """Return bounded digest evidence for one canonicalized raw payload."""

    fmt = _raw_format(raw_format)
    canonical = canonicalize_raw_payload(raw, fmt)
    digested = canonical[:MAX_RAW_EVIDENCE_BYTES]
    return RawEvidence(
        raw_digest="sha256:" + hashlib.sha256(digested).hexdigest(),
        raw_size=len(digested),
        raw_truncated=len(canonical) > MAX_RAW_EVIDENCE_BYTES,
        raw_format=fmt,
    )


def compute_raw_digest(raw: bytes | str | Any, raw_format: RawFormat | str) -> str:
    """Return only the stable digest string for canonicalized raw evidence."""

    return build_raw_evidence(raw, raw_format).raw_digest


__all__ = [
    "MAX_RAW_EVIDENCE_BYTES",
    "Provenance",
    "RawEvidence",
    "RawFormat",
    "build_raw_evidence",
    "canonicalize_raw_payload",
    "compute_raw_digest",
]
