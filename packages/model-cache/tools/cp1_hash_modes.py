"""CP1 frozen-content hashing -- explicit hash modes, no silent fallback.

## The problem this solves

CP0 recorded qualification hashes over RAW WORKTREE BYTES. The authoring worktree held CRLF; the
repository .gitattributes declares `* text=auto eol=lf`, so Git committed LF. A fresh checkout therefore
held LF, raw-byte SHA-256 differed, and four raw-byte controls failed in a clean checkout despite
equivalent repository text.

The invariant we actually want is:

    frozen semantic/evidence CONTENT must not drift

and NOT:

    checkout-specific newline representation must not drift

## The two modes

RAW_BYTES           -- hash the file bytes exactly. For genuinely byte-sensitive/binary artifacts.
TEXT_LF_CANONICAL   -- hash the bytes after normalizing ONLY line-ending bytes:
                       CRLF -> LF, and lone CR -> LF.

TEXT_LF_CANONICAL deliberately does NOT:

  * Unicode-normalize
  * strip or trim whitespace
  * touch tabs
  * decode/re-encode arbitrary text
  * case-fold
  * JSON-reformat
  * sort lines

Only line-ending representation is ignored. A single changed ordinary byte still changes the hash.
"""

from __future__ import annotations

import hashlib

__all__ = [
    "RAW_BYTES",
    "TEXT_LF_CANONICAL",
    "HASH_MODES",
    "canonical_lf_bytes",
    "content_hash",
    "is_text_lf",
    "normalize_line_endings_lf",
]

#: Hash the bytes exactly. Byte-level identity is the property of interest.
RAW_BYTES = "RAW_BYTES"

#: Hash the bytes after normalizing ONLY line-ending bytes (CRLF -> LF, lone CR -> LF).
TEXT_LF_CANONICAL = "TEXT_LF_CANONICAL"

HASH_MODES = (RAW_BYTES, TEXT_LF_CANONICAL)


def normalize_line_endings_lf(data: bytes) -> bytes:
    """Normalize ONLY line-ending bytes: CRLF -> LF, then any remaining lone CR -> LF.

    Operates on bytes, never on decoded text, so no decoding/encoding choice can alter the result.
    Every other byte is preserved exactly and in order.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("normalize_line_endings_lf expects bytes, got " + type(data).__name__)
    return bytes(data).replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def canonical_lf_bytes(data: bytes) -> bytes:
    """Alias kept for readability at call sites: the canonical LF form of an artifact."""
    return normalize_line_endings_lf(data)


def content_hash(data: bytes, hash_mode: str) -> str:
    """Hash `data` under an EXPLICIT mode. An unknown mode raises -- there is no silent fallback."""
    if hash_mode == RAW_BYTES:
        return hashlib.sha256(bytes(data)).hexdigest()
    if hash_mode == TEXT_LF_CANONICAL:
        return hashlib.sha256(normalize_line_endings_lf(data)).hexdigest()
    raise ValueError(
        "unknown hash_mode " + repr(hash_mode) + "; expected one of " + repr(HASH_MODES)
    )


def is_text_lf(data: bytes) -> bool:
    """True when an artifact carries no CR byte at all, i.e. it is already LF-canonical.

    Diagnostic only: it reports an observation, it never decides a hash mode.
    """
    return b"\r" not in bytes(data)
