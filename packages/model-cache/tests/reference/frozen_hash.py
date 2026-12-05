"""Shared qualification hashing for frozen-artifact controls (CP1 contract).

## Why this exists

Several accepted qualification controls compare a repository artifact against a hash recorded during the
phase that froze it. Those hashes were recorded over RAW WORKTREE BYTES while the authoring worktree held
CRLF. The repository .gitattributes declares `* text=auto eol=lf`, so Git committed LF and a fresh
checkout holds LF. The raw-byte comparison therefore failed in a clean checkout even though the repository
text was semantically identical.

## The contract

Frozen-content hashing normalizes ONLY line-ending bytes (CRLF -> LF, lone CR -> LF) before hashing.
Everything else is preserved exactly: no Unicode normalization, no whitespace stripping, no tab changes,
no decoding/re-encoding, no case folding, no reformatting, no line sorting.

The invariant becomes "frozen CONTENT must not drift" instead of "checkout-specific newline
representation must not drift" -- which is the property the controls were always trying to assert.

This module does NOT weaken the controls: a single changed ordinary byte still changes the hash.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

__all__ = ["canonical_lf_bytes", "frozen_content_hash", "artifact_matches_recorded_hash"]


def canonical_lf_bytes(data: bytes) -> bytes:
    """Normalize ONLY line-ending bytes: CRLF -> LF, then any remaining lone CR -> LF.

    Operates on bytes so no decode/encode choice can influence the result; every other byte is preserved
    exactly and in order.
    """
    return bytes(data).replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def frozen_content_hash(path) -> str:
    """SHA-256 of an artifact under the CP1 frozen-CONTENT contract (line endings normalized)."""
    return hashlib.sha256(canonical_lf_bytes(Path(path).read_bytes())).hexdigest()


def artifact_matches_recorded_hash(path, recorded_hex: str) -> bool:
    """True when the artifact content matches a recorded frozen-content hash.

    Also accepts a hash recorded over already-LF bytes, which is the same value whenever the recorded
    artifact was LF-canonical in the first place. It does NOT accept a merely similar file: the
    comparison is exact after line-ending normalization only.
    """
    return frozen_content_hash(path) == recorded_hex
