"""Canonical snapshot serialization, non-self-referential digest, verification.

TB-M5-001. Frozen contract: ``SNAPSHOT_SPEC.md`` §2 (canonical JSON) and §3
(digest contract, closure A1).

Three rules are absolute here:

* Canonical JSON is ``sort_keys=True``, ``separators=(",", ":")``,
  ``ensure_ascii=False``, UTF-8, no BOM. The snapshot file is exactly
  ``canonical_bytes + b"\\n"``.
* The digest never hashes itself: it is computed over the semantic payload with
  the ``snapshot_digest`` field removed, and that field is added last.
* Verification re-parses and re-canonicalizes the parsed object. It NEVER hashes
  the raw file bytes, and the stored digest is compared with
  ``hmac.compare_digest``.

Export is fail-closed: a snapshot candidate carrying an unresolved SECRET_GUARD
is refused, the target is never created or overwritten, and a written file is
self-verified before the atomic replace.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import Field

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import FrozenDomainModel

#: The field excluded from the digested payload (closure A1).
SNAPSHOT_DIGEST_FIELD = "snapshot_digest"

#: Frozen digest wire prefix.
SNAPSHOT_DIGEST_PREFIX = "sha256:"

#: The snapshot file ends with exactly one LF.
SNAPSHOT_FILE_TRAILING_BYTES = b"\n"

_DIGEST_HEX_LENGTH = 64
_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"


class VerifyStatus(str, Enum):
    """M5-local verification outcome.

    Deliberately NOT an ``ErrorCode``: the M1 error vocabulary is frozen and
    contains no ``VERIFY_FAILED`` member. This mirrors the M2 precedent, where
    the milestone-local result envelope carries the extra outcome.
    """

    VERIFIED = "VERIFIED"
    VERIFY_FAILED = "VERIFY_FAILED"


class VerificationResult(FrozenDomainModel):
    """Outcome of ``verify_snapshot`` — never a bare boolean."""

    ok: bool
    status: VerifyStatus
    error_code: ErrorCode | None = None
    stored_digest: str | None = None
    computed_digest: str | None = None


class SnapshotExportRejected(Exception):
    """Fail-closed export refusal (D12: unresolved SECRET_GUARD).

    Deliberately NOT a ``DomainError``: it carries no ``ErrorCode`` at all,
    because the frozen M1 vocabulary has no member for "export refused" and M5
    must not invent one. The guard reasons are the evidence.
    """

    def __init__(self, reasons: tuple[str, ...], detail: str = "") -> None:
        self.reasons = tuple(reasons)
        message = detail or (
            "snapshot export refused: unresolved SECRET_GUARD "
            f"({', '.join(self.reasons) or 'unknown'})"
        )
        super().__init__(message)


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize one object under the frozen canonical JSON rules (§2)."""

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def snapshot_file_bytes(payload: Any) -> bytes:
    """Canonical bytes plus the single frozen trailing LF."""

    return canonical_json_bytes(payload) + SNAPSHOT_FILE_TRAILING_BYTES


def semantic_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return the digested payload: the object WITHOUT ``snapshot_digest``."""

    return {key: value for key, value in payload.items() if key != SNAPSHOT_DIGEST_FIELD}


def compute_snapshot_digest(payload: Mapping[str, Any]) -> str:
    """``"sha256:" + hex(sha256(canonical_json(payload minus digest)))``.

    Non-self-referential by construction: the ``snapshot_digest`` field is
    dropped before canonicalization, so the digest can never be an input to
    itself (INV-S1/S2/S3).
    """

    canonical = canonical_json_bytes(semantic_payload(payload))
    return SNAPSHOT_DIGEST_PREFIX + hashlib.sha256(canonical).hexdigest()


def _is_well_formed_digest(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if not value.startswith(SNAPSHOT_DIGEST_PREFIX):
        return False
    hex_part = value[len(SNAPSHOT_DIGEST_PREFIX) :]
    if len(hex_part) != _DIGEST_HEX_LENGTH:
        return False
    return all(character in "0123456789abcdef" for character in hex_part)


def verify_snapshot_payload(payload: object) -> VerificationResult:
    """Verify an already-parsed snapshot object.

    Always recomputes from the payload; a missing, malformed, or tampered digest
    fails closed (INV-S2).
    """

    if not isinstance(payload, Mapping):
        return VerificationResult(
            ok=False,
            status=VerifyStatus.VERIFY_FAILED,
            error_code=ErrorCode.PARSE_FAILED,
        )

    stored = payload.get(SNAPSHOT_DIGEST_FIELD)
    computed = compute_snapshot_digest(payload)

    if stored is None:
        return VerificationResult(
            ok=False,
            status=VerifyStatus.VERIFY_FAILED,
            computed_digest=computed,
        )
    if not _is_well_formed_digest(stored):
        return VerificationResult(
            ok=False,
            status=VerifyStatus.VERIFY_FAILED,
            computed_digest=computed,
        )

    # Constant-time comparison: never a plain == on secret-adjacent material.
    if hmac.compare_digest(stored, computed):
        return VerificationResult(
            ok=True,
            status=VerifyStatus.VERIFIED,
            stored_digest=stored,
            computed_digest=computed,
        )
    return VerificationResult(
        ok=False,
        status=VerifyStatus.VERIFY_FAILED,
        stored_digest=stored,
        computed_digest=computed,
    )


def verify_snapshot(path: Path | str) -> VerificationResult:
    """Parse, re-canonicalize, and verify the snapshot stored at ``path``.

    The file bytes are never hashed: the parsed object is re-canonicalized, so
    whitespace, key order, and the trailing LF cannot influence the result.
    """

    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise DomainError(
            ErrorCode.PARSE_FAILED,
            f"snapshot file could not be read: {exc.__class__.__name__}",
        ) from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return VerificationResult(
            ok=False,
            status=VerifyStatus.VERIFY_FAILED,
            error_code=ErrorCode.PARSE_FAILED,
        )

    return verify_snapshot_payload(parsed)


def _as_payload(snapshot: Any) -> dict[str, Any]:
    """Accept a plain mapping or a snapshot model exposing ``to_payload``.

    The guard gate reads guard state from the *result* of this function, never
    from the input object, so no input representation can bypass the invariant.
    """

    if isinstance(snapshot, Mapping):
        return dict(snapshot)
    to_payload = getattr(snapshot, "to_payload", None)
    if callable(to_payload):
        return dict(to_payload())
    raise TypeError("export_snapshot requires a mapping or a snapshot model")


def _candidate_guard_state(payload: Mapping[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Read and validate the SECRET_GUARD state carried by a candidate payload.

    Four states exist, and only one of them is exportable:

    | ``secret_guard`` | ``reasons`` | outcome |
    |---|---|---|
    | ``False`` | empty | eligible |
    | ``True`` | non-empty | refused |
    | ``False`` | non-empty | inconsistent — structurally rejected |
    | ``True`` | empty | inconsistent — structurally rejected |

    A candidate that does not carry the guard fields at all is not a snapshot
    payload, so it is structurally rejected too: omitting the field must not be a
    way around the gate.
    """

    if "secret_guard" not in payload or "secret_guard_reasons" not in payload:
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate carries no SECRET_GUARD state; refusing to export",
        )

    raw_guard = payload["secret_guard"]
    if not isinstance(raw_guard, bool):
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate carries a non-boolean secret_guard; refusing to export",
        )

    raw_reasons = payload["secret_guard_reasons"]
    if isinstance(raw_reasons, (str, bytes)) or not isinstance(raw_reasons, Sequence):
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate carries malformed secret_guard_reasons; "
            "refusing to export",
        )
    reasons = tuple(str(reason) for reason in raw_reasons)

    if raw_guard and not reasons:
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate is guarded but names no reason; refusing to export",
        )
    if reasons and not raw_guard:
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate names guard reasons while claiming to be unguarded; "
            "refusing to export",
        )
    return raw_guard, reasons


def export_snapshot(snapshot: Any, path: Path | str) -> str:
    """Write the snapshot atomically and return its digest.

    Fail-closed in three places:

    1. a candidate with an unresolved SECRET_GUARD is refused outright — the
       target file is neither created nor overwritten. The guard state is read
       from the normalized payload, so a guarded plain mapping is refused exactly
       like a guarded snapshot model;
    2. the temporary file is self-verified before the replace;
    3. the replace is atomic, so a partial final file can never be observed.
    """

    payload = _as_payload(snapshot)

    guard, reasons = _candidate_guard_state(payload)
    if guard:
        raise SnapshotExportRejected(
            reasons,
            "snapshot export refused: unresolved SECRET_GUARD "
            f"({', '.join(reasons)}); no snapshot file was written",
        )

    digest = payload.get(SNAPSHOT_DIGEST_FIELD)
    if not _is_well_formed_digest(digest):
        raise DomainError(
            ErrorCode.INTERNAL_INVARIANT,
            "snapshot candidate carries no well-formed snapshot_digest",
        )

    target = Path(path)
    parent = target.parent if str(target.parent) else Path(".")
    data = snapshot_file_bytes(payload)

    handle, temporary_name = tempfile.mkstemp(
        dir=str(parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        result = verify_snapshot(temporary)
        if not result.ok:
            raise DomainError(
                ErrorCode.INTERNAL_INVARIANT,
                "snapshot self-verification failed before replace",
            )
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise

    return str(digest)


__all__ = [
    "SNAPSHOT_DIGEST_FIELD",
    "SNAPSHOT_DIGEST_PREFIX",
    "SNAPSHOT_FILE_TRAILING_BYTES",
    "SnapshotExportRejected",
    "VerificationResult",
    "VerifyStatus",
    "canonical_json_bytes",
    "compute_snapshot_digest",
    "export_snapshot",
    "semantic_payload",
    "snapshot_file_bytes",
    "verify_snapshot",
    "verify_snapshot_payload",
]
