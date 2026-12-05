"""Deterministic schema normalization, status assignment, and version stamping.

TB-M2-002 / TB-M2-003 / TB-M2-004.

Frozen rules honoured here:

* Raw evidence is delegated to the M1 helpers (``build_raw_evidence`` /
  ``canonicalize_raw_payload``) — there is exactly one digest algorithm.
* ``SchemaBlock`` and ``NormalizationStatus`` are NOT modified. The size-bound
  outcome is expressed as ``UNSUPPORTED`` + a ``BOUND_EXCEEDED`` diagnostic, not
  as a fifth normalization status.
* Statuses: NORMALIZED (every semantic is inside the supported subset), LOSSY
  (supported semantics retained, unsupported semantics explicitly reported),
  UNSUPPORTED (explicitly non-schema evidence, or processing intentionally
  refused because the frozen resource bound was exceeded), INVALID (declared
  schema malformed).
* ``INVALID.normalized = None`` and ``UNSUPPORTED.normalized = None``; a
  deterministic truncated prefix is never normalized and then claimed
  NORMALIZED or LOSSY.
* Nothing is invented: no synthesized ``type``, no synthesized ``required``,
  no keyword approximation.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import field_validator

from toolbridge.domain.errors import ErrorCode
from toolbridge.domain.models import (
    FrozenDomainModel,
    FrozenMap,
    NormalizationStatus,
    RawFormat,
    SchemaBlock,
    freeze_json,
    thaw_json,
)
from toolbridge.domain.provenance import build_raw_evidence, canonicalize_raw_payload
from toolbridge.version import NORMALIZATION_VERSION

from .inspect import (
    DeclaredJsonError,
    InputCategory,
    inspect_schema,
    parse_declared_json,
)


def _plain_json(value: Any) -> Any:
    """Return ordinary JSON containers so the frozen canonicalizer can run."""

    if isinstance(value, FrozenMap):
        return thaw_json(value)
    if isinstance(value, Mapping):
        return {key: _plain_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_json(item) for item in value]
    return value


class NormalizedToolSchema(FrozenDomainModel):
    """Canonical, deeply immutable view of one normalized supported-subset schema.

    ``SchemaBlock.normalized`` holds the same projection in the frozen M1 JSON
    representation; this model adds the canonical re-serialization contract
    (TB-M2-002) on top of it.
    """

    normalized_json: Any = None
    unsupported_keywords: tuple[str, ...] = ()

    @field_validator("normalized_json", mode="before")
    @classmethod
    def _freeze_normalized_json(cls, value: Any) -> Any:
        return None if value is None else freeze_json(value)

    @field_validator("unsupported_keywords", mode="before")
    @classmethod
    def _canonical_keywords(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("unsupported_keywords must be a collection")
        return tuple(sorted(set(value)))

    @classmethod
    def from_schema_block(cls, block: SchemaBlock) -> NormalizedToolSchema:
        """Recover the canonical normalized view of one ``SchemaBlock``."""

        return cls(
            normalized_json=block.normalized,
            unsupported_keywords=block.unsupported_keywords,
        )

    def to_json_object(self) -> Any:
        """Return the normalized subset as ordinary JSON containers."""

        if self.normalized_json is None:
            return None
        return thaw_json(self.normalized_json)

    def to_canonical_json(self) -> bytes:
        """Re-serialize the normalized subset under the frozen canonical JSON rules."""

        if self.normalized_json is None:
            raise ValueError("NORMALIZED_FORM_ABSENT")
        return canonicalize_raw_payload(self.to_json_object(), RawFormat.JSON)


class NormalizationResult(FrozenDomainModel):
    """M2-local result envelope: SchemaBlock + version stamp + diagnostics.

    Deliberately NOT exported from the root ``toolbridge.__all__`` allowlist.
    """

    schema_block: SchemaBlock
    normalization_version: str = NORMALIZATION_VERSION
    diagnostics: tuple[ErrorCode, ...] = ()

    @field_validator("normalization_version")
    @classmethod
    def _validate_normalization_version(cls, value: str) -> str:
        if value != NORMALIZATION_VERSION:
            raise ValueError("NORMALIZATION_VERSION_MISMATCH")
        return value

    @field_validator("diagnostics", mode="before")
    @classmethod
    def _canonical_diagnostics(cls, value: object) -> tuple[ErrorCode, ...]:
        if value is None:
            return ()
        if isinstance(value, str):  # ErrorCode is a str subclass too
            raise TypeError("diagnostics must be a collection of error codes")
        codes = {ErrorCode(item) for item in value}
        return tuple(sorted(codes, key=lambda code: code.value))


def _result(
    status: NormalizationStatus,
    normalized: Any,
    unsupported_keywords: tuple[str, ...],
    evidence: Any,
    diagnostics: tuple[ErrorCode, ...],
) -> NormalizationResult:
    return NormalizationResult(
        schema_block=SchemaBlock(
            normalization_status=status,
            normalized=normalized,
            unsupported_keywords=unsupported_keywords,
            raw_digest=evidence.raw_digest,
            raw_size=evidence.raw_size,
            raw_truncated=evidence.raw_truncated,
            raw_format=evidence.raw_format,
        ),
        normalization_version=NORMALIZATION_VERSION,
        diagnostics=diagnostics,
    )


def _normalize_object(parsed: Mapping, raw: Any) -> NormalizationResult:
    """Normalize an already-parsed schema candidate (MAPPING or declared JSON)."""

    evidence = build_raw_evidence(_plain_json(raw), RawFormat.JSON)

    if evidence.raw_truncated:
        # Frozen resource bound exceeded: refuse to process rather than
        # normalize a deterministic truncated prefix and claim NORMALIZED/LOSSY.
        return _result(
            NormalizationStatus.UNSUPPORTED,
            None,
            (),
            evidence,
            (ErrorCode.BOUND_EXCEEDED,),
        )

    outcome = inspect_schema(parsed)
    if not outcome.structurally_valid:
        return _result(
            NormalizationStatus.INVALID,
            None,
            (),
            evidence,
            (ErrorCode.SCHEMA_INVALID,),
        )

    if outcome.unsupported_keywords:
        return _result(
            NormalizationStatus.LOSSY,
            outcome.normalized,
            outcome.unsupported_keywords,
            evidence,
            (ErrorCode.NORMALIZATION_LOSSY,),
        )

    return _result(
        NormalizationStatus.NORMALIZED,
        outcome.normalized,
        (),
        evidence,
        (),
    )


def _normalize_freeform_text(raw: bytes | str) -> NormalizationResult:
    """Freeform evidence is explicitly non-schema; it is never sniffed."""

    evidence = build_raw_evidence(raw, RawFormat.TEXT)
    diagnostics: tuple[ErrorCode, ...] = (ErrorCode.SCHEMA_UNSUPPORTED,)
    if evidence.raw_truncated:
        diagnostics = (ErrorCode.BOUND_EXCEEDED, ErrorCode.SCHEMA_UNSUPPORTED)
    return _result(
        NormalizationStatus.UNSUPPORTED,
        None,
        (),
        evidence,
        diagnostics,
    )


def _normalize_declared_json_text(raw: bytes | str) -> NormalizationResult:
    try:
        parsed = parse_declared_json(raw)
    except DeclaredJsonError as exc:
        # A parseable payload keeps JSON canonicalization; an unparseable one is
        # text, so the frozen `json` canonicalization cannot honestly apply.
        fmt = RawFormat.JSON if exc.parseable else RawFormat.TEXT
        evidence = build_raw_evidence(raw, fmt)
        codes = {ErrorCode.SCHEMA_INVALID, exc.code}
        if evidence.raw_truncated:
            codes.add(ErrorCode.BOUND_EXCEEDED)
        return _result(
            NormalizationStatus.INVALID,
            None,
            (),
            evidence,
            tuple(codes),
        )
    return _normalize_object(parsed, raw)


def normalize_schema(raw: object, category: InputCategory | str) -> NormalizationResult:
    """Normalize one declared schema or freeform payload into a ``SchemaBlock``.

    The input category is mandatory and explicit: this function never guesses
    whether arbitrary prose is a JSON schema.
    """

    resolved = InputCategory(category)

    if resolved is InputCategory.MAPPING:
        if not isinstance(raw, Mapping):
            raise TypeError("MAPPING normalization requires an already-parsed mapping")
        parsed = _plain_json(raw)
        return _normalize_object(parsed, parsed)

    if not isinstance(raw, (str, bytes)):
        raise TypeError("text normalization requires str or bytes")

    if resolved is InputCategory.FREEFORM_TEXT:
        return _normalize_freeform_text(raw)

    return _normalize_declared_json_text(raw)


__all__ = [
    "NormalizationResult",
    "NormalizedToolSchema",
    "normalize_schema",
]
