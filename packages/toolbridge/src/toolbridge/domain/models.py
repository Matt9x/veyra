"""Immutable ToolBridge descriptor and evidence models for TB-M1."""

from __future__ import annotations

import json
from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

from toolbridge.version import DESCRIPTOR_SCHEMA_VERSION, NORMALIZATION_VERSION

from .errors import DomainError, ErrorCode
from .toolid import build_tool_id, canonical_source_type


DESCRIPTION_MAX_CHARS = 8_192
MAX_RAW_EVIDENCE_BYTES = 256 * 1024


class SourceType(str, Enum):
    MCP = "mcp"
    CLI = "cli"
    NATIVE = "native"
    PROVIDER = "provider"


class NormalizationStatus(str, Enum):
    NORMALIZED = "NORMALIZED"
    LOSSY = "LOSSY"
    UNSUPPORTED = "UNSUPPORTED"
    INVALID = "INVALID"


class RawFormat(str, Enum):
    JSON = "json"
    TEXT = "text"
    BINARY = "binary"


class BindingOrigin(str, Enum):
    ADAPTER_DEFAULT = "ADAPTER_DEFAULT"
    OPERATOR_MAP = "OPERATOR_MAP"


class AvailabilityStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


class AvailabilityReason(str, Enum):
    PROBE_OK = "PROBE_OK"
    PROBE_TIMEOUT = "PROBE_TIMEOUT"
    PROBE_FAILED = "PROBE_FAILED"
    PROBE_MISSING = "PROBE_MISSING"
    PROBE_PARTIAL = "PROBE_PARTIAL"
    NOT_PROBED = "NOT_PROBED"


class EffectClass(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    COMMAND = "COMMAND"
    UNKNOWN = "UNKNOWN"


class FrozenMap(Mapping[str, Any]):
    """A recursively immutable JSON object used by schema evidence."""

    __slots__ = ("_data",)

    def __init__(self, values: Mapping[str, Any]):
        if not isinstance(values, Mapping):
            raise TypeError("FrozenMap requires a mapping")
        frozen: dict[str, Any] = {}
        for key, value in values.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            frozen[key] = freeze_json(value)
        object.__setattr__(self, "_data", MappingProxyType(frozen))

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __setattr__(self, name: str, value: object) -> None:
        raise TypeError("FrozenMap is immutable")

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            return dict(self.items()) == dict(other.items())
        return NotImplemented

    def __repr__(self) -> str:
        return repr(dict(self.items()))


def freeze_json(value: Any) -> Any:
    """Recursively convert JSON-shaped values to immutable equivalents."""

    if isinstance(value, FrozenMap):
        return value
    if isinstance(value, Mapping):
        return FrozenMap(value)
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def thaw_json(value: Any) -> Any:
    """Return ordinary JSON containers for canonical serialization only."""

    if isinstance(value, FrozenMap):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(item) for item in value]
    return value


class FrozenDomainModel(BaseModel):
    model_config = ConfigDict(
        arbitrary_types_allowed=True,
        extra="forbid",
        frozen=True,
        populate_by_name=True,
        validate_assignment=True,
    )


class RawEvidence(FrozenDomainModel):
    raw_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    raw_size: int = Field(ge=0, le=MAX_RAW_EVIDENCE_BYTES)
    raw_truncated: bool = False
    raw_format: RawFormat


class ToolSource(FrozenDomainModel):
    source_type: SourceType
    source_id: str
    config_label: str | None = None
    declared_command_basename: str | None = None

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        if value == "":
            raise DomainError(ErrorCode.NAME_INVALID, "source_id must not be empty")
        return value

    @field_validator("declared_command_basename")
    @classmethod
    def _validate_command_basename(cls, value: str | None) -> str | None:
        if value is not None and (value == "" or "/" in value or "\\" in value):
            raise ValueError("declared_command_basename must be a basename")
        return value


class Provenance(FrozenDomainModel):
    source_type: SourceType
    source_id: str
    normalization_version: str = NORMALIZATION_VERSION
    raw_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    source_version: str | None = None
    raw_size: int | None = Field(default=None, ge=0, le=MAX_RAW_EVIDENCE_BYTES)
    raw_truncated: bool = False
    raw_format: RawFormat | None = None

    @field_validator("source_type", mode="before")
    @classmethod
    def _canonicalize_source_type(cls, value: object) -> str:
        return canonical_source_type(value)

    @field_validator("source_id")
    @classmethod
    def _validate_source_id(cls, value: str) -> str:
        if value == "":
            raise DomainError(ErrorCode.NAME_INVALID, "source_id must not be empty")
        return value


class SchemaBlock(FrozenDomainModel):
    normalization_status: NormalizationStatus
    normalized: Any = None
    unsupported_keywords: tuple[str, ...] = ()
    raw_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    raw_size: int | None = Field(default=None, ge=0, le=MAX_RAW_EVIDENCE_BYTES)
    raw_truncated: bool = False
    raw_format: RawFormat | None = None

    @field_validator("normalized", mode="before")
    @classmethod
    def _freeze_normalized(cls, value: Any) -> Any:
        return None if value is None else freeze_json(value)

    @field_serializer("normalized", when_used="json")
    def _serialize_normalized(self, value: Any) -> Any:
        return thaw_json(value)

    @field_validator("unsupported_keywords", mode="before")
    @classmethod
    def _sort_keywords(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("unsupported_keywords must be a collection")
        return tuple(sorted(set(value)))


class CapabilityBinding(FrozenDomainModel):
    capability: str = Field(min_length=1)
    binding_origin: BindingOrigin
    evidence: str = ""


class Availability(FrozenDomainModel):
    availability_status: AvailabilityStatus = AvailabilityStatus.UNKNOWN
    reason: AvailabilityReason = AvailabilityReason.NOT_PROBED


class ProbeResult(FrozenDomainModel):
    probe_id: str = Field(min_length=1)
    availability_status: AvailabilityStatus = AvailabilityStatus.UNKNOWN
    reason: AvailabilityReason = AvailabilityReason.NOT_PROBED
    exit_code: int | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    redacted: bool = False


class ToolDescriptor(FrozenDomainModel):
    tool_id: str
    canonical_name: str
    source: ToolSource
    descriptor_schema_version: str = DESCRIPTOR_SCHEMA_VERSION
    display_name: str | None = None
    description: str | None = Field(default=None, max_length=DESCRIPTION_MAX_CHARS)
    input_schema: SchemaBlock | None = None
    output_schema: SchemaBlock | None = None
    capabilities: tuple[CapabilityBinding, ...] = ()
    availability: Availability = Field(default_factory=Availability)
    effect_class_hint: EffectClass | None = None
    determinism_hint: bool | str | None = None
    network_requirement: str | None = None
    filesystem_scope_hint: str | None = None
    provenance: Provenance | None = None

    @field_validator("canonical_name")
    @classmethod
    def _validate_canonical_name(cls, value: str) -> str:
        if value == "":
            raise DomainError(ErrorCode.NAME_INVALID, "canonical_name must not be empty")
        return value

    @field_validator("descriptor_schema_version")
    @classmethod
    def _validate_descriptor_version(cls, value: str) -> str:
        if value != DESCRIPTOR_SCHEMA_VERSION:
            raise ValueError("DESCRIPTOR_SCHEMA_VERSION_MISMATCH")
        return value

    @field_validator("capabilities")
    @classmethod
    def _canonicalize_capabilities(
        cls, value: tuple[CapabilityBinding, ...]
    ) -> tuple[CapabilityBinding, ...]:
        seen: set[str] = set()
        for binding in value:
            if binding.capability in seen:
                raise ValueError("DUPLICATE_CAPABILITY")
            seen.add(binding.capability)
        return tuple(
            sorted(
                value,
                key=lambda binding: (
                    binding.capability,
                    binding.binding_origin.value,
                    binding.evidence,
                ),
            )
        )

    @model_validator(mode="after")
    def _validate_tool_id(self) -> ToolDescriptor:
        expected = build_tool_id(
            self.source.source_type,
            self.source.source_id,
            self.canonical_name,
        )
        if self.tool_id != expected:
            raise ValueError(
                f"{ErrorCode.TOOL_ID_MISMATCH.value}: expected {expected!r}, "
                f"got {self.tool_id!r}"
            )
        return self

    def to_canonical_json(self) -> bytes:
        """Serialize this descriptor using the frozen canonical JSON rules."""

        return json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def canonical_bytes(self) -> bytes:
        """Alias naming the byte-level round-trip contract explicitly."""

        return self.to_canonical_json()

    @classmethod
    def from_canonical_json(cls, payload: bytes | str) -> ToolDescriptor:
        """Parse and validate a canonical descriptor representation."""

        if isinstance(payload, bytes):
            text = payload.decode("utf-8")
        elif isinstance(payload, str):
            text = payload
        else:
            raise TypeError("canonical descriptor JSON must be bytes or str")
        value = json.loads(text)
        if not isinstance(value, dict):
            raise ValueError("descriptor JSON must contain an object")
        return cls.model_validate(value)


def canonical_descriptor_bytes(descriptor: ToolDescriptor) -> bytes:
    """Serialize a validated descriptor without exposing a mutable payload."""

    return descriptor.to_canonical_json()
