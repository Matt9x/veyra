"""Frozen TOML configuration contract and validation for TB-M5 (API_SPEC §3).

This module is deliberately a leaf: **stdlib + ``toolbridge.domain`` only**. It
parses and validates operator configuration, loads declarative native
declarations, and nothing else. It never probes, never launches a process, never
touches the registry, and never writes a snapshot.

Everything here is fail-closed. An unknown source type, a duplicate
``source_id``, an unknown probe reference, too many sources, an out-of-range
timeout, or an unreadable/unparseable declarations file is ``CONFIG_INVALID``:
the scan aborts and no snapshot is written (AUTHORITY_BOUNDARIES §4).

Two frozen vocabularies are mirrored here rather than imported, because this
module may not depend on ``toolbridge.probes`` (M5 decision R7). A parity test
asserts they still match the probe layer.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal, Union

from pydantic import Field, ValidationError, field_validator, model_validator

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import EffectClass, FrozenDomainModel, freeze_json

#: D18: max configured sources per scan.
MAX_SOURCES_PER_SCAN = 64

#: API_SPEC §3 defaults.
DEFAULT_MAX_PROBES_IN_FLIGHT = 4
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0
DEFAULT_RUNREPORT_RAW_BYTES = 262144

#: D11 frozen probe bounds (mirrored; see the module docstring).
MAX_PROBE_TIMEOUT_SECONDS = 30.0
MCP_HANDSHAKE_PROBE_ID = "mcp/handshake"
BUILTIN_VERSION_PROBE_IDS: tuple[str, ...] = (
    "version/git",
    "version/python",
    "version/node",
)
BUILTIN_PROBE_IDS: tuple[str, ...] = BUILTIN_VERSION_PROBE_IDS + (MCP_HANDSHAKE_PROBE_ID,)

#: The four frozen source types (D03).
SOURCE_TYPES: tuple[str, ...] = ("mcp", "cli", "native", "provider")

#: A scan never needs more workers than the frozen per-scan source bound.
MAX_PROBES_IN_FLIGHT_LIMIT = MAX_SOURCES_PER_SCAN

_MAX_RUNREPORT_RAW_BYTES = 256 * 1024
_MAX_LABEL_CHARS = 256
_MAX_DESCRIPTION_CHARS = 8192


def _config_error(detail: str) -> DomainError:
    return DomainError(ErrorCode.CONFIG_INVALID, detail)


def _require_non_empty(value: str, label: str) -> str:
    if not isinstance(value, str) or value == "":
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _declared_name(item: object) -> object:
    """Read a tool name from either a raw mapping or an already-built model."""

    if isinstance(item, Mapping):
        return item.get("name")
    return getattr(item, "name", None)


def _unique_by_name(items: object, label: str) -> tuple:
    """Reject duplicate names and return the collection sorted by name.

    Runs as a ``mode="before"`` validator, so entries may still be raw mappings.
    Sorting here is what makes the resulting evidence independent of the order in
    which the operator happened to write the declarations.
    """

    if items is None:
        return ()
    collection = tuple(items)
    seen: set[object] = set()
    for item in collection:
        name = _declared_name(item)
        if name in seen:
            raise ValueError(f"duplicate {label} name {name!r}")
        seen.add(name)
    return tuple(sorted(collection, key=lambda item: str(_declared_name(item))))


class ScanSettings(FrozenDomainModel):
    """``[scan]`` — bounded concurrency and probe budget."""

    max_probes_in_flight: int = Field(default=DEFAULT_MAX_PROBES_IN_FLIGHT, ge=1)
    probe_timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS

    @field_validator("max_probes_in_flight")
    @classmethod
    def _bounded_workers(cls, value: int) -> int:
        if value > MAX_PROBES_IN_FLIGHT_LIMIT:
            raise ValueError(
                f"max_probes_in_flight must not exceed {MAX_PROBES_IN_FLIGHT_LIMIT} "
                f"(the frozen per-scan source bound)"
            )
        return value

    @field_validator("probe_timeout_seconds")
    @classmethod
    def _bounded_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("probe_timeout_seconds must be positive")
        if value > MAX_PROBE_TIMEOUT_SECONDS:
            raise ValueError(
                f"probe_timeout_seconds exceeds the frozen hard maximum of "
                f"{MAX_PROBE_TIMEOUT_SECONDS}"
            )
        return float(value)


class PrivacySettings(FrozenDomainModel):
    """``[privacy]`` — RunReport raw-evidence cap."""

    runreport_raw_bytes: int = Field(default=DEFAULT_RUNREPORT_RAW_BYTES, ge=1)

    @field_validator("runreport_raw_bytes")
    @classmethod
    def _bounded_raw(cls, value: int) -> int:
        if value > _MAX_RUNREPORT_RAW_BYTES:
            raise ValueError(
                f"runreport_raw_bytes must not exceed {_MAX_RUNREPORT_RAW_BYTES}"
            )
        return value


def _validate_probe_reference(value: str | None) -> str | None:
    if value is None:
        return None
    if value not in BUILTIN_PROBE_IDS:
        raise ValueError(
            f"{value!r} is not a frozen built-in probe id; "
            f"the allowlist is {list(BUILTIN_PROBE_IDS)}"
        )
    if value == MCP_HANDSHAKE_PROBE_ID:
        raise ValueError(
            "mcp/handshake is not a configurable source probe; it is issued by "
            "MCP discovery only"
        )
    return value


def _validate_env_names(value: object) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, str):
        raise ValueError("env_names must be a collection of variable NAMES")
    names = tuple(sorted(set(value)))
    for name in names:
        if not isinstance(name, str) or name == "":
            raise ValueError("environment names must be non-empty strings")
        if any(character in name for character in "*?[]= "):
            raise ValueError(f"{name!r} is not a plain environment variable name")
    return names


def _validate_argv(value: object) -> tuple[str, ...]:
    if value is None:
        raise ValueError("command is required")
    if isinstance(value, str):
        raise ValueError("command must be a sequence of arguments, never a shell string")
    items = tuple(value)
    if not items:
        raise ValueError("command must not be empty")
    for item in items:
        if not isinstance(item, str) or item == "":
            raise ValueError("command entries must be non-empty strings")
    return items


class CliToolConfig(FrozenDomainModel):
    """One declaratively declared CLI tool (D15: never ``--help`` parsing)."""

    name: str = Field(min_length=1)
    display_name: str | None = None
    description: str | None = None
    input_schema_text: str | None = None
    output_schema_text: str | None = None
    capabilities: tuple[str, ...] = ()
    effect_class_hint: EffectClass | None = None

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return _require_non_empty(value, "tool name")

    @field_validator("capabilities", mode="before")
    @classmethod
    def _canonical_capabilities(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise ValueError("capabilities must be a collection of names")
        names = tuple(value)
        for name in names:
            _require_non_empty(name, "capability name")
        return tuple(sorted(set(names)))


class McpSourceConfig(FrozenDomainModel):
    """``[source.mcp.<id>]`` — stdio discovery only (D14)."""

    source_type: Literal["mcp"]
    source_id: str = Field(min_length=1)
    command: tuple[str, ...]
    probe_timeout_seconds: float | None = None
    env_names: tuple[str, ...] | None = None

    @field_validator("command", mode="before")
    @classmethod
    def _check_command(cls, value: object) -> tuple[str, ...]:
        return _validate_argv(value)

    @field_validator("probe_timeout_seconds")
    @classmethod
    def _check_timeout(cls, value: float | None) -> float | None:
        if value is None:
            return None
        if value <= 0 or value > MAX_PROBE_TIMEOUT_SECONDS:
            raise ValueError(
                f"probe_timeout_seconds must be within (0, {MAX_PROBE_TIMEOUT_SECONDS}]"
            )
        return float(value)

    @field_validator("env_names", mode="before")
    @classmethod
    def _check_env_names(cls, value: object) -> tuple[str, ...] | None:
        return _validate_env_names(value)


class CliSourceConfig(FrozenDomainModel):
    """``[source.cli.<id>]`` — declarative tool set plus an allowlisted probe."""

    source_type: Literal["cli"]
    source_id: str = Field(min_length=1)
    command_basename: str = Field(min_length=1)
    probe: str | None = None
    probe_timeout_seconds: float | None = None
    env_names: tuple[str, ...] | None = None
    tools: tuple[CliToolConfig, ...] = ()

    @field_validator("command_basename")
    @classmethod
    def _check_basename(cls, value: str) -> str:
        if value == "" or "/" in value or "\\" in value:
            raise ValueError("command_basename must be a non-empty basename")
        return value

    @field_validator("probe")
    @classmethod
    def _check_probe(cls, value: str | None) -> str | None:
        return _validate_probe_reference(value)

    @field_validator("probe_timeout_seconds")
    @classmethod
    def _check_timeout(cls, value: float | None) -> float | None:
        if value is None:
            return None
        if value <= 0 or value > MAX_PROBE_TIMEOUT_SECONDS:
            raise ValueError(
                f"probe_timeout_seconds must be within (0, {MAX_PROBE_TIMEOUT_SECONDS}]"
            )
        return float(value)

    @field_validator("env_names", mode="before")
    @classmethod
    def _check_env_names(cls, value: object) -> tuple[str, ...] | None:
        return _validate_env_names(value)

    @field_validator("tools", mode="before")
    @classmethod
    def _unique_tool_names(cls, value: object) -> tuple[CliToolConfig, ...]:
        return _unique_by_name(value, "tool")  # type: ignore[return-value]


class NativeToolDeclaration(FrozenDomainModel):
    """One tool in a declarative native declarations file."""

    name: str = Field(min_length=1)
    display_name: str | None = None
    description: str | None = None
    input_schema: Any = None
    output_schema: Any = None
    capabilities: tuple[str, ...] = ()
    effect_class_hint: EffectClass | None = None

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return _require_non_empty(value, "declaration name")

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _freeze_schema(cls, value: Any) -> Any:
        return None if value is None else freeze_json(value)

    @field_validator("capabilities", mode="before")
    @classmethod
    def _canonical_capabilities(cls, value: object) -> tuple[str, ...]:
        return CliToolConfig._canonical_capabilities(value)


class NativeDeclarations(FrozenDomainModel):
    """The frozen declarations-file shape (API_SPEC §3)."""

    tools: tuple[NativeToolDeclaration, ...] = ()

    @field_validator("tools", mode="before")
    @classmethod
    def _unique_names(cls, value: object) -> tuple[NativeToolDeclaration, ...]:
        return _unique_by_name(value, "declaration")  # type: ignore[return-value]


class NativeSourceConfig(FrozenDomainModel):
    """``[source.native.<id>]`` — declarative in-process tool set."""

    source_type: Literal["native"]
    source_id: str = Field(min_length=1)
    declarations: str = Field(min_length=1)
    #: Resolved absolute path. RunReport-only; never enters the snapshot.
    declarations_path: str | None = None
    declarations_data: NativeDeclarations | None = None


class ProviderSourceConfig(FrozenDomainModel):
    """``[source.provider.<id>]`` — reserved; the scan yields NOT_IMPLEMENTED."""

    source_type: Literal["provider"]
    source_id: str = Field(min_length=1)


SourceConfig = Annotated[
    Union[
        McpSourceConfig,
        CliSourceConfig,
        NativeSourceConfig,
        ProviderSourceConfig,
    ],
    Field(discriminator="source_type"),
]

_SOURCE_MODELS: dict[str, type[FrozenDomainModel]] = {
    "mcp": McpSourceConfig,
    "cli": CliSourceConfig,
    "native": NativeSourceConfig,
    "provider": ProviderSourceConfig,
}


class ToolBridgeConfig(FrozenDomainModel):
    """The complete validated configuration for one scan."""

    scan: ScanSettings = Field(default_factory=ScanSettings)
    privacy: PrivacySettings = Field(default_factory=PrivacySettings)
    sources: tuple[SourceConfig, ...] = ()
    #: Absolute config path. Local-only (RunReport); never enters the snapshot.
    config_path: str | None = None

    @model_validator(mode="after")
    def _validate_source_set(self) -> ToolBridgeConfig:
        if len(self.sources) > MAX_SOURCES_PER_SCAN:
            raise ValueError(
                f"configured sources exceed the frozen per-scan maximum of "
                f"{MAX_SOURCES_PER_SCAN}"
            )
        seen: dict[str, str] = {}
        for source in self.sources:
            previous = seen.get(source.source_id)
            if previous is not None:
                raise ValueError(
                    f"duplicate source_id {source.source_id!r} "
                    f"({previous} and {source.source_type})"
                )
            seen[source.source_id] = source.source_type
        return self

    def ordered_sources(self) -> tuple[SourceConfig, ...]:
        """Sources sorted by ``(source_type, source_id)`` (D07)."""

        return tuple(sorted(self.sources, key=lambda item: (item.source_type, item.source_id)))


def _load_native_declarations(raw_path: str, config_dir: Path) -> tuple[str, NativeDeclarations]:
    candidate = Path(raw_path)
    resolved = candidate if candidate.is_absolute() else (config_dir / candidate)
    try:
        resolved = resolved.resolve()
    except OSError:
        pass

    try:
        text = resolved.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise _config_error(
            f"native declarations file not found: {raw_path!r}"
        ) from exc
    except PermissionError as exc:
        raise DomainError(
            ErrorCode.PERMISSION_DENIED,
            f"native declarations file is not readable: {raw_path!r}",
        ) from exc
    except OSError as exc:
        raise _config_error(
            f"native declarations file could not be read: {raw_path!r} "
            f"({exc.__class__.__name__})"
        ) from exc

    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise _config_error(
            f"native declarations file is not valid JSON: {raw_path!r}"
        ) from exc

    if not isinstance(payload, Mapping):
        raise _config_error(
            f"native declarations file must contain a JSON object: {raw_path!r}"
        )

    try:
        declarations = NativeDeclarations.model_validate(dict(payload))
    except ValidationError as exc:
        raise _config_error(
            f"native declarations file is invalid: {raw_path!r}: {exc.error_count()} problem(s)"
        ) from exc

    return str(resolved), declarations


def _build_source(
    source_type: str,
    source_id: str,
    section: Mapping[str, Any],
    config_dir: Path,
) -> SourceConfig:
    if not isinstance(section, Mapping):
        raise _config_error(
            f"[source.{source_type}.{source_id}] must be a table of settings"
        )

    model = _SOURCE_MODELS[source_type]
    payload = dict(section)

    if "source_id" in payload:
        raise _config_error(
            f"[source.{source_type}.{source_id}] must not redeclare source_id; "
            "the TOML key is the source identity"
        )
    payload["source_id"] = source_id
    payload["source_type"] = source_type

    if source_type == "cli":
        raw_tools = payload.get("tools", {})
        if raw_tools is None:
            raw_tools = {}
        if not isinstance(raw_tools, Mapping):
            raise _config_error(
                f"[source.cli.{source_id}.tools] must be a table of tool sections"
            )
        tools: list[CliToolConfig] = []
        for tool_name in sorted(raw_tools):
            tool_section = raw_tools[tool_name]
            if not isinstance(tool_section, Mapping):
                raise _config_error(
                    f"[source.cli.{source_id}.tools.{tool_name}] must be a table"
                )
            tool_payload = dict(tool_section)
            if "name" in tool_payload:
                raise _config_error(
                    f"[source.cli.{source_id}.tools.{tool_name}] must not redeclare "
                    "name; the TOML key is the canonical tool name"
                )
            tool_payload["name"] = tool_name
            try:
                tools.append(CliToolConfig.model_validate(tool_payload))
            except ValidationError as exc:
                raise _config_error(
                    f"[source.cli.{source_id}.tools.{tool_name}] is invalid: "
                    f"{exc.errors()[0]['msg']}"
                ) from exc
        payload["tools"] = tuple(tools)

    if source_type == "native":
        declarations_raw = payload.get("declarations")
        if not isinstance(declarations_raw, str) or declarations_raw == "":
            raise _config_error(
                f"[source.native.{source_id}] requires a non-empty declarations path"
            )
        resolved_path, declarations = _load_native_declarations(
            declarations_raw, config_dir
        )
        payload["declarations_path"] = resolved_path
        payload["declarations_data"] = declarations

    try:
        return model.model_validate(payload)  # type: ignore[return-value]
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        raise _config_error(
            f"[source.{source_type}.{source_id}] is invalid at {location}: {first['msg']}"
        ) from exc


def parse_config(
    data: Mapping[str, Any],
    *,
    config_dir: Path | str = ".",
    config_path: str | None = None,
) -> ToolBridgeConfig:
    """Validate an already-parsed TOML mapping into a ``ToolBridgeConfig``."""

    if not isinstance(data, Mapping):
        raise _config_error("the configuration root must be a TOML table")

    unknown_top = sorted(set(data) - {"scan", "privacy", "source"})
    if unknown_top:
        raise _config_error(f"unknown top-level configuration key(s): {unknown_top}")

    directory = Path(config_dir)

    try:
        scan = ScanSettings.model_validate(data.get("scan") or {})
        privacy = PrivacySettings.model_validate(data.get("privacy") or {})
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ()))
        raise _config_error(f"configuration is invalid at {location}: {first['msg']}") from exc

    raw_sources = data.get("source") or {}
    if not isinstance(raw_sources, Mapping):
        raise _config_error("[source] must be a table")

    unknown_types = sorted(set(raw_sources) - set(SOURCE_TYPES))
    if unknown_types:
        raise _config_error(
            f"unknown source type(s) {unknown_types}; the frozen taxonomy is "
            f"{list(SOURCE_TYPES)}"
        )

    sources: list[SourceConfig] = []
    for source_type in sorted(raw_sources):
        group = raw_sources[source_type]
        if not isinstance(group, Mapping):
            raise _config_error(f"[source.{source_type}] must be a table")
        for source_id in sorted(group):
            sources.append(
                _build_source(source_type, source_id, group[source_id], directory)
            )

    sources.sort(key=lambda item: (item.source_type, item.source_id))

    try:
        return ToolBridgeConfig(
            scan=scan,
            privacy=privacy,
            sources=tuple(sources),
            config_path=config_path,
        )
    except ValidationError as exc:
        raise _config_error(f"configuration is invalid: {exc.errors()[0]['msg']}") from exc


def load_config(path: Path | str) -> ToolBridgeConfig:
    """Read, parse, and validate one TOML configuration file."""

    target = Path(path)
    try:
        raw = target.read_bytes()
    except FileNotFoundError as exc:
        raise _config_error(f"configuration file not found: {target}") from exc
    except PermissionError as exc:
        raise DomainError(
            ErrorCode.PERMISSION_DENIED,
            f"configuration file is not readable: {target}",
        ) from exc
    except OSError as exc:
        raise _config_error(
            f"configuration file could not be read: {target} "
            f"({exc.__class__.__name__})"
        ) from exc

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _config_error("configuration file is not valid UTF-8") from exc

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise _config_error(f"configuration file is not valid TOML: {exc}") from exc

    try:
        resolved = str(target.resolve())
    except OSError:
        resolved = str(target)

    return parse_config(data, config_dir=target.parent, config_path=resolved)


__all__ = [
    "BUILTIN_PROBE_IDS",
    "BUILTIN_VERSION_PROBE_IDS",
    "DEFAULT_MAX_PROBES_IN_FLIGHT",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "DEFAULT_RUNREPORT_RAW_BYTES",
    "MAX_PROBES_IN_FLIGHT_LIMIT",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "MAX_SOURCES_PER_SCAN",
    "MCP_HANDSHAKE_PROBE_ID",
    "SOURCE_TYPES",
    "CliSourceConfig",
    "CliToolConfig",
    "McpSourceConfig",
    "NativeDeclarations",
    "NativeSourceConfig",
    "NativeToolDeclaration",
    "PrivacySettings",
    "ProviderSourceConfig",
    "ScanSettings",
    "SourceConfig",
    "ToolBridgeConfig",
    "load_config",
    "parse_config",
]
