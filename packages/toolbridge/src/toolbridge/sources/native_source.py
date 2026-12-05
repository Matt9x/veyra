"""Declarative native source adapter (TB-M5-003).

A *native* source is a tool set registered by the host application in-process
(ARCHITECTURE §3 terminology freeze): it is never an OS executable. In v0.1 it
is consumed from an operator-supplied declarative declarations file. There is no
plugin loading, no import-time magic, and no capability inference.

Like the CLI adapter, this module emits already-sanitized frozen
``ToolDescriptor`` evidence and nothing else.
"""

from __future__ import annotations

import json
from typing import Any

from toolbridge.config import NativeSourceConfig, NativeToolDeclaration
from toolbridge.domain.models import (
    DESCRIPTION_MAX_CHARS,
    Availability,
    BindingOrigin,
    CapabilityBinding,
    Provenance,
    SchemaBlock,
    SourceType,
    ToolDescriptor,
    ToolSource,
    thaw_json,
)
from toolbridge.domain.toolid import build_tool_id
from toolbridge.normalization import InputCategory, normalize_schema
from toolbridge.version import NORMALIZATION_VERSION

from .cli_source import BINDING_EVIDENCE_PREFIX, CliSourceBuild, Sanitizer

#: A native tool set carries no probe reference in v0.1.
NATIVE_PROBE_ID: None = None


def _declared_json_text(value: Any) -> str:
    """Render a declared schema object as JSON text so it can be sanitized."""

    return json.dumps(thaw_json(value), ensure_ascii=False)


def _schema_block(value: Any, sanitize: Sanitizer) -> SchemaBlock | None:
    if value is None:
        return None
    return normalize_schema(
        sanitize(_declared_json_text(value)), InputCategory.DECLARED_JSON_TEXT
    ).schema_block


def _bounded_description(
    tool: NativeToolDeclaration, sanitize: Sanitizer, notes: list[str]
) -> str | None:
    if tool.description is None:
        return None
    text = sanitize(tool.description)
    if len(text) > DESCRIPTION_MAX_CHARS:
        notes.append(
            f"source.native.tools.{tool.name}: description truncated at "
            f"{DESCRIPTION_MAX_CHARS} chars (D18)"
        )
        text = text[:DESCRIPTION_MAX_CHARS]
    return text


def build_native_source_descriptors(
    source: NativeSourceConfig,
    *,
    availability: Availability | None = None,
    sanitize: Sanitizer,
) -> CliSourceBuild:
    """Map one declarative native declarations file into descriptors."""

    notes: list[str] = []
    descriptors: list[ToolDescriptor] = []

    declarations = source.declarations_data
    tools = declarations.tools if declarations is not None else ()

    for tool in tools:
        canonical_name = sanitize(tool.name)
        input_block = _schema_block(tool.input_schema, sanitize)
        output_block = _schema_block(tool.output_schema, sanitize)
        raw = input_block or output_block

        pointer = sanitize(
            f"{BINDING_EVIDENCE_PREFIX}.source.native.{source.source_id}.tools.{tool.name}"
        )
        bindings = tuple(
            CapabilityBinding(
                capability=capability,
                binding_origin=BindingOrigin.OPERATOR_MAP,
                evidence=f"{pointer}.capabilities",
            )
            for capability in tool.capabilities
        )

        kwargs: dict[str, object] = {
            "tool_id": build_tool_id(SourceType.NATIVE, source.source_id, canonical_name),
            "canonical_name": canonical_name,
            "source": ToolSource(source_type=SourceType.NATIVE, source_id=source.source_id),
            "display_name": sanitize(tool.display_name) if tool.display_name else None,
            "description": _bounded_description(tool, sanitize, notes),
            "input_schema": input_block,
            "output_schema": output_block,
            "capabilities": bindings,
            "provenance": Provenance(
                source_type=SourceType.NATIVE,
                source_id=source.source_id,
                normalization_version=NORMALIZATION_VERSION,
                raw_digest=raw.raw_digest if raw is not None else None,
                raw_size=raw.raw_size if raw is not None else None,
                raw_truncated=raw.raw_truncated if raw is not None else False,
                raw_format=raw.raw_format if raw is not None else None,
                # R11: a version is never guessed.
                source_version=None,
            ),
        }
        if availability is not None:
            kwargs["availability"] = availability
        if tool.effect_class_hint is not None:
            kwargs["effect_class_hint"] = tool.effect_class_hint

        descriptors.append(ToolDescriptor(**kwargs))  # type: ignore[arg-type]

    descriptors.sort(key=lambda descriptor: descriptor.tool_id)
    return CliSourceBuild(descriptors=tuple(descriptors), notes=tuple(notes))


__all__ = [
    "NATIVE_PROBE_ID",
    "build_native_source_descriptors",
]
