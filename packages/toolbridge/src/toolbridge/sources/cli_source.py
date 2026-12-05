"""Declarative CLI source adapter (TB-M5-003).

D15: a CLI source is **explicit declarative configuration** plus an allowlisted
metadata probe. This module never parses ``--help``, never scrapes executable
output, never infers a capability from a name, and never invokes a user task.
It maps operator-declared tool configuration into frozen ``ToolDescriptor``
evidence and nothing else.

Everything it emits is already sanitized: the composition root supplies the
redaction function, so there is exactly one secret scanner in the codebase.
"""

from __future__ import annotations

from collections.abc import Callable

from pydantic import Field

from toolbridge.config import CliSourceConfig, CliToolConfig
from toolbridge.domain.models import (
    DESCRIPTION_MAX_CHARS,
    Availability,
    BindingOrigin,
    CapabilityBinding,
    FrozenDomainModel,
    Provenance,
    SchemaBlock,
    SourceType,
    ToolDescriptor,
    ToolSource,
)
from toolbridge.domain.toolid import build_tool_id
from toolbridge.normalization import InputCategory, normalize_schema
from toolbridge.version import NORMALIZATION_VERSION

#: Declared-JSON selector prefix (API_SPEC §3). Its presence is the caller
#: stating the category explicitly; this adapter never guesses.
DECLARED_JSON_PREFIX = "json:"

#: A short, path-free provenance pointer placed on operator capability bindings.
BINDING_EVIDENCE_PREFIX = "config"

#: The composition root's redaction function: sanitized text in, sanitized text out.
Sanitizer = Callable[[str], str]


class CliSourceBuild(FrozenDomainModel):
    """Adapters return descriptors plus explicit, non-silent notes."""

    descriptors: tuple[ToolDescriptor, ...] = ()
    notes: tuple[str, ...] = ()


def declared_schema_category(text: str) -> tuple[str, InputCategory]:
    """Split an ``input_schema_text`` value into (payload, explicit category).

    ``json:<text>`` states "this is declared JSON". Anything else is freeform
    evidence, which M2 records as ``UNSUPPORTED`` — never sniffed as a schema.
    """

    if text.startswith(DECLARED_JSON_PREFIX):
        return text[len(DECLARED_JSON_PREFIX) :], InputCategory.DECLARED_JSON_TEXT
    return text, InputCategory.FREEFORM_TEXT


def _schema_block(text: str | None, sanitize: Sanitizer) -> SchemaBlock | None:
    if text is None:
        return None
    payload, category = declared_schema_category(text)
    return normalize_schema(sanitize(payload), category).schema_block


def _bounded_description(
    tool: CliToolConfig, sanitize: Sanitizer, notes: list[str]
) -> str | None:
    if tool.description is None:
        return None
    text = sanitize(tool.description)
    if len(text) > DESCRIPTION_MAX_CHARS:
        notes.append(
            f"source.cli.tools.{tool.name}: description truncated at "
            f"{DESCRIPTION_MAX_CHARS} chars (D18)"
        )
        text = text[:DESCRIPTION_MAX_CHARS]
    return text


def _bindings(tool: CliToolConfig, source: CliSourceConfig, sanitize: Sanitizer):
    pointer = sanitize(f"{BINDING_EVIDENCE_PREFIX}.source.cli.{source.source_id}.tools.{tool.name}")
    return tuple(
        CapabilityBinding(
            capability=capability,
            binding_origin=BindingOrigin.OPERATOR_MAP,
            evidence=f"{pointer}.capabilities",
        )
        for capability in tool.capabilities
    )


def build_cli_source_descriptors(
    source: CliSourceConfig,
    *,
    availability: Availability | None = None,
    sanitize: Sanitizer,
) -> CliSourceBuild:
    """Map one declarative CLI source into ``ToolDescriptor`` evidence."""

    notes: list[str] = []
    descriptors: list[ToolDescriptor] = []

    for tool in source.tools:
        canonical_name = sanitize(tool.name)
        input_block = _schema_block(tool.input_schema_text, sanitize)
        output_block = _schema_block(tool.output_schema_text, sanitize)
        raw = input_block or output_block

        kwargs: dict[str, object] = {
            "canonical_name": canonical_name,
            "source": ToolSource(
                source_type=SourceType.CLI,
                source_id=source.source_id,
                declared_command_basename=sanitize(source.command_basename),
            ),
            "display_name": sanitize(tool.display_name) if tool.display_name else None,
            "description": _bounded_description(tool, sanitize, notes),
            "input_schema": input_block,
            "output_schema": output_block,
            "capabilities": _bindings(tool, source, sanitize),
            "provenance": Provenance(
                source_type=SourceType.CLI,
                source_id=source.source_id,
                normalization_version=NORMALIZATION_VERSION,
                raw_digest=raw.raw_digest if raw is not None else None,
                raw_size=raw.raw_size if raw is not None else None,
                raw_truncated=raw.raw_truncated if raw is not None else False,
                raw_format=raw.raw_format if raw is not None else None,
                # R11: a version is never guessed from probe output.
                source_version=None,
            ),
        }
        if availability is not None:
            kwargs["availability"] = availability
        if tool.effect_class_hint is not None:
            kwargs["effect_class_hint"] = tool.effect_class_hint

        kwargs["tool_id"] = build_tool_id(
            SourceType.CLI, source.source_id, canonical_name
        )
        descriptors.append(ToolDescriptor(**kwargs))  # type: ignore[arg-type]

    descriptors.sort(key=lambda descriptor: descriptor.tool_id)
    return CliSourceBuild(descriptors=tuple(descriptors), notes=tuple(notes))


__all__ = [
    "BINDING_EVIDENCE_PREFIX",
    "DECLARED_JSON_PREFIX",
    "CliSourceBuild",
    "Sanitizer",
    "build_cli_source_descriptors",
    "declared_schema_category",
]
