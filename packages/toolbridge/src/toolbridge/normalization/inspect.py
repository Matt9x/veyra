"""Input classification and recursive supported-keyword inspection (TB-M2-001).

Frozen rules honoured here:

* Input categories are ALWAYS explicit. Freeform prose is never sniffed for a
  JSON schema — the caller states what the payload is.
* Unsupported-keyword evidence uses deterministic RFC-6901 JSON pointers
  (``~`` -> ``~0``, ``/`` -> ``~1``), unique and lexicographically sorted.
* ``enum`` / ``const`` / ``default`` are DATA. Their contents are preserved
  verbatim and never inspected as nested schema keywords.
* Nothing is invented: no synthesized ``type``, no approximated keyword, no
  keyword silently mapped onto a supported one.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from enum import Enum
from typing import Any

from pydantic import field_validator

from toolbridge.domain.errors import DomainError, ErrorCode
from toolbridge.domain.models import FrozenDomainModel, freeze_json

#: The exact frozen supported subset (DOMAIN_MODEL §4 / mission §3).
SUPPORTED_KEYWORDS = frozenset(
    {
        "type",
        "properties",
        "required",
        "items",
        "enum",
        "const",
        "default",
        "additionalProperties",
        "title",
        "description",
    }
)

#: The only scalar ``type`` values accepted by v0.1 normalization.
SUPPORTED_TYPES = frozenset(
    {"string", "number", "integer", "boolean", "object", "array", "null"}
)


class InputCategory(str, Enum):
    """Explicit input categories — the caller decides, this module never guesses."""

    FREEFORM_TEXT = "FREEFORM_TEXT"
    DECLARED_JSON_TEXT = "DECLARED_JSON_TEXT"
    MAPPING = "MAPPING"


class DeclaredJsonError(DomainError):
    """Declared JSON text that could not yield a schema object.

    ``parseable`` records whether the payload was syntactically valid JSON.
    It selects the honest raw-evidence format downstream: a parseable payload
    may be canonicalized as JSON, an unparseable one may not.
    """

    def __init__(self, code: ErrorCode, detail: str, *, parseable: bool):
        self.parseable = parseable
        super().__init__(code, detail)


def classify_input(value: object, *, json_declared: bool = False) -> InputCategory:
    """Classify an input by type only, never by inspecting its content.

    ``json_declared`` is the caller's explicit statement that a text payload is
    declared JSON. Without it, text is freeform and is never sniffed.
    """

    if isinstance(value, Mapping):
        return InputCategory.MAPPING
    if isinstance(value, (str, bytes)):
        return (
            InputCategory.DECLARED_JSON_TEXT
            if json_declared
            else InputCategory.FREEFORM_TEXT
        )
    raise TypeError(f"unsupported input value type: {type(value).__name__}")


def json_pointer_escape(token: str) -> str:
    """Escape one RFC-6901 reference token (``~`` -> ``~0``, ``/`` -> ``~1``)."""

    if not isinstance(token, str):
        raise TypeError("JSON pointer tokens must be strings")
    return token.replace("~", "~0").replace("/", "~1")


def join_pointer(base: str, *tokens: str) -> str:
    """Append reference tokens to a JSON pointer, escaping each token."""

    parts: list[str] = [base]
    for token in tokens:
        parts.append("/")
        parts.append(json_pointer_escape(token))
    return "".join(parts)


def parse_declared_json(raw: bytes | str) -> Mapping:
    """Parse explicitly declared JSON text, failing closed on any problem."""

    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DeclaredJsonError(
                ErrorCode.PARSE_FAILED,
                "declared JSON is not valid UTF-8",
                parseable=False,
            ) from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise TypeError("declared JSON text must be bytes or str")

    try:
        value = json.loads(text)
    except ValueError as exc:
        raise DeclaredJsonError(
            ErrorCode.PARSE_FAILED,
            "declared JSON text is not parseable",
            parseable=False,
        ) from exc

    if not isinstance(value, Mapping):
        raise DeclaredJsonError(
            ErrorCode.SCHEMA_INVALID,
            "declared JSON top level must be an object",
            parseable=True,
        )
    return value


class InspectionOutcome(FrozenDomainModel):
    """Outcome of one recursive supported-keyword inspection."""

    structurally_valid: bool
    unsupported_keywords: tuple[str, ...] = ()
    normalized: Any = None

    @field_validator("normalized", mode="before")
    @classmethod
    def _freeze_normalized(cls, value: Any) -> Any:
        return None if value is None else freeze_json(value)

    @field_validator("unsupported_keywords", mode="before")
    @classmethod
    def _canonical_keywords(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("unsupported_keywords must be a collection")
        return tuple(sorted(set(value)))


class _StructuralInvalid(Exception):
    """Internal signal: the declared schema violates the frozen structure."""

    def __init__(self, pointer: str, detail: str):
        self.pointer = pointer
        self.detail = detail
        super().__init__(f"{pointer or '/'}: {detail}")


def _sorted_string_keys(node: Mapping, pointer: str) -> list[str]:
    keys = list(node.keys())
    for key in keys:
        if not isinstance(key, str):
            raise _StructuralInvalid(pointer, "object keys must be strings")
    return sorted(keys)


def _project(
    node: Mapping,
    pointer: str,
    unsupported: set[str],
) -> dict[str, Any]:
    """Project one schema node onto the supported subset."""

    projected: dict[str, Any] = {}
    for key in _sorted_string_keys(node, pointer):
        child_pointer = join_pointer(pointer, key)
        if key not in SUPPORTED_KEYWORDS:
            unsupported.add(child_pointer)
            continue
        kept, value = _project_keyword(key, node[key], child_pointer, unsupported)
        if kept:
            projected[key] = value
    return projected


def _project_keyword(
    key: str,
    value: Any,
    pointer: str,
    unsupported: set[str],
) -> tuple[bool, Any]:
    """Project one supported keyword. Returns ``(kept, projected_value)``."""

    if key == "type":
        if isinstance(value, str):
            if value not in SUPPORTED_TYPES:
                raise _StructuralInvalid(pointer, f"unsupported type value {value!r}")
            return True, value
        if isinstance(value, (list, tuple)):
            # Union/list form: honestly LOSSY. Never infer nullable, never
            # select one member, never broaden v0.1 union semantics.
            unsupported.add(pointer)
            return False, None
        raise _StructuralInvalid(pointer, "type must be a string or a union list")

    if key == "properties":
        if not isinstance(value, Mapping):
            raise _StructuralInvalid(pointer, "properties must be an object")
        projected: dict[str, Any] = {}
        for name in _sorted_string_keys(value, pointer):
            child = value[name]
            child_pointer = join_pointer(pointer, name)
            if not isinstance(child, Mapping):
                raise _StructuralInvalid(
                    child_pointer, "property schema must be an object"
                )
            projected[name] = _project(child, child_pointer, unsupported)
        return True, projected

    if key == "required":
        if not isinstance(value, (list, tuple)):
            raise _StructuralInvalid(pointer, "required must be a list of strings")
        for item in value:
            if not isinstance(item, str):
                raise _StructuralInvalid(
                    pointer, "required must contain only strings"
                )
        # Canonical form: sorted, duplicate-free, immutable.
        return True, tuple(sorted(set(value)))

    if key == "items":
        if isinstance(value, Mapping):
            return True, _project(value, pointer, unsupported)
        if isinstance(value, (list, tuple)):
            # Tuple-validation form is out of scope for v0.1.
            unsupported.add(pointer)
            return False, None
        raise _StructuralInvalid(pointer, "items must be a schema object or a list")

    if key == "additionalProperties":
        if isinstance(value, bool):
            return True, value
        if isinstance(value, Mapping):
            # Schema-form additionalProperties is not supported in v0.1.
            unsupported.add(pointer)
            return False, None
        raise _StructuralInvalid(
            pointer, "additionalProperties must be a boolean or an object"
        )

    # enum / const / default / title / description are DATA: preserved exactly,
    # never inspected for nested schema keywords, never sorted or coerced.
    return True, value


def inspect_schema(root: Mapping) -> InspectionOutcome:
    """Inspect one already-parsed schema candidate against the frozen subset."""

    if not isinstance(root, Mapping):
        raise TypeError("inspect_schema requires an already-parsed mapping")

    unsupported: set[str] = set()
    try:
        projected = _project(root, "", unsupported)
    except _StructuralInvalid:
        return InspectionOutcome(
            structurally_valid=False,
            unsupported_keywords=(),
            normalized=None,
        )

    try:
        frozen = freeze_json(projected)
    except TypeError:
        # Preserved DATA was not JSON-shaped; that is a malformed declared schema.
        return InspectionOutcome(
            structurally_valid=False,
            unsupported_keywords=(),
            normalized=None,
        )

    return InspectionOutcome(
        structurally_valid=True,
        unsupported_keywords=tuple(sorted(unsupported)),
        normalized=frozen,
    )


__all__ = [
    "SUPPORTED_KEYWORDS",
    "SUPPORTED_TYPES",
    "DeclaredJsonError",
    "InputCategory",
    "InspectionOutcome",
    "classify_input",
    "inspect_schema",
    "join_pointer",
    "json_pointer_escape",
    "parse_declared_json",
]
