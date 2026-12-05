"""UPG3 — one manifest, and the single validation path every tool call already passes through.

Plan §5.1 and §9 UPG3:

    "ToolDescriptor 至少包含：稳定 tool_id、schema/version、argument schema、result schema、
     effect class、capabilities、timeout、输出预算、concurrent_safe、资源声明、来源/摘要和可见性。
     授权、恢复分类、模型 schema、SDK 和 UI 都从该来源派生并校验一致。"
    "一份 manifest 生成模型 schema、Dispatcher 校验、Core 安全分类和 SDK；未知工具或参数返回可修复的
     结构化错误。"

**Why a manifest and not four hand-maintained lists.** The defect §5.1 names is drift: the tool
inventory, the model-facing schema, the permission classification and the SDK surface were four
spellings of the same fact. When one drifted, the others did not notice -- and the UPG0 work found
exactly that shape of bug at a call site. So this module holds ONE declaration per tool, and every
consumer derives from it.

**The descriptor is trusted data, not model output.** §5.1: the manifest's security fields are
written by the trusted install/registration path and have their digest checked. Nothing here reads
a tool's self-description, and an MCP server or plugin cannot supply its own effect class.

**Cross-field rules are enforced, not documented.** `concurrent_safe` on a tool that can write is
refused at construction: §9 UPG3 requires that only explicitly concurrent-safe, non-conflicting
actions run in parallel, and a write is a conflict by definition. Making it unrepresentable is
stronger than checking it at each dispatch site.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


class ToolEffectClass(str, Enum):
    """The effect classes, mirrored from Core's vocabulary (not imported, not forked)."""

    PURE_READ = "PURE_READ"
    RECONCILABLE_WRITE = "RECONCILABLE_WRITE"
    IDEMPOTENT_COMMAND = "IDEMPOTENT_COMMAND"
    NON_IDEMPOTENT_COMMAND = "NON_IDEMPOTENT_COMMAND"
    UNKNOWN = "UNKNOWN"


class Visibility(str, Enum):
    """Whether a tool is offered to the model. §6.3: discovery is not enablement."""

    VISIBLE = "VISIBLE"
    HIDDEN = "HIDDEN"
    DISABLED = "DISABLED"


class ToolArgumentError(str, Enum):
    """Repairable, structured refusal reasons (§9 UPG3: "返回可修复的结构化错误")."""

    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    MISSING_REQUIRED = "MISSING_REQUIRED"
    UNEXPECTED_ARGUMENT = "UNEXPECTED_ARGUMENT"
    WRONG_TYPE = "WRONG_TYPE"
    NOT_ENABLED = "NOT_ENABLED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    NOT_CONCURRENT_SAFE = "NOT_CONCURRENT_SAFE"
    RESOURCE_CONFLICT = "RESOURCE_CONFLICT"


class ManifestRefused(ValueError):
    """The manifest itself is internally inconsistent. Raised at construction, not at dispatch."""


def reviewed_catalog_arguments(value, schema, depth=0):
    """Check values against a finite, prevalidated catalog schema."""
    if depth > 12:
        return False
    expected = schema.get("type")
    types = {
        "object": (dict,), "array": (list,), "string": (str,), "number": (int, float),
        "integer": (int,), "boolean": (bool,), "null": (type(None),),
    }
    if expected is not None and type(value) not in types[expected]:
        return False
    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
        return False
    if "enum" in schema and not any(type(value) is type(item) and value == item for item in schema["enum"]):
        return False
    if type(value) is dict:
        properties = schema.get("properties", {})
        if set(schema.get("required", ())) - value.keys():
            return False
        if schema.get("additionalProperties") is False and value.keys() - properties.keys():
            return False
        return all(reviewed_catalog_arguments(item, properties.get(name, {}), depth + 1)
                   for name, item in value.items())
    if type(value) is list:
        return (schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", 1024)
                and all(reviewed_catalog_arguments(item, schema.get("items", {}), depth + 1) for item in value))
    if type(value) is str:
        return schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 65536)
    if type(value) in (int, float):
        return ((type(value) is int or math.isfinite(value))
                and schema.get("minimum", -math.inf) <= value <= schema.get("maximum", math.inf))
    return value is None or type(value) is bool


@dataclass(frozen=True)
class ArgumentSpec:
    """One declared argument. Types are checked, and the type names are the neutral vocabulary."""

    name: str
    type: str  # "string" | "integer" | "boolean" | "object" | "array"
    required: bool = False
    description: str = ""

    _TYPES = ("string", "integer", "boolean", "object", "array")

    def accepts(self, value: Any) -> bool:
        if self.type == "string":
            return isinstance(value, str)
        if self.type == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if self.type == "boolean":
            return isinstance(value, bool)
        if self.type == "object":
            return isinstance(value, Mapping)
        if self.type == "array":
            return isinstance(value, (list, tuple))
        return False


@dataclass(frozen=True)
class ToolDescriptor:
    """The single trusted declaration for one tool. Every consumer derives from this.

    §5.1's field list is the contract; `digest` is computed from the security fields so a
    registration can pin the version it approved.
    """

    tool_id: str
    schema_version: int
    effect_class: ToolEffectClass
    arguments: tuple[ArgumentSpec, ...] = ()
    capabilities: tuple[str, ...] = ()
    timeout_s: int = 30
    max_output_bytes: int = 65_536
    concurrent_safe: bool = False
    #: Resources this tool touches. Two concurrent calls sharing a resource conflict.
    resources: tuple[str, ...] = ()
    visibility: Visibility = Visibility.VISIBLE
    #: Where the declaration came from, recorded so a security field has a provenance.
    source: str = "builtin"
    #: False when the deployment has not configured the capability this tool needs.
    configured: bool = True
    unavailable_reason: str = ""

    def __post_init__(self) -> None:
        # §9 UPG3: only explicitly concurrent-safe, NON-CONFLICTING actions run in parallel. An
        # effectful tool is a conflict with itself, so the combination is refused here rather
        # than checked at every dispatch site.
        if self.concurrent_safe and self.effect_class is not ToolEffectClass.PURE_READ:
            raise ManifestRefused(
                f"{self.tool_id}: concurrent_safe is declared on a {self.effect_class.value} tool; "
                "only a pure read may run in parallel with anything, because every other class "
                "changes state that a concurrent sibling could observe"
            )
        if self.concurrent_safe and not self.resources:
            raise ManifestRefused(
                f"{self.tool_id}: a concurrent_safe tool must declare its resources, or two "
                "siblings cannot be shown to be conflict-free"
            )
        if self.timeout_s <= 0:
            raise ManifestRefused(f"{self.tool_id}: timeout_s must be positive")
        if self.max_output_bytes <= 0:
            raise ManifestRefused(f"{self.tool_id}: max_output_bytes must be positive")
        names = [spec.name for spec in self.arguments]
        if len(names) != len(set(names)):
            raise ManifestRefused(f"{self.tool_id}: duplicate argument name in {names}")
        for spec in self.arguments:
            if spec.type not in ArgumentSpec._TYPES:
                raise ManifestRefused(f"{self.tool_id}: argument {spec.name!r} has unknown type {spec.type!r}")

    @property
    def callable_now(self) -> bool:
        """Whether a dispatch may reach this tool at all.

        §9 UPG3 exit condition: a disabled or unconfigured tool must be genuinely unreachable --
        not reachable and then refused, which is how a "disabled" tool keeps working.
        """
        return self.visibility is Visibility.VISIBLE and self.configured

    def digest(self) -> str:
        """The digest a trusted registration pins, over the SECURITY-relevant fields only.

        Deliberately not a digest of everything: a description tweak must not invalidate an
        approval, while a change to the effect class or the capabilities must.
        """
        payload = {
            "tool_id": self.tool_id,
            "schema_version": self.schema_version,
            "effect_class": self.effect_class.value,
            "arguments": sorted((spec.name, spec.type, spec.required) for spec in self.arguments),
            "capabilities": sorted(self.capabilities),
            "concurrent_safe": self.concurrent_safe,
            "resources": sorted(self.resources),
            "visibility": self.visibility.value,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ValidationResult:
    """A structured, repairable verdict. §9 UPG3 asks for errors a caller can act on."""

    ok: bool
    error: ToolArgumentError | None = None
    detail: str = ""
    #: The argument at fault, when the fault is argument-shaped.
    argument: str = ""

    @classmethod
    def accepted(cls) -> "ValidationResult":
        return cls(ok=True)

    @classmethod
    def refused(cls, error: ToolArgumentError, detail: str, *, argument: str = "") -> "ValidationResult":
        return cls(ok=False, error=error, detail=detail, argument=argument)


class ToolManifest:
    """The one registry. Model schema, dispatch validation, safety classification and the SDK
    surface are all derived from the descriptors held here, so they cannot drift apart.
    """

    def __init__(self, descriptors: Iterable[ToolDescriptor] = ()) -> None:
        self._tools: dict[str, ToolDescriptor] = {}
        for descriptor in descriptors:
            self.register(descriptor)

    def register(self, descriptor: ToolDescriptor) -> None:
        existing = self._tools.get(descriptor.tool_id)
        if existing is not None and existing.digest() != descriptor.digest():
            # A silent replacement would let a registration change a tool's effect class.
            raise ManifestRefused(
                f"{descriptor.tool_id}: already registered with a different security digest; "
                "re-registration must go through the trusted path that pins the new digest"
            )
        self._tools[descriptor.tool_id] = descriptor

    def get(self, tool_id: str) -> ToolDescriptor | None:
        return self._tools.get(tool_id)

    def tool_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    # -- derived surfaces -----------------------------------------------------------------

    def model_schema(self) -> list[dict[str, Any]]:
        """The model-facing schema, derived from the same descriptors the dispatcher validates."""
        schema = []
        for tool_id in self.tool_ids():
            descriptor = self._tools[tool_id]
            if descriptor.visibility is not Visibility.VISIBLE:
                # §6.3: discovery is not enablement. A hidden tool is not offered to the model,
                # so "the model never calls it" is a structural fact rather than a promise.
                continue
            schema.append(
                {
                    "name": descriptor.tool_id,
                    "description": f"{descriptor.effect_class.value} tool",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            spec.name: {"type": spec.type, "description": spec.description}
                            for spec in descriptor.arguments
                        },
                        "required": [spec.name for spec in descriptor.arguments if spec.required],
                    },
                }
            )
        return schema

    def sdk_surface(self) -> dict[str, tuple[str, ...]]:
        """The SDK surface, derived from the manifest and deferring to its visibility."""
        return {
            tool_id: tuple(spec.name for spec in self._tools[tool_id].arguments)
            for tool_id in self.tool_ids()
            if self._tools[tool_id].callable_now
        }

    def effect_class_of(self, tool_id: str) -> ToolEffectClass:
        descriptor = self._tools.get(tool_id)
        # An unknown tool is UNKNOWN, never a read: this is the UPG0 finding, restated at the
        # manifest boundary so there is no second place to get it wrong.
        return descriptor.effect_class if descriptor is not None else ToolEffectClass.UNKNOWN

    # -- dispatch validation ---------------------------------------------------------------

    def validate(self, tool_id: str, arguments: Mapping[str, Any] | None) -> ValidationResult:
        """The single validation path. Every refusal is structured and repairable."""
        descriptor = self._tools.get(tool_id)
        if descriptor is None:
            return ValidationResult.refused(
                ToolArgumentError.UNKNOWN_TOOL,
                f"no tool named {tool_id!r}; known tools: {', '.join(self.tool_ids())}",
            )
        if descriptor.visibility is not Visibility.VISIBLE:
            return ValidationResult.refused(
                ToolArgumentError.NOT_ENABLED,
                f"{tool_id} is {descriptor.visibility.value.lower()}; enable it explicitly before calling it",
            )
        if not descriptor.configured:
            return ValidationResult.refused(
                ToolArgumentError.NOT_CONFIGURED,
                f"{tool_id} is unavailable: {descriptor.unavailable_reason or 'not configured'}",
            )
        supplied = dict(arguments or {})
        declared = {spec.name: spec for spec in descriptor.arguments}
        for name in declared:
            if declared[name].required and name not in supplied:
                return ValidationResult.refused(
                    ToolArgumentError.MISSING_REQUIRED,
                    f"{tool_id} requires argument {name!r}",
                    argument=name,
                )
        unexpected = [name for name in supplied if name not in declared]
        if unexpected:
            return ValidationResult.refused(
                ToolArgumentError.UNEXPECTED_ARGUMENT,
                f"{tool_id} does not accept {', '.join(sorted(unexpected))}",
                argument=sorted(unexpected)[0],
            )
        for name, value in supplied.items():
            if not declared[name].accepts(value):
                return ValidationResult.refused(
                    ToolArgumentError.WRONG_TYPE,
                    f"{tool_id} argument {name!r} expects {declared[name].type}",
                    argument=name,
                )
        return ValidationResult.accepted()

    @staticmethod
    def _resolve(resources: Iterable[str], arguments: Mapping[str, Any]) -> set[str]:
        """Substitute `{arg}` placeholders so a resource names the ACTUAL target.

        Without this every read of any path would share one coarse resource and serialise, which
        would make the concurrency rule unreachable rather than conservative.
        """
        resolved: set[str] = set()
        for resource in resources:
            text = str(resource)
            for name, value in (arguments or {}).items():
                text = text.replace("{" + str(name) + "}", str(value))
            resolved.add(text)
        return resolved

    def may_run_concurrently(
        self,
        left: str,
        right: str,
        *,
        left_arguments: Mapping[str, Any] | None = None,
        right_arguments: Mapping[str, Any] | None = None,
    ) -> bool:
        """Whether two tools may run at once.

        Both must be explicitly concurrent_safe AND share no resource, with resources resolved
        against each call's own arguments. §9 UPG3 requires writes and unknown effects to form a
        BARRIER, so anything not provably conflict-free is serialised rather than guessed at.
        """
        a, b = self._tools.get(left), self._tools.get(right)
        if a is None or b is None:
            return False
        if not (a.concurrent_safe and b.concurrent_safe):
            return False
        return not (
            self._resolve(a.resources, left_arguments or {}) & self._resolve(b.resources, right_arguments or {})
        )
