"""UPG5 -- an ENABLED extension reaches the model schema and the Dispatcher.

Plan section 6.3 and the UPG5 exit condition:

    "扩展注册、MCP server、输出来源和失败原因应在 UI/CLI 都可查看。"
    exit: "... 子代理不能伪造父任务完成或提升权限。"

**The gap this closes.** `ExtensionRegistry` is complete and tested, but its contributed tools
lived on their own surface: `resolve_tool` and `call_tool` were reachable and nothing in the
product called them. Section 6.3 requires that after an explicit enablement, a capability
APPEARS on the real model/Dispatcher/Hook path -- so "enabled" has to change what the model
sees and what the Broker will dispatch, or it changed nothing.

**The bridge adds registrations, not authority.** This module derives a `ToolDescriptor` and a
`ToolRegistration` from the registry's own `RegisteredTool` record. The security fields come
from the TRUSTED capability map that already decided what the extension's requested capability
means, so a third party cannot widen its own effect class by naming itself differently.

**Disablement removes reachability at the same place it was granted.** `dispose_for` drops the
registrations and the descriptors together. A tool that survives its extension being disabled
would be exactly the "stale callable object" the registry's `disable` docstring refuses.

**What this module refuses to do.** It does not call the extension, does not execute its code,
and does not decide permission. Dispatch still goes through the Broker, which remains the one
place an action becomes real (section 31). The bridge maps declarations and nothing else.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from .effect_class import EffectClass, PermissionClass
from .extensions import CAPABILITY_MAP, ExtensionKind, ExtensionRegistry, RegisteredTool
from .native_paths import reject_reparse_segments, verified_read
from .tool_contracts import (
    ArgumentSpec,
    ToolDescriptor,
    ToolEffectClass,
    ToolManifest,
    Visibility,
)
from .tool_wiring import registration_for


SNAPSHOT_VERSIONS = (
    ("snapshot_schema_version", "v0.1"),
    ("descriptor_schema_version", "v0.1"),
    ("normalization_version", "v0.1"),
    ("toolbridge_version", "0.1.0"),
)
_SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024
_SCHEMA_MAX_BYTES = 256 * 1024
_SNAPSHOT_IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SNAPSHOT_SECRET = re.compile(
    r"synthetic[-_ ]secret|(?:secret|credential|token)[-_ ]canary|\[REDACTED:"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{16,}"
    r"|\b(?:ghp_|github_pat_)[A-Za-z0-9_]{16,}|\bAKIA[A-Z0-9]{16}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|://[^/\s:@]+:[^/\s@]+@"
    r"|\b(?:api[_-]?key|password|passwd|token|secret|credential)\s*[:=]\s*\S",
    re.IGNORECASE,
)
_SCHEMA_ANNOTATIONS = frozenset(("description", "title", "default"))
_SCHEMA_SIZE_KEYS = frozenset(("minLength", "maxLength", "minItems", "maxItems"))
_SCHEMA_TYPES = frozenset(("object", "array", "string", "integer", "number", "boolean", "null"))


@dataclass(frozen=True)
class SnapshotToolEvidence:
    tool_id: str
    source_type: str
    source_id: str
    canonical_name: str
    input_schema: dict


@dataclass(frozen=True)
class SnapshotImport:
    status: str
    snapshot_digest: str | None = None
    versions: tuple[tuple[str, str], ...] = ()
    tools: tuple[SnapshotToolEvidence, ...] = ()


def _strict_snapshot_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate snapshot key")
        result[name] = value
    return result


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite snapshot number")
    return number


def _scan_snapshot_text(value, depth=0):
    if depth > 48:
        raise ValueError("snapshot structure too deep")
    if isinstance(value, str):
        if _SNAPSHOT_SECRET.search(value):
            return True
        value.encode("utf-8", errors="strict")
    elif isinstance(value, dict):
        return any(
            _scan_snapshot_text(key, depth + 1) or _scan_snapshot_text(item, depth + 1)
            for key, item in value.items()
        )
    elif isinstance(value, list):
        return any(_scan_snapshot_text(item, depth + 1) for item in value)
    return False


def sanitize_catalog_schema(schema, depth=0):
    """Project the finite schema subset used for reviewed execution candidates."""
    if not isinstance(schema, dict) or depth > 12:
        raise ValueError("invalid catalog schema shape")
    result = {}
    for key, item in schema.items():
        if key in _SCHEMA_ANNOTATIONS:
            continue
        if key == "properties" and isinstance(item, dict):
            if any(not _SNAPSHOT_IDENTIFIER.fullmatch(name) for name in item):
                raise ValueError("invalid catalog property name")
            result[key] = {name: sanitize_catalog_schema(child, depth + 1) for name, child in item.items()}
        elif key == "items":
            result[key] = sanitize_catalog_schema(item, depth + 1)
        elif key == "type" and isinstance(item, str) and item in _SCHEMA_TYPES:
            result[key] = item
        elif key == "required" and isinstance(item, list) and all(isinstance(name, str) for name in item):
            result[key] = list(item)
        elif key == "additionalProperties" and type(item) is bool:
            result[key] = item
        elif key in _SCHEMA_SIZE_KEYS and type(item) is int and item >= 0:
            result[key] = item
        elif key in ("minimum", "maximum") and type(item) in (int, float) and math.isfinite(item):
            result[key] = item
        elif key == "const" and type(item) in (bool, int, float, str, type(None)):
            result[key] = item
        elif key == "enum" and isinstance(item, list) and item and all(
            type(member) in (bool, int, float, str, type(None)) for member in item
        ):
            result[key] = list(item)
        else:
            raise ValueError("unsupported catalog schema field")
    required = result.get("required", [])
    if len(required) != len(set(required)) or set(required) - set(result.get("properties", {})):
        raise ValueError("invalid catalog required properties")
    return result


def _read_snapshot(registration_root, snapshot_path):
    root, path = Path(registration_root), Path(snapshot_path)
    if not root.is_absolute() or not path.is_absolute():
        raise ValueError("absolute registered path required")
    root = reject_reparse_segments(root)
    if not root.is_dir():
        raise ValueError("registration directory required")

    def check(candidate):
        candidate = reject_reparse_segments(candidate)
        relative = candidate.relative_to(root)
        if not relative.parts or any(":" in part for part in relative.parts):
            raise ValueError("registered file required")
        state = candidate.lstat()
        if not stat.S_ISREG(state.st_mode) or state.st_nlink != 1 or state.st_size > _SNAPSHOT_MAX_BYTES:
            raise ValueError("snapshot file refused")

    with verified_read(path, check) as stream:
        before = os.fstat(stream.fileno())
        content = stream.read(_SNAPSHOT_MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        check(path)
        current = path.stat(follow_symlinks=False)
    stamp = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_nlink)
    if (stamp(before) != stamp(after) or before.st_ctime_ns != after.st_ctime_ns
            or stamp(after) != stamp(current) or len(content) != before.st_size):
        raise ValueError("snapshot file changed")
    return content


def load_registry_snapshot(
    registration_root, snapshot_path, *, snapshot_digest, versions,
    registered_revision, effective_revision, expires_at=None,
):
    """Consume an operator-pinned pre-exported artifact with no discovery or execution."""
    try:
        from toolbridge import version
        from toolbridge.domain.models import ToolDescriptor as SnapshotDescriptor
        from toolbridge.snapshot import RegistrySnapshot, verify_snapshot_payload

        installed = (version.SNAPSHOT_SCHEMA_VERSION, version.DESCRIPTOR_SCHEMA_VERSION,
                     version.NORMALIZATION_VERSION, version.PACKAGE_VERSION)
        if installed != tuple(value for _, value in SNAPSHOT_VERSIONS):
            return SnapshotImport("TOOLBRIDGE_UNAVAILABLE")
    except (ImportError, AttributeError, TypeError, ValueError):
        return SnapshotImport("TOOLBRIDGE_UNAVAILABLE")

    if type(registered_revision) is not int or registered_revision != effective_revision:
        return SnapshotImport("TOOLBRIDGE_STALE_REVISION")
    if expires_at is not None and (
        not isinstance(expires_at, datetime) or expires_at.tzinfo is None
        or expires_at <= datetime.now(timezone.utc)
    ):
        return SnapshotImport("TOOLBRIDGE_EXPIRED")
    try:
        content = _read_snapshot(registration_root, snapshot_path)
    except (OSError, ValueError):
        return SnapshotImport("TOOLBRIDGE_FILE_REFUSED")

    try:
        payload = json.loads(
            content.decode("utf-8", errors="strict"), object_pairs_hook=_strict_snapshot_object,
            parse_float=_finite_float, parse_constant=_finite_float,
        )
        if not isinstance(payload, dict):
            raise ValueError("snapshot object required")
        if dict(SNAPSHOT_VERSIONS) != versions or any(payload.get(k) != v for k, v in SNAPSHOT_VERSIONS):
            return SnapshotImport("TOOLBRIDGE_VERSION_MISMATCH")
        if payload.get("secret_guard") is not False or payload.get("secret_guard_reasons") != []:
            return SnapshotImport("TOOLBRIDGE_SECRET_GUARD")
        if _scan_snapshot_text(payload):
            return SnapshotImport("TOOLBRIDGE_SECRET_GUARD")
        verified = verify_snapshot_payload(payload)
        if not verified.ok or verified.stored_digest != snapshot_digest:
            return SnapshotImport("TOOLBRIDGE_DIGEST_MISMATCH")
        sources, tools = payload.get("sources"), payload.get("tools")
        if not isinstance(sources, list) or not isinstance(tools, list) or len(sources) > 64 or len(tools) > 4096:
            raise ValueError("snapshot collection limits")
        if payload.get("source_count") != len(sources) or payload.get("tool_count") != len(tools):
            raise ValueError("snapshot count mismatch")
        for row in tools:
            if not isinstance(row, dict):
                raise ValueError("invalid snapshot tool")
            for key in ("input_schema", "output_schema"):
                schema = row.get(key)
                if schema is not None and len(json.dumps(schema, ensure_ascii=False).encode("utf-8")) > _SCHEMA_MAX_BYTES:
                    raise ValueError("snapshot schema too large")
        parsed = RegistrySnapshot.model_validate(payload)
        source_index = {source.order_key: source for source in parsed.sources}
        if len(source_index) != len(parsed.sources):
            raise ValueError("duplicate snapshot source")
        counts = dict.fromkeys(source_index, 0)
        ids, names, candidates = set(), set(), []
        for raw, tool in zip(tools, parsed.tools, strict=True):
            if not isinstance(tool, SnapshotDescriptor):
                raise ValueError("invalid snapshot descriptor")
            key = (tool.source.source_type.value, tool.source.source_id)
            name = (*key, tool.canonical_name)
            if key not in counts or tool.tool_id in ids or name in names:
                raise ValueError("invalid snapshot source or duplicate tool")
            ids.add(tool.tool_id)
            names.add(name)
            counts[key] += 1
            if counts[key] > 1024:
                raise ValueError("snapshot source tool limit")
            provenance, schema = tool.provenance, tool.input_schema
            if (
                source_index[key].status.value != "OK" or provenance is None
                or (provenance.source_type.value, provenance.source_id) != key
                or provenance.normalization_version != dict(SNAPSHOT_VERSIONS)["normalization_version"]
                or provenance.raw_truncated or tool.availability.availability_status.value != "AVAILABLE"
                or schema is None or schema.normalization_status.value != "NORMALIZED"
                or schema.raw_truncated or schema.unsupported_keywords
            ):
                continue
            if not all(_SNAPSHOT_IDENTIFIER.fullmatch(item) for item in (key[1], tool.canonical_name)):
                continue
            safe_schema = sanitize_catalog_schema(raw["input_schema"]["normalized"])
            if safe_schema.get("type") != "object":
                raise ValueError("catalog tool arguments must be an object")
            candidates.append(SnapshotToolEvidence(tool.tool_id, *key, tool.canonical_name, safe_schema))
        if any(counts[key] != row.tool_count for key, row in source_index.items()):
            raise ValueError("snapshot source count mismatch")
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        return SnapshotImport("TOOLBRIDGE_INVALID")
    return SnapshotImport("TOOLBRIDGE_VERIFIED", snapshot_digest, SNAPSHOT_VERSIONS,
                          tuple(sorted(candidates, key=lambda item: item.tool_id)))


#: What a capability name may become once the trusted table has resolved it. The extension
#: asked for a NAME; the table already decided what it means, and this maps that meaning onto
#: an effect class. An unresolved capability is absent here rather than defaulted, so the
#: mapping below is total over `CAPABILITY_MAP`'s values by construction and a new capability
#: has to be classified explicitly rather than inheriting a guess.
_CAPABILITY_EFFECT: Mapping[str, ToolEffectClass] = {
    "read": ToolEffectClass.PURE_READ,
    "network": ToolEffectClass.UNKNOWN,
    "write": ToolEffectClass.RECONCILABLE_WRITE,
    "command": ToolEffectClass.NON_IDEMPOTENT_COMMAND,
}


def effect_class_for_capability(capability: str) -> ToolEffectClass | None:
    """The effect class a resolved capability maps to, or None when it maps to nothing.

    `None` rather than a default: a capability the table resolves but this build does not
    classify is an unfinished decision, and defaulting it would let an unclassified extension
    reach the model as a read.
    """
    return _CAPABILITY_EFFECT.get(str(capability))


def descriptor_for_tool(tool: RegisteredTool) -> ToolDescriptor:
    """One contributed tool -> one descriptor. The ONLY place the conversion happens."""
    effect = effect_class_for_capability(tool.capability)
    if effect is None:
        raise UnknownCapability(
            f"{tool.tool_id!r} resolves to capability {tool.capability!r}, "
            "which has no effect class. Classify it before an extension may reach the model "
            "with it."
        )
    # The arguments an extension tool accepts are NOT invented here. The registry records
    # what the server DECLARED at enablement, and this carries that declaration through; a
    # bridge that guessed a schema would be a second author of the tool's contract, which is
    # the drift section 5.1 names. Until a server declares its schema, the descriptor is
    # explicit that it takes nothing -- so a call carrying arguments is refused as an
    # unexpected argument rather than silently accepted and forwarded.
    arguments = tuple(
        ArgumentSpec(name, "string", False, "declared by the contributing extension")
        for name in tool.declared_arguments
    )
    return ToolDescriptor(
        tool_id=tool.tool_id,
        schema_version=1,
        effect_class=effect,
        arguments=arguments,
        # An extension cannot declare concurrent safety: that is a property of the effect it
        # has, and the descriptor refuses the combination at construction anyway.
        concurrent_safe=False,
        capabilities=(tool.capability,),
        # Recorded so a reader can tell an extension tool from a builtin without trusting
        # whichever table happened to be asked.
        source=f"extension:{tool.extension_id}",
    )


class UnknownCapability(ValueError):
    """A capability was resolved to something this build cannot classify."""


@dataclass
class ExtensionToolBridge:
    """The live bridge from an ExtensionRegistry to a manifest and a dispatch registry.

    Holds the ids it contributed, keyed by extension, so `dispose_for` removes exactly what
    it added -- never a builtin that happened to share a name. A shared id is refused at
    binding time: an extension tool shadowing a builtin would silently change which tool a
    model's call reaches, and that is the drift this architecture exists to prevent.
    """

    registry: ExtensionRegistry
    manifest: ToolManifest
    #: Production constructors pass the operator-approved Core descriptors. When present,
    #: extension declarations may select matching ids but cannot mint or alter a descriptor.
    trusted_descriptors: Mapping[str, ToolDescriptor] | None = None
    trusted_tool_effects: Mapping[str, str] | None = None
    contributed: dict = field(default_factory=dict)
    internal_contributed: dict = field(default_factory=dict)
    refused: tuple = ()
    allowed_actions: frozenset[str] | None = None

    def bind(self) -> tuple[bool, str]:
        """Register every ENABLED extension's tools. Returns (ok, refusal_detail)."""
        self.refused = ()
        pending = []
        for tool in self.registry.contributed_tools():
            if self.allowed_actions is not None and tool.tool_id not in self.allowed_actions:
                continue
            if self.manifest.get(tool.tool_id) is not None:
                # A builtin (or another extension) already owns this id.
                self.refused += (
                    f"{tool.tool_id!r} is already declared; an extension may not shadow it",
                )
                continue
            if self.trusted_descriptors is not None:
                descriptor = self.trusted_descriptors.get(tool.tool_id)
                trusted_effect = (self.trusted_tool_effects or {}).get(tool.tool_id)
                if descriptor is None or trusted_effect is None:
                    self.refused += (f"{tool.tool_id!r} has no trusted host descriptor and effect",)
                    continue
                if descriptor.tool_id != tool.tool_id or descriptor.effect_class.value != trusted_effect:
                    self.refused += (f"{tool.tool_id!r} host descriptor/effect binding is inconsistent",)
                    continue
                if tool.capability not in descriptor.capabilities:
                    self.refused += (f"{tool.tool_id!r} requested capability is not in the host descriptor",)
                    continue
            else:
                try:
                    descriptor = descriptor_for_tool(tool)
                except UnknownCapability as exc:
                    self.refused += (str(exc),)
                    continue
            pending.append((tool, descriptor))
        # Production mode is all-or-nothing for the enabled surface. Do not leave a partial
        # model schema/Dispatcher when one host mapping is missing or inconsistent.
        if self.refused and self.trusted_descriptors is not None:
            return False, "; ".join(self.refused)
        for tool, descriptor in pending:
            self.manifest.register(descriptor)
            self.contributed.setdefault(tool.extension_id, []).append(tool.tool_id)
        return (not self.refused), "; ".join(self.refused)

    def dispose_for(self, extension_id: str) -> int:
        """Remove every registration and descriptor this bridge added for one extension."""
        tool_ids = self.contributed.pop(str(extension_id), [])
        for tool_id in tool_ids:
            self.registrations.pop(tool_id, None)
            self.manifest_forget(tool_id)
        # Every id this bridge contributed for that extension is gone: the descriptor, the
        # cached registration and the model schema are all derived from the manifest, so
        # removing the descriptor removes all three at once.
        return len(tool_ids)

    def register_internal(self, extension_id: str, tool_id: str, descriptor: ToolDescriptor) -> None:
        """Register a hidden host descriptor used only by the Runtime lifecycle path."""
        if descriptor.tool_id != str(tool_id) or descriptor.visibility.value != "HIDDEN":
            raise ValueError("internal extension hook descriptors must be hidden and id-bound")
        existing = self.manifest.get(str(tool_id))
        if existing is not None and existing.digest() != descriptor.digest():
            raise ValueError("internal hook descriptor conflicts with an existing tool")
        self.manifest.register(descriptor)
        self.internal_contributed.setdefault(str(extension_id), []).append(str(tool_id))
        self.registrations.pop(str(tool_id), None)

    def dispose_internal_for(self, extension_id: str) -> int:
        tool_ids = self.internal_contributed.pop(str(extension_id), [])
        for tool_id in tool_ids:
            self.registrations.pop(tool_id, None)
            self.manifest_forget(tool_id)
        return len(tool_ids)

    # -- the dispatch registry ----------------------------------------------------------

    registrations: dict = field(default_factory=dict)

    def dispatch_registration(self, tool_id: str):
        """The registration a Broker consumes for one contributed tool id."""
        if tool_id not in self.registrations:
            descriptor = self.manifest.get(tool_id)
            if descriptor is None:
                return None
            self.registrations[tool_id] = registration_for(descriptor)
        return self.registrations[tool_id]

    def dispatch_surface(self) -> tuple[str, ...]:
        """The contributed tool ids that are genuinely reachable. Sorted, so it is stable."""
        return tuple(sorted(self.contributed_ids()))

    def contributed_ids(self) -> list:
        """Every contributed id, across extensions, with no duplicates."""
        seen: list = []
        for tool_ids in self.contributed.values():
            for tool_id in tool_ids:
                if tool_id not in seen:
                    seen.append(tool_id)
        return seen

    def manifest_forget(self, tool_id: str) -> None:
        """Remove a descriptor from the manifest. The manifest has no remove, and adding one
        for a single caller would widen its contract for every other author."""
        self.manifest._tools.pop(str(tool_id), None)

    def as_facts(self) -> dict:
        """What a UI or CLI can show: which extensions contributed what, and what was refused."""
        return {
            "contributed": {k: sorted(v) for k, v in self.contributed.items()},
            "dispatch_surface": list(self.dispatch_surface()),
            "refused": list(self.refused),
        }
