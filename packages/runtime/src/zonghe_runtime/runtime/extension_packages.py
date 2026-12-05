"""Strict, non-executing loader for host-approved extension packages."""

from __future__ import annotations

import hashlib
import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .extensions import ExtensionKind, ExtensionManifest, ExtensionResource, HookPoint, Transport, parse_skill_frontmatter
from .tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, Visibility

MAX_MANIFEST_BYTES = 64 * 1024
MAX_RESOURCE_COUNT = 64
MAX_PACKAGE_BYTES = 8 * 1024 * 1024
MAX_SKILL_BYTES = 128 * 1024
_RESOURCE_KINDS = {"mcp_stdio_server", "hook_script", "skill_markdown"}
_SECRET_COMPONENTS = {".env", ".git", ".ssh", ".aws", ".azure", "secrets", "credentials", "private", "keys"}
_MANIFEST_KEYS = {
    "schema_version", "extension_id", "kind", "version", "tool_ids", "tool_arguments",
    "requested_capabilities", "transport", "endpoint", "transport_configured", "resources",
    "source_digest",
}


@dataclass(frozen=True)
class PackageRefusal:
    package_root: str
    code: str
    detail: str

    def facts(self) -> dict[str, str]:
        return {"package_root": self.package_root, "code": self.code, "detail": self.detail[:240]}


@dataclass(frozen=True)
class LoadedExtensionPackage:
    package_root: Path
    manifest_path: Path
    manifest: ExtensionManifest
    approved_source_digest: str
    resources: tuple[tuple[str, Path], ...]
    manifest_sha256: str


class ExtensionPackageRefused(ValueError):
    def __init__(self, code: str, detail: str):
        self.code = code
        self.detail = str(detail)[:240]
        super().__init__(f"{code}: {self.detail}")


def load_extension_packages(specs: Sequence[Mapping[str, Any]]):
    """Load package metadata and bounded resources; never imports or executes a package."""
    loaded = []
    refused = []
    if type(specs) not in (list, tuple) or len(specs) > 64:
        return (), (PackageRefusal("", "PACKAGE_COUNT_INVALID", "at most 64 packages are accepted"),)
    for spec in specs:
        root_label = str(spec.get("package_root", "")) if isinstance(spec, Mapping) else ""
        try:
            loaded.append(load_extension_package(spec))
        except ExtensionPackageRefused as exc:
            refused.append(PackageRefusal(root_label, exc.code, exc.detail))
    return tuple(loaded), tuple(refused)


def load_extension_package(spec: Mapping[str, Any]) -> LoadedExtensionPackage:
    if not isinstance(spec, Mapping) or set(spec) != {"package_root", "manifest_path", "approved_source_digest"}:
        raise ExtensionPackageRefused("PACKAGE_SPEC_INVALID", "package spec fields are unknown or incomplete")
    root_arg, manifest_arg, approved = (spec.get(k) for k in ("package_root", "manifest_path", "approved_source_digest"))
    if type(root_arg) is not str or type(manifest_arg) is not str or not Path(root_arg).is_absolute() or not Path(manifest_arg).is_absolute():
        raise ExtensionPackageRefused("PACKAGE_PATH_INVALID", "package root and manifest path must be absolute")
    if type(approved) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", approved) is None:
        raise ExtensionPackageRefused("INVALID_SOURCE_DIGEST", "host approval must be a lowercase SHA-256 digest")
    root = Path(root_arg)
    if _path_has_reparse(root):
        raise ExtensionPackageRefused("PACKAGE_PATH_INVALID", "package root contains a symlink/reparse point")
    try:
        root = root.resolve(strict=True)
    except OSError:
        raise ExtensionPackageRefused("PACKAGE_PATH_INVALID", "package root is unavailable") from None
    if not root.is_dir() or _is_reparse(root):
        raise ExtensionPackageRefused("PACKAGE_PATH_INVALID", "package root must be a regular directory")
    manifest_path = _resolve_package_file(root, Path(manifest_arg), manifest=True)
    if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ExtensionPackageRefused("MANIFEST_TOO_LARGE", "manifest exceeds the fixed size limit")
    try:
        with manifest_path.open("rb") as source:
            raw = source.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ExtensionPackageRefused("MANIFEST_TOO_LARGE", "manifest exceeds the fixed size limit")
        document = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_object,
                             parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("invalid constant")))
    except ExtensionPackageRefused:
        raise
    except (OSError, UnicodeError, ValueError, TypeError):
        raise ExtensionPackageRefused("MANIFEST_INVALID", "manifest is not strict UTF-8 JSON") from None
    if not isinstance(document, dict) or set(document) != _MANIFEST_KEYS:
        raise ExtensionPackageRefused("UNKNOWN_MANIFEST_SCHEMA", "manifest fields do not match schema version 1")
    if type(document.get("schema_version")) is not int or document["schema_version"] != 1:
        raise ExtensionPackageRefused("UNKNOWN_SCHEMA", "extension manifest schema is unknown")
    try:
        kind = ExtensionKind(document["kind"])
        transport = Transport(document["transport"]) if document["transport"] is not None else None
    except (ValueError, TypeError):
        raise ExtensionPackageRefused("UNKNOWN_SCHEMA", "extension kind or transport is unknown") from None
    for key in ("extension_id", "version", "endpoint", "source_digest"):
        if type(document[key]) is not str:
            raise ExtensionPackageRefused("MANIFEST_INVALID", f"{key} must be text")
    extension_id = document["extension_id"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", extension_id):
        raise ExtensionPackageRefused("MANIFEST_INVALID", "extension id is invalid")
    if type(document["transport_configured"]) is not bool:
        raise ExtensionPackageRefused("MANIFEST_INVALID", "transport_configured must be boolean")
    tool_ids = _string_list(document["tool_ids"], "tool_ids", unique=True)
    tool_arguments = _string_list(document["tool_arguments"], "tool_arguments", unique=True)
    capabilities = _string_list(document["requested_capabilities"], "requested_capabilities")
    resources_raw = document["resources"]
    if type(resources_raw) is not list or len(resources_raw) > MAX_RESOURCE_COUNT:
        raise ExtensionPackageRefused("RESOURCE_COUNT_INVALID", "at most 64 package resources are accepted")
    resources = []
    resource_paths = []
    resource_ids = set()
    total_bytes = 0
    for item in resources_raw:
        if not isinstance(item, dict) or not {"resource_id", "kind", "path"}.issubset(item):
            raise ExtensionPackageRefused("RESOURCE_INVALID", "resource fields are unknown or incomplete")
        resource_id, resource_kind, relative = item["resource_id"], item["kind"], item["path"]
        expected_keys = {"resource_id", "kind", "path", "hook_points"} if resource_kind == "hook_script" else {"resource_id", "kind", "path"}
        if set(item) != expected_keys:
            raise ExtensionPackageRefused("RESOURCE_INVALID", "resource fields are unknown or incomplete")
        if (type(resource_id) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", resource_id)
                or type(resource_kind) is not str or resource_kind not in _RESOURCE_KINDS
                or type(relative) is not str or resource_id in resource_ids):
            raise ExtensionPackageRefused("RESOURCE_INVALID", "resource id, kind, or path is invalid")
        resource_ids.add(resource_id)
        path = _resolve_package_file(root, root / relative, relative=relative)
        suffix = path.suffix.lower()
        if resource_kind in ("mcp_stdio_server", "hook_script") and suffix != ".py":
            raise ExtensionPackageRefused("RESOURCE_TYPE_INVALID", "server and hook resources must be Python source files")
        if resource_kind == "skill_markdown" and path.name != "SKILL.md":
            raise ExtensionPackageRefused("RESOURCE_TYPE_INVALID", "skill resources must be named SKILL.md")
        hook_points = ()
        if resource_kind == "hook_script":
            try:
                hook_points = _string_list(item["hook_points"], "hook_points", unique=True)
                if not hook_points or any(point not in {value.value for value in HookPoint} for point in hook_points):
                    raise ValueError("unknown or empty hook points")
            except (ExtensionPackageRefused, ValueError):
                raise ExtensionPackageRefused("HOOK_POINTS_INVALID", "hook_points must name known lifecycle points") from None
        limit = MAX_SKILL_BYTES if resource_kind == "skill_markdown" else MAX_PACKAGE_BYTES
        size = path.stat().st_size
        total_bytes += size
        if size > limit or total_bytes > MAX_PACKAGE_BYTES:
            raise ExtensionPackageRefused("RESOURCE_TOO_LARGE", "package resource size limit exceeded")
        with path.open("rb") as source:
            content = source.read(size + 1)
        if len(content) != size:
            raise ExtensionPackageRefused("RESOURCE_CHANGED", "package resource changed during measurement")
        content_hash = hashlib.sha256(content).hexdigest()
        if resource_kind == "skill_markdown":
            try:
                skill_text = content.decode("utf-8", errors="strict")
            except UnicodeError:
                raise ExtensionPackageRefused("SKILL_INVALID_UTF8", "skill package must be complete UTF-8") from None
            frontmatter, _body = parse_skill_frontmatter(skill_text)
            if frontmatter is None or frontmatter.name != resource_id:
                raise ExtensionPackageRefused("SKILL_RESOURCE_INVALID", "skill frontmatter name must match its resource id")
        resources.append(ExtensionResource(resource_id, resource_kind, Path(relative).as_posix(), "sha256:" + content_hash, tuple(hook_points)))
        resource_paths.append((resource_id, path))
    manifest_digest = document["source_digest"]
    if re.fullmatch(r"sha256:[0-9a-f]{64}", manifest_digest) is None:
        raise ExtensionPackageRefused("INVALID_SOURCE_DIGEST", "manifest source digest is malformed")
    canonical_resources = []
    for resource in sorted(resources, key=lambda entry: entry.resource_id):
        entry = {"resource_id": resource.resource_id, "kind": resource.kind, "path": resource.path,
                 "sha256": resource.content_digest.removeprefix("sha256:")}
        if resource.kind == "hook_script":
            entry["hook_points"] = list(resource.hook_points)
        canonical_resources.append(entry)
    computed = canonical_extension_package_digest(document, canonical_resources)
    if manifest_digest != computed or approved != computed:
        raise ExtensionPackageRefused("SOURCE_DIGEST_MISMATCH", "package bytes do not match the host-approved source digest")
    try:
        manifest = ExtensionManifest(
            extension_id=extension_id, kind=kind, schema_version=1, tool_ids=tool_ids,
            tool_arguments=tool_arguments, requested_capabilities=capabilities, transport=transport,
            source_digest=computed, version=document["version"],
            transport_configured=document["transport_configured"], endpoint=document["endpoint"],
            resources=tuple(resources),
        )
    except (TypeError, ValueError):
        raise ExtensionPackageRefused("MANIFEST_INVALID", "manifest values are invalid") from None
    return LoadedExtensionPackage(root, manifest_path, manifest, computed, tuple(resource_paths), hashlib.sha256(raw).hexdigest())


def _resolve_package_file(root: Path, path: Path, *, manifest: bool = False, relative: str = "") -> Path:
    if relative:
        candidate = Path(relative)
        if candidate.is_absolute() or any(part in ("", ".", "..") for part in candidate.parts):
            raise ExtensionPackageRefused("RESOURCE_PATH_INVALID", "resource path must be package-relative")
        if any(part.casefold() in _SECRET_COMPONENTS or part.casefold().startswith(".env") for part in candidate.parts):
            raise ExtensionPackageRefused("RESOURCE_PATH_INVALID", "secret paths cannot be packaged")
    if _path_has_reparse(path):
        code = "MANIFEST_PATH_INVALID" if manifest else "RESOURCE_PATH_INVALID"
        raise ExtensionPackageRefused(code, "reparse points and symlinks are refused")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        code = "MANIFEST_PATH_INVALID" if manifest else "RESOURCE_PATH_INVALID"
        raise ExtensionPackageRefused(code, "path must resolve to a file inside its package root") from None
    current = root
    for component in resolved.relative_to(root).parts:
        if component.casefold() in _SECRET_COMPONENTS or component.casefold().startswith(".env"):
            code = "MANIFEST_PATH_INVALID" if manifest else "RESOURCE_PATH_INVALID"
            raise ExtensionPackageRefused(code, "secret paths cannot be packaged")
        current = current / component
        if _is_reparse(current):
            code = "MANIFEST_PATH_INVALID" if manifest else "RESOURCE_PATH_INVALID"
            raise ExtensionPackageRefused(code, "reparse points and symlinks are refused")
    if not resolved.is_file() or not stat.S_ISREG(resolved.stat().st_mode):
        raise ExtensionPackageRefused("RESOURCE_PATH_INVALID", "package resources must be regular files")
    return resolved


def _is_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        attributes = getattr(path.stat(follow_symlinks=False), "st_file_attributes", 0)
        return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
        return True


def _path_has_reparse(path: Path) -> bool:
    absolute = Path(path).absolute()
    chain = [absolute, *absolute.parents]
    return any(_is_reparse(component) for component in reversed(chain))


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def canonical_extension_package_digest(manifest_document: Mapping[str, Any], resources_with_sha256: Sequence[Mapping[str, Any]]) -> str:
    """Canonical source digest shared by host config authors and the Runtime package loader.

    `manifest_document` is the parsed declaration; its self-referential `source_digest` key is
    omitted. Each resource record contains its declared id/kind/path, the raw file SHA-256, and
    `hook_points` for hook scripts. Resource order is normalized by resource id.
    """
    if not isinstance(manifest_document, Mapping) or type(resources_with_sha256) not in (list, tuple):
        raise ValueError("manifest and resources must be mappings/sequences")
    unsigned = dict(manifest_document)
    unsigned.pop("source_digest", None)
    normalized = []
    for item in resources_with_sha256:
        if not isinstance(item, Mapping):
            raise ValueError("resource hash record must be a mapping")
        expected = {"resource_id", "kind", "path", "sha256"}
        if item.get("kind") == "hook_script":
            expected.add("hook_points")
        if set(item) != expected or re.fullmatch(r"[0-9a-f]{64}", str(item.get("sha256", ""))) is None:
            raise ValueError("resource hash record has unknown fields or invalid SHA-256")
        normalized.append(dict(item))
    normalized.sort(key=lambda item: item["resource_id"])
    canonical = json.dumps({"manifest": unsigned, "resources": normalized},
                           sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def extension_hook_tool_id(extension_id: str, resource_id: str) -> str:
    """Stable hidden Broker id for a hook resource; not a permission or a descriptor."""
    identity = (str(extension_id) + "\0" + str(resource_id)).encode("utf-8")
    return "extension_hook__" + hashlib.sha256(identity).hexdigest()[:24]


def _string_list(value, field, *, unique=False):
    if type(value) is not list or any(type(item) is not str or not item for item in value):
        raise ExtensionPackageRefused("MANIFEST_INVALID", field + " must be an array of non-empty text")
    if unique and len(set(value)) != len(value):
        raise ExtensionPackageRefused("MANIFEST_INVALID", field + " contains duplicates")
    return tuple(value)


def parse_host_tool_descriptors(descriptors: Mapping[str, Any], effects: Mapping[str, str]):
    """Parse the exact Runtime ToolDescriptor wire shape from trusted host configuration."""
    keys = {"tool_id", "schema_version", "effect_class", "arguments", "capabilities", "timeout_s",
            "max_output_bytes", "concurrent_safe", "resources", "visibility", "source", "configured",
            "unavailable_reason"}
    if not isinstance(descriptors, Mapping) or not isinstance(effects, Mapping):
        raise ExtensionPackageRefused("HOST_DESCRIPTOR_INVALID", "host descriptor/effect maps must be mappings")
    result = {}
    try:
        for tool_id, item in descriptors.items():
            if type(tool_id) is not str or not isinstance(item, Mapping) or set(item) not in (keys, keys | {"mcp_review"}):
                raise ValueError("descriptor fields are unknown or incomplete")
            if item["tool_id"] != tool_id or type(item["schema_version"]) is not int:
                raise ValueError("descriptor id or schema version is inconsistent")
            effect = ToolEffectClass(item["effect_class"])
            if effects.get(tool_id) != effect.value:
                raise ValueError("descriptor effect differs from host effect map")
            arguments = item["arguments"]
            if type(arguments) is not list:
                raise ValueError("descriptor arguments must be an array")
            specs = []
            for argument in arguments:
                if not isinstance(argument, Mapping) or set(argument) != {"name", "type", "required", "description"}:
                    raise ValueError("argument descriptor fields are unknown or incomplete")
                if type(argument["name"]) is not str or type(argument["required"]) is not bool or type(argument["description"]) is not str:
                    raise ValueError("argument descriptor scalar types are invalid")
                specs.append(ArgumentSpec(argument["name"], argument["type"], argument["required"], argument["description"]))
            capabilities = _string_list(item["capabilities"], "capabilities", unique=True)
            resources = _string_list(item["resources"], "resources", unique=True)
            if (type(item["timeout_s"]) is not int or type(item["max_output_bytes"]) is not int
                    or type(item["concurrent_safe"]) is not bool or type(item["configured"]) is not bool
                    or type(item["source"]) is not str or type(item["unavailable_reason"]) is not str):
                raise ValueError("descriptor scalar types are invalid")
            result[tool_id] = ToolDescriptor(
                tool_id=tool_id, schema_version=item["schema_version"], effect_class=effect,
                arguments=tuple(specs), capabilities=capabilities, timeout_s=item["timeout_s"],
                max_output_bytes=item["max_output_bytes"], concurrent_safe=item["concurrent_safe"],
                resources=resources, visibility=Visibility(item["visibility"]), source=item["source"],
                configured=item["configured"], unavailable_reason=item["unavailable_reason"],
            )
    except (KeyError, TypeError, ValueError):
        raise ExtensionPackageRefused("HOST_DESCRIPTOR_INVALID", "trusted host descriptor map is inconsistent") from None
    return result
