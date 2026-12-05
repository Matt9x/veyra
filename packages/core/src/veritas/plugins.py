"""Plugin bundle installer (ADR-0062, I2 increment 1).

I2 asks for a plugin loading layer -- explicitly NOT at DSH's scale. The
governance for every kind a bundle may carry is already built (ADR-0030:
hooks/skills/MCP, all default-off, all trust-gated). What was missing is the
OPERATOR'S one path: take a directory bundle and get every entry registered
in one call, each still DISABLED, with the verified hashes returned so the
operator can enable per entry.

Bundle layout (a convention, like skills_fs):

    <bundle>/plugin.json
      {"id": "my-plugin", "version": "1.0",
       "skills": ["skills/greet.md"],
       "hooks":  [{"id": "greet-hook", "file": "hooks/greet.py"}],
       "mcp":    [{"id": "greet-mcp", "manifest": {"tools": [...]}}]}

Every file path is bundle-relative and must stay inside the bundle (no
escape, absolute or via ..). Every entry lands DISABLED. Nothing in this
module enables, trusts, subscribes or executes -- the operator enables per
entry with the returned verified hash, exactly as ADR-0030 requires. The
bundle format carries no trust metadata on purpose: a signature story would
be a claim of safety this increment does not make.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .extensions import EXTENSION_HOOK, EXTENSION_MCP, EXTENSION_SKILL, ExtensionDescriptor, ExtensionRefusal, ExtensionRuntime
from .extensions import content_digest, manifest_digest
from .skills_fs import MAX_SKILL_BYTES, SkillRefused, _skill_id_from_name


PLUGIN_MANIFEST_FILENAME = "plugin.json"


class PluginBundleError(RuntimeError):
    """The bundle is malformed, escapes its root, or collides with the registry."""

    def __init__(self, message: str, *, plugin: str | None = None, entry: str | None = None):
        super().__init__(message)
        self.plugin = plugin
        self.entry = entry


def _bundle_file(bundle: Path, relative: str, *, plugin: str, what: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise PluginBundleError(f"{what} path must be a bundle-relative string: {relative!r}", plugin=plugin)
    candidate = (bundle / relative).resolve()
    try:
        candidate.relative_to(bundle.resolve())
    except ValueError as exc:
        raise PluginBundleError(
            f"{what} path escapes the bundle root: {relative!r}", plugin=plugin
        ) from exc
    return candidate


def _read_manifest(bundle: Path) -> dict:
    manifest_path = bundle / PLUGIN_MANIFEST_FILENAME
    if not manifest_path.is_file():
        raise PluginBundleError(
            f"no {PLUGIN_MANIFEST_FILENAME} at {bundle}; a plugin bundle is a directory with a manifest"
        )
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PluginBundleError(f"{PLUGIN_MANIFEST_FILENAME} is unreadable: {exc}") from exc
    if not isinstance(payload, dict):
        raise PluginBundleError(f"{PLUGIN_MANIFEST_FILENAME} must be a JSON object")
    plugin_id = payload.get("id")
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        raise PluginBundleError("plugin manifest needs a non-empty string id")
    try:
        payload["id"] = _skill_id_from_name(plugin_id)
    except SkillRefused as exc:
        raise PluginBundleError(str(exc)) from exc
    return payload


def install_bundle(bundle: Path, registry: ExtensionRuntime) -> dict:
    """Register every entry of a plugin bundle. All entries land DISABLED.

    Returns {"plugin", "version", "entries": [{"id", "kind", "verified_hash"}]}.
    The operator enables per entry with each verified_hash; nothing is trusted
    by this call. A bundle that registers nothing at all is refused: an empty
    plugin is a manifest error, not a success.
    """
    bundle = Path(bundle)
    if not bundle.is_dir():
        raise PluginBundleError(f"{bundle} is not a directory")
    payload = _read_manifest(bundle)
    plugin = payload["id"]
    version = payload.get("version")
    registered: list[dict[str, str]] = []

    def _reg(descriptor: ExtensionDescriptor, *, content=None, manifest=None) -> None:
        try:
            entry = registry.register(descriptor, content=content, manifest=manifest)
        except ExtensionRefusal as exc:
            raise PluginBundleError(str(exc), plugin=plugin, entry=descriptor.id) from exc
        registered.append({"id": descriptor.id, "kind": descriptor.kind, "verified_hash": entry.verified_hash})

    for relative in payload.get("skills") or []:
        path = _bundle_file(bundle, relative, plugin=plugin, what="skill")
        if not path.is_file():
            raise PluginBundleError(f"skill file missing: {relative!r}", plugin=plugin, entry=relative)
        raw = path.read_bytes()
        if len(raw) > MAX_SKILL_BYTES:
            raise PluginBundleError(f"skill file exceeds {MAX_SKILL_BYTES} bytes: {relative!r}", plugin=plugin)
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PluginBundleError(f"skill file is not UTF-8: {relative!r}", plugin=plugin) from exc
        skill_id = _skill_id_from_name(Path(relative).stem)
        _reg(ExtensionDescriptor(kind=EXTENSION_SKILL, id=skill_id, content_hash=content_digest(content), manifest={}), content=content)

    for hook in payload.get("hooks") or []:
        if not isinstance(hook, dict):
            raise PluginBundleError("a hook entry must be an object", plugin=plugin)
        hook_id = hook.get("id")
        file_relative = hook.get("file")
        path = _bundle_file(bundle, file_relative, plugin=plugin, what="hook")
        if not path.is_file():
            raise PluginBundleError(f"hook file missing: {file_relative!r}", plugin=plugin, entry=str(hook_id))
        try:
            hook_id = _skill_id_from_name(str(hook_id or ""))
        except SkillRefused as exc:
            raise PluginBundleError(f"unsafe hook id: {exc}", plugin=plugin) from exc
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PluginBundleError(f"hook file unreadable: {exc}", plugin=plugin) from exc
        _reg(ExtensionDescriptor(kind=EXTENSION_HOOK, id=hook_id, content_hash=content_digest(content), manifest={}), content=content)

    for mcp in payload.get("mcp") or []:
        if not isinstance(mcp, dict):
            raise PluginBundleError("an mcp entry must be an object", plugin=plugin)
        mcp_id = mcp.get("id")
        manifest = mcp.get("manifest")
        if not isinstance(manifest, dict):
            raise PluginBundleError(f"mcp entry {mcp_id!r} needs an inline manifest object", plugin=plugin)
        try:
            mcp_id = _skill_id_from_name(str(mcp_id or ""))
        except SkillRefused as exc:
            raise PluginBundleError(f"unsafe mcp id: {exc}", plugin=plugin) from exc
        _reg(ExtensionDescriptor(kind=EXTENSION_MCP, id=mcp_id, content_hash=manifest_digest(manifest), manifest=manifest), manifest=manifest)

    if not registered:
        raise PluginBundleError(
            "the bundle declares no skills, hooks or mcp servers; an empty plugin is a manifest error",
            plugin=plugin,
        )
    return {"plugin": plugin, "version": version, "entries": registered}
