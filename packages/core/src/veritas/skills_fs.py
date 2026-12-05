"""ADR-0051: discover skill files and REGISTER them -- never enable them.

The one thing this module must never do
---------------------------------------
Trust. `extensions.ExtensionRegistry.register()` stores every entry as
`TRUST_DISABLED`; only `enable(id, expected_hash=...)` -- an operator action
naming the exact verified hash -- can trust one. A scanner that also trusted
what it found would widen the prompt-injection surface from "a project file" to
"any text dropped into the skills directory", which is precisely the threat
ADR-0030 §决策 2 already closed ("内容 hash 固定，未信任默认禁用").

Why discovery is still worth having
-----------------------------------
`extensions.py` already implements the whole skill SECURITY model -- hash from
actual bytes, hash-pinned load, `SkillMaterial` locked to NON_AUTHORITATIVE --
but nothing ever *found* a skill, so the model could not reach any of it. This
module is that missing half: filesystem -> registry, and stop.

Layout convention (a convention, not a config knob)
---------------------------------------------------
    <workspace>/.zonghe/skills/<name>/SKILL.md
    <workspace>/.zonghe/skills/<name>.md

Deliberately not configurable: a config entry pointing at a directory would be a
second place for an attacker to aim at, and a convention is auditable by reading
the tree.

Read-only
---------
Discovery never creates, modifies or deletes. It reads the tree and returns what
it parsed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

#: The single discovery root, relative to the workspace.
SKILLS_DIRNAME = ".zonghe/skills"
SKILL_FILENAME = "SKILL.md"


@dataclass(frozen=True)
class DiscoveredSkill:
    """One skill file found on disk, BEFORE any trust decision."""

    skill_id: str
    path: str
    content: str


class SkillRefused(RuntimeError):
    """A skill file that cannot be used (malformed, unreadable, or unsafe)."""


#: A skill file is instruction material, so an unbounded one is a context bomb.
MAX_SKILL_BYTES = 65_536


def _skill_id_from_name(name: str) -> str:
    """A stable, filesystem-independent id.

    Kept conservative: the id becomes a registry key and appears in audit
    records, so anything exotic is refused rather than normalised into
    something that could collide with another skill.
    """
    cleaned = name.strip()
    if not cleaned or cleaned != name:
        raise SkillRefused(f"unsafe skill name: {name!r}")
    if any(ch in cleaned for ch in ("/", "\\", ":", "\x00")):
        raise SkillRefused(f"skill name must not contain path separators: {name!r}")
    if cleaned.startswith("."):
        raise SkillRefused(f"skill name must not start with a dot: {name!r}")
    return cleaned


def discover(root: Path, *, max_bytes: int = MAX_SKILL_BYTES) -> list[DiscoveredSkill]:
    """Find skill files under `root`. Returns them REGISTERED-NOTHING: just parsed.

    Unreadable, oversized or malformed entries are SKIPPED rather than raising:
    one bad file in the tree must not make every other skill undiscoverable.
    Only a structurally unsafe *name* is refused loudly, because that indicates
    an attempt to escape the convention rather than a typo.
    """
    base = Path(root) / SKILLS_DIRNAME
    if not base.is_dir():
        return []

    found: list[DiscoveredSkill] = []
    # Sorted for determinism: discovery order must not depend on the filesystem.
    for entry in sorted(base.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        if entry.is_dir():
            candidate = entry / SKILL_FILENAME
            if not candidate.is_file():
                continue
            name = entry.name
        elif entry.is_file() and entry.suffix == ".md":
            candidate = entry
            name = entry.stem
        else:
            continue

        try:
            skill_id = _skill_id_from_name(name)
        except SkillRefused:
            # An unsafe name is a deliberate escape attempt, not a typo.
            raise
        try:
            raw = candidate.read_bytes()
        except OSError:
            continue
        if len(raw) > max_bytes:
            continue
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        found.append(DiscoveredSkill(skill_id=skill_id, path=str(candidate), content=content))
    return found


def register_discovered(registry, root: Path, *, on_mismatch=None) -> list[str]:
    """Register every discovered skill into `registry` as DISABLED.

    Returns the ids registered THIS call (already-registered ids are skipped, so
    discovery is idempotent and re-running it cannot reset trust).

    `registry` is an `extensions.ExtensionRegistry`. The dependency is injected
    rather than imported so this module stays a pure "filesystem -> descriptors"
    step and cannot reach any trust API even by accident: it only ever calls
    `register`, never `enable`.
    """
    from .extensions import EXTENSION_SKILL, ExtensionDescriptor, ExtensionRefusal, content_digest

    registered: list[str] = []
    for skill in discover(root):
        try:
            descriptor = ExtensionDescriptor(
                id=skill.skill_id,
                kind=EXTENSION_SKILL,
                # The hash is the ACTUAL content's. `register` recomputes it from
                # the bytes anyway and never takes this claim on faith; stating it
                # honestly here avoids a spurious MISMATCH security event.
                content_hash=content_digest(skill.content),
                # The descriptor carries no `source` field by design (it is a
                # claim shape, not a provenance record), so the path is recorded
                # where provenance belongs: on the parse result the caller holds.
                manifest={"source_path": skill.path},
            )
        except Exception:  # noqa: BLE001 - a malformed descriptor is a skip, not a crash
            continue
        try:
            registry.register(descriptor, content=skill.content)
        except ExtensionRefusal:
            # Already registered: idempotent, and importantly does NOT re-enable.
            continue
        except (TypeError, ValueError):
            continue
        registered.append(skill.skill_id)
    return registered
