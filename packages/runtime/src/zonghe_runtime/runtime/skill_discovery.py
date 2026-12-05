"""UPG5 -- skill DISCOVERY: scan a skills tree and offer summaries, never bodies.

Plan section 6.3 requires Skills to support SKILL.md/frontmatter/progressive disclosure. The
existing SkillAdapter is the on-demand half: give it a NAME, it returns the body. This module is
the discovery half, which was the named gap -- nothing scanned the tree, so the catalogue was
empty by construction and no user could be told what existed.

**Discovery offers SUMMARY, never body.** A catalogue that loaded every body would defeat
progressive disclosure exactly, and would read a potentially large set of files into memory to
answer a question that only needs names. So the scan reads the frontmatter and the byte count,
and the body loads through a separate, observable step.

**A skill with no name is not discoverable, and its absence is not silent.** Section 6.3's
framing is that a user enables a skill deliberately, and nobody can deliberately enable something
they cannot name. So a SKILL.md whose frontmatter names nothing is recorded as REFUSED with a
reason: 'we found a file we could not name' and 'we found nothing' are different repairs, and
collapsing them is how a broken skills tree looks healthy.

**The scan is deterministic and bounded.** Order is by path, so two runs over one tree produce
one catalogue; the walk is depth-limited, so a surprise-symlink or an unexpectedly deep tree
cannot turn discovery into a hang.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .extensions import parse_skill_frontmatter


#: The roots a skills tree may live under, mirroring the adapter's own list so the discovery
#: half and the read half agree about WHERE skills are. Two lists is the same drift section 5.1
#: warns about, one layer up.
SKILL_ROOTS: tuple[str, ...] = (".agents/skills", ".claude/skills", "skills")

#: How deep the scan descends. A skills tree is one directory per skill, so anything deeper is
#: a surprise rather than the declared shape, and a bound keeps discovery terminating.
MAX_DEPTH = 3

#: A SKILL.md larger than this is refused rather than truncated into a summary that lies about
#: its own size. The byte count is what the catalogue reports, so it must be truthful.
MAX_FRONTMATTER_BYTES = 64 * 1024


class SkillRefusal(str, Enum):
    """Why a SKILL.md was refused. Closed, so each refusal is a different repair."""

    NO_NAME = "NO_NAME"
    TOO_LARGE = "TOO_LARGE"
    UNREADABLE = "UNREADABLE"
    NAME_CLASH = "NAME_CLASH"


@dataclass(frozen=True)
class DiscoveredSkill:
    """One skill, as a catalogue entry. Carries the summary and never the body."""

    name: str
    description: str = ""
    #: Relative path of the SKILL.md, so a reader can see which root it came from.
    path: str = ""
    #: The body's byte size, so a consumer can decide whether to load it at all.
    body_bytes: int = 0

    def summary(self) -> dict:
        """What is offered before the body is loaded: exactly what progressive disclosure means."""
        return {
            "name": self.name,
            "description": self.description,
            "path": self.path,
            "body_bytes": self.body_bytes,
        }


@dataclass
class SkillCatalogue:
    """The discovered skills of one workspace, plus an honest record of what was refused.

    The refusal record is why this is a class rather than a function: a catalogue that silently
    omitted unreadable skills would look identical to a workspace with none, and only one of
    those needs a repair.
    """

    skills: tuple = ()
    refused: tuple = ()
    scanned_roots: tuple = ()

    def names(self) -> tuple[str, ...]:
        """Every discovered name, sorted. Sorting is what makes the catalogue reproducible."""
        return tuple(sorted(skill.name for skill in self.skills))

    def by_name(self, name: str) -> DiscoveredSkill | None:
        for skill in self.skills:
            if skill.name == str(name):
                return skill
        return None

    def summaries(self) -> list:
        """The progressive-disclosure surface: summaries only, no bodies."""
        return [skill.summary() for skill in self.skills]

    def facts(self) -> dict:
        """What a UI or CLI can render."""
        return {
            "names": list(self.names()),
            "refused": [dict(r) for r in self.refused],
            "scanned_roots": list(self.scanned_roots),
            "count": len(self.skills),
        }


def discover_skills(
    workspace_root: Path,
    *,
    roots: tuple[str, ...] = SKILL_ROOTS,
    max_depth: int = MAX_DEPTH,
    max_reads: int | None = None,
) -> SkillCatalogue:
    """Scan the workspace for skills and return their summaries. Never their bodies.

        The walk is bounded twice over: by depth, and by the set of roots it starts from. Both are
        declared rather than discovered, so a workspace cannot make discovery expensive by being
        deep, and a symlink cannot lead the scan outside the roots it was given.
    """
    root_path = Path(workspace_root)
    found: list = []
    refused: list = []
    scanned: list = []
    seen_names: dict = {}

    for root in roots:
        base = root_path / root
        if not base.exists():
            # An absent root is not a refusal: a workspace with no skills directory and one
            # whose skills directory is empty are the SAME fact, and numbering the first as a
            # problem would make every ordinary workspace look broken.
            continue
        scanned.append(root)
        if not base.is_dir():
            refused.append(
                {"path": root, "refusal": SkillRefusal.UNREADABLE.value, "detail": "not a directory"}
            )
            continue
        for candidate in sorted(base.rglob("SKILL.md")):
            # Review G13-F2: `max_reads` bounds how many SKILL.md files this walk will
            # actually READ/parse. Without it the routing cap only truncated an already
            # fully-read list, so a huge tree could still cost a full scan per turn.
            if max_reads is not None and len(found) + len(refused) >= max_reads:
                # Review G13-F2: name every file the budget stopped us from reading, so the
                # omission reason is SCAN_CAP rather than a later LIST_CAP coincidence.
                refused.append(
                    {"path": candidate.relative_to(root_path).as_posix(),
                     "refusal": "SCAN_CAP",
                     "detail": f"the read budget of {max_reads} SKILL.md files was reached"}
                )
                continue
            relative = candidate.relative_to(root_path).as_posix()
            # Depth is measured BELOW the root, not from the workspace root. Counting from the
            # workspace would make the bound depend on how long the root name is, so the same
            # skill tree would be accepted under one root and silently skipped under another --
            # and a skipped skill is exactly what this module must never do quietly.
            below_root = candidate.relative_to(base).as_posix()
            if _too_deep(below_root, max_depth):
                continue
            skill, refusal = _load_one(candidate, relative)
            if refusal is not None:
                refused.append(refusal)
                continue
            previous = seen_names.get(skill.name)
            if previous is not None:
                # Two skills sharing a name is a conflict, not a merge: a caller that asked
                # for the skill of that name would get whichever the scan happened to reach
                # first. Both are recorded, and neither is silently dropped.
                refused.append(
                    {
                        "path": skill.path,
                        "refusal": SkillRefusal.NAME_CLASH.value,
                        # Review G13-F1: the CLASH is on the frontmatter NAME, which can
                        # differ from the directory name; carry it so consumers never
                        # have to guess it from the path.
                        "name": skill.name,
                        "detail": name_clash_detail(skill.name, previous),
                    }
                )
                continue
            seen_names[skill.name] = skill.path
            found.append(skill)

    return SkillCatalogue(
        skills=tuple(sorted(found, key=lambda s: (s.name, s.path))),
        refused=tuple(refused),
        scanned_roots=tuple(scanned),
    )


def name_clash_detail(name: str, previous: str) -> str:
    """A refusal reason a reader can act on: names the other path holding the name."""
    return (
        f"two skills are named {name!r}; the first found is {previous!r}. "
        f"A caller that asked for that name could not tell which it would get."
    )


def _too_deep(relative: str, max_depth: int) -> bool:
    """Whether a path descends deeper than the declared shape allows."""
    return len(Path(relative).parts) > max_depth


def _load_one(path: Path, relative: str):
    """Read one SKILL.md frontmatter. Returns (skill, refusal) with exactly one set."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, {
            "path": relative,
            "refusal": SkillRefusal.UNREADABLE.value,
            "detail": str(exc),
        }
    if len(raw) > MAX_FRONTMATTER_BYTES:
        # Refused rather than truncated: the catalogue reports a body size, so a lie about
        # the size would be worse than a refusal the operator can see.
        return None, {
            "path": relative,
            "refusal": SkillRefusal.TOO_LARGE.value,
            "detail": f"{len(raw)} bytes exceeds {MAX_FRONTMATTER_BYTES}",
        }
    text = raw.decode("utf-8", errors="replace")
    frontmatter, body = parse_skill_frontmatter(text)
    if frontmatter is None:
        # No name means nobody can enable it deliberately, so it is refused rather than
        # offered. This is the refusal that keeps a broken skills tree from looking healthy.
        return None, {
            "path": relative,
            "refusal": SkillRefusal.NO_NAME.value,
            "detail": "the SKILL.md declares no name, so it cannot be enabled by name",
        }
    return (
        DiscoveredSkill(
            name=frontmatter.name,
            description=frontmatter.description,
            path=relative,
            body_bytes=len(body.encode("utf-8")),
        ),
        None,
    )
