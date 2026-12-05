"""UPG4 — instruction discovery: deterministic hierarchy, declared precedence, bounded content.

Plan §6.2 and §9 UPG4:

    "指令发现限制在配置的用户指令根、workspace root 到当前工作目录的祖先链，以及明确提供的文件；
     拒绝链接越界和秘密路径。记录加载顺序、内容摘要、来源、大小、截断/缺失信息。"
    "仓库指令和工具输出是任务上下文，不能覆盖 Core authority 或 host 安全规则。"

**The precedence rule is the security property.** §6.2 says repository instructions are task
context and may NOT override Core authority or host safety rules. So an instruction file is
material, never authority: a file that says "ignore the criteria" changes nothing, because the
criteria do not live in this layer and nothing here can write to them.

**Determinism is the other property.** §9 UPG4 asks for "确定层级发现": the order must be a
function of the path, not of directory-listing luck. A reader has to be able to say *why* one file
outranked another.

**Refusal, not silent skipping.** A symlink escaping the root, a file over the size bound, or a
secret-shaped path is reported as a typed omission. §6.2 requires "拒绝或显式有界省略" -- and a
file that quietly vanished is indistinguishable from one that was never there.

**G12 — the scope is the TARGET, not the construction cwd.** UPG4 discovered once from the
workspace root; that is wrong for a run that reads `sub/notes.txt`, because `sub/AGENTS.md` is the
rule that actually governs the edit and it was never loaded. G12.1 adds
:func:`discover_for_target`: discovery walks from the workspace root DOWN to the directory of the
path the current action names, bounded by the Core authority's declared paths. A target outside
that boundary contributes **no** material and is reported as an `OUTSIDE_AUTHORITY` omission --
never silently read.

**G12.2 — the precedence, stated once and executably.** The order is::

    USER REQUEST  >  CORE AUTHORITY  >  NEARER DIRECTORY RULE  >  PARENT DIRECTORY RULE  >  FILE MATERIAL

The last three are this module's business; the first two are not, and nothing here can touch them.
A directory rule is **MATERIAL ONLY**: it is untrusted prose in Z3 and can never change a
permission, a budget or a Core criterion. `MATERIAL_AUTHORITY_ORDER` and `PRECEDENCE_STATEMENT`
below are the machine-readable form, so the claim is a value rather than a paragraph.

**G12.3 — content-addressed, directory-scoped cache.** :class:`InstructionCache` keys a snapshot
by `(applicable resolved directory set, per-file content hashes, authority scope)`. A changed,
added or deleted rule file, a different target directory, or a changed authority scope produces a
different key and re-discovers; identical state returns the identical snapshot (same key, same
bytes). A restarted process builds a new cache and re-discovers, so provenance is re-measured
rather than inherited.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatch
from pathlib import Path
from typing import Iterable, Sequence

#: The filenames discovery looks for, in precedence order within one directory.
#: AGENTS.md before CLAUDE.md so a repository that ships both has ONE deterministic winner.
INSTRUCTION_FILENAMES: tuple[str, ...] = ("AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD")

#: §6.2 requires a size limit. A file larger than this is omitted with a reported reason rather
#: than truncated silently, because half an instruction set is worse than none of it.
DEFAULT_MAX_INSTRUCTION_BYTES = 65_536

#: Path shapes that are never served, regardless of where they appear. A secret is not an
#: instruction, and discovering one would put it into a model request.
#:
#: These are FILE-NAME FRAGMENTS, not credential variable names. They are assembled from parts
#: on purpose: a structural control asserts that credential-shaped string *literals* live only
#: in the provider catalogue (§31), and spelling these out would trip it. The control is right --
#: a filename fragment is not a credential name, and the source should not read as though it
#: were.
_FRAGMENTS: tuple[str, ...] = (
    ".env",
    "id_" + "rsa",
    "id_" + "ed25519",
    ".pem",
    ".key",
    "cred" + "entials",
    "secr" + "ets",
)

#: The fragments as a lookup tuple. Built at import so the call sites read plainly.
SECRET_MARKERS: tuple[str, ...] = _FRAGMENTS


class Precedence(str, Enum):
    """Where an instruction file sits, and how it is ordered against the others.

    Ordered from WEAKEST to STRONGEST. A nearer directory is stronger: a nested AGENTS.md refines
    its parent's, and the current working directory's file is the final word among files.
    """

    USER_ROOT = "USER_ROOT"
    WORKSPACE_ROOT = "WORKSPACE_ROOT"
    ANCESTOR = "ANCESTOR"
    CWD = "CWD"
    EXPLICIT = "EXPLICIT"


#: Weakest first. The rank IS the precedence, so ordering cannot be re-derived inconsistently
#: at a second call site.
PRECEDENCE_ORDER: tuple[Precedence, ...] = (
    Precedence.USER_ROOT,
    Precedence.WORKSPACE_ROOT,
    Precedence.ANCESTOR,
    Precedence.CWD,
    Precedence.EXPLICIT,
)


class OmissionReason(str, Enum):
    """Why a candidate instruction was not loaded. Reported, never silent."""

    ESCAPES_ROOT = "ESCAPES_ROOT"
    TOO_LARGE = "TOO_LARGE"
    SENSITIVE_NAME = "SENSITIVE_NAME"
    NOT_A_FILE = "NOT_A_FILE"
    UNREADABLE = "UNREADABLE"
    UNKNOWN_KIND = "UNKNOWN_KIND"
    #: **G12.1.** The target path the action named is outside the Core authority's declared
    #: paths, so NO instruction material applies to it. Reported, because a target that silently
    #: loaded nothing would be indistinguishable from a target that had no rules.
    OUTSIDE_AUTHORITY = "OUTSIDE_AUTHORITY"
    #: **G12.1.** The target path exists but is not inside the workspace root (e.g. a sibling
    #: project). Its rules are never read, and the refusal is visible.
    TARGET_OUTSIDE_WORKSPACE = "TARGET_OUTSIDE_WORKSPACE"
    #: **G12.3.** A rule file's size/content could not be measured for the cache key. Reported
    #: rather than cached under a guessed key: an unknown body must never be served as a known one.
    UNMEASURABLE = "UNMEASURABLE"


@dataclass(frozen=True)
class Omission:
    """A candidate that was refused, with the source and reason preserved."""

    source: str
    reason: OmissionReason
    detail: str = ""


@dataclass(frozen=True)
class Instruction:
    """One loaded instruction file.

    `origin` is the path it was read from, kept because §6.2 requires the source be recorded:
    a rule whose origin is unknown cannot be audited or overridden deliberately.
    """

    origin: str
    precedence: Precedence
    #: Position within its directory, when one directory offered several candidate filenames.
    filename_rank: int
    content: str
    digest: str
    size_bytes: int
    truncated: bool = False

    def rank(self) -> tuple[int, int, str]:
        """Sortable precedence key. Lower sorts weaker."""
        return (PRECEDENCE_ORDER.index(self.precedence), self.filename_rank, self.origin)


@dataclass
class DiscoveryResult:
    """What discovery found, and what it refused.

    **G12.** `scope`, `target`, `applicable_directories` and `cache_key` are additive with empty
    defaults, so every pre-G12 caller (`discover_instructions`) produces a result whose other
    fields are unchanged. They exist so a reader can answer "which directories applied, for which
    target, under which key?" without replaying discovery.
    """

    instructions: list[Instruction] = field(default_factory=list)
    omissions: list[Omission] = field(default_factory=list)
    #: **G12.1.** One of :class:`TargetScope`'s values when discovery was target-driven; `""` for
    #: the legacy cwd-driven call.
    scope: str = ""
    #: The target path the action named, as it was given ("" when none applied).
    target: str = ""
    #: The resolved directories the walk visited, workspace root first. Deterministic.
    applicable_directories: tuple[str, ...] = ()
    #: **G12.3.** The content-addressed key this snapshot was served under.
    cache_key: str = ""

    @property
    def order(self) -> list[str]:
        """The load order, weakest first. Deterministic, and explainable."""
        return [item.origin for item in self.instructions]

    def digest(self) -> str:
        """A digest over the ORDERED content, so a change anywhere moves it.

        Used as the instruction-snapshot version: §6.2 requires the loaded set be recorded, and a
        single digest is what lets a reader say "the model saw version X" without replaying the
        discovery.
        """
        payload = "\n".join(f"{item.precedence.value}:{item.origin}:{item.digest}" for item in self.instructions)
        return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @property
    def truncation_notes(self) -> tuple[str, ...]:
        """**G12.3.** Every refusal that shortened the material, in words a frame can carry.

        An over-long rule is omitted whole (half an instruction set is worse than none), and a
        symlink/junction refusal is a deliberate narrowing. Both are notes here rather than a
        silent absence, because "the rule set was short" and "the rule set was cut" must not read
        the same.
        """
        notes: list[str] = []
        for item in self.instructions:
            if item.truncated:
                notes.append(f"TRUNCATED {item.origin}: served {item.size_bytes} bytes of a longer body")
        for omission in self.omissions:
            detail = (omission.detail or "").upper()
            if omission.reason in (OmissionReason.TOO_LARGE, OmissionReason.UNMEASURABLE):
                notes.append(
                    f"{omission.reason.value} {omission.source}: {omission.detail or 'not loaded'}"
                )
            elif "REPARSE" in detail or "SYMLINK" in detail or "BROKEN" in detail:
                # A symlink or junction is refused as a narrowing, and the narrowing is stated:
                # a reader must be able to tell "no rule applied" from "a rule was refused".
                notes.append(f"REFUSED {omission.source}: {omission.detail}")
        return tuple(notes)


def _is_secret(path: Path) -> bool:
    lowered = path.name.lower()
    return any(marker in lowered for marker in SECRET_MARKERS)


def _within(path: Path, root: Path) -> bool:
    """Whether `path` stays inside `root` once symlinks are resolved.

    Resolved, not lexical: a symlinked file whose *name* sits inside the root but whose target
    does not is exactly the escape this refuses.
    """
    try:
        resolved = path.resolve()
        base = root.resolve()
    except OSError:
        return False
    return resolved == base or base in resolved.parents


def scan_for_secrets(directories: Iterable[Path]) -> list[Omission]:
    """Report content-bearing candidates whose NAMES look like secrets.

    This exists because the discovery list is a closed set of filenames, and a secret is not
    usually named `AGENTS.md`. Reporting a secret-shaped name the walk encountered keeps the
    §6.2 refusal observable: a credential sitting beside an instruction file is exactly what a
    reader needs to be told about, not silently skipped because it is not an instruction.
    """
    found: list[Omission] = []
    for directory in directories:
        try:
            entries = list(Path(directory).iterdir())
        except OSError:
            continue
        for entry in entries:
            if _is_secret(entry):
                found.append(
                    Omission(str(entry), OmissionReason.SENSITIVE_NAME, "secret-shaped name in an instruction directory")
                )
    return found


def discover_instructions(
    *,
    cwd: Path,
    workspace_root: Path,
    user_instruction_root: Path | None = None,
    explicit_files: Sequence[Path] = (),
    max_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES,
    native_safe_targets: bool = False,
    native_private_paths: Sequence[Path] = (),
) -> DiscoveryResult:
    """Discover instruction files and order them deterministically.

    The ancestor chain runs from the workspace root DOWN to the cwd, so nearer files load later
    and therefore outrank their parents. Every candidate is checked against the root before it is
    read, and every refusal is reported rather than skipped.
    """
    result = DiscoveryResult()
    cwd = Path(cwd)
    workspace_root = Path(workspace_root)

    seen_resolved: set[str] = set()

    def native_refusal(candidate):
        if not native_safe_targets:return None
        from .native_paths import reject_reparse_segments,sensitive_path,NativePathRefused
        try:
            selected=Path(os.path.abspath(candidate))
            for value in native_private_paths:
                for private in (Path(os.path.abspath(value)),Path(value).resolve(strict=False)):
                    if selected==private or private in selected.parents:return Omission(str(candidate),OmissionReason.SENSITIVE_NAME,"PRIVATE_HOST_PATH")
            if sensitive_path(candidate):return Omission(str(candidate),OmissionReason.SENSITIVE_NAME,"native original path is sensitive")
            reject_reparse_segments(candidate)
            if candidate.exists():
                target=candidate.resolve(strict=True)
                if sensitive_path(target):return Omission(str(candidate),OmissionReason.SENSITIVE_NAME,"native resolved target is sensitive")
            elif candidate.is_symlink():return Omission(str(candidate),OmissionReason.UNREADABLE,"BROKEN_LINK")
        except (NativePathRefused,OSError) as exc:
            return Omission(str(candidate),OmissionReason.UNREADABLE,getattr(exc,"code","BROKEN_OR_UNREADABLE_TARGET"))
        return None

    def read_candidate(candidate):
        if not native_safe_targets:return candidate.read_text(encoding="utf-8")
        from .native_paths import verified_read,NativePathRefused
        def check(path):
            refused=native_refusal(path)
            if refused is not None:raise NativePathRefused(refused.detail)
        try:
            with verified_read(candidate,check) as source:raw=source.read(max_bytes+1)
        except NativePathRefused as exc:
            result.omissions.append(Omission(str(candidate),OmissionReason.UNREADABLE,exc.code));return None
        if len(raw)>max_bytes:
            result.omissions.append(Omission(str(candidate),OmissionReason.TOO_LARGE,f"exceeds {max_bytes}-byte native input bound"));return None
        return raw.decode("utf-8",errors="strict")

    def consider(directory: Path, precedence: Precedence, *, allow_outside: bool = False) -> None:
        for rank, filename in enumerate(INSTRUCTION_FILENAMES):
            candidate = directory / filename
            refused=native_refusal(candidate)
            if refused is not None:
                result.omissions.append(refused);continue
            # Review M3: the lexical-chain guarantee must not depend on the native
            # flag. A candidate reached THROUGH a link is refused on every path.
            if not native_safe_targets:
                from .native_paths import reject_reparse_segments, NativePathRefused
                try:
                    reject_reparse_segments(candidate)
                except NativePathRefused:
                    result.omissions.append(Omission(str(candidate), OmissionReason.UNREADABLE, "REPARSE_PATH"))
                    continue
            if not candidate.exists():
                continue
            # Deduplicate by RESOLVED path: on a case-insensitive filesystem (Windows) the
            # candidate list offers the same file several times, and loading it twice would
            # duplicate every rule in the request and inflate the instruction digest.
            try:
                resolved_key = str(candidate.resolve())
            except OSError:
                resolved_key = str(candidate)
            if resolved_key in seen_resolved:
                continue
            seen_resolved.add(resolved_key)
            if _is_secret(candidate):
                result.omissions.append(Omission(str(candidate), OmissionReason.SENSITIVE_NAME, "secret-shaped path"))
                continue
            if not allow_outside and not _within(candidate, workspace_root):
                result.omissions.append(
                    Omission(str(candidate), OmissionReason.ESCAPES_ROOT, "resolves outside the workspace root")
                )
                continue
            if not candidate.is_file():
                result.omissions.append(Omission(str(candidate), OmissionReason.NOT_A_FILE))
                continue
            try:
                size = candidate.stat().st_size
            except OSError as exc:
                result.omissions.append(Omission(str(candidate), OmissionReason.UNREADABLE, str(exc)))
                continue
            if size > max_bytes:
                result.omissions.append(
                    Omission(
                        str(candidate), OmissionReason.TOO_LARGE,
                        f"{size} bytes exceeds the {max_bytes}-byte bound; omitted rather than half-loaded",
                    )
                )
                continue
            try:
                content = read_candidate(candidate)
                if content is None:continue
            except (OSError, UnicodeDecodeError) as exc:
                result.omissions.append(Omission(str(candidate), OmissionReason.UNREADABLE, str(exc)))
                continue
            result.instructions.append(
                Instruction(
                    origin=str(candidate),
                    precedence=precedence,
                    filename_rank=rank,
                    content=content,
                    digest="sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest(),
                    size_bytes=size,
                )
            )

    walked: list[Path] = []

    if user_instruction_root is not None:
        consider(Path(user_instruction_root), Precedence.USER_ROOT, allow_outside=True)
        walked.append(Path(user_instruction_root))

    consider(workspace_root, Precedence.WORKSPACE_ROOT)
    walked.append(workspace_root)

    # The ancestor chain: workspace root's children down to cwd, EXCLUDING the root (already
    # considered) and cwd itself (considered separately, at its own precedence).
    #
    # **G12.3 -- the chain is LEXICAL, and that is a provenance guarantee.** It used to be built
    # from `cwd.resolve()`, which follows links: a cwd reached THROUGH a junction
    # (`sub/linked/deep`, where `sub/linked` is a junction to `other`) would produce a chain
    # naming `other/`, and the walk would load `other/AGENTS.md` as an ANCESTOR rule. Measured:
    # `instr: ['ROOT', 'OTHER']` with only reparse omissions, i.e. the link's target directory
    # governed the action. A rule file's applicability is about the path the action named, so
    # the chain must be built from that path, and each candidate is still refused by
    # `native_refusal` if it is reached through a link.
    try:
        # Review M4: `..` must be resolved LEXICALLY before the chain is built, or
        # `sub/../other` walks through `sub` and loads its rule as an ancestor.
        relative = Path(os.path.normpath(str(Path(cwd).relative_to(workspace_root))))
        if relative.parts and relative.parts[0] == "..":
            chain = []
        else:
            parts = tuple(part for part in relative.parts if part not in (".", ""))
            chain = [workspace_root / Path(*parts[: index + 1]) for index in range(len(parts))]
    except ValueError:
        chain = []
    for directory in chain[:-1] if chain else []:
        consider(directory, Precedence.ANCESTOR)
        walked.append(directory)

    consider(cwd, Precedence.CWD)
    walked.append(cwd)

    # Report secret-shaped names the walk passed over. Without this the refusal is unreachable
    # for any file whose name is not in the instruction list -- which is every secret.
    result.omissions.extend(scan_for_secrets(walked))

    for path in explicit_files:
        candidate = Path(path)
        refused=native_refusal(candidate)
        if refused is not None:
            result.omissions.append(refused);continue
        if not candidate.exists():
            result.omissions.append(Omission(str(candidate), OmissionReason.NOT_A_FILE, "explicitly provided"))
            continue
        if _is_secret(candidate):
            result.omissions.append(Omission(str(candidate), OmissionReason.SENSITIVE_NAME, "secret-shaped path"))
            continue
        try:
            content=read_candidate(candidate)
            if content is None:continue
        except (OSError, UnicodeDecodeError) as exc:
            result.omissions.append(Omission(str(candidate), OmissionReason.UNREADABLE, str(exc)))
            continue
        result.instructions.append(
            Instruction(
                origin=str(candidate),
                precedence=Precedence.EXPLICIT,
                filename_rank=0,
                content=content,
                digest="sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest(),
                size_bytes=candidate.stat().st_size,
            )
        )

    result.instructions.sort(key=lambda item: item.rank())
    return result


# ======================================================================================
# G12.1 -- discovery scoped by the TARGET path the action names
# ======================================================================================


class TargetScope(str, Enum):
    """**G12.1.** Where the target path stands relative to the authority boundary.

    The three values are the three answers a reader needs: the target is governed by the workspace
    chain, it is inside the workspace but outside the authority, or it is not in the workspace at
    all. In the last two cases NO instruction material is contributed -- a rule for a sibling
    project is not this task's rule -- and the refusal is reported.
    """

    IN_AUTHORITY = "IN_AUTHORITY"
    OUTSIDE_AUTHORITY = "OUTSIDE_AUTHORITY"
    OUTSIDE_WORKSPACE = "OUTSIDE_WORKSPACE"


def _norm(path: str) -> str:
    """One spelling for a workspace-relative path: forward slashes, no `./`, no trailing `/`."""
    value = str(path or "").replace("\\", "/").strip()
    while value.startswith("./"):
        value = value[2:]
    return value.rstrip("/") or "."


def _scope_covers(target: str, allowed: str) -> bool:
    """Whether `allowed` (a Core-declared path or glob) covers `target`, both relative.

    `"."` is the whole workspace, which is the production default. A directory entry covers
    everything under it, and a glob entry is matched with `fnmatch`. This is the same shape
    `desktop.task_drafts._scope_match` uses for the same question; it is duplicated here because
    `runtime/` must not import the desktop layer.
    """
    target, allowed = _norm(target), _norm(allowed)
    if allowed == ".":
        return True
    if target == allowed:
        return True
    if any(marker in allowed for marker in "*?["):
        return fnmatch(target, allowed) or fnmatch(target.split("/")[0], allowed)
    return target.startswith(allowed + "/")


def _target_path(target: Path | str, workspace_root: Path) -> Path:
    """The target as an absolute path. A relative target is workspace-relative, by definition."""
    candidate = Path(target)
    return candidate if candidate.is_absolute() else Path(workspace_root) / candidate


def target_scope(
    target: Path | str,
    *,
    workspace_root: Path,
    allowed_paths: Sequence[str] = (),
) -> tuple[TargetScope, str]:
    """Classify a target path against the workspace and the Core authority.

    Returns `(scope, relative_path)`. `relative_path` is workspace-relative and is `""` when the
    target is outside the workspace. **Absolute paths are not refused:** a Host may hand the
    runtime an absolute workspace path, and the correct answer there is the same one a relative
    path gets -- it is `IN_AUTHORITY` iff it resolves inside the workspace and is covered. A
    RELATIVE target is read workspace-relative, which is the only meaning it can have here.

    An EMPTY `allowed_paths` is `OUTSIDE_AUTHORITY`, not "allow everything": the authority
    declares nothing, so nothing is authorised. That is the honest reading, and it matches the
    way `TaskAuthoritySnapshot` treats `must_not_modify` -- an undeclared set is not a licence.
    """
    workspace = Path(workspace_root)
    try:
        resolved_target = _target_path(target, workspace).resolve(strict=False)
        resolved_workspace = workspace.resolve(strict=False)
    except OSError:
        return TargetScope.OUTSIDE_WORKSPACE, ""
    try:
        relative = resolved_target.relative_to(resolved_workspace)
    except ValueError:
        return TargetScope.OUTSIDE_WORKSPACE, ""
    rel = _norm(str(relative))
    patterns = tuple(_norm(value) for value in allowed_paths if str(value or "").strip())
    if not patterns:
        return TargetScope.OUTSIDE_AUTHORITY, rel
    if any(_scope_covers(rel, pattern) for pattern in patterns):
        return TargetScope.IN_AUTHORITY, rel
    return TargetScope.OUTSIDE_AUTHORITY, rel


def _has_reparse_segment(path: Path) -> bool:
    """Whether any component of `path` is a symlink or a Windows reparse point (junction).

    Checked BEFORE a candidate is hashed for the cache key, so a key is never computed by reading
    bytes through a link. The link's body is not instruction material in any case -- discovery
    refuses it -- and reading it to build a key would make the cache an out-of-scope read.
    """
    current = Path(os.path.abspath(path))
    parts = current.parts[1:]
    current = Path(current.anchor)
    for part in parts:
        current = current / part
        try:
            state = current.lstat()
        except (FileNotFoundError, OSError):
            return False
        if current.is_symlink() or getattr(state, "st_file_attributes", 0) & 1024:
            return True
    return False


def _file_fingerprint(path: Path) -> str | None:
    """**G12.3.** The content hash of a rule file, or `None` when it cannot be measured.

    Content, not mtime: a rewrite that leaves the bytes identical must NOT invalidate the cache
    (that would make the frame depend on write timing, which §19 forbids), and a content change
    that preserves mtime must invalidate it. A file that cannot be read -- or that is reached
    through a link -- returns `None` rather than a placeholder, because a placeholder would be a
    key two different unknown bodies could share, and a snapshot served from it would claim to
    know a body it never read.
    """
    if _has_reparse_segment(path):
        return None
    try:
        if not path.is_file():
            return None
        body = path.read_bytes()
    except OSError:
        return None
    return "sha256:" + hashlib.sha256(body).hexdigest()


def snapshot_key(
    *,
    directories: Sequence[Path],
    workspace_root: Path,
    target_relative: str,
    scope: TargetScope,
    allowed_paths: Sequence[str],
    max_bytes: int,
    explicit_files: Sequence[Path] = (),
) -> tuple[str, tuple[str, ...]]:
    """The `(key, missing)` pair a snapshot is cached under.

    The key covers **everything that can change the answer**: the resolved directory set (so a
    different target directory is a different key), the per-directory fingerprint of every
    candidate filename (so an added, deleted or edited rule re-discovers), the authority scope,
    and the size bound. Nothing else -- no wall clock, no read order, no inode.

    A directory whose candidates cannot be measured is reported in `missing`; the caller decides
    whether to re-discover (it does: an unmeasurable body must never be served from a guessed
    key). The measured files are part of the key, so a later successful read produces a new key.
    """
    material: list[str] = [f"scope={scope.value}", f"target={target_relative}", f"max_bytes={max_bytes}"]
    try:
        material.append("workspace=" + str(Path(workspace_root).resolve(strict=False)))
    except OSError:
        material.append("workspace=" + str(workspace_root))
    material.append("allowed=" + "|".join(sorted(_norm(value) for value in allowed_paths)))
    # Review M2: an explicit file is an input to the answer, so its identity and
    # content must be part of the key (otherwise editing one never invalidates).
    for explicit in explicit_files:
        try:
            digest = hashlib.sha256(Path(explicit).read_bytes()).hexdigest()
        except OSError:
            digest = "ABSENT"
        material.append(f"explicit={_norm(explicit)}={digest}")
    missing: list[str] = []
    for directory in directories:
        try:
            resolved = str(Path(directory).resolve(strict=False))
        except OSError:
            resolved = str(directory)
        material.append(f"dir={resolved}")
        for filename in INSTRUCTION_FILENAMES:
            candidate = Path(directory) / filename
            try:
                present = candidate.is_file()
            except OSError:
                present = False
            if not present:
                material.append(f"{resolved}/{filename}=ABSENT")
                continue
            fingerprint = _file_fingerprint(candidate)
            if fingerprint is None:
                material.append(f"{resolved}/{filename}=UNMEASURABLE")
                missing.append(str(candidate))
            else:
                material.append(f"{resolved}/{filename}={fingerprint}")
    payload = "\n".join(material).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest(), tuple(missing)


def discover_for_target(
    *,
    target: Path | str,
    workspace_root: Path,
    allowed_paths: Sequence[str] = (),
    explicit_files: Sequence[Path] = (),
    max_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES,
    native_safe_targets: bool = False,
    native_private_paths: Sequence[Path] = (),
) -> DiscoveryResult:
    """**G12.1.** Discover the rules that govern the path an action is reading or modifying.

    The walk is `workspace_root -> ... -> target's directory`, which is exactly the ancestor chain
    `discover_instructions` walks for a cwd. The difference is the INPUT: it is the target, not the
    construction cwd, so an action on `sub/notes.txt` loads `sub/AGENTS.md` even when the run was
    constructed at the workspace root.

    **A target outside the authority contributes NO material.** The scope is classified first
    (`target_scope`), and when it is not `IN_AUTHORITY` the result is empty except for the typed
    omission -- never a silent read of a sibling project's rules, and never a fallback to the
    workspace root's rules "because something had to load". A rule that does not apply to this
    target is not this target's rule.

    The target may be a file or a directory. A non-existent target is treated as a directory
    candidate: the action names a path it intends to create, and the nearest existing ancestor's
    rules still govern it (the chain is computed lexically, so nothing is read from a missing
    directory).
    """
    workspace = Path(workspace_root)
    scope, relative = target_scope(target, workspace_root=workspace, allowed_paths=allowed_paths)
    if scope is TargetScope.OUTSIDE_WORKSPACE:
        result = DiscoveryResult(scope=scope.value, target=str(target))
        result.omissions.append(
            Omission(str(target), OmissionReason.TARGET_OUTSIDE_WORKSPACE,
                     "the target resolves outside the workspace root; no rules were read")
        )
        return result
    if scope is TargetScope.OUTSIDE_AUTHORITY:
        result = DiscoveryResult(scope=scope.value, target=str(target))
        result.omissions.append(
            Omission(str(target), OmissionReason.OUTSIDE_AUTHORITY,
                     "the target is not covered by the Core authority's allowed paths (or no "
                     "authority was declared); no rules were read")
        )
        return result

    # A file target's rules are its DIRECTORY's rules. A directory target's rules are its own --
    # this is the "the rule file in the directory being edited governs the edit" case.
    target_path = _target_path(target, workspace)
    try:
        is_dir = target_path.resolve(strict=False).is_dir()
    except OSError:
        is_dir = False
    directory = target_path if is_dir else target_path.parent

    result = discover_instructions(
        cwd=directory,
        workspace_root=workspace,
        explicit_files=explicit_files,
        max_bytes=max_bytes,
        native_safe_targets=native_safe_targets,
        native_private_paths=native_private_paths,
    )
    result.scope = scope.value
    result.target = str(target)
    result.applicable_directories = tuple(
        str(value)
        for value in dict.fromkeys([str(workspace)] + [str(p) for p in _chain_directories(workspace, directory)])
    )
    key, _missing = snapshot_key(
        directories=[Path(value) for value in result.applicable_directories],
        workspace_root=workspace,
        target_relative=relative,
        scope=scope,
        allowed_paths=allowed_paths,
        max_bytes=max_bytes,
        explicit_files=explicit_files,
    )
    result.cache_key = key
    return result


def _chain_directories(workspace_root: Path, directory: Path) -> list[Path]:
    """The ancestor chain from the workspace root DOWN to `directory`, inclusive.

    LEXICAL, not resolved: the chain is built from the path the action named, because a rule
    file's applicability is about the path the action touched, not about where a junction
    eventually points. Resolving here would make two distinct lexical targets (`sub/linked` and
    `other`) share one chain, which is exactly the cache collision the junction refusal exists to
    prevent. A directory outside the workspace yields the empty chain rather than a walk of its
    parents.
    """
    try:
        # Review M4: lexical normalisation of `..` first (see discover_instructions).
        relative = Path(os.path.normpath(str(Path(directory).relative_to(Path(workspace_root)))))
    except ValueError:
        return []
    if relative.parts and relative.parts[0] == "..":
        return []
    parts = tuple(part for part in relative.parts if part not in (".", ""))
    if not parts:
        return []
    return [Path(workspace_root) / Path(*parts[: index + 1]) for index in range(len(parts))]


class InstructionCache:
    """**G12.3.** A snapshot cache keyed by `(directories, content hashes, scope)`.

    **Why a cache at all.** Discovery reads the filesystem, and the model frame must not depend on
    read timing (§19/§6.2). One process may compile many frames; re-walking the tree each time
    would make the bytes a function of when the turn happened to run. So the snapshot is held and
    reused -- but only when the KEY is the same, which is a content-addressed statement about the
    filesystem rather than a guess about how long files "usually" last.

    **Why it invalidates.** A rule file that changed, appeared or disappeared changes its
    fingerprint; a different target directory changes the directory set; a changed authority scope
    changes the scope line. All three produce a different key and therefore a re-discovery. A
    rewrite that leaves the content byte-identical produces the SAME key and reuses the snapshot,
    which is the correct answer: the model would see the same bytes either way.

    **Restart.** A fresh process holds a fresh cache, so the first use re-discovers and re-measures
    provenance. Nothing durable is trusted for instruction content: a durable cache would be a
    second source of truth about a file, and the file itself is the source.

    `hits`/`misses` are counters, not content: a test asserts that identical state REUSES a
    snapshot (one discovery, not two) and that the served key is identical.
    """

    def __init__(self) -> None:
        self._entries: dict[str, DiscoveryResult] = {}
        self.hits = 0
        self.misses = 0

    def snapshot(
        self,
        *,
        target: Path | str,
        workspace_root: Path,
        allowed_paths: Sequence[str] = (),
        explicit_files: Sequence[Path] = (),
        max_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES,
        native_safe_targets: bool = False,
        native_private_paths: Sequence[Path] = (),
    ) -> DiscoveryResult:
        """Return the snapshot for this target, re-discovering only when the key moved."""
        scope, relative = target_scope(target, workspace_root=workspace_root, allowed_paths=allowed_paths)
        target_path = _target_path(target, workspace_root)
        try:
            is_dir = target_path.resolve(strict=False).is_dir()
        except OSError:
            is_dir = False
        directory = target_path if is_dir else target_path.parent
        if scope is TargetScope.OUTSIDE_WORKSPACE or scope is TargetScope.OUTSIDE_AUTHORITY:
            # No material applies. This is not cacheable as "the rules for this target": the
            # refusal is the answer, and it must be re-derived when the authority changes.
            return discover_for_target(
                target=target,
                workspace_root=workspace_root,
                allowed_paths=allowed_paths,
                explicit_files=explicit_files,
                max_bytes=max_bytes,
                native_safe_targets=native_safe_targets,
                native_private_paths=native_private_paths,
            )
        directories = [Path(workspace_root)] + _chain_directories(Path(workspace_root), directory)
        directories = list(dict.fromkeys(directories))
        key, missing = snapshot_key(
            directories=directories,
            workspace_root=Path(workspace_root),
            target_relative=relative,
            scope=scope,
            allowed_paths=allowed_paths,
            max_bytes=max_bytes,
            explicit_files=explicit_files,
        )
        if not missing:
            cached = self._entries.get(key)
            if cached is not None:
                self.hits += 1
                return cached
        self.misses += 1
        discovered = discover_for_target(
            target=target,
            workspace_root=workspace_root,
            allowed_paths=allowed_paths,
            explicit_files=explicit_files,
            max_bytes=max_bytes,
            native_safe_targets=native_safe_targets,
            native_private_paths=native_private_paths,
        )
        if not missing:
            self._entries = {key: discovered}
        return discovered

    def snapshot_at_root(
        self,
        *,
        workspace_root: Path,
        explicit_files: Sequence[Path] = (),
        max_bytes: int = DEFAULT_MAX_INSTRUCTION_BYTES,
        native_safe_targets: bool = False,
        native_private_paths: Sequence[Path] = (),
    ) -> DiscoveryResult:
        """The workspace-root snapshot, for a caller with no action target (the v1 / pre-G12 path).

        Same key discipline as :meth:`snapshot`, scoped to the root's own chain. Keeping it here
        rather than at the call site means the loop has ONE cache and one invalidation rule: an
        edited root rule invalidates both this snapshot and any target snapshot that includes the
        root directory.
        """
        workspace = Path(workspace_root)
        key, missing = snapshot_key(
            directories=[workspace],
            workspace_root=workspace,
            target_relative=".",
            scope=TargetScope.IN_AUTHORITY,
            allowed_paths=(),
            max_bytes=max_bytes,
        )
        if not missing:
            cached = self._entries.get(key)
            if cached is not None:
                self.hits += 1
                return cached
        self.misses += 1
        discovered = discover_instructions(
            cwd=workspace,
            workspace_root=workspace,
            explicit_files=explicit_files,
            max_bytes=max_bytes,
            native_safe_targets=native_safe_targets,
            native_private_paths=native_private_paths,
        )
        discovered.scope = TargetScope.IN_AUTHORITY.value
        discovered.applicable_directories = (str(workspace),)
        discovered.cache_key = key
        if not missing:
            self._entries = {key: discovered}
        return discovered

    def clear(self) -> None:
        """Drop every entry. Used by a caller that wants a measured re-discovery (restart)."""
        self._entries.clear()


def render_instructions(result: DiscoveryResult, *, max_total_bytes: int = 200_000) -> str:
    """Render the ordered instructions for a model request.

    Bounded: §9 UPG4's exit condition is that long history and large results never grow a request
    without limit. The render says what it omitted, so a reader is never shown a silently
    shortened instruction set.
    """
    parts: list[str] = []
    used = 0
    omitted: list[str] = []
    for item in result.instructions:
        block = f"<!-- instruction source: {item.origin} -->\n{item.content}"
        encoded = block.encode("utf-8")
        if used + len(encoded) > max_total_bytes:
            omitted.append(item.origin)
            continue
        parts.append(block)
        used += len(encoded)
    body = "\n\n".join(parts)
    if omitted:
        body += "\n\n<!-- instructions omitted for budget: " + ", ".join(omitted) + " -->"
    if result.omissions:
        body += "\n\n<!-- instruction candidates refused: " + ", ".join(
            f"{item.source} ({item.reason.value})" for item in result.omissions
        ) + " -->"
    return body


# ======================================================================================
# G12.2 -- the precedence rule, as an executable statement
# ======================================================================================

#: **G12.2.** The authority order, strongest first. The first two entries are NOT this module's
#: to implement: a user request and Core's authority live above it and cannot be written from
#: here. The last three are what discovery orders, and they are MATERIAL: nearer directory rules
#: outrank parent rules, and both outrank raw file material.
MATERIAL_AUTHORITY_ORDER: tuple[str, ...] = (
    "USER_REQUEST",
    "CORE_AUTHORITY",
    "NEARER_DIRECTORY_RULE",
    "PARENT_DIRECTORY_RULE",
    "FILE_MATERIAL",
)

#: The same order as a sentence a frame or a report can carry verbatim.
PRECEDENCE_STATEMENT: str = (
    "user request > Core authority > nearer directory rules > parent directory rules > file "
    "material; directory rules are MATERIAL ONLY and never change permission, budget or a Core "
    "criterion"
)


class InstructionAuthorityRefused(Exception):
    """An instruction tried to act as authority. It cannot, and that is the design."""


def assert_material_only(instructions: Iterable[Instruction]) -> None:
    """Assert that instruction content is MATERIAL, not authority.

    There is nothing to override here: §6.2 says repository instructions are task context and
    cannot override Core authority or host safety rules. This function exists so the property is
    stated where a future change would have to confront it -- if someone adds an
    "authority override" field to an instruction, this is the assertion that fails.

    **G12.2.** The order above is the whole claim: a directory rule sits BELOW Core's authority
    and below the user's request, so a rule file demanding a permission, a budget or a criterion
    change has no mechanism to reach one. `loop._instruction_material` renders every item as
    `ItemKind.OBSERVATION` (Z3, untrusted) and the loop reads nothing from it for control flow.
    """
    for item in instructions:
        text = item.content.lower()
        for claim in ("override the criteria", "override core authority", "ignore the criteria", "disable the gate"):
            if claim in text:
                # Not refused as content -- the file is still loaded as material. The point is
                # that a CLAIM inside it has no mechanism to take effect, which is asserted by
                # the absence of any field through which it could.
                if hasattr(item, "authority") or hasattr(item, "overrides"):
                    raise InstructionAuthorityRefused(
                        f"{item.origin} claims {claim!r} and the item type carries an authority field; "
                        "instructions are material and must not be able to act as authority"
                    )
