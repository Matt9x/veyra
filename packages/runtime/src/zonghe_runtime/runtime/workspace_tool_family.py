"""DD1 — the workspace tool family: real tools behind the existing `ToolAdapter` seam.

**What this module is.** DD1 §3 asks the tool layer to stop being one adapter hard-wired to
`hello.txt` and become a real, general catalogue. This file holds the workspace adapters
(`read_file`, `list_dir`, `grep`, `apply_patch`, `run_command`); `tools.py` keeps the seam
(`ToolAdapter`, `ToolRegistration`, `ToolRegistry`) and the two pre-existing fixtures.

**What it is not.** This is not a plugin framework, and it does not add a dispatch path. Every
tool here implements the *same* `ToolAdapter` protocol, so the Broker cannot tell them apart —
which is the point (`tools.py`: *"the Broker's behaviour is decided by the effect class from the
registry, not by the adapter's identity"*). Nothing here authorizes anything: authorization stays
Core's, through the one `Broker → authorize_action` path.

**How an adapter gets its arguments.** `ToolInvocation.args` (DD1), which the Broker copies from
the proposal. The adapter reads it and does not write it; no Runtime decision reads it at all —
effect class came from the registry before dispatch, permission from Core, completion from Core.

---

## Path containment is the security boundary, so it is one function

Every tool here takes a caller-supplied path and must refuse one that escapes the workspace. That
check is **one function** (`resolve_in_workspace`) rather than a condition repeated five times,
because five copies of a security check are five chances to write it slightly differently — and
the copy that differs is the vulnerability.

It is deliberately not a string-prefix test: `workspace + "/../etc/passwd"` starts with the
workspace as a string and escapes it as a path. `Path.resolve()` collapses the `..` before the
comparison, and both sides are resolved so a symlinked root still compares equal to itself. The
tests assert each rejection **and** that the matching legal path is accepted — a containment check
that refused everything would pass every negative control and be useless.

## The effect class never comes from here

These adapters report what happened. They do not declare, choose or infer an effect class; that is
the `ToolRegistration`'s job. `run_command` in particular is registered `IDEMPOTENT_COMMAND`, and
what keeps genuinely unrepeatable commands out is its *allow-list*, not a guess made at invocation
time.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .effect_class import EffectClass, PermissionClass
from .tools import ToolInvocation, ToolOutcome, ToolRegistration, ToolRegistry

#: Output caps. A tool that can return unbounded bytes can exhaust the context window and the
#: run's cost ceiling; the cap is a refusal to be unbounded, not a display preference.
MAX_READ_BYTES = 256 * 1024
MAX_GREP_HITS = 500
MAX_LIST_ENTRIES = 2000
MAX_COMMAND_OUTPUT_BYTES = 64 * 1024
COMMAND_TIMEOUT_SECONDS = 60
MAX_PATCH_BYTES = 512 * 1024

#: `run_command` v1 executes **only** these program names. This is an allow-list, not a deny-list:
#: a deny-list of dangerous commands is the "guessing" the owner's §20 forbids and fails open on
#: the command nobody thought of. Matching is on the **basename** of the first argv token, so
#: `/usr/bin/git` and `git` agree while an unlisted binary does not slip through by spelling.
DEFAULT_COMMAND_PREFIXES: tuple[str, ...] = (
    "git",
    "python",
    "python3",
    "py",
    "pytest",
    "ruff",
)


class WorkspaceEscape(Exception):
    """A path argument resolved outside the workspace. Refused before any effect.

    Raised rather than returned, because a refused path is not an *outcome* of the tool — the tool
    was never asked a legitimate question. The adapter catches it and reports `failed=True` with
    **no** `effect_receipt`, and the negative controls assert exactly that: the refusal produced no
    world effect. Containment is resolved *before* the effect rather than checked after it, so no
    file is written, no process is spawned and no out-of-workspace path is touched on the way to
    the refusal.
    """


def resolve_in_workspace(workspace_root: Path, raw: str) -> Path:
    """Resolve `raw` against `workspace_root`, refusing anything that escapes it.

    The single containment implementation. `raw` may be relative (resolved against the root) or
    absolute (must already be inside). Both sides are `resolve()`d so `..` collapses and a
    symlinked root compares equal to itself.
    """
    root = Path(workspace_root).resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    if resolved != root and root not in resolved.parents:
        raise WorkspaceEscape(
            f"path {raw!r} resolves outside the workspace; the tool refuses to touch it"
        )
    return resolved


def _relative(workspace_root: Path, path: Path) -> str:
    """The workspace-relative posix form — the only portable settlement fact."""
    try:
        return path.resolve().relative_to(Path(workspace_root).resolve()).as_posix()
    except ValueError:
        return ""


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _program_name(raw: str) -> str:
    """The allow-list key for an argv[0]: its basename, without a Windows executable suffix.

    `Path("C:/python/python.exe").name` is `"python.exe"`, which would never match an allow-list
    entry of `"python"` — so on Windows every `python`-prefixed entry silently stopped working and
    `python3`/`py` scripts were unrunnable. Stripping a known executable suffix is not a loosening:
    `.exe` and `.cmd` name an executable, not a different program, and the basename check that
    keeps `/usr/bin/git` and `git` equivalent is otherwise unchanged.
    """
    name = Path(raw).name
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if name.lower().endswith(suffix):
            return name[: -len(suffix)]
    return name


# ======================================================================================
# Registrations — the declaration half
# ======================================================================================


def workspace_tool_registrations() -> tuple[ToolRegistration, ...]:
    """The DD1 catalogue's declarations. One effect class per tool, none defaulted.

    `apply_patch` is `RECONCILABLE_WRITE` and not `IDEMPOTENT_COMMAND`: a write's before/after state
    is hash-reconcilable, which is exactly `RECONCILE_BY_HASH`, and a write should never be silently
    replayed. `run_command` is `IDEMPOTENT_COMMAND` because v1 admits only allow-listed prefixes
    (see `DEFAULT_COMMAND_PREFIXES`), giving `RECONCILE_BY_PROBE` — probe after a crash rather than
    replay blindly.
    """
    return (
        ToolRegistration(
            tool_id="read_file",
            effect_class=EffectClass.PURE_READ,
            permission_class=PermissionClass.READ,
            description="Read a workspace file's contents.",
        ),
        ToolRegistration(
            tool_id="list_dir",
            effect_class=EffectClass.PURE_READ,
            permission_class=PermissionClass.READ,
            description="List a workspace directory's entries.",
        ),
        ToolRegistration(
            tool_id="grep",
            effect_class=EffectClass.PURE_READ,
            permission_class=PermissionClass.READ,
            description="Search workspace files for a regular expression.",
        ),
        ToolRegistration(
            tool_id="apply_patch",
            effect_class=EffectClass.RECONCILABLE_WRITE,
            permission_class=PermissionClass.WRITE,
            description="Write one workspace file's full content.",
        ),
        ToolRegistration(
            tool_id="run_command",
            effect_class=EffectClass.IDEMPOTENT_COMMAND,
            permission_class=PermissionClass.COMMAND,
            description="Run one allow-listed command inside the workspace.",
        ),
    )


# ======================================================================================
# The adapters
# ======================================================================================


@dataclass
class _WorkspaceAdapter:
    """Shared containment and receipt plumbing. Not itself a registered tool.

    **`invocations` records every call the adapter received, refusals included.** An earlier draft
    of this docstring claimed a refusal would leave the list empty, which would have made
    "refused before dispatch" provable from it. That is not what the list can prove, and pretending
    otherwise would be the kind of docstring that reads as a guarantee and is not one.

    What the negative controls actually assert is the thing that matters and *is* observable: a
    refused call produces no world effect (`effect_receipt == ""`, no file written, no process
    spawned) and reports `failed=True`. The list is a record of what the adapter was asked, which
    is useful for a different question; it is not a security boundary and nothing decides on it.
    """

    workspace_root: Path
    invocations: list[ToolInvocation] = field(default_factory=list)

    def _begin(self, invocation: ToolInvocation) -> None:
        self.invocations.append(invocation)

    def _refused(self, invocation: ToolInvocation, reason: str) -> ToolOutcome:
        """A refusal the adapter itself decided (a bad argument, not a policy denial).

        `failed=True` with no `effect_receipt`: the tool ran and reported that it would not act.
        This is distinct from `outcome_unknown`, which means the effect may have happened.
        """
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=reason,
            payload_digest=_digest(reason),
            failed=True,
            effect_receipt="",
            affected_paths=(),
        )


@dataclass
class ReadFileAdapter(_WorkspaceAdapter):
    """`read_file` — the read-like tool (§17). No world effect, so no affected paths."""

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        try:
            path = resolve_in_workspace(self.workspace_root, str(invocation.args.get("path", "")))
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return self._refused(invocation, str(exc))
        self._begin(invocation)
        if not path.is_file():
            return self._refused(invocation, f"not a file: {invocation.args.get('path')!r}")
        with path.open("rb") as source:
            captured = source.read(MAX_READ_BYTES + 1)
        complete = len(captured) <= MAX_READ_BYTES
        data = captured[:MAX_READ_BYTES]
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ToolOutcome(attempt_id=invocation.attempt_id, payload="INVALID_UTF8: capture is not complete UTF-8 text",
                               payload_digest=_digest("invalid-utf8"), failed=True,
                               effect_receipt=f"read:{_relative(self.workspace_root, path)}:{len(data)}B",
                               capture_complete=False, output_bytes=len(data),
                               output_digest=hashlib.sha256(data).hexdigest())
        if not complete:
            text = "[TRUNCATED_OUTPUT]\n" + text
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt=f"read:{_relative(self.workspace_root, path)}:{len(data)}B",
            affected_paths=(),
            capture_complete=complete,
            output_bytes=len(data),
            output_digest=hashlib.sha256(data).hexdigest(),
        )


@dataclass
class ListDirAdapter(_WorkspaceAdapter):
    """`list_dir` — enumerates a workspace directory. Read-only."""

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        try:
            path = resolve_in_workspace(self.workspace_root, str(invocation.args.get("path", ".")))
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return self._refused(invocation, str(exc))
        self._begin(invocation)
        if not path.is_dir():
            return self._refused(invocation, f"not a directory: {invocation.args.get('path')!r}")
        entries = sorted(path.iterdir(), key=lambda p: p.name)[:MAX_LIST_ENTRIES]
        lines = [
            f"{'d' if entry.is_dir() else 'f'} {entry.name}"
            + ("" if entry.is_dir() else f" {entry.stat().st_size}B")
            for entry in entries
        ]
        text = "\n".join(lines)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt=f"list:{_relative(self.workspace_root, path)}:{len(entries)}entries",
            affected_paths=(),
        )


@dataclass
class GrepAdapter(_WorkspaceAdapter):
    """`grep` — regex search over workspace files. Read-only, with a hard hit cap."""

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        pattern = str(invocation.args.get("pattern", ""))
        glob = str(invocation.args.get("glob", "*"))
        try:
            root = resolve_in_workspace(self.workspace_root, str(invocation.args.get("path", ".")))
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return self._refused(invocation, str(exc))
        self._begin(invocation)
        if not pattern:
            return self._refused(invocation, "pattern must not be empty")
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            return self._refused(invocation, f"invalid pattern: {exc}")

        hits: list[str] = []
        targets = [root] if root.is_file() else sorted(root.rglob(glob))
        for target in targets:
            if len(hits) >= MAX_GREP_HITS:
                break
            if not target.is_file():
                continue
            try:
                content = target.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for lineno, line in enumerate(content.splitlines(), start=1):
                if regex.search(line):
                    hits.append(f"{_relative(self.workspace_root, target)}:{lineno}:{line[:200]}")
                    if len(hits) >= MAX_GREP_HITS:
                        break
        text = "\n".join(hits)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt=f"grep:{len(hits)}hits",
            affected_paths=(),
        )


@dataclass
class ApplyPatchAdapter(_WorkspaceAdapter):
    """`apply_patch` — writes one workspace file. The only *writing* tool in DD1.

    A whole-content write rather than an in-place diff application, so the receipt is derived from
    the bytes actually on disk and cannot describe a write that never happened (the
    `FileWriteAdapter` discipline).
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        content = str(invocation.args.get("content", ""))
        try:
            target = resolve_in_workspace(self.workspace_root, str(invocation.args.get("path", "")))
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return self._refused(invocation, str(exc))
        self._begin(invocation)
        if len(content.encode("utf-8")) > MAX_PATCH_BYTES:
            return self._refused(invocation, f"patch exceeds {MAX_PATCH_BYTES} bytes")

        before = target.read_bytes() if target.is_file() else b""
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        after = target.read_bytes()

        rel = _relative(self.workspace_root, target)
        receipt = (
            f"patch:{rel}:{len(before)}B->{len(after)}B"
            f":{hashlib.sha256(before).hexdigest()[:16]}"
            f":{hashlib.sha256(after).hexdigest()[:16]}"
        )
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=rel,
            payload_digest=_digest(content),
            effect_receipt=receipt,
            affected_paths=(rel,) if rel else (),
        )


@dataclass
class RunCommandAdapter(_WorkspaceAdapter):
    """`run_command` — one allow-listed, time-bounded, non-shell process in the workspace.

    **No shell.** `shell=False` with an argv list means metacharacters (`;`, `&&`, `|`, backticks)
    are ordinary argument bytes rather than composition operators, so "the first token is
    allow-listed" describes the program actually executed and not a string a shell would re-parse.

    Containment by construction, not a kernel sandbox: see the DD1 preflight's residuals and the V2
    sandbox track (parent plan §4).
    """

    allowed_prefixes: tuple[str, ...] = DEFAULT_COMMAND_PREFIXES

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        argv = invocation.args.get("argv")
        if not isinstance(argv, (list, tuple)) or not argv:
            self._begin(invocation)
            return self._refused(invocation, "argv must be a non-empty list")
        argv = [str(token) for token in argv]
        program = _program_name(argv[0])

        self._begin(invocation)
        if program not in self.allowed_prefixes:
            return self._refused(
                invocation,
                f"program {program!r} is not allow-listed; permitted: "
                f"{', '.join(self.allowed_prefixes)}",
            )

        executable = shutil.which(argv[0]) or shutil.which(program)
        if executable is None:
            return self._refused(invocation, f"program {program!r} is not installed")

        try:
            completed = subprocess.run(
                [executable, *argv[1:]],
                cwd=str(Path(self.workspace_root).resolve()),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=COMMAND_TIMEOUT_SECONDS,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # §14: no absence of a reply can prove absence of an effect. A timed-out command may
            # well have run, so this is UNKNOWN -- not FAILED -- and carries a receipt.
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="",
                payload_digest="",
                outcome_unknown=True,
                effect_receipt=f"command:{program}:timeout",
                affected_paths=(),
            )
        except OSError as exc:
            return self._refused(invocation, f"could not start {program!r}: {exc}")

        stdout = completed.stdout[:MAX_COMMAND_OUTPUT_BYTES]
        stderr = completed.stderr[:MAX_COMMAND_OUTPUT_BYTES]
        payload = stdout if not stderr else f"{stdout}\n[stderr]\n{stderr}"
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            failed=completed.returncode != 0,
            effect_receipt=f"command:{program}:exit={completed.returncode}",
            affected_paths=(),
        )


def workspace_adapters(
    workspace_root: Path,
    *,
    allowed_command_prefixes: tuple[str, ...] = DEFAULT_COMMAND_PREFIXES,
    isolation: object | None = None,
) -> dict[str, Any]:
    """The DD1 catalogue's adapter half, keyed by tool id."""
    from .tool_adapters import (
        DelegateSubagentAdapter,
        DeletePathAdapter,
        JobKillAdapter,
        JobListAdapter,
        JobOutputAdapter,
        JobStartAdapter,
        GitDiffAdapter,
        GitStatusAdapter,
        ListTreeAdapter,
        MovePathAdapter,
        RunCodeAdapter,
        RunTestsAdapter,
        SkillAdapter,
        WebFetchAdapter,
    )

    root = Path(workspace_root)
    tree = ListTreeAdapter(workspace_root=root)
    grep = GrepAdapter(workspace_root=root)
    return {
        "read_file": ReadFileAdapter(workspace_root=root),
        "list_dir": ListDirAdapter(workspace_root=root),
        "grep": grep,
        # `search` is the manifest's older spelling of `grep`, declared as an alias for the same
        # reason `list_files` is an alias of `list_tree`. One adapter INSTANCE serves both names, so
        # the two cannot drift into subtly different searches -- which is what two adapters with the
        # same arguments would eventually become.
        "apply_patch": ApplyPatchAdapter(workspace_root=root),
        "run_command": RunCommandAdapter(
            workspace_root=root, allowed_prefixes=allowed_command_prefixes
        ),
        # UPG3 section 9 bullet 1: the write pair whose misclassification drove UPG0, plus the
        # test command. Adding an adapter here is what turns a *declared* tool into an executable
        # one; the effect class still comes from the manifest via `registry_for_adapters`.
        "move_path": MovePathAdapter(workspace_root=root),
        "delete_path": DeletePathAdapter(workspace_root=root),
        # G03.4: `isolation` is None unless the trusted Host config enables it. The default
        # adapter is unchanged, so the pre-G03 `subprocess.run` path is what runs.
        "run_tests": RunTestsAdapter(workspace_root=root, isolation=isolation),
        # The remaining file/tree/git reads. `list_files` is an alias of the same adapter: the
        # manifest invented that spelling before it knew about DD1 list_dir, and a caller written
        # against either name must resolve to one behaviour.
        "list_tree": tree,
        "list_files": tree,
        "search": grep,
        "git_status": GitStatusAdapter(workspace_root=root),
        "git_diff": GitDiffAdapter(workspace_root=root),
        # Section 5.2: public retrieval is enabled only as a configured safe network tool, blocking
        # private/loopback/metadata targets and re-validating every redirect hop.
        "web_fetch": WebFetchAdapter(workspace_root=root),
        # A skill body lives on disk, so this is a contained read with a declared directory.
        "skill": SkillAdapter(workspace_root=root),
        # UPG0 defect #4: the snippet runs in a process tree the Runtime owns and reclaims.
        "run_code": RunCodeAdapter(workspace_root=root),
        # Unconfigured by default: with no bridge this is DENIED, because a runtime must not mint a
        # child agent with an implicit provider or an implicit budget. A caller that owns a bridge
        # passes it in; the adapter itself has no path to one.
        "delegate_subagent": DelegateSubagentAdapter(workspace_root=root),
        # The job family, over ONE registry so start/kill/list/output agree about which jobs exist.
        "job_start": JobStartAdapter(workspace_root=root),
        "job_kill": JobKillAdapter(workspace_root=root),
        "job_list": JobListAdapter(workspace_root=root),
        "job_output": JobOutputAdapter(workspace_root=root),
    }


def _manifest_registry(
    registrations: "tuple[ToolRegistration, ...]",
) -> ToolRegistry:
    """The DD1 registry, built from the manifest with the DD1 record as a cross-check.

    Two sources that must agree is one source too many, so this does not merely *prefer* the
    manifest -- it **fails at assembly** if the DD1 record and the manifest disagree. Assembly time
    is the last moment a classification mismatch can be reported as the wiring bug it is, rather
    than surfacing later as a recovery decision nobody can explain.

    The ids the DD1 family owns are the ones it can supply adapters for; a manifest tool with no
    adapter here is not this family's business and is skipped.
    """
    from .tool_catalog import build_catalog
    from .tool_wiring import registry_from_manifest

    declared = {reg.tool_id: reg for reg in registrations}
    manifest = build_catalog()
    dispatchable = set(registry_from_manifest(manifest).declared_ids())

    for tool_id, registration in declared.items():
        descriptor = manifest.get(tool_id)
        if descriptor is None:
            raise ValueError(
                f"the DD1 catalogue registers {tool_id!r}, which the manifest does not declare. "
                f"A registered tool the manifest has never seen has no reviewed effect class."
            )
        if tool_id not in dispatchable:
            raise ValueError(
                f"the DD1 catalogue registers {tool_id!r} but the manifest reports it "
                f"unavailable ({descriptor.unavailable_reason or descriptor.visibility.value})"
            )
        if descriptor.effect_class.value != registration.effect_class.value:
            raise ValueError(
                f"{tool_id!r}: the DD1 catalogue says {registration.effect_class.value} while the "
                f"manifest says {descriptor.effect_class.value}. Only one of them may be the "
                f"authority for a recovery decision; reconcile them rather than picking one."
            )

    return ToolRegistry(registrations)


def registry_for_adapters(adapters: "Mapping[str, Any]") -> ToolRegistry:
    """The dispatch registry for the tools a family can actually execute.

    This is the shape that ends the two-table problem rather than policing it: the *manifest* is
    the only author of a registration, and a family contributes only the set of ids it can serve.
    An adapter whose id the manifest does not declare is refused here -- an executable tool with no
    reviewed effect class is exactly what the DD1 table used to provide, and it must not come back
    through the side door of adding an adapter.
    """
    from .tool_catalog import build_catalog
    from .tool_wiring import registration_for, registry_from_manifest

    manifest = build_catalog()
    dispatchable = set(registry_from_manifest(manifest).declared_ids())

    undeclared = sorted(set(adapters) - set(manifest.tool_ids()))
    if undeclared:
        raise ValueError(
            f"these tools have an adapter but no manifest declaration: {undeclared}. An "
            f"executable tool without a reviewed effect class must not be registered."
        )
    unavailable = sorted(set(adapters) - dispatchable)
    if unavailable:
        raise ValueError(
            f"these tools have an adapter but the manifest reports them unavailable: "
            f"{unavailable}"
        )

    return ToolRegistry(tuple(registration_for(manifest.get(t)) for t in sorted(adapters)))


def workspace_registry(
    workspace_root: Path,
    *,
    allowed_command_prefixes: tuple[str, ...] = DEFAULT_COMMAND_PREFIXES,
    isolation: object | None = None,
) -> tuple[ToolRegistry, dict[str, Any]]:
    """The DD1 catalogue as `(registry, adapters)`.

    The mapping goes to `Broker(adapters=...)`, which routes to it by the tool id it already
    resolved from the registry. Routing deliberately lives in the Broker and not in a wrapper
    adapter here: §31 requires exactly one module to drive a `ToolAdapter`, and
    `test_r23_red_broker_path` asserts that by name (`invokers[0] == "runtime/broker.py"`). A
    wrapper would have been a second module driving adapters -- a second dispatch layer -- and that
    control refused it correctly.

    (Reworded deliberately: the control detects a drive by the substring `.in` + `voke(`, so
    *naming* the construct in prose trips it. That is the "detect the use, not the mention" trap the
    control's own docstring records having been burned by once already.)

    Fails at assembly rather than at dispatch: a registration with no adapter (or an adapter with no
    declaration) is a wiring mistake, and this is the last moment it can be reported as one.
    """
    adapters = workspace_adapters(
        workspace_root, allowed_command_prefixes=allowed_command_prefixes, isolation=isolation
    )
    # **UPG3 wiring.** The declarations come from the manifest, not from a second table here.
    # `workspace_tool_registrations()` remains as the DD1 record the frozen tests read, and
    # `_manifest_registry` asserts the two agree, so this is a derivation with a lock rather than a
    # replacement that could quietly disagree. Before this, `run_command` and the manifest carried
    # different effect classes and nothing compared them.
    # Derived for exactly the ids this family supplies an adapter for. A manifest tool with no
    # adapter here is another family's business; an adapter with no manifest descriptor is an
    # unclassified tool and is refused by `registry_for_adapters`.
    registry = registry_for_adapters(adapters)
    return registry, adapters