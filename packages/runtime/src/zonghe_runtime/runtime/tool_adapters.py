"""UPG3 - the adapters for the tool families the Runtime declared but could not execute.

Plan section 9 UPG3 bullet 1 asks the Native Runtime to reach the Core tool behaviours for
files/search/tree, patch/delete/move, command/git/tests, public fetch/search, job, skill, and
delegate. The tool_catalog manifest declares this whole set, and tool_wiring now makes its effect
classes the ones dispatch actually binds. But a declaration without an adapter is a tool that can
be *classified* and not *executed* -- the UPG3 report listed that as its remaining gap, and this
module closes the part of it that is about the file system and the test command.

**What these adapters are not.** They do not authorize. Effect class came from the registry before
dispatch, permission from Core, completion from Core. Each one reports what happened.

## delete_path and move_path are why section 5.1 mattered

These two are the tools whose *misclassification* drove UPG0: the old call site graded them
PURE_READ, the one class that maps to RETRY_SAFE, so a crashed delete would have been *replayed*.
They are RECONCILABLE_WRITE now, and RECONCILE_BY_HASH is only meaningful if the receipt carries
the hashes that make reconciliation possible. So expected_hash is required and checked **before**
the effect: a mismatch is a refusal with no effect_receipt, not a deletion followed by an apology.
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from .tools import ToolInvocation, ToolOutcome
from .workspace_tool_family import (
    COMMAND_TIMEOUT_SECONDS,
    DEFAULT_COMMAND_PREFIXES,
    MAX_COMMAND_OUTPUT_BYTES,
    WorkspaceEscape,
    _digest,
    _program_name,
    _relative,
    resolve_in_workspace,
)

_HASH_CHARS = 16


def _file_hash(path: Path) -> str:
    """The content hash a caller pins in expected_hash. Empty for a path that is not a file."""
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()[:_HASH_CHARS]


@dataclass
class _GuardedAdapter:
    """Containment plus the refusal shape, shared by these adapters.

    Kept separate from workspace_tool_family._WorkspaceAdapter only because that module is the DD1
    record with its own frozen controls; the behaviour is deliberately identical, and the containment
    implementation is literally the same function rather than a second copy of a security check.
    """

    workspace_root: Path
    invocations: list[ToolInvocation] = field(default_factory=list)

    def _begin(self, invocation: ToolInvocation) -> None:
        self.invocations.append(invocation)

    def _refused(self, invocation: ToolInvocation, reason: str) -> ToolOutcome:
        """failed=True, no effect_receipt: the tool declined and no world effect occurred."""
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=reason,
            payload_digest=_digest(reason),
            failed=True,
            effect_receipt="",
            affected_paths=(),
        )

    def _resolve(self, invocation: ToolInvocation, key: str, default=None):
        raw = invocation.args.get(key, default)
        if raw is None:
            self._begin(invocation)
            return None, self._refused(invocation, key + " is required")
        try:
            return resolve_in_workspace(self.workspace_root, str(raw)), None
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return None, self._refused(invocation, str(exc))


@dataclass
class DeletePathAdapter(_GuardedAdapter):
    """delete_path - removes one workspace file, pinned by the hash the caller expected.

    The hash is checked **before** the effect. That ordering is the whole value of declaring this
    RECONCILABLE_WRITE: the caller states what it believes is there, and a disagreement means the
    world moved under it, which is exactly when deleting would destroy something unintended.

    A directory is refused: rmtree is not a single-file operation and its reconciliation story is
    different, so it is not silently assumed to be the same thing.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        target, refusal = self._resolve(invocation, "path")
        if refusal is not None:
            return refusal
        self._begin(invocation)
        assert target is not None

        if target.is_dir():
            return self._refused(invocation, "delete_path removes files; a directory is refused")
        if not target.exists():
            return self._refused(invocation, "no such path")

        before = _file_hash(target)
        expected = str(invocation.args.get("expected_hash", ""))
        if not expected:
            return self._refused(invocation, "expected_hash is required to delete a file")
        if expected != before:
            return self._refused(
                invocation,
                "expected_hash " + repr(expected) + " does not match the file hash " + repr(before)
                + "; the file changed since the caller looked at it",
            )

        rel = _relative(self.workspace_root, target)
        target.unlink()
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=rel,
            payload_digest=_digest(rel),
            effect_receipt="delete:" + rel + ":" + before,
            affected_paths=(rel,) if rel else (),
        )


@dataclass
class MovePathAdapter(_GuardedAdapter):
    """move_path - renames or moves one workspace file, pinned by expected_hash.

    Both ends are contained. Checking only the source would let a move *write outside* the
    workspace, which is the half of the operation that leaves a mark on disk.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        source, refusal = self._resolve(invocation, "path")
        if refusal is not None:
            return refusal
        destination, refusal = self._resolve(invocation, "new_path")
        if refusal is not None:
            return refusal
        self._begin(invocation)
        assert source is not None and destination is not None

        if not source.is_file():
            return self._refused(invocation, "not a file")

        before = _file_hash(source)
        expected = str(invocation.args.get("expected_hash", ""))
        if not expected:
            return self._refused(invocation, "expected_hash is required to move a file")
        if expected != before:
            return self._refused(
                invocation,
                "expected_hash " + repr(expected) + " does not match the file hash " + repr(before)
                + "; the file changed since the caller looked at it",
            )
        if destination.exists():
            return self._refused(invocation, "destination already exists")

        src_rel = _relative(self.workspace_root, source)
        dst_rel = _relative(self.workspace_root, destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
        after = _file_hash(destination)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=dst_rel,
            payload_digest=_digest(dst_rel),
            effect_receipt="move:" + src_rel + "->" + dst_rel + ":" + before + "->" + after,
            affected_paths=tuple(p for p in (src_rel, dst_rel) if p),
        )


@dataclass
class RunTestsAdapter(_GuardedAdapter):
    """run_tests - an ordered list of allow-listed commands aggregated into ONE outcome.

    Declared UNKNOWN in the manifest, which is the honest class: nobody declared these commands
    repeatable, so recovery demands a human rather than a probe. The adapter does not reclassify
    that at invocation time -- the class came from the registry before dispatch.

    **Every command runs, and the aggregate reports the worst exit.** Stopping at the first failure
    would hide the rest of the suite behind the first red. The per-command exits are kept in the
    payload, because the UPG0 finding was that an aggregate silently loses the exit code the check
    was written against.

    **No shell.** Same reasoning as run_command: argv lists, so a metacharacter is data.
    """

    allowed_prefixes: tuple[str, ...] = DEFAULT_COMMAND_PREFIXES
    timeout_s: int = COMMAND_TIMEOUT_SECONDS
    #: G03.4, default OFF. `None` is the pre-G03 behaviour byte-for-byte. A configured
    #: `ProcessIsolation` runs the commands in the staged AppContainer instead; it never falls
    #: back to the host path when the boundary cannot be proved.
    isolation: object | None = None

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        commands = invocation.args.get("commands")
        if not isinstance(commands, (list, tuple)) or not commands:
            self._begin(invocation)
            return self._refused(invocation, "commands must be a non-empty list")

        try:
            cwd = resolve_in_workspace(self.workspace_root, str(invocation.args.get("cwd", ".")))
        except WorkspaceEscape as exc:
            self._begin(invocation)
            return self._refused(invocation, str(exc))
        self._begin(invocation)

        timeout = int(invocation.args.get("timeout_s") or self.timeout_s)
        if self.isolation is not None:
            return self._invoke_isolated(invocation, commands, cwd, timeout)
        lines: list[str] = []
        worst = 0
        for argv in commands:
            if not isinstance(argv, (list, tuple)) or not argv:
                return self._refused(invocation, "each command must be a non-empty argv list")
            argv = [str(token) for token in argv]
            program = _program_name(argv[0])
            if program not in self.allowed_prefixes:
                return self._refused(
                    invocation,
                    "command " + repr(program) + " is not allow-listed; permitted: "
                    + repr(sorted(self.allowed_prefixes)),
                )
            try:
                completed = subprocess.run(
                    argv,
                    cwd=str(cwd),
                    shell=False,
                    capture_output=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return ToolOutcome(
                    attempt_id=invocation.attempt_id,
                    payload="timeout after " + str(timeout) + "s running " + repr(argv),
                    payload_digest=_digest("timeout"),
                    outcome_unknown=True,
                    effect_receipt="run_tests:timeout:" + program,
                    affected_paths=(),
                )
            except OSError as exc:
                return self._refused(invocation, "could not run " + repr(program) + ": " + str(exc))

            stdout = completed.stdout[:MAX_COMMAND_OUTPUT_BYTES].decode("utf-8", errors="replace")
            stderr = completed.stderr[:MAX_COMMAND_OUTPUT_BYTES].decode("utf-8", errors="replace")
            lines.append("$ " + " ".join(argv))
            lines.append("exit(" + str(completed.returncode) + ")")
            if stdout:
                lines.append(stdout)
            if stderr:
                lines.append("stderr:")
                lines.append(stderr)
            if completed.returncode != 0:
                worst = completed.returncode

        payload = "\n".join(lines)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            failed=worst != 0,
            effect_receipt="run_tests:" + str(len(commands)) + "commands:worst=" + str(worst),
            affected_paths=(),
        )

    def _invoke_isolated(self, invocation: ToolInvocation, commands, cwd: Path, timeout: int) -> ToolOutcome:
        """Run every command in the staged container. A refusal is never a fallback.

        The workspace is not modified: the child sees a materialized copy, and only the copy's
        `results/` directory is writable. That is deliberate for `run_tests` (a verification
        command must not edit the tree it verifies) and is named as the scope of this wiring.
        """
        from .process_isolation import IsolationError

        relative = _relative(self.workspace_root, cwd)
        try:
            run = self.isolation.run(self.workspace_root, commands, relative or ".", timeout)
        except IsolationError as exc:
            return self._refused(invocation, f"process isolation: {exc}")
        lines: list[str] = []
        for entry in run.receipt.get("commands", []):
            lines.append("$ " + " ".join(entry["argv"]))
            lines.append("exit(" + str(entry["exit"]) + ")")
        stdout = run.stdout.decode("utf-8", errors="replace")
        stderr = run.stderr.decode("utf-8", errors="replace")
        if stdout:
            lines.append(stdout)
        if stderr:
            lines.append("stderr:")
            lines.append(stderr)
        payload = "\n".join(lines)
        if run.execution_error:
            reason = run.execution_error
        elif run.cancelled:
            reason = "CANCELLED"
        elif run.timed_out:
            reason = "TIMEOUT"
        elif run.output_truncated:
            reason = "OUTPUT_LIMIT"
        elif not run.reclaimed or run.survivors != 0:
            reason = "RECLAIM_UNKNOWN"
        elif run.exit_code is None:
            reason = "EXIT_UNKNOWN"
        else:
            reason = ""
        if reason:
            payload = (payload + "\n" if payload else "") + reason
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload=payload,
                payload_digest=_digest(payload),
                outcome_unknown=True,
                effect_receipt="run_tests:isolated:" + ("timeout" if run.timed_out else "unknown:" + reason),
                affected_paths=(),
                capture_complete=False,
            )
        worst = run.exit_code or 0
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            failed=worst != 0,
            effect_receipt="run_tests:isolated:" + str(len(commands)) + "commands:worst=" + str(worst),
            affected_paths=(),
        )


# ======================================================================================
# Pure reads -- the lowest-risk group, and the one that completes the file family
# ======================================================================================

#: Depth cap for `list_tree`. A tree walk of an unbounded directory is an unbounded response,
#: which is the shape section 5.1 rules out for a tool result.
MAX_TREE_DEPTH = 8
MAX_TREE_ENTRIES = 2000
MAX_GIT_OUTPUT_BYTES = 64 * 1024


@dataclass
class ListTreeAdapter(_GuardedAdapter):
    """list_tree - a depth-bounded recursive listing of one workspace directory.

    `depth` is clamped rather than trusted: an argument that asks for an unbounded walk is not a
    legitimate request this tool can serve, and silently honouring it would turn a read into the
    unbounded response the output caps exist to prevent. The cap is reported in the receipt, so a
    truncated listing is visible rather than looking like a small directory.

    `list_files` is registered as an alias of this adapter: it is the same behaviour under the name
    the manifest originally invented, and a caller written against either spelling must resolve.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        root, refusal = self._resolve(invocation, "path")
        if refusal is not None:
            return refusal
        self._begin(invocation)
        assert root is not None

        if not root.is_dir():
            return self._refused(invocation, "not a directory")

        requested = invocation.args.get("depth")
        try:
            depth = int(requested) if requested is not None else MAX_TREE_DEPTH
        except (TypeError, ValueError):
            return self._refused(invocation, "depth must be an integer")
        if depth < 0:
            return self._refused(invocation, "depth must not be negative")
        clamped = min(depth, MAX_TREE_DEPTH)

        lines: list[str] = []
        truncated = False
        for current, dirnames, filenames in os.walk(root):
            here = Path(current)
            relative_depth = len(here.relative_to(root).parts)
            if relative_depth >= clamped:
                dirnames[:] = []
            dirnames.sort()
            for name in sorted(dirnames):
                lines.append(_relative(self.workspace_root, here / name) + "/")
            for name in sorted(filenames):
                lines.append(_relative(self.workspace_root, here / name))
            if len(lines) >= MAX_TREE_ENTRIES:
                lines = lines[:MAX_TREE_ENTRIES]
                truncated = True
                break

        payload = "\n".join(lines)
        receipt = f"tree:{_relative(self.workspace_root, root)}:{len(lines)}entries"
        if truncated:
            receipt += f":truncated_at_{MAX_TREE_ENTRIES}"
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            effect_receipt=receipt,
            affected_paths=(),
        )


@dataclass
class GitStatusAdapter(_GuardedAdapter):
    """git_status - `git status --porcelain`, run through the same no-shell argv path as
    run_command.

    It declares the shared `git:index` resource, which is what makes the concurrency rule real:
    two git readers are serialised against each other because both read the same index, while two
    file reads of different paths are not. That declaration is the reason these are
    `concurrent_safe` at all.

    A git invocation that fails (not a repository, no git on PATH) is reported as a **failure with
    the command's own stderr**, not as an empty status. An empty status would be indistinguishable
    from a clean tree, which is the "unavailable looks like empty" defect in another costume.
    """

    argv: tuple[str, ...] = ("git", "status", "--porcelain")

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self._begin(invocation)
        return _run_git_read(self.workspace_root, invocation, list(self.argv), receipt="git_status")


@dataclass
class GitDiffAdapter(_GuardedAdapter):
    """git_diff - `git diff`, with the same containment, resource and failure discipline.

    `--no-ext-diff` and `--no-color` because this output is read by a model and a diff driver
    configured in the workspace would otherwise be executed on the way to producing it. That is a
    real execution path, and this tool is declared `PURE_READ` -- so it must not be able to run one.
    """

    argv: tuple[str, ...] = ("git", "diff", "--no-ext-diff", "--no-color")

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self._begin(invocation)
        return _run_git_read(self.workspace_root, invocation, list(self.argv), receipt="git_diff")


def _run_git_read(
    workspace_root: Path,
    invocation: ToolInvocation,
    argv: list[str],
    *,
    receipt: str,
    timeout_s: int = COMMAND_TIMEOUT_SECONDS,
) -> ToolOutcome:
    """One git read, reported with its own exit rather than flattened into empty output."""
    try:
        completed = subprocess.run(
            argv,
            cwd=str(Path(workspace_root).resolve()),
            shell=False,
            capture_output=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=f"timeout after {timeout_s}s running {argv!r}",
            payload_digest=_digest("timeout"),
            outcome_unknown=True,
            effect_receipt=f"{receipt}:timeout",
            affected_paths=(),
        )
    except OSError as exc:
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=f"could not run git: {exc}",
            payload_digest=_digest("oserror"),
            failed=True,
            effect_receipt="",
            affected_paths=(),
        )

    stdout = completed.stdout[:MAX_GIT_OUTPUT_BYTES].decode("utf-8", errors="replace")
    stderr = completed.stderr[:MAX_GIT_OUTPUT_BYTES].decode("utf-8", errors="replace")
    if completed.returncode != 0:
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=f"git exited {completed.returncode}: {stderr or stdout}",
            payload_digest=_digest("git-failed"),
            failed=True,
            effect_receipt="",
            affected_paths=(),
        )
    return ToolOutcome(
        attempt_id=invocation.attempt_id,
        payload=stdout,
        payload_digest=_digest(stdout),
        effect_receipt=f"{receipt}:{len(stdout)}B",
        affected_paths=(),
    )

# ======================================================================================
# Public network reads -- the SSRF boundary, implementation-local
# ======================================================================================

#: Only these content types are accepted. A fetch that returns something else (a binary, an
#: unlabelled stream) is refused rather than decoded hopefully: this tool exists to read text, and
#: "what did we just parse?" is not a question a read-only tool should leave open.
CONTENT_ALLOWLIST: tuple[str, ...] = (
    "text/plain",
    "text/html",
    "text/markdown",
    "application/json",
    "application/xml",
    "text/xml",
)
MAX_FETCH_BYTES = 256 * 1024
FETCH_TIMEOUT_S = 20
MAX_REDIRECTS = 3


class NetworkRefused(Exception):
    """A request that must not go out. Raised **before** any IO.

    Section 5.2 requires that public web retrieval only reaches configured safe network tools and
    that private/metadata addresses and redirect escapes are blocked. A refusal is a *result* of the
    adapter (reported as a failure with no effect receipt), because being asked for a private address
    is an ordinary thing for a model to do, not a crash.
    """


#: The name resolver, indirected so a test can pin what a name resolves to. This is not a
#: convenience: the environment these tests run in resolves EVERY public name into 198.18.0.0/15
#: (RFC 2544, reserved) because of local DNS interception, so a test that depended on real
#: resolution would be asserting this machine's network rather than the guard's behaviour. The
#: production default stays stdlib `gethostbyname`.
_resolve_host: "Callable[[str], str]" = socket.gethostbyname


def _host_is_private(host: str) -> bool:
    """True when a host resolves into a network this tool refuses by default.

    A literal IP is checked directly. A name is resolved, and **a name that does not resolve is
    treated as private (fail closed)**: we cannot prove it is public, and "cannot prove" must not
    become "allowed". This is the same discipline as Core's own guard; it is reimplemented here
    rather than imported because the Runtime does not import the Core package namespace.
    """
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            resolved = _resolve_host(host)
        except OSError:
            return True  # unresolvable -> fail closed
        try:
            literal = ipaddress.ip_address(resolved)
        except ValueError:
            return True
    return (
        literal.is_private
        or literal.is_loopback
        or literal.is_link_local
        or literal.is_reserved
        or literal.is_multicast
        or literal.is_unspecified
    )


def validate_public_url(url: Any) -> str:
    """Refuse a URL that must not be fetched; return the normalized URL.

    Refuses a non-http(s) scheme, a missing host, and a private/loopback/link-local/reserved target.
    There is deliberately **no** override flag: section 5.2 makes the block unconditional for the
    tool surface, so an escape hatch here would be a second policy in the place least able to see it.
    """
    if not isinstance(url, str) or not url.strip():
        raise NetworkRefused("a URL is required")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise NetworkRefused(
            "only http/https may be fetched, got scheme %r" % (parsed.scheme or "(none)")
        )
    if not parsed.hostname:
        raise NetworkRefused("the URL has no host")
    if _host_is_private(parsed.hostname):
        raise NetworkRefused(
            "refusing a private/loopback/link-local target (%s)" % parsed.hostname
        )
    return parsed.geturl()


@dataclass
class WebFetchAdapter(_GuardedAdapter):
    """web_fetch - one public, allow-listed-content, size-bounded HTTP GET.

    **Redirects are followed by hand, and each hop is re-validated.** A redirect to a private
    address is the classic SSRF escape: the first URL passes the check and the server then points at
    metadata. `urllib`'s default redirect handler would follow it without asking, so redirects are
    disabled at the opener and each `Location` is put through `validate_public_url` before the next
    request. The hop count is bounded, so a redirect loop is a refusal rather than a hang.

    The transport is injected for the same reason Core injects it: it makes every branch testable
    without touching the network, which is what lets the private-address and redirect-escape cases be
    real tests rather than mocks of themselves.
    """

    transport: "Callable[..., Any] | None" = None
    timeout_s: int = FETCH_TIMEOUT_S
    max_bytes: int = MAX_FETCH_BYTES

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        raw = invocation.args.get("url")
        self._begin(invocation)
        try:
            target = validate_public_url(raw)
        except NetworkRefused as exc:
            return self._refused(invocation, str(exc))

        try:
            final_url, status, content_type, body, truncated = self._follow(target)
        except NetworkRefused as exc:
            return self._refused(invocation, str(exc))
        except OSError as exc:
            return self._refused(invocation, "the fetch failed: %s" % exc)

        if status >= 400:
            return self._refused(invocation, "the server returned HTTP %d for %s" % (status, final_url))
        if content_type and content_type not in CONTENT_ALLOWLIST:
            return self._refused(
                invocation,
                "content type %r is not readable text (allowed: %s)"
                % (content_type, ", ".join(CONTENT_ALLOWLIST)),
            )

        receipt = "fetch:%s:%dB" % (final_url, len(body))
        if truncated:
            receipt += ":truncated_at_%d" % self.max_bytes
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=body,
            payload_digest=_digest(body),
            effect_receipt=receipt,
            affected_paths=(),
        )

    def _follow(self, target: str) -> "tuple[str, int, str, str, bool]":
        """Follow redirects by hand, re-validating every hop against the public-address rule."""
        current = target
        for _ in range(MAX_REDIRECTS + 1):
            status, headers, body = self._request(current)
            if status in (301, 302, 303, 307, 308):
                location = headers.get("location") or headers.get("Location")
                if not location:
                    raise NetworkRefused("a redirect arrived with no Location header")
                # THE escape this exists to stop: validate the DESTINATION, not just the origin.
                current = validate_public_url(urljoin(current, str(location)))
                continue
            return current, status, headers.get("content-type", "").split(";")[0].strip().lower(), body, self._was_truncated
        raise NetworkRefused("too many redirects (more than %d)" % MAX_REDIRECTS)

    _was_truncated: bool = False

    def _request(self, url: str) -> "tuple[int, dict[str, str], str]":
        sent = self._transport()
        status, headers, raw = sent(url, self.timeout_s, self.max_bytes)
        if isinstance(raw, bytes):
            text = raw[: self.max_bytes].decode("utf-8", errors="replace")
        else:
            text = str(raw)[: self.max_bytes]
        self._was_truncated = len(raw) > self.max_bytes if hasattr(raw, "__len__") else False
        return int(status), dict(headers), text

    def _transport(self):
        if self.transport is not None:
            return self.transport
        return _urllib_get


def _urllib_get(url: str, timeout_s: int, max_bytes: int) -> "tuple[int, dict[str, str], bytes]":
    """The production transport, delegated to `tool_net`.

    The HTTP client lives in its own module because R7 confines `urllib.request` to the provider
    layer, and a structural control enforces that by scanning production source. This tool genuinely
    needs HTTP -- it IS a network tool -- so the honest resolution is a separate, named module with a
    justified exception in that control, not an import hidden where the scanner cannot see it. An
    evasion would keep the control green while destroying what it measures.
    """
    from .tool_net import http_get

    return http_get(url, timeout_s, max_bytes)

#: Where skill bodies are looked for, relative to the workspace. One declared root, so "which
#: directory did that read come from?" is answerable from the source rather than from the call.
SKILL_ROOTS: tuple[str, ...] = (".agents/skills", ".claude/skills", "skills")
MAX_SKILL_BYTES = 128 * 1024


@dataclass
class SkillAdapter(_GuardedAdapter):
    """skill - read one skill's markdown body by name, from a declared root.

    Section 6.3 asks Skills to support progressive disclosure: the catalogue is the *summaries*, and
    the body is loaded on demand. This adapter is the on-demand half.

    **The name is a name, not a path.** It is validated against a conservative character set before
    it is ever joined to a root, because "../../etc/passwd" as a "skill name" is path traversal in
    the one argument this tool takes. After joining, the result goes through the same
    `resolve_in_workspace` containment every other adapter uses -- two checks, because the first is a
    syntax rule about the argument and the second is a containment rule about the result, and they
    fail for different reasons.
    """

    roots: tuple[str, ...] = SKILL_ROOTS
    max_bytes: int = MAX_SKILL_BYTES
    #: Only the host-config package loader populates this map. Entries pin name, package root,
    #: exact SKILL.md path and content digest; server declarations cannot populate it.
    #: D4a: the map is the SAME map Core reads from host.json (`HostConfig.package_skills`).
    #: Core verifies identity, containment and digest before dispatch, and this adapter
    #: verifies the same binding again at the read boundary, so the bytes served hash to the
    #: admitted digest. A workspace copy of the name still refuses
    #: (SKILL_PACKAGE_WORKSPACE_SHADOWED); a name outside the map never reaches this branch
    #: (Core refuses SKILL_NAME_UNAVAILABLE).
    package_skills: dict = field(default_factory=dict)

    def _workspace_hit(self, cleaned: str):
        """True / False / None: whether the WORKSPACE roots resolve `cleaned`.

        Existence only, never a read. Mirrors the roots loop below -- same roots, same
        per-root candidate order, same containment, same `is_file()` test -- and Core's
        `_workspace_skill_hit` mirrors this probe so both layers refuse the same names.
        `None` means the state could not be determined (probe OSError); the caller must
        fail closed, because a workspace copy of the name could be the same-name conflict.
        """
        for root in self.roots:
            for candidate in ("SKILL.md", "%s.md" % cleaned):
                relative = "%s/%s/%s" % (root, cleaned, candidate)
                try:
                    path = resolve_in_workspace(self.workspace_root, relative)
                except WorkspaceEscape:
                    continue
                except OSError:
                    return None
                try:
                    if path.is_file():
                        return True
                except OSError:
                    return None
        return False

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        name = invocation.args.get("name")
        self._begin(invocation)
        if not isinstance(name, str) or not name.strip():
            return self._refused(invocation, "a skill name is required")
        cleaned = name.strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]+", cleaned) or ".." in cleaned:
            return self._refused(
                invocation,
                "a skill name may contain only letters, digits, dot, dash and underscore",
            )

        packaged = self.package_skills.get(cleaned)
        if packaged is not None:
            # D4a package-binding contract: host.json is Core's HostConfig, so every binding
            # in this map was verified by Core's `skill` admission before dispatch (identity,
            # absolute body source contained by the package root, content digest). The adapter
            # does not trust that ordering silently -- it resolves the same binding and
            # re-checks the digest over exactly the bytes it returns. Two states still refuse
            # before any byte is consumed: a workspace copy of the name is a same-name
            # conflict Core also refuses (SKILL_PACKAGE_WORKSPACE_SHADOWED), and a probe
            # OSError leaves the workspace state indeterminate (SKILL_WORKSPACE_STATE_UNAVAILABLE).
            hit = self._workspace_hit(cleaned)
            if hit is True:
                return self._refused(invocation, "SKILL_PACKAGE_WORKSPACE_SHADOWED")
            if hit is None:
                return self._refused(invocation, "SKILL_WORKSPACE_STATE_UNAVAILABLE")
            return self._package_body(invocation, cleaned, packaged)

        for root in self.roots:
            for candidate in ("SKILL.md", "%s.md" % cleaned):
                relative = "%s/%s/%s" % (root, cleaned, candidate)
                try:
                    path = resolve_in_workspace(self.workspace_root, relative)
                except WorkspaceEscape as exc:
                    return self._refused(invocation, str(exc))
                if path.is_file():
                    with path.open("rb") as stream:
                        captured=stream.read(self.max_bytes+1)
                    complete=len(captured)<=self.max_bytes
                    data=captured[:self.max_bytes]
                    try:text=data.decode("utf-8",errors="strict")
                    except UnicodeDecodeError:
                        return ToolOutcome(attempt_id=invocation.attempt_id,payload="INVALID_UTF8 skill capture",payload_digest=_digest("INVALID_UTF8 skill capture"),
                            failed=True,capture_complete=False,output_bytes=len(data),
                            output_digest=hashlib.sha256(data).hexdigest())
                    rel = _relative(self.workspace_root, path)
                    return ToolOutcome(
                        attempt_id=invocation.attempt_id,
                        payload=text,
                        payload_digest=_digest(text),
                        effect_receipt="skill:%s:%dB" % (rel, len(data)),
                        affected_paths=(),
                        capture_complete=complete,output_bytes=len(data),output_digest=hashlib.sha256(data).hexdigest(),
                    )

        return self._refused(
            invocation,
            "no skill named %r was found under %s" % (cleaned, ", ".join(self.roots)),
        )

    @staticmethod
    def _no_links(path: Path) -> None:
        for item in (path, *path.parents):
            if item.is_symlink() or (hasattr(item, "is_junction") and item.is_junction()):
                raise ValueError("SKILL_PACKAGE_REFUSED")

    def _package_body(self, invocation: ToolInvocation, cleaned: str, packaged: dict):
        """Serve the digest-pinned package body Core admitted, or refuse with its exact code.

        Validation mirrors Core's `_package_skill`: absolute package root and body path, no
        traversal/wildcard/drive part, no link in either chain, containment after resolution,
        and the body's sha256 equal to the pinned digest. The digest is the join between the
        two layers: Core admitted bytes hashing to it, and these are the bytes that hash to it.
        """
        if not isinstance(packaged, dict):
            return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
        root_raw = packaged.get("package_root")
        path_raw = packaged.get("path")
        digest_raw = packaged.get("digest")
        extension_id = packaged.get("extension_id")
        if (not all(isinstance(value, str) and value
                    for value in (root_raw, path_raw, digest_raw, extension_id))
                or len(extension_id) > 128
                or not re.fullmatch(r"[A-Za-z0-9._-]+", extension_id)):
            return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
        pinned = digest_raw.removeprefix("sha256:").lower()
        if len(pinned) != 64 or any(ch not in "0123456789abcdef" for ch in pinned):
            return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
        root = Path(root_raw)
        body = Path(path_raw)
        try:
            if not root.is_absolute() or not body.is_absolute():
                return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
            if ".." in body.parts or any(ch in path_raw for ch in "*?["):
                return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
            self._no_links(root)
            self._no_links(body)
            resolved_root = root.resolve(strict=True)
            resolved = body.resolve(strict=True)
            if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
            if resolved.stat().st_size > self.max_bytes:
                return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
            data = resolved.read_bytes()
        except (OSError, ValueError):
            return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
        if hashlib.sha256(data).hexdigest() != pinned:
            return self._refused(invocation, "SKILL_PACKAGE_DIGEST_MISMATCH")
        # The loader caps an approved skill at this same bound, so an admitted body cannot be
        # larger; a larger file here means the map did not come from the loader -- refuse
        # rather than serve a prefix Core never admitted.
        if len(data) > self.max_bytes:
            return self._refused(invocation, "SKILL_PACKAGE_REFUSED")
        complete = True
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ToolOutcome(attempt_id=invocation.attempt_id, payload="INVALID_UTF8 skill capture", payload_digest=_digest("INVALID_UTF8 skill capture"),
                failed=True,capture_complete=False,output_bytes=len(data),
                output_digest=hashlib.sha256(data).hexdigest())
        relative = resolved.relative_to(resolved_root).as_posix()
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt="skill-package:%s:%s:%dB" % (extension_id, cleaned, len(data)),
            affected_paths=(),
            capture_complete=complete,output_bytes=len(data),output_digest=hashlib.sha256(data).hexdigest(),
        )



# ======================================================================================
# run_code -- an owned process TREE, not "a subprocess we promise to clean up"
# ======================================================================================

#: How long a snippet may run. Section 5.2 makes process-tree reclamation mandatory for an
#: authorised command, so a bounded lifetime is part of the tool rather than a caller preference.
RUN_CODE_TIMEOUT_S = 120
RUN_CODE_MAX_OUTPUT_BYTES = 64 * 1024


@dataclass
class RunCodeAdapter(_GuardedAdapter):
    """run_code - run one Python snippet in a process tree the Runtime OWNS and can reclaim.

    Declared `UNKNOWN` in the manifest, which is the honest class: nobody declared a snippet
    repeatable, so recovery demands a human rather than a probe. The adapter does not reclassify that
    at invocation time -- the class came from the registry before dispatch.

    **The ownership ordering is the whole point, and it is UPG0 defect #4.** The old implementation
    called `process.kill()`, which kills the DIRECT child only: a snippet that spawned a detached
    grandchild left it running. The repair is sequence, not a bigger hammer --

        CREATE_SUSPENDED -> assign to an owned job -> resume

    The child must belong to the tree BEFORE it can execute a single instruction, because a snippet
    cannot be trusted not to start a descendant in its first statement. Assigning after `Popen`
    returns is a race the snippet wins.

    **The snippet is a string written to stdin, never an argv token or a shell string.** Passing it
    as `python -c <code>` would put the snippet in the process table where any local user can read
    it, and routing it through a shell would make its metacharacters composition operators. stdin is
    the one channel that is neither.

    Containment here is the owned process tree, NOT a filesystem sandbox: the plan states plainly
    that OS-level file/network isolation is out of scope, so a path check must not be described as
    one. What is enforced is lifetime and reclamation.
    """

    timeout_s: int = RUN_CODE_TIMEOUT_S
    max_bytes: int = RUN_CODE_MAX_OUTPUT_BYTES
    python: str = sys.executable or "python"

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        code = invocation.args.get("code")
        self._begin(invocation)
        if not isinstance(code, str) or not code.strip():
            return self._refused(invocation, "code must be a non-empty string")

        try:
            timeout = int(invocation.args.get("timeout_s") or self.timeout_s)
        except (TypeError, ValueError):
            return self._refused(invocation, "timeout_s must be an integer")
        if timeout <= 0:
            return self._refused(invocation, "timeout_s must be positive")

        tree = _OwnedProcessTree()
        try:
            stdout, stderr, exit_code = tree.run(
                [self.python, "-"],
                cwd=str(Path(self.workspace_root).resolve()),
                stdin_text=code,
                timeout_s=timeout,
                max_bytes=self.max_bytes,
            )
        except _TreeTimedOut:
            # UNKNOWN, not failure: the snippet may have had its effect before the deadline. Section
            # 14 -- no absence of a response proves absence of an effect. The tree IS reclaimed, so
            # the receipt says what happened to the process even though the outcome is unproven.
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="run_code exceeded %ds and its process tree was reclaimed" % timeout,
                payload_digest=_digest("run_code-timeout"),
                outcome_unknown=True,
                effect_receipt="run_code:timeout:%s" % tree.receipt(),
                affected_paths=(),
            )
        except OSError as exc:
            return self._refused(invocation, "the snippet could not be started: %s" % exc)

        payload = stdout if not stderr else stdout + "\nstderr:\n" + stderr
        receipt = "run_code:exit(%d):%s" % (exit_code, tree.receipt())
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            failed=exit_code != 0,
            effect_receipt=receipt,
            affected_paths=(),
        )

class _TreeTimedOut(Exception):
    """The snippet exceeded its deadline. The tree has already been reclaimed when this is raised."""


class _OwnedProcessTree:
    """One child process and every descendant it starts, owned so they can all be reclaimed.

    **Two mechanisms, because one of them is unavailable on some platforms.** On Windows the owned
    Job Object is the real thing: `TerminateJobObject` kills descendants the Runtime never saw, and
    a detached grandchild is included. Elsewhere the best available is killing the process GROUP,
    which covers the ordinary case and is reported as what it is rather than silently equated with
    the job. The receipt names which mechanism was used, so a reader can tell a proven reclamation
    from an attempted one.
    """

    def __init__(self) -> None:
        self._process: "subprocess.Popen[bytes] | None" = None
        self._job: Any = None
        self._mechanism = "none"
        self._reclaimed = False
        self._owned_reclamation: bool | None = None

    def run(
        self,
        argv: "list[str]",
        *,
        cwd: str,
        stdin_text: str,
        timeout_s: int,
        max_bytes: int,
    ) -> "tuple[str, str, int]":
        """Start, wait bounded, and always reclaim. Returns `(stdout, stderr, exit_code)`."""
        self._start(argv, cwd=cwd)
        try:
            out, err = self._communicate(stdin_text, timeout_s=timeout_s, max_bytes=max_bytes)
        except subprocess.TimeoutExpired:
            self.reclaim()
            raise _TreeTimedOut() from None
        except BaseException:
            # Any other failure still must not leak the tree -- a caller that sees an exception has
            # no way to reclaim what it never received a handle to.
            self.reclaim()
            raise
        # Reclaimed on the SUCCESS path too: a snippet that returns while a detached grandchild it
        # started is still running must not leak that grandchild.
        self.reclaim()
        return out, err, self._process.returncode if self._process else -1

    def _start(self, argv: "list[str]", *, cwd: str, env: "dict[str,str] | None" = None,
               require_owned: bool = False) -> None:
        kwargs: "dict[str, Any]" = {
            "cwd": cwd,
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
        }
        if env is not None:kwargs["env"]=dict(env)
        job = _create_job_object()
        if require_owned and os.name == "nt" and job is None:
            raise RuntimeError("OWNED_PROCESS_TREE_UNAVAILABLE")
        if os.name == "posix":
            # Group reclamation requires a session owned by this child.
            kwargs["start_new_session"] = True
        if job is not None:
            # Suspend FIRST: the child must not execute an instruction before it belongs to us, or
            # it can spawn a descendant in the window between Popen returning and assign().
            kwargs["creationflags"] = _CREATE_SUSPENDED
        try:
            self._process = subprocess.Popen(argv, **kwargs)
        except BaseException:
            if job is not None:
                _close_job(job)
            raise

        if job is not None:
            try:
                _assign_job(job, self._process.pid)
                _resume_process(self._process.pid)
            except BaseException:
                self._process.kill()
                _close_job(job)
                raise
            self._job = job
            self._mechanism = "job_object"
        elif kwargs.get("start_new_session") and hasattr(os, "killpg"):
            self._mechanism = "process_group"
        else:
            self._mechanism = "direct_child_only"

    def _communicate(self, stdin_text: str, *, timeout_s: int, max_bytes: int) -> "tuple[str, str]":
        assert self._process is not None and self._process.stdin is not None
        out, err = self._process.communicate(input=stdin_text.encode("utf-8"), timeout=timeout_s)
        return (
            out[:max_bytes].decode("utf-8", errors="replace"),
            err[:max_bytes].decode("utf-8", errors="replace"),
        )

    def reclaim(self) -> None:
        """Kill the child AND its descendants. Idempotent, and honest about the mechanism."""
        if self._reclaimed or self._process is None:
            return
        self._reclaimed = True
        if self._job is not None:
            _terminate_job(self._job)
            _close_job(self._job)
        elif self._mechanism == "process_group":
            try:
                os.killpg(self._process.pid, signal.SIGKILL)
            except (OSError, ProcessLookupError):
                pass
        if self._process.poll() is None:
            self._process.kill()
        try:
            self._process.wait(timeout=5)
        except Exception:  # noqa: BLE001 - reclamation already happened; this is bookkeeping
            pass

    @property
    def ownership_mechanism(self) -> str:
        return "windows_job" if self._mechanism == "job_object" else self._mechanism

    @property
    def reclaimed_known(self) -> bool:
        return self._owned_reclamation is True

    def reclaim_owned(self) -> bool:
        """Native-only checked cleanup. Failed OS calls retain uncertainty."""
        if self._owned_reclamation is not None:
            return self._owned_reclamation
        self._owned_reclamation = False
        if self._process is None:
            return False
        contained = False
        try:
            if self._job is not None:
                kernel = _kernel32()
                if kernel is not None:
                    terminated = bool(kernel.TerminateJobObject(self._job, 1))
                    closed = bool(kernel.CloseHandle(self._job))
                    if closed:
                        self._job = None
                    contained = terminated and closed
            elif self._mechanism == "process_group":
                # Native _start requires start_new_session, so the group ID is
                # the owned child's PID even after that child has exited.
                try:
                    os.killpg(self._process.pid, signal.SIGKILL)
                    contained = True
                except ProcessLookupError:
                    contained = True
            if self._process.poll() is None:
                self._process.kill()
            self._process.wait(timeout=5)
            self._owned_reclamation = bool(contained and self._process.poll() is not None)
        except (OSError, subprocess.TimeoutExpired):
            self._owned_reclamation = False
        self._reclaimed = self._owned_reclamation
        return self._owned_reclamation

    def receipt(self) -> str:
        """What was reclaimed and by which mechanism -- the reader must be able to tell."""
        return "tree=%s:reclaimed=%s" % (self._mechanism, self._reclaimed)

# -- the Windows job-object shim -------------------------------------------------------
#
# Mirrors Core's `process_tree` rather than importing it: the Runtime does not import the Core
# package namespace, and this is the only Windows-specific code the tool layer needs.

_CREATE_SUSPENDED = 0x00000004
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


class _IO_COUNTERS(ctypes.Structure):
    """The `IO_COUNTERS` block inside `JOBOBJECT_BASIC_LIMIT_INFORMATION`."""

    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_ulong),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_ulong),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_ulong),
        ("SchedulingClass", ctypes.c_ulong),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9


def _kernel32():
    """The Win32 handle, or None off Windows / when ctypes cannot load it."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        return kernel32
    except Exception:  # noqa: BLE001 - absence of the shim degrades to the group fallback
        return None


def _create_job_object():
    """An owned job limited to KILL_ON_JOB_CLOSE, or None when the platform has none.

    **The limit is set explicitly, and setting it is the whole point.** A job created without
    `SetInformationJobObject` looks identical and behaves differently: closing its handle does NOT
    kill the assigned processes. That distinction is invisible on every path that terminates
    normally (`_terminate` calls TerminateJobObject first, so the close is a formality) and becomes
    load-bearing exactly when nothing gets to run -- the process is killed, `close()` never runs,
    and only the OS-level limit stands between a detached grandchild and an orphan.

    Measured, not assumed: a job built WITHOUT this call leaked a detached grandchild when its
    handle closed without a terminate. See `test_upg3_abnormal_exit_job_containment.py`.

    Note what is deliberately NOT set, mirroring Core's own factory: no BREAKAWAY_OK (a child must
    not be able to leave the job), and no ACTIVE_PROCESS limit (legitimate multi-process commands
    must still run).
    """
    kernel32 = _kernel32()
    if kernel32 is None:
        return None
    ctypes.set_last_error(0)
    handle = kernel32.CreateJobObjectW(None, None)
    if not handle:
        return None
    try:
        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ctypes.set_last_error(0)
        if not kernel32.SetInformationJobObject(
            handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            kernel32.CloseHandle(handle)
            return None  # fail closed: a job we cannot bound is not an owned job
    except Exception:  # noqa: BLE001 - same fail-closed reasoning
        try:
            kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            pass
        return None
    return handle


def _assign_job(job, pid: int) -> None:
    kernel32 = _kernel32()
    if kernel32 is None:
        raise OSError("no job-object support on this platform")
    _PROCESS_ALL_ACCESS = 0x1F0FFF
    process_handle = kernel32.OpenProcess(_PROCESS_ALL_ACCESS, False, pid)
    if not process_handle:
        raise OSError("OpenProcess failed for pid %d" % pid)
    try:
        if not kernel32.AssignProcessToJobObject(job, process_handle):
            raise OSError("AssignProcessToJobObject failed for pid %d" % pid)
    finally:
        kernel32.CloseHandle(process_handle)


def _terminate_job(job) -> None:
    kernel32 = _kernel32()
    if kernel32 is not None:
        kernel32.TerminateJobObject(job, 1)


def _close_job(job) -> None:
    kernel32 = _kernel32()
    if kernel32 is not None:
        kernel32.CloseHandle(job)


def _resume_process(pid: int) -> None:
    """Resume every thread of a process started CREATE_SUSPENDED."""
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    ntdll = ctypes.WinDLL("ntdll")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    process_handle = kernel32.OpenProcess(0x1F0FFF, False, pid)
    if not process_handle:
        raise OSError("OpenProcess failed for pid %d while resuming" % pid)
    try:
        # NtResumeProcess resumes all threads; the public ResumeThread API needs the thread handle,
        # which Popen does not expose.
        status = ntdll.NtResumeProcess(wintypes.HANDLE(process_handle))
        if status != 0:
            raise OSError("NtResumeProcess failed with status %d" % status)
    finally:
        kernel32.CloseHandle(process_handle)


# ======================================================================================
# delegate_subagent -- one read-only child, minted only by a configured bridge
# ======================================================================================

#: Keys a brief must NOT carry. A brief that names its own authority is refused **at the tool call**,
#: so the refusal is attributable to the request that made it rather than to a deeper API. The list
#: mirrors the fields `DelegationRequest` deliberately does not have (ADR-0048/ADR-0029): the API
#: constructs the forced read-only profile, so a caller may not supply one.
DELEGATION_FORBIDDEN_BRIEF_KEYS: tuple[str, ...] = (
    "profile",
    "capability",
    "capabilities",
    "permissions",
    "parent_budget",
    "tools",
    "verdict",
)


@dataclass
class DelegateSubagentAdapter(_GuardedAdapter):
    """delegate_subagent - hand ONE read-only work unit to a subagent.

    **The brief is an object, not a string.** Core's `DelegationRequest.brief` is a `dict` with
    `extra="forbid"`, and the manifest originally declared `brief` as a string here. That mismatch would
    have made every real delegation fail at the far end with an argument error the caller could not act
    on, so the manifest was corrected rather than the adapter bending to match it.

    **The model supplies only the brief.** Everything that would be a privilege comes from the injected
    ``bridge``, which the runner owns: the subagent provider, the derived budget slice, and the forced
    read-only profile. This adapter has no path to any of them, which is why the forbidden-key check
    above is a refusal rather than a sanitisation -- a brief that names an authority is not a brief.

    **Unconfigured is DENIED, not unsafe.** With no bridge this returns a refusal carrying no effect
    receipt, because a runtime must never mint a child agent with an implicit provider or an implicit
    budget. That is a different outcome from "the delegation ran and failed", and the payload says so.

    **The result is CANDIDATE EVIDENCE.** The bridge returns a non-authoritative fact and this adapter
    reports it as material. It sets no verdict, no criterion and no terminal state -- section 6.3: a
    child's report is an observation, and the parent's completion is Core's decision.
    """

    bridge: "Callable[[dict[str, Any]], Any] | None" = None

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        brief = invocation.args.get("brief")
        self._begin(invocation)

        if not isinstance(brief, dict) or not brief:
            return self._refused(
                invocation,
                "a delegation brief must be a non-empty object (it is the objective and scope "
                "hints, not a sentence)",
            )

        offending = sorted(key for key in brief if key in DELEGATION_FORBIDDEN_BRIEF_KEYS)
        if offending:
            return self._refused(
                invocation,
                "a delegation brief must not carry %s: the forced read-only profile and the budget "
                "slice are supplied by the runtime, never by the caller" % (", ".join(offending),),
            )

        if self.bridge is None:
            # Unavailable, NOT unsafe. Same distinction Core draws: an unconfigured runtime must not
            # invent a provider or a budget to make the call succeed.
            return self._refused(
                invocation,
                "delegation is not configured for this run (no delegation bridge)",
            )

        try:
            fact = self.bridge(dict(brief))
        except Exception as exc:  # noqa: BLE001 - a refusal is a result, not a crash
            return self._refused(invocation, "the delegation was refused: %s" % exc)

        payload = _delegation_material(fact)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=payload,
            payload_digest=_digest(payload),
            effect_receipt="delegate:%s" % _delegation_identity(fact),
            affected_paths=(),
        )


def _delegation_identity(fact: Any) -> str:
    """A stable label for the receipt: the delegation id when the fact carries one."""
    for name in ("delegation_id", "id", "child_run_id", "child_session_id"):
        value = getattr(fact, name, None)
        if isinstance(value, str) and value:
            return value
    if isinstance(fact, dict):
        for name in ("delegation_id", "id", "child_run_id", "child_session_id"):
            value = fact.get(name)
            if isinstance(value, str) and value:
                return value
    return "unnamed"


def _delegation_material(fact: Any) -> str:
    """Render the returned fact as material text. **Never as a verdict.**

    The child's report is observation, so this deliberately renders whatever the bridge produced
    without inventing a pass/fail reading. A caller that wants a verdict asks Core.
    """
    if isinstance(fact, str):
        return fact
    if isinstance(fact, dict):
        return json.dumps(fact, sort_keys=True, default=str)
    as_material = getattr(fact, "as_material", None)
    if callable(as_material):
        rendered = as_material()
        return rendered if isinstance(rendered, str) else str(rendered)
    return str(fact)




def _spawn_owned_process(argv: "list[str]", *, cwd: str) -> "tuple[Any, Any]":
    """Start one child and put it under an owned job object BEFORE it runs.

    Returns `(process, job_object)`; `job_object` is None off Windows or when the shim is
    unavailable. Shared by `run_code` and the job registry so there is exactly ONE place where the
    suspend -> assign -> resume ordering is expressed: two copies of a security-relevant ordering is
    two chances for one of them to be written slightly differently, and the copy that differs is the
    leak.

    The child is created CREATE_SUSPENDED because it must not execute an instruction before it
    belongs to us -- a program can spawn a descendant in its first statement, and assigning after
    `Popen` returns is a race the child wins.
    """
    kwargs: "dict[str, Any]" = {
        "cwd": cwd,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
    }
    job = _create_job_object()
    if job is not None:
        kwargs["creationflags"] = _CREATE_SUSPENDED
    try:
        process = subprocess.Popen(argv, **kwargs)
    except BaseException:
        if job is not None:
            _close_job(job)
        raise

    if job is not None:
        try:
            _assign_job(job, process.pid)
            _resume_process(process.pid)
        except BaseException:
            process.kill()
            _close_job(job)
            raise
    return process, job


# ======================================================================================
# The four job_* tools, over ONE registry
# ======================================================================================

#: One registry per adapter family, so `job_start` and `job_kill` cannot disagree about which jobs
#: exist. A per-call registry would make every job invisible to every other call, which is the same
#: as having no registry at all.
_SHARED_JOB_REGISTRY: "dict[str, Any]" = {}


def job_registry_for(workspace_root: Any, **kwargs: Any) -> Any:
    """The registry for a workspace. Keyed by resolved path so two sessions do not share jobs."""
    from .jobs import JobRegistry

    key = str(Path(workspace_root).resolve())
    registry = _SHARED_JOB_REGISTRY.get(key)
    if registry is None:
        registry = JobRegistry(workspace_root=Path(workspace_root), **kwargs)
        _SHARED_JOB_REGISTRY[key] = registry
    return registry


def shutdown_jobs_for(workspace_root: Any) -> int:
    """Terminate every job this workspace owns and drop its registry. Returns how many were killed.

    **This is the call that decides whether a job becomes an orphan.** Without it a background job
    outlives the run that started it and no registry can ever reach it again -- which is the failure
    the whole registry exists to prevent, so leaving it uncalled made the ceiling, the TTL and the
    job-object ownership all weaker than they read.

    Wired to `RuntimeSession.close()`, which already carries the same "no orphan child may remain"
    discipline for the Core peer. Disposal must not raise: a shutdown that throws while shutting
    down would abandon the remaining jobs, which is the opposite of its purpose.
    """
    key = str(Path(workspace_root).resolve())
    registry = _SHARED_JOB_REGISTRY.pop(key, None)
    if registry is None:
        return 0
    killed = len([j for j in registry.list() if j["state"] == "RUNNING"])
    try:
        registry.shutdown()
    except Exception:  # noqa: BLE001 - disposal must not raise
        pass
    return killed


@dataclass
class _JobAdapter(_GuardedAdapter):
    """Shared plumbing: the registry, and the typed refusal shape for a `JobsRefused`."""

    registry: "Any | None" = None
    popen_factory: "Any | None" = None
    max_live_jobs: int = 4

    def _registry(self) -> Any:
        if self.registry is not None:
            return self.registry
        return job_registry_for(
            self.workspace_root,
            max_live_jobs=self.max_live_jobs,
            popen_factory=self.popen_factory,
        )

    def _payload(self, invocation: ToolInvocation, record: Any, *, verb: str) -> ToolOutcome:
        text = json.dumps(record, sort_keys=True, default=str)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt="%s:%s" % (verb, record.get("job_id", "?")),
            affected_paths=(),
        )


@dataclass
class JobStartAdapter(_JobAdapter):
    """job_start - launch one allow-listed command as an owned background job.

    Declared NON_IDEMPOTENT_COMMAND: starting a job has a durable side effect, so recovery must not
    replay it. The adapter does not consult that class -- it came from the registry before dispatch.

    Containment is the same allow-list as `run_command`: an argv whose first token is not a permitted
    program is refused. A background job is still an execution the runtime authorises.
    """

    allowed_prefixes: tuple[str, ...] = DEFAULT_COMMAND_PREFIXES

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        argv = invocation.args.get("argv")
        self._begin(invocation)
        if not isinstance(argv, (list, tuple)) or not argv:
            return self._refused(invocation, "argv must be a non-empty list")
        argv = [str(token) for token in argv]
        program = _program_name(argv[0])
        if program not in self.allowed_prefixes:
            return self._refused(
                invocation,
                "command %r is not allow-listed; permitted: %s"
                % (program, sorted(self.allowed_prefixes)),
            )

        cwd = None
        declared_cwd = invocation.args.get("cwd")
        if declared_cwd:
            try:
                cwd = str(resolve_in_workspace(self.workspace_root, str(declared_cwd)))
            except WorkspaceEscape as exc:
                return self._refused(invocation, str(exc))

        from .jobs import JobsRefused

        try:
            record = self._registry().start(argv, cwd=cwd)
        except JobsRefused as exc:
            return self._refused(invocation, str(exc))
        except OSError as exc:
            return self._refused(invocation, "the job could not be started: %s" % exc)
        return self._payload(invocation, record, verb="job_start")


@dataclass
class JobListAdapter(_JobAdapter):
    """job_list - every job this run owns, with its state. Read-only."""

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self._begin(invocation)
        text = json.dumps(self._registry().list(), sort_keys=True, default=str)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=text,
            payload_digest=_digest(text),
            effect_receipt="job_list:%d" % len(self._registry()),
            affected_paths=(),
        )


@dataclass
class JobOutputAdapter(_JobAdapter):
    """job_output - one job's bounded stdout/stderr and its state. Read-only.

    An unknown job id is a REFUSAL rather than an empty result: "no such job" and "the job produced
    nothing" are different facts, and an empty payload would merge them.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        job_id = invocation.args.get("job_id")
        self._begin(invocation)
        if not isinstance(job_id, str) or not job_id:
            return self._refused(invocation, "job_id is required")
        tail = invocation.args.get("max_bytes")
        try:
            tail_bytes = int(tail) if tail is not None else None
        except (TypeError, ValueError):
            return self._refused(invocation, "max_bytes must be an integer")

        from .jobs import JobsRefused

        try:
            record = self._registry().output(job_id, tail_bytes=tail_bytes)
        except JobsRefused as exc:
            return self._refused(invocation, str(exc))
        return self._payload(invocation, record, verb="job_output")


@dataclass
class JobKillAdapter(_JobAdapter):
    """job_kill - terminate one job WHOLE TREE. Non-idempotent, like starting one.

    The effect is UNKNOWN in the sense section 14 means: killing reports that the tree was signalled,
    not that the work did not happen. Nothing here claims the job's effect was undone.
    """

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        job_id = invocation.args.get("job_id")
        self._begin(invocation)
        if not isinstance(job_id, str) or not job_id:
            return self._refused(invocation, "job_id is required")

        from .jobs import JobsRefused

        try:
            record = self._registry().kill(job_id)
        except JobsRefused as exc:
            return self._refused(invocation, str(exc))
        return self._payload(invocation, record, verb="job_kill")
