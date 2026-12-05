"""G02.1 -- the model's proposed write scope, validated before anything confirms it.

Plan §G02.1 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`) and the
frozen design `docs/g01-g22/G02.1-EXPLORATION-FIRST-DESIGN.md`:

    A natural request without declared paths first runs a READ-ONLY discovery admission; the
    model proposes a minimal write scope through a non-authoritative `propose_scope` tool; the
    HOST validates it; the user confirms it; Core mints a NEW authority revision for the write
    run. The discovery revision is never reused as a write permission.

**What this module is.** The one validator for `propose_scope` arguments and the versioned
`DraftProposal` carrier. The SAME validation runs at the tool boundary (the adapter, so a bad
scope is refused before it can even land in a durable result) and at the Host's apply boundary
(`apply_proposal_to_draft`, defense in depth: the Host re-validates what it turns into a draft).

**What this module is not.** It grants nothing. `propose_scope` is `PURE_READ`/proposal-only: no
write, no authority change, no execution. Core remains the only admission authority; a confirmed
proposal becomes a draft whose allowed_paths carry ``origin="model"`` (Core's own vocabulary for
"model-proposed, may not become authority on its own" — the user's confirmation is what makes it
admissible, and Core's `MODEL_AUTHORED_CONDITION` fence still guards the criteria).

Safety invariants enforced here (design §4):

- allowed scopes may not be `"."`, `"*"`, `"**"`, absolute, or contain ``..``;
- a proposal cannot name a path outside the workspace or a protected path;
- non-existent files are refused (a proposal must describe the workspace it read);
- bounded file/check/summary sizes, named at every breach;
- prompt injection in repository content is data: nothing here reads repository content, so an
  injected text cannot add a file to a proposal — only the model's explicit proposal argument
  can, and the user still confirms it.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

#: Proposal format. A loader refuses anything else by name.
PROPOSAL_FORMAT_VERSION = 1

#: Bounds. Every breach is named, never silently truncated.
MAX_PROPOSED_FILES = 12
MAX_PROPOSED_CHECKS = 4
MAX_SUMMARY_BYTES = 2048
MAX_ARGV_ITEMS = 16
MAX_ARG_BYTES = 256

#: The check keys the HOST fills with its own defaults when applying a proposal. The model
#: authors only `argv` and `expected_exit`; everything here is the Host template's, and
#: `check_id`/`criterion_ids` are Host-minted identifiers. Declared next to the code that
#: fills them so a reader of the provenance projection cannot drift from the producer.
HOST_CHECK_DEFAULTS = {
    "cwd": ".",
    "environment_profile": "default",
    "timeout_s": 300,
    "result_match": {},
    "applicable": True,
}
#: The check keys whose content the model proposes. A check field carrying model content is
#: labeled `origin="model"` as a whole: Core's `DraftField` has one origin per field, and the
#: decision-relevant content (the command and its expected exit) is the model's. Core compiles
#: only `value` into a `VerificationCheck` and discards `origin` (authority.py `_build_spec`),
#: so this honest label changes no admission rule; the human confirmation is still required.
MODEL_CHECK_CONTENT_KEYS = ("argv", "expected_exit")


class ProposalRefused(Exception):
    """A typed refusal to validate or load a proposal. `code` is stable and rendered."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ProposedCheck:
    """One verification command the proposal claims will hold after the write run."""

    argv: tuple[str, ...]
    expected_exit: int


@dataclass(frozen=True)
class DraftProposal:
    """The versioned proposal carrier (design §3), digest-pinned like the G04 checkpoint."""

    format_version: int
    proposal_id: str
    task_id: str
    files: tuple[str, ...]
    checks: tuple[ProposedCheck, ...]
    summary: str
    source_refs: tuple[str, ...]
    created_from_run_id: str
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "format_version": self.format_version,
            "proposal_id": self.proposal_id,
            "task_id": self.task_id,
            "files": list(self.files),
            "checks": [{"argv": list(c.argv), "expected_exit": c.expected_exit} for c in self.checks],
            "summary": self.summary,
            "source_refs": list(self.source_refs),
            "created_from_run_id": self.created_from_run_id,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> DraftProposal:
        if not isinstance(value, Mapping):
            raise ProposalRefused("PROPOSAL_MALFORMED", "proposal is not a mapping")
        required = (
            "format_version", "proposal_id", "task_id", "files", "checks", "summary",
            "source_refs", "created_from_run_id", "digest",
        )
        missing = [key for key in required if key not in value]
        if missing:
            raise ProposalRefused("PROPOSAL_MALFORMED", "missing fields: " + ", ".join(missing))
        if value["format_version"] != PROPOSAL_FORMAT_VERSION:
            raise ProposalRefused(
                "PROPOSAL_FORMAT_UNSUPPORTED",
                f"format_version {value['format_version']!r} != {PROPOSAL_FORMAT_VERSION}",
            )
        try:
            checks = tuple(
                ProposedCheck(argv=tuple(str(a) for a in item["argv"]), expected_exit=int(item["expected_exit"]))
                for item in value["checks"]
            )
        except (TypeError, KeyError, ValueError) as exc:
            raise ProposalRefused("PROPOSAL_CHECK_MALFORMED", f"bad checks: {exc}") from None
        proposal = cls(
            format_version=int(value["format_version"]),
            proposal_id=str(value["proposal_id"]),
            task_id=str(value["task_id"]),
            files=tuple(str(f) for f in value["files"]),
            checks=checks,
            summary=str(value["summary"]),
            source_refs=tuple(str(s) for s in value["source_refs"]),
            created_from_run_id=str(value["created_from_run_id"]),
            digest=str(value["digest"]),
        )
        if _canonical_digest(proposal) != proposal.digest:
            raise ProposalRefused(
                "PROPOSAL_DIGEST_MISMATCH", "proposal content does not match its recorded digest"
            )
        return proposal


def _canonical_digest(proposal: DraftProposal) -> str:
    body = proposal.to_dict()
    body.pop("digest")
    return hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def _refuse_bad_scope(path: str) -> None:
    """The scope-shape refusals that do not need the filesystem."""
    if not path or not path.strip() or path != path.strip():
        raise ProposalRefused("PROPOSAL_MALFORMED", f"file entry is empty or padded: {path!r}")
    candidate = Path(path)
    if candidate.is_absolute() or Path(os.path.splitdrive(path)[0] or "") .drive:
        raise ProposalRefused("PROPOSAL_PATH_ABSOLUTE", f"absolute paths are refused: {path!r}")
    if path.replace("\\", "/").startswith("/"):
        raise ProposalRefused("PROPOSAL_PATH_ABSOLUTE", f"root-anchored paths are refused: {path!r}")
    pure = PurePosixPath(path.replace("\\", "/"))
    if ".." in pure.parts:
        raise ProposalRefused("PROPOSAL_PATH_ESCAPE", f"'..' is refused: {path!r}")
    if path.replace("\\", "/") in {".", "*", "**", "./"}:
        raise ProposalRefused("PROPOSAL_PATH_BARE_DOT", f"a whole-repo scope is not a proposal: {path!r}")


def _is_protected(relative: str, protected: Sequence[str]) -> str | None:
    """Return the protected entry that covers `relative`, if any (glob-style entries)."""
    import fnmatch

    normalized = relative.replace("\\", "/")
    for entry in protected:
        pattern = str(entry).replace("\\", "/")
        # A whole-workspace protection covers everything; fnmatch's `*`/`**` do too.
        if pattern in {".", "*", "**"} or normalized == pattern or fnmatch.fnmatch(normalized, pattern):
            return entry
        # A directory protection covers everything under it.
        if normalized.startswith(pattern if pattern.endswith("/") else pattern + "/"):
            return entry
    return None


def validate_proposal(
    *,
    workspace: str | Path,
    files: Iterable[Any],
    checks: Iterable[Any],
    summary: Any,
    protected: Sequence[str] = (),
    max_files: int = MAX_PROPOSED_FILES,
    max_checks: int = MAX_PROPOSED_CHECKS,
    must_exist: bool = True,
) -> tuple[tuple[str, ...], tuple[ProposedCheck, ...], str]:
    """Validate raw proposal arguments. Returns the normalized (files, checks, summary).

    The SAME function guards the tool boundary and the Host's apply boundary; neither caller
    can skip it. Every refusal is typed with a stable code.
    """
    root = Path(workspace).resolve()
    if not isinstance(files, (list, tuple)) or not isinstance(checks, (list, tuple)):
        raise ProposalRefused("PROPOSAL_MALFORMED", "files and checks must be lists")
    if len(files) > max_files:
        raise ProposalRefused("PROPOSAL_TOO_MANY_FILES", f"{len(files)} files > {max_files}")
    if len(checks) > max_checks:
        raise ProposalRefused("PROPOSAL_TOO_MANY_CHECKS", f"{len(checks)} checks > {max_checks}")
    if not isinstance(summary, str) or len(summary.encode("utf-8")) > MAX_SUMMARY_BYTES:
        raise ProposalRefused("PROPOSAL_SUMMARY_TOO_LARGE", "summary missing or over the byte cap")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in files:
        if not isinstance(raw, str):
            raise ProposalRefused("PROPOSAL_MALFORMED", "every file entry must be a string")
        _refuse_bad_scope(raw)
        relative = raw.replace("\\", "/")
        if relative in seen:
            raise ProposalRefused("PROPOSAL_DUPLICATE_FILE", f"duplicate file entry: {raw!r}")
        seen.add(relative)
        target = (root / relative).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            raise ProposalRefused(
                "PROPOSAL_PATH_ESCAPE", f"path resolves outside the workspace: {raw!r}"
            ) from None
        covering = _is_protected(relative, protected)
        if covering is not None:
            raise ProposalRefused(
                "PROPOSAL_PATH_PROTECTED", f"{raw!r} is covered by protected entry {covering!r}"
            )
        if must_exist and not target.is_file():
            raise ProposalRefused("PROPOSAL_PATH_MISSING", f"proposed file does not exist: {raw!r}")
        normalized.append(relative)
    parsed_checks: list[ProposedCheck] = []
    for raw in checks:
        if not isinstance(raw, Mapping) or "argv" not in raw or "expected_exit" not in raw:
            raise ProposalRefused("PROPOSAL_CHECK_MALFORMED", "each check needs argv and expected_exit")
        argv = raw["argv"]
        if not isinstance(argv, (list, tuple)) or not argv or len(argv) > MAX_ARGV_ITEMS:
            raise ProposalRefused("PROPOSAL_CHECK_MALFORMED", "argv must be a non-empty bounded list")
        for arg in argv:
            if not isinstance(arg, str) or not arg or len(arg.encode("utf-8")) > MAX_ARG_BYTES:
                raise ProposalRefused("PROPOSAL_CHECK_MALFORMED", "every argv item must be a bounded string")
        exit_code = raw["expected_exit"]
        if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not -1 <= exit_code <= 255:
            raise ProposalRefused("PROPOSAL_CHECK_MALFORMED", f"expected_exit out of range: {exit_code!r}")
        parsed_checks.append(ProposedCheck(argv=tuple(argv), expected_exit=exit_code))
    return tuple(normalized), tuple(parsed_checks), summary


def build_proposal(
    *,
    task_id: str,
    created_from_run_id: str,
    files: Iterable[Any],
    checks: Iterable[Any],
    summary: str,
    source_refs: Sequence[str] = (),
    workspace: str | Path,
    protected: Sequence[str] = (),
) -> DraftProposal:
    """Validate and seal a proposal: digest over the validated, normalized content."""
    if not task_id or not created_from_run_id:
        raise ProposalRefused("PROPOSAL_MALFORMED", "task/run identity is required")
    norm_files, norm_checks, norm_summary = validate_proposal(
        workspace=workspace, files=files, checks=checks, summary=summary, protected=protected,
    )
    proposal = DraftProposal(
        format_version=PROPOSAL_FORMAT_VERSION,
        proposal_id="proposal-" + os.urandom(8).hex(),
        task_id=task_id,
        files=norm_files,
        checks=norm_checks,
        summary=norm_summary,
        source_refs=tuple(str(s) for s in source_refs),
        created_from_run_id=created_from_run_id,
        digest="",
    )
    return DraftProposal(
        format_version=proposal.format_version, proposal_id=proposal.proposal_id,
        task_id=proposal.task_id, files=proposal.files, checks=proposal.checks,
        summary=proposal.summary, source_refs=proposal.source_refs,
        created_from_run_id=proposal.created_from_run_id,
        digest=_canonical_digest(proposal),
    )


def _explicit_user_check_field(base_draft):
    checks = base_draft.get("verification_plan") or []
    if len(checks) != 1 or checks[0].get("origin") not in {"user", "trusted_template"}:
        return None
    field = checks[0]
    try:
        argv = json.loads(field.get("source_text", ""))
    except (TypeError, ValueError):
        return None
    if type(argv) is list and argv and argv == field["value"].get("argv"):
        return field
    return None


def _user_check_declaration(base_draft):
    field = _explicit_user_check_field(base_draft)
    if field is None:
        return None
    check = field["value"]
    ids = check.get("criterion_ids", [])
    argv = check["argv"]
    if len(ids) != 1 or check.get("applicable") is not True or type(check.get("expected_exit")) is not int:
        return None
    if (len(argv) not in (2, 3) or argv[0] != "python" or argv[1:-1] not in ([], ["-B"])
            or type(argv[-1]) is not str or argv[-1].startswith("-") or not argv[-1].endswith(".py")):
        return None
    criteria = [item for item in base_draft.get("success_conditions", ())
        if item.get("value", {}).get("criterion_id") == ids[0]]
    if (len(criteria) != 1 or criteria[0].get("origin") not in {"user", "trusted_template"}
            or criteria[0].get("source_text") != field.get("source_text")):
        return None
    criterion = criteria[0]["value"]
    selectors = criterion.get("evidence_paths", [])
    if (criterion.get("evidence_method") != "run_tests" or type(selectors) is not list or not selectors
            or any(type(p) is not str or not p or any(c in p for c in "*?[]\\:")
                   or PurePosixPath(p).is_absolute() or PurePosixPath(p).as_posix() != p
                   or "." == p or ".." in PurePosixPath(p).parts for p in selectors)):
        return None
    named = {item["value"] for item in base_draft.get("allowed_paths", ())
             if item.get("origin") == "user" and type(item.get("value")) is str}
    protected = {item["value"] for item in base_draft.get("must_not_modify", ())
                 if item.get("origin") == "user" and type(item.get("value")) is str}
    checker = argv[-1]
    if checker not in selectors or checker not in protected or not set(selectors).issubset(named):
        return None
    return dict(path=checker, selectors=list(selectors), check=copy.deepcopy(check))


def _frozen_checker_digest(workspace, path, selectors):
    from .native_paths import NativePathPolicy, NativePathRefused, verified_read

    try:
        policy = NativePathPolicy(workspace_root=Path(workspace), read_scopes=tuple(selectors), write_scopes=())
        checker = policy.check(path)
        for selector in selectors:
            if not policy.check(selector).is_file():
                raise NativePathRefused("CHECK_FILE_REQUIRED")
        with verified_read(checker, lambda value: policy.check(value.as_posix()), buffering=0) as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_size > policy.max_file_bytes:
                raise NativePathRefused("CHECK_FILE_REQUIRED")
            body = source.read(policy.max_file_bytes + 1)
            policy.check(path)
            current = checker.stat(follow_symlinks=False)
            identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
            if len(body) != opened.st_size or identity(opened) != identity(current):
                raise NativePathRefused("OPENED_FILE_CHANGED")
    except (OSError, ValueError, NativePathRefused) as exc:
        raise ProposalRefused("PROPOSAL_CHECK_SOURCE_UNAVAILABLE", str(getattr(exc, "code", type(exc).__name__))) from None
    return hashlib.sha256(body).hexdigest()


def freeze_user_declared_check(base_draft, workspace):
    """Capture one exact user checker before discovery; no model material is read."""
    declaration = _user_check_declaration(base_draft)
    if declaration is None:
        return None
    return dict(declaration, sha256=_frozen_checker_digest(workspace, declaration["path"], declaration["selectors"]))


def verify_frozen_user_check(workspace, frozen):
    digest = frozen.get("sha256")
    if (type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)
            or type(frozen.get("path")) is not str or type(frozen.get("selectors")) is not list
            or frozen["path"] not in frozen["selectors"]):
        raise ProposalRefused("PROPOSAL_CHECK_FREEZE_REQUIRED", "the trusted frozen checker is missing or incomplete")
    if _frozen_checker_digest(workspace, frozen["path"], frozen["selectors"]) != frozen["sha256"]:
        raise ProposalRefused("PROPOSAL_CHECK_SOURCE_CHANGED", "the frozen user checker bytes changed")


def autonomy_proposal_checks(workspace, intent, proposal, registrations):
    """Keep user checks verbatim and recognize only Host-registered proposals."""
    files, checks, _ = validate_proposal(workspace=workspace, files=proposal.files,
        checks=[check.__dict__ for check in proposal.checks], summary=proposal.summary,
        protected=intent['protected'], must_exist=False)
    if files != proposal.files:
        raise ProposalRefused('PROPOSAL_SCOPE_CHANGED', 'Use canonical relative paths')
    if intent['writes'] and not set(files).issubset(intent['writes']):
        raise ProposalRefused('PROPOSAL_SCOPE_CHANGED', 'The user already declared write paths')
    frozen = list(intent['checks'])
    for check in checks:
        matches = [row for row in registrations if list(row['argv']) == list(check.argv)]
        if check.expected_exit != 0 or len(matches) != 1:
            raise ProposalRefused('PROPOSAL_CHECK_NOT_REGISTERED', 'Check is outside the trusted registry')
        row = matches[0]
        if intent['checks'] and not any(item['registration'] == row for item in intent['checks']):
            raise ProposalRefused('PROPOSAL_USER_CHECK_MISMATCH', 'Proposal cannot replace a user check')
        if not any(item['registration'] == row for item in frozen):
            frozen.append(dict(registration=row, origin='model', source=proposal.summary))
    if len(frozen) > MAX_PROPOSED_CHECKS:
        raise ProposalRefused('PROPOSAL_TOO_MANY_CHECKS', 'Too many checks for one Brief')
    return frozen


def freeze_autonomy_oracle(workspace, checks):
    """Bind the exact registered oracle shown in the Brief through confirmation."""
    values = {}
    root = Path(workspace).resolve()
    for item in checks:
        for relative in item['registration']['oracle_paths']:
            if relative in values:
                continue
            target = root / relative
            from .native_paths import reject_reparse_segments
            try:
                reject_reparse_segments(target)
                if target.is_file():
                    names = [relative]
                elif target.is_dir():
                    names = []
                    for base, dirs, entries in os.walk(target, followlinks=False):
                        for name in dirs:
                            reject_reparse_segments(Path(base) / name)
                        names.extend((Path(base) / name).relative_to(root).as_posix() for name in entries)
                        if len(names) > 256:
                            raise ValueError('Oracle manifest is too large')
                else:
                    raise ValueError('Oracle input is missing')
                values[relative] = {name: _frozen_checker_digest(root, name, [name]) for name in sorted(names)}
            except (OSError, ValueError):
                raise ProposalRefused('PROPOSAL_CHECK_SOURCE_UNAVAILABLE', 'Oracle path could not be sealed') from None
    return values


def apply_proposal_to_draft(
    base_draft: Mapping[str, Any],
    proposal: DraftProposal,
    *,
    workspace: str | Path,
    protected: Sequence[str] = (),
    frozen_check: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Host-side: turn a confirmed proposal into a TaskDraft for a NEW admission.

    Defense in depth: the proposal is re-validated here even though the tool boundary already
    refused anything malformed — the Host may only ever consume a proposal it validated itself.
    The criteria (`success_conditions`) are NOT taken from the proposal: Core refuses
    model-authored conditions (`MODEL_AUTHORED_CONDITION`), so the base draft's own criteria and
    the user's confirmation are what the write run is admitted under. The checks become the
    verification plan; `supersedes_revision` stays None (the write run is a NEW revision, not a
    mutation of the discovery revision).
    """
    # The base draft already carries the user's own read-only declarations
    # (must_not_modify, origin="user"). The import must never widen that protection
    # by substituting an empty set: keep those fields verbatim and add any
    # explicitly supplied protected paths on top.
    protected_fields = [dict(f) for f in base_draft.get("must_not_modify", ())
                        if isinstance(f, dict) and isinstance(f.get("value"), str)]
    base_protected_count = len(protected_fields)
    protected_values = [f["value"] for f in protected_fields]
    for path in protected:
        if path not in protected_values:
            protected_values.append(path)
            protected_fields.append({"value": path, "origin": "trusted_template",
                                     "source_text": "discovery protection"})
    norm_files, norm_checks, _ = validate_proposal(
        workspace=workspace, files=proposal.files, checks=[c.__dict__ for c in proposal.checks],
        summary=proposal.summary, protected=protected_values, must_exist=True,
    )
    draft = dict(base_draft)
    draft["allowed_paths"] = [
        {"value": f, "origin": "model", "source_text": proposal.summary} for f in norm_files
    ]
    # Core requires every protected path to sit inside allowed_paths (otherwise it
    # refuses the admission as PROTECTED_PATH_INVALID). The base draft already put
    # its read-only paths there; keep those entries so the restored protection is
    # actually admissible, with their original origin/source untouched.
    base_allowed = {f.get("value"): f for f in (base_draft.get("allowed_paths") or ())
                    if isinstance(f, dict) and isinstance(f.get("value"), str)}
    allowed_values = [f["value"] for f in draft["allowed_paths"]]
    for field in protected_fields[:base_protected_count]:
        if field["value"] not in allowed_values and field["value"] in base_allowed:
            draft["allowed_paths"].append(dict(base_allowed[field["value"]]))
    if norm_checks and frozen_check is None and any(field.get("origin") in {"user", "trusted_template"}
            for field in base_draft.get("verification_plan", ())):
        raise ProposalRefused("PROPOSAL_CHECK_FREEZE_REQUIRED", "the owner's declared check was not frozen")
    if frozen_check is not None:
        if not norm_checks:
            raise ProposalRefused("PROPOSAL_USER_CHECK_REQUIRED", "the proposal must carry the frozen user check")
        declaration = _user_check_declaration(base_draft)
        if declaration is None or declaration != {key: frozen_check.get(key) for key in ("path", "selectors", "check")}:
            raise ProposalRefused("PROPOSAL_CHECK_SCOPE_CHANGED", "the trusted check declaration changed")
        check = declaration["check"]
        if len(norm_checks) != 1 or list(norm_checks[0].argv) != check["argv"] or norm_checks[0].expected_exit != check["expected_exit"]:
            raise ProposalRefused("PROPOSAL_USER_CHECK_MISMATCH", "the proposal differs from the frozen user check")
        original_writes = {path for path, field in base_allowed.items()
                           if field.get("origin") == "user" and _is_protected(path, protected_values) is None}
        if (not set(norm_files).issubset(original_writes)
                or not set(declaration["selectors"]).issubset({f["value"] for f in draft["allowed_paths"]})):
            raise ProposalRefused("PROPOSAL_CHECK_SCOPE_CHANGED", "evidence selectors are outside the proposed admitted scope")
        verify_frozen_user_check(workspace, frozen_check)
        draft["must_not_modify"] = protected_fields
        draft["supersedes_revision"] = None
        return draft
    # The verification-plan fields carry the SAME canonical shape every other draft's
    # checks use (`_field`-wrapped: check_id/criterion_ids/argv/cwd/environment_profile/
    # timeout_s/expected_exit/result_match/applicable), so the standard draft presentation
    # and digest machinery consume them unchanged. Each check gets a paired criterion
    # (Core's TaskSpec refuses a plan that references an unknown criterion).
    #
    # Provenance is recorded per real author, not per outer wrapper: the check FIELD is
    # `origin="model"` because its argv and expected_exit are the model's proposal, even
    # though the Host mints the ids and fills HOST_CHECK_DEFAULTS. The paired CRITERION stays
    # `trusted_template` because its description and evidence_method really are the Host
    # template's wording. The user's confirmation is a separate fact recorded on the
    # confirmation, never a rewrite of either origin.
    criteria = [c for c in draft.get("success_conditions", [])]
    check_fields = []
    for index, c in enumerate(norm_checks):
        check_id = f"CHECK-{index + 1}"
        criteria.append({"value": dict(criterion_id=check_id,
                                       description=f"The declared check {check_id} passes",
                                       evidence_method="run_tests"),
                         "origin": "trusted_template",
                         "source_text": proposal.summary})
        check_fields.append(
            {"value": dict(check_id=check_id, criterion_ids=[check_id],
                           argv=list(c.argv), expected_exit=c.expected_exit,
                           **{key: copy.deepcopy(value) for key, value in HOST_CHECK_DEFAULTS.items()}),
             "origin": "model",
             "source_text": proposal.summary})
    draft["success_conditions"] = criteria
    draft["verification_plan"] = check_fields
    draft["must_not_modify"] = protected_fields
    draft["supersedes_revision"] = None
    return draft


# --------------------------------------------------------------------------------------
# The `propose_scope` tool: PURE_READ, proposal-only, registered only on discovery runs.
# --------------------------------------------------------------------------------------

PROPOSE_SCOPE_TOOL_ID = "propose_scope"


def propose_scope_descriptor(*, enabled: bool = False):
    """The single trusted declaration for the model-facing proposal tool.

    ``enabled=False`` (the default) keeps it out of the wire entirely: ``configured=False``
    makes ``callable_now`` False, and the manifest builder only offers callable tools. The
    session's discovery gate passes ``enabled=True``; that is wiring, never a permission grant —
    the descriptor is PURE_READ, the adapter executes nothing, and Core still authorizes the
    tool call itself.
    """
    from .tool_contracts import (
        ArgumentSpec,
        ToolDescriptor,
        ToolEffectClass,
        Visibility,
    )

    return ToolDescriptor(
        tool_id=PROPOSE_SCOPE_TOOL_ID,
        schema_version=1,
        effect_class=ToolEffectClass.PURE_READ,
        arguments=(
            ArgumentSpec("files", "array", True,
                "Workspace-relative paths of the files the write task will need, most specific first."),
            ArgumentSpec("checks", "array", False,
                "Verification commands {argv[], expected_exit} that should hold after the write."),
            ArgumentSpec("summary", "string", True,
                "One short paragraph: what was found and why exactly this scope is minimal."),
        ),
        capabilities=("read",),
        timeout_s=5,
        max_output_bytes=16384,
        concurrent_safe=False,
        resources=("session:proposal",),
        visibility=Visibility.VISIBLE if enabled else Visibility.HIDDEN,
        source="runtime_draft_proposals",
        configured=enabled,
        unavailable_reason="" if enabled else "the propose_scope tool is only available on discovery runs",
    )


class ProposeScopeAdapter:
    """Validate-and-echo. The one body: refuse bad scopes, seal good ones, execute nothing."""

    def __init__(self, *, workspace: str | Path, protected: Sequence[str] = (),
                 task_id: str, run_id_provider=None) -> None:
        self.workspace = Path(workspace)
        self.protected = tuple(protected)
        self.task_id = task_id
        self._run_id_provider = run_id_provider
        self.invocations: list[str] = []

    def invoke(self, invocation):
        from .tools import ToolOutcome

        self.invocations.append(invocation.attempt_id)
        args = dict(invocation.args) if hasattr(invocation, "args") else {}
        run_id = self._run_id_provider() if self._run_id_provider else "unknown-run"
        import hashlib as _hashlib

        try:
            proposal = build_proposal(
                task_id=self.task_id, created_from_run_id=str(run_id),
                files=args.get("files") or [], checks=args.get("checks") or [],
                summary=args.get("summary") or "", workspace=self.workspace,
                protected=self.protected,
            )
        except ProposalRefused as refused:
            # A bad scope is a typed FAILED result, not an exception: the refusal must reach
            # the durable record with its exact code, and "the model tried to escape the
            # workspace" is evidence, not a programming error.
            payload = json.dumps({"refused": refused.code, "detail": refused.detail},
                                 ensure_ascii=False, sort_keys=True)
            return ToolOutcome(
                invocation.attempt_id, payload,
                _hashlib.sha256(payload.encode("utf-8")).hexdigest(),
                failed=True, effect_receipt="proposal-refused:" + refused.code,
                affected_paths=(), capture_complete=True,
                output_bytes=len(payload.encode("utf-8")),
                output_digest=_hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            )
        payload = json.dumps(proposal.to_dict(), ensure_ascii=False, sort_keys=True)
        return ToolOutcome(
            invocation.attempt_id, payload,
            _hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            effect_receipt="proposal-only:" + proposal.proposal_id,
            affected_paths=(), capture_complete=True,
            output_bytes=len(payload.encode("utf-8")),
            output_digest=_hashlib.sha256(payload.encode("utf-8")).hexdigest(),
        )
