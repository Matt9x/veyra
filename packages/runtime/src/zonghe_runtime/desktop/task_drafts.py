"""Small host templates preserve user sources; interpretation needs confirmation.

No model call, authority, capability or approval is created here. Core admits
the returned draft. An unrecognised check declaration is refused, not dropped.
"""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shlex

from ..runtime.workspace_tool_family import resolve_in_workspace, WorkspaceEscape


class DraftRefused(ValueError):
    def __init__(self, code="DRAFT_NEEDS_CLARIFICATION"):
        self.code = code
        super().__init__(code)


def draft_digest(draft):
    """The confirmation digest. MUST equal Core's `TaskDraft.digest()` for the same draft:
    Core refuses a confirmation whose digest differs from its own pydantic-verified digest
    (`authority.py` §5), so a Host-only formula would make every confirmed draft
    DRAFT_CONFIRMATION_REQUIRED at admission (measured: proposal drafts died exactly there).

    Core's rule (authority.py digest()): hash the validated model_dump with sorted keys and
    compact separators, OMITTING `must_not_modify` for schema 3/4 and `intent_assertions`
    for schema 3. The omissions make older confirmations survive the fields' introduction;
    the practical consequence here is that these two keys are simply EXCLUDED from the
    Host-side digest too. (`intent_assertions: []` also appears in Core's dump via the
    model default and is then popped — excluding it unconditionally is identical.)
    """
    payload = {key: value for key, value in draft.items()
               if not (key == "must_not_modify" and draft.get("schema_version") in (3, 4))
               and not (key == "intent_assertions" and draft.get("schema_version") == 3)}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "sha256:" + hashlib.sha256(encoded.encode()).hexdigest()


@dataclass(frozen=True)
class TaskDraftCandidate:
    draft: dict
    needs_confirmation: bool
    mapping: str

    @property
    def digest(self):
        return draft_digest(self.draft)

    def presentation(self):
        criteria_fields = self.draft["success_conditions"]
        check_fields = self.draft["verification_plan"]
        assertion_fields = self.draft.get("intent_assertions", [])
        protected_fields = self.draft.get("must_not_modify", [])
        protected = [f["value"] for f in protected_fields]
        writable = [f["value"] for f in self.draft["allowed_paths"] if f["value"] not in protected]
        navigation = [path for field in criteria_fields
                      if field["value"].get("evidence_method") == "human_review"
                      for path in field["value"].get("evidence_paths", [])]
        # A user-declared review literal that is also a write target is NOT a
        # read-only grant; only genuine navigation directories stay read-only.
        navigation = [path for path in navigation if path not in set(writable)]
        read_only = list(dict.fromkeys([*protected, *navigation]))
        allowed_by_path = {f["value"]: f for f in self.draft["allowed_paths"]}
        protected_by_path = {f["value"]: f for f in protected_fields}
        review_by_path = {}
        for field in criteria_fields:
            for path in field["value"].get("evidence_paths", []) or []:
                review_by_path.setdefault(path, field)

        def source(field, **ident):
            # 只投影字段自己的声明，不做推断。缺失的 origin 保持 null：
            # `origin=user` 是请求字段标签，不是真人作者或批准的证明。
            return dict(origin=field.get("origin"), sourceText=field.get("source_text"), **ident)

        def check_source(field):
            # A proposal check is one DraftField with one origin, but its keys have two
            # authors: the model writes argv/expected_exit, the Host template mints the ids
            # and fills its own defaults. The split is derived from the PRODUCER's declared
            # constants, so this projection cannot claim a different split than the code
            # that built the field. A non-model check keeps its own single origin.
            projected = source(field, checkId=field["value"].get("check_id"))
            if field.get("origin") != "model":
                return projected
            from ..runtime.draft_proposals import HOST_CHECK_DEFAULTS, MODEL_CHECK_CONTENT_KEYS
            host_keys = {"check_id", "criterion_ids", *HOST_CHECK_DEFAULTS}
            projected["fieldOrigins"] = {
                key: ("model" if key in MODEL_CHECK_CONTENT_KEYS
                      else "trusted_template" if key in host_keys else None)
                for key in field["value"]
            }
            return projected

        def path_source(path):
            field = allowed_by_path.get(path) or protected_by_path.get(path) or review_by_path.get(path)
            return source(field, path=path) if field is not None else dict(
                path=path, origin=None, sourceText=None)

        return dict(draftId=self.draft["draft_id"], digest=self.digest,
            schemaVersion=self.draft["schema_version"],
            userIntent=self.draft["user_intent"], mapping=self.mapping,
            # `paths` is the whole readable scope; `writePaths` is the subset the user
            # actually granted for modification, so both halves of the range are shown.
            paths=[f["value"] for f in self.draft["allowed_paths"]],
            writePaths=writable,
            readOnlyPaths=read_only,
            mustNotModify=protected,
            criteria=[f["value"] for f in criteria_fields],
            checks=[f["value"] for f in check_fields],
            # Shown so a confirmation decision covers the exact content conditions.
            # Empty for every draft that declares none; the key is stable.
            assertions=[f["value"] for f in assertion_fields],
            confirmationRequired=bool(self.needs_confirmation),
            # 仅展示的附加投影：来源来自 Core 的 DraftField，不进入 digest，也不授予权限。
            # 缺失字段保持 null，旧记录显示为未知，而不是被猜成 user。
            provenance=dict(
                intent=source(self.draft.get("request", {})),
                criteria=[source(f, criterionId=f["value"].get("criterion_id"))
                          for f in criteria_fields],
                checks=[check_source(f) for f in check_fields],
                paths=[source(f, path=f["value"]) for f in self.draft["allowed_paths"]],
                writePaths=[source(allowed_by_path[path], path=path) for path in writable],
                readOnlyPaths=[path_source(path) for path in read_only],
                mustNotModify=[source(f, path=f["value"]) for f in protected_fields],
                assertions=[source(f, assertionId=f["value"].get("assertion_id"))
                            for f in assertion_fields]))


def _same_projection_value(saved, current):
    """JSON semantic equality, including types; object key order is immaterial."""
    if type(saved) is not type(current):
        return False
    if type(current) is dict:
        return saved.keys() == current.keys() and all(
            _same_projection_value(saved[key], value) for key, value in current.items())
    if type(current) is list:
        return len(saved) == len(current) and all(
            _same_projection_value(left, right) for left, right in zip(saved, current))
    return saved == current


def _supplied_sources_match(saved, current):
    # Older presentations may omit source metadata (including individual source
    # fields). Unknown stays unknown; a supplied attribution must match the draft.
    if saved is None:
        return True
    if type(saved) is dict and type(current) is dict:
        return saved.keys() <= current.keys() and all(
            _supplied_sources_match(value, current[key]) for key, value in saved.items())
    if type(saved) is list and type(current) is list:
        return len(saved) == len(current) and all(
            type(left) is dict and _supplied_sources_match(left, right)
            for left, right in zip(saved, current))
    return _same_projection_value(saved, current)


def presentation_error(draft, saved, *, needs_confirmation):
    """Check the display against its host draft, without repairing either input.

    All content/scope keys below predate CT01. Only confirmationRequired and
    provenance were added by CT01 and may be absent in compatible history.
    This is a display consistency check, never a second authority or digest.
    """
    if type(saved) is not dict:
        return "DRAFT_PRESENTATION_INCOMPLETE"
    try:
        current = TaskDraftCandidate(draft, needs_confirmation,
            "candidate_requires_human_confirmation" if needs_confirmation else "exact_user_template").presentation()
    except (AttributeError, KeyError, TypeError, ValueError):
        return "DRAFT_PRESENTATION_MISMATCH"
    required = ("draftId", "digest", "schemaVersion", "userIntent", "mapping", "paths",
                "writePaths", "readOnlyPaths", "mustNotModify", "criteria", "checks", "assertions")
    # Contradictions take precedence over omissions so partial historical records
    # cannot hide a supplied false statement behind missing permission metadata.
    for key in (*required, "confirmationRequired"):
        if key in saved and not _same_projection_value(saved[key], current[key]):
            return "DRAFT_PRESENTATION_MISMATCH"
    if "provenance" in saved and not _supplied_sources_match(saved["provenance"], current["provenance"]):
        return "DRAFT_PRESENTATION_MISMATCH"
    if any(key not in saved for key in required):
        return "DRAFT_PRESENTATION_INCOMPLETE"
    return None


def _field(value, source, origin="user"):
    return dict(value=value, origin=origin, source_text=source)


#: Content-reading assertion kinds the frozen Core evaluator accepts as semantic
#: anchors (`veritas.verifier.SEMANTIC_ANCHOR_ASSERTION_KINDS`). This is the
#: Runtime's closed vocabulary, not a permission: Core re-validates the kind and its
#: parameters. `required_changed`/`unchanged` are deliberately absent -- they read
#: the mutation ledger, not file content, and can never anchor a content claim.
CONTENT_ASSERTION_PARAMS = {
    "required_import": ({"path", "module", "name"}, set()),
    "required_module_constant": ({"path", "name", "value"}, set()),
    "forbidden_module_constant": ({"path", "name", "value"}, set()),
    "required_call_result": ({"path", "function", "called_function"}, {"delta", "args"}),
    "required_return_name": ({"path", "function", "name"}, set()),
    "required_symbol": ({"path", "symbol"}, {"symbol_kind"}),
    "forbidden_text": ({"path", "pattern"}, set()),
}


def _scope_match(path, allowed):
    if allowed == ".":
        return True
    allowed = str(allowed).rstrip("/")
    return path == allowed or path.startswith(allowed + "/")


def _content_assertions(workspace, prompt, criteria, allowed_paths, *, enabled):
    """Read the user's explicit content conditions, or refuse rather than drop them.

    The declaration is user-authored JSON. It is not interpreted from prose and no
    model is asked what the user meant. Every condition must bind to an existing
    mechanical criterion and to a file inside the user's declared scope.
    """
    declarations = list(re.finditer(r"(?:内容断言|content assertion)\s*[:：]\s*(.+)", prompt, flags=re.I))
    if not declarations:
        return [], ""
    if not enabled:
        # The frozen Core TaskDraft for schema 3 has no field for this. A silent
        # drop would turn the user's condition into an unstated hope.
        raise DraftRefused("DRAFT_CONTENT_ASSERTION_UNSUPPORTED")
    if len(declarations) > 1:
        raise DraftRefused("DRAFT_MULTIPLE_ASSERTIONS_NEED_CLARIFICATION")
    source = declarations[0][1].strip()
    try:
        values = json.loads(source)
    except (ValueError, TypeError):
        raise DraftRefused("DRAFT_ASSERTION_INVALID") from None
    if type(values) is not list or not 1 <= len(values) <= 32:
        raise DraftRefused("DRAFT_ASSERTION_INVALID")
    by_id = {}
    for field in criteria:
        value = field["value"]
        if isinstance(value, dict) and isinstance(value.get("criterion_id"), str):
            by_id[value["criterion_id"]] = value
    seen = set()
    result = []
    for raw in values:
        if type(raw) is not dict or set(raw) - {"assertion_id", "criterion_ids", "kind", "params", "description"}:
            raise DraftRefused("DRAFT_ASSERTION_INVALID")
        assertion_id = raw.get("assertion_id")
        if type(assertion_id) is not str or not re.fullmatch(r"[A-Za-z0-9._:\-]{1,120}", assertion_id) or assertion_id in seen:
            raise DraftRefused("DRAFT_ASSERTION_INVALID")
        seen.add(assertion_id)
        kind = raw.get("kind")
        if kind not in CONTENT_ASSERTION_PARAMS:
            raise DraftRefused("DRAFT_ASSERTION_KIND_UNSUPPORTED")
        required, optional = CONTENT_ASSERTION_PARAMS[kind]
        params = raw.get("params")
        if type(params) is not dict or not required <= set(params) or set(params) - required - optional:
            raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        for key in required - {"value", "paths"}:
            if type(params[key]) is not str or not params[key] or "\x00" in params[key]:
                raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        if kind in {"required_module_constant", "forbidden_module_constant"}:
            if type(params["value"]) is not int:
                raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        if "delta" in params and (type(params["delta"]) is not int or not -1000 <= params["delta"] <= 1000):
            raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        if "args" in params and (type(params["args"]) is not list or len(params["args"]) > 16
                or any(type(arg) is not str or not arg for arg in params["args"])):
            raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        if "symbol_kind" in params and params["symbol_kind"] not in {"any", "function", "class"}:
            raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        if kind == "forbidden_text" and not 1 <= len(params["pattern"]) <= 10000:
            raise DraftRefused("DRAFT_ASSERTION_PARAMETERS_INVALID")
        path = _paths(workspace, [params["path"]])[0]
        if not any(_scope_match(path, allowed) for allowed in allowed_paths):
            raise DraftRefused("DRAFT_ASSERTION_PATH_OUTSIDE_SCOPE")
        criterion_ids = raw.get("criterion_ids")
        if (type(criterion_ids) is not list or not 1 <= len(criterion_ids) <= 16
                or any(type(criterion_id) is not str for criterion_id in criterion_ids)
                or len(set(criterion_ids)) != len(criterion_ids)):
            raise DraftRefused("DRAFT_ASSERTION_INVALID")
        for criterion_id in criterion_ids:
            criterion = by_id.get(criterion_id)
            if criterion is None:
                raise DraftRefused("DRAFT_ASSERTION_CRITERION_UNKNOWN")
            if criterion.get("evidence_method") == "human_review":
                raise DraftRefused("DRAFT_ASSERTION_CRITERION_NOT_MECHANICAL")
            if not any(_scope_match(path, evidence) for evidence in criterion.get("evidence_paths") or []):
                raise DraftRefused("DRAFT_ASSERTION_PATH_UNBOUND")
        description = raw.get("description", "")
        if type(description) is not str or len(description) > 500:
            raise DraftRefused("DRAFT_ASSERTION_INVALID")
        value = dict(assertion_id=assertion_id, criterion_ids=criterion_ids,
                     kind=kind, params=params)
        if description:
            value["description"] = description
        result.append(value)
    return result, source


def _paths(workspace, values):
    if type(values) is not list or not 1 <= len(values) <= 64 or any(type(v) is not str or not v or len(v) > 512 for v in values):
        raise DraftRefused("DRAFT_PATH_INVALID")
    result = []
    root = Path(workspace).resolve()
    for value in values:
        try:
            path = resolve_in_workspace(root, value)
            relative = path.relative_to(root).as_posix()
        except (WorkspaceEscape, ValueError, OSError):
            raise DraftRefused("DRAFT_PATH_OUTSIDE_WORKSPACE") from None
        parts = [part.lower() for part in Path(relative).parts]
        if relative == "." or any(p in {".git", ".codex", ".veritas", ".zonghe"} or p.startswith(".env") or p.endswith((".pem", ".key", ".pfx")) for p in parts):
            raise DraftRefused("DRAFT_PROTECTED_PATH")
        if relative in result:
            raise DraftRefused("DRAFT_DUPLICATE_PATH")
        result.append(relative)
    return result


#: A negative clause governs the paths named inside it, until the clause ends.
#: A whole-prompt guard used to erase the declared write scope whenever any
#: negative sentence existed ("不得修改其他文件" killed "创建 `hello.py`");
#: the span form keeps the user's positive grant AND their prohibition.
_NEGATIVE_CLAUSE = re.compile(
    r"(?:不要|不得|不能|不可以|请勿|禁止|勿|不|do\s+not|don'?t|never|cannot|can\s+not|"
    r"must\s+not|should\s+not|will\s+not|won'?t)\s*"
    r"(?:修改|更新|创建|编辑|删除|改动|动|modify|update|create|edit|delete|touch)", re.I)
#: Clause terminators. The fullwidth comma separates clauses in the prose this
#: template serves; halfwidth ',' deliberately does NOT terminate, so an
#: enumerated negative list stays negative.
_CLAUSE_TERMINATORS = "。；;！!？?，\n"


def _negative_spans(prompt):
    spans = []
    for match in _NEGATIVE_CLAUSE.finditer(prompt):
        end = len(prompt)
        for index in range(match.start() + 1, len(prompt)):
            if prompt[index] in _CLAUSE_TERMINATORS:
                end = index
                break
        spans.append((match.start(), end))
    return spans


def _validate_file_review_selection(workspace, write_paths, selection):
    """One ordinary literal file inside the user's own declared write scope.

    This is the user's explicit input, never a model suggestion: the host
    template refuses globs, directories, escapes, protected paths, symlinked
    targets and anything outside the scope the user already granted.
    """
    if type(selection) is not str or not selection or len(selection) > 512:
        raise DraftRefused("DRAFT_FILE_REVIEW_INVALID")
    if (selection != selection.strip() or any(ch in selection for ch in "*?[]{}\\")
            or selection.startswith("/") or selection.endswith("/")
            or "\x00" in selection):
        raise DraftRefused("DRAFT_FILE_REVIEW_GLOB_UNSUPPORTED")
    normalized = _paths(workspace, [selection])[0]
    if normalized not in write_paths:
        raise DraftRefused("DRAFT_FILE_REVIEW_OUT_OF_SCOPE")
    if ((Path(workspace).resolve() / normalized).is_symlink()):
        raise DraftRefused("DRAFT_FILE_REVIEW_SYMLINK")
    return normalized


#: Read declarations the host is allowed to map from the user's own prompt. A path is
#: only taken when it resolves to an existing file inside the workspace; the resulting
#: scope is shown in the draft and needs the user's confirmation before admission.
_READ_CLAUSE = re.compile(
    r"(?:先只读查看|只读查看|只读读取|只读分析|先阅读|阅读|查看|read[- ]only|read)"
    r"\s*[:：]?\s*([^\n；;]+)", re.I)
_PATH_TOKEN = re.compile(
    r"(?<![\w./-])([A-Za-z0-9_.][A-Za-z0-9_.\-/]*\.(?:py|md|txt|rst|toml|cfg|ini|json|ya?ml))"
    r"(?![\w./-])")
_TEST_MENTION = re.compile(r"(?:测试|(?<![A-Za-z])tests?(?![A-Za-z])|pytest)", re.I)
_README_MENTION = re.compile(r"(?<![A-Za-z])README(?![A-Za-z])", re.I)


def _contains_edit(scope, edit_paths):
    scope = str(scope).replace("\\", "/").rstrip("/")
    return any(
        edit.replace("\\", "/") == scope or edit.replace("\\", "/").startswith(scope + "/")
        for edit in edit_paths)


def _read_only_resources(workspace, prompt, edit_paths):
    """Map the user's explicit read needs onto readable-but-not-writable paths.

    This is a host template, not a model decision: only paths the user's own prompt
    names (or the conventional test root it points at) are considered, a path that is
    also an approved write target is never protected, and a directory is never
    protected when doing so would block an approved edit below it. Everything returned
    is shown to the user and must be confirmed before Core admits the draft.
    """
    root = Path(workspace).resolve()
    found, seen = [], set()

    def add(path, origin, source):
        if path in seen:
            return
        seen.add(path)
        found.append((path, origin, source))

    for match in _READ_CLAUSE.finditer(prompt):
        clause = match.group(1).strip()
        for token in _PATH_TOKEN.findall(clause):
            try:
                resolved = resolve_in_workspace(root, token)
            except (WorkspaceEscape, ValueError, OSError):
                continue
            if not resolved.is_file():
                continue
            add(resolved.relative_to(root).as_posix(), "user", clause)
    if _TEST_MENTION.search(prompt):
        for name in ("tests", "test"):
            if (root / name).is_dir():
                add(name, "trusted_template", "prompt names tests; host maps the workspace test root")
                break
    if _README_MENTION.search(prompt):
        for name in ("README.md", "README", "README.rst"):
            if (root / name).is_file():
                add(name, "trusted_template", "prompt names the README; host maps the file")
                break
    # A declared read file's parent is what makes listing that directory legal. It is
    # only usable when no approved write target lives below it.
    for path, _, _ in list(found):
        if "/" not in path:
            continue
        add(path.rsplit("/", 1)[0], "trusted_template", f"parent directory of declared read path {path}")
    result = []
    for path, origin, source in found:
        if path == "." or path in edit_paths or _contains_edit(path, edit_paths):
            continue
        try:
            normalized = _paths(root, [path])[0]
        except DraftRefused:
            continue
        result.append((normalized, origin, source))
    return result


def _navigation_dirs(workspace, edit_paths, protected):
    """Read-only directories needed to navigate to an approved edit target.

    A source parent that contains a writable file cannot go into ``must_not_modify``
    (that would deny the approved edit) and cannot be added to ``allowed_paths``
    (that would allow creating new files beside it). The existing criterion evidence
    channel is read-only in Core's resource admission, so the host binds the parent
    there: it is readable and listed in the confirmed draft, while still absent from
    every write scope.
    """
    root = Path(workspace).resolve()
    result = []
    for path in edit_paths:
        parent = Path(path).parent.as_posix()
        if parent in (".", "") or parent in edit_paths or parent in protected:
            continue
        try:
            normalized = _paths(root, [parent])[0]
        except DraftRefused:
            continue
        if normalized not in result:
            result.append(normalized)
    return result


def build_task_draft(*, task_id, workspace, prompt, core_content_assertions=False, file_review_selection=None):
    """Build the exact draft. Content assertions require an explicit Core capability.

    `core_content_assertions` is False for the frozen schema-3 Core: a prompt that
    declares a content condition is REFUSED by name, never silently admitted
    without it. A caller may enable it only for a Core that accepts draft schema 4.
    """
    if type(prompt) is not str or not prompt.strip() or len(prompt) > 32768:
        raise DraftRefused("DRAFT_INTENT_INVALID")
    command_declarations = list(re.finditer(r"(?:验收命令|测试命令|check command)\s*[:：]\s*(.+)", prompt, flags=re.I))
    if len(command_declarations) > 1:
        raise DraftRefused("DRAFT_MULTIPLE_CHECKS_NEED_CLARIFICATION")
    path_declarations = list(re.finditer(r"(?:文件范围|file paths)\s*[:：]\s*(.+)", prompt, flags=re.I))
    if len(path_declarations) > 1:
        raise DraftRefused("DRAFT_MULTIPLE_SCOPES_NEED_CLARIFICATION")
    paths, path_source, exact_scope = [], "", False
    if path_declarations:
        path_source = path_declarations[0][1].strip()
        try:
            paths = _paths(workspace, json.loads(path_source))
        except (ValueError, TypeError) as exc:
            if isinstance(exc, DraftRefused):
                raise
            raise DraftRefused("DRAFT_PATH_INVALID") from None
        exact_scope = True
    else:
        # Only quoted paths directly following a positive edit verb are mapped,
        # and only when their clause is not governed by a negative prohibition.
        # The prohibition itself is preserved structurally: nothing outside the
        # granted write scope is writable, and a path both granted and forbidden
        # is a contradiction, never a silent guess.
        positive = list(re.finditer(r"(?:修改|更新|创建|编辑|modify|update|create|edit)\s*`([^`\n]+)`", prompt, flags=re.I))
        spans = _negative_spans(prompt)
        kept, dropped = [], []
        for match in positive:
            governed = any(start <= match.start() < end for start, end in spans)
            (dropped if governed else kept).append(match.group(1))
        if set(dropped) & set(kept):
            raise DraftRefused("DRAFT_CONFLICTING_PATH")
        if kept:
            paths = _paths(workspace, kept)
            path_source = prompt
    checks = []
    criteria = []
    needs_confirmation = bool(paths and not exact_scope)
    # Read-only extension: only for tasks that already have an approved write target.
    # A pure explanation task keeps the original "read the workspace" scope instead.
    read_only = _read_only_resources(workspace, prompt, paths) if paths else []
    navigation = _navigation_dirs(workspace, paths, {path for path, _, _ in read_only}) if paths else []
    if command_declarations:
        declaration = command_declarations[0][1].strip()
        exact_command = declaration.startswith("[")
        if exact_command:
            try:
                argv = json.loads(declaration)
            except (ValueError, TypeError):
                raise DraftRefused("DRAFT_CHECK_INVALID") from None
            command_source = declaration
        else:
            quoted = re.match(r"`([^`\n]+)`", declaration)
            if not quoted:
                raise DraftRefused("DRAFT_CHECK_NEEDS_ARGV")
            command_source = quoted[1]
            try:
                argv = shlex.split(command_source, posix=True)
            except ValueError:
                raise DraftRefused("DRAFT_CHECK_INVALID") from None
            if any(token in {";", "&&", "||", "|", ">", "<"} for token in argv):
                raise DraftRefused("DRAFT_CHECK_SHELL_UNSUPPORTED")
        if type(argv) is not list or not 1 <= len(argv) <= 256 or any(type(v) is not str or not v or "\x00" in v for v in argv):
            raise DraftRefused("DRAFT_CHECK_INVALID")
        if sum(len(v.encode("utf-8")) for v in argv) > 65536:
            raise DraftRefused("DRAFT_CHECK_TOO_LARGE")
        exits = re.findall(r"(?:预期退出码|expected exit)\s*[:：]\s*(-?\d+)", prompt, flags=re.I)
        if len(exits) > 1:
            raise DraftRefused("DRAFT_EXIT_AMBIGUOUS")
        expected = int(exits[0]) if exits else 0
        if not -(1 << 31) <= expected < 1 << 31:
            raise DraftRefused("DRAFT_EXIT_INVALID")
        needs_confirmation = needs_confirmation or not exact_command or not exits
        check_files = _paths(workspace, [value for value in argv[1:] if value.lower().endswith(".py") and not value.startswith("-")]) if any(value.lower().endswith(".py") and not value.startswith("-") for value in argv[1:]) else []
        evidence_paths = list(dict.fromkeys([*paths, *check_files]))
        if not evidence_paths:
            raise DraftRefused("DRAFT_CHECK_FILES_REQUIRED")
        criterion = dict(criterion_id="CHECK-1", description="Declared check must complete with expected exit " + str(expected), evidence_method="run_tests", evidence_paths=evidence_paths)
        criteria.append(_field(criterion, command_source, "trusted_template"))
        checks.append(_field(dict(check_id="CHECK-1", criterion_ids=["CHECK-1"], argv=argv,
            cwd=".", environment_profile="default", timeout_s=30, expected_exit=expected,
            result_match={}, applicable=True), command_source, "trusted_template"))
    # Quality/intent interpretation is a separate human decision for QA and edits.
    if not checks or paths:
        review = dict(criterion_id="HUMAN-REVIEW",
                      description="Human review of this output against the original user intent",
                      evidence_method="human_review")
        if navigation:
            # Read-only navigation scope, bound to the same confirmed criterion.
            review["evidence_paths"] = list(navigation)
        criteria.append(_field(review, prompt, "trusted_template"))
    if file_review_selection is not None:
        # The user's own pre-admission choice, expressed through the same host
        # template: one ordinary literal inside the write scope they granted.
        # It replaces any navigation binding on the single human criterion and
        # always requires the user's confirmation of the amended draft.
        normalized = _validate_file_review_selection(workspace, paths, file_review_selection)
        review_fields = [field for field in criteria
                         if field["value"].get("evidence_method") == "human_review"]
        if len(review_fields) != 1:
            raise DraftRefused("DRAFT_FILE_REVIEW_NO_HUMAN_CRITERION")
        value = dict(review_fields[0]["value"])
        value["evidence_paths"] = [normalized]
        value["description"] = ("Human review of this output against the original user intent, "
                                "including the user-declared file version: " + normalized)
        review_fields[0].clear()
        review_fields[0].update(_field(value, "用户在草案确认界面选择复核文件版本：" + normalized, "user"))
        needs_confirmation = True
    allowed = list(dict.fromkeys([*paths, *(path for path, _, _ in read_only)])) or ["."]
    assertions, assertion_source = _content_assertions(
        workspace, prompt, criteria, allowed, enabled=core_content_assertions)
    if assertions:
        # A content condition changes what "done" means, so the user sees and
        # confirms this exact draft even when paths and the check were exact.
        needs_confirmation = True
    if read_only or navigation:
        # Granting read-only resources is a scope change: it is never silent, and
        # Core refuses a v5 protection without a confirmation bound to this draft.
        needs_confirmation = True
    schema_version = 5 if read_only else (4 if assertions else 3)
    read_provenance = {path: (origin, source) for path, origin, source in read_only}
    allowed_fields = []
    for path in allowed:
        if path in read_provenance and path not in paths:
            origin, source = read_provenance[path]
            allowed_fields.append(_field(path, source, origin))
        else:
            allowed_fields.append(_field(path, path_source))
    draft = dict(draft_id=task_id, schema_version=schema_version, user_intent=prompt,
        request=_field(prompt, prompt), success_conditions=criteria,
        allowed_paths=allowed_fields or [_field(".", "host-approved workspace", "trusted_template")],
        verification_plan=checks, repo_root=str(Path(workspace).resolve()), supersedes_revision=None)
    if read_only:
        draft["must_not_modify"] = [_field(path, source, origin) for path, origin, source in read_only]
    # Core's TaskDraft.model_dump carries the empty list; the confirmation digest is
    # computed over that exact shape. Include it whenever the schema knows the field,
    # so a schema-5 draft without assertions still binds the same digest on both sides.
    if assertions:
        draft["intent_assertions"] = [_field(value, assertion_source, "user") for value in assertions]
    elif schema_version >= 4:
        draft["intent_assertions"] = []
    return TaskDraftCandidate(draft, needs_confirmation, "exact_user_template" if not needs_confirmation else "candidate_requires_human_confirmation")


def discovery_required(candidate):
    draft = candidate.draft
    prompt = draft["user_intent"]
    return ([field["value"] for field in draft["allowed_paths"]] == ["."]
            and not draft["verification_plan"] and not draft.get("intent_assertions")
            and not _READ_CLAUSE.search(prompt) and not _negative_spans(prompt))


_AUTONOMY_SCOPE = re.compile(r"(?:文件范围|file paths)\s*[:：]\s*([^\n]+)", re.I)
_AUTONOMY_CHECK = re.compile(r"(?:验收命令|测试命令|check command|注册检查|registered check)\s*[:：]\s*([^\n]+)", re.I)
_AUTONOMY_EDIT = re.compile(r"(?:修改|更新|创建|编辑|删除|修复|\b(?:modify|update|create|edit|delete|fix)\b)\s*", re.I)
_AUTONOMY_READ = re.compile(r"^(?:请\s*)?(?:解释|查看|阅读|分析|列出|告诉我|explain\b|read\b|inspect\b|list\b|what\b|how\b)", re.I)
_AUTONOMY_QUOTED = re.compile(r'^[`"“]([^`"”\r\n]+)[`"”]')
_AUTONOMY_LITERAL = re.compile(r"^([\w./\\-]+\.[A-Za-z0-9_-]+)(?=[\s，。；;！？!?：:]|$)")
_AUTONOMY_STRICT = re.compile(r"(?:人工验收|人工复核|manual (?:acceptance|review)|human review)", re.I)


def _autonomy_paths(workspace, values):
    from ..runtime.native_paths import reject_reparse_segments

    canonical = []
    for value in values:
        if (type(value) is not str or not value or value != value.strip() or Path(value).is_absolute()
                or any(c in value for c in '*?[]:')):
            raise DraftRefused("DRAFT_PATH_INVALID")
        value = value.replace('\\', '/')
        if any(part in ('', '.', '..') for part in value.split('/')):
            raise DraftRefused("DRAFT_PATH_INVALID")
        try:
            reject_reparse_segments(Path(workspace) / value)
        except (OSError, ValueError):
            raise DraftRefused("DRAFT_PROTECTED_PATH") from None
        path = Path(workspace) / value
        if path.is_file() and path.stat().st_nlink != 1:
            raise DraftRefused("DRAFT_PROTECTED_PATH")
        canonical.append(value)
    if len({v.casefold() for v in canonical}) != len(canonical):
        raise DraftRefused("DRAFT_DUPLICATE_PATH")
    return _paths(workspace, canonical) if canonical else []


def _autonomy_check_words(value):
    if value.startswith('['):
        words = json.loads(value)
    elif value.startswith('`') and value.endswith('`'):
        words = shlex.split(value[1:-1])
    else:
        words = value.split()
    if (type(words) is not list or not words
            or any(type(word) is not str or not word or '\x00' in word for word in words)):
        raise ValueError('invalid check')
    return words


def autonomy_intent(workspace, prompt, registrations):
    """Extract bounded literal grants from user input. Unresolved prose needs a Brief."""
    if type(prompt) is not str or not prompt.strip() or len(prompt) > 32768:
        raise DraftRefused('DRAFT_INTENT_INVALID')
    source_scope = list(_AUTONOMY_SCOPE.finditer(prompt))
    declarations = list(_AUTONOMY_CHECK.finditer(prompt))
    fields = [match.span() for match in (*source_scope, *declarations)]
    fields.extend(match.span() for match in re.finditer(r'[`"“][^`"”\r\n]+[`"”]', prompt))
    spans = _negative_spans(prompt)
    positives, protections = [], []
    unresolved = len(source_scope) > 1
    if len(source_scope) == 1:
        scope = source_scope[0][1].strip()
        if scope.startswith('['):
            try:
                values = json.loads(scope)
            except ValueError:
                raise DraftRefused('DRAFT_PATH_INVALID') from None
            if type(values) is not list:
                raise DraftRefused('DRAFT_PATH_INVALID')
            positives.extend(_autonomy_paths(workspace, values))
        else:
            unresolved = True
    edit_count = 0
    for match in _AUTONOMY_EDIT.finditer(prompt):
        if any(start <= match.start() < end for start, end in fields):
            continue
        negative = any(start <= match.start() < end for start, end in spans)
        edit_count += not negative
        tail = prompt[match.end():]
        literal = _AUTONOMY_QUOTED.match(tail) or _AUTONOMY_LITERAL.match(tail)
        if literal is None:
            if not negative and not source_scope:
                unresolved = True
            continue
        value = _autonomy_paths(workspace, [literal[1]])[0]
        fields.append((match.end(), match.end() + literal.end()))
        (protections if negative else positives).append(value)
    # A quoted protection must survive even where its verb is not an edit verb.
    for start, end in spans:
        for value in re.findall(r'`([^`\r\n]+)`', prompt[start:end]):
            protections.extend(_autonomy_paths(workspace, [value]))
    writes = list(dict.fromkeys(positives))
    protected = list(dict.fromkeys(protections))
    conflict = any(a == b or a.startswith(b + '/') or b.startswith(a + '/') for a in writes for b in protected)
    checks = []
    exits = re.findall(r'(?:预期退出码|expected exit)\s*[:：]\s*(-?\d+)', prompt, flags=re.I)
    invalid_check = len(exits) > 1 or bool(exits and exits[0] != '0')
    for match in declarations:
        try:
            words = _autonomy_check_words(match[1].strip())
        except (TypeError, ValueError):
            invalid_check = True
            continue
        options = [row for row in registrations if list(row['argv']) == words
                   or words == [row['recipe_id']]]
        if len(options) != 1 or options[0] in [item['registration'] for item in checks]:
            invalid_check = True
            continue
        checks.append(dict(registration=options[0], source=match[0], origin='user'))
    invalid_check |= len(checks) > 4
    read_only = bool(_AUTONOMY_READ.search(prompt.strip())) and not edit_count and not writes and not declarations
    has_assertions = re.search(r'(?:内容断言|content assertion)\s*[:：]', prompt, re.I) is not None
    return dict(writes=writes, protected=protected, checks=checks, conflict=conflict,
                unresolved=unresolved or not writes and not read_only or edit_count > 1 and not source_scope,
                invalid_check=invalid_check, read_only=read_only, strict=bool(_AUTONOMY_STRICT.search(prompt)),
                has_assertions=has_assertions)


def build_autonomy_draft(*, task_id, workspace, prompt, intent, proposal=None, brief=False):
    plan = intent is None
    writes = [] if plan else list(intent['writes'])
    protections = [] if plan else list(intent['protected'])
    checks = [] if plan else intent['checks']
    sources = {name: _field(name, prompt) for name in writes}
    if proposal is not None:
        paths = _autonomy_paths(workspace, list(proposal.files))
        sources.update({name: _field(name, proposal.summary, 'model') for name in paths if name not in sources})
        writes = list(sources)
    criteria, fields, recipes, reads = [], [], {}, {}
    for index, check in enumerate(checks, 1):
        check_id = f'CHECK-{index}'
        row = check['registration']
        for name in row['input_paths']:
            reads[name] = _field(name, 'Registered check input', 'trusted_template')
        criteria.append(_field(dict(criterion_id=check_id, description='Run the declared check and exit zero',
                                    evidence_method='run_tests', evidence_paths=list(row['input_paths'])),
                               check['source'], 'trusted_template'))
        fields.append(_field(dict(check_id=check_id, criterion_ids=[check_id], argv=list(row['argv']),
                                  cwd=row['cwd'], timeout_s=row['timeout_s'], expected_exit=0,
                                  environment_profile='default', result_match={}, applicable=True),
                             check['source'], check['origin']))
        recipes[check_id] = {key: row[key] for key in ('recipe_id', 'input_paths', 'oracle_paths')}
    if not criteria or not plan and intent['strict']:
        title = 'Read-only exploration' if plan else 'Review the requested deliverable'
        criteria.append(_field(dict(criterion_id='HUMAN-REVIEW', description=title, evidence_method='human_review'),
                               prompt, 'trusted_template'))
    for name, origin, source in _read_only_resources(workspace, prompt, writes) if writes else ():
        reads.setdefault(name, _field(name, source, origin))
    for name in _navigation_dirs(workspace, writes, protections):
        reads.setdefault(name, _field(name, 'Read-only navigation', 'trusted_template'))
    for name in protections:
        reads[name] = _field(name, prompt)
    allowed = reads | sources
    assertions, source = ([], '') if plan else _content_assertions(
        workspace, prompt, criteria, list(allowed), enabled=True)
    draft = dict(draft_id=task_id, user_intent=prompt, request=_field(prompt, prompt),
                 schema_version=5 if protections else 4 if assertions else 3,
                 success_conditions=criteria, verification_plan=fields,
                 allowed_paths=list(allowed.values()) or [_field('.', 'Read-only workspace', 'trusted_template')],
                 repo_root=str(Path(workspace).resolve()), supersedes_revision=None)
    if protections:
        draft['must_not_modify'] = [reads[name] for name in protections]
    if draft['schema_version'] >= 4:
        draft['intent_assertions'] = [_field(assertion, source) for assertion in assertions]
    needs_confirmation = brief or bool(protections or assertions or proposal)
    mapping = 'candidate_requires_human_confirmation' if needs_confirmation else 'exact_user_template'
    contract = ('brief_v1' if plan else 'strict_v1' if intent['strict'] or assertions
                else 'declared_checks_v1' if checks else 'artifact_only_v1')
    return TaskDraftCandidate(draft, needs_confirmation, mapping), writes, contract, recipes


def build_discovery_draft(*, task_id, workspace, prompt):
    """G02.1 -- the read-only discovery admission draft.

    The design's invariant is enforced by ABSENCE, not by a marker field: `allowed_paths=["."]`
    with no write capability means the Core authority revision for this run cannot authorize a
    write at all, so there is nothing `must_not_modify` needs to protect and the schema-5
    confirmation fence (Core refuses a protection without one) is not tripped. Concretely:

    - `allowed_paths` stays the whole-workspace READ scope from `build_task_draft`;
    - `verification_plan` is empty (there is no write to verify);
    - only human-review criteria survive (a discovery run cannot declare a check);
    - `needs_confirmation` is False: zero writes happen before any confirmation, and the WRITE
      scope proposal is what G02.2's single confirmation will bind later.
    """
    candidate = build_task_draft(task_id=task_id, workspace=Path(workspace), prompt=prompt,
                                 core_content_assertions=False)
    draft = dict(candidate.draft)
    draft.pop("must_not_modify", None)
    draft.pop("intent_assertions", None)
    # The discovery READ scope is the whole workspace and nothing else: prompt-declared paths
    # are write-scope material for the LATER proposal, never part of the exploration grant.
    draft["allowed_paths"] = [_field(".", "discovery admission", "trusted_template")]
    draft["verification_plan"] = []
    draft["schema_version"] = 3
    human_review = [
        c for c in draft["success_conditions"]
        if isinstance(c, dict) and isinstance(c.get("value"), dict)
        and c["value"].get("evidence_method") == "human_review"
    ]
    if not human_review:
        human_review = [dict(value=dict(criterion_id="DISCOVERY-1",
            description="Owner reviews the exploration result", evidence_method="human_review"),
            origin="trusted_template", source_text="discovery admission")]
    draft["success_conditions"] = human_review
    return TaskDraftCandidate(draft, False, "discovery_read_only")


# OV02: read-only target projection; no admission or file effects.
import os
from pathlib import Path
import re
from typing import Callable

from ..runtime.native_paths import (
    NativePathPolicy, NativePathRefused, reject_reparse_segments, sensitive_path,
)


_target_DESKTOP_EN = re.compile(
    r"(?<![A-Za-z0-9_./\\-])(?:Windows\s+)?Desktop(?![A-Za-z0-9_/\\-]|\.[A-Za-z0-9_])", re.I)
_target_DESKTOP_ZH = re.compile(
    r"(?<![A-Za-z0-9_./\\-])(?:Windows\s*)?桌面(?!应用|端|软件|程序|产品|客户端|背景|壁纸|[A-Za-z0-9_/\\-]|\.[A-Za-z0-9_])", re.I)
_target_AMBIGUOUS_LOCATION = re.compile(r"(?:在|到|至|于|往)\s*((?:那个|这个|那里|那里边|该)(?:目录|文件夹|位置)?)")
_target_ABSOLUTE_QUOTED = re.compile(r"[`\"']((?:[A-Za-z]:[\\/]|\\\\|/)[^`\"'\r\n]+)[`\"']")


def resolve_windows_desktop() -> Path:
    """Resolve FOLDERID_Desktop using SHGetKnownFolderPath, without path guessing."""
    if os.name != "nt":
        raise OSError("KNOWN_FOLDER_UNAVAILABLE")
    import ctypes
    from ctypes import wintypes
    import uuid

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    desktop_id = GUID.from_buffer_copy(uuid.UUID("B4BFCC3A-DB2C-424C-B029-7FE99A87C641").bytes_le)
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    get_folder = shell.SHGetKnownFolderPath
    get_folder.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                           ctypes.POINTER(ctypes.c_void_p)]
    get_folder.restype = ctypes.c_long
    allocator = ctypes.WinDLL("ole32", use_last_error=True)
    free = allocator.CoTaskMemFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = None
    pointer = ctypes.c_void_p()
    try:
        # KF_FLAG_DONT_VERIFY reads the configured target even if it is currently
        # unavailable; no CREATE flag, environment fallback, or model path is used.
        result = get_folder(ctypes.byref(desktop_id), 0x4000, None, ctypes.byref(pointer))
        if result != 0 or not pointer.value:
            raise OSError("KNOWN_FOLDER_UNAVAILABLE")
        selected = Path(ctypes.wstring_at(pointer.value))
        if not selected.is_absolute():
            raise OSError("KNOWN_FOLDER_UNAVAILABLE")
        return selected
    finally:
        if pointer.value:
            free(pointer)


def _target_absolute(path: str | Path) -> Path:
    if not isinstance(path, (str, Path)) or not str(path) or "\x00" in str(path):
        raise NativePathRefused("PATH_INVALID")
    selected = Path(path)
    if not selected.is_absolute() or ".." in selected.parts:
        raise NativePathRefused("PATH_INVALID")
    return Path(os.path.abspath(selected))


def _target_guard(path: Path) -> None:
    # Check original components before resolve: normalizing a reparse target first
    # would remove the component whose presence must deny the new dispatch.
    reject_reparse_segments(path)
    if sensitive_path(path):
        raise NativePathRefused("SENSITIVE_PATH")
    if path.resolve(strict=False) != path:
        raise NativePathRefused("PHYSICAL_PATH_CHANGED")


def _target_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _target_selection(prompt: str, workspace: Path, resolver: Callable[[], Path]) -> tuple:
    # A quoted input/reference path cannot hide a separate Desktop destination.
    # Conversely, the word Desktop within an absolute path is already a literal
    # user path and must not be replaced by the platform's configured Desktop.
    absolutes = list(_target_ABSOLUTE_QUOTED.finditer(prompt))
    desktop = next((match for pattern in (_target_DESKTOP_ZH, _target_DESKTOP_EN)
        for match in pattern.finditer(prompt)
        if not any(path.start() <= match.start() < path.end() for path in absolutes)), None)
    if desktop:
        try:
            resolved = _target_absolute(resolver())
        except (OSError, TypeError, ValueError):
            return "WINDOWS_DESKTOP", desktop.group(), None, "KNOWN_FOLDER_UNAVAILABLE"
        return "WINDOWS_DESKTOP", desktop.group(), resolved, None
    if absolutes:
        raw = absolutes[0].group(1)
        try:
            return "EXPLICIT_PATH", raw, _target_absolute(raw), None
        except (NativePathRefused, OSError):
            return "EXPLICIT_PATH", raw, None, "PATH_INVALID"
    unresolved = _target_AMBIGUOUS_LOCATION.search(prompt)
    if unresolved:
        return "UNRESOLVED", unresolved.group(1), None, "TARGET_LOCATION_UNRESOLVED"
    return "WORKSPACE", None, workspace, None


def project_target(
    prompt: str, *, selected_workspace: Path,
    workspace_allowlist: tuple[Path, ...],
    admitted_workspace: Path | None = None,
    write_scopes: tuple[str, ...] | None = None,
    must_not_modify: tuple[str, ...] = (),
    host_private_paths: tuple[str, ...] = (),
    desktop_resolver: Callable[[], Path] | None = None,
) -> dict:
    """Project Outcome V1 target fields, without granting or changing permission.

    Preflight passes no admitted workspace. The owner must project again from the
    actual Core-admitted root and write scopes before dispatching an explicit
    target. A selected path and Host allowlist alone never imply AUTHORIZED.
    """
    workspace = _target_absolute(selected_workspace)
    kind, source, target, unresolved = _target_selection(
        prompt, workspace, desktop_resolver or resolve_windows_desktop)
    admitted = _target_absolute(admitted_workspace) if admitted_workspace is not None else None
    reasons = []

    def reason(code):
        if code not in reasons and len(reasons) < 16:
            reasons.append(code)

    result = dict(kind=kind, sourceText=source,
        displayPath=str(target) if target is not None else None,
        selectedWorkspacePath=str(workspace),
        admittedWorkspacePath=str(admitted) if admitted is not None else None,
        status="UNRESOLVED", reasonCodes=reasons, decisionRequired=True)
    if unresolved:
        reason(unresolved)
        return result
    try:
        _target_guard(workspace)
        if not workspace.is_dir():
            raise NativePathRefused("WORKSPACE_INVALID")
        allowlisted = tuple(_target_absolute(path) for path in workspace_allowlist)
        if workspace not in allowlisted:
            reason("WORKSPACE_NOT_AUTHORIZED")
        _target_guard(target)
    except (NativePathRefused, OSError) as exc:
        reason(getattr(exc, "code", "PATH_UNREADABLE"))
    if not _target_within(target, workspace):
        reason("TARGET_OUTSIDE_WORKSPACE")
    if admitted is None:
        reason("CORE_ADMISSION_REQUIRED")
    elif admitted != workspace:
        reason("CORE_WORKSPACE_MISMATCH")
    elif not _target_within(target, admitted):
        reason("TARGET_OUTSIDE_CORE_WORKSPACE")
    elif write_scopes is None:
        reason("CORE_WRITE_SCOPE_REQUIRED")
    else:
        try:
            policy = NativePathPolicy(workspace_root=admitted,
                read_scopes=write_scopes, write_scopes=write_scopes,
                must_not_modify=must_not_modify, host_private_paths=host_private_paths)
            policy.check(str(target), write=True)
        except (NativePathRefused, OSError) as exc:
            code = getattr(exc, "code", "PATH_UNREADABLE")
            reason("CORE_WRITE_SCOPE_REQUIRED" if code == "WRITE_SCOPE" else code)
    if not reasons:
        result.update(status="AUTHORIZED", decisionRequired=False)
    elif reasons == ["CORE_ADMISSION_REQUIRED"]:
        result["status"] = "UNRESOLVED"
    elif "TARGET_OUTSIDE_WORKSPACE" in reasons:
        result["status"] = "NEEDS_USER_DECISION"
    else:
        result["status"] = "OUTSIDE_SCOPE"
    return result


def preflight_blocked(target: dict) -> bool:
    """Deny an explicit conflict before admission; do not gate ordinary prompts."""
    if target.get("kind") == "WORKSPACE":
        return False
    reasons = set(target.get("reasonCodes", ()))
    return target.get("status") != "AUTHORIZED" and reasons != {"CORE_ADMISSION_REQUIRED"}


def target_blocks_dispatch(target: dict) -> bool:
    """Final deny gate for explicit targets; it cannot authorize an effect itself."""
    return target.get("kind") != "WORKSPACE" and target.get("status") != "AUTHORIZED"
