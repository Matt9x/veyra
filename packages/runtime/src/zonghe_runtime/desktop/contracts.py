"""Bounded desktop commands. Renderer payloads never carry Core authority."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Mapping, get_args
from copy import deepcopy
import hashlib
import json
import re

MAX_FRAME_BYTES = 1 << 20
MAX_TEXT_CHARS = 32768
AutonomyMode = Literal["plan", "auto_edit", "full_auto"]
AUTONOMY_MODES = frozenset(get_args(AutonomyMode))

_CODING_BUDGET_KEYS = {"requests", "tokens", "tool_calls", "output_bytes", "wall_seconds"}


ADVISORY_KEYS = ("memory_graph", "retrieval_policy", "skillforge")
ADVISORY_SUBCODES = frozenset({
    "PACKAGE_MISSING", "PACKAGE_INCOMPATIBLE", "SOURCE_NOT_REGISTERED", "SOURCE_REFUSED",
    "QUERY_REFUSED", "POLICY_STOP", "AUDIT_REFUSED",
})


def advisory_state_view(components=None, *, effective_revision=None, pending_revision=None,
                        session_id=None, run_id=None, turn=None, metrics=None):
    rows = {}
    for key in ADVISORY_KEYS:
        enabled, subcode = (components or {}).get(key, (False, None))
        if subcode is not None and subcode not in ADVISORY_SUBCODES:
            subcode = "QUERY_REFUSED"
        available = enabled and subcode is None
        rows[key] = dict(enabled=enabled, available=available,
                         reason="OFF" if not enabled else "AVAILABLE" if available else key.upper() + "_UNAVAILABLE",
                         subcode=subcode)
    fields = ("bundleCount", "claimCount", "skillCount", "bundleDigest", "claimDigest", "skillDigest")
    return dict(components=rows, effectiveRevision=effective_revision, pendingRevision=pending_revision,
                sessionId=session_id, runId=run_id, turn=turn,
                **{field: (metrics or {}).get(field) for field in fields})


def extension_ecosystem_view(*, revision, pending, tool_search, snapshot, resources,
                             advisory_hooks=False, advisory_status="UNKNOWN"):
    """Project bounded Host and live Core evidence for both public surfaces."""
    def identifier(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) is not None

    rows = []
    for row in resources:
        if (not identifier(row["extensionId"]) or not identifier(row["resourceId"])
                or row["transport"] not in ("stdio", "streamable_http")):
            continue
        rows.append({
            "extensionId": row["extensionId"], "resourceId": row["resourceId"],
            "transport": row["transport"], "enabled": row["enabled"], "versionId": row["versionId"],
            "health": row["health"] if row["health"] in ("OFF","STARTING","HEALTHY","DEGRADED","EXPIRED","CLOSED") else "UNKNOWN",
            "reason": row["reason"] if re.fullmatch(r"[A-Z0-9_]{1,96}", row["reason"] or "") else "UNKNOWN",
            "provenance": row["provenance"],
        })
    hook_status = advisory_status if isinstance(advisory_status, str) and re.fullmatch(r"[A-Z0-9_]{1,96}", advisory_status) else "UNKNOWN"
    return {
        "schemaVersion": 1, "effectiveRevision": revision, "pendingActivation": pending,
        "mcp": sorted(rows, key=lambda row: (row["extensionId"],row["resourceId"])),
        "toolBridge": {"status": snapshot.status, "digest": snapshot.snapshot_digest,
                       "versions": dict(snapshot.versions), "candidateCount": len(snapshot.tools),
                       "provenance": "HOST_PINNED_SNAPSHOT" if snapshot.snapshot_digest else "UNKNOWN"},
        "toolSearchEnabled": tool_search,
        "hooks": {"enabled": advisory_hooks, "lastStatus": hook_status if advisory_hooks else "UNKNOWN",
                  "provenance": "HOST_ADVISORY" if advisory_hooks and hook_status != "UNKNOWN" else "UNKNOWN"},
    }


def coding_children_view(rows, session_id, run_id):
    """Project only data for the active task/run and only approved public fields."""
    def budget(value):
        return (isinstance(value, dict) and set(value) == _CODING_BUDGET_KEYS
                and all(type(item) is int and 0 <= item <= 2 ** 53 - 1 for item in value.values()))

    def path(value):
        return (type(value) is str and 0 < len(value) <= 4096
                and all(part not in ('', '.', '..') and not part.endswith(('.', ' '))
                        for part in value.split('/'))
                and all(ord(char) >= 32 and char not in '\\:*?[]<>"|~' for char in value))

    if type(run_id) is not str or not isinstance(rows, (tuple, list)) or len(rows) > 3:
        return []
    result = []
    for row in rows:
        if not isinstance(row, dict) or row.get('runId') != run_id or row.get('sessionId', session_id) != session_id:
            return []
        batch, child = row.get('batchId'), row.get('childId')
        paths, status, usage = row.get('writePaths'), row.get('status'), row.get('usage')
        limit, merge, reason = row.get('budgetLimit'), row.get('mergeState'), row.get('reason')
        mode = row.get('publishIsolationMode', 'service_managed')
        if (type(batch) is not str or re.fullmatch(r'coding-[0-9a-f]{64}', batch) is None
                or type(child) is not str or child not in {f'{batch}-{index}' for index in range(3)}
                or type(paths) is not list or not 1 <= len(paths) <= 16 or not all(path(item) for item in paths)
                or status not in ('queued', 'running', 'returned', 'failed', 'cancelled', 'unknown')
                or merge not in ('pending', 'merged', 'rejected', 'unknown')
                or mode not in ('service_managed', 'local_owner_handle_lock')
                or not budget(limit) or usage is not None and not budget(usage)):
            return []
        if reason is not None and (type(reason) is not str or re.fullmatch(r'[A-Z][A-Z0-9_]{0,95}', reason) is None):
            reason = 'CHILD_DIAGNOSTIC_UNAVAILABLE'
        result.append(dict(sessionId=session_id, runId=run_id, batchId=batch, childId=child,
                           writePaths=list(paths), status=status, budgetLimit=dict(limit),
                           usage=None if usage is None else dict(usage), mergeState=merge, reason=reason,
                           publishIsolationMode=mode))
    if len({row['childId'] for row in result}) != len(result):
        return []
    return result


class RequestError(ValueError):
    def __init__(self, code: str = "SCHEMA_INVALID"):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class DesktopRequest:
    request_id: str
    method: str
    payload: dict[str, Any]


# (required fields, allowed fields); unknown fields fail closed.
SCHEMAS = {
    "workbench.snapshot": (set(), {"outcomeCursor"}),
    "workbench.start": ({"workspacePath", "prompt"}, {"workspacePath", "prompt", "autonomyMode", "imageAttachmentsV1"}),
    "workbench.stageImages": ({"paths", "sourceKind"}, {"paths", "sourceKind", "workspacePath", "sessionId"}),
    "workbench.releaseImages": ({"imageAttachmentsV1"}, {"imageAttachmentsV1"}),
    # UPG6/7 -- a fresh verification-only task. The payload is deliberately IDENTICAL to
    # `workbench.start` so that "verification-only" stays a HOST decision: a renderer or CLI
    # cannot declare itself into the v1 phase, and no authority field crosses the boundary.
    "workbench.startVerification": ({"workspacePath", "prompt"}, {"workspacePath", "prompt"}),
    # G02.1 -- the read-only discovery start. Deliberately the SAME payload shape as
    # `workbench.start`: discovery is a HOST decision (which draft gets built, which tools the
    # run gets), never a renderer-declared authority field.
    "workbench.startDiscovery": ({"workspacePath", "prompt"}, {"workspacePath", "prompt"}),
    # G02.2 -- ingest the sealed proposal of a FINISHED discovery task into a NEW write-task
    # draft that waits for the standard explicit confirmation. The Host re-validates the
    # proposal; the discovery record itself never gains write scope.
    "workbench.ingestProposal": ({"discoveryTaskId"}, {"discoveryTaskId"}),
    "workbench.select": ({"sessionId"}, {"sessionId"}),
    "workbench.taskStatus": ({"sessionId"}, {"sessionId"}),
    "workbench.fork": (set(), {"prompt", "fromEventId"}),
    "workbench.submitMessage": ({"kind", "content"}, {"kind", "content", "payload", "imageAttachmentsV1"}),
    "workbench.submitAnswer": ({"questionId", "answer"}, {"questionId", "answer"}),
    "workbench.approve": ({"requestId", "decision"}, {"requestId", "decision"}),
    "workbench.reviewOutput": ({"reviewId", "decision"}, {"reviewId", "decision"}),
    "workbench.refreshReviews": ({"sessionId"}, {"sessionId"}),
    "workbench.captureReview": ({"sessionId", "reviewId"}, {"sessionId", "reviewId"}),
    "workbench.presentReview": ({"sessionId", "reviewId"}, {"sessionId", "reviewId"}),
    "workbench.presentDeliveryReview": ({"sessionId", "deliveryId"}, {"sessionId", "deliveryId"}),
    "workbench.acknowledgeDelivery": (
        {"sessionId", "deliveryId", "displayBinding"}, {"sessionId", "deliveryId", "displayBinding"},
    ),
    "workbench.decideReview": ({"reviewRef", "decision", "objectKind"}, {"reviewRef", "decision", "objectKind", "displayBinding"}),
    # The confirmation must name the DISPLAYED VERSION it covers. `digest` is Core's
    # draft-only digest; `displayBinding` is the whole-display binding the user was
    # shown (draft + budget + capabilities + workspace + proposal source). ACCEPT
    # requires it so a blind replay of an old view is refused after a refresh; REJECT
    # may omit it so a user can always refuse.
    "workbench.confirmDraft": ({"draftId", "digest", "decision"}, {"draftId", "digest", "decision", "displayBinding"}),
    "workbench.setDraftAutonomy": (
        {"draftId", "digest", "displayBinding", "autonomyMode"},
        {"draftId", "digest", "displayBinding", "autonomyMode"},
    ),
    # RA07-B -- the user's own pre-admission file-review choice on a draft that is
    # still waiting for its first confirmation. `fileReview` is exactly one
    # ordinary literal path inside the draft's declared write scope, or null to
    # revoke a previous choice; the host template validates and re-presents.
    "workbench.updateDraftFileReview": ({"draftId", "fileReview"}, {"draftId", "fileReview"}),
    "workbench.verify": (set(), set()),
    "workbench.files": (set(), set()),
    "workbench.changes": (set(), set()),
    # D4b -- the settled before/after/current file projection for one issued review. A READ:
    # it renders facts from the edit journal + disk, and it grants nothing.
    "workbench.reviewChangeProjection": ({"reviewRef"}, {"reviewRef"}),
    "workbench.rollbackPreview": (set(), {"sessionId"}),
    # G04 -- the SESSION-REWIND column, deliberately separate from the file-rollback column
    # above. `preview` is a READ (it renders the recorded anchors and what a restore would
    # and would not recover); `record` and `restore` are explicit operator actions. Neither
    # grants execution authority, and `restore` never replays a settled or UNKNOWN effect.
    "workbench.rewind": ({"action"}, {"action", "anchorName"}),
    "workbench.readFile": ({"path"}, {"path"}),
    "workbench.fileAction": ({"action"}, {"action", "fileRef", "folderRef"}),
    "workbench.rollback": ({"planId", "digest"}, {"planId", "digest", "sessionId"}),
    "workbench.control": ({"verb"}, {"verb"}),
    # G11 B5 -- the terminal is a USER surface (a model that types into a user's process is
    # exactly what G11.2 forbids), so this method is the CLI/Host path to the session's ONE
    # terminal handle, not a tool call: the facade resolves `session.native_terminal`, which
    # exists only when the Host config enabled `jobs.interactive_stdin`. `open` starts the
    # session's persistent terminal over an already-declared job executable; `send`/`follow`/
    # `interrupt` act on it. There is no second executor here: the process tree is the jobs
    # registry's, the budgets are the jobs config's, and a refusal is typed, never guessed.
    "workbench.terminalOperation": (
        {"action"},
        {"action", "content", "cursor", "limit", "argv", "terminalId"},
    ),
    # UPG5 -- the finite MCP Host operation surface. A renderer or CLI can ask the HOST to
    # perform one of six already-reviewed operations against an already-enabled extension
    # resource; it can never name a wire, a header, an environment or an answer.
    #
    # Why so small, and why it stays small: a tool CALL is a reviewed tool action and travels
    # the ordinary dispatch path, so this surface is not a second executor. `respond` names a
    # Core-issued server-request ref and Core derives the reply from its own record -- the
    # caller cannot supply `result`/`error`, because a renderer that answers its own homework
    # is exactly the failure this boundary exists to refuse. `cancel` names a Core-issued
    # exchange ref for a dispatch this run already made.
    #
    # `startup`, `tools_list` and `ping` are deliberately NOT here yet: the frozen contract
    # allows them as reviewed selectors, but until their exact authority shape is wired they
    # would be an unclassified hole, and an absent method is a refusal rather than a guess.
    "workbench.mcpOperation": (
        {"taskId", "extensionId", "resourceId", "operation"},
        {"taskId", "extensionId", "resourceId", "operation", "serverRequestRef", "exchangeRef"},
    ),
    "workbench.timeline": (set(), {"cursor", "limit"}),
    "workbench.activitySnapshot": ({"sessionId"}, {"sessionId", "beforeSequence", "limit"}),
    "workbench.activityEvents": ({"sessionId", "afterSequence"}, {"sessionId", "afterSequence", "limit"}),
    "workbench.activityPreference": ({"sessionId", "itemId", "expanded"}, {"sessionId", "itemId", "expanded"}),
    "workbench.readArtifact": ({"artifactId"}, {"artifactId", "offset", "limit"}),
    "settings.providers": (set(), set()),
    "settings.capabilities": (set(), set()),
    # Host/CLI only. Electron's renderer allowlist intentionally stays unchanged.
    "settings.read": (set(), set()),
    "settings.context": (set(), set()),
    "settings.providerOptions": (set(), set()),
    "settings.preflight": ({"live"}, {"live", "expectedRevision"}),
    "settings.validate": ({"intent"}, {"intent"}),
    "settings.save": ({"intent", "expectedRevision", "confirmedScopeDigest"}, {"intent", "expectedRevision", "confirmedScopeDigest"}),
    "app.shutdown": (set(), set()),
}
READ_METHODS = frozenset({"workbench.snapshot", "workbench.taskStatus", "workbench.timeline", "workbench.activitySnapshot", "workbench.activityEvents", "workbench.readArtifact", "workbench.files", "workbench.changes", "workbench.reviewChangeProjection", "workbench.presentDeliveryReview", "workbench.rollbackPreview", "settings.providers", "settings.capabilities", "settings.read", "settings.validate", "settings.context", "settings.providerOptions"})

# G04: `workbench.rewind` with action="preview" is a pure read of the recorded anchors; the
# other two actions are explicit operator mutations and are therefore NOT in READ_METHODS.
READ_ACTIONS = {"workbench.rewind": frozenset({"preview"})}


def image_handles_valid(value):
    return (type(value) is list and 1 <= len(value) <= 4
            and all(type(item) is str and re.fullmatch(r"img-[a-f0-9]{32}", item) for item in value)
            and len(set(value)) == len(value))


def attachment_metadata_valid(row):
    return (type(row) is dict and set(row) == {
        "attachmentId", "sha256", "mimeType", "width", "height", "byteSize", "sourceKind"}
        and image_handles_valid([row["attachmentId"]])
        and type(row["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", row["sha256"]) is not None
        and row["mimeType"] in ("image/png", "image/jpeg", "image/webp")
        and row["sourceKind"] in ("cli", "desktop")
        and all(type(row[key]) is int and 1 <= row[key] <= 4096 for key in ("width", "height"))
        and row["width"] * row["height"] <= 8_000_000
        and type(row["byteSize"]) is int and 1 <= row["byteSize"] <= 512 << 10)


def validate_request(value: Any) -> DesktopRequest:
    if type(value) is not dict or set(value) != {"requestId", "method", "payload"}:
        raise RequestError()
    request_id, method, payload = value["requestId"], value["method"], value["payload"]
    if type(request_id) is not str or not 1 <= len(request_id) <= 128 or not request_id.strip():
        raise RequestError("MISSING_REQUEST_ID")
    if type(method) is not str or method not in SCHEMAS:
        raise RequestError("UNKNOWN_METHOD")
    required, allowed = SCHEMAS[method]
    if type(payload) is not dict or not required <= payload.keys() or not payload.keys() <= allowed:
        raise RequestError()
    if "imageAttachmentsV1" in payload:
        if not image_handles_valid(payload["imageAttachmentsV1"]):
            raise RequestError()
        if method == "workbench.submitMessage" and (payload["kind"] not in ("steer", "follow_up")
                or type(payload.get("payload")) is not dict or not payload["payload"].get("sessionId")):
            raise RequestError()
    if method == "workbench.stageImages":
        paths = payload["paths"]
        if (type(paths) is not list or not 1 <= len(paths) <= 4
                or any(type(path) is not str or not 1 <= len(path) <= 2048 or "\x00" in path for path in paths)
                or payload["sourceKind"] not in ("cli", "desktop")
                or ("sessionId" in payload) == ("workspacePath" in payload)):
            raise RequestError()
        if "sessionId" in payload and (type(payload["sessionId"]) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", payload["sessionId"])):
            raise RequestError()
    if method == "settings.preflight":
        if type(payload["live"]) is not bool:
            raise RequestError()
        if payload["live"]:
            revision = payload.get("expectedRevision")
            if type(revision) is not str or re.fullmatch(r"[a-f0-9]{64}", revision) is None:
                raise RequestError()
        elif set(payload) != {"live"}:
            raise RequestError()
        return DesktopRequest(request_id, method, payload)
    if method in {"settings.read", "settings.validate", "settings.save"}:
        # Import lazily: native_config composes backend/service, while metadata
        # requests must never eagerly import the model execution adapter.
        if "intent" in payload:
            from .native_settings import SettingsError, parse_settings_intent
            try:
                parse_settings_intent(payload["intent"])
            except SettingsError:
                raise RequestError("SETTINGS_INVALID") from None
        if method == "settings.save":
            revision, digest = payload["expectedRevision"], payload["confirmedScopeDigest"]
            if type(revision) is not str or not re.fullmatch(r"missing|unreadable|(?:invalid:)?[0-9a-f]{64}", revision):
                raise RequestError()
            if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise RequestError()
        return DesktopRequest(request_id, method, payload)
    for key, item in payload.items():
        if key in {"imageAttachmentsV1", "paths"} and (key == "imageAttachmentsV1" or method == "workbench.stageImages"):
            continue
        if key == "autonomyMode":
            if type(item) is not str or item not in AUTONOMY_MODES:
                raise RequestError()
        elif key == "expanded" and method == "workbench.activityPreference":
            if type(item) is not bool:
                raise RequestError()
        elif key in {"beforeSequence", "afterSequence"}:
            if type(item) is not int or not 0 <= item <= 9007199254740991:
                raise RequestError()
        elif key == "displayBinding" and method == "workbench.decideReview":
            try:
                _ra04b_validate_presentation(item)
            except (KeyError, TypeError, ValueError, OverflowError):
                raise RequestError("REVIEW_DISPLAY_MISMATCH") from None
        elif key == "fileReview" and method == "workbench.updateDraftFileReview":
            if item is not None and (type(item) is not dict or set(item) != {"path"}
                    or type(item["path"]) is not str or not 1 <= len(item["path"]) <= 512
                    or "\x00" in item["path"]):
                raise RequestError()
        elif key in {"cursor", "offset", "limit"}:
            cap = 65536 if method == "workbench.readArtifact" else 500 if method.startswith("workbench.activity") else 1000
            if type(item) is not int or item < (1 if key == "limit" else 0) or (key == "limit" and item > cap):
                raise RequestError()
        elif method == "workbench.terminalOperation" and key == "argv":
            # The one list-shaped payload in the Host surface: the terminal's argv. Bounded
            # like the jobs argv is bounded, refused on NULs, and never parsed for meaning.
            if type(item) is not list or not item or len(item) > 64 or any(
                    type(v) is not str or not v or "\x00" in v or len(v) > 4096 for v in item):
                raise RequestError()
        elif method == "workbench.terminalOperation" and key == "content":
            # Stdin bytes may legitimately be whitespace-only; only emptiness is invalid.
            if type(item) is not str or not item or len(item) > MAX_TEXT_CHARS:
                raise RequestError()
        elif key == "payload":
            if type(item) is not dict or not set(item) <= {"question_id", "verb", "sessionId"}:
                raise RequestError()
            if any(type(v) is not str or not v.strip() or len(v) > 256 for v in item.values()):
                raise RequestError()
        elif type(item) is not str or not item.strip() or len(item) > MAX_TEXT_CHARS:
            raise RequestError()
    if method == "workbench.control" and payload["verb"] not in {"pause", "cancel", "resume", "fork"}:
        raise RequestError()
    if method == "workbench.terminalOperation" and payload["action"] not in {"open", "send", "follow", "interrupt"}:
        # Pinned to runtime `TERMINAL_VERBS` by test_gap_g11_terminal.py; kept literal here so
        # the wire validator never imports the runtime layer.
        raise RequestError()
    if method == "workbench.fileAction":
        if len(set(payload) & {"fileRef", "folderRef"}) != 1:
            raise RequestError()
        action = payload["action"]
        if action not in {"PREVIEW", "REVEAL", "OPEN_IN_VIEWER"} or ("folderRef" in payload and action != "REVEAL"):
            raise RequestError()
        key = "fileRef" if "fileRef" in payload else "folderRef"
        if not re.fullmatch(r"(?:file|folder)-ref-[A-Za-z0-9_-]{1,128}", payload[key]):
            raise RequestError()
    if method == "workbench.mcpOperation":
        operation = payload["operation"]
        # The operation decides which ref, if any, is legal -- and nothing else. A ref on an
        # operation that has no use for one is refused, not ignored: accepting it would mean
        # the caller learned nothing about the shape it must respect.
        allowed_ref = {"respond": "serverRequestRef", "cancel": "exchangeRef"}.get(operation)
        if allowed_ref is None:
            if "serverRequestRef" in payload or "exchangeRef" in payload:
                raise RequestError("MCP_OPERATION_REF_NOT_REQUIRED")
        else:
            if "serverRequestRef" in payload and allowed_ref != "serverRequestRef":
                raise RequestError("MCP_OPERATION_REF_MISMATCH")
            if "exchangeRef" in payload and allowed_ref != "exchangeRef":
                raise RequestError("MCP_OPERATION_REF_MISMATCH")
            if allowed_ref not in payload:
                raise RequestError("MCP_OPERATION_REF_REQUIRED")
        if "operation" in payload and operation not in {
            "get_events", "delete_session", "respond", "cancel", "enable", "disable",
        }:
            raise RequestError("MCP_OPERATION_UNSUPPORTED")
    if method == "workbench.approve" and payload["decision"] not in {"allow", "deny"}:
        raise RequestError()
    if method == "workbench.reviewOutput" and payload["decision"] not in {"accept", "reject"}:
        raise RequestError()
    if method == "workbench.decideReview":
        if (payload["decision"] not in {"accept", "reject"}
                or payload["objectKind"] not in {"MODEL_RESPONSE", "MODEL_RESPONSE_WITH_FILES"}
                or not re.fullmatch(r"review-ref-[A-Za-z0-9_-]{1,128}", payload["reviewRef"])
                or payload["decision"] == "accept" and "displayBinding" not in payload):
            raise RequestError("REVIEW_DISPLAY_BINDING_REQUIRED")
    if method == "workbench.confirmDraft":
        if payload["decision"] not in {"accept", "reject"}:
            raise RequestError()
        binding = payload.get("displayBinding")
        if binding is not None and (type(binding) is not str
                                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", binding)):
            raise RequestError("DRAFT_DISPLAY_BINDING_INVALID")
    if method in {"workbench.setDraftAutonomy", "workbench.acknowledgeDelivery"}:
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["displayBinding"]):
            raise RequestError()
    if method == "workbench.setDraftAutonomy" and not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["digest"]):
        raise RequestError()
    if method in {"workbench.taskStatus", "workbench.presentDeliveryReview", "workbench.acknowledgeDelivery",
                  "workbench.setDraftAutonomy", "workbench.rollback", "workbench.rollbackPreview"}:
        for key in ("sessionId", "deliveryId", "draftId"):
            if key in payload and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", payload[key]):
                raise RequestError()
    if method == "workbench.readFile":
        path=payload["path"]
        try:encoded=path.encode("utf-8",errors="strict")
        except UnicodeError:raise RequestError() from None
        if len(path)>2048 or len(encoded)>8192 or "\x00" in path:raise RequestError()
    if method == "workbench.rollback":
        if len(payload["planId"])>128 or not re.fullmatch(r"[0-9a-fA-F]{64}",payload["digest"]):
            raise RequestError()
    if method == "workbench.rewind":
        # Closed vocabulary: preview is a read; record/restore are explicit operator actions.
        action = payload["action"]
        if action not in {"preview", "record", "restore"}:
            raise RequestError("REWIND_ACTION_UNSUPPORTED")
        name = payload.get("anchorName")
        if action in {"record", "restore"}:
            if type(name) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
                raise RequestError("REWIND_ANCHOR_NAME_INVALID")
        elif name is not None and (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name)):
            raise RequestError("REWIND_ANCHOR_NAME_INVALID")
    if method == "workbench.submitMessage":
        kind, body = payload["kind"], payload.get("payload", {})
        if kind not in {"steer", "follow_up", "answer", "control"}:
            raise RequestError()
        if "sessionId" in body and (kind not in {"steer", "follow_up"}
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", body["sessionId"])):
            raise RequestError()
        if kind == "answer" and not body.get("question_id"):
            raise RequestError()
        if kind == "control" and body.get("verb") not in {"pause", "cancel", "resume", "fork"}:
            raise RequestError()
    return DesktopRequest(request_id, method, payload)


def error_reply(request_id: str | None, code: str) -> dict[str, Any]:
    # Never echo exceptions, command arguments, headers or credential values.
    messages = {
        "PROVIDER_UNAVAILABLE": "请先配置并选择模型服务。",
        "PERMISSION_PROFILE_MISSING": "受信配置项 permission_profile 指定的文件不存在，任务未启动。",
        "PERMISSION_PROFILE_UNREADABLE": "受信配置项 permission_profile 指定的文件不可读取，任务未启动。",
        "NO_SESSION": "尚未打开可执行的会话。",
        "REQUEST_CONFLICT": "同一请求标识不能用于不同内容。",
        "OUTCOME_UNKNOWN": "此前请求的效果未知，已停止自动重试。",
        "STATE_IN_USE": "此用户配置已由另一个后台进程使用。",
    }
    return {"requestId": request_id, "ok": False, "error": {"code": code, "message": messages.get(code, "请求未执行，请查看诊断代码。")}}


# OV02: pure Host fact projection; no file or Core authority is granted here.
_EXECUTION = {"NOT_STARTED", "RUNNING", "WAITING", "STOPPED", "FAILED", "CANCELLED", "BLOCKED", "UNKNOWN"}
_CHECKS = {"NOT_RUN", "PENDING", "RECORDED", "PASSED", "FAILED", "REFUSED", "UNKNOWN"}
_REVIEW = {"REQUIRED_NOT_READY", "PENDING", "ACCEPTED", "REJECTED", "EXPIRED", "UNKNOWN"}
_IDENTITY = {"taskId": "task_id", "runId": "run_id", "workspaceId": "workspace_id",
    "authorityRevision": "authority_revision", "engineGeneration": "engine_generation",
    "ownerEpoch": "owner_epoch", "authorityDigest": "authority_digest"}


def _text(value, limit=500):
    return value[:limit] if isinstance(value, str) else None


def _codes(*values):
    result = []
    for value in values:
        for code in value if isinstance(value, (tuple, list)) else [value]:
            if isinstance(code, str) and code and len(code) <= 128 and all(c.isupper() or c.isdigit() or c == "_" for c in code):
                if code not in result:
                    result.append(code)
    return result[:16]


def _source(value):
    """Only opaque identifiers cross this boundary, never physical source paths."""
    value = _text(value, 256)
    if not value or any(c in value for c in ("/", "\\", "\x00")):
        return None
    return value


def _get(row, camel, snake=None):
    return row.get(camel, row.get(snake)) if snake else row.get(camel)


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _criteria(snapshot, facts):
    rows = facts.get("criteria", snapshot.get("criteria", []))
    result = []
    for row in rows if isinstance(rows, (tuple, list)) else []:
        if not isinstance(row, Mapping):
            continue
        row = row.get("value", row)
        if not isinstance(row, Mapping):
            continue
        identifier = _get(row, "criterionId", "criterion_id")
        method = row.get("method", row.get("evidence_method"))
        if isinstance(identifier, str) and method in {"run_tests", "human_review"}:
            result.append(dict(criterionId=identifier[:256], method=method, required=row.get("required") is not False))
    complete = facts.get("criteriaComplete") is True and isinstance(rows, (tuple, list)) and len(rows) == len(result)
    if len({r["criterionId"] for r in result}) != len(result):
        complete = False
    return result, complete


def _outputs(rows):
    result = []
    for row in rows if isinstance(rows, (tuple, list)) else []:
        if not isinstance(row, Mapping):
            continue
        identifier = _get(row, "artifactId", "artifact_id")
        size = _get(row, "sizeBytes", "size_bytes")
        if not isinstance(identifier, str) or type(size) is not int or size < 0:
            continue
        complete = row.get("capture_complete")
        partial = row.get("partial") if type(row.get("partial")) is bool else complete is not True
        total = _get(row, "totalBytes", "total_bytes")
        metadata_missing = "partial" not in row and complete is None
        result.append(dict(kind="CAPTURED_OUTPUT", artifactId=identifier[:256], stream=_text(row.get("stream"), 128) or "unknown",
            sizeBytes=size, totalBytes=total if type(total) is int and total >= size else None,
            sha256=_text(row.get("sha256", row.get("digest")), 128), partial=partial,
            readable=row.get("readable") is True,
            missingReason=_text(_get(row, "missingReason", "missing_reason")) or ("OUTPUT_METADATA_UNAVAILABLE" if metadata_missing else None)))
    return result


def _tool_actions(facts):
    result = []
    rows = facts.get("toolActions", [])
    for row in rows if isinstance(rows, (tuple, list)) else []:
        if not isinstance(row, Mapping):
            continue
        identifier, source = _text(row.get("invocationId"), 256), _source(row.get("sourceRef"))
        if not identifier or not source or not _text(row.get("toolId"), 256):
            continue
        settlement = row.get("settlement")
        if settlement not in {"SETTLED_KNOWN", "SETTLED_UNKNOWN", "UNSETTLED", "NOT_DISPATCHED"}:
            settlement = "UNSETTLED"
        # NOT_DISPATCHED has no real invocation and is described on execution instead.
        if settlement == "NOT_DISPATCHED" or row.get("state") not in {"SUCCEEDED", "FAILED", "REFUSED", "CANCELLED", "UNKNOWN"}:
            continue
        origin = row.get("origin")
        result.append(dict(invocationId=identifier, toolId=row["toolId"][:256],
            origin=origin if origin in {"TASK_EXECUTION", "INSPECTOR", "HOST_VERIFICATION", "UNKNOWN"} else "UNKNOWN",
            state=row["state"], effectClass=_text(row.get("effectClass"), 128) or "UNKNOWN", settlement=settlement,
            sourceRef=source, completedAt=_text(row.get("completedAt"), 64), reasonCodes=_codes(row.get("reasonCodes", [])),
            message=("文件检查器只读操作已记录；不能作为文件交付。" if origin == "INSPECTOR" else "工具终止观测已记录；不代表任务验收通过。")))
    return result


def _bound(row, identity):
    """An unbound historical record cannot establish current checked evidence."""
    for camel, snake in _IDENTITY.items():
        expected = identity.get(camel)
        if expected is None or _get(row, camel, snake) != expected:
            return False
    return True


def _check_items(snapshot, facts, criteria, identity):
    verification = _mapping(snapshot.get("verification"))
    rows = facts.get("checks")
    normalized = rows is not None
    if rows is None:
        rows = verification.get("checks", [])
    rows_valid = (isinstance(rows, (tuple, list))
        and (snapshot.get("verification") is None or isinstance(snapshot.get("verification"), Mapping)))
    if not rows_valid:
        rows = []
    indexed = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        if normalized:
            identifiers = [row.get("criterionId")]
        else:
            demand = _mapping(row.get("demand"))
            identifiers = _mapping(demand.get("check")).get("criterion_ids", [])
        if not isinstance(identifiers, (tuple, list)):
            identifiers = []
        for identifier in identifiers:
            if isinstance(identifier, str):
                indexed.setdefault(identifier, []).append(row)
    acceptance = snapshot.get("criteria") or []
    result = []
    for criterion in criteria:
        if criterion["method"] != "run_tests":
            continue
        identifier = criterion["criterionId"]
        matches = indexed.get(identifier, [])
        row = matches[0] if len(matches) == 1 else {}
        demand = _mapping(row.get("demand"))
        source = _source(row.get("sourceRef"))
        evidence = _get(row, "evidenceId", "evidence_id")
        invocation = _get(row, "invocationId", "invocation_id")
        demand_id = _get(row, "demandId", "demand_id")
        state = row.get("state")
        codes = _codes(row.get("reasonCodes", []), row.get("reason"))
        bound = (row.get("bindingValid") is True and _bound(row, identity)) if normalized else (_bound(row, identity) and _bound(demand, identity)
            and demand.get("demand_id") == demand_id and demand.get("invocation_id") == invocation)
        recognized = row.get("coreRecognized") is True if normalized else any(
            a.get("criterion_id") == identifier and a.get("method") == "run_tests" and a.get("state") == "MECHANICAL_CHECKED"
            and evidence in a.get("core_refs", []) for a in acceptance if isinstance(a, Mapping))
        if not normalized and evidence and bound:
            # Registered digest of a typed checked fact, with no DB path or prose.
            source = "checked:" + hashlib.sha256(str(evidence).encode()).hexdigest()
        satisfied = row.get("satisfied") if type(row.get("satisfied")) is bool else None
        capture = _get(row, "captureComplete", "capture_complete")
        status = row.get("status")
        if not matches:
            state = "UNKNOWN" if rows and not normalized else "NOT_RUN"
        elif len(matches) > 1:
            state = "UNKNOWN"
            codes = _codes(codes, "CHECK_BINDING_AMBIGUOUS")
        elif state in {"WAITING_FOR_APPROVAL", "PREPARED", "DISPATCHING"}:
            state = "PENDING"
        elif state == "OUTCOME_UNKNOWN":
            state = "UNKNOWN"
        elif state == "EVIDENCE_RECORDED":
            state = "RECORDED"
            if bound and source and evidence and demand_id and invocation and capture is True:
                if recognized and satisfied is True and status == "SUCCEEDED":
                    state = "PASSED"
                elif recognized and satisfied is False and status == "FAILED":
                    state = "FAILED"
        if state in {"PASSED", "FAILED"} and not (bound and source and evidence and invocation and demand_id and recognized and capture is True):
            state = "UNKNOWN"
            codes = _codes(codes, "CHECK_SOURCE_CHAIN_INCOMPLETE")
        if ((state == "PASSED" and not (satisfied is True and status == "SUCCEEDED"))
                or (state == "FAILED" and not (satisfied is False and status == "FAILED"))):
            state = "UNKNOWN"
            codes = _codes(codes, "CHECK_RESULT_CONTRADICTORY")
        if not rows_valid:
            state = "UNKNOWN"
            codes = _codes(codes, "CHECK_SOURCE_UNAVAILABLE")
        if state not in _CHECKS:
            state = "UNKNOWN"
        if state == "NOT_RUN":
            codes = _codes(codes, "FORMAL_CHECK_NOT_RUN")
        result.append(dict(criterionId=identifier, required=criterion["required"], demandId=_text(demand_id, 256),
            evidenceId=_text(evidence, 256), invocationId=_text(invocation, 256), state=state, satisfied=satisfied,
            exitCode=_get(row, "exitCode", "exit_code") if type(_get(row, "exitCode", "exit_code")) is int else None,
            captureComplete=capture if type(capture) is bool else None,
            stdoutArtifactId=_text(_get(row, "stdoutArtifactId", "stdout_artifact_id"), 256),
            stderrArtifactId=_text(_get(row, "stderrArtifactId", "stderr_artifact_id"), 256), sourceRef=source, reasonCodes=codes))
    return result


def _checks(snapshot, facts, criteria, complete, identity):
    items = _check_items(snapshot, facts, criteria, identity)
    states = [i["state"] for i in items if i["required"]]
    reasons = []
    if not complete:
        state, reasons = "UNKNOWN", ["CHECK_CRITERIA_UNAVAILABLE"]
    elif not states:
        state, reasons = "NOT_RUN", ["NO_REQUIRED_FORMAL_CHECKS"]
    else:
        state = next((s for s in ("FAILED", "REFUSED", "UNKNOWN", "NOT_RUN", "PENDING") if s in states),
                     "PASSED" if all(s == "PASSED" for s in states) else "RECORDED")
        if state == "NOT_RUN":
            reasons = ["FORMAL_CHECK_NOT_RUN"]
    if state == "PASSED" and facts.get("coreCurrent") is not True:
        state, reasons = "UNKNOWN", ["CHECK_REVALIDATION_REQUIRED"]
    return dict(state=state, items=items, reasonCodes=reasons)


def _human(snapshot, facts, criteria, complete, identity):
    if "reviewAlignment" in facts:
        return _aligned_human(facts["reviewAlignment"], criteria, complete)
    reviews = facts.get("reviews", snapshot.get("pendingReviews", []))
    reviews_valid = isinstance(reviews, (tuple, list))
    if not reviews_valid:
        reviews = []
    items = []
    for criterion in criteria:
        if criterion["method"] != "human_review":
            continue
        identifier = criterion["criterionId"]
        matches = [r for r in reviews if isinstance(r, Mapping) and _get(r, "criterionId", "criterion_id") == identifier]
        row = matches[0] if len(matches) == 1 else {}
        review_id = _text(_get(row, "reviewId", "review_id"), 256)
        decision_ref = _source(row.get("decisionSourceRef"))
        state = row.get("state", "PENDING" if review_id else "REQUIRED_NOT_READY")
        state = {"USER_CONFIRMED": "ACCEPTED"}.get(state, state)
        reasons = []
        if len(matches) > 1:
            state, reasons = "UNKNOWN", ["REVIEW_BINDING_AMBIGUOUS"]
        elif not review_id:
            state, reasons = "REQUIRED_NOT_READY", ["REVIEW_OBJECT_NOT_CREATED"]
        elif not _bound(row, identity):
            state, reasons = "UNKNOWN", ["REVIEW_BINDING_UNAVAILABLE"]
        elif state == "ACCEPTED" and not decision_ref:
            state, reasons = "UNKNOWN", ["REVIEW_DECISION_SOURCE_UNAVAILABLE"]
        elif state not in _REVIEW:
            state, reasons = "UNKNOWN", ["REVIEW_STATE_UNKNOWN"]
        artifacts = _get(row, "artifactIds", "artifact_ids")
        if artifacts is None:
            artifact_rows = row.get("artifacts", [])
            artifacts = ([_get(a, "artifactId", "artifact_id") for a in artifact_rows if isinstance(a, Mapping)]
                if isinstance(artifact_rows, (tuple, list)) else [])
        if not isinstance(artifacts, (tuple, list)):
            artifacts = []
        if review_id and not any(isinstance(a, str) and a for a in artifacts):
            state, reasons = "UNKNOWN", ["REVIEW_ARTIFACT_BINDING_UNAVAILABLE"]
        if not reviews_valid:
            state, reasons = "UNKNOWN", ["REVIEW_SOURCE_UNAVAILABLE"]
        items.append(dict(criterionId=identifier, required=criterion["required"], reviewId=review_id, state=state,
            artifactIds=[a[:256] for a in artifacts if isinstance(a, str)], decisionSourceRef=decision_ref, reasonCodes=reasons))
    states = [i["state"] for i in items if i["required"]]
    reasons = []
    if not complete:
        state, reasons = "UNKNOWN", ["HUMAN_CRITERIA_UNAVAILABLE"]
    elif not states:
        state = "NOT_REQUESTED"
    elif any(s in states for s in ("REJECTED", "EXPIRED", "UNKNOWN")):
        state = next(s for s in ("REJECTED", "EXPIRED", "UNKNOWN") if s in states)
    elif all(s == "ACCEPTED" for s in states):
        state = "ACCEPTED"
    elif "ACCEPTED" in states:
        state = "PARTIAL"
    elif "PENDING" in states:
        state = "PENDING"
    else:
        state, reasons = "REQUIRED_NOT_READY", ["REVIEW_OBJECT_NOT_CREATED"]
    if state == "ACCEPTED" and facts.get("coreCurrent") is not True:
        state, reasons = "UNKNOWN", ["REVIEW_REVALIDATION_REQUIRED"]
    return dict(state=state, reviewIds=list(dict.fromkeys(i["reviewId"] for i in items if i["reviewId"])),
        criterionIds=[i["criterionId"] for i in items],
        decisionSourceRefs=list(dict.fromkeys(i["decisionSourceRef"] for i in items if i["decisionSourceRef"])),
        reasonCodes=reasons, items=items)


def _aligned_human(alignment, criteria, complete):
    """All review surfaces consume the same Owner batch; never infer decisions."""
    items = []
    for criterion in criteria:
        if criterion["method"] != "human_review":
            continue
        rows = [r for r in alignment if r.get("criterionId") == criterion["criterionId"]]
        current = [r for r in rows if r.get("currentValidity") == "CURRENT"]
        rows = current if current else rows
        row = rows[0] if len(rows) == 1 else {}
        reasons = list(row.get("reasonCodes", []))
        state = {"USER_CONFIRMED": "ACCEPTED", "REJECTED": "REJECTED", "PENDING": "PENDING",
                 "REVIEW_EXPIRED": "EXPIRED"}.get(row.get("currentDecisionState"), "UNKNOWN")
        if not rows:
            state, reasons = "REQUIRED_NOT_READY", ["REVIEW_OBJECT_NOT_CREATED"]
        elif len(rows) != 1 or row.get("bindingStatus") != "VERIFIED":
            state = "UNKNOWN"
        elif row.get("currentValidity") == "EXPIRED":
            state = "EXPIRED"
        elif row.get("currentValidity") != "CURRENT":
            state = "UNKNOWN"
        if "UNKNOWN_DECISION_RESULT" in reasons or state in {"ACCEPTED", "REJECTED"} and not row.get("decisionSourceRef"):
            state = "UNKNOWN"
        items.append(dict(criterionId=criterion["criterionId"], required=criterion["required"],
            reviewId=row.get("reviewId"), state=state,
            artifactIds=[a["artifactId"] for a in row.get("artifacts", [])],
            decisionSourceRef=row.get("decisionSourceRef"), reasonCodes=_codes(reasons),
            projectionId=row.get("projectionId"), historicalDecision=row.get("historicalDecision"),
            currentDecisionState=row.get("currentDecisionState"), currentValidity=row.get("currentValidity")))
    states = [i["state"] for i in items if i["required"]]
    state = ("UNKNOWN" if not complete else "NOT_REQUESTED" if not states else
        next((s for s in ("REJECTED", "EXPIRED", "UNKNOWN") if s in states), None) or
        ("ACCEPTED" if all(s == "ACCEPTED" for s in states) else "PARTIAL" if "ACCEPTED" in states else
         "PENDING" if "PENDING" in states else "REQUIRED_NOT_READY"))
    return dict(state=state, items=items, reviewIds=list(dict.fromkeys(i["reviewId"] for i in items if i["reviewId"])),
        criterionIds=[i["criterionId"] for i in items],
        decisionSourceRefs=list(dict.fromkeys(i["decisionSourceRef"] for i in items if i["decisionSourceRef"])),
        reasonCodes=[] if complete else ["HUMAN_CRITERIA_UNAVAILABLE"])


def project_outcome(snapshot: Mapping, *, facts: Mapping | None = None,
                    observed_at: str | None = None, view_id: str | None = None) -> dict:
    """Return a full internal immutable-view value; paginate before IPC delivery.

    ``facts`` is populated by the existing Host/owner channel, never renderer input.
    Optional fields: identity, target, toolActions, toolActionsComplete,
    capturedOutputs, criteria, criteriaComplete, checks, reviews, coreCurrent,
    coreSourceRef, historical. Missing source knowledge is represented explicitly.
    """
    facts = facts or {}
    header = _mapping(snapshot.get("header"))
    supplied_identity = _mapping(facts.get("identity"))
    identity = {}
    for camel, snake in _IDENTITY.items():
        value = supplied_identity.get(camel, supplied_identity.get(snake, header.get(camel)))
        identity[camel] = value if ((type(value) is int and value >= 0) if camel in {"authorityRevision", "engineGeneration", "ownerEpoch"}
            else (isinstance(value, str) and bool(value))) else None
    identity_mismatch = any(
        _get(supplied_identity, camel, _IDENTITY[camel]) is not None
        and _get(supplied_identity, camel, _IDENTITY[camel]) != header.get(camel)
        for camel in ("taskId", "runId"))
    if identity_mismatch:
        # A selected header and a foreign fact bundle must not be silently joined.
        # Retain only the known selected identity; discard no historical decisions,
        # but their dependent bindings below necessarily remain unproven.
        identity = {key: None for key in _IDENTITY}
        identity.update(taskId=_text(header.get("taskId"), 256), runId=_text(header.get("runId"), 256))
        facts = dict(facts, criteriaComplete=False, coreCurrent=False, toolActions=[],
                     toolActionsComplete=False, capturedOutputs=[], target=None)
    revision = str(snapshot.get("revision", "0"))[:128]
    digest = hashlib.sha256(json.dumps([identity, revision], sort_keys=True).encode()).hexdigest()
    historical = facts.get("historical") is True
    current = facts.get("coreCurrent") is True and (not historical or facts.get("reviewSampleCurrent") is True)
    runtime_state = _text(header.get("execution"), 128)
    state = {"FINISHED": "STOPPED", "RESPONSE_ENDED": "STOPPED", "STARTING": "RUNNING",
        "PAUSED": "WAITING", "WAITING_FOR_INPUT": "WAITING", "WAITING_FOR_APPROVAL": "WAITING",
        "WAITING_FOR_CONFIRMATION": "WAITING"}.get(runtime_state, runtime_state)
    if state not in _EXECUTION:
        state = "NOT_STARTED" if identity["taskId"] is None else "UNKNOWN"
    reasons = _codes(header.get("terminationReason"), facts.get("reasonCodes", []))
    if identity_mismatch:
        state, reasons = "UNKNOWN", _codes(reasons, "OUTCOME_IDENTITY_MISMATCH")
    if "MODEL_REQUEST_FAILED_OR_UNKNOWN" in reasons:
        state, reasons = "UNKNOWN", _codes(reasons, "MODEL_OUTCOME_UNKNOWN", "MODEL_RESPONSE_UNAVAILABLE")
    if any(value is None for value in identity.values()):
        reasons = _codes(reasons, "IDENTITY_BINDING_INCOMPLETE")
    workspace = _mapping(snapshot.get("workspace")).get("path")
    target = dict(kind="UNRESOLVED", sourceText=None, displayPath=None, selectedWorkspacePath=_text(workspace, 2048),
        admittedWorkspacePath=None, status="UNRESOLVED", reasonCodes=["TARGET_SOURCE_UNAVAILABLE"], decisionRequired=False)
    supplied_target = facts.get("target")
    if isinstance(supplied_target, Mapping):
        for key in ("sourceText", "displayPath", "selectedWorkspacePath", "admittedWorkspacePath"):
            if key in supplied_target:
                target[key] = _text(supplied_target[key], 500 if key == "sourceText" else 2048)
        if supplied_target.get("kind") in {"WINDOWS_DESKTOP", "EXPLICIT_PATH", "WORKSPACE", "UNRESOLVED"}:
            target["kind"] = supplied_target["kind"]
        if supplied_target.get("status") in {"AUTHORIZED", "OUTSIDE_SCOPE", "UNRESOLVED", "NEEDS_USER_DECISION"}:
            target["status"] = supplied_target["status"]
        target["decisionRequired"] = supplied_target.get("decisionRequired") is True
        target["reasonCodes"] = _codes(supplied_target.get("reasonCodes", ["TARGET_SOURCE_UNAVAILABLE"]))
    actions = _tool_actions(facts)
    coverage_incomplete = any(a["effectClass"] not in {"PURE_READ", "IDEMPOTENT_READ"} for a in actions)
    changes = []
    if not identity_mismatch and facts.get("identity") == identity:
        for row in facts.get("fileChanges", []):
            if not isinstance(row, Mapping) or row.get("granularity") != "NET_PATH_CHANGE": continue
            if row.get("operation") not in {"CREATE", "MODIFY", "DELETE", "UNCHANGED", "UNKNOWN"}: continue
            item = deepcopy(dict(row))
            if not (item.get("invocationIds") and item.get("settlementRefs") and item.get("sourceRefs")):
                item.update(settlement="UNAVAILABLE", operation="UNKNOWN", state="UNKNOWN", fileRef=None, folderRef=None,
                    capabilities=dict(preview=False, reveal=False, openInViewer=False))
            changes.append(item)
    settled_files = any(row.get("settlement") == "SETTLED_KNOWN" for row in changes)
    coverage_incomplete = facts.get("fileCoverage") == "PARTIAL" if "fileCoverage" in facts else coverage_incomplete
    delivery_reasons = list(facts.get("fileReasonCodes", []))
    if not settled_files: delivery_reasons.append("NO_TRUSTED_FILE_SOURCE_CHAIN")
    if identity_mismatch:
        delivery_reasons.append("OUTCOME_IDENTITY_MISMATCH")
    if facts.get("toolActionsComplete") is not True:
        delivery_reasons.append("TOOL_HISTORY_INCOMPLETE")
    if coverage_incomplete:
        delivery_reasons.append("FILE_EFFECT_COVERAGE_INCOMPLETE")
    output_rows = facts.get("capturedOutputs", snapshot.get("artifacts", []))
    outputs = _outputs(output_rows)
    output_metadata_complete = isinstance(output_rows, (tuple, list)) and len(output_rows) == len(outputs)
    if not output_metadata_complete:
        delivery_reasons.append("OUTPUT_METADATA_INCOMPLETE")
    criteria, complete = _criteria(snapshot, facts)
    current_facts = dict(facts, coreCurrent=current)
    checks = _checks(snapshot, current_facts, criteria, complete, identity)
    human = _human(snapshot, current_facts, criteria, complete, identity)
    core_ref = _source(facts.get("coreSourceRef"))
    verdict = _text(header.get("verdict"), 128)
    acceptance_kind = _text(header.get("acceptanceKind"), 128)
    core_reasons = []
    if identity_mismatch:
        verdict, acceptance_kind, core_ref = None, None, None
        core_reasons.append("OUTCOME_IDENTITY_MISMATCH")
    if not core_ref:
        core_reasons.append("CORE_ACCEPTANCE_SOURCE_UNAVAILABLE")
        if verdict not in {None, "UNKNOWN"}:
            verdict, acceptance_kind = None, None
    if not current:
        core_reasons.append("CORE_ACCEPTANCE_REVALIDATION_REQUIRED")
    next_actions = []
    if target["decisionRequired"]:
        next_actions = [dict(kind="CHOOSE_ALTERNATIVE", label="明确选择合法替代目录", reference=None,
            referenceKind="TARGET_DECISION", enabled=True, reasonCode="TARGET_OUTSIDE_WORKSPACE"),
            dict(kind="REQUEST_ADMISSION", label="选择原目标并重新申请准入", reference=None,
            referenceKind="TARGET_DECISION", enabled=True, reasonCode="ADMISSION_REQUIRED")]
    if state == "UNKNOWN":
        next_actions.append(dict(kind="INSPECT_UNKNOWN", label="查看未知原因；不会自动重试", reference=None,
            referenceKind=None, enabled=True, reasonCode="MODEL_OUTCOME_UNKNOWN" if "MODEL_OUTCOME_UNKNOWN" in reasons else "OUTCOME_UNKNOWN"))
    execution_message = {"UNKNOWN": "任务执行状态未知；已有事实保留，不自动重放请求或已结算效果。", "BLOCKED": "任务被阻断；需要先解决授权或目标位置问题。",
        "RUNNING": "正在执行；模型回复结束与成果交付分别记录。", "STOPPED": "任务执行已停止；不代表成果已验收。",
        "WAITING": "任务等待输入或确认；尚未完成验收。", "CANCELLED": "任务已取消；历史效果另行保留。",
        "FAILED": "任务执行失败；未证实文件交付。", "NOT_STARTED": "尚未开始任务执行。"}[state]
    if state == "UNKNOWN" and "MODEL_REQUEST_FAILED_OR_UNKNOWN" in reasons:
        execution_message = "任务执行结果未知；未取得可显示模型回复，不会自动重试。"
    summary = ("目标位置不在当前授权范围；请选择合法替代目录或重新申请准入。" if target["decisionRequired"] else "")
    summary += execution_message + (" 已记录可信文件净变化；当前版本与预览权限单独核验。" if settled_files else " 未证实新建或修改文件。")
    summary += " 未运行正式检查。" if checks["state"] == "NOT_RUN" else " 正式检查状态：" + checks["state"] + "。"
    summary += " 尚未形成可人工复核的成果。" if human["state"] == "REQUIRED_NOT_READY" else " 人工复核状态：" + human["state"] + "。"
    return dict(schemaVersion=1, identity=identity, revision=revision, observedAt=_text(observed_at, 64),
        page=dict(viewId=_text(view_id, 256) or "outcome:" + digest, nextCursor=None, truncated=False,
            totalChanges=len(changes), totalOutputs=len(outputs) if output_metadata_complete and not identity_mismatch else None, totalChecks=len(checks["items"])),
        execution=dict(state=state, runtimeState=runtime_state,
            responseEnded=header.get("responseEnded") if type(header.get("responseEnded")) is bool else None,
            reasonCodes=reasons, message=execution_message), target=target, lastCompletedAction=actions[-1] if actions else None,
        delivery=dict(state="SETTLED_FILES" if settled_files else "UNOBSERVABLE" if coverage_incomplete else "NO_PROVEN_FILES", changes=changes, capturedOutputs=outputs,
            coverage="PARTIAL" if coverage_incomplete else "JOURNAL_TRACKED_PATHS" if changes and facts.get("fileCoverage") == "JOURNAL_TRACKED_PATHS" else "UNAVAILABLE", reasonCodes=_codes(delivery_reasons),
            message=("已记录有权威来源的文件净变化。" if settled_files else "没有满足可信来源链的文件交付证据。") + (" 部分工具效果的文件覆盖不可观察。" if coverage_incomplete else "")),
        checks=checks, coreAcceptance=dict(verdict=verdict, acceptanceKind=acceptance_kind, sourceRef=core_ref, reasonCodes=core_reasons),
        humanReview=human, freshness=dict(historicalFacts="PARTIAL" if any(v is None for v in identity.values()) else "AVAILABLE",
            currentObservation="STALE" if historical else "CURRENT" if observed_at else "UNAVAILABLE",
            coreAcceptance="CURRENT" if current and core_ref else "REVALIDATION_REQUIRED" if identity["taskId"] else "UNAVAILABLE",
            recoveryRequired=header.get("recoveryRequired") is True or historical),
        summary=dict(message=summary[:2000], nextActions=next_actions))


def paginate_outcome(outcome: Mapping, *, offsets=(0, 0, 0), next_cursor: str | None = None) -> dict:
    """Slice an immutable Host view without changing totals or other result axes.

    The caller validates opaque cursor membership, task, revision and offsets. No
    continuation for remaining records is reported as explicit incomplete coverage.
    """
    if len(offsets) != 3 or any(type(n) is not int or n < 0 for n in offsets):
        raise ValueError("OUTCOME_CURSOR_STALE")
    result = deepcopy(outcome)
    collections = [outcome["delivery"]["changes"], outcome["delivery"]["capturedOutputs"], outcome["checks"]["items"]]
    if any(offset > len(rows) for offset, rows in zip(offsets, collections)):
        raise ValueError("OUTCOME_CURSOR_STALE")
    pages = [deepcopy(rows[offset:offset + 100]) for rows, offset in zip(collections, offsets)]
    result["delivery"]["changes"], result["delivery"]["capturedOutputs"], result["checks"]["items"] = pages
    remains = any(offset + 100 < len(rows) for offset, rows in zip(offsets, collections))
    result["page"]["nextCursor"] = next_cursor if remains else None
    if remains and not next_cursor:
        result["page"]["truncated"] = True
        result["delivery"]["coverage"] = "PARTIAL"
        result["delivery"]["reasonCodes"] = _codes(result["delivery"]["reasonCodes"], "OUTCOME_PAGE_INCOMPLETE")
    return result


# RA03: Owner-only conservative review fact projection.
"""Conservative Owner/Core review facts for RA03 consumers.

This module performs no I/O and grants no acceptance capability. Source refs name
Host-preserved typed responses; they are not Core-issued authority tokens.
"""
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import re


_ra03_BINDING = {
    "taskId": "task_id", "runId": "run_id", "workspaceId": "workspace_id",
    "authorityRevision": "authority_revision", "engineGeneration": "engine_generation",
    "ownerEpoch": "owner_epoch", "holder": "holder", "authorityDigest": "authority_digest",
}
_ra03_NUMERIC = {"authorityRevision", "engineGeneration", "ownerEpoch"}
_ra03_SHA = re.compile(r"^[0-9a-f]{64}$")
_ra03_STATES = {"PENDING", "USER_CONFIRMED", "REJECTED", "REVIEW_EXPIRED", "REVIEW_SUPERSEDED",
    "REVIEW_BINDING_STALE", "REVIEW_WORKSPACE_STALE", "ARTIFACT_INTEGRITY_FAILED", "ARTIFACT_UNREADABLE"}


def _ra03_equal(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(_ra03_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(_ra03_equal(a, b) for a, b in zip(left, right))
    return left == right


def _ra03_text(value):
    return value if type(value) is str and value and "\x00" not in value else None


def _ra03_source(value):
    return value if _ra03_text(value) and len(value) <= 256 and not any(c in value for c in "/\\") else None


def _ra03_time(value):
    if type(value) is not str:
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result if result.tzinfo is not None and result.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def _ra03_mapping(value):
    return value if isinstance(value, Mapping) else {}


def _ra03_authority_criterion(authority, identity, criterion_id):
    """Resolve a historical criterion only from its independently saved authority."""
    authority = _ra03_mapping(authority)
    try:
        digest = hashlib.sha256(json.dumps(authority, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
    except (TypeError, ValueError, UnicodeError):
        return {}
    if not isinstance(authority.get("execution_metadata"), Mapping) or digest != identity.get("authorityDigest"):
        return {}
    if any(type(authority.get(snake)) is not type(identity[camel]) or authority.get(snake) != identity[camel]
        for camel, snake in (("taskId", "task_id"), ("authorityRevision", "authority_revision"), ("engineGeneration", "engine_generation"))):
        return {}
    spec = _ra03_mapping(authority.get("spec"))
    criteria = spec.get("success_conditions")
    if spec.get("task_id") != identity["taskId"] or not isinstance(criteria, list):
        return {}
    matches = [c for c in criteria if isinstance(c, Mapping) and c.get("criterion_id") == criterion_id]
    if len(matches) != 1:
        return {}
    criterion = matches[0]
    if (not _ra03_text(criterion.get("description")) or criterion.get("evidence_method") != "human_review"
        or not isinstance(criterion.get("evidence_paths"), list) or not all(_ra03_text(v) for v in criterion["evidence_paths"])):
        return {}
    return criterion


def _ra03_identity(value):
    return {camel: _ra03_mapping(value).get(camel) for camel in _ra03_BINDING}


def _ra03_valid_identity(identity):
    return all(type(identity[k]) is int and identity[k] > 0 if k in _ra03_NUMERIC else
        bool(_ra03_text(identity[k])) for k in _ra03_BINDING) and bool(_ra03_SHA.fullmatch(identity["authorityDigest"]))


def _ra03_bound(row, identity):
    return all(type(row.get(snake)) is type(identity[camel]) and row.get(snake) == identity[camel]
        for camel, snake in _ra03_BINDING.items())


def _ra03_artifact(raw):
    row = _ra03_mapping(raw)
    return dict(artifactId=row.get("artifact_id"), sourceKind=row.get("source_kind"),
        producerKind=row.get("producer_kind"), stream=row.get("stream"), sha256=row.get("sha256"),
        sizeBytes=row.get("size_bytes"), captureComplete=row.get("capture_complete"),
        binding={camel: row.get(snake) for camel, snake in _ra03_BINDING.items()},
        idempotencyKey=row.get("idempotency_key"), reservationId=row.get("reservation_id"),
        sourceInvocationId=row.get("source_invocation_id"), verificationSource=row.get("verification_source"),
        executionExitCode=row.get("execution_exit_code"), executionStatus=row.get("execution_status"),
        processRef=deepcopy(row.get("process_ref")))


def _ra03_valid_artifact(row, identity):
    if not isinstance(row, Mapping) or not _ra03_bound(row, identity):
        return False
    if not all(_ra03_text(row.get(k)) for k in ("artifact_id", "idempotency_key", "reservation_id", "source_invocation_id")):
        return False
    if (type(row.get("sha256")) is not str or not _ra03_SHA.fullmatch(row["sha256"])
        or type(row.get("size_bytes")) is not int or row["size_bytes"] < 0
        or type(row.get("capture_complete")) is not bool or row.get("verification_source") != "HOST_ATTESTED"):
        return False
    source = (row.get("source_kind"), row.get("producer_kind"), row.get("stream"))
    if source[0] == "model":
        return source[1] == "model_decoder" and source[2] in {"model_response", "combined"} and row["capture_complete"]
    if source[0] == "command":
        return source[1] == "dispatcher_raw" and source[2] in {"stdout", "stderr", "combined"}
    return source == ("readtext", "dispatcher_text", "readtext")


def project_review_alignment(sample, *, session_id, projection_id, histories=None, historical=False):
    """Project one completed Owner sampling batch, preserving unknowns.

    ``verified`` is the sampler's strict first/last Owner and authority check. It
    never substitutes for this module's authority digest and bundle comparisons.
    ``histories`` contains original typed decision receipts and durable refs,
    keyed by review ID. No request is replayed or decision inferred from expiry.
    """
    sample = _ra03_mapping(sample)
    identity = _ra03_identity(sample.get("identity"))
    authority = _ra03_mapping(sample.get("authority"))
    spec = _ra03_mapping(authority.get("spec"))
    common = [c for c in sample.get("reasonCodes", []) if type(c) is str] if isinstance(sample.get("reasonCodes", []), list) else []
    authority_ref = _ra03_source(sample.get("authoritySourceRef"))
    review_ref = _ra03_source(sample.get("reviewSourceRef"))
    independent_valid = sample.get("verified") is True and _ra03_valid_identity(identity)
    if not independent_valid:
        common.append("REVIEW_IDENTITY_UNAVAILABLE")
    if not authority_ref or not review_ref:
        common.append("REVIEW_SOURCE_UNAVAILABLE")
        independent_valid = False
    if not authority or not isinstance(authority.get("execution_metadata"), Mapping):
        common.append("AUTHORITY_SOURCE_INCOMPLETE")
        independent_valid = False
    else:
        try:
            digest = hashlib.sha256(json.dumps(authority, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
        except (TypeError, ValueError, UnicodeError):
            digest = None
        if digest != identity.get("authorityDigest"):
            common.append("AUTHORITY_DIGEST_MISMATCH")
            independent_valid = False
    for camel, snake in (("taskId", "task_id"), ("authorityRevision", "authority_revision"), ("engineGeneration", "engine_generation")):
        if type(authority.get(snake)) is not type(identity.get(camel)) or authority.get(snake) != identity.get(camel):
            common.append("AUTHORITY_IDENTITY_MISMATCH")
            independent_valid = False
    if spec.get("task_id") != identity.get("taskId") or session_id != identity.get("taskId"):
        common.append("AUTHORITY_TASK_MISMATCH")
        independent_valid = False
    observed = _ra03_time(sample.get("observedAt"))
    if observed is None:
        common.append("REVIEW_OBSERVATION_TIME_INVALID")
        independent_valid = False
    criteria = spec.get("success_conditions")
    criteria = criteria if isinstance(criteria, list) else []
    raw_reviews = sample.get("reviews")
    if not isinstance(raw_reviews, (list, tuple)):
        raw_reviews = []
        independent_valid = False
        common.append("REVIEW_LIST_UNAVAILABLE")
    reviews = [_ra03_mapping(r) for r in raw_reviews]
    histories = _ra03_mapping(histories)
    # A missing current list item does not erase a saved decision receipt.
    missing = set()
    if sample.get("reviewListAvailable") is False:
        missing.update(_ra03_text(row.get("review_id")) for row in reviews)
        common.append("REVIEW_LIST_UNAVAILABLE")
    for review_id, history in histories.items():
        receipt = _ra03_mapping(_ra03_mapping(history).get("receipt"))
        if receipt and not any(r.get("review_id") == review_id for r in reviews):
            reviews.append(receipt)
            missing.add(review_id)
    index = {}
    for row in reviews:
        index.setdefault(_ra03_text(row.get("review_id")), []).append(row)
    result = []
    for row in reviews:
        reasons = list(common)
        review_id, criterion_id = _ra03_text(row.get("review_id")), _ra03_text(row.get("criterion_id"))
        valid = independent_valid
        if not review_id or not criterion_id or len(index.get(review_id, [])) != 1:
            reasons.append("REVIEW_TARGET_INVALID")
            valid = False
        if not _ra03_bound(row, identity):
            reasons.append("REVIEW_BINDING_MISMATCH")
            valid = False
        matches = [c for c in criteria if isinstance(c, Mapping) and c.get("criterion_id") == criterion_id]
        criterion = matches[0] if len(matches) == 1 else {}
        selectors = criterion.get("evidence_paths")
        if (not _ra03_text(criterion.get("description")) or criterion.get("evidence_method") != "human_review"
            or not isinstance(selectors, list) or not all(_ra03_text(v) for v in selectors)):
            reasons.append("REVIEW_CRITERION_UNAVAILABLE")
            valid = False
        selectors = deepcopy(selectors) if isinstance(selectors, list) else []
        artifacts = row.get("artifacts")
        artifacts = artifacts if isinstance(artifacts, list) else []
        artifact_ids = row.get("artifact_ids")
        if (not isinstance(artifact_ids, list) or not artifact_ids or not all(_ra03_text(v) for v in artifact_ids)
            or len(set(artifact_ids)) != len(artifact_ids)
            or artifact_ids != [a.get("artifact_id") for a in artifacts if isinstance(a, Mapping)]
            or not all(_ra03_valid_artifact(a, identity) for a in artifacts)
            or not any(a.get("source_kind") == "model" and a.get("capture_complete") is True for a in artifacts if isinstance(a, Mapping))):
            reasons.append("REVIEW_ARTIFACT_BINDING_UNAVAILABLE")
            valid = False
        if type(row.get("workspace_snapshot_digest")) is not str or not _ra03_SHA.fullmatch(row["workspace_snapshot_digest"]):
            reasons.append("REVIEW_WORKSPACE_DIGEST_UNAVAILABLE")
            valid = False
        supersedes = row.get("supersedes_review_id")
        if supersedes is not None:
            targets = index.get(supersedes, []) if type(supersedes) is str else []
            if (len(targets) != 1 or supersedes == review_id or targets[0].get("criterion_id") != criterion_id
                or not _ra03_bound(targets[0], identity) or targets[0].get("state") != "REVIEW_SUPERSEDED"):
                reasons.append("REVIEW_SUPERSEDES_UNVERIFIED")
                valid = False
        current_state = row.get("state") if review_id not in missing else None
        expiry = _ra03_time(row.get("expires_at"))
        validity = "CURRENT"
        if historical:
            validity = "REVALIDATION_REQUIRED"
            reasons.append("REVIEW_REVALIDATION_REQUIRED")
        elif review_id in missing:
            validity = "REVALIDATION_REQUIRED"
        elif not valid:
            validity = "UNAVAILABLE"
        elif expiry is None:
            validity = "UNAVAILABLE"
            reasons.append("REVIEW_EXPIRY_INVALID")
        elif observed is not None and expiry <= observed or current_state == "REVIEW_EXPIRED":
            validity = "EXPIRED"
            reasons.append("REVIEW_EXPIRED")
        elif current_state in _ra03_STATES - {"PENDING", "USER_CONFIRMED", "REJECTED", "REVIEW_EXPIRED"}:
            validity = "STALE"
            reasons.append(current_state)
        elif current_state not in _ra03_STATES:
            validity = "UNAVAILABLE"
            reasons.append("REVIEW_STATE_UNKNOWN")
        if review_id in missing:
            reasons.append("REVIEW_NOT_IN_CURRENT_LIST")
        current_matches = [r for r in reviews if r.get("criterion_id") == criterion_id and r.get("state") in {"PENDING", "USER_CONFIRMED", "REJECTED"}
            and _ra03_bound(r, identity) and _ra03_time(r.get("expires_at")) is not None and observed is not None and _ra03_time(r["expires_at"]) > observed
            and not any(n.get("supersedes_review_id") == r.get("review_id") and n.get("criterion_id") == criterion_id and _ra03_bound(n, identity) for n in reviews)]
        if len(current_matches) > 1:
            valid = False
            validity = "UNAVAILABLE" if not historical else "REVALIDATION_REQUIRED"
            reasons.append("REVIEW_BINDING_AMBIGUOUS")
        history = _ra03_mapping(histories.get(review_id))
        receipt = _ra03_mapping(history.get("receipt"))
        decision_ref = _ra03_source(history.get("sourceRef"))
        history_identity = _ra03_identity(history.get("identity")) if "identity" in history else identity
        history_authority_ref = _ra03_source(history.get("authoritySourceRef")) if "identity" in history else authority_ref
        historical_decision = None
        if receipt:
            if (_ra03_valid_identity(history_identity) and history_authority_ref and _ra03_bound(receipt, history_identity)
                and receipt.get("review_id") == review_id and receipt.get("criterion_id") == criterion_id
                and all(_ra03_equal(receipt.get(key), row.get(key)) for key in
                    ("artifact_ids", "artifacts", "workspace_snapshot_digest", "expires_at", "supersedes_review_id")) and decision_ref
                and receipt.get("state") in {"USER_CONFIRMED", "REJECTED"}):
                historical_decision = dict(decision="accept" if receipt["state"] == "USER_CONFIRMED" else "reject", state=receipt["state"], decidedAt=None)
            else:
                decision_ref = None
                reasons.append("REVIEW_DECISION_BINDING_MISMATCH")
        else:
            decision_ref = None
        if historical_decision is None:
            history_identity, history_authority_ref = None, None
        elif history_identity["authorityDigest"] != identity["authorityDigest"]:
            criterion = _ra03_authority_criterion(history.get("authority"), history_identity, criterion_id)
            selectors = deepcopy(criterion.get("evidence_paths", []))
            if not criterion:
                reasons.append("REVIEW_HISTORICAL_CRITERION_UNAVAILABLE")
        unknown = history.get("resultUnknown") is True and historical_decision is None
        if unknown:
            reasons.append("UNKNOWN_DECISION_RESULT")
        acceptance_ref = _ra03_source(sample.get("acceptanceSourceRef"))
        acceptance = sample.get("acceptance")
        acceptance_linked = _ra03_acceptance_linked(acceptance, reviews, criteria, identity)
        acceptance_ok = (isinstance(acceptance, Mapping) and acceptance.get("verdict") in {"PASS", "MORE_EVIDENCE_REQUIRED"}
            and type(acceptance.get("decided_under_authority_epoch")) is int
            and acceptance["decided_under_authority_epoch"] == identity.get("authorityRevision")
            and review_id not in missing and (valid or historical)
            and acceptance_linked
            and bool(acceptance_ref) and (independent_valid or historical))
        freshness = "CURRENT" if acceptance_ok and not historical else "REVALIDATION_REQUIRED"
        if not acceptance_ok:
            acceptance, acceptance_ref = None, None
            if not acceptance_linked:
                reasons.append("REVIEW_ACCEPTANCE_BINDING_MISMATCH")
            reasons.append(sample.get("acceptanceReasonCode") if _ra03_text(sample.get("acceptanceReasonCode")) else "CORE_ACCEPTANCE_UNAVAILABLE")
        action_reasons = ["DISPLAY_BINDING_NOT_IMPLEMENTED"]
        if selectors:
            action_reasons.append("FILE_VERSION_NOT_VERIFIED")
        if validity != "CURRENT" or not valid:
            action_reasons.append("REVIEW_CURRENT_TARGET_UNAVAILABLE")
        if unknown:
            action_reasons.append("UNKNOWN_DECISION_RESULT")
        result.append(dict(schemaVersion=1, projectionId=projection_id, sessionId=session_id,
            observedAt=sample.get("observedAt"), identity=deepcopy(history_identity if review_id in missing and history_identity else identity),
            authoritySourceRef=history_authority_ref if review_id in missing and history_identity else authority_ref,
            reviewSourceRef=review_ref if review_id not in missing else None, reviewId=review_id, criterionId=criterion_id,
            criterionDescription=criterion.get("description"), criterion=deepcopy(dict(criterion)) if criterion else None,
            required=True if criterion else None, coreReviewState=current_state, expiresAt=row.get("expires_at"),
            supersedesReviewId=supersedes, artifacts=[_ra03_artifact(a) for a in artifacts],
            declaredWorkspaceSelectors=selectors, workspaceSnapshotDigest=row.get("workspace_snapshot_digest"), files=[],
            objectKind="MODEL_RESPONSE" if valid and not selectors else "UNKNOWN", bindingStatus="VERIFIED" if valid else "UNKNOWN",
            currentValidity=validity, reasonCodes=list(dict.fromkeys(reasons)), historicalDecision=historical_decision,
            decisionSourceRef=decision_ref, decisionRequestSourceRef=_ra03_source(history.get("requestSourceRef")),
            historicalIdentity=deepcopy(history_identity), historicalAuthoritySourceRef=history_authority_ref,
            currentDecisionState=current_state, currentReviewSourceRef=review_ref if review_id not in missing else None,
            acceptance=deepcopy(dict(acceptance)) if acceptance is not None else None, coreSourceRef=acceptance_ref,
            acceptanceFreshness=freshness, canAcceptModelResponse=False, canAcceptFileVersion=False,
            canReject=valid and validity == "CURRENT" and current_state == "PENDING" and not unknown,
            actionReasonCodes=action_reasons, reviewRef=None, presentation=None))
    return result


def _ra03_acceptance_linked(acceptance, reviews, criteria, identity):
    """Bind accepted human criteria to the precise current review named by Core."""
    if not isinstance(acceptance, Mapping):
        return False
    accepted = [row for row in reviews if row.get("state") == "USER_CONFIRMED" and _ra03_bound(row, identity)]
    results = acceptance.get("criteria", [])
    if not isinstance(results, list):
        return False
    required = [c.get("criterion_id") for c in criteria if isinstance(c, Mapping) and c.get("evidence_method") == "human_review"]
    targets = required if acceptance.get("verdict") == "PASS" else [row.get("criterion_id") for row in accepted]
    for criterion_id in targets:
        current = [row for row in accepted if row.get("criterion_id") == criterion_id]
        verdicts = [row for row in results if isinstance(row, Mapping) and row.get("criterion_id") == criterion_id
            and row.get("method") == "human_review"]
        if (len(current) != 1 or len(verdicts) != 1 or verdicts[0].get("state") != "USER_CONFIRMED"
                or not isinstance(verdicts[0].get("core_refs"), list)
                or current[0].get("review_id") not in verdicts[0]["core_refs"]):
            return False
    return True


# RA04-B is a consumer contract in this already qualified module, not a Core DTO.
_ra04b_KEYS = {"schemaVersion", "projectionId", "documentBatchId", "sessionId", "identity", "reviewId",
    "criterionId", "criterionDescription", "declaredWorkspaceSelectors", "objectKind", "artifacts", "files",
    "documents", "expiresAt", "currentValidity", "coreReviewState", "workspaceSnapshotDigest",
    "supersedesReviewId", "sourceRefs"}
_ra04b_SOURCE_KEYS = {"authoritySourceRef", "reviewSourceRef", "captureSourceRef"}
_ra04b_FILE_KEYS = {"path", "displayPath", "sha256", "sizeBytes", "fileIdentity", "documentSourceRef", "manifestSourceRef"}


def _ra04b_require(condition):
    if not condition:
        raise RequestError("REVIEW_PRESENTATION_UNAVAILABLE")


def _ra04b_literal(value):
    from pathlib import PurePosixPath
    return (type(value) is str and 0 < len(value) <= 2048 and not any(c in value for c in "*?[]\\:\0")
        and not value.startswith("/") and value not in {".", ".."} and ".." not in PurePosixPath(value).parts
        and PurePosixPath(value).as_posix() == value)


def _ra04b_documents(documents, artifacts, files):
    _ra04b_require(type(documents) is list and len(documents) == len(artifacts) + len(files))
    sources = []
    for index, document in enumerate(documents):
        registered = index < len(artifacts)
        id_key = "artifactId" if registered else "path"
        _ra04b_require(type(document) is dict and set(document) ==
            {"kind", id_key, "sourceRef", "sha256", "sizeBytes", "complete", "content"})
        _ra04b_require(document["kind"] == ("REGISTERED_ARTIFACT" if registered else "WORKSPACE_FILE")
            and document["complete"] is True and _ra03_source(document["sourceRef"])
            and type(document["content"]) is str and type(document["sizeBytes"]) is int)
        try:
            raw = document["content"].encode("utf-8", errors="strict")
        except UnicodeError:
            raise RequestError("REVIEW_PRESENTATION_UNAVAILABLE") from None
        _ra04b_require(len(raw) <= (65536 if registered else 65376)
            and not any(c < 32 and c not in {9, 10, 13} or c == 127 for c in raw)
            and document["sizeBytes"] == len(raw) and document["sha256"] == hashlib.sha256(raw).hexdigest())
        member = artifacts[index] if registered else files[index - len(artifacts)]
        _ra04b_require(document[id_key] == member[id_key] and document["sha256"] == member["sha256"]
            and type(member["sizeBytes"]) is int and document["sizeBytes"] == member["sizeBytes"])
        if not registered:
            _ra04b_require(document["sourceRef"] == member["documentSourceRef"])
        sources.append(document["sourceRef"])
    _ra04b_require(len(sources) == len(set(sources)))


def _ra04b_validate_presentation(presentation):
    """Strict wire shape; presentation membership remains the Host's responsibility."""
    p = presentation
    _ra04b_require(type(p) is dict and set(p) == _ra04b_KEYS)
    _ra04b_require(type(p["schemaVersion"]) is int and p["schemaVersion"] == 1
        and all(_ra03_text(p[k]) for k in ("projectionId", "documentBatchId", "sessionId", "reviewId", "criterionId", "criterionDescription"))
        and type(p["identity"]) is dict and set(p["identity"]) == set(_ra03_BINDING) and _ra03_valid_identity(p["identity"])
        and p["sessionId"] == p["identity"]["taskId"]
        and type(p["sourceRefs"]) is dict and set(p["sourceRefs"]) == _ra04b_SOURCE_KEYS
        and all(_ra03_source(v) for v in p["sourceRefs"].values())
        and p["currentValidity"] == "CURRENT" and p["coreReviewState"] == "PENDING"
        and _ra03_time(p["expiresAt"]) is not None
        and type(p["workspaceSnapshotDigest"]) is str and _ra03_SHA.fullmatch(p["workspaceSnapshotDigest"])
        and (p["supersedesReviewId"] is None or _ra03_text(p["supersedesReviewId"])))
    selectors, artifacts, files = p["declaredWorkspaceSelectors"], p["artifacts"], p["files"]
    _ra04b_require(type(selectors) is list and len(selectors) <= 1 and all(_ra04b_literal(s) for s in selectors)
        and type(artifacts) is list and 1 <= len(artifacts) <= 16 and type(files) is list and len(files) == len(selectors)
        and p["objectKind"] == ("MODEL_RESPONSE_WITH_FILES" if selectors else "MODEL_RESPONSE"))
    artifact_keys = set(_ra03_artifact({})) | {"kind"}
    ids = []
    for artifact in artifacts:
        _ra04b_require(type(artifact) is dict and set(artifact) == artifact_keys and artifact["kind"] == "REGISTERED_ARTIFACT"
            and type(artifact["binding"]) is dict and _ra03_equal(artifact["binding"], p["identity"]))
        raw = {wire: artifact["binding"][key] for key, wire in _ra03_BINDING.items()}
        raw.update({wire: artifact[key] for key, wire in (("artifactId", "artifact_id"), ("sourceKind", "source_kind"),
            ("producerKind", "producer_kind"), ("stream", "stream"), ("sha256", "sha256"), ("sizeBytes", "size_bytes"),
            ("captureComplete", "capture_complete"), ("idempotencyKey", "idempotency_key"), ("reservationId", "reservation_id"),
            ("sourceInvocationId", "source_invocation_id"), ("verificationSource", "verification_source"))})
        _ra04b_require(_ra03_valid_artifact(raw, p["identity"]) and artifact["captureComplete"] is True
            and artifact["sourceKind"] in {"model", "readtext"}
            and (artifact["executionExitCode"] is None or type(artifact["executionExitCode"]) is int)
            and artifact["executionStatus"] in {None, "SUCCEEDED", "FAILED", "OUTCOME_UNKNOWN"}
            and artifact["processRef"] is None)
        ids.append(artifact["artifactId"])
    _ra04b_require(len(ids) == len(set(ids)) and any(a["sourceKind"] == "model" for a in artifacts))
    for file, path in zip(files, selectors):
        _ra04b_require(type(file) is dict and set(file) == _ra04b_FILE_KEYS and file["path"] == path
            and _ra03_text(file["displayPath"]) and type(file["sha256"]) is str and _ra03_SHA.fullmatch(file["sha256"])
            and type(file["sizeBytes"]) is int and 0 <= file["sizeBytes"] <= 65376
            and _ra03_source(file["documentSourceRef"]) and _ra03_source(file["manifestSourceRef"]))
        identity = file["fileIdentity"]
        _ra04b_require(type(identity) is dict and set(identity) == {"device", "fileId", "mtimeNsDecimal"}
            and all(type(v) is str and re.fullmatch(r"(?:0|[1-9][0-9]*)", v) and len(v) <= 128 for v in identity.values()))
    _ra04b_documents(p["documents"], artifacts, files)
    try:
        size = len(json.dumps(p, ensure_ascii=True, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError, UnicodeError):
        raise RequestError("REVIEW_PRESENTATION_UNAVAILABLE") from None
    _ra04b_require(size <= MAX_FRAME_BYTES - 65536)


def _ra04b_capture_parts(capture):
    """Reconstruct bounded semantics from a current, complete Owner capture."""
    c = capture
    _ra04b_require(type(c) is dict and c.get("state") == "VERIFIED" and c.get("registeredBodiesStatus") == "VERIFIED")
    identity, review, criterion = c.get("identity"), c.get("review"), c.get("criterion")
    _ra04b_require(type(identity) is dict and set(identity) == set(_ra03_BINDING) and _ra03_valid_identity(identity)
        and type(review) is dict and _ra03_bound(review, identity) and review.get("review_id") == c.get("reviewId")
        and review.get("state") == "PENDING" and type(criterion) is dict
        and criterion.get("criterion_id") == review.get("criterion_id") and criterion.get("evidence_method") == "human_review")
    expiry = _ra03_time(review.get("expires_at"))
    _ra04b_require(expiry is not None and expiry > datetime.now(timezone.utc))
    selectors = c.get("declaredWorkspaceSelectors")
    _ra04b_require(type(selectors) is list and len(selectors) <= 1 and all(_ra04b_literal(s) for s in selectors)
        and _ra03_equal(selectors, criterion.get("evidence_paths"))
        and c.get("fileBindingStatus") == ("VERIFIED" if selectors else "NOT_DECLARED"))
    raw_artifacts = review.get("artifacts")
    _ra04b_require(type(raw_artifacts) is list and 1 <= len(raw_artifacts) <= 16
        and all(type(a) is dict and _ra03_valid_artifact(a, identity) for a in raw_artifacts)
        and _ra03_equal(review.get("artifact_ids"), [a["artifact_id"] for a in raw_artifacts]))
    artifacts = [dict(_ra03_artifact(a), kind="REGISTERED_ARTIFACT") for a in raw_artifacts]
    raw_files, raw_captures = c.get("files"), c.get("captures")
    _ra04b_require(type(raw_files) is list and len(raw_files) == len(selectors)
        and type(raw_captures) is list and len(raw_captures) == len(selectors))
    files = []
    for file, captured, path in zip(raw_files, raw_captures, selectors):
        _ra04b_require(type(file) is dict and file.get("path") == path and type(captured) is dict)
        fid = file.get("fileIdentity", {})
        _ra04b_require(type(fid) is dict and type(fid.get("mtimeNs")) is int
            and fid.get("mtimeNsDecimal") == str(fid["mtimeNs"]) and type(file.get("sizeBytes")) is int
            and type(fid.get("size")) is int and fid["size"] == file["sizeBytes"])
        expected = dict(binding={wire: identity[key] for key, wire in _ra03_BINDING.items()},
            files={path: dict(path=path, exists=True, sha256=file.get("sha256"), size_bytes=file["sizeBytes"],
                file_id=[fid.get("device"), fid.get("fileId")], mtime_ns=fid["mtimeNs"])},
            selectors={path: dict(selector=path, rule="core-matches-v1", complete=True, exists=True, directories=[], members=[path])})
        canonical = json.dumps(expected, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        _ra04b_require(_ra03_equal(expected, captured.get("manifest")) and captured.get("manifestCanonicalJson") == canonical
            and captured.get("expectedWorkspaceDigest") == digest == review.get("workspace_snapshot_digest"))
        files.append(dict(path=path, sha256=file.get("sha256"), sizeBytes=file["sizeBytes"],
            fileIdentity={key: fid.get(key) for key in ("device", "fileId", "mtimeNsDecimal")},
            documentSourceRef=file.get("documentSourceRef"), manifestSourceRef=file.get("manifestSourceRef")))
    _ra04b_documents(c.get("documents"), artifacts, files)
    return dict(identity=deepcopy(identity), reviewId=c["reviewId"], criterionId=criterion["criterion_id"],
        criterionDescription=criterion.get("description"), declaredWorkspaceSelectors=deepcopy(selectors),
        objectKind="MODEL_RESPONSE_WITH_FILES" if selectors else "MODEL_RESPONSE", artifacts=artifacts, files=files,
        documents=deepcopy(c.get("documents")), expiresAt=review["expires_at"], currentValidity="CURRENT", coreReviewState="PENDING",
        workspaceSnapshotDigest=review.get("workspace_snapshot_digest"), supersedesReviewId=review.get("supersedes_review_id"))


def make_review_presentation(capture, *, session_id, projection_id, workspace_path, source_refs):
    """Issue a detached complete value; Host retains its own immutable source copy."""
    from pathlib import Path
    try:
        value = _ra04b_capture_parts(capture)
        root = Path(workspace_path)
        _ra04b_require(root.is_absolute())
        for file in value["files"]:
            file["displayPath"] = str(root / file["path"])
            # Original capture is persisted before its Host manifest ref is attached.
            if file["manifestSourceRef"] is None:
                file["manifestSourceRef"] = source_refs["captureSourceRef"]
        value.update(schemaVersion=1, projectionId=projection_id, sessionId=session_id,
            documentBatchId=capture.get("documentBatchId"), sourceRefs=deepcopy(source_refs))
        _ra04b_validate_presentation(value)
        return value
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        if isinstance(exc, RequestError): raise
        raise RequestError("REVIEW_PRESENTATION_UNAVAILABLE") from None


def validate_review_display(presentation, binding):
    """No digest echo: compare exact complete displayed text and every semantic field."""
    try:
        _ra04b_validate_presentation(presentation)
        _ra04b_validate_presentation(binding)
        _ra04b_require(_ra03_equal(presentation, binding)
            and _ra03_time(presentation["expiresAt"]) > datetime.now(timezone.utc))
    except (KeyError, TypeError, ValueError, OverflowError):
        raise RequestError("REVIEW_DISPLAY_MISMATCH") from None


def validate_review_recapture(presentation, fresh_capture):
    """Compare current full bytes/version without equating new read provenance IDs."""
    try:
        _ra04b_validate_presentation(presentation)
        fresh = _ra04b_capture_parts(fresh_capture)
        expected = {key: deepcopy(presentation[key]) for key in fresh}
        for value in (fresh, expected):
            for file in value["files"]:
                for key in ("displayPath", "documentSourceRef", "manifestSourceRef"):
                    file.pop(key, None)
            for document in value["documents"]:
                document.pop("sourceRef", None)
        _ra04b_require(_ra03_equal(fresh, expected))
    except (KeyError, TypeError, ValueError, OverflowError):
        raise RequestError("REVIEW_PRESENTATION_STALE") from None
