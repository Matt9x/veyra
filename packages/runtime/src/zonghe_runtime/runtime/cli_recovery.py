"""D6a/G11.3 -- the formal CLI's machine surfaces, carrying their own identity.

The legacy daily surface (Core `veritas.application`) owned three machine contracts an
automation could build on, and the P5-C historical cases froze their semantics:

  1. a refusal reaches the caller as a documented exit code, never a traceback;
  2. a live run streams valid v1 JSONL events, and a pending question rides the stream as
     its own typed QUESTION_RAISED event;
  3. the one greppable stderr recovery line stamps the schema it was written by.

This module is the Native producer of the SAME semantics for the formal CLI. The names are
deliberately the module's own (`ZONGHE_RECOVERY_TOKEN:`, `zonghe.runtime.recovery/1`): the
producer stamps its identity at the one place the line is written, the way
`veritas.recovery/1` did -- a caller must be able to tell which contract wrote the line.
Detection precedence is the legacy one: QUESTION > APPROVAL > OUTCOME_UNKNOWN, with DONE
winning over every obligation. The approval obligation is absent from this vocabulary
because an approval decision rides the Core approval channel and the Host reply, not a
CLI exit code -- the same reason the legacy epilog dropped 4.
"""
from __future__ import annotations

import json
import re
import sys
import time
from uuid import uuid4

from ..desktop.contracts import AUTONOMY_MODES

#: The wire identity of the recovery-token line, stamped by this module alone.
RECOVERY_TOKEN_PREFIX = "ZONGHE_RECOVERY_TOKEN:"
RECOVERY_TOKEN_SCHEMA = "zonghe.runtime.recovery/1"

#: Every events line stamps the schema it speaks.
EVENT_SCHEMA_VERSION = "v1"

#: The documented exit vocabulary of the event-stream verbs. 0 = the run ended
#: (responseEnded); 2 = an ordinary refusal, answered with the JSON reply and no
#: traceback; 3 = the run is waiting on a human answer; 5 = the outcome is unknown.
#: 4 is deliberately absent -- approvals are decided through the Core approval channel
#: (D1), not through a CLI exit code.
EXIT_DONE = 0
EXIT_REFUSED = 2
EXIT_QUESTION_REQUIRED = 3
EXIT_OUTCOME_UNKNOWN = 5

_OBLIGATION_EXIT = {"QUESTION": EXIT_QUESTION_REQUIRED, "OUTCOME_UNKNOWN": EXIT_OUTCOME_UNKNOWN}

QUESTION_DETAIL = "需要回答问题 question required"
UNKNOWN_DETAIL = "结果未知 outcome unknown"


def build_recovery_token(snapshot: dict) -> dict | None:
    """The machine-parseable fail-closed payload, or None when nothing is owed.

    Reads one Host snapshot (the same document the desktop renders). Detection is by the
    typed pending surface, in the legacy precedence: a pending question beats an unknown
    outcome, and a response-ended run owes nothing.
    """
    header = snapshot.get("header") or {}
    pending = snapshot.get("pendingQuestions") or []
    if pending:
        return {
            "token_version": "v1",
            "obligation": "QUESTION",
            "task_id": header.get("taskId") or "",
            "run_id": header.get("runId") or "",
            "question_ids": sorted({str(q.get("questionId") or "") for q in pending} - {""}),
            "session_id": snapshot.get("activeSessionId") or "",
            "detail": QUESTION_DETAIL,
        }
    if header.get("responseEnded") and header.get("verdict") == "UNKNOWN":
        return {
            "token_version": "v1",
            "obligation": "OUTCOME_UNKNOWN",
            "task_id": header.get("taskId") or "",
            "run_id": header.get("runId") or "",
            "session_id": snapshot.get("activeSessionId") or "",
            "detail": UNKNOWN_DETAIL,
        }
    return None


def emit_recovery_token(token: dict) -> None:
    """One greppable stderr line: prefix + a single JSON object, schema stamped here."""
    print(
        RECOVERY_TOKEN_PREFIX
        + json.dumps({**token, "schema": RECOVERY_TOKEN_SCHEMA}, sort_keys=True, ensure_ascii=False),
        file=sys.stderr,
        flush=True,
    )


def _event(kind: str, **payload) -> dict:
    return {"schema_version": EVENT_SCHEMA_VERSION, "kind": kind, **payload}


def snapshot_events(snapshot: dict, emitted: set[str] | None = None) -> list[dict]:
    """The v1 event lines one snapshot carries, deduplicated by event id.

    Timeline rows stream with their Host identity; the pending question rides the stream
    as its own typed QUESTION_RAISED event (the payload is what the recovery token's
    question_ids point at, so a consumer can join the two surfaces).
    """
    emitted = emitted if emitted is not None else set()
    events: list[dict] = []
    for row in (snapshot.get("timeline") or {}).get("rows") or []:
        event_id = str(row.get("eventId") or "")
        if not event_id or event_id in emitted:
            continue
        emitted.add(event_id)
        events.append(_event(str(row.get("kind") or "RUNNING"), event_id=event_id,
                             summary=str(row.get("summary") or ""), sequence=row.get("sequence")))
    for question in snapshot.get("pendingQuestions") or []:
        question_id = str(question.get("questionId") or "")
        marker = "question:" + question_id
        if not question_id or marker in emitted:
            continue
        emitted.add(marker)
        events.append(_event("QUESTION_RAISED", question_id=question_id,
                             content=str(question.get("content") or ""),
                             session_id=snapshot.get("activeSessionId") or ""))
    return events


def classify_exit(snapshot: dict) -> int:
    """DONE wins; obligations never downgrade it (the WP-18 rule, on the Native surface)."""
    header = snapshot.get("header") or {}
    if header.get("responseEnded") and header.get("verdict") != "UNKNOWN":
        return EXIT_DONE
    token = build_recovery_token(snapshot)
    if token is not None:
        return _OBLIGATION_EXIT[token["obligation"]]
    return EXIT_OUTCOME_UNKNOWN


_ACTIVE_PHASES = {"QUEUED", "PLANNING", "EXECUTING", "VERIFYING", "REPAIRING"}
_HUMAN_PHASES = {"BRIEF_READY", "WAITING_FOR_INPUT"}
_REFUSED_PHASES = {"BLOCKED", "REFUSED", "CANCELLED", "FAILED"}
_OTHER_PHASES = {"BRIEF_ACCEPTED", "DELIVERED", "DELIVERED_UNVERIFIED", "READ_COMPLETE",
                 "PAUSED", "RECOVERY_REQUIRED", "WAITING_FOR_APPROVAL", "WAITING_FOR_REVIEW", "UNKNOWN"}


def host_read_result(reply, request):
    if (isinstance(reply, dict) and reply.get("ok") is True
            and reply.get("requestId") == request["requestId"] and isinstance(reply.get("result"), dict)):
        return reply["result"]
    return None


def _session_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None


def _write_event(kind, **payload):
    print(json.dumps(_event(kind, **payload), ensure_ascii=False, sort_keys=True), flush=True)


def _read_activity(read, session_id, run_id, cursor):
    """Read the next owned page. Activity text has no authority over terminal status."""
    page = read("workbench.activityEvents", {"sessionId": session_id, "afterSequence": cursor})
    if (page is None or page.get("sessionId") != session_id
            or type(page.get("schemaVersion")) is not int or page["schemaVersion"] != 1
            or page.get("resetRequired") is not False or page.get("error")
            or type(page.get("cursor")) is not int or page["cursor"] < cursor
            or type(page.get("events")) is not list or type(page.get("hasMore")) is not bool):
        return None
    for event in page["events"]:
        if not isinstance(event, dict) or type(event.get("sequence")) is not int:
            return None
        sequence = event["sequence"]
        item = event.get("item")
        if (event.get("sessionId") != session_id or not cursor < sequence <= page["cursor"]
                or not isinstance(item, dict) or item.get("sessionId") != session_id
                or item.get("runId") not in (run_id, None)):
            return None
        cursor = sequence
        _write_event("ACTIVITY", session_id=session_id, run_id=run_id,
                     event_id=event.get("eventId"), sequence=sequence,
                     activity_kind=item.get("kind"), summary=item.get("text") or item.get("title") or "")
    if page["cursor"] != cursor or page["hasMore"] and not page["events"]:
        return None
    # Read one page per iteration so a busy activity stream cannot hide status.
    return cursor


def stream_autonomy(state_root, reply, call, *, requested_mode=None):
    """Stream one task/continuation chain over the read-only Host RPCs."""
    accepted = reply.get("result")
    if not isinstance(accepted, dict):
        accepted = {}
    task_id = accepted.get("taskId")
    mode = accepted.get("autonomyMode")
    session_id = task_id
    run_id = None
    cursor = 0
    previous = None
    reason = "起始回执无法绑定自主任务"

    def read(method, payload):
        request = {"requestId": str(uuid4()), "method": method, "payload": payload}
        return host_read_result(call(state_root, request, timeout_s=5.0), request)

    if (accepted.get("accepted") is True and _session_id(task_id)
            and isinstance(mode, str) and mode in AUTONOMY_MODES and requested_mode in (None, mode)):
        try:
            while True:
                status = read("workbench.taskStatus", {"sessionId": session_id})
                if status is None or status.get("sessionId") != session_id:
                    reason = "定向任务状态不可用"
                    break
                observed_mode = status.get("autonomyMode")
                observed_run = status.get("runId")
                if (not isinstance(observed_mode, str) or observed_mode not in AUTONOMY_MODES
                        or mode is not None and observed_mode != mode
                        or session_id != task_id and observed_mode == "plan"
                        or observed_run is not None and (not isinstance(observed_run, str) or not observed_run)
                        or run_id is not None and observed_run != run_id):
                    reason = "任务绑定变化"
                    break
                mode, run_id = observed_mode, observed_run
                cursor = _read_activity(read, session_id, run_id, cursor)
                if cursor is None:
                    reason = "任务活动流不可用"
                    break
                phase = status.get("phase")
                if not isinstance(phase, str) or phase not in _ACTIVE_PHASES | _HUMAN_PHASES | _REFUSED_PHASES | _OTHER_PHASES:
                    reason = "Host 返回未知阶段"
                    break
                delivery = status.get("deliveryReview")
                if delivery is not None and (not isinstance(delivery, dict)
                        or not _session_id(delivery.get("deliveryId")) or not run_id
                        or delivery.get("sessionId") != session_id or delivery.get("runId") != run_id):
                    reason = "交付绑定变化"
                    break
                if status != previous:
                    _write_event(phase, task_id=task_id, session_id=session_id, run_id=run_id,
                                 autonomy_mode=mode, isolation_state=status.get("isolationState"),
                                 verdict=status.get("verdict"), terminal_reason=status.get("terminalReason"),
                                 **{event_key: status[host_key] for event_key, host_key in (
                                     ("pending_draft", "pendingDraft"), ("next_session_id", "nextSessionId"),
                                     ("delivery_review", "deliveryReview")) if host_key in status})
                    previous = status
                next_id = status.get("nextSessionId")
                if phase == "BRIEF_ACCEPTED":
                    if session_id != task_id or not _session_id(next_id) or next_id == session_id:
                        reason = "后续任务绑定无效"
                        break
                    session_id, mode, run_id, cursor, previous = next_id, None, None, 0, None
                    continue
                if phase in _ACTIVE_PHASES:
                    time.sleep(0.25)
                    continue
                if phase in _HUMAN_PHASES:
                    token = {"token_version": "v1", "obligation": "QUESTION", "task_id": task_id,
                             "session_id": session_id, "run_id": run_id or "", "question_ids": [],
                             "detail": "需要确认任务草案" if phase == "BRIEF_READY" else QUESTION_DETAIL}
                    draft = status.get("pendingDraft")
                    if isinstance(draft, dict) and _session_id(draft.get("draftId")):
                        token["draft_id"] = draft["draftId"]
                    emit_recovery_token(token)
                    return EXIT_QUESTION_REQUIRED
                if phase in _REFUSED_PHASES:
                    return EXIT_REFUSED
                if (phase == "DELIVERED" and status.get("verdict") == "PASS" and run_id
                        and delivery is not None
                        and delivery.get("coreVerdict") == "PASS" and delivery.get("currentValidity") == "CURRENT"):
                    return EXIT_DONE
                reason = status.get("terminalReason") or UNKNOWN_DETAIL
                break
        except (KeyboardInterrupt, OSError):
            reason = "任务观察中断"
    emit_recovery_token({"token_version": "v1", "obligation": "OUTCOME_UNKNOWN", "task_id": task_id or "",
                         "session_id": session_id or "", "run_id": run_id or "", "detail": reason})
    return EXIT_OUTCOME_UNKNOWN
