"""CLI client for the same headless service used by Electron.

This module never constructs an Actor, Core client, Session or permission store.
An unavailable host is an explicit refusal, not a route into a legacy executor.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from uuid import uuid4

from ..desktop.contracts import AUTONOMY_MODES, error_reply
from ..desktop.local_channel import local_request
from ..desktop.service import default_state_root


class NativeArgumentsError(ValueError):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise NativeArgumentsError("CONTRACT_UNSUPPORTED")


def parser() -> argparse.ArgumentParser:
    result = _Parser(prog="veyra core", description="Veyra Runtime — 访问无头运行服务的会话。")
    result.add_argument("--state-root", type=Path, default=None)
    result.add_argument("--request-id", default=None, help="重试同一操作时复用此标识。")
    commands = result.add_subparsers(dest="command", required=True)
    start = commands.add_parser("start", help="提交新任务。")
    start.add_argument("--workspace", required=True)
    start.add_argument("prompt")
    start.add_argument("--attach", action="append", default=[])
    start.add_argument("--autonomy-mode", choices=sorted(AUTONOMY_MODES))
    # D6a/G11.3 -- the machine surfaces. With --jsonl the CLI stays attached to the run it
    # started: it streams v1 events, exits by the documented vocabulary (3 question /
    # 5 unknown / 0 done), and writes the one versioned recovery line on stderr. Without it
    # the verb is the ordinary receipt request, unchanged.
    start.add_argument("--jsonl", action="store_true")
    # UPG6/7 -- the same service, a fresh verification-only admission. The payload is identical
    # to `start`; "verification-only" is the host's fixed decision for this verb, so a CLI cannot
    # declare an ordinary task into the version-1 phase.
    verification = commands.add_parser("start-verification", help="提交全新仅验收任务；不调用模型。")
    verification.add_argument("--workspace", required=True)
    verification.add_argument("prompt")
    # G02.1/G02.2 -- discovery is a HOST decision with the SAME bounded payload as start;
    # the sealed proposal is ingested by task id into a NEW draft awaiting explicit confirm.
    discovery = commands.add_parser("start-discovery", help="提交只读探索任务；模型提案后需用户确认才创建写入任务。")
    discovery.add_argument("--workspace", required=True)
    discovery.add_argument("prompt")
    ingest = commands.add_parser("ingest-proposal", help="摄取已完成探索任务的密封范围提案；生成待确认的新草案。")
    ingest.add_argument("discovery_task_id")
    status = commands.add_parser("status", help="读取当前或指定会话的状态与验收。")
    status.add_argument("--session")
    answer = commands.add_parser("answer", help="回答指定问题，不改变权限。")
    answer.add_argument("question_id")
    answer.add_argument("answer")
    approve = commands.add_parser("approve", help="决定指定的待审批动作。")
    approve.add_argument("approval_id")
    approve.add_argument("decision", choices=("allow", "deny"))
    commands.add_parser("verify", help="执行当前任务声明的真实检查；权限另行审批。")
    confirmation = commands.add_parser("confirm-draft", help="确认当前显示的同一草案；不授予执行权限。")
    confirmation.add_argument("draft_id")
    confirmation.add_argument("digest")
    confirmation.add_argument("decision", choices=("accept", "reject"))
    # The version the user actually saw. Required by the Host for `accept`; optional for
    # `reject` so a stale or damaged display can always be refused.
    confirmation.add_argument("--display-binding", default=None)
    draft_mode = commands.add_parser("draft-mode", help="为待确认草案选择执行模式。")
    draft_mode.add_argument("draft_id")
    draft_mode.add_argument("digest")
    draft_mode.add_argument("--display-binding", required=True)
    draft_mode.add_argument("autonomy_mode", choices=sorted(AUTONOMY_MODES))
    delivery = commands.add_parser("delivery", help="读取或确认指定交付。")
    delivery_actions = delivery.add_subparsers(dest="delivery_action", required=True)
    for action in ("show", "accept"):
        verb = delivery_actions.add_parser(action)
        verb.add_argument("session_id")
        verb.add_argument("delivery_id")
        if action == "accept":
            verb.add_argument("--display-binding", required=True)
    review = commands.add_parser("review", help="判断指定输出版本；不替代机械检查。")
    review.add_argument("review_id")
    review.add_argument("decision", choices=("accept", "reject"))
    for verb in ("pause", "cancel", "resume"):
        commands.add_parser(verb)
    fork = commands.add_parser("fork", help="新任务独立Core准入，不继承旧批准。")
    fork.add_argument("--prompt", default=None)
    fork.add_argument("--from-event", default=None)
    select = commands.add_parser("select", help="查看既有会话，不执行模型。")
    select.add_argument("session_id")
    # G04: session rewind -- a DIFFERENT column from file rollback. `preview` lists the
    # recorded anchors and what a restore would/would not recover; `record`/`restore` are
    # explicit operator actions and never replay a settled or UNKNOWN effect.
    rewind = commands.add_parser("rewind", help="会话回退列：预览已记录锚点、记录锚点、或按名恢复会话上下文。")
    rewind.add_argument("action", choices=("preview", "record", "restore"))
    rewind.add_argument("--anchor-name", default=None)
    rollback = commands.add_parser("rollback", help="预览或提交指定任务的文件回退。")
    rollback_actions = rollback.add_subparsers(dest="rollback_action", required=True)
    rollback_actions.add_parser("preview").add_argument("--session", required=True)
    rollback_apply = rollback_actions.add_parser("apply")
    rollback_apply.add_argument("plan_id")
    rollback_apply.add_argument("digest")
    rollback_apply.add_argument("--session", required=True)
    artifact = commands.add_parser("artifact", help="按范围读取输出。")
    artifact.add_argument("artifact_id")
    artifact.add_argument("--offset", type=int, default=0)
    artifact.add_argument("--limit", type=int, default=8192)
    message = commands.add_parser("message", help="补充当前任务或提交后续需求。")
    message.add_argument("kind", choices=("steer", "follow_up"))
    message.add_argument("content")
    for action in ("steer", "follow-up"):
        verb = commands.add_parser(action, help="向指定任务提交调整或后续需求。")
        verb.add_argument("content")
        verb.add_argument("--session", required=True)
        verb.add_argument("--attach", action="append", default=[])
    timeline = commands.add_parser("timeline")
    timeline.add_argument("--cursor", type=int, default=0)
    timeline.add_argument("--limit", type=int, default=100)
    # G11.3/B5 -- continued input, activity following and interruption for a persistent
    # terminal. The verbs are named once in `native_terminal.terminal_request`, which since B5
    # maps all of them onto the dedicated handle-level method `workbench.terminalOperation`.
    # Nothing here invents a parallel vocabulary, and every verb is a `local_request` to the
    # same Host. `open` (D1) is the Host-originated, user-approved opener: the first reply is
    # APPROVAL_REQUIRED with the Core requestId, `approve <requestId> allow` decides it, and
    # repeating `open` with the same --request-id consumes the approved invocation. A
    # composition without the approval channel still answers TERMINAL_OPEN_REQUIRES_CORE_JOB.
    terminal = commands.add_parser("terminal", help="持续终端的输入、跟随和中断；不创建第二个执行内核。")
    terminal_actions = terminal.add_subparsers(dest="terminal_action", required=True)
    terminal_open = terminal_actions.add_parser("open", help="打开当前会话的持久终端（需 Core 授权的开启路径）。")
    terminal_open.add_argument("argv", nargs="+")
    terminal_send = terminal_actions.add_parser("send", help="向当前会话的终端发送有界输入。")
    terminal_send.add_argument("content")
    terminal_follow = terminal_actions.add_parser("follow", help="按字节游标跟随终端输出。")
    terminal_follow.add_argument("--cursor", type=int, default=0)
    terminal_follow.add_argument("--limit", type=int, default=1000)  # Host cap is 1000 (contracts.py)
    terminal_actions.add_parser("interrupt", help="中断当前会话的终端进程树。")
    # UPG5 -- the finite MCP Host operation surface. Same payload the desktop sends, through
    # the same `local_request`: this CLI is a consumer of the one service, never a second
    # executor or a second Core client. `--ref` exists only for `respond`/`cancel` because
    # those are the only operations that take a Core-issued ref; everything else names an
    # already-reviewed task/extension/resource and nothing more. There is deliberately no
    # flag for a URL, header, body, environment or argv -- a caller cannot name wire material.
    mcp = commands.add_parser("mcp", help="对一个已审核的 MCP 扩展资源执行受控 Host 操作。")
    mcp.add_argument("--task", required=True, help="当前任务标识。")
    mcp.add_argument("--extension", required=True, help="扩展标识。")
    mcp.add_argument("--resource", required=True, help="扩展内的资源标识。")
    mcp.add_argument("operation", choices=("get_events", "delete_session", "respond", "cancel", "enable", "disable"))
    mcp.add_argument("--ref", default=None, help="仅 respond/cancel 使用：Core 签发的引用。")
    commands.add_parser("providers")
    commands.add_parser("capabilities")
    settings = commands.add_parser("settings", help="通过同一Host检查并明确确认有限配置。")
    actions = settings.add_subparsers(dest="settings_action", required=True)
    show = actions.add_parser("show", help="只显示脱敏配置元数据。")
    show.add_argument("--json", action="store_true")
    mode = actions.add_parser("mode", help="预览并确认保存 Host 默认自主模式。")
    mode.add_argument("autonomy_mode", choices=sorted(AUTONOMY_MODES))
    mode.add_argument("--preview", action="store_true")
    configure = actions.add_parser("configure", help="交互预览配置；必须显式--state-root。")
    configure.add_argument("--preview", action="store_true")
    configure.add_argument("--repair-invalid", action="store_true")
    configure.add_argument("--preset", choices=("openai",))
    configure.add_argument("--reasoning-effort", choices=("default", "none", "minimal", "low", "medium", "high", "xhigh"))
    configure.add_argument("--openai-prompt-cache", choices=("on", "off"))
    configure.add_argument("--tool-search", choices=("on", "off"))
    configure.add_argument("--advisory-hooks", choices=("on", "off"))
    for option in ("memory-graph", "retrieval-policy", "skillforge"):
        configure.add_argument("--" + option, choices=("on", "off"))
    configure.add_argument("--mcp-resource", action="append", metavar="EXTENSION/RESOURCE/SHA256/on|off")
    preflight = actions.add_parser("preflight", help="检查已保存配置；--live 明确授权单次连接探针。")
    preflight.add_argument("--live", action="store_true")
    executables = actions.add_parser("executables", help="只显示当前命令执行器授予清单。")
    executables.add_argument("--json", action="store_true")
    grant = actions.add_parser("grant", help="授予/替换一个命令执行器（整组替换，绑定绝对路径与SHA-256）。")
    grant.add_argument("--alias", required=True)
    grant.add_argument("--path", required=True)
    grant.add_argument("--sha256", required=True)
    grant.add_argument("--preview", action="store_true")
    revoke = actions.add_parser("revoke", help="撤销一个或全部命令执行器。")
    revoke.add_argument("--alias", default=None)
    revoke.add_argument("--all", action="store_true")
    revoke.add_argument("--preview", action="store_true")
    return result


def command_request(args) -> dict:
    command = args.command
    if command == "start":
        method, payload = "workbench.start", {"workspacePath": str(Path(args.workspace).resolve()), "prompt": args.prompt}
        if args.autonomy_mode is not None:
            payload["autonomyMode"] = args.autonomy_mode
    elif command == "start-verification":
        method, payload = "workbench.startVerification", {"workspacePath": str(Path(args.workspace).resolve()), "prompt": args.prompt}
    elif command == "start-discovery":
        method, payload = "workbench.startDiscovery", {"workspacePath": str(Path(args.workspace).resolve()), "prompt": args.prompt}
    elif command == "ingest-proposal":
        method, payload = "workbench.ingestProposal", {"discoveryTaskId": args.discovery_task_id}
    elif command == "status":
        method, payload = ("workbench.taskStatus", {"sessionId": args.session}) if args.session is not None else ("workbench.snapshot", {})
    elif command == "answer":
        method, payload = "workbench.submitAnswer", {"questionId": args.question_id, "answer": args.answer}
    elif command == "approve":
        method, payload = "workbench.approve", {"requestId": args.approval_id, "decision": args.decision}
    elif command == "verify":
        method, payload = "workbench.verify", {}
    elif command == "confirm-draft":
        method, payload = "workbench.confirmDraft", {"draftId": args.draft_id, "digest": args.digest, "decision": args.decision}
        if args.display_binding is not None:
            payload["displayBinding"] = args.display_binding
    elif command == "draft-mode":
        method = "workbench.setDraftAutonomy"
        payload = {"draftId": args.draft_id, "digest": args.digest,
                   "displayBinding": args.display_binding, "autonomyMode": args.autonomy_mode}
    elif command == "delivery":
        payload = {"sessionId": args.session_id, "deliveryId": args.delivery_id}
        method = "workbench.presentDeliveryReview"
        if args.delivery_action == "accept":
            method = "workbench.acknowledgeDelivery"
            payload["displayBinding"] = args.display_binding
    elif command == "review":
        method, payload = "workbench.reviewOutput", {"reviewId": args.review_id, "decision": args.decision}
    elif command in {"pause", "cancel", "resume"}:
        method, payload = "workbench.control", {"verb": command}
    elif command == "fork":
        method, payload = "workbench.fork", {}
        if args.prompt is not None:
            payload["prompt"] = args.prompt
        if args.from_event is not None:
            payload["fromEventId"] = args.from_event
    elif command == "rewind":
        # G04: the SESSION-REWIND column. `preview` reads the recorded anchors; `record` and
        # `restore` are explicit operator actions. None of them is the file rollback verb
        # (`rollback` stays its own surface), and none of them grants execution authority.
        method, payload = "workbench.rewind", {"action": args.action}
        if args.anchor_name is not None:
            payload["anchorName"] = args.anchor_name
    elif command == "rollback":
        method, payload = "workbench.rollbackPreview", {"sessionId": args.session}
        if args.rollback_action == "apply":
            method = "workbench.rollback"
            payload.update(planId=args.plan_id, digest=args.digest)
    elif command == "select":
        method, payload = "workbench.select", {"sessionId": args.session_id}
    elif command == "artifact":
        method, payload = "workbench.readArtifact", {"artifactId": args.artifact_id, "offset": args.offset, "limit": args.limit}
    elif command == "message":
        method, payload = "workbench.submitMessage", {"kind": args.kind, "content": args.content}
    elif command in {"steer", "follow-up"}:
        method = "workbench.submitMessage"
        payload = {"kind": command.replace("-", "_"), "content": args.content,
                   "payload": {"sessionId": args.session}}
    elif command == "timeline":
        method, payload = "workbench.timeline", {"cursor": args.cursor, "limit": args.limit}
    elif command == "mcp":
        # The ref is legal only where the contract has a use for one. Refusing here rather
        # than sending it means a mistaken argv never becomes a request the Host must reject:
        # the CLI and the desktop agree on the shape before anything crosses the boundary.
        ref_field = {"respond": "serverRequestRef", "cancel": "exchangeRef"}.get(args.operation)
        if ref_field is None:
            if args.ref is not None:
                raise NativeArgumentsError("MCP_OPERATION_REF_NOT_REQUIRED")
            payload = {"taskId": args.task, "extensionId": args.extension,
                       "resourceId": args.resource, "operation": args.operation}
        else:
            if args.ref is None or not args.ref.strip():
                raise NativeArgumentsError("MCP_OPERATION_REF_REQUIRED")
            payload = {"taskId": args.task, "extensionId": args.extension,
                       "resourceId": args.resource, "operation": args.operation, ref_field: args.ref}
        method = "workbench.mcpOperation"
    elif command == "terminal":
        # G11.3 -- the mapping is owned by `native_terminal.terminal_request` so the CLI and the
        # test that pins the Electron vocabulary read the same table. A refusal there is raised
        # before anything crosses the wire, so a mistaken argv never becomes a Host request.
        from .native_terminal import TerminalRefused, terminal_request
        try:
            request = terminal_request(args.terminal_action,
                                       content=getattr(args, "content", ""),
                                       cursor=getattr(args, "cursor", 0),
                                       limit=getattr(args, "limit", 1000),
                                       argv=getattr(args, "argv", ()))
        except TerminalRefused as exc:
            raise NativeArgumentsError(exc.code) from None
        method, payload = request["method"], request["payload"]
    else:
        method, payload = "settings." + command, {}
    return {"requestId": args.request_id or str(uuid4()), "method": method, "payload": payload}


#: G04-CLI -- creation commands use an explicit finite wait (cap 15s). On HOST_REQUEST_TIMEOUT the
#: SAME requestId and payload are resent once: the Host replays the settled intent (it dedups by
#: requestId and refuses a different payload under the same id with REQUEST_CONFLICT), so this
#: recovers a durable result without aliasing a second task. If the effect is still unsettled the
#: receipt records OUTCOME_UNKNOWN and automatic retry stops. Ordinary requests keep the existing
#: 5s wait. The Host receipt already distinguishes received (state="QUEUED"/"ACKNOWLEDGED") from
#: applied (applied flag); the CLI surfaces it verbatim and never claims applied on a timeout.
CREATION_WAIT_CAP_S = 15.0
ORDINARY_WAIT_S = 5.0
_CREATION_METHODS = frozenset({
    "workbench.start", "workbench.startVerification", "workbench.startDiscovery", "workbench.fork",
})


def _is_creation_request(request: dict) -> bool:
    method = request.get("method")
    if method in _CREATION_METHODS:
        return True
    payload = request.get("payload")
    return method == "workbench.submitMessage" and isinstance(payload, dict) and payload.get("kind") == "follow_up"


def _error_code(reply: dict) -> str | None:
    if isinstance(reply, dict) and reply.get("ok") is False:
        error = reply.get("error")
        if isinstance(error, dict):
            code = error.get("code")
            return code if isinstance(code, str) else None
    return None


def dispatch_request(state_root, request: dict) -> dict:
    if not _is_creation_request(request):
        return local_request(state_root, request, timeout_s=ORDINARY_WAIT_S)
    reply = local_request(state_root, request, timeout_s=CREATION_WAIT_CAP_S)
    if _error_code(reply) != "HOST_REQUEST_TIMEOUT":
        return reply
    recovery = local_request(state_root, request, timeout_s=CREATION_WAIT_CAP_S)
    if _error_code(recovery) == "HOST_REQUEST_TIMEOUT":
        return error_reply(request.get("requestId"), "OUTCOME_UNKNOWN")
    return recovery


def _delivery_projection(state_root, request, presented):
    from .cli_recovery import host_read_result

    result = host_read_result(presented, request)
    identity = request["payload"]
    if (result is None or any(result.get(key) != value for key, value in identity.items())
            or not isinstance(result.get("runId"), str) or not result["runId"]
            or not isinstance(result.get("displayBinding"), str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", result["displayBinding"])
            or not isinstance(result.get("reviewRef"), str) or not result["reviewRef"]):
        return error_reply(request["requestId"], "DELIVERY_PRESENTATION_INVALID")
    projection_request = {"requestId": str(uuid4()), "method": "workbench.reviewChangeProjection",
                          "payload": {"reviewRef": result["reviewRef"]}}
    answer = dispatch_request(state_root, projection_request)
    projection = host_read_result(answer, projection_request)
    if projection is None or projection.get("reviewRef") != result["reviewRef"]:
        return error_reply(request["requestId"], _error_code(answer) or "DELIVERY_PROJECTION_INVALID")
    return {**presented, "result": {**result, "changeProjection": projection}}


def _extension_settings_cli(args):
    from ..desktop.local_channel import bind_local_channel
    from .native_settings_cli import (
        SettingsCLIError, _checked_context, _checked_result, _checked_saved, _request, _visible, format_preview,
    )
    from ..desktop.native_settings import SettingsError, parse_settings_intent

    try:
        if args.state_root is None or not Path(args.state_root).is_absolute():
            raise SettingsCLIError("SETTINGS_EXPLICIT_ROOT_REQUIRED")
        root = Path(args.state_root).resolve()
        bound = bind_local_channel(root)
        context = _checked_context(_request(bound, "settings.context", {}), root)
        current = _checked_result(_request(bound, "settings.read", {}))
        if args.settings_action == "show":
            snapshot = _request(bound, "workbench.snapshot", {})
            ecosystem = snapshot.get("extensionEcosystem")
            if ecosystem is not None:
                if ecosystem.get("effectiveRevision") != current["effectiveRevision"]:
                    raise SettingsCLIError("SETTINGS_REVISION_CONFLICT")
                current = dict(current, extensionEcosystem=ecosystem)
            text = _visible(dict(context=context, **current))
            if len(text) > 65536:
                raise SettingsCLIError("SETTINGS_PREVIEW_TOO_LARGE")
            sys.stdout.write((text if args.json else "当前配置元数据 " + text) + "\n")
            return 0

        if any(getattr(args, key, None) for key in ("preset", "reasoning_effort", "openai_prompt_cache", "repair_invalid")):
            raise SettingsCLIError("SETTINGS_INVALID")
        controls = {}
        if args.tool_search is not None:
            controls["tool_search"] = args.tool_search == "on"
        if args.advisory_hooks is not None:
            controls["advisory_hooks"] = args.advisory_hooks == "on"
        rows = []
        for raw in args.mcp_resource or ():
            parts = raw.split("/")
            if len(parts) != 4 or parts[3] not in ("on", "off"):
                raise SettingsCLIError("SETTINGS_INVALID")
            extension, resource, version, mode = parts
            rows.append(dict(extension_id=extension, resource_id=resource, version_id="sha256:" + version,
                             enabled=mode == "on"))
        if rows:
            controls["mcp_resources"] = rows
        from ..desktop.contracts import ADVISORY_KEYS
        advice = {key: getattr(args, key) == "on" for key in ADVISORY_KEYS if getattr(args, key, None) is not None}
        intent = {}
        if controls:
            intent["extension_controls"] = controls
        if advice:
            intent["advisory_controls"] = advice
        parse_settings_intent(intent)

        def check_controls(value):
            scope = value.get("scopePreview")
            if (not isinstance(scope, dict) or scope.get("extensionControls") != (controls or None)
                    or scope.get("advisoryControls") != (advice or None)):
                raise SettingsCLIError()
            scope = {key: val for key, val in scope.items() if key != "extensionControls"}
            scope["changedFields"] = [key for key in scope["changedFields"] if key != "extension_controls"]
            return dict(value, scopePreview=scope)

        returned = _request(bound, "settings.validate", {"intent": intent})
        preview = _checked_result(check_controls(returned), preview=True)
        if preview["currentRevision"] != current["currentRevision"]:
            raise SettingsCLIError("SETTINGS_REVISION_CONFLICT")
        sys.stdout.write(format_preview(context, returned))
        if args.preview:
            return 0
        if not sys.stdin.isatty():
            raise SettingsCLIError("SETTINGS_TTY_REQUIRED")
        sys.stdout.write("键入 保存 以确认配置变更\n")
        sys.stdout.flush()
        if sys.stdin.readline(32).rstrip("\r\n") != "保存":
            return 1
        committed = _request(bound, "settings.save", dict(intent=intent,
            expectedRevision=preview["currentRevision"], confirmedScopeDigest=preview["scopeDigest"]))
        _checked_saved(check_controls(committed), preview)
        sys.stdout.write("配置已保存，重启 Host 后生效。\n")
        return 0
    except (AttributeError, KeyError, TypeError, OSError, SettingsCLIError, SettingsError) as exc:
        sys.stderr.write(getattr(exc, "code", "SETTINGS_RESPONSE_INVALID") + "\n")
        return 2


def main(argv: list[str] | None = None) -> int:
    try:
        args = parser().parse_args(argv)
    except NativeArgumentsError:
        sys.stderr.write("CONTRACT_UNSUPPORTED\n")
        return 2
    if args.command == "settings":
        if args.settings_action == "show" or (
            args.settings_action == "configure" and (args.tool_search is not None or args.advisory_hooks is not None or args.mcp_resource
                or args.memory_graph is not None or args.retrieval_policy is not None or args.skillforge is not None)
        ):
            return _extension_settings_cli(args)
        from .native_settings_cli import run_settings
        return run_settings(args, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr)
    request = command_request(args)
    state_root = args.state_root or default_state_root()
    paths = getattr(args, "attach", ())
    if paths:
        target = dict(workspacePath=str(Path(args.workspace).absolute())) if args.command == "start" else dict(sessionId=args.session)
        if args.command == "start":
            request["payload"]["workspacePath"] = target["workspacePath"]
        staged = local_request(state_root, dict(requestId=str(uuid4()), method="workbench.stageImages",
            payload=dict(paths=paths, sourceKind="cli", **target)), timeout_s=10.0)
        if not staged.get("ok"):
            sys.stdout.write(json.dumps(staged, ensure_ascii=True) + "\n")
            return 2
        request["payload"]["imageAttachmentsV1"] = [row["metadata"]["attachmentId"] for row in staged["result"]["images"]]
    reply = dispatch_request(state_root, request)
    if args.command == "delivery" and args.delivery_action == "show" and reply.get("ok") is True:
        reply = _delivery_projection(state_root, request, reply)
    if reply.get("ok") is not True:
        # A refusal reaches the caller as the JSON reply and the documented exit code,
        # never a traceback (the P5-C case-1 semantic on the Native surface).
        sys.stdout.write(json.dumps(reply, ensure_ascii=True, allow_nan=False) + chr(10))
        return 2
    if not getattr(args, "jsonl", False) or not _is_creation_request(request):
        sys.stdout.write(json.dumps(reply, ensure_ascii=True, allow_nan=False) + chr(10))
        return 0
    result = reply.get("result")
    if args.command == "start" and (args.autonomy_mode is not None or isinstance(result, dict) and "autonomyMode" in result):
        from .cli_recovery import stream_autonomy

        return stream_autonomy(state_root, reply, local_request, requested_mode=args.autonomy_mode)
    # D6a/G11.3 -- the machine surfaces: stay attached, stream v1 events, exit by the
    # documented vocabulary, and write the one versioned recovery line on stderr.
    from .cli_recovery import (EXIT_DONE, build_recovery_token, classify_exit,
                               emit_recovery_token, snapshot_events)
    import time as _time
    from ..desktop.local_channel import local_request as poll_legacy_host
    state_root = args.state_root or default_state_root()
    deadline = _time.monotonic() + 120.0
    task_id = (reply.get("result") or {}).get("taskId")
    emitted = set()
    snapshot = {}
    token = None
    while True:
        poll = poll_legacy_host(state_root, {"requestId": (args.request_id or "cli") + ":monitor",
                                          "method": "workbench.snapshot", "payload": {}}, timeout_s=5.0)
        if poll.get("ok") is True:
            current = poll.get("result") or {}
            # Snapshot follows the active desktop selection, which another client can change.
            if (task_id and current.get("activeSessionId") == task_id
                    and (current.get("header") or {}).get("taskId") == task_id):
                snapshot = current
                for event in snapshot_events(snapshot, emitted):
                    sys.stdout.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + chr(10))
                sys.stdout.flush()
        token = build_recovery_token(snapshot)
        header = snapshot.get("header") or {}
        if token is not None or header.get("responseEnded") or _time.monotonic() > deadline:
            break
        _time.sleep(0.25)
    code = classify_exit(snapshot)
    if token is None and code != EXIT_DONE:
        token = {"token_version": "v1", "obligation": "OUTCOME_UNKNOWN",
                 "task_id": task_id or "",
                 "run_id": header.get("runId") or "",
                 "session_id": snapshot.get("activeSessionId") or "",
                 "detail": "monitor deadline without a terminal snapshot"}
    if token is not None:
        emit_recovery_token(token)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
