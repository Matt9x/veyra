"""Terminal presentation for the existing Host's finite settings API only."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
from uuid import uuid4

from ..desktop.contracts import AUTONOMY_MODES
from ..desktop.local_channel import bind_local_channel
from .protocols import PROTOCOL_UNSUPPORTED_IN_V01

_EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh")
_PROBE_CODES = frozenset("""
    OK SETTINGS_UNCONFIGURED SETTINGS_CONFIG_INVALID SETTINGS_CONFIG_UNREADABLE SETTINGS_CONFIG_TOO_LARGE
    SETTINGS_HOST_LAYOUT_INVALID SETTINGS_DEPENDENCY_UNAVAILABLE MISSING_CREDENTIAL PROBE_CREDENTIAL_INVALID
    PROBE_PROTOCOL_UNSUPPORTED WINDOW_REQUEST_CAP_EXCEEDED PROBE_WINDOW_GATE_REFUSED REQUEST_TIMEOUT
    PROBE_TRANSPORT_UNKNOWN PROBE_RESPONSE_UNKNOWN PROBE_INCOMPLETE PROBE_HTTP_ERROR AUTHENTICATION_FAILED
    QUOTA_EXHAUSTED RATE_LIMITED SERVER_ERROR MODEL_UNAVAILABLE PROVIDER_CONTEXT_LENGTH_EXCEEDED
""".split()) | {PROTOCOL_UNSUPPORTED_IN_V01}
_PROBE_KEYS = ("schemaVersion","mode","status","code","testedRevision","effectiveRevision","restartRequired",
    "credentialState","protocol","origin","model","attemptCount","httpStatus","elapsedMs","usage")
_PROBE_USAGE_KEYS = ("inputTokens","outputTokens","totalTokens","cachedTokens","reasoningTokens")

_BOUND_KEYS=("requests","tool_calls","tokens","output_bytes","wall_seconds")
_PROVIDER_KEYS=("provider_id","name","model","protocol","base_url","credential_mode","credential_env",
    "request_timeout_seconds","max_output_tokens","context_window_tokens","max_actions","streaming","reasoning_capability",
    "continuation_contract")  # model-recovery slice A: Host-declared continuation contract; CLI only projects it
_EDITABLE_KEYS=("provider","workspace_allowlist","task_budget","model_request_bounds","tool_call_bounds",
    "task_max_turns","capabilities","commands_enabled","commands_executables","live_enabled")
_SCOPE_KEYS=("changedFields","workspaceAllowlist","capabilities","commandsEnabled","commandsExecutables","liveEnabled","provider","budgets","resetFields","recoverInvalid")
_RESULT_KEYS=("schemaVersion","status","errorCode","currentRevision","desiredRevision","effectiveRevision","scopeDigest","scopePreview","restartRequired")
_CAPABILITIES={"read","write","command","network","spawn_process"}
_STATUSES={"UNCONFIGURED","INVALID","VALID","DEPENDENCY_UNAVAILABLE"}
_CODES=set("""HOST_UNAVAILABLE HOST_CONTEXT_CHANGED HOST_REQUEST_TIMEOUT SETTINGS_UNAVAILABLE SETTINGS_INVALID
    SETTINGS_REVISION_CONFLICT SETTINGS_SCOPE_CONFIRMATION_REQUIRED SETTINGS_RECOVERY_CONFIRMATION_REQUIRED
    SETTINGS_CONFIG_UNREADABLE SETTINGS_CONFIG_TOO_LARGE SETTINGS_CONFIG_INVALID SETTINGS_HOST_LAYOUT_INVALID
    SETTINGS_DEPENDENCY_UNAVAILABLE SETTINGS_BACKEND_UNAVAILABLE SETTINGS_WRITE_FAILED SETTINGS_OUTCOME_UNKNOWN
    SETTINGS_RECOVERY_CONFLICT SETTINGS_BUSY OUTCOME_UNKNOWN REQUEST_CONFLICT SCHEMA_INVALID UNKNOWN_METHOD MESSAGE_TOO_LARGE
    RESPONSE_TOO_LARGE SERVICE_CLOSED SETTINGS_PREFLIGHT_TASK_ACTIVE""".split()) | {PROTOCOL_UNSUPPORTED_IN_V01}
_KNOWN_REFUSALS={"SETTINGS_REVISION_CONFLICT","SETTINGS_SCOPE_CONFIRMATION_REQUIRED","SETTINGS_INVALID",
    "SETTINGS_RECOVERY_CONFIRMATION_REQUIRED","SETTINGS_CONFIG_UNREADABLE","SETTINGS_CONFIG_TOO_LARGE",
    "REQUEST_CONFLICT","SCHEMA_INVALID","HOST_CONTEXT_CHANGED","SETTINGS_BUSY",PROTOCOL_UNSUPPORTED_IN_V01}


class SettingsCLIError(ValueError):
    def __init__(self,code="SETTINGS_RESPONSE_INVALID"):
        self.code=code
        super().__init__(code)


class _Cancelled(Exception):
    pass


def _visible(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)


def _safe_code(value):
    return value if type(value) is str and value in _CODES else "SETTINGS_HOST_ERROR"


def _exact(value,keys,*,optional=()):
    if type(value) is not dict:
        return False
    required = set(keys)
    return required <= value.keys() <= required.union(optional)


def _mode(value):
    return type(value) is str and value in AUTONOMY_MODES


def _text(value,maximum=32768):
    return type(value) is str and 0<len(value)<=maximum and "\0" not in value


def _sha(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}",value) is not None


def _revision(value):
    return type(value) is str and (value in {"missing","unreadable","unsupported-size"}
        or re.fullmatch(r"(?:invalid:)?[a-f0-9]{64}",value) is not None)


def _bounds(value):
    return _exact(value,_BOUND_KEYS) and all(type(n) is int and 0<=n<=1<<30 for n in value.values())


def _provider(value):
    if not _exact(value,_PROVIDER_KEYS,optional=("reasoning_effort","openai_prompt_cache")):return False
    if "openai_prompt_cache" in value and type(value["openai_prompt_cache"]) is not bool:return False
    if "reasoning_effort" in value and value["reasoning_effort"] not in _EFFORTS:return False
    if type(value["request_timeout_seconds"]) is not int or not 1<=value["request_timeout_seconds"]<=600:return False
    if any(not _text(value[k],2048) for k in ("provider_id","name","model","base_url")):return False
    if value["protocol"] not in {"chat_completions","anthropic_messages","openai_responses"}:return False
    if value["credential_mode"] not in {"env","windows","none"}:return False
    if value["credential_env"] is not None and not _text(value["credential_env"],128):return False
    if any(type(value[k]) is not int or value[k]<1 for k in ("request_timeout_seconds","max_output_tokens","max_actions")):return False
    if value["context_window_tokens"] is not None and (type(value["context_window_tokens"]) is not int or value["context_window_tokens"]<256):return False
    if value["streaming"] is not None and type(value["streaming"]) is not bool:return False
    reasoning=value["reasoning_capability"]
    allowed={"chat_completions":{"chat_summary_field":{"reasoning_content","reasoning"}},
        "openai_responses":{"responses_summary":{"auto","concise","detailed"}},"anthropic_messages":{}}[value["protocol"]]
    if reasoning is not None and (type(reasoning) is not dict or any(k not in allowed or v not in allowed[k] for k,v in reasoning.items())):return False
    # Host owns the protocol-combination rule; the CLI accepts only the two
    # versioned literals or None and never writes this field itself.
    contract=value["continuation_contract"]
    if contract is not None and (type(contract) is not str or contract not in
            {"chat_public_history_v1","native_private_continuation_v1"}):return False
    try:
        endpoint=urlsplit(value["base_url"])
        return endpoint.scheme in {"http","https"} and bool(endpoint.hostname) and not any(
            (endpoint.username,endpoint.password,endpoint.query,endpoint.fragment))
    except ValueError:return False


def _executables(value):
    return (type(value) is list and len(value)<=32
        and all(_exact(item,("alias","path","sha256")) and _text(item["alias"],128)
            and _text(item["path"],32768) and Path(item["path"]).is_absolute()
            and (item["sha256"] is None or _sha(item["sha256"])) for item in value)
        and len({item["alias"] for item in value})==len(value))


def _editable(value):
    return (_exact(value,_EDITABLE_KEYS,optional=("autonomy_mode",)) and _provider(value["provider"])
        and type(value["workspace_allowlist"]) is list and 1<=len(value["workspace_allowlist"])<=64
        and all(_text(p) and Path(p).is_absolute() for p in value["workspace_allowlist"])
        and type(value["capabilities"]) is list and len(value["capabilities"])<=5
        and all(type(c) is str and c in _CAPABILITIES for c in value["capabilities"])
        and len(set(value["capabilities"]))==len(value["capabilities"])
        and all(_bounds(value[k]) for k in ("task_budget","model_request_bounds","tool_call_bounds"))
        and type(value["task_max_turns"]) is int and 1<=value["task_max_turns"]<=256
        and _executables(value["commands_executables"])
        and type(value["commands_enabled"]) is bool and type(value["live_enabled"]) is bool
        and ("autonomy_mode" not in value or _mode(value["autonomy_mode"])))


def _scope_editable(scope):
    editable = dict(provider=scope["provider"], workspace_allowlist=scope["workspaceAllowlist"],
                    capabilities=scope["capabilities"], commands_enabled=scope["commandsEnabled"],
                    commands_executables=scope["commandsExecutables"], live_enabled=scope["liveEnabled"],
                    **scope["budgets"])
    if "autonomyMode" in scope:
        editable["autonomy_mode"] = scope["autonomyMode"]
    return editable


def _checked_result(value,*,preview=False,saved=False):
    keys=_RESULT_KEYS if preview else (*_RESULT_KEYS,"editable")
    if (not _exact(value,keys,optional=("effectiveAutonomyMode","advisoryState")) or type(value["schemaVersion"]) is not int or value["schemaVersion"]!=1
        or value["status"] not in _STATUSES or not _revision(value["currentRevision"])
        or not _revision(value["desiredRevision"]) or type(value["restartRequired"]) is not bool
        or value["effectiveRevision"] is not None and not _sha(value["effectiveRevision"])
        or "effectiveAutonomyMode" in value and (not _mode(value["effectiveAutonomyMode"]) or value["effectiveRevision"] is None)
        or value["errorCode"] is not None and _safe_code(value["errorCode"])=="SETTINGS_HOST_ERROR"):
        raise SettingsCLIError()
    if not preview and value["editable"] is not None and not _editable(value["editable"]):raise SettingsCLIError()
    if preview or saved:
        scope=value["scopePreview"]
        if (not _sha(value["scopeDigest"]) or not _sha(value["desiredRevision"])
            or not _exact(scope,_SCOPE_KEYS,optional=("autonomyMode","advisoryControls")) or not _exact(scope["budgets"],("task_budget","model_request_bounds","tool_call_bounds","task_max_turns"))):
            raise SettingsCLIError()
        if "advisoryControls" in scope:
            from ..desktop.native_settings import parse_settings_intent, SettingsError
            try:
                parse_settings_intent({"advisory_controls": scope["advisoryControls"]})
            except SettingsError:
                raise SettingsCLIError() from None
        editable = _scope_editable(scope)
        if not _editable(editable) or type(scope["recoverInvalid"]) is not bool:raise SettingsCLIError()
        for key,allowed in (("changedFields",set(_EDITABLE_KEYS) | {"autonomy_mode", "advisory_controls"}),
            ("resetFields",{"provider.context_window_tokens","provider.reasoning_capability","provider.reasoning_effort","provider.credential_env"})):
            if type(scope[key]) is not list or len(scope[key])>16 or any(type(v) is not str or v not in allowed for v in scope[key]):raise SettingsCLIError()
    elif value["scopeDigest"] is not None or value["scopePreview"] is not None:raise SettingsCLIError()
    return deepcopy(value)


def _checked_context(value,root):
    if (not _exact(value,("schemaVersion","configPath","stateRoot","backupRoot"))
        or type(value["schemaVersion"]) is not int or value["schemaVersion"]!=1
        or any(not _text(value[k]) or not Path(value[k]).is_absolute() for k in ("configPath","stateRoot","backupRoot"))
        or Path(value["stateRoot"]).resolve()!=root):raise SettingsCLIError("SETTINGS_CONTEXT_INVALID")
    return deepcopy(value)


def _request(bound,method,payload,request_id=None,*,timeout_s=None):
    identity=request_id if request_id is not None else str(uuid4())
    if type(identity) is not str or not 1<=len(identity)<=128 or not identity.strip():raise SettingsCLIError("SETTINGS_REQUEST_ID_INVALID")
    request=dict(requestId=identity,method=method,payload=payload)
    reply=bound.request(request) if timeout_s is None else bound.request(request, timeout_s=timeout_s)
    if type(reply) is not dict or reply.get("requestId")!=identity or type(reply.get("ok")) is not bool:raise SettingsCLIError()
    if not reply["ok"]:
        error=reply.get("error");code=_safe_code(error.get("code") if type(error) is dict else None)
        raise SettingsCLIError(code)
    return reply.get("result")


def _prompt(label,current,stdin,stdout):
    stdout.write(label+" ["+_visible(current)+"]: ")
    stdout.flush()
    answer=stdin.readline(32769)
    if not answer:raise _Cancelled()
    if len(answer)>32768:raise SettingsCLIError("SETTINGS_INPUT_INVALID")
    return answer.rstrip("\r\n")


def _integer(raw):
    if re.fullmatch(r"[0-9]{1,10}",raw) is None:raise SettingsCLIError("SETTINGS_INPUT_INVALID")
    return int(raw)


def _choice(raw,current,choices):
    if not raw:return current
    if raw not in choices:raise SettingsCLIError("SETTINGS_INPUT_INVALID")
    return choices[raw]


def collect_intent(current,stdin,stdout,*,preset=None,effort=None,prompt_cache=None):
    """Collect only edited data. Host owns all validation, resets and permissions."""
    old=current.get("editable") or {};provider_old=old.get("provider") or {};provider={}
    defaults_for_provider = provider_old if preset is None else preset["provider"]
    values={}
    for key,label,default in (("provider_id","服务ID",""),("name","服务名称",""),("model","模型",""),
        ("protocol","协议", "chat_completions"),("base_url","服务地址",""),("credential_mode","凭据模式(env/windows/none)","")):
        previous=defaults_for_provider.get(key,default)
        answer=_prompt(label,previous,stdin,stdout)
        value=answer if answer else previous;values[key]=value
        if not old or value!=provider_old.get(key):provider[key]=value
    if values["credential_mode"]=="env":
        previous=defaults_for_provider.get("credential_env") or ""
        value=_prompt("环境变量引用名(不输入值)",previous,stdin,stdout) or previous
        if not old or value!=provider_old.get("credential_env"):provider["credential_env"]=value
    paths=old.get("workspace_allowlist",[])
    raw=_prompt("绝对工作区路径(多个用 | 分隔)",paths,stdin,stdout)
    workspace=[part.strip() for part in raw.split("|")] if raw else list(paths)
    if any(not Path(p).is_absolute() for p in workspace):raise SettingsCLIError("SETTINGS_INPUT_INVALID")
    caps=list(old.get("capabilities",["read"]))
    for name in ("read","write"):
        value=_choice(_prompt(name+"能力(yes/no)",name in caps,stdin,stdout),name in caps,{"yes":True,"no":False})
        if not value and name in caps:caps.remove(name)
        elif value and name not in caps:caps.append(name)
    previous=old.get("live_enabled")
    live=_choice(_prompt("模式(test/production；production允许后续外部服务)",None if previous is None else "production" if previous else "test",stdin,stdout),previous,{"test":False,"production":True})
    assignments=dict(workspace_allowlist=workspace,capabilities=caps,live_enabled=live)
    defaults={"task_budget":(10,10,16384,1000000,300),"model_request_bounds":(1,0,4096,65536,60),"tool_call_bounds":(0,1,0,65536,30)}
    model_bounds_edited = False
    for key,default in defaults.items():
        budget = deepcopy((preset or {}).get(key,old.get(key,dict(zip(_BOUND_KEYS,default)))))
        raw=_prompt(key+" (请求,工具,总tokens,输出字节,秒)",budget,stdin,stdout)
        if raw:
            if key=="model_request_bounds":model_bounds_edited=True
            parts=raw.split(",")
            if len(parts)!=5:raise SettingsCLIError("SETTINGS_INPUT_INVALID")
            budget=dict(zip(_BOUND_KEYS,(_integer(p.strip()) for p in parts)))
        assignments[key]=budget
    for key,label,default,parent in (("task_max_turns","最大轮数",10,preset or old),
        ("max_output_tokens","单次completion tokens",512,defaults_for_provider),
        ("request_timeout_seconds","服务超时秒(1–600)",30,defaults_for_provider)):
        previous=parent.get(key,default);raw=_prompt(label,previous,stdin,stdout);value=_integer(raw) if raw else previous
        if key=="task_max_turns":assignments[key]=value
        elif not old or value!=provider_old.get(key):provider[key]=value
    window=_prompt("显式上下文窗口(空白不重声明；unknown清除)",defaults_for_provider.get("context_window_tokens"),stdin,stdout)
    if window:provider["context_window_tokens"]=None if window=="unknown" else _integer(window)
    if preset is not None:
        declared=provider.get("context_window_tokens")
        if type(declared) is not int or declared<256:
            raise SettingsCLIError("SETTINGS_CONTEXT_WINDOW_REQUIRED")
        if not model_bounds_edited:
            assignments["model_request_bounds"]["tokens"]=declared
            assignments["model_request_bounds"]["wall_seconds"]=provider.get(
                "request_timeout_seconds",provider_old.get("request_timeout_seconds",180))+5
        maximum=provider.get("max_output_tokens",provider_old.get("max_output_tokens",512))
        if not maximum<declared<=assignments["task_budget"]["tokens"] or assignments["model_request_bounds"]["tokens"]<declared:
            raise SettingsCLIError("SETTINGS_CONTEXT_WINDOW_REQUIRED")
        timeout=provider.get("request_timeout_seconds",provider_old.get("request_timeout_seconds",30))
        if assignments["model_request_bounds"]["wall_seconds"]<=timeout:
            raise SettingsCLIError("SETTINGS_INVALID")
        if effort is None:
            effort=_prompt("推理力度(default/none/minimal/low/medium/high/xhigh)","default",stdin,stdout) or "default"
    if effort is not None:
        if effort != "default" and effort not in _EFFORTS:
            raise SettingsCLIError("SETTINGS_INPUT_INVALID")
        provider["reasoning_effort"] = None if effort=="default" else effort
    if prompt_cache is not None:
        provider["openai_prompt_cache"] = prompt_cache == "on"
    patch={key:value for key,value in assignments.items() if not old or value!=old.get(key)}
    if provider:patch["provider"]=provider
    return patch


def format_preview(context,preview):
    lines=["请核对完整有限配置范围；保存不创建任务权限，激活须显式重开Host。"]
    lines.extend(key+": "+_visible(value) for key,value in context.items())
    lines.extend(key+": "+_visible(value) for key,value in preview.items())
    result="\n".join(lines)+"\n"
    if len(result)>16000 or len(lines)>128:raise SettingsCLIError("SETTINGS_PREVIEW_TOO_LARGE")
    return result


def _checked_saved(value,preview):
    saved=_checked_result(value,saved=True)
    scope=preview["scopePreview"]
    wanted = _scope_editable(scope)
    if (saved["currentRevision"]!=preview["desiredRevision"] or saved["desiredRevision"]!=preview["desiredRevision"]
        or saved["effectiveRevision"]!=preview["effectiveRevision"] or saved["restartRequired"]!=preview["restartRequired"]
        or saved.get("effectiveAutonomyMode") != preview.get("effectiveAutonomyMode")
        or saved["scopeDigest"]!=preview["scopeDigest"] or saved["scopePreview"]!=scope or saved["editable"]!=wanted):raise SettingsCLIError()
    return saved


def _granted(current):
    editable=current.get("editable") or {}
    items=editable.get("commands_executables")
    if not _executables(items or []):raise SettingsCLIError()
    return [dict(alias=item["alias"],path=item["path"],sha256=item["sha256"]) for item in (items or [])]


def run_executable_settings(args,*,stdin,stdout,stderr):
    """Explicit grant/view/revoke verbs over the same Host validate/confirm/save path.

    The saved list IS the grant (whole-set replacement). Every entry keeps its
    absolute path and reviewed sha256; revoke never rewrites anything else.
    """
    known=None;attempted=False;save_id=args.request_id or str(uuid4())
    def summary(saved,refresh_ok):
        stdout.write("已保存 "+_visible(saved["currentRevision"])+"；保存时effective="+_visible(saved["effectiveRevision"])
            +" restartRequired="+_visible(saved["restartRequired"])+"；"+("状态已刷新" if refresh_ok else "刷新不可用或已中断")+"。激活须显式重开Host。\n")
    try:
        if args.state_root is None or not Path(args.state_root).is_absolute():raise SettingsCLIError("SETTINGS_EXPLICIT_ROOT_REQUIRED")
        root=Path(args.state_root).resolve()
        bound=bind_local_channel(root)
        context=_checked_context(_request(bound,"settings.context",{}),root)
        current=_checked_result(_request(bound,"settings.read",{}))
        if args.settings_action=="executables":
            editable=current.get("editable") or {}
            payload=dict(commandsEnabled=bool(editable.get("commands_enabled")),commandsExecutables=_granted(current))
            text=_visible(payload)+"\n"
            if len(text)>16000:raise SettingsCLIError("SETTINGS_PREVIEW_TOO_LARGE")
            stdout.write(text if args.json else "当前命令执行器授予: "+text)
            return 0
        if current.get("editable") is None:
            raise SettingsCLIError("SETTINGS_INVALID")
        if current["status"]=="INVALID":
            raise SettingsCLIError("SETTINGS_RECOVERY_CONFIRMATION_REQUIRED")
        existing=_granted(current)
        if args.settings_action=="grant":
            alias=args.alias.strip();path=args.path.strip();digest=args.sha256.strip().lower()
            if not alias or not Path(path).is_absolute() or re.fullmatch(r"[a-f0-9]{64}",digest) is None:
                raise SettingsCLIError("SETTINGS_INPUT_INVALID")
            candidate=[item for item in existing if item["alias"]!=alias]+[dict(alias=alias,path=path,sha256=digest)]
        else:
            if bool(args.all)==bool(args.alias):
                raise SettingsCLIError("SETTINGS_INPUT_INVALID")
            if args.all:candidate=[]
            else:
                alias=args.alias.strip()
                candidate=[item for item in existing if item["alias"]!=alias]
                if len(candidate)==len(existing):raise SettingsCLIError("SETTINGS_INPUT_INVALID")
        if candidate==existing:
            stdout.write("没有修改；未保存。\n");return 0
        preview=_checked_result(_request(bound,"settings.validate",dict(intent=dict(commands_executables=candidate))),preview=True)
        if preview["currentRevision"]!=current["currentRevision"]:raise SettingsCLIError("SETTINGS_REVISION_CONFLICT")
        stdout.write(format_preview(context,preview))
        if args.preview:return 0
        if not stdin.isatty():raise SettingsCLIError("SETTINGS_TTY_REQUIRED")
        if _prompt("最终键入 保存 才保存；其他输入取消",None,stdin,stdout)!="保存":raise _Cancelled()
        payload=dict(intent=dict(commands_executables=deepcopy(candidate)),expectedRevision=preview["currentRevision"],
            confirmedScopeDigest=preview["scopeDigest"])
        attempted=True
        known=_checked_saved(_request(bound,"settings.save",payload,save_id),preview)
        refresh=False
        try:
            _checked_result(_request(bound,"settings.read",{}));refresh=True
        except (Exception,KeyboardInterrupt):pass
        summary(known,refresh);return 0
    except _Cancelled:
        stdout.write("已取消；未发送保存请求。\n");return 0
    except KeyboardInterrupt:
        if known is not None:summary(known,False);return 0
        if not attempted:stdout.write("已取消；未发送保存请求。\n");return 130
        stderr.write("SETTINGS_OUTCOME_UNKNOWN requestId="+_visible(save_id)+"\n");return 2
    except Exception as exc:
        if known is not None:summary(known,False);return 0
        code=exc.code if isinstance(exc,SettingsCLIError) else "SETTINGS_HOST_ERROR"
        if attempted and code not in _KNOWN_REFUSALS:code="SETTINGS_OUTCOME_UNKNOWN"
        stderr.write(code+(" requestId="+_visible(save_id) if attempted else "")+"\n")
        return 2


def _openai_preset(value):
    if (not _exact(value,("schemaVersion","protocols","presets")) or type(value["schemaVersion"]) is not int
            or value["schemaVersion"]!=1 or not _exact(value["presets"],("openai",))):
        raise SettingsCLIError()
    options=value["protocols"]
    if (type(options) is not list or len(options)!=3 or any(
            not _exact(row,("id","production","test")) or type(row["id"]) is not str
            or type(row["production"]) is not bool or type(row["test"]) is not bool for row in options)
            or {row["id"] for row in options}!={"chat_completions","openai_responses","anthropic_messages"}):
        raise SettingsCLIError()
    preset=value["presets"]["openai"]
    provider_keys=("provider_id","name","protocol","base_url","credential_mode","credential_env",
                   "max_output_tokens","request_timeout_seconds")
    if (not _exact(preset,("provider","task_max_turns","task_budget","model_request_bounds"))
            or not _exact(preset["provider"],provider_keys) or not _bounds(preset["task_budget"])
            or not _bounds(preset["model_request_bounds"]) or type(preset["task_max_turns"]) is not int
            or not 1<=preset["task_max_turns"]<=256):
        raise SettingsCLIError()
    provider=dict(preset["provider"],model="requires-selection",context_window_tokens=None,
                  max_actions=16,streaming=None,reasoning_capability=None,continuation_contract=None)
    if not _provider(provider) or provider["credential_mode"]!="env":
        raise SettingsCLIError()
    return preset


def _checked_probe(value, *, live, revision=None):
    if (not _exact(value,_PROBE_KEYS) or type(value["schemaVersion"]) is not int or value["schemaVersion"]!=1
            or value["mode"]!=("live" if live else "offline")
            or value["status"] not in ("PASS","REFUSED","FAILED","UNKNOWN")
            or value["code"] not in _PROBE_CODES or (value["status"]=="PASS")!=(value["code"]=="OK")
            or not _revision(value["testedRevision"]) or live and value["testedRevision"]!=revision
            or value["effectiveRevision"] is not None and not _sha(value["effectiveRevision"])
            or type(value["restartRequired"]) is not bool
            or value["credentialState"] not in ("PRESENT","MISSING","NOT_REQUIRED","UNVERIFIED","UNKNOWN")
            or value["protocol"] not in (None,"openai_responses","chat_completions","anthropic_messages")
            or value["model"] is not None and not _text(value["model"],256)
            or type(value["attemptCount"]) is not int or not 0<=value["attemptCount"]<=int(live)
            or type(value["elapsedMs"]) is not int or not 0<=value["elapsedMs"]<=60000
            or value["httpStatus"] is not None and (
                type(value["httpStatus"]) is not int or not 100<=value["httpStatus"]<=599)):
        raise SettingsCLIError()
    origin=value["origin"]
    if origin is not None:
        if not _text(origin,2048):
            raise SettingsCLIError()
        endpoint=urlsplit(origin)
        if (endpoint.scheme not in ("http","https") or not endpoint.hostname
                or any((endpoint.path,endpoint.username,endpoint.password,endpoint.query,endpoint.fragment))):
            raise SettingsCLIError()
    usage=value["usage"]
    if usage is not None and (not _exact(usage,_PROBE_USAGE_KEYS) or any(
            not (n is None and key in _PROBE_USAGE_KEYS[3:]) and (type(n) is not int or not 0<=n<=1<<30)
            for key,n in usage.items()) or usage["totalTokens"]!=usage["inputTokens"]+usage["outputTokens"]):
        raise SettingsCLIError()
    return value


def run_preflight(args,*,stdout,stderr):
    identity=args.request_id or str(uuid4())
    attempted=False
    try:
        if args.state_root is None or not Path(args.state_root).is_absolute():
            raise SettingsCLIError("SETTINGS_EXPLICIT_ROOT_REQUIRED")
        bound=bind_local_channel(Path(args.state_root).resolve())
        revision=None
        if args.live:
            current=_checked_result(_request(bound,"settings.read",{}))
            revision=current["currentRevision"]
            if not _sha(revision):
                raise SettingsCLIError("SETTINGS_INVALID")
        payload={"live":args.live}
        if revision is not None:
            payload["expectedRevision"]=revision
        attempted=args.live
        raw=_request(bound,"settings.preflight",payload,identity,timeout_s=30 if attempted else None)
        result=_checked_probe(raw,live=args.live,revision=revision)
        stdout.write(_visible(result)+"\n")
        return {"PASS":0,"REFUSED":2,"FAILED":2,"UNKNOWN":3}[result["status"]]
    except KeyboardInterrupt:
        if not attempted:
            return 130
    except Exception as exc:
        code=exc.code if isinstance(exc,SettingsCLIError) else "SETTINGS_HOST_ERROR"
        if not attempted or code in {"SETTINGS_REVISION_CONFLICT","SETTINGS_PREFLIGHT_TASK_ACTIVE",
                                     "SCHEMA_INVALID","REQUEST_CONFLICT"}:
            stderr.write(code+"\n")
            return 2
    stderr.write("SETTINGS_OUTCOME_UNKNOWN requestId="+_visible(identity)+"\n")
    return 3


def run_settings(args,*,stdin,stdout,stderr):
    if args.settings_action=="preflight":
        return run_preflight(args,stdout=stdout,stderr=stderr)
    if args.settings_action in {"executables","grant","revoke"}:
        return run_executable_settings(args,stdin=stdin,stdout=stdout,stderr=stderr)
    known=None;attempted=False;save_id=args.request_id or str(uuid4())
    def summary(saved,refresh_ok):
        stdout.write("已保存 "+_visible(saved["currentRevision"])+"；保存时effective="+_visible(saved["effectiveRevision"])
            +" restartRequired="+_visible(saved["restartRequired"])+"；"+("状态已刷新" if refresh_ok else "刷新不可用或已中断")+"。激活须显式重开Host。\n")
    try:
        if args.state_root is None or not Path(args.state_root).is_absolute():raise SettingsCLIError("SETTINGS_EXPLICIT_ROOT_REQUIRED")
        root=Path(args.state_root).resolve()
        if args.settings_action=="configure" and not stdin.isatty():raise SettingsCLIError("SETTINGS_TTY_REQUIRED")
        bound=bind_local_channel(root)
        context=_checked_context(_request(bound,"settings.context",{}),root)
        current=_checked_result(_request(bound,"settings.read",{}))
        if args.settings_action=="show":
            text=_visible(dict(context=context,**current))+"\n"
            if len(text)>16000:raise SettingsCLIError("SETTINGS_PREVIEW_TOO_LARGE")
            stdout.write(text if args.json else "当前有限配置元数据: "+text)
            return 0
        if current["currentRevision"] in {"unreadable","unsupported-size"}:raise SettingsCLIError(_safe_code(current["errorCode"]))
        if current["status"]=="INVALID" and not getattr(args, "repair_invalid", False):raise SettingsCLIError("SETTINGS_RECOVERY_CONFIRMATION_REQUIRED")
        choosing_mode = args.settings_action == "mode"
        if choosing_mode:
            if current["editable"] is None or not _mode(args.autonomy_mode):
                raise SettingsCLIError("SETTINGS_INVALID")
            candidate = ({"autonomy_mode": args.autonomy_mode}
                         if current["editable"].get("autonomy_mode") != args.autonomy_mode else {})
        else:
            preset = (_openai_preset(_request(bound,"settings.providerOptions",{}))
                      if getattr(args,"preset",None)=="openai" else None)
            candidate=collect_intent(current,stdin,stdout,preset=preset,effort=getattr(args,"reasoning_effort",None),
                                     prompt_cache=getattr(args,"openai_prompt_cache",None))
        if current["status"]=="INVALID":candidate["recover_invalid"]=True
        if not candidate:
            stdout.write("没有修改；未保存。\n");return 0
        preview=_checked_result(_request(bound,"settings.validate",dict(intent=candidate)),preview=True)
        if preview["currentRevision"]!=current["currentRevision"]:raise SettingsCLIError("SETTINGS_REVISION_CONFLICT")
        if choosing_mode and (_scope_editable(preview["scopePreview"]) != current["editable"] | candidate
                              or preview["scopePreview"]["changedFields"] != ["autonomy_mode"]
                              or preview["scopePreview"]["resetFields"] or preview["scopePreview"]["recoverInvalid"]):
            raise SettingsCLIError()
        stdout.write(format_preview(context,preview))
        if args.preview:return 0
        if choosing_mode and not stdin.isatty():raise SettingsCLIError("SETTINGS_TTY_REQUIRED")
        if _prompt("最终键入 保存 才保存；其他输入取消",None,stdin,stdout)!="保存":raise _Cancelled()
        payload=dict(intent=deepcopy(candidate),expectedRevision=preview["currentRevision"],confirmedScopeDigest=preview["scopeDigest"])
        attempted=True
        known=_checked_saved(_request(bound,"settings.save",payload,save_id),preview)
        # A later read cannot erase this already verified assignment receipt.
        refresh=False
        try:
            _checked_result(_request(bound,"settings.read",{}));refresh=True
        except (Exception,KeyboardInterrupt):pass
        summary(known,refresh);return 0
    except _Cancelled:
        stdout.write("已取消；未发送保存请求。\n");return 0
    except KeyboardInterrupt:
        if known is not None:summary(known,False);return 0
        if not attempted:stdout.write("已取消；未发送保存请求。\n");return 130
        stderr.write("SETTINGS_OUTCOME_UNKNOWN requestId="+_visible(save_id)+"\n");return 2
    except Exception as exc:
        if known is not None:summary(known,False);return 0
        code=exc.code if isinstance(exc,SettingsCLIError) else "SETTINGS_HOST_ERROR"
        if attempted and code not in _KNOWN_REFUSALS:code="SETTINGS_OUTCOME_UNKNOWN"
        stderr.write(code+(" requestId="+_visible(save_id) if attempted else "")+"\n")
        return 2
