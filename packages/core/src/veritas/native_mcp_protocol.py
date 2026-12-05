"""MCP 2025-03-26 byte grammar. No IO, authority, provider or transport client."""
from dataclasses import dataclass
import hashlib
import json
import math
import re


MCP_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_SCHEMA_TYPES = frozenset(("object", "array", "string", "integer", "number", "boolean", "null"))
_SCHEMA_LENGTHS = frozenset(("minLength", "maxLength", "minItems", "maxItems"))


def validate_reviewed_schema(schema, *, depth=0):
    """Check every branch, including optional properties absent from the input."""
    if depth > 12 or type(schema) is not dict:
        raise ValueError("MCP_SCHEMA_LIMIT")
    for key, value in schema.items():
        if key in ("description", "title", "default"):
            continue
        if key == "type" and type(value) is str and value in _SCHEMA_TYPES:
            continue
        if key == "properties" and type(value) is dict:
            for child in value.values():
                validate_reviewed_schema(child, depth=depth + 1)
        elif key == "items":
            validate_reviewed_schema(value, depth=depth + 1)
        elif key == "required" and type(value) is list and all(type(name) is str for name in value):
            if len(value) != len(set(value)) or set(value) - set(schema.get("properties", {})):
                raise ValueError("MCP_SCHEMA_UNSUPPORTED")
        elif key == "additionalProperties" and type(value) is bool:
            continue
        elif key in _SCHEMA_LENGTHS and type(value) is int and value >= 0:
            continue
        elif key in ("minimum", "maximum") and type(value) in (int, float) and math.isfinite(value):
            continue
        elif key == "const" and type(value) in (bool, int, float, str, type(None)):
            continue
        elif key == "enum" and type(value) is list and value and all(
            type(member) in (bool, int, float, str, type(None)) for member in value
        ):
            continue
        else:
            raise ValueError("MCP_SCHEMA_UNSUPPORTED")


def reviewed_tool_list(result, *, schema_digest, max_tools=1024):
    """Return the exact one-page name/schema map from a parsed server response."""
    if type(result) is not dict:
        raise ValueError("MCP_TOOL_LIST_DRIFT")
    if "nextCursor" in result:
        raise ValueError("MCP_TOOL_LIST_PAGINATION_REFUSED")
    items = result.get("tools")
    if type(items) is not list or len(items) > max_tools:
        raise ValueError("MCP_TOOL_LIST_DRIFT")
    tools = {}
    for item in items:
        name = item.get("name") if type(item) is dict else None
        if type(name) is not str or not MCP_TOOL_NAME.fullmatch(name) or name in tools:
            raise ValueError("MCP_TOOL_LIST_DRIFT")
        schema = item.get("inputSchema")
        validate_reviewed_schema(schema)
        if schema.get("type") != "object":
            raise ValueError("MCP_SCHEMA_UNSUPPORTED")
        tools[name] = schema_digest(schema)
    return tools


@dataclass(frozen=True)
class RpcMessage:
    kind: str
    value: dict | list


@dataclass(frozen=True)
class SseFrame:
    start: int
    end: int
    sha256: str
    event_id: str | None
    message: RpcMessage | None


@dataclass(frozen=True)
class SseResult:
    frames: tuple[SseFrame,...]
    tail_start: int


def _object(pairs):
    obj={}
    for key,value in pairs:
        if key in obj:raise ValueError('MCP_DUPLICATE_JSON_MEMBER')
        obj[key]=value
    return obj


def parse_json(body:bytes, *, max_bytes=1048576, allow_unbound_error=False) -> RpcMessage:
    if type(body) is not bytes or not 0<len(body)<=max_bytes:raise ValueError('MCP_JSON_BYTE_LIMIT')
    def number(raw):
        value=float(raw)
        if not math.isfinite(value):raise ValueError('MCP_NONFINITE_JSON')
        return value
    try:value=json.loads(body.decode('utf-8'),object_pairs_hook=_object,parse_float=number,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('MCP_NONFINITE_JSON')))
    except (UnicodeError,json.JSONDecodeError) as exc:raise ValueError('MCP_INVALID_JSON') from exc
    if isinstance(value,list):
        if not 1<=len(value)<=128 or any(type(item) is not dict for item in value):raise ValueError('MCP_BATCH_LIMIT')
        messages=[_message(item,allow_unbound_error) for item in value]
        ids=[(type(m.value['id']).__name__,m.value['id']) for m in messages if 'id' in m.value]
        if len(ids)!=len(set(ids)):raise ValueError('MCP_BATCH_DUPLICATE_ID')
        return RpcMessage('batch',value)
    return _message(value,allow_unbound_error)


def _message(value,allow_unbound_error=False):
    if type(value) is not dict or value.get('jsonrpc')!='2.0':raise ValueError('MCP_JSONRPC_VERSION')
    if 'id' in value and (type(value['id']) not in (str,int) or isinstance(value['id'],bool)):raise ValueError('MCP_INVALID_RPC_ID')
    if 'method' in value:
        if type(value['method']) is not str or not value['method'] or 'result' in value or 'error' in value:raise ValueError('MCP_INVALID_REQUEST')
        if 'params' in value and type(value['params']) is not dict:raise ValueError('MCP_INVALID_PARAMS')
        kind='request' if 'id' in value else 'notification'
    else:
        if ('id' not in value and not (allow_unbound_error and 'error' in value)) or ('result' in value)==('error' in value):raise ValueError('MCP_INVALID_RESPONSE')
        if 'error' in value:
            error=value['error']
            if type(error) is not dict or type(error.get('code')) is not int or type(error.get('message')) is not str:raise ValueError('MCP_INVALID_ERROR')
        kind='response'
    return RpcMessage(kind,value)


def messages(message):
    return tuple(_message(value) for value in message.value) if message.kind=='batch' else (message,)


_MISSING=object()


def make_message(kind, *, method=None, params=None, rpc_id=None, result=_MISSING, error=_MISSING):
    value={'jsonrpc':'2.0'}
    if kind in ('request','notification'):
        value['method']=method
        if params is not None:value['params']=params
        if kind=='request':value['id']=rpc_id
    elif kind=='response':
        if (result is _MISSING)==(error is _MISSING):raise ValueError('MCP_RESPONSE_XOR')
        value['id']=rpc_id;value['result' if error is _MISSING else 'error']=result if error is _MISSING else error
    else:raise ValueError('MCP_INVALID_KIND')
    body=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
    parse_json(body)
    return body


def parse_stdio(body:bytes, *, max_frame_bytes=1048576) -> SseResult:
    frames=[];start=0
    for end in (m.end() for m in re.finditer(b'\n',body)):
        raw=body[start:end]
        if len(raw)>max_frame_bytes:raise ValueError('MCP_STDIO_FRAME_LIMIT')
        message=parse_json(raw.rstrip(b'\r\n'),max_bytes=max_frame_bytes)
        frames.append(SseFrame(start,end,hashlib.sha256(raw).hexdigest(),None,message));start=end
    if len(body)-start>max_frame_bytes:raise ValueError('MCP_STDIO_FRAME_LIMIT')
    return SseResult(tuple(frames),start)


def parse_sse(body:bytes, *, max_frame_bytes=1048576) -> SseResult:
    """Complete frame proof includes original delimiters, never SHA of whole stream.

    A partial tail remains unavailable for replay. Completed frames preceding it
    are retained. Unknown SSE fields and JSON members are permitted by grammar.
    """
    if type(body) is not bytes:raise ValueError('MCP_RAW_BYTES_REQUIRED')
    frames=[];start=0;data=[];event='message';event_id=None
    for match in re.finditer(rb'([^\r\n]*)(\r\n|\r|\n)',body):
        if match.start()!=start and not data and not frames and match.start()!=0:raise ValueError('MCP_SSE_RANGE')
        line=match.group(1);end=match.end()
        frame_start=frames[-1].end if frames else 0
        if end-frame_start>max_frame_bytes:raise ValueError('MCP_SSE_FRAME_LIMIT')
        if not line:
            message=None
            if data and event=='message':message=parse_json(b'\n'.join(data),max_bytes=max_frame_bytes)
            frames.append(SseFrame(frame_start,end,hashlib.sha256(body[frame_start:end]).hexdigest(),event_id,message))
            data=[];event='message';event_id=None
        elif not line.startswith(b':'):
            key,sep,value=line.partition(b':')
            if value.startswith(b' '):value=value[1:]
            if key==b'data':data.append(value)
            elif key==b'event':event=value.decode('utf-8')
            elif key==b'id' and b'\0' not in value:event_id=value.decode('utf-8')
        start=end
    tail=frames[-1].end if frames else 0
    if len(body)-tail>max_frame_bytes:raise ValueError('MCP_SSE_FRAME_LIMIT')
    return SseResult(tuple(frames),tail)
