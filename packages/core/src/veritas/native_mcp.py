"""Core-owned MCP authorization, byte accounting and named completion.

This service performs no transport IO. Host-only construction dependencies and
the original durable ledger authorize each one-shot transport dispatch.
"""
from __future__ import annotations

from typing import Annotated, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator, field_validator

Opaque = Annotated[str, Field(min_length=1, max_length=256)]
Hex64 = Annotated[str, Field(pattern=r'^[0-9a-f]{64}$')]
InstanceId = Annotated[str, Field(pattern=r'^[0-9a-f]{32}$')]


class McpModel(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class McpLimits(McpModel):
    max_lifetime_s: int = Field(default=300, ge=1, le=3600)
    max_raw_bytes: int = Field(default=1048576, ge=1, le=8388608)
    max_input_bytes: int = Field(default=65536, ge=1, le=65536)
    max_frame_bytes: int = Field(default=1048576, ge=1, le=1048576)
    max_exchange_s: int = Field(default=60, ge=1, le=300)
    max_exchanges: int = Field(default=64, ge=1, le=128)
    max_live_sessions: int = Field(default=1, ge=1, le=3)
    max_total_sessions: int = Field(default=32, ge=1, le=128)
    max_chunks: int = Field(default=256, ge=1, le=1024)
    max_spool_bytes: int = Field(default=8388608, ge=1, le=16777216)


class McpPackageFile(McpModel):
    resource_id: Opaque
    kind: Literal['mcp_stdio_server','hook_script','skill_markdown']
    path: Opaque
    sha256: Hex64
    hook_points: list[str] = Field(default_factory=list, max_length=16)


class McpReviewedTool(McpModel):
    name: Opaque
    action: Opaque
    descriptor: dict[str, Any]
    effect_class: Literal['PURE_READ', 'RECONCILABLE_WRITE','IDEMPOTENT_COMMAND', 'NON_IDEMPOTENT_COMMAND']
    operation_scope: Literal['echo_no_workspace', 'unproven_workspace']
    input_schema: dict[str, Any]


class HostMcpContract(McpModel):
    version: Literal[1] = 1
    program: Literal['mcp-native-v1'] = 'mcp-native-v1'
    protocol_version: Literal['2025-03-26'] = '2025-03-26'
    extension_id: Opaque
    resource_id: Opaque
    startup_action: Opaque
    startup_descriptor: dict[str, Any]
    package_root: Opaque
    manifest_path: Opaque
    package_digest: Annotated[str, Field(pattern=r'^sha256:[0-9a-f]{64}$')]
    package_files: list[McpPackageFile] = Field(min_length=1, max_length=128)
    transport: Literal['stdio', 'streamable_http']
    executable: str | None = None
    executable_sha256: Hex64 | None = None
    argv: list[str] = Field(default_factory=list, max_length=256)
    cwd: str | None = None
    environment_recipe_ref: str | None = None
    environment_digest: Hex64 | None = None
    endpoint: str | None = None
    endpoint_policy: Literal['numeric_loopback_fixture', 'reviewed_https'] | None = None
    request_origin: Annotated[str, Field(max_length=2048)] | None = None
    reviewed_tools: list[McpReviewedTool] = Field(default_factory=list, max_length=128)
    client_roots: list[str] = Field(default_factory=list, max_length=64)
    enable_roots: bool = False
    enable_optional_resume: Literal[False] = False
    limits: McpLimits = Field(default_factory=McpLimits)

    @field_validator('version',mode='before')
    @classmethod
    def integer_version(cls,value):
        if type(value) is not int or value!=1:raise ValueError('MCP_INTEGER_VERSION_REQUIRED')
        return value

    @model_validator(mode='after')
    def transport_contract(self):
        _validate_request_origin(self.transport,self.endpoint_policy,self.request_origin)
        if self.transport == 'stdio':
            if not self.executable or not self.executable_sha256 or not self.cwd or not self.argv or self.argv[0] != self.executable or self.endpoint is not None:
                raise ValueError('MCP_STDIO_CONTRACT_REQUIRED')
        elif not self.endpoint or not self.endpoint_policy or self.executable is not None or self.argv or self.cwd is not None:
            raise ValueError('MCP_HTTP_CONTRACT_REQUIRED')
        if not self.enable_roots and self.client_roots:raise ValueError('MCP_ROOTS_NOT_NEGOTIATED')
        if bool(self.environment_recipe_ref)!=bool(self.environment_digest):raise ValueError('MCP_ENVIRONMENT_RECIPE_DIGEST_REQUIRED')
        if len({t.action for t in self.reviewed_tools})!=len(self.reviewed_tools):raise ValueError('MCP_DUPLICATE_TOOL')
        return self


class McpAction(McpModel):
    invocation_id: Opaque
    reservation_id: Opaque
    action: Opaque
    args_digest: Annotated[str, Field(pattern=r'^[0-9a-f]{32}$')]
    binding_digest: Opaque
    effect_class: Literal['PURE_READ','RECONCILABLE_WRITE','IDEMPOTENT_COMMAND','NON_IDEMPOTENT_COMMAND']
    actual_args: dict[str, Any]


class McpRequest(McpModel):
    idempotency_key: Opaque


class McpPlanRequest(McpRequest):
    action: McpAction
    attempt_id: InstanceId


class McpClaimDispatchRequest(McpRequest):
    plan_id: Opaque
    attempt_id: InstanceId


class McpProcessRef(McpModel):
    owned_pid: int = Field(ge=1)
    ownership_mechanism: Literal['windows_job', 'process_group']
    execution_argv: list[str] = Field(min_length=1, max_length=256)
    execution_cwd: Opaque


class McpStartedRequest(McpRequest):
    claim_id: Opaque
    process_ref: McpProcessRef | None = None


class McpAliveRequest(McpRequest):
    session_id: Opaque
    attempt_id: InstanceId
    observed_stdout_bytes: int = Field(ge=0)
    observed_stderr_bytes: int = Field(ge=0)


class McpRpcError(McpModel):
    code: int
    message: Opaque
    data: Any = None


class McpExchangePlanRequest(McpRequest):
    session_id: Opaque
    action: McpAction
    operation: Literal['stdio_rpc','post_rpc','get_events','delete_session']
    message_kind: Literal['request','notification','response','none']
    method: str | None = None
    params: dict[str, Any] | None = None
    server_request_ref: str | None = None
    result: Any = None
    error: McpRpcError | None = None
    cancel_exchange_ref: str | None = None

    @model_validator(mode='after')
    def message_shape(self):
        present=self.model_fields_set
        if self.operation in ('get_events','delete_session'):
            if self.message_kind!='none' or present & {'method','params','server_request_ref','result','error','cancel_exchange_ref'}:raise ValueError('MCP_EMPTY_HTTP_OPERATION_REQUIRED')
        elif self.message_kind=='response':
            if not self.server_request_ref or ('result' in present)==('error' in present) or self.method is not None or self.params is not None:raise ValueError('MCP_SERVER_RESPONSE_BINDING_REQUIRED')
        elif self.message_kind in ('request','notification'):
            if not self.method or present & {'server_request_ref','result','error'}:raise ValueError('MCP_RPC_METHOD_REQUIRED')
            if self.method=='notifications/cancelled' and not self.cancel_exchange_ref:raise ValueError('MCP_CANCEL_EXACT_PLAN_REQUIRED')
        else:raise ValueError('MCP_MESSAGE_KIND_REQUIRED')
        return self


class McpClaimExchangeRequest(McpRequest):
    exchange_id: Opaque


class McpImportRawRequest(McpRequest):
    session_id: Opaque
    source_claim_id: Opaque
    stream: Literal['stdout','stderr','stdin','http_request','http_headers','http_body']
    artifact_id: Opaque
    start_offset: int = Field(ge=0)
    observed_size: int = Field(ge=0)
    observed_sha256: Hex64
    capture_complete: bool


class McpExchangeResultRequest(McpRequest):
    exchange_id: Opaque
    request_artifact_id: str | None = None
    header_artifact_id: str | None = None
    body_artifact_ids: list[str] = Field(default_factory=list, max_length=1024)
    status: int | None = Field(default=None, ge=100, le=599)
    actual_endpoint: str | None = None
    transfer_eof: bool


class McpTerminalRequest(McpRequest):
    session_id: Opaque
    attempt_id: InstanceId
    process_ref: McpProcessRef | None = None
    stdout_eof: bool = False
    stderr_eof: bool = False
    exit_code: int | None = None
    stop_reason: Literal['normal_exit','cancelled','timeout','capture_lost','connection_closed']
    reclaimed: bool


class McpRecoverCompletionRequest(McpRequest):
    invocation_id: Opaque
    completion_nonce: InstanceId


class McpControlRequest(McpRequest):
    extension_id: Opaque
    resource_id: Opaque
    expected_enabled_generation: int = Field(ge=1)
    enabled: Literal[True]

    @field_validator('enabled',mode='before')
    @classmethod
    def strict_enable(cls,value):
        if type(value) is not bool or value is not True:raise ValueError('MCP_EXPLICIT_ENABLE_REQUIRED')
        return value


class McpRevokeRequest(McpRequest):
    extension_id: Opaque
    resource_id: Opaque
    expected_enabled_generation: int = Field(ge=1)


class McpResponse(McpModel):
    state: Opaque
    run_id: Opaque
    plan_id: str | None = None
    session_id: str | None = None
    claim_id: str | None = None
    exchange_id: str | None = None
    invocation_id: str | None = None
    reservation_id: str | None = None
    attempt_id: str | None = None
    completion_nonce: str | None = None
    sendable: bool = False
    receipt_only: bool = False
    reservation_held: bool = True
    effect_closed: bool = False
    remote_goal_state: Literal['UNPROVEN'] = 'UNPROVEN'
    output_bytes_floor: int = Field(default=0, ge=0)
    wall_seconds_floor: int = Field(default=0, ge=0)
    overrun: bool = False
    halted: bool = False
    enabled_generation: int | None = None
    transport: str | None = None
    execution_argv: list[str] | None = None
    execution_cwd: str | None = None
    environment_recipe_ref: str | None = None
    environment_digest: str | None = None
    endpoint: str | None = None
    request_hex: str | None = None
    request_sha256: str | None = None
    headers: dict[str,str] | None = None
    deadline: str | None = None
    credit: dict[str,Any] | None = None
    artifact_id: str | None = None
    retained_bytes: int | None = None
    replay_available: bool | None = None
    verification_source: Literal['HOST_ATTESTED'] = 'HOST_ATTESTED'
    protocol_state: str | None = None
    rpc_response: dict[str,Any] | None = None
    server_requests: list[dict[str,Any]] | None = None
    frames: list[dict[str,Any]] | None = None


MCP_REQUEST_MODELS = {
    'host_mcp_plan':McpPlanRequest,'host_mcp_claim_dispatch':McpClaimDispatchRequest,
    'host_mcp_started':McpStartedRequest,'host_mcp_alive':McpAliveRequest,
    'host_mcp_exchange_plan':McpExchangePlanRequest,'host_mcp_claim_exchange':McpClaimExchangeRequest,
    'host_mcp_import_raw':McpImportRawRequest,'host_mcp_exchange_result':McpExchangeResultRequest,
    'host_mcp_terminal':McpTerminalRequest,'host_mcp_recover_completion':McpRecoverCompletionRequest,
    'host_mcp_control':McpControlRequest,'host_mcp_revoke':McpRevokeRequest,
}
# Each operation exports one strict result vocabulary. Optional values do not
# authorize anything: service derives the response from persisted original facts.
MCP_RESPONSE_MODELS = {op:McpResponse for op in MCP_REQUEST_MODELS}

from datetime import timedelta, datetime
import hashlib
import ipaddress
import json
import math
import sqlite3
from pathlib import Path
import threading
from urllib.parse import urlsplit
import uuid

from .durable_authority import AuthorityRefused, _json, _expiry
from .exact_approval import validate_actual_args
from .settlement_seam import SettledEffect, EffectSettlement, expected_binding_digest, SettlementRefused
from .store import StateStore
from .settlement import SettlementState
from .contracts import Observation, ObservationStatus, SideEffectOutcome
from .permission_profile import evaluate
from .completion_finality import ensure, record
from .owner_migration import OwnerMigrationService
from .tools import ToolRuntime
from .settlement import classify_effect, EffectClass
from dataclasses import asdict
from .native_mcp_protocol import (
    MCP_TOOL_NAME, parse_json, parse_sse, parse_stdio, make_message, messages,
    reviewed_tool_list, validate_reviewed_schema,
)


def _digest(value):return hashlib.sha256(_json(value).encode()).hexdigest()
def _opaque(prefix):return prefix+'-'+uuid.uuid4().hex
def _content(action):return {k:v for k,v in action.items() if k!='reservation_id'}


def _formal_review(contract):
    review = contract['startup_descriptor'].get('mcp_review')
    if type(review) is not dict or set(review) != {'server_name', 'server_version', 'tools', 'ttl_seconds'}:
        raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
    identity = (review['server_name'], review['server_version'])
    tools = review['tools']
    ttl = review['ttl_seconds']
    if (any(type(item) is not str or not 1 <= len(item) <= 128 for item in identity)
            or type(ttl) is not int or not 1 <= ttl <= 300
            or type(tools) is not dict or len(tools) > 1024
            or contract['enable_roots'] or contract['enable_optional_resume']):
        raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
    if contract['transport']=='streamable_http':
        url=urlsplit(contract['endpoint'])
        if url.query or (contract['endpoint_policy']=='numeric_loopback_fixture' and url.hostname!='127.0.0.1'):
            raise AuthorityRefused('MCP_ENDPOINT_REFUSED')
    elif (not Path(contract['cwd']).is_absolute()
          or not Path(contract['cwd']).resolve().is_relative_to(Path(contract['package_root']).resolve())):
        raise AuthorityRefused('MCP_CWD_REQUIRED')
    for name, digest in tools.items():
        if (not MCP_TOOL_NAME.fullmatch(name) or type(digest) is not str or len(digest) != 64
                or any(char not in '0123456789abcdef' for char in digest)):
            raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
    seen = set()
    for tool in contract['reviewed_tools']:
        name, schema = tool['name'], tool['input_schema']
        try:
            validate_reviewed_schema(schema)
        except (ValueError, OverflowError, TypeError):
            raise AuthorityRefused('MCP_SCHEMA_UNSUPPORTED') from None
        if name in seen or schema.get('type') != 'object' or tools.get(name) != _digest(schema):
            raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')
        seen.add(name)
    return review


def _validate_request_origin(transport,endpoint_policy,value):
    """Validate the Host-reviewed client origin; this never grants network IO."""
    if transport=='stdio':
        if value is not None or endpoint_policy is not None:raise ValueError('MCP_STDIO_ORIGIN_REFUSED')
        return
    if endpoint_policy=='numeric_loopback_fixture':
        if value is not None:raise ValueError('MCP_FIXTURE_ORIGIN_OVERRIDE_REFUSED')
        return
    if value is None:return
    if endpoint_policy!='reviewed_https' or type(value) is not str or not value or len(value)>2048 or any(ord(c)<33 or ord(c)>126 for c in value):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
    try:
        url=urlsplit(value);host=url.hostname;port=url.port
        if url.scheme!='https' or not host or '%' in host or url.username is not None or url.password is not None or url.path or url.query or url.fragment or (port is not None and not 1<=port<=65535):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
        try:
            address=ipaddress.ip_address(host)
            canonical_host='['+address.compressed+']' if address.version==6 else str(address)
        except ValueError:
            labels=host.split('.')
            if len(host)>253 or all(c in '0123456789.' for c in host) or any(not label or len(label)>63 or label[0]=='-' or label[-1]=='-' or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in label) for label in labels):raise ValueError('MCP_REQUEST_ORIGIN_REFUSED')
            canonical_host=host
        canonical='https://'+canonical_host+(':'+str(port) if port is not None and port!=443 else '')
        if value!=canonical:raise ValueError('MCP_REQUEST_ORIGIN_NOT_CANONICAL')
    except ValueError as exc:
        raise ValueError('MCP_REQUEST_ORIGIN_REFUSED') from exc


def _http_header_recipe(contract,operation,protocol):
    """Core-only immutable recipe stored in the original exchange payload."""
    _validate_request_origin(contract['transport'],contract['endpoint_policy'],contract.get('request_origin'))
    if contract['transport']=='stdio':return {}
    headers={'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-03-26'}
    if operation=='post_rpc':headers['Content-Type']='application/json'
    if protocol.get('session_id'):headers['Mcp-Session-Id']=protocol['session_id']
    if contract['endpoint_policy']=='numeric_loopback_fixture':headers['Origin']='http://127.0.0.1'
    elif contract.get('request_origin') is not None:headers['Origin']=contract['request_origin']
    return headers


_DDL = (
 ('native_mcp_schema','CREATE TABLE native_mcp_schema(name TEXT PRIMARY KEY,version INTEGER NOT NULL,digest TEXT NOT NULL)'),
 ('native_mcp_contract_control','CREATE TABLE native_mcp_contract_control(resource_key TEXT PRIMARY KEY,contract_digest TEXT NOT NULL,enabled INTEGER NOT NULL,generation INTEGER NOT NULL,total_started INTEGER NOT NULL)'),
 ('native_mcp_bindings','CREATE TABLE native_mcp_bindings(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,reservation_id TEXT UNIQUE NOT NULL,resource_key TEXT NOT NULL,kind TEXT NOT NULL,plan_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,action TEXT NOT NULL,admission TEXT NOT NULL)'),
 ('native_mcp_slots','CREATE TABLE native_mcp_slots(plan_id TEXT PRIMARY KEY,invocation_id TEXT UNIQUE NOT NULL,attempt_id TEXT UNIQUE NOT NULL,nonce TEXT UNIQUE NOT NULL,state TEXT NOT NULL,attempt_count INTEGER NOT NULL)'),
 ('native_mcp_sessions','CREATE TABLE native_mcp_sessions(session_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,plan_id TEXT UNIQUE NOT NULL,claim_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL,observed_stdout INTEGER NOT NULL,observed_stderr INTEGER NOT NULL,protocol TEXT NOT NULL)'),
 ('native_mcp_claims','CREATE TABLE native_mcp_claims(claim_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,object_id TEXT UNIQUE NOT NULL,idem TEXT NOT NULL,payload TEXT NOT NULL,result TEXT NOT NULL)'),
 ('native_mcp_exchanges','CREATE TABLE native_mcp_exchanges(exchange_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,session_id TEXT NOT NULL,invocation_id TEXT NOT NULL,payload TEXT NOT NULL,state TEXT NOT NULL,result TEXT)'),
 ('native_mcp_raw_chunks','CREATE TABLE native_mcp_raw_chunks(artifact_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,session_id TEXT NOT NULL,source_claim_id TEXT NOT NULL,stream TEXT NOT NULL,start_offset INTEGER NOT NULL,payload TEXT NOT NULL)'),
 ('native_mcp_raw_sources','CREATE TABLE native_mcp_raw_sources(source_claim_id TEXT NOT NULL,stream TEXT NOT NULL,run_id TEXT NOT NULL,session_id TEXT NOT NULL,reservation_id TEXT NOT NULL,observed INTEGER NOT NULL,retained INTEGER NOT NULL,lost INTEGER NOT NULL,PRIMARY KEY(source_claim_id,stream))'),
 ('native_mcp_tail_summaries','CREATE TABLE native_mcp_tail_summaries(source_claim_id TEXT NOT NULL,stream TEXT NOT NULL,run_id TEXT NOT NULL,session_id TEXT NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(source_claim_id,stream))'),
 ('native_mcp_server_requests','CREATE TABLE native_mcp_server_requests(request_ref TEXT PRIMARY KEY,run_id TEXT NOT NULL,session_id TEXT NOT NULL,source_exchange TEXT NOT NULL,payload TEXT NOT NULL,response_exchange TEXT UNIQUE)'),
 ('native_mcp_frames','CREATE TABLE native_mcp_frames(source_claim_id TEXT NOT NULL,stream TEXT NOT NULL,absolute_start INTEGER NOT NULL,absolute_end INTEGER NOT NULL,sha256 TEXT NOT NULL,session_id TEXT NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(source_claim_id,stream,absolute_start,absolute_end))'),
 ('native_mcp_no_dispatch_proofs','CREATE TABLE native_mcp_no_dispatch_proofs(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,object_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL)'),
 ('native_mcp_completion_intents','CREATE TABLE native_mcp_completion_intents(invocation_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,reservation_id TEXT NOT NULL,payload TEXT NOT NULL,nonce TEXT UNIQUE NOT NULL,phase TEXT NOT NULL,receipt TEXT,proof TEXT)'),
 ('native_mcp_receipts','CREATE TABLE native_mcp_receipts(run_id TEXT NOT NULL,operation TEXT NOT NULL,idem TEXT NOT NULL,payload TEXT NOT NULL,result TEXT NOT NULL,PRIMARY KEY(run_id,operation,idem))'),
)

_TRIGGERS = (
 ('native_mcp_before_start',"""CREATE TRIGGER native_mcp_before_start BEFORE UPDATE OF started ON reservations
 WHEN OLD.started=0 AND NEW.started=1 AND EXISTS(SELECT 1 FROM native_mcp_bindings WHERE reservation_id=NEW.reservation_id AND kind='startup')
 BEGIN
 SELECT CASE WHEN NOT EXISTS(
 SELECT 1 FROM native_mcp_bindings b JOIN native_mcp_slots s ON s.plan_id=b.plan_id
 JOIN native_mcp_contract_control c ON c.resource_key=b.resource_key
 JOIN runs r ON r.run_id=b.run_id JOIN tasks t ON t.task_id=r.task_id JOIN owners o ON o.task_id=t.task_id
 JOIN effect_bindings e ON e.invocation_id=b.invocation_id JOIN exact_approvals a ON a.invocation_id=b.invocation_id
 WHERE b.reservation_id=NEW.reservation_id AND b.run_id=NEW.run_id AND e.run_id=b.run_id AND e.reservation_id=b.reservation_id
 AND e.content=json_remove(b.action,'$.reservation_id') AND e.settled=0 AND a.run_id=b.run_id AND a.action=b.action AND a.status='ALLOWED'
 AND s.state='PLANNED' AND c.enabled=1 AND c.generation=json_extract(b.payload,'$.enabled_generation')
 AND c.contract_digest=json_extract(b.payload,'$.contract_digest') AND t.halted=0 AND t.migration='NATIVE_ACCEPTING'
 AND c.total_started<json_extract(b.payload,'$.max_total_sessions')
 AND (SELECT COUNT(*) FROM native_mcp_slots ls JOIN native_mcp_bindings lb ON lb.plan_id=ls.plan_id
 WHERE lb.resource_key=b.resource_key AND ls.state NOT IN ('KNOWN_RECLAIMED','RELEASED'))<=json_extract(b.payload,'$.max_live_sessions')
 AND r.holder=json_extract(b.payload,'$.holder') AND r.epoch=json_extract(b.payload,'$.owner_epoch')
 AND o.holder=r.holder AND o.epoch=r.epoch AND NEW.owner_epoch=r.epoch
 AND t.revision=json_extract(b.payload,'$.authority_revision') AND t.generation=json_extract(b.payload,'$.engine_generation')
 AND NEW.child_id IS json_extract(b.payload,'$.child_id') AND NEW.parent_id IS json_extract(b.payload,'$.parent_id')
 AND NOT EXISTS(SELECT 1 FROM json_each(json_extract(b.payload,'$.required_caps')) q WHERE NOT EXISTS(SELECT 1 FROM json_each(t.capabilities) z WHERE z.value=q.value))
 AND (NEW.child_id IS NULL OR EXISTS(SELECT 1 FROM children ch WHERE ch.child_id=NEW.child_id AND ch.closed=0 AND ch.parent_id=NEW.parent_id
 AND NOT EXISTS(SELECT 1 FROM json_each(json_extract(b.payload,'$.required_caps')) q WHERE NOT EXISTS(SELECT 1 FROM json_each(ch.capabilities) z WHERE z.value=q.value))))
 AND NEW.settlement IS NULL
 ) THEN RAISE(ABORT,'MCP_START_BINDING_REFUSED') END;
 END"""),
 ('native_mcp_wait_exact',"""CREATE TRIGGER native_mcp_wait_exact AFTER UPDATE OF started ON reservations
 WHEN OLD.started=0 AND NEW.started=1
 BEGIN UPDATE native_mcp_slots SET state='WAIT_EXACT' WHERE invocation_id IN
 (SELECT invocation_id FROM native_mcp_bindings WHERE reservation_id=NEW.reservation_id AND kind='startup') AND state='PLANNED'; END"""),
 ('native_mcp_consumed',"""CREATE TRIGGER native_mcp_consumed AFTER UPDATE OF status ON exact_approvals
 WHEN OLD.status='ALLOWED' AND NEW.status='CONSUMED'
 BEGIN
 UPDATE native_mcp_slots SET state='GRANTED',attempt_count=attempt_count+1 WHERE state='WAIT_EXACT'
 AND invocation_id=NEW.invocation_id AND EXISTS(SELECT 1 FROM native_mcp_bindings b JOIN reservations r ON r.reservation_id=b.reservation_id
 WHERE b.invocation_id=NEW.invocation_id AND b.run_id=NEW.run_id AND b.action=NEW.action AND r.started=1 AND r.settlement IS NULL);
 UPDATE native_mcp_contract_control SET total_started=total_started+1 WHERE resource_key IN
 (SELECT b.resource_key FROM native_mcp_bindings b JOIN native_mcp_slots s ON s.plan_id=b.plan_id
 WHERE b.invocation_id=NEW.invocation_id AND s.state='GRANTED' AND s.attempt_count=1);
 END"""),
)


class NativeMcpService:
    def __init__(self,store,acceptance,resources,*,contracts,migration,profile_provider,seam_factory,runtime_instance_id,
                 formal_required=False):
        if type(migration) is not OwnerMigrationService:raise AuthorityRefused('MCP_REAL_OWNER_GUARD_REQUIRED')
        if not callable(profile_provider) or not callable(seam_factory):raise AuthorityRefused('MCP_TRUSTED_CONSTRUCTION_REQUIRED')
        self.runtime_instance_id=runtime_instance_id
        if type(runtime_instance_id) is not str or len(runtime_instance_id)!=32 or any(c not in '0123456789abcdef' for c in runtime_instance_id):raise AuthorityRefused('MCP_RUNTIME_INSTANCE_REQUIRED')
        self.store,self.acceptance,self.resources=store,acceptance,resources
        self.migration,self.profile_provider,self.seam_factory=migration,profile_provider,seam_factory
        self.instance=uuid.uuid4().hex;self.lock=threading.RLock()
        self.contracts={}
        self.reviews={}
        self.named_actions=set()
        for raw in contracts:
            c=HostMcpContract.model_validate(raw).model_dump(mode='json')
            key=_json([c['extension_id'],c['resource_id']])
            if key in self.contracts:raise AuthorityRefused('MCP_DUPLICATE_RESOURCE')
            actions = {c['startup_action'], *(tool['action'] for tool in c['reviewed_tools'])}
            if len(actions) != len(c['reviewed_tools']) + 1 or self.named_actions.intersection(actions):
                raise AuthorityRefused('MCP_DUPLICATE_ACTION')
            self.named_actions.update(actions)
            if formal_required or 'mcp_review' in c['startup_descriptor']:
                self.reviews[key]=_formal_review(c)
            self._measure(c);self.contracts[key]=c
        # Also remeasure our two finite source bytes before dispatch; no caller
        # mirror substitutes for the concrete migration.guard physical check.
        self.owned_source={Path(__file__).resolve():Path(__file__).read_bytes(),Path(__file__).with_name('native_mcp_protocol.py').resolve():Path(__file__).with_name('native_mcp_protocol.py').read_bytes()}
        with store._tx() as db:
            # Exact's table must exist before creating triggers against it.
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='exact_approvals'").fetchone():
                raise AuthorityRefused('MCP_EXACT_SERVICE_REQUIRED')
            for name,sql in (*_DDL,*_TRIGGERS):
                old=db.execute('SELECT sql FROM sqlite_master WHERE name=?',(name,)).fetchone()
                if old is not None and old[0].strip()!=sql.strip():raise AuthorityRefused('MCP_SQL_DEFINITION_CONFLICT',name)
                if old is None:db.execute(sql)
                definition=db.execute('SELECT sql FROM sqlite_master WHERE name=?',(name,)).fetchone()[0]
                digest=hashlib.sha256(definition.encode()).hexdigest()
                prior=db.execute('SELECT version,digest FROM native_mcp_schema WHERE name=?',(name,)).fetchone()
                if prior and tuple(prior)!=(1,digest):raise AuthorityRefused('MCP_SCHEMA_VERSION_CONFLICT',name)
                if not prior:db.execute('INSERT INTO native_mcp_schema VALUES(?,1,?)',(name,digest))
            ensure(db)
            for key,c in self.contracts.items():
                old=db.execute('SELECT contract_digest FROM native_mcp_contract_control WHERE resource_key=?',(key,)).fetchone()
                if old and old[0]!=_digest(c):raise AuthorityRefused('MCP_REVIEWED_CONTRACT_CHANGED')
                if not old:db.execute('INSERT INTO native_mcp_contract_control VALUES(?,?,1,1,0)',(key,_digest(c)))

    @staticmethod
    def _safe_file(path,limit):
        path=Path(path)
        if not path.is_absolute():raise AuthorityRefused('MCP_ABSOLUTE_PATH_REQUIRED')
        for p in (path,*path.parents):
            if p.is_symlink() or (hasattr(p,'is_junction') and p.is_junction()):raise AuthorityRefused('MCP_LINK_REFUSED')
        try:
            before=path.stat()
            if not path.is_file() or before.st_size>limit or before.st_nlink!=1:raise AuthorityRefused('MCP_FILE_LIMIT')
            body=path.read_bytes();after=path.stat()
        except OSError as exc:raise AuthorityRefused('MCP_SOURCE_UNREADABLE') from exc
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):raise AuthorityRefused('MCP_SOURCE_UNSTABLE')
        return body,dict(physical_path=str(path.resolve()),device=str(after.st_dev),file_id=str(after.st_ino),size_bytes=len(body),sha256=hashlib.sha256(body).hexdigest())

    def _measure(self,c):
        root=Path(c['package_root'])
        if not root.is_absolute() or not root.is_dir():raise AuthorityRefused('MCP_PACKAGE_REQUIRED')
        def inside(name):
            p=Path(name)
            if p.is_absolute() or '..' in p.parts or self.resources._secret(name):raise AuthorityRefused('MCP_PACKAGE_PATH_REFUSED')
            full=root/p
            if not full.resolve().is_relative_to(root.resolve()):raise AuthorityRefused('MCP_PACKAGE_PATH_REFUSED')
            return full
        raw,manifest_fact=self._safe_file(inside(c['manifest_path']),65536)
        try:manifest=json.loads(raw,object_pairs_hook=_strict_object)
        except (ValueError,UnicodeError) as exc:raise AuthorityRefused('MCP_MANIFEST_INVALID') from exc
        unsigned=dict(manifest);unsigned.pop('source_digest',None)
        normalized=[];facts=[dict(manifest_fact,mode='read')]
        for r in c['package_files']:
            body,fact=self._safe_file(inside(r['path']),8388608)
            if fact['sha256']!=r['sha256']:raise AuthorityRefused('MCP_PACKAGE_CHANGED')
            n={k:r[k] for k in ('resource_id','kind','path','sha256')}
            if r['kind']=='hook_script':n['hook_points']=r['hook_points']
            normalized.append(n);facts.append(dict(fact,mode='read'))
        normalized.sort(key=lambda r:r['resource_id'])
        if 'sha256:'+_digest(dict(manifest=unsigned,resources=normalized))!=c['package_digest']:raise AuthorityRefused('MCP_PACKAGE_DIGEST_CHANGED')
        if c['transport']=='stdio':
            _,fact=self._safe_file(c['executable'],8388608)
            if fact['sha256']!=c['executable_sha256']:raise AuthorityRefused('MCP_EXECUTABLE_CHANGED')
            cwd=Path(c['cwd'])
            if not cwd.is_absolute():raise AuthorityRefused('MCP_CWD_REQUIRED')
            for p in (cwd,*cwd.parents):
                if p.is_symlink() or (hasattr(p,'is_junction') and p.is_junction()):raise AuthorityRefused('MCP_LINK_REFUSED')
            if not cwd.resolve().is_relative_to(root.resolve()):self.resources.path(c['cwd'])
            if not Path(c['cwd']).is_dir():raise AuthorityRefused('MCP_CWD_REQUIRED')
            facts.append(dict(fact,mode='execute'))
        else:
            url=urlsplit(c['endpoint'])
            if url.username or url.password or url.fragment or not url.hostname:raise AuthorityRefused('MCP_ENDPOINT_REFUSED')
            if c['endpoint_policy']=='numeric_loopback_fixture':
                try:valid=ipaddress.ip_address(url.hostname).is_loopback
                except ValueError:valid=False
                if not valid or url.scheme!='http':raise AuthorityRefused('MCP_ENDPOINT_REFUSED')
            elif url.scheme!='https':raise AuthorityRefused('MCP_ENDPOINT_REFUSED')
            facts.append(dict(endpoint=c['endpoint'],mode='network'))
        return facts

    @staticmethod
    def _host_snapshot(action,descriptor,effect):
        keys={'tool_id','effect_class','core_declaration','host_descriptor','host_effect_override'}
        if type(descriptor) is not dict or set(descriptor)!=keys or descriptor['tool_id']!=action or descriptor['effect_class']!=effect:raise AuthorityRefused('MCP_CORE_DESCRIPTOR_REQUIRED')
        declaration=ToolRuntime.declared_definition(action)
        if descriptor['core_declaration']!=(asdict(declaration) if declaration else None):raise AuthorityRefused('MCP_CORE_DECLARATION_CHANGED')
        override=descriptor['host_effect_override']
        if override is not None:
            if override!=effect:raise AuthorityRefused('MCP_CORE_EFFECT_CHANGED')
        else:
            if declaration is None:raise AuthorityRefused('MCP_CORE_EFFECT_REQUIRED')
            actual=classify_effect(declaration.effect_class,command_idempotency=ToolRuntime.declared_idempotency(action)).value
            if actual==EffectClass.UNKNOWN.value and declaration.effect_class=='command':actual=EffectClass.NON_IDEMPOTENT_COMMAND.value
            if actual!=effect:raise AuthorityRefused('MCP_CORE_EFFECT_CHANGED')
        return descriptor['host_descriptor']

    def _find(self,action,descriptor):
        for key,c in self.contracts.items():
            if action==c['startup_action'] and self._host_snapshot(action,descriptor,'NON_IDEMPOTENT_COMMAND')==c['startup_descriptor']:return key,c,None
            for tool in c['reviewed_tools']:
                if action==tool['action'] and self._host_snapshot(action,descriptor,tool['effect_class'])==tool['descriptor']:return key,c,tool
        raise AuthorityRefused('MCP_REVIEWED_DESCRIPTOR_REQUIRED')

    def handles(self,action,descriptor):
        try:self._find(action,descriptor);return True
        except AuthorityRefused:return False

    def _require_live_review(self, protocol, resource_key):
        if resource_key not in self.reviews:
            return
        end = protocol.get('review_expires_at')
        if not end:
            raise AuthorityRefused('MCP_LIVE_DESCRIPTOR_REQUIRED')
        if self.store.clock() >= datetime.fromisoformat(end):
            raise AuthorityRefused('MCP_LIVE_DESCRIPTOR_EXPIRED')

    @staticmethod
    def _resource_original(db,b,original):
        """Preserve full Core wrapper and only its actual deny-only Host receipt.

        Selecting Host raw for matching never strips the original security
        identity or permits a caller-supplied restriction/admission extension.
        """
        a=b['action'];NativeMcpService._host_snapshot(a['action'],b['descriptor'],a['effect_class'])
        named=db.execute('SELECT admission FROM native_mcp_bindings WHERE invocation_id=? AND run_id=?',(a['invocation_id'],b['run_id'])).fetchone()
        if not named:raise AuthorityRefused('MCP_ORIGINAL_BINDING_REQUIRED')
        admission=json.loads(named[0]);descriptor=b['descriptor']
        table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_host_restrictions'").fetchone()
        restriction=db.execute('SELECT * FROM native_host_restrictions WHERE invocation_id=?',(a['invocation_id'],)).fetchone() if table else None
        if restriction:
            content=dict(action=a,descriptor=descriptor,admission=admission,task_id=b['task_id'],run_id=b['run_id'],holder=b['holder'],owner_epoch=b['owner_epoch'],authority_revision=b['authority_revision'],engine_generation=b['engine_generation'])
            receipt=dict(prepared_invocation_id='prepared-'+_digest(content),run_id=b['run_id'],invocation_id=a['invocation_id'],reservation_id=a['reservation_id'],require_exact_approval=True,args_digest=a['args_digest'],binding_digest=a['binding_digest'])
            if restriction['run_id']!=b['run_id'] or restriction['payload']!=_json(content) or restriction['receipt']!=_json(receipt):raise AuthorityRefused('MCP_HOST_RESTRICTION_CHANGED')
            descriptor=dict(descriptor,host_restriction=receipt);admission=dict(admission,requires_exact_approval=True)
        source=original['source_qualification'];source=_json(source) if type(source) is dict else source
        if original['action']!=a or original['descriptor']!=descriptor or original['admission']!=admission or source!=b['source_qualification'] or any(original.get(k)!=b[k] for k in ('task_id','workspace_id','authority_revision','engine_generation','holder','owner_epoch')):raise AuthorityRefused('MCP_RESOURCE_INTENT_CHANGED')
        return original

    def _dimensions(self,db,run,holder,epoch,action,c,required,*,fresh=True):
        _,task=self.store._run(db,run,holder,epoch,settlement=not fresh)
        res=self.store._bound_reservation(db,action['reservation_id'],run)
        if required-set(json.loads(task['capabilities'])):raise AuthorityRefused('MCP_TASK_CAPABILITY_REQUIRED')
        if res['child_id']:
            child=db.execute('SELECT * FROM children WHERE child_id=?',(res['child_id'],)).fetchone()
            if not child or child['closed'] or child['parent_id']!=res['parent_id'] or required-set(json.loads(child['capabilities'])):raise AuthorityRefused('MCP_CHILD_CAPABILITY_REQUIRED')
        profile=self.profile_provider();prompt=False
        for cap in required:
            resource=c['endpoint'] if cap=='network' else c['executable'] if cap=='spawn_process' else action['action']
            outcome=str(evaluate(profile,cap,resource).outcome).lower()
            if outcome in ('forbidden','denied'):raise AuthorityRefused('MCP_PROFILE_CAPABILITY_REFUSED',cap)
            prompt=prompt or outcome=='prompt'
        if c['enable_roots']:
            if 'read' not in json.loads(task['capabilities']) or res['child_id'] and 'read' not in json.loads(child['capabilities']):raise AuthorityRefused('MCP_ROOT_READ_REQUIRED')
            for root in c['client_roots']:
                path,_=self.resources.path(root)
                if str(evaluate(profile,'read',str(path)).outcome).lower()!='allow':raise AuthorityRefused('MCP_REVIEWED_ROOT_PROFILE_REQUIRED')
        return task,res,profile,prompt

    def admission(self,run,holder,epoch,action_data,descriptor):
        action=McpAction.model_validate(action_data).model_dump(mode='json')
        validate_actual_args(action['actual_args'],action['args_digest'])
        if action['binding_digest']!=expected_binding_digest(action['action'],action['args_digest']):raise AuthorityRefused('MCP_ARGS_BINDING')
        key,c,tool=self._find(action['action'],descriptor)
        exchange=not tool and 'session_id' in action['actual_args']
        required={'read'} if tool and tool['effect_class']=='PURE_READ' and c['transport']=='stdio' else {'command','network'} if c['transport']=='streamable_http' else {'write'} if tool and tool['effect_class']=='RECONCILABLE_WRITE' else {'command'} if tool or exchange else {'command','spawn_process'}
        if tool and tool['effect_class']!=action['effect_class'] or not tool and action['effect_class']!='NON_IDEMPOTENT_COMMAND':raise AuthorityRefused('MCP_EFFECT_DESCRIPTOR_REQUIRED')
        if not tool:
            key_args={k:action['actual_args'].get(k) for k in ('extension_id','resource_id')}
            if key_args!=dict(extension_id=c['extension_id'],resource_id=c['resource_id']):raise AuthorityRefused('MCP_RESOURCE_KEY_REQUIRED')
            if not exchange and len(action['actual_args'])!=2:raise AuthorityRefused('MCP_RESOURCE_KEY_REQUIRED')
            if exchange:
                candidate={k:v for k,v in action['actual_args'].items() if k not in ('extension_id','resource_id')}
                McpExchangePlanRequest.model_validate(dict(candidate,idempotency_key='validation',action=action))
        if tool:_validate_schema(action['actual_args'],tool['input_schema'])
        with self.lock,self.migration.guard('authorize_action',run):
            measured=self._measure(c)
            with self.store._tx() as db:
                task,res,profile,prompt=self._dimensions(db,run,holder,epoch,action,c,required)
                control=db.execute('SELECT * FROM native_mcp_contract_control WHERE resource_key=?',(key,)).fetchone()
                if not control or not control['enabled']:raise AuthorityRefused('MCP_DISABLED')
                total_limit = min(3,c['limits']['max_total_sessions']) if key in self.reviews else c['limits']['max_total_sessions']
                if tool and key in self.reviews:
                    rows = db.execute(
                        "SELECT s.protocol,b.payload FROM native_mcp_sessions s "
                        "JOIN native_mcp_bindings b ON b.plan_id=s.plan_id "
                        "WHERE s.run_id=? AND b.resource_key=? AND s.state='READY'",
                        (run,key),
                    ).fetchall()
                    bound = [(json.loads(row['protocol']),json.loads(row['payload'])) for row in rows]
                    if len(bound) != 1:
                        raise AuthorityRefused('MCP_LIVE_DESCRIPTOR_REQUIRED')
                    protocol,binding=bound[0]
                    if (binding['holder'],binding['owner_epoch'],binding['enabled_generation'],
                            binding['core_instance'],binding['runtime_instance']) != (
                            holder,epoch,control['generation'],self.instance,self.runtime_instance_id):
                        raise AuthorityRefused('MCP_LIVE_DESCRIPTOR_REQUIRED')
                    self._require_live_review(protocol,key)
                old=db.execute('SELECT * FROM native_mcp_bindings WHERE invocation_id=?',(action['invocation_id'],)).fetchone()
                if old:
                    b=json.loads(old['payload'])
                    if old['action']!=_json(action) or b['descriptor']!=descriptor or b['resource_facts']!=measured or b['profile_hash']!=profile.binding_hash or b['enabled_generation']!=control['generation']:raise AuthorityRefused('MCP_BINDING_CHANGED')
                    return json.loads(old['admission'])
                bounds=json.loads(res['bounds'])
                if res['started'] or res['settlement'] or json.loads(res['content'])['action_class']!='tool_call':raise AuthorityRefused('MCP_RESERVATION_REQUIRED')
                self.store._future(res['expires_at'])
                if not tool and not exchange:
                    if bounds['wall_seconds']<c['limits']['max_lifetime_s'] or bounds['output_bytes']<c['limits']['max_raw_bytes'] or bounds['tool_calls']<1 or c['transport']=='streamable_http' and bounds['requests']<1:raise AuthorityRefused('MCP_STARTUP_BUDGET_REQUIRED')
                    count=db.execute("SELECT COUNT(*) FROM native_mcp_slots s JOIN native_mcp_bindings b ON b.plan_id=s.plan_id WHERE b.resource_key=? AND s.state NOT IN ('KNOWN_RECLAIMED','RELEASED')",(key,)).fetchone()[0]
                    if count>=c['limits']['max_live_sessions'] or control['total_started']>=total_limit:raise AuthorityRefused('MCP_SLOT_LIMIT')
                plan,attempt=_opaque('mcp-plan'),uuid.uuid4().hex
                admission=dict(resources=measured,requires_exact_approval=not tool or c['transport']=='streamable_http' or tool['effect_class']!='PURE_READ' or prompt,process_plan=(dict(execution_argv=c['argv'],execution_cwd=c['cwd'],kind='owned_mcp') if not tool and not exchange and c['transport']=='stdio' else None),mcp_plan_id=plan,mcp_attempt_id=attempt)
                b=dict(action=action,descriptor=descriptor,profile_hash=profile.binding_hash,contract_digest=_digest(c),resource_facts=measured,source_qualification=self.migration.task_qualification,
                    task_id=task['task_id'],workspace_id=task['workspace_id'],authority_revision=task['revision'],engine_generation=task['generation'],authority_digest=_digest(json.loads(task['authority'])),run_id=run,holder=holder,owner_epoch=epoch,child_id=res['child_id'],parent_id=res['parent_id'],required_caps=sorted(required),enabled_generation=control['generation'],core_instance=self.instance,runtime_instance=self.runtime_instance_id,scope='echo_no_workspace' if tool and tool['operation_scope']=='echo_no_workspace' else 'unproven_workspace' if tool else 'stdio_exact_transfer' if exchange and c['transport']=='stdio' else 'stdio_owned_lifetime' if c['transport']=='stdio' else 'http_exact_transfer',requires_exact=admission['requires_exact_approval'],attempt_id=attempt,max_total_sessions=total_limit,max_live_sessions=c['limits']['max_live_sessions'])
                db.execute('INSERT INTO native_mcp_bindings VALUES(?,?,?,?,?,?,?,?,?)',(action['invocation_id'],run,action['reservation_id'],key,'tool' if tool else 'exchange' if exchange else 'startup',plan,_json(b),_json(action),_json(admission)))
                if not tool and not exchange:db.execute("INSERT INTO native_mcp_slots VALUES(?,?,?,?,'PLANNED',0)",(plan,action['invocation_id'],attempt,uuid.uuid4().hex))
                return admission

    def _data(self,operation,data):
        try:return MCP_REQUEST_MODELS['host_mcp_'+operation].model_validate(data).model_dump(mode='json',exclude_unset=True)
        except Exception as exc:raise AuthorityRefused('MCP_INVALID_REQUEST',operation) from exc

    def _receipt(self,db,run,op,data,result=None):
        old=db.execute('SELECT payload,result FROM native_mcp_receipts WHERE run_id=? AND operation=? AND idem=?',(run,op,data['idempotency_key'])).fetchone()
        if old:
            if old[0]!=_json(data):raise AuthorityRefused('MCP_IDEMPOTENCY_CONFLICT')
            return json.loads(old[1])
        if result is not None:
            McpResponse.model_validate(result)
            db.execute('INSERT INTO native_mcp_receipts VALUES(?,?,?,?,?)',(run,op,data['idempotency_key'],_json(data),_json(result)))
            return result

    def _original(self,db,run,holder,epoch,b,*,cleanup=False):
        _,task=self.store._run(db,run,holder,epoch,settlement=cleanup)
        if b['holder']!=holder or b['owner_epoch']!=epoch or b['run_id']!=run or (task['task_id'],task['workspace_id'],task['revision'],task['generation'],_digest(json.loads(task['authority'])))!=(b['task_id'],b['workspace_id'],b['authority_revision'],b['engine_generation'],b['authority_digest']):raise AuthorityRefused('MCP_ORIGINAL_BINDING_REQUIRED')
        action=b['action'];res=self.store._bound_reservation(db,action['reservation_id'],run)
        if (res['owner_epoch'],res['child_id'],res['parent_id'])!=(epoch,b['child_id'],b['parent_id']):raise AuthorityRefused('MCP_RESERVATION_BINDING_CHANGED')
        effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(action['invocation_id'],)).fetchone()
        if not effect or (effect['run_id'],effect['reservation_id'],effect['content'])!=(run,action['reservation_id'],_json(_content(action))):raise AuthorityRefused('MCP_EFFECT_BINDING_CHANGED')
        intent=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(action['invocation_id'],run)).fetchone()
        if not intent:raise AuthorityRefused('MCP_ORIGINAL_RESOURCE_INTENT_REQUIRED')
        original=json.loads(intent[0])
        self._resource_original(db,b,original)
        if b['requires_exact']:
            a=db.execute('SELECT * FROM exact_approvals WHERE invocation_id=?',(action['invocation_id'],)).fetchone()
            if not a or a['status']!='CONSUMED' or a['action']!=_json(action):raise AuthorityRefused('MCP_EXACT_CONSUMED_REQUIRED')
            approved=json.loads(a['binding'])
            if approved['descriptor_snapshot']!=dict(original['descriptor'],resource_admission=original['admission']) or approved['profile_hash']!=b['profile_hash']:raise AuthorityRefused('MCP_APPROVAL_BINDING_CHANGED')
        if not res['started']:raise AuthorityRefused('MCP_NOT_STARTED')
        return res,original

    def _fresh(self,db,run,holder,epoch,row):
        b=json.loads(row['payload']);c=self.contracts[row['resource_key']]
        if _digest(c)!=b['contract_digest']:raise AuthorityRefused('MCP_REVIEWED_CONTRACT_CHANGED')
        key,_,_=self._find(b['action']['action'],b['descriptor'])
        if key!=row['resource_key']:raise AuthorityRefused('MCP_DESCRIPTOR_RESOURCE_CHANGED')
        for path,body in self.owned_source.items():
            if path.read_bytes()!=body:raise AuthorityRefused('MCP_HELPER_SOURCE_CHANGED')
        res,original=self._original(db,run,holder,epoch,b)
        if b['core_instance']!=self.instance or b['runtime_instance']!=self.runtime_instance_id:raise AuthorityRefused('MCP_RESTART_UNKNOWN')
        control=db.execute('SELECT * FROM native_mcp_contract_control WHERE resource_key=?',(row['resource_key'],)).fetchone()
        if not control['enabled'] or control['generation']!=b['enabled_generation'] or control['contract_digest']!=b['contract_digest']:raise AuthorityRefused('MCP_DISABLED_OR_GENERATION_CHANGED')
        if self._measure(c)!=b['resource_facts']:raise AuthorityRefused('MCP_PHYSICAL_RESOURCE_CHANGED')
        task,res,profile,_=self._dimensions(db,run,holder,epoch,b['action'],c,set(b['required_caps']))
        if profile.binding_hash!=b['profile_hash']:raise AuthorityRefused('MCP_PROFILE_CHANGED')
        if task['halted'] or task['migration']!='NATIVE_ACCEPTING' or res['settlement']:raise AuthorityRefused('MCP_DISPATCH_HALTED')
        self.store._future(res['expires_at'])
        if row['kind']=='startup' and self._wall(db,b)>c['limits']['max_lifetime_s']:raise AuthorityRefused('MCP_STARTUP_LIFETIME_EXPIRED')
        if b['requires_exact']:
            approval=db.execute('SELECT expires_at FROM exact_approvals WHERE invocation_id=?',(b['action']['invocation_id'],)).fetchone()
            self.store._future(approval[0])
        _,auth=self._authorization(db,run,b)
        if auth['state'] not in ('INTENT_RECORDED','EXECUTING'):raise AuthorityRefused('MCP_LEGACY_ALREADY_TERMINAL')
        return b,c

    def _authorization(self,db,run,b):
        a=b['action'];seam=self.seam_factory(run,a,db)
        if type(seam) is not EffectSettlement or type(seam.store) is not StateStore:raise AuthorityRefused('MCP_REAL_LEGACY_STORE_REQUIRED')
        report=SettledEffect(invocation_id=a['invocation_id'],tool=a['action'],effect_class=a['effect_class'],args_digest=a['args_digest'],binding_digest=a['binding_digest'],outcome='SUCCEEDED',affected_paths=[])
        try:
            row=seam._authorization_row(run,a['invocation_id']);seam._check_identity(row,report)
            if str(row['authorization_decision']).lower()!='allow' or row['run_id']!=run:raise AuthorityRefused('MCP_LEGACY_AUTHORIZATION_REQUIRED')
        except SettlementRefused as exc:raise AuthorityRefused('MCP_LEGACY_AUTHORIZATION_REQUIRED') from exc
        return seam,row

    def plan(self,run,holder,epoch,data):
        data=self._data('plan',data)
        with self.lock,self.migration.guard('authorize_action',run),self.store._tx() as db:
            row=db.execute('SELECT * FROM native_mcp_bindings WHERE invocation_id=? AND run_id=?',(data['action']['invocation_id'],run)).fetchone()
            if not row or row['kind']!='startup':raise AuthorityRefused('MCP_STARTUP_BINDING_REQUIRED')
            b=json.loads(row['payload']);c=self.contracts[row['resource_key']]
            if b['action']!=data['action'] or b['attempt_id']!=data['attempt_id']:raise AuthorityRefused('MCP_PLAN_BINDING_CHANGED')
            # Planning may precede Exact consume; actual dispatch uses _fresh.
            self.store._run(db,run,holder,epoch)
            if b['holder']!=holder or b['owner_epoch']!=epoch or self._measure(c)!=b['resource_facts']:raise AuthorityRefused('MCP_PLAN_BINDING_CHANGED')
            old=self._receipt(db,run,'plan',data)
            if old:return old
            return self._receipt(db,run,'plan',data,dict(state='PLANNED',run_id=run,plan_id=row['plan_id'],attempt_id=b['attempt_id'],transport=c['transport'],execution_argv=c['argv'] or None,execution_cwd=c['cwd'],endpoint=c['endpoint'],environment_recipe_ref=c['environment_recipe_ref'],environment_digest=c['environment_digest']))

    def _once(self,db,run,data,object_id,make):
        old=db.execute('SELECT * FROM native_mcp_claims WHERE object_id=?',(object_id,)).fetchone()
        if old:
            if (old['run_id'],old['idem'],old['payload'])!=(run,data['idempotency_key'],_json(data)):raise AuthorityRefused('MCP_ALREADY_CLAIMED')
            result=json.loads(old['result']);result.update(sendable=False,receipt_only=True)
            return result
        claim=_opaque('mcp-claim');result=make(claim)
        db.execute('INSERT INTO native_mcp_claims VALUES(?,?,?,?,?,?)',(claim,run,object_id,data['idempotency_key'],_json(data),_json(result)))
        return result

    def claim_dispatch(self,run,holder,epoch,data):
        data=self._data('claim_dispatch',data)
        with self.lock,self.migration.guard('authorize_action',run),self.store._tx() as db:
            row=db.execute('SELECT * FROM native_mcp_bindings WHERE plan_id=? AND run_id=?',(data['plan_id'],run)).fetchone()
            if not row or row['kind']!='startup':raise AuthorityRefused('MCP_STARTUP_BINDING_REQUIRED')
            b,c=self._fresh(db,run,holder,epoch,row)
            slot=db.execute('SELECT * FROM native_mcp_slots WHERE plan_id=?',(row['plan_id'],)).fetchone()
            if data['attempt_id']!=b['attempt_id'] or slot['state'] not in ('GRANTED','CLAIMED'):raise AuthorityRefused('MCP_EXACT_SLOT_NOT_GRANTED')
            def make(claim):
                session=_opaque('mcp-session')
                payload=dict(binding=b,process_ref=None,core_instance=self.instance,runtime_instance=self.runtime_instance_id)
                db.execute("INSERT INTO native_mcp_sessions VALUES(?,?,?,?,?,'CLAIMED',0,0,?)",(session,run,row['plan_id'],claim,_json(payload),_json(dict(phase='NEW',session_id=None,capabilities={}))))
                if db.execute("UPDATE native_mcp_slots SET state='CLAIMED' WHERE plan_id=? AND state='GRANTED'",(row['plan_id'],)).rowcount!=1:raise AuthorityRefused('MCP_CLAIM_CAS_CONFLICT')
                reservation=self.store._bound_reservation(db,b['action']['reservation_id'],run)
                deadline=min(datetime.fromisoformat(reservation['started_at'])+timedelta(seconds=c['limits']['max_lifetime_s']),_expiry(reservation['expires_at'])).strftime('%Y-%m-%dT%H:%M:%SZ')
                return dict(state='CLAIMED',run_id=run,plan_id=row['plan_id'],session_id=session,claim_id=claim,attempt_id=b['attempt_id'],invocation_id=b['action']['invocation_id'],reservation_id=b['action']['reservation_id'],sendable=True,transport=c['transport'],execution_argv=c['argv'] or None,execution_cwd=c['cwd'],endpoint=c['endpoint'],environment_recipe_ref=c['environment_recipe_ref'],environment_digest=c['environment_digest'],enabled_generation=b['enabled_generation'],deadline=deadline)
            return self._once(db,run,data,row['plan_id'],make)

    def _session(self,db,run,session):
        row=db.execute('SELECT * FROM native_mcp_sessions WHERE session_id=? AND run_id=?',(session,run)).fetchone()
        if not row:raise AuthorityRefused('MCP_SESSION_UNKNOWN')
        payload=json.loads(row['payload']);binding=payload['binding']
        named=db.execute('SELECT * FROM native_mcp_bindings WHERE plan_id=?',(row['plan_id'],)).fetchone()
        if not named or json.loads(named['payload'])!=binding:raise AuthorityRefused('MCP_SESSION_BINDING_CHANGED')
        return row,payload,named,self.contracts[named['resource_key']]

    def started(self,run,holder,epoch,data):
        data=self._data('started',data)
        with self.lock,self.migration.guard('authorize_action',run),self.store._tx() as db:
            claim=db.execute('SELECT * FROM native_mcp_claims WHERE claim_id=? AND run_id=?',(data['claim_id'],run)).fetchone()
            if not claim:raise AuthorityRefused('MCP_ORIGINAL_CLAIM_REQUIRED')
            claim_result=json.loads(claim['result'])
            row,payload,named,c=self._session(db,run,claim_result['session_id']);self._fresh(db,run,holder,epoch,named)
            old=self._receipt(db,run,'started',data)
            if old:return old
            ref=data.get('process_ref')
            if c['transport']=='stdio':
                if not ref or ref['execution_argv']!=c['argv'] or ref['execution_cwd']!=c['cwd']:raise AuthorityRefused('MCP_ORIGINAL_OWNED_PROCESS_REQUIRED')
            elif ref is not None:raise AuthorityRefused('MCP_HTTP_NOT_OS_PROCESS')
            if row['state']!='CLAIMED':raise AuthorityRefused('MCP_ALREADY_STARTED')
            payload['process_ref']=ref
            db.execute("UPDATE native_mcp_sessions SET state='STARTING',payload=? WHERE session_id=?",(_json(payload),row['session_id']))
            return self._receipt(db,run,'started',data,dict(state='STARTING',run_id=run,session_id=row['session_id'],reservation_id=payload['binding']['action']['reservation_id']))

    def alive(self,run,holder,epoch,data):
        data=self._data('alive',data)
        with self.lock,self.migration.guard('settle_usage',run),self.store._tx() as db:
            row,p,named,c=self._session(db,run,data['session_id']);self._original(db,run,holder,epoch,p['binding'],cleanup=True)
            if row['state'] not in ('STARTING','READY') or p['core_instance']!=self.instance or p['runtime_instance']!=self.runtime_instance_id:raise AuthorityRefused('MCP_RESTART_UNKNOWN')
            if data['attempt_id']!=p['binding']['attempt_id'] or data['observed_stdout_bytes']<row['observed_stdout'] or data['observed_stderr_bytes']<row['observed_stderr']:raise AuthorityRefused('MCP_OBSERVATION_REGRESSION')
            old=self._receipt(db,run,'alive',data)
            if old:return old
            db.execute('UPDATE native_mcp_sessions SET observed_stdout=?,observed_stderr=? WHERE session_id=?',(data['observed_stdout_bytes'],data['observed_stderr_bytes'],row['session_id']))
            floor=data['observed_stdout_bytes']+data['observed_stderr_bytes'];wall=self._wall(db,p['binding']);overrun=self._overrun(db,p['binding'],floor,wall=wall) or floor>c['limits']['max_raw_bytes'] or wall>c['limits']['max_lifetime_s']
            if overrun:db.execute('UPDATE tasks SET halted=1 WHERE task_id=?',(p['binding']['task_id'],))
            return self._receipt(db,run,'alive',data,dict(state=row['state'],run_id=run,session_id=row['session_id'],output_bytes_floor=floor,wall_seconds_floor=wall,overrun=overrun,halted=overrun))

    def _overrun(self,db,b,floor,*,wall=0):
        reservation=self.store._bound_reservation(db,b['action']['reservation_id'],b['run_id']);limits=json.loads(reservation['bounds'])
        excess=floor>limits['output_bytes'] or wall>limits['wall_seconds']
        if excess:db.execute('UPDATE tasks SET halted=1 WHERE task_id=?',(b['task_id'],))
        return excess

    def _wall(self,db,b):
        res=self.store._bound_reservation(db,b['action']['reservation_id'],b['run_id'])
        if not res['started_at']:return 0
        return max(0,math.ceil((self.store.clock()-datetime.fromisoformat(res['started_at'])).total_seconds()))

    def exchange_plan(self,run,holder,epoch,data):
        data=self._data('exchange_plan',data)
        with self.lock,self.migration.guard('authorize_action',run),self.store._tx() as db:
            session,p,start,c=self._session(db,run,data['session_id']);self._fresh(db,run,holder,epoch,start)
            if session['state'] not in ('STARTING','READY'):raise AuthorityRefused('MCP_SESSION_NOT_LIVE')
            op=data['operation'];kind=data['message_kind'];method=data.get('method');params=data.get('params')
            if (c['transport']=='stdio')!=(op=='stdio_rpc'):raise AuthorityRefused('MCP_TRANSPORT_OPERATION_MISMATCH')
            protocol=json.loads(session['protocol']);a=data['action']
            named=db.execute('SELECT * FROM native_mcp_bindings WHERE invocation_id=? AND run_id=?',(a['invocation_id'],run)).fetchone()
            if not named or named['action']!=_json(a) or named['resource_key']!=start['resource_key']:raise AuthorityRefused('MCP_EXCHANGE_ORIGINAL_ACTION_REQUIRED')
            b=json.loads(named['payload']);self._fresh(db,run,holder,epoch,named)
            handshake=named['kind']=='startup' and (method=='initialize' or c['transport']=='stdio' and method=='notifications/initialized')
            if named['kind']=='startup' and not handshake:raise AuthorityRefused('MCP_SEPARATE_OPERATION_BUDGET_REQUIRED')
            if named['kind']=='exchange':
                expected={k:v for k,v in a['actual_args'].items() if k not in ('extension_id','resource_id')}
                supplied={k:v for k,v in data.items() if k not in ('idempotency_key','action')}
                if expected!=supplied:raise AuthorityRefused('MCP_EXACT_WIRE_ACTION_MISMATCH')
            if method=='initialize':
                if protocol['phase']!='NEW' or kind!='request':raise AuthorityRefused('MCP_INITIALIZATION_ORDER')
                fixed=dict(protocolVersion='2025-03-26',capabilities={'roots':{'listChanged':False}} if c['enable_roots'] else {},clientInfo=dict(name='VeritasNative',version='1'))
                if params!=fixed:raise AuthorityRefused('MCP_INITIALIZE_EXACT_PARAMS_REQUIRED')
            elif method=='notifications/initialized':
                if protocol['phase']!='INITIALIZE_REPLIED' or kind!='notification' or params not in (None,{}):raise AuthorityRefused('MCP_INITIALIZATION_ORDER')
            elif op not in ('delete_session','get_events') and protocol['phase']!='READY':raise AuthorityRefused('MCP_NOT_INITIALIZED')
            if op in ('get_events','delete_session') and protocol['phase']!='READY':raise AuthorityRefused('MCP_NOT_INITIALIZED')
            if op=='delete_session' and not protocol.get('session_id'):raise AuthorityRefused('MCP_HTTP_SESSION_REQUIRED')
            if method=='tools/call':
                _,_,tool=self._find(a['action'],b['descriptor'])
                if not tool or params!=dict(name=tool['name'],arguments=a['actual_args']) or kind!='request':raise AuthorityRefused('MCP_REVIEWED_TOOL_CALL_REQUIRED')
                self._require_live_review(protocol,start['resource_key'])
            elif named['kind']=='tool':raise AuthorityRefused('MCP_REVIEWED_TOOL_CALL_REQUIRED')
            if start['resource_key'] in self.reviews and method in ('tools/list','ping'):
                if kind!='request' or params not in (None,{}):
                    raise AuthorityRefused('MCP_REVIEWED_EXCHANGE_PARAMS_REQUIRED')
            if method not in ('initialize','notifications/initialized','tools/call','tools/list','ping','notifications/cancelled','notifications/roots/list_changed',None):raise AuthorityRefused('MCP_CLIENT_METHOD_NOT_REVIEWED')
            old=self._receipt(db,run,'exchange_plan',data)
            if old:return old
            count=db.execute('SELECT COUNT(*) FROM native_mcp_exchanges WHERE session_id=?',(session['session_id'],)).fetchone()[0]
            if count>=c['limits']['max_exchanges']:raise AuthorityRefused('MCP_EXCHANGE_LIMIT')
            exchange=_opaque('mcp-exchange');rpc_id=exchange if kind=='request' else None;request_ref=data.get('server_request_ref')
            if kind=='response':
                server=db.execute('SELECT * FROM native_mcp_server_requests WHERE request_ref=? AND run_id=? AND session_id=?',(request_ref,run,session['session_id'])).fetchone()
                if not server or server['response_exchange']:raise AuthorityRefused('MCP_SERVER_REQUEST_ALREADY_RESPONDED')
                original=json.loads(server['payload']);rpc_id=original['message']['id']
                expected_reply=self._server_reply(c,original['message'])
                actual_reply={k:data[k] for k in ('result','error') if k in data}
                if actual_reply!=expected_reply:raise AuthorityRefused('MCP_SERVER_RESPONSE_NOT_CORE_DERIVED')
                db.execute('UPDATE native_mcp_server_requests SET response_exchange=? WHERE request_ref=?',(exchange,request_ref))
            if method=='notifications/cancelled':
                prior=db.execute('SELECT payload,state FROM native_mcp_exchanges WHERE exchange_id=? AND session_id=?',(data['cancel_exchange_ref'],session['session_id'])).fetchone()
                if not prior or prior['state']!='CLAIMED' or params!=dict(requestId=json.loads(prior['payload'])['rpc_id']):raise AuthorityRefused('MCP_CANCEL_ORIGINAL_EXACT_PLAN_REQUIRED')
            wire=b'' if kind=='none' else make_message(kind,method=method,params=params,rpc_id=rpc_id,**{k:data[k] for k in ('result','error') if k in data})
            if c['transport']=='stdio':wire+=b'\n'
            if len(wire)>c['limits']['max_input_bytes']:raise AuthorityRefused('MCP_INPUT_LIMIT')
            headers=_http_header_recipe(c,op,protocol)
            res=self.store._bound_reservation(db,a['reservation_id'],run);bounds=json.loads(res['bounds'])
            if not handshake and (bounds['wall_seconds']<c['limits']['max_exchange_s'] or bounds['tool_calls']<1 or c['transport']=='streamable_http' and bounds['requests']<1):raise AuthorityRefused('MCP_OPERATION_BUDGET_REQUIRED')
            # stdout credit belongs to original lifetime; toolcall output alias
            # never obtains its own byte grant. HTTP operation owns its streams.
            credit_res=p['binding']['action']['reservation_id'] if c['transport']=='stdio' else a['reservation_id']
            deadline=min(self.store.clock()+timedelta(seconds=c['limits']['max_exchange_s']),_expiry(res['expires_at'])).strftime('%Y-%m-%dT%H:%M:%SZ')
            payload=dict(binding=b,request=data,wire_hex=wire.hex(),wire_sha256=hashlib.sha256(wire).hexdigest(),rpc_id=rpc_id,headers=headers,deadline=deadline,credit_reservation=credit_res,handshake=handshake)
            db.execute("INSERT INTO native_mcp_exchanges VALUES(?,?,?,?,?,'PLANNED',NULL)",(exchange,run,session['session_id'],a['invocation_id'],_json(payload)))
            return self._receipt(db,run,'exchange_plan',data,dict(state='PLANNED',run_id=run,session_id=session['session_id'],exchange_id=exchange,request_hex=wire.hex(),request_sha256=payload['wire_sha256'],endpoint=c['endpoint'],headers=headers,deadline=deadline,credit=dict(reservation_id=credit_res,output_alias=c['transport']=='stdio',max_bytes=c['limits']['max_raw_bytes'])))

    def _server_reply(self,c,message):
        if message['method']=='ping':return dict(result={})
        if message['method']=='roots/list' and c['enable_roots']:
            roots=[]
            for root in c['client_roots']:
                path,_=self.resources.path(root)
                if not path.is_dir():raise AuthorityRefused('MCP_REVIEWED_ROOT_UNAVAILABLE')
                roots.append(dict(uri=path.as_uri()))
            return dict(result=dict(roots=roots))
        # Sampling is not advertised and cannot cause provider IO. A legal
        # request still receives a planned protocol error with its original id.
        return dict(error=dict(code=-32601,message='Method not found'))

    def claim_exchange(self,run,holder,epoch,data):
        data=self._data('claim_exchange',data)
        with self.lock,self.migration.guard('authorize_action',run),self.store._tx() as db:
            row=db.execute('SELECT * FROM native_mcp_exchanges WHERE exchange_id=? AND run_id=?',(data['exchange_id'],run)).fetchone()
            if not row:raise AuthorityRefused('MCP_EXCHANGE_UNKNOWN')
            p=json.loads(row['payload']);session,sp,start,c=self._session(db,run,row['session_id'])
            named=db.execute('SELECT * FROM native_mcp_bindings WHERE invocation_id=?',(row['invocation_id'],)).fetchone()
            self._fresh(db,run,holder,epoch,start);self._fresh(db,run,holder,epoch,named)
            if session['state'] not in ('STARTING','READY') or row['state'] not in ('PLANNED','CLAIMED'):raise AuthorityRefused('MCP_EXCHANGE_NOT_DISPATCHABLE')
            if p['request'].get('method')=='tools/call':
                self._require_live_review(json.loads(session['protocol']),start['resource_key'])
            self.store._future(p['deadline'])
            def make(claim):
                db.execute("UPDATE native_mcp_exchanges SET state='CLAIMED' WHERE exchange_id=? AND state='PLANNED'",(row['exchange_id'],))
                return dict(state='CLAIMED',run_id=run,session_id=row['session_id'],exchange_id=row['exchange_id'],claim_id=claim,sendable=True,request_hex=p['wire_hex'],request_sha256=p['wire_sha256'],headers=p['headers'],endpoint=c['endpoint'],deadline=p['deadline'],enabled_generation=sp['binding']['enabled_generation'],credit=dict(reservation_id=p['credit_reservation'],output_alias=c['transport']=='stdio',max_bytes=c['limits']['max_raw_bytes']))
            return self._once(db,run,data,row['exchange_id'],make)

    def import_raw(self,run,holder,epoch,data):
        data=self._data('import_raw',data)
        with self.lock,self.migration.guard('settle_usage',run),self.store._tx() as db:
            session,p,start,c=self._session(db,run,data['session_id']);self._original(db,run,holder,epoch,p['binding'],cleanup=True)
            claim=db.execute('SELECT * FROM native_mcp_claims WHERE claim_id=? AND run_id=?',(data['source_claim_id'],run)).fetchone()
            if not claim:raise AuthorityRefused('MCP_RAW_ORIGINAL_CLAIM_REQUIRED')
            claim_result=json.loads(claim['result']);stream=data['stream']
            if c['transport']=='stdio':
                if stream not in ('stdout','stderr','stdin') or not p['process_ref']:raise AuthorityRefused('MCP_RAW_PRODUCER_MISMATCH')
                if stream in ('stdout','stderr'):
                    if data['source_claim_id']!=session['claim_id']:raise AuthorityRefused('MCP_RAW_PRODUCER_MISMATCH')
                    reservation=p['binding']['action']['reservation_id'];binding=p['binding']
                else:
                    if claim_result.get('session_id')!=session['session_id'] or not claim_result.get('exchange_id'):raise AuthorityRefused('MCP_RAW_PRODUCER_MISMATCH')
                    xp=json.loads(db.execute('SELECT payload FROM native_mcp_exchanges WHERE exchange_id=?',(claim_result['exchange_id'],)).fetchone()[0]);binding=xp['binding'];reservation=binding['action']['reservation_id']
                    self._original(db,run,holder,epoch,binding,cleanup=True)
            else:
                if stream not in ('http_request','http_headers','http_body') or claim_result.get('session_id')!=session['session_id'] or not claim_result.get('exchange_id'):raise AuthorityRefused('MCP_RAW_PRODUCER_MISMATCH')
                exchange=db.execute('SELECT payload FROM native_mcp_exchanges WHERE exchange_id=?',(claim_result['exchange_id'],)).fetchone();xp=json.loads(exchange[0]);binding=xp['binding'];reservation=binding['action']['reservation_id']
                self._original(db,run,holder,epoch,binding,cleanup=True)
            old=self._receipt(db,run,'import_raw',data)
            if old:return old
            tail=db.execute('SELECT payload FROM native_mcp_tail_summaries WHERE source_claim_id=? AND stream=?',(data['source_claim_id'],stream)).fetchone()
            if tail:
                tail=json.loads(tail[0])
                if tail['data']==data:return tail['result']
            old_artifact=db.execute('SELECT payload FROM native_mcp_raw_chunks WHERE artifact_id=?',(data['artifact_id'],)).fetchone()
            if old_artifact:raise AuthorityRefused('MCP_RAW_ARTIFACT_ALREADY_BOUND')
            try:fact,body=self.acceptance._read(data['artifact_id'],'command',stream)
            except AuthorityRefused as exc:
                if exc.code!='ARTIFACT_UNREADABLE' or data['capture_complete']:raise
                fact=None;body=b''
            if fact and (len(body)>data['observed_size'] or fact['capture_complete']!=data['capture_complete'] or data['capture_complete'] and (len(body)!=data['observed_size'] or fact['sha256']!=data['observed_sha256'])):raise AuthorityRefused('MCP_RAW_FACT_CONFLICT')
            oldsource=db.execute('SELECT * FROM native_mcp_raw_sources WHERE source_claim_id=? AND stream=?',(data['source_claim_id'],stream)).fetchone()
            before=oldsource['observed'] if oldsource else 0
            start_offset=data['start_offset'];end=start_offset+data['observed_size']
            if start_offset>before:raise AuthorityRefused('MCP_RAW_RANGE_GAP')
            chunks=db.execute('SELECT * FROM native_mcp_raw_chunks WHERE source_claim_id=? AND stream=?',(data['source_claim_id'],stream)).fetchall()
            capacity_exhausted=len(chunks)>=c['limits']['max_chunks']
            alias=False
            if start_offset<before or chunks and end==before:
                alias=any(q['start_offset']==start_offset and json.loads(q['payload'])['observed_size']==data['observed_size'] and json.loads(q['payload'])['observed_sha256']==data['observed_sha256'] and json.loads(q['payload'])['retained_sha256']==(fact['sha256'] if fact else None) for q in chunks)
                if not alias:raise AuthorityRefused('MCP_RAW_OVERLAP_CONFLICT')
            retained=(oldsource['retained'] if oldsource else 0)+(0 if alias else len(body))
            spool=db.execute('SELECT COALESCE(SUM(retained),0) FROM native_mcp_raw_sources WHERE session_id=?',(session['session_id'],)).fetchone()[0]
            capacity_exhausted=capacity_exhausted or spool+(0 if alias else len(body))>c['limits']['max_spool_bytes']
            if capacity_exhausted:
                # Observed actual output is still chargeable when retention
                # reaches its finite limit. Preserve the original Host lower
                # bound, halt, and mark the unretained tail unreplayable.
                body=b'';fact=None;retained=oldsource['retained'] if oldsource else 0
            lost=not data['capture_complete'] or fact is None
            payload=dict(data,retained_size=len(body),retained_sha256=fact['sha256'] if fact else None,alias=alias,verification_source='HOST_ATTESTED',replay_available=not lost,core_instance=p['core_instance'],runtime_instance=p['runtime_instance'],process_ref=p['process_ref'])
            if not capacity_exhausted:db.execute('INSERT INTO native_mcp_raw_chunks VALUES(?,?,?,?,?,?,?)',(data['artifact_id'],run,session['session_id'],data['source_claim_id'],stream,start_offset,_json(payload)))
            if oldsource:db.execute('UPDATE native_mcp_raw_sources SET observed=?,retained=?,lost=? WHERE source_claim_id=? AND stream=?',(max(before,end),retained,int(bool(oldsource['lost']) or lost),data['source_claim_id'],stream))
            else:db.execute('INSERT INTO native_mcp_raw_sources VALUES(?,?,?,?,?,?,?,?)',(data['source_claim_id'],stream,run,session['session_id'],reservation,end,retained,int(lost)))
            floor=db.execute("SELECT COALESCE(SUM(observed),0) FROM native_mcp_raw_sources WHERE run_id=? AND reservation_id=? AND stream!='stdin'",(run,reservation)).fetchone()[0]
            overrun=self._overrun(db,binding,floor) or floor>c['limits']['max_raw_bytes'] or capacity_exhausted
            if overrun:db.execute('UPDATE tasks SET halted=1 WHERE task_id=?',(binding['task_id'],))
            result=dict(state='IMPORTED' if fact else 'TAIL_UNRETAINED',run_id=run,session_id=session['session_id'],artifact_id=data['artifact_id'],retained_bytes=len(body),output_bytes_floor=floor,overrun=overrun,halted=overrun,replay_available=not lost)
            if capacity_exhausted:
                db.execute('INSERT INTO native_mcp_tail_summaries VALUES(?,?,?,?,?) ON CONFLICT(source_claim_id,stream) DO UPDATE SET payload=excluded.payload',(data['source_claim_id'],stream,run,session['session_id'],_json(dict(data=data,result=result,verification_source='HOST_ATTESTED',independent_full_sha256=None))))
                return result
            return self._receipt(db,run,'import_raw',data,result)

    def _raw(self,db,run,session,source,stream,artifact_ids):
        if not artifact_ids:return b'',[],False
        segments=[];body=b'';complete=True;offset=None
        for artifact in artifact_ids:
            row=db.execute('SELECT * FROM native_mcp_raw_chunks WHERE artifact_id=? AND run_id=?',(artifact,run)).fetchone()
            if row is None:
                tail=db.execute('SELECT payload FROM native_mcp_tail_summaries WHERE run_id=? AND session_id=? AND source_claim_id=? AND stream=?',(run,session,source,stream)).fetchone()
                if tail and json.loads(tail[0])['data']['artifact_id']==artifact:raise AuthorityRefused('MCP_REPLAY_UNAVAILABLE')
            if not row or (row['session_id'],row['source_claim_id'],row['stream'])!=(session,source,stream):raise AuthorityRefused('MCP_RAW_ORIGINAL_STREAM_REQUIRED')
            p=json.loads(row['payload'])
            if p['retained_sha256'] is None:raise AuthorityRefused('MCP_REPLAY_UNAVAILABLE')
            fact,part=self.acceptance._read(artifact,'command',stream)
            if (fact['sha256'],len(part))!=(p['retained_sha256'],p['retained_size']):raise AuthorityRefused('MCP_RAW_CHANGED')
            if offset is not None and row['start_offset']!=offset:raise AuthorityRefused('MCP_FRAME_RANGE_GAP_OR_OVERLAP')
            if offset is None:offset=row['start_offset']
            segments.append(dict(artifact_id=artifact,stream_start=row['start_offset'],concat_start=len(body),concat_end=len(body)+len(part),sha256=fact['sha256']))
            body+=part;offset+=len(part);complete=complete and p['capture_complete'] and p['retained_size']==p['observed_size']
        return body,segments,complete

    @staticmethod
    def _frame_proof(frame,segments):
        ranges=[]
        for part in segments:
            start=max(frame.start,part['concat_start']);end=min(frame.end,part['concat_end'])
            if start<end:ranges.append(dict(artifact_id=part['artifact_id'],start=start-part['concat_start'],end=end-part['concat_start'],stream_start=part['stream_start']+start-part['concat_start']))
        if sum(r['end']-r['start'] for r in ranges)!=frame.end-frame.start:raise AuthorityRefused('MCP_FRAME_WITNESS_INCOMPLETE')
        return dict(start=frame.start,end=frame.end,sha256=frame.sha256,ranges=ranges,event_id=frame.event_id)

    def exchange_result(self,run,holder,epoch,data):
        data=self._data('exchange_result',data)
        with self.lock,self.migration.guard('settle_usage',run),self.store._tx() as db:
            row=db.execute('SELECT * FROM native_mcp_exchanges WHERE exchange_id=? AND run_id=?',(data['exchange_id'],run)).fetchone()
            if not row:raise AuthorityRefused('MCP_EXCHANGE_UNKNOWN')
            xp=json.loads(row['payload']);session,sp,start,c=self._session(db,run,row['session_id']);self._original(db,run,holder,epoch,xp['binding'],cleanup=True)
            old=self._receipt(db,run,'exchange_result',data)
            if old:return old
            if row['state']!='CLAIMED':raise AuthorityRefused('MCP_ORIGINAL_EXCHANGE_CLAIM_REQUIRED')
            claim=db.execute('SELECT claim_id FROM native_mcp_claims WHERE object_id=?',(row['exchange_id'],)).fetchone()
            source=session['claim_id'] if c['transport']=='stdio' else claim[0]
            stream='stdout' if c['transport']=='stdio' else 'http_body'
            artifact_ids=data.get('body_artifact_ids',[])
            if c['transport']=='stdio':
                for artifact in artifact_ids:
                    registered=db.execute('SELECT session_id,source_claim_id,stream FROM native_mcp_raw_chunks WHERE artifact_id=? AND run_id=?',(artifact,run)).fetchone()
                    if not registered or tuple(registered)!=(session['session_id'],source,stream):raise AuthorityRefused('MCP_RAW_ORIGINAL_STREAM_REQUIRED')
                # Only Core original registrations decide continuous prefix and
                # frame boundaries. The Host cannot authorize by reserializing
                # or filtering server messages from a lifetime byte stream.
                artifact_ids=[r['artifact_id'] for r in db.execute('SELECT artifact_id,payload FROM native_mcp_raw_chunks WHERE source_claim_id=? AND stream=? ORDER BY start_offset',(source,stream)) if not json.loads(r['payload'])['alias']]
            body,segments,complete=self._raw(db,run,session['session_id'],source,stream,artifact_ids)
            protocol=json.loads(session['protocol']);headers={};transfer=False;protocol_valid=True
            try:
                if c['transport']=='streamable_http':
                    request,_,request_complete=self._raw(db,run,session['session_id'],source,'http_request',[data['request_artifact_id']] if data.get('request_artifact_id') else [])
                    raw_headers,_,header_complete=self._raw(db,run,session['session_id'],source,'http_headers',[data['header_artifact_id']] if data.get('header_artifact_id') else [])
                    headers=_http_headers(raw_headers,data.get('status'))
                    if request!=bytes.fromhex(xp['wire_hex']) or data.get('actual_endpoint')!=c['endpoint']:raise AuthorityRefused('MCP_EXACT_TRANSFER_CHANGED')
                    transfer=bool(request_complete and header_complete and complete and data['transfer_eof'])
                    content_type=headers.get('content-type','').split(';',1)[0].strip().lower()
                    if data['status']==200 and content_type=='application/json':
                        message=parse_json(body,max_bytes=c['limits']['max_frame_bytes'])
                        from .native_mcp_protocol import SseFrame,SseResult
                        parsed=SseResult((SseFrame(0,len(body),hashlib.sha256(body).hexdigest(),None,message),),len(body))
                    elif data['status']==200 and content_type=='text/event-stream':parsed=parse_sse(body,max_frame_bytes=c['limits']['max_frame_bytes'])
                    elif data['status'] in (202,204,405) and not body or 400<=data['status']<=599:parsed=parse_sse(b'')
                    else:raise ValueError('MCP_HTTP_RESPONSE_SHAPE')
                else:parsed=parse_stdio(body,max_frame_bytes=c['limits']['max_frame_bytes'])
                if c['transport']=='stdio':
                    outgoing,_,sent_complete=self._raw(db,run,session['session_id'],claim[0],'stdin',[data['request_artifact_id']] if data.get('request_artifact_id') else [])
                    if outgoing!=bytes.fromhex(xp['wire_hex']):raise AuthorityRefused('MCP_EXACT_STDIO_SEND_CHANGED')
                    transfer=sent_complete and data['transfer_eof']
                protocol_state='PARSED'
            except ValueError:
                parsed=parse_sse(b'');protocol_state='INVALID_OR_INCOMPLETE';protocol_valid=False
            frame_proofs=[];server_requests=[];reply=None
            review=self.reviews.get(start['resource_key'])
            list_changed=False
            for frame in parsed.frames:
                proof=self._frame_proof(frame,segments);frame_proofs.append(proof)
                absolute_start=proof['ranges'][0]['stream_start'] if proof['ranges'] else 0
                absolute_end=absolute_start+frame.end-frame.start
                prior_frame=db.execute('SELECT sha256,payload FROM native_mcp_frames WHERE source_claim_id=? AND stream=? AND absolute_start=? AND absolute_end=?',(source,stream,absolute_start,absolute_end)).fetchone()
                if prior_frame and prior_frame['sha256']!=frame.sha256:raise AuthorityRefused('MCP_ORIGINAL_FRAME_CHANGED')
                original_frame=prior_frame is None
                if original_frame:db.execute('INSERT INTO native_mcp_frames VALUES(?,?,?,?,?,?,?)',(source,stream,absolute_start,absolute_end,frame.sha256,session['session_id'],_json(proof)))
                if not frame.message:continue
                for index,message in enumerate(messages(frame.message)):
                    m=message.value
                    if message.kind=='response' and m.get('id')==xp['rpc_id']:
                        if reply is not None:raise AuthorityRefused('MCP_DUPLICATE_RPC_REPLY')
                        reply=m
                    elif (review is not None and original_frame and message.kind=='notification'
                          and m['method']=='notifications/tools/list_changed'):
                        list_changed=True
                    elif message.kind=='request' and original_frame and review is None:
                        count=db.execute('SELECT COUNT(*) FROM native_mcp_server_requests WHERE session_id=?',(session['session_id'],)).fetchone()[0]
                        if count>=c['limits']['max_exchanges']:
                            protocol_state='SERVER_REQUEST_LIMIT';db.execute('UPDATE tasks SET halted=1 WHERE task_id=?',(sp['binding']['task_id'],));continue
                        ref=_opaque('mcp-server-request');payload=dict(message=m,frame=proof,batch_index=index,source_claim_id=source)
                        db.execute('INSERT INTO native_mcp_server_requests VALUES(?,?,?,?,?,NULL)',(ref,run,session['session_id'],row['exchange_id'],_json(payload)))
                        server_requests.append(dict(server_request_ref=ref,method=m['method'],response=self._server_reply(c,m)))
            request=xp['request'];method=request.get('method');kind=request['message_kind']
            rpc_complete=reply is not None
            local_identity=sp['core_instance']==self.instance and sp['runtime_instance']==self.runtime_instance_id
            if method=='initialize' and reply and 'result' in reply:
                result=reply['result']
                if (_initialize_result(result) and review is not None
                        and (result['serverInfo']['name'],result['serverInfo']['version'])
                        != (review['server_name'],review['server_version'])):
                    protocol_state='MCP_SERVER_IDENTITY_DRIFT'
                elif _initialize_result(result) and protocol_valid and transfer:
                    protocol.update(phase='INITIALIZE_REPLIED',capabilities=result['capabilities'])
                    protocol_state='INITIALIZE_REPLIED'
                    if 'mcp-session-id' in headers:protocol['session_id']=headers['mcp-session-id']
                else:protocol_state='PROTOCOL_VERSION_OR_CAPABILITIES_REFUSED'
            elif method=='notifications/initialized' and protocol_valid and transfer and (c['transport']=='stdio' or data['status']==202 and not body):
                protocol['phase']='READY';db.execute("UPDATE native_mcp_sessions SET state='READY' WHERE session_id=?",(session['session_id'],))
                protocol_state='READY'
            elif review is not None and method=='tools/list':
                protocol.pop('review_expires_at',None)
                candidate=reply.get('result') if reply and protocol_valid and transfer else None
                try:
                    listed=reviewed_tool_list(candidate,schema_digest=_digest)
                    if listed!=review['tools']:
                        raise ValueError('MCP_TOOL_LIST_DRIFT')
                except (TypeError,OverflowError):
                    protocol_state='MCP_SCHEMA_UNSUPPORTED'
                except ValueError as exc:
                    protocol_state=str(exc)
                else:
                    protocol['review_expires_at']=(self.store.clock()+timedelta(seconds=review['ttl_seconds'])).isoformat()
                    protocol_state='MCP_REVIEWED_LIST_BOUND'
            elif review is not None and method=='ping':
                if protocol_valid and transfer and reply and reply.get('result')=={}:
                    protocol_state='MCP_PING_HEALTHY'
                else:
                    protocol.pop('review_expires_at',None)
                    protocol_state='MCP_PING_FAILED'
            elif request['operation']=='get_events' and data.get('status')==405:protocol_state='GET_UNSUPPORTED_405'
            elif request['operation']=='delete_session' and data.get('status')==405:protocol_state='DELETE_UNSUPPORTED_405'
            if c['transport']=='streamable_http' and data.get('status')==404 and protocol.get('session_id'):
                protocol.update(phase='SESSION_EXPIRED');protocol_state='SESSION_EXPIRED_REQUIRES_NEW_AUTHORIZED_STARTUP'
                db.execute("UPDATE native_mcp_sessions SET state='RESET_REQUIRED' WHERE session_id=?",(session['session_id'],))
            if review is not None and c['transport']=='streamable_http' and 300<=data.get('status',0)<400:
                protocol.pop('review_expires_at',None)
                protocol_state='MCP_HTTP_REDIRECT_REFUSED'
            if list_changed:
                protocol.pop('review_expires_at',None)
                protocol_state='MCP_TOOL_LIST_CHANGED'
            db.execute('UPDATE native_mcp_sessions SET protocol=? WHERE session_id=?',(_json(protocol),session['session_id']))
            result=dict(state='OBSERVED',run_id=run,session_id=session['session_id'],exchange_id=row['exchange_id'],protocol_state=protocol_state,frames=frame_proofs,server_requests=server_requests,rpc_response=reply)
            fact=dict(exchange_id=row['exchange_id'],request_sha256=xp['wire_sha256'],frames=frame_proofs,reply=reply,transfer_complete=transfer,status=data.get('status'),transfer_eof=data['transfer_eof'],capture_complete=complete,tail_start=parsed.tail_start,retained_bytes=len(body),core_instance=sp['core_instance'],runtime_instance=sp['runtime_instance'],actual_wall_seconds=self._wall(db,xp['binding']))
            if not xp['handshake']:
                known=local_identity and protocol_valid and (transfer and (kind!='request' or rpc_complete or request['operation'] in ('get_events','delete_session') or data.get('status',0)>=400) if c['transport']=='streamable_http' else transfer and (rpc_complete and xp['binding']['scope']=='echo_no_workspace' or xp['binding']['scope']=='stdio_exact_transfer' and (kind!='request' or rpc_complete)))
                # A 202 empty notification proves the original bounded send,
                # never remote application/goal completion.
                if c['transport']=='streamable_http' and kind=='notification':known=local_identity and protocol_valid and transfer and (data['status']==202 and not body or data['status']>=400)
                intent=self._begin_completion(db,run,holder,epoch,xp['binding'],fact,known)
                result.update(invocation_id=xp['binding']['action']['invocation_id'],completion_nonce=intent['nonce'],state='PENDING')
            db.execute('UPDATE native_mcp_exchanges SET state=?,result=? WHERE exchange_id=?',('DONE',_json(result),row['exchange_id']))
            if xp['handshake'] and c['transport']=='streamable_http':
                protocol['startup_transfer_complete']=transfer
                db.execute('UPDATE native_mcp_sessions SET protocol=? WHERE session_id=?',(_json(protocol),session['session_id']))
            self._receipt(db,run,'exchange_result',data,result)
        if not xp['handshake']:
            receipt=self.recover_completion(run,holder,epoch,dict(idempotency_key='auto-'+intent['nonce'],invocation_id=xp['binding']['action']['invocation_id'],completion_nonce=intent['nonce']))
            return dict(result,**{k:receipt[k] for k in ('state','effect_closed','reservation_held')})
        return result

    def _begin_completion(self,db,run,holder,epoch,b,fact,known):
        self._original(db,run,holder,epoch,b,cleanup=True);seam,_=self._authorization(db,run,b)
        origin=self._origin(seam.store.path);raw_origin=self._origin(self.acceptance.root)
        payload=dict(binding=b,fact=fact,fact_digest=_digest(fact),legacy_origin=origin,raw_origin=raw_origin,target='KNOWN' if known and b['scope']!='unproven_workspace' else 'UNKNOWN')
        old=db.execute('SELECT * FROM native_mcp_completion_intents WHERE invocation_id=?',(b['action']['invocation_id'],)).fetchone()
        if old:
            if old['payload']!=_json(payload):raise AuthorityRefused('MCP_NAMED_FACT_CONFLICT')
            return dict(payload,nonce=old['nonce'])
        nonce=uuid.uuid4().hex;intent=dict(payload,nonce=nonce)
        record(db,run,b['action']['invocation_id'],b['action']['reservation_id'],'PENDING',dict(mcp_named=intent))
        db.execute("INSERT INTO native_mcp_completion_intents VALUES(?,?,?,?,?,'PENDING',NULL,NULL)",(b['action']['invocation_id'],run,b['action']['reservation_id'],_json(payload),nonce))
        return intent

    @staticmethod
    def _canonical(intent):return 'MCP_NATIVE_V1:'+_digest(intent)

    @staticmethod
    def _origin(path):
        if path is None:raise AuthorityRefused('MCP_ORIGINAL_STORAGE_REQUIRED')
        path=Path(path)
        for part in (path,*path.parents):
            if part.is_symlink() or (hasattr(part,'is_junction') and part.is_junction()):raise AuthorityRefused('MCP_ORIGIN_LINK_REFUSED')
        stat=path.stat()
        return dict(path=str(path.resolve()),device=str(stat.st_dev),file_id=str(stat.st_ino))

    @staticmethod
    def _row_commitment(row):
        return {key:row[key] for key in ('invocation_id','run_id','tool','effect_class','args_digest','authorization_decision','state','outcome','outcome_reason')}

    def _observation(self,intent):
        b=intent['binding'];known=intent['target']=='KNOWN';scope=b['scope']
        no_dispatch='no_dispatch' in intent['fact']
        if no_dispatch:scope='core_unclaimed_no_dispatch'
        status=ObservationStatus.SUCCEEDED if known else ObservationStatus.OUTCOME_UNKNOWN
        if known and scope=='stdio_owned_lifetime' and intent['fact']['exit_code']!=0:status=ObservationStatus.FAILED
        if known and scope=='http_exact_transfer' and intent['fact'].get('status',0)>=400:status=ObservationStatus.FAILED
        return Observation(invocation_id=b['action']['invocation_id'],tool=b['action']['action'],status=status,side_effect_outcome=(SideEffectOutcome.NONE if scope in ('echo_no_workspace','core_unclaimed_no_dispatch') else SideEffectOutcome.APPLIED) if known else SideEffectOutcome.UNKNOWN,data=dict(operation_scope=scope,remote_goal_state='UNPROVEN',binding_digest=b['action']['binding_digest'],fact_digest=intent['fact_digest'],completion_nonce=intent['nonce'],canonical_reason=self._canonical(intent)),evidence_refs=[],affected_files=[],truncated=not known)

    def recover_completion(self,run,holder,epoch,data):
        data=self._data('recover_completion',data)
        # Lock original Core owner and binding BEFORE any legacy row or
        # Observation write. The two DBs cannot commit atomically: PENDING is
        # durable and recovery repairs only this exact nonce and original fact.
        with self.lock,self.migration.guard('settle_usage',run),self.store._tx() as db:
            row=db.execute('SELECT * FROM native_mcp_completion_intents WHERE invocation_id=? AND run_id=?',(data['invocation_id'],run)).fetchone()
            if not row or row['nonce']!=data['completion_nonce']:raise AuthorityRefused('MCP_ORIGINAL_COMPLETION_REQUIRED')
            intent=dict(json.loads(row['payload']),nonce=row['nonce']);b=intent['binding']
            self._original(db,run,holder,epoch,b,cleanup=True)
            stored=db.execute('SELECT payload FROM native_mcp_bindings WHERE invocation_id=?',(data['invocation_id'],)).fetchone()
            if not stored or stored[0]!=_json(b):raise AuthorityRefused('MCP_NAMED_BINDING_CHANGED')
            seam,legacy_row=self._authorization(db,run,b)
            if self._origin(seam.store.path)!=intent['legacy_origin']:raise AuthorityRefused('MCP_ORIGINAL_LEGACY_ORIGIN_CHANGED')
            if row['phase']=='DONE':return dict(json.loads(row['receipt']),receipt_only=True)
            no_dispatch='no_dispatch' in intent['fact']
            if no_dispatch:self._verify_no_dispatch(db,b,intent['fact']['no_dispatch'])
            reason=self._canonical(intent);outcome='OUTCOME_UNKNOWN' if intent['target']=='UNKNOWN' else 'not_applied' if b['scope']=='echo_no_workspace' or no_dispatch else 'applied'
            target_state='AWAITING_HUMAN' if intent['target']=='UNKNOWN' else 'SETTLED'
            if legacy_row['state'] in ('SETTLED','AWAITING_HUMAN'):
                if (legacy_row['state'],legacy_row['outcome'],legacy_row['outcome_reason'])!=(target_state,outcome,reason):raise AuthorityRefused('MCP_REAL_LEGACY_COMMITMENT_CONFLICT')
            else:
                lifecycle=seam._lifecycle_from_row(legacy_row)
                if no_dispatch:
                    if lifecycle.state is not SettlementState.INTENT_RECORDED or lifecycle.executed:raise AuthorityRefused('MCP_NO_DISPATCH_LEGACY_NOT_PENDING')
                    # Private named adapter: execution never happened. Do not
                    # fabricate EXECUTING/exit/PID merely to satisfy a generic
                    # settlement seam whose body is intentionally untyped.
                    lifecycle=lifecycle.model_copy(update=dict(state=SettlementState.SETTLED,executed=False,outcome='not_applied',outcome_reason=reason))
                else:
                    if lifecycle.state is SettlementState.INTENT_RECORDED:lifecycle.record_execution_started()
                    lifecycle.record_settlement(outcome,reason=reason)
                seam.store.record_tool_invocation(run,lifecycle,correlation_id='mcp-native-v1')
            observation=self._observation(intent).model_dump(mode='json')
            observations=[e['payload'] for e in seam.store.events(run) if e['event_type']=='OBSERVATION' and e['payload'].get('invocation_id')==data['invocation_id']]
            if observations:
                if observations!=[observation]:raise AuthorityRefused('MCP_REAL_OBSERVATION_CONFLICT')
            else:seam.store.record_observation(run,Observation.model_validate(observation))
            committed=seam._authorization_row(run,data['invocation_id'])
            actual_observations=[e['payload'] for e in seam.store.events(run) if e['event_type']=='OBSERVATION' and e['payload'].get('invocation_id')==data['invocation_id']]
            if (committed['state'],committed['outcome'],committed['outcome_reason'])!=(target_state,outcome,reason) or actual_observations!=[observation]:raise AuthorityRefused('MCP_REAL_COMMITMENT_CONFLICT')
            proof=dict(version=1,legacy_origin=intent['legacy_origin'],row_digest=_digest(self._row_commitment(committed)),observation_digest=_digest(observation),completion_nonce=row['nonce'],fact_digest=intent['fact_digest'],canonical_reason=reason)
            fact=_json(dict(mcp_named=intent))
            if db.execute("UPDATE native_completion_finality SET state=? WHERE invocation_id=? AND run_id=? AND reservation_id=? AND state='PENDING' AND fact=?",(intent['target'],data['invocation_id'],run,row['reservation_id'],fact)).rowcount!=1:raise AuthorityRefused('MCP_FINALITY_CAS_CONFLICT')
            known=intent['target']=='KNOWN'
            receipt=dict(state=intent['target'],run_id=run,invocation_id=data['invocation_id'],reservation_id=row['reservation_id'],completion_nonce=row['nonce'],effect_closed=known,reservation_held=not known,receipt_only=True)
            if known:db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=? AND run_id=? AND reservation_id=?',(data['invocation_id'],run,row['reservation_id']))
            if db.execute("UPDATE native_mcp_completion_intents SET phase='DONE',receipt=?,proof=? WHERE invocation_id=? AND phase='PENDING' AND nonce=?",(_json(receipt),_json(proof),data['invocation_id'],row['nonce'])).rowcount!=1:raise AuthorityRefused('MCP_COMPLETION_CAS_CONFLICT')
            if no_dispatch:db.execute("UPDATE native_mcp_slots SET state='RELEASED' WHERE invocation_id=? AND state='REVOKED'",(data['invocation_id'],))
            return self._receipt(db,run,'recover_completion',data,receipt)

    @staticmethod
    def _verify_no_dispatch(db,b,proof):
        a=b['action']
        sealed=db.execute('SELECT * FROM native_mcp_no_dispatch_proofs WHERE invocation_id=? AND run_id=?',(a['invocation_id'],b['run_id'])).fetchone()
        if not sealed or sealed['payload']!=_json(proof):raise AuthorityRefused('MCP_SEALED_NO_DISPATCH_REQUIRED')
        if db.execute('SELECT 1 FROM native_mcp_claims WHERE object_id=?',(sealed['object_id'],)).fetchone():raise AuthorityRefused('MCP_NO_DISPATCH_CLAIM_CONFLICT')
        control=db.execute('SELECT * FROM native_mcp_contract_control WHERE resource_key=?',(proof['resource_key'],)).fetchone()
        if not control or control['generation']<proof['cutoff_generation'] or control['generation']==b['enabled_generation']:raise AuthorityRefused('MCP_NO_DISPATCH_CUTOFF_REQUIRED')
        slot=db.execute('SELECT * FROM native_mcp_slots WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
        if slot and (slot['state'] not in ('REVOKED','RELEASED') or slot['nonce']!=proof['slot_nonce'] or slot['attempt_id']!=b['attempt_id']):raise AuthorityRefused('MCP_NO_DISPATCH_SLOT_CONFLICT')

    def terminal(self,run,holder,epoch,data):
        data=self._data('terminal',data)
        with self.lock,self.migration.guard('settle_usage',run),self.store._tx() as db:
            session,p,named,c=self._session(db,run,data['session_id']);self._original(db,run,holder,epoch,p['binding'],cleanup=True)
            old=self._receipt(db,run,'terminal',data)
            if old:return old
            if data['attempt_id']!=p['binding']['attempt_id'] or data.get('process_ref')!=p['process_ref']:raise AuthorityRefused('MCP_TERMINAL_ORIGINAL_PRODUCER_REQUIRED')
            rows=db.execute("SELECT * FROM native_mcp_raw_sources WHERE run_id=? AND reservation_id=? AND stream!='stdin'",(run,p['binding']['action']['reservation_id'])).fetchall()
            streams={r['stream']:dict(r) for r in rows}
            fresh_instance=p['core_instance']==self.instance and p['runtime_instance']==self.runtime_instance_id
            known=fresh_instance and data['reclaimed'] and (c['transport']=='streamable_http' and data['stop_reason']=='connection_closed' or c['transport']=='stdio' and data['stop_reason']=='normal_exit' and type(data.get('exit_code')) is int and data['stdout_eof'] and data['stderr_eof'] and set(streams)=={'stdout','stderr'} and not any(r['lost'] for r in rows))
            if c['transport']=='stdio':known=known and streams.get('stdout',{}).get('observed',-1)>=session['observed_stdout'] and streams.get('stderr',{}).get('observed',-1)>=session['observed_stderr']
            if c['transport']=='streamable_http':
                # Local session identity has no remote process/OS semantics.
                active=db.execute("SELECT COUNT(*) FROM native_mcp_exchanges WHERE session_id=? AND state IN ('PLANNED','CLAIMED')",(session['session_id'],)).fetchone()[0]
                known=known and active==0 and json.loads(session['protocol']).get('startup_transfer_complete') is True
            wall=self._wall(db,p['binding'])
            fact=dict(data,raw_streams=streams,core_instance=p['core_instance'],runtime_instance=p['runtime_instance'],actual_wall_seconds=wall)
            floor=max(session['observed_stdout']+session['observed_stderr'],sum(r['observed'] for r in rows));overrun=self._overrun(db,p['binding'],floor,wall=wall) or floor>c['limits']['max_raw_bytes'] or wall>c['limits']['max_lifetime_s']
            if overrun:db.execute('UPDATE tasks SET halted=1 WHERE task_id=?',(p['binding']['task_id'],))
            intent=self._begin_completion(db,run,holder,epoch,p['binding'],fact,known)
            state='KNOWN_RECLAIMED' if intent['target']=='KNOWN' else 'UNKNOWN'
            db.execute('UPDATE native_mcp_sessions SET state=? WHERE session_id=?',(state,session['session_id']))
            db.execute('UPDATE native_mcp_slots SET state=? WHERE plan_id=?',(state,session['plan_id']))
            result=dict(state='PENDING',run_id=run,session_id=session['session_id'],invocation_id=p['binding']['action']['invocation_id'],completion_nonce=intent['nonce'],output_bytes_floor=floor,wall_seconds_floor=wall,overrun=overrun,halted=overrun)
            self._receipt(db,run,'terminal',data,result)
        receipt=self.recover_completion(run,holder,epoch,dict(idempotency_key='auto-'+intent['nonce'],invocation_id=p['binding']['action']['invocation_id'],completion_nonce=intent['nonce']))
        return dict(result,**{k:receipt[k] for k in ('state','effect_closed','reservation_held')})

    def _control(self,run,holder,epoch,data,revoke):
        op='revoke' if revoke else 'control';data=self._data(op,data)
        key=_json([data['extension_id'],data['resource_id']])
        cleanups=[];releases=[]
        with self.lock,self.migration.guard('settle_usage' if revoke else 'authorize_action',run),self.store._tx() as db:
            self.store._run(db,run,holder,epoch,settlement=revoke)
            old=self._receipt(db,run,op,data)
            if old:
                result=old
                if not revoke:return old
            else:result=None
            if key not in self.contracts:raise AuthorityRefused('MCP_RESOURCE_UNKNOWN')
            control=db.execute('SELECT * FROM native_mcp_contract_control WHERE resource_key=?',(key,)).fetchone()
            if not old:
                if control['generation']!=data['expected_enabled_generation']:raise AuthorityRefused('MCP_CONTROL_GENERATION_CONFLICT')
                if not revoke:self._measure(self.contracts[key])
                db.execute('UPDATE native_mcp_contract_control SET enabled=?,generation=generation+1 WHERE resource_key=?',(0 if revoke else 1,key))
                if revoke:db.execute("UPDATE native_mcp_slots SET state='REVOKED' WHERE plan_id IN (SELECT plan_id FROM native_mcp_bindings WHERE resource_key=?) AND state IN ('PLANNED','WAIT_EXACT','GRANTED')",(key,))
            if revoke:
                for row in db.execute("SELECT b.*,s.nonce FROM native_mcp_bindings b JOIN native_mcp_slots s ON s.plan_id=b.plan_id WHERE b.resource_key=? AND b.run_id=? AND s.state IN ('REVOKED','RELEASED')",(key,run)).fetchall():
                    b=json.loads(row['payload']);a=b['action']
                    if b['holder']!=holder:continue
                    self.store._run(db,run,holder,b['owner_epoch'],settlement=True)
                    if db.execute('SELECT 1 FROM native_mcp_claims WHERE object_id=?',(row['plan_id'],)).fetchone():continue
                    res=self.store._bound_reservation(db,a['reservation_id'],run)
                    if res['owner_epoch']!=b['owner_epoch'] or res['settlement']:continue
                    prior_proof=db.execute('SELECT payload FROM native_mcp_no_dispatch_proofs WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
                    if old and not prior_proof:continue
                    proof=json.loads(prior_proof[0]) if prior_proof else dict(resource_key=key,object_id=row['plan_id'],slot_nonce=row['nonce'],attempt_id=b['attempt_id'],reservation_started=res['started'],claim_count=0,cutoff_generation=control['generation']+1,original_enabled_generation=b['enabled_generation'])
                    db.execute('INSERT INTO native_mcp_no_dispatch_proofs VALUES(?,?,?,?) ON CONFLICT(invocation_id) DO NOTHING',(a['invocation_id'],run,row['plan_id'],_json(proof)))
                    if not res['started']:
                        # Only this branch can use the existing unstarted
                        # release path. STARTED/CONSUMED/UNKNOWN never enter it.
                        db.execute("UPDATE native_mcp_slots SET state='RELEASED' WHERE plan_id=? AND state='REVOKED'",(row['plan_id'],));releases.append(b)
                        continue
                    approval=db.execute('SELECT status FROM exact_approvals WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
                    if not approval or approval['status']!='CONSUMED':continue
                    try:_,legacy_row=self._authorization(db,run,b)
                    except AuthorityRefused:continue
                    pending=db.execute('SELECT payload,nonce FROM native_mcp_completion_intents WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
                    if pending:
                        intent=dict(json.loads(pending[0]),nonce=pending[1])
                        if intent['fact'].get('no_dispatch')!=proof:raise AuthorityRefused('MCP_NO_DISPATCH_FACT_CONFLICT')
                    else:
                        if legacy_row['state']!='INTENT_RECORDED':continue
                        fact=dict(no_dispatch=proof,actual_wall_seconds=self._wall(db,b))
                        intent=self._begin_completion(db,run,holder,b['owner_epoch'],b,fact,True)
                    cleanups.append((b,intent))
            if result is None:result=self._receipt(db,run,op,data,dict(state='DISABLED' if revoke else 'ENABLED',run_id=run,enabled_generation=control['generation']+1))
        for b in releases:
            a=b['action'];zero=dict(requests=0,tool_calls=0,tokens=0,output_bytes=0,wall_seconds=0)
            # Actual DAS verifies original holder/epoch and unstarted fact.
            with self.store._tx() as db:effect=db.execute('SELECT 1 FROM effect_bindings WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
            if effect:
                # Existing frozen no-dispatch refusal closes effect+budget in
                # its one transaction, only after our sealed unstarted proof.
                self.store.denied_effect(a['invocation_id'],run,holder,b['owner_epoch'])
            else:self.store.settle(a['reservation_id'],run,holder,b['owner_epoch'],actual=zero,outcome_certainty='known',release=True)
            with self.store._tx() as db:
                self.store._run(db,run,holder,b['owner_epoch'],settlement=True)
                self._verify_no_dispatch(db,b,json.loads(db.execute('SELECT payload FROM native_mcp_no_dispatch_proofs WHERE invocation_id=?',(a['invocation_id'],)).fetchone()[0]))
                effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
                if effect:
                    if effect['content']!=_json(_content(a)):raise AuthorityRefused('MCP_EFFECT_BINDING_CHANGED')
                    db.execute('UPDATE effect_bindings SET settled=1 WHERE invocation_id=?',(a['invocation_id'],))
        for b,intent in cleanups:
            a=b['action']
            self.recover_completion(run,holder,b['owner_epoch'],dict(idempotency_key='no-dispatch-'+intent['nonce'],invocation_id=a['invocation_id'],completion_nonce=intent['nonce']))
            actual=dict(requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=intent['fact']['actual_wall_seconds'])
            self.store.settle(a['reservation_id'],run,holder,b['owner_epoch'],actual=actual,outcome_certainty='known',release=False)
        return result

    def control(self,run,holder,epoch,data):return self._control(run,holder,epoch,data,False)
    def revoke(self,run,holder,epoch,data):return self._control(run,holder,epoch,data,True)

    @staticmethod
    def is_named(db,run,invocation):
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE name='native_mcp_bindings'").fetchone()
        return bool(exists and db.execute('SELECT 1 FROM native_mcp_bindings WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone())

    @staticmethod
    def known_usage(db,run,reservation):
        rows=db.execute('SELECT * FROM native_mcp_bindings WHERE run_id=? AND reservation_id=?',(run,reservation)).fetchall()
        for binding_row in rows:
            reader=None
            try:
                invocation=binding_row['invocation_id'];b=json.loads(binding_row['payload']);a=b['action']
                row=db.execute('SELECT * FROM native_mcp_completion_intents WHERE invocation_id=?',(invocation,)).fetchone()
                fence=db.execute('SELECT * FROM native_completion_finality WHERE invocation_id=?',(invocation,)).fetchone()
                effect=db.execute('SELECT * FROM effect_bindings WHERE invocation_id=?',(invocation,)).fetchone()
                if not row:
                    sealed=db.execute('SELECT payload FROM native_mcp_no_dispatch_proofs WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
                    res=db.execute('SELECT * FROM reservations WHERE reservation_id=? AND run_id=?',(reservation,run)).fetchone()
                    if sealed and res and not res['started'] and res['settlement']:
                        NativeMcpService._verify_no_dispatch(db,b,json.loads(sealed[0]));usage=json.loads(res['settlement'])
                        if usage['outcome_certainty']=='known' and usage['released'] is True and all(type(v) is int and v==0 for v in usage['actual'].values()) and (not effect or effect['settled']):continue
                    raise AuthorityRefused('MCP_COMPLETION_UNKNOWN')
                if not fence or not effect or not row['proof'] or not row['receipt']:raise AuthorityRefused('MCP_COMPLETION_UNKNOWN')
                p=json.loads(row['payload']);proof=json.loads(row['proof']);receipt=json.loads(row['receipt']);intent=dict(p,nonce=row['nonce'])
                if (row['phase'],p['target'],fence['state'],receipt['state'],effect['settled'])!=('DONE','KNOWN','KNOWN','KNOWN',1):raise AuthorityRefused('MCP_COMPLETION_UNKNOWN')
                if p['binding']!=b or p['fact_digest']!=_digest(p['fact']) or fence['fact']!=_json(dict(mcp_named=intent)) or (row['run_id'],fence['run_id'],effect['run_id'])!=(run,)*3 or (row['reservation_id'],fence['reservation_id'],effect['reservation_id'])!=(reservation,)*3 or effect['content']!=_json(_content(a)):raise AuthorityRefused('MCP_COMPLETION_BINDING_CHANGED')
                original=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
                if not original:raise AuthorityRefused('MCP_ORIGINAL_RESOURCE_INTENT_REQUIRED')
                original=json.loads(original[0]);NativeMcpService._resource_original(db,b,original)
                reason=NativeMcpService._canonical(intent)
                if proof['completion_nonce']!=row['nonce'] or proof['fact_digest']!=p['fact_digest'] or proof['canonical_reason']!=reason or proof['legacy_origin']!=p['legacy_origin']:raise AuthorityRefused('MCP_COMPLETION_COMMITMENT_CHANGED')
                path=Path(p['legacy_origin']['path'])
                if NativeMcpService._origin(path)!=p['legacy_origin']:raise AuthorityRefused('MCP_ORIGINAL_LEGACY_ORIGIN_CHANGED')
                reader=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True);reader.row_factory=sqlite3.Row
                legacy=reader.execute('SELECT * FROM tool_invocations WHERE invocation_id=? AND run_id=?',(invocation,run)).fetchone()
                if not legacy or _digest(NativeMcpService._row_commitment(legacy))!=proof['row_digest'] or legacy['state']!='SETTLED' or legacy['outcome_reason']!=reason:raise AuthorityRefused('MCP_REAL_LEGACY_COMMITMENT_CONFLICT')
                observations=[json.loads(e[0]) for e in reader.execute("SELECT payload_json FROM events WHERE run_id=? AND event_type='OBSERVATION' ORDER BY sequence",(run,))]
                observations=[e for e in observations if e.get('invocation_id')==invocation]
                if len(observations)!=1 or _digest(observations[0])!=proof['observation_digest'] or observations[0]['data'].get('completion_nonce')!=row['nonce']:raise AuthorityRefused('MCP_REAL_OBSERVATION_CONFLICT')
            except (KeyError,ValueError,TypeError,OSError,sqlite3.Error) as exc:raise AuthorityRefused('MCP_COMPLETION_UNKNOWN') from exc
            finally:
                if reader is not None:reader.close()

    def usage_floor(self,run,reservation):
        with self.store._tx() as db:
            rows=db.execute("SELECT observed FROM native_mcp_raw_sources WHERE run_id=? AND reservation_id=? AND stream!='stdin'",(run,reservation)).fetchall()
            b=db.execute('SELECT payload FROM native_mcp_bindings WHERE run_id=? AND reservation_id=?',(run,reservation)).fetchone()
            if not b:return dict(output_bytes=0,requests=0,tool_calls=0,wall_seconds=0)
            b=json.loads(b[0]);floor=sum(row[0] for row in rows)
            session=db.execute('SELECT observed_stdout,observed_stderr FROM native_mcp_sessions WHERE run_id=? AND plan_id=(SELECT plan_id FROM native_mcp_bindings WHERE reservation_id=?)',(run,reservation)).fetchone()
            if session:floor=max(floor,sum(session))
            done=db.execute('SELECT payload FROM native_mcp_completion_intents WHERE invocation_id=?',(b['action']['invocation_id'],)).fetchone()
            wall=json.loads(done[0])['fact']['actual_wall_seconds'] if done else self._wall(db,b)
            if done and 'no_dispatch' in json.loads(done[0])['fact']:return dict(output_bytes=0,requests=0,tool_calls=1,wall_seconds=wall)
            return dict(output_bytes=floor,requests=1 if b['scope']=='http_exact_transfer' else 0,tool_calls=1,wall_seconds=wall)

    @staticmethod
    def known_projection(db,task,binding_row,completion_row,fence,reservation,effect,run):
        """Finite Owner read-only proof. Missing old rows never acquire trust.

        Owner must additionally require the sealed legacy origin to belong to
        its already qualified original ledger; this method never discovers a
        path, edits history, runs a producer, or imports a replacement fact.
        """
        reader=None
        try:
            if not all((binding_row,completion_row,fence,reservation,effect,run)):return None
            b=json.loads(binding_row['payload']);p=json.loads(completion_row['payload']);receipt=json.loads(completion_row['receipt']);proof=json.loads(completion_row['proof']);a=b['action']
            intent=dict(p,nonce=completion_row['nonce'])
            if (completion_row['phase'],p['target'],fence['state'],receipt['state'],receipt['effect_closed'])!=('DONE','KNOWN','KNOWN','KNOWN',True):return None
            if _json(p['binding'])!=binding_row['payload'] or p['fact_digest']!=_digest(p['fact']) or fence['fact']!=_json(dict(mcp_named=intent)):return None
            if (binding_row['run_id'],completion_row['run_id'],fence['run_id'],reservation['run_id'],effect['run_id'])!=(run['run_id'],)*5:return None
            if (binding_row['invocation_id'],completion_row['invocation_id'],fence['invocation_id'],effect['invocation_id'])!=(a['invocation_id'],)*4:return None
            if (binding_row['reservation_id'],completion_row['reservation_id'],fence['reservation_id'],effect['reservation_id'],reservation['reservation_id'])!=(a['reservation_id'],)*5:return None
            if (b['task_id'],b['workspace_id'],b['authority_revision'],b['engine_generation'],b['holder'],b['owner_epoch'])!=(task['task_id'],task['workspace_id'],run['revision'],run['generation'],run['holder'],run['epoch']):return None
            if b['source_qualification']!=task['qualification'] or not reservation['started'] or not effect['settled'] or effect['content']!=_json(_content(a)):return None
            original=db.execute('SELECT payload FROM resource_intents WHERE invocation_id=? AND run_id=?',(a['invocation_id'],run['run_id'])).fetchone()
            if not original:return None
            original=json.loads(original[0]);NativeMcpService._resource_original(db,b,original)
            reason=NativeMcpService._canonical(intent)
            if proof['completion_nonce']!=completion_row['nonce'] or proof['fact_digest']!=p['fact_digest'] or proof['canonical_reason']!=reason or proof['legacy_origin']!=p['legacy_origin']:return None
            origin=p['legacy_origin'];path=Path(origin['path'])
            if NativeMcpService._origin(path)!=origin:return None
            reader=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True);reader.row_factory=sqlite3.Row
            legacy_row=reader.execute('SELECT * FROM tool_invocations WHERE run_id=? AND invocation_id=?',(run['run_id'],a['invocation_id'])).fetchone()
            if not legacy_row or _digest(NativeMcpService._row_commitment(legacy_row))!=proof['row_digest']:return None
            observation_rows=[json.loads(e[0]) for e in reader.execute("SELECT payload_json FROM events WHERE run_id=? AND event_type='OBSERVATION' ORDER BY sequence",(run['run_id'],))]
            observations=[e for e in observation_rows if e.get('invocation_id')==a['invocation_id']]
            if len(observations)!=1 or _digest(observations[0])!=proof['observation_digest']:return None
            observation=observations[0]
            if (legacy_row['tool'],legacy_row['effect_class'],legacy_row['args_digest'],legacy_row['state'],legacy_row['outcome_reason'])!=(a['action'],a['effect_class'],a['args_digest'],'SETTLED',reason):return None
            if observation['data'].get('completion_nonce')!=completion_row['nonce'] or observation['data'].get('canonical_reason')!=reason or observation['data'].get('fact_digest')!=p['fact_digest']:return None
            if NativeMcpService._origin(p['raw_origin']['path'])!=p['raw_origin']:return None
            scope=b['scope'];fact=p['fact'];session=None;source_ids=[]
            no_dispatch='no_dispatch' in fact
            if no_dispatch:
                NativeMcpService._verify_no_dispatch(db,b,fact['no_dispatch'])
                if fact['no_dispatch']['reservation_started']!=1 or legacy_row['outcome']!='not_applied' or observation['side_effect_outcome']!='NONE':return None
                slot=db.execute('SELECT state FROM native_mcp_slots WHERE invocation_id=?',(a['invocation_id'],)).fetchone()
                if slot is None or slot[0]!='RELEASED':return None
                scope='core_unclaimed_no_dispatch'
            elif scope=='stdio_owned_lifetime':
                session=db.execute('SELECT * FROM native_mcp_sessions WHERE plan_id=?',(binding_row['plan_id'],)).fetchone()
                if not session:return None
                sp=json.loads(session['payload']);slot=db.execute('SELECT * FROM native_mcp_slots WHERE plan_id=?',(binding_row['plan_id'],)).fetchone()
                if not slot or slot['attempt_count']!=1 or session['state']!='KNOWN_RECLAIMED' or slot['state']!='KNOWN_RECLAIMED':return None
                if fact['process_ref']!=sp['process_ref'] or sp['binding']!=b or fact['attempt_id']!=b['attempt_id'] or fact['stop_reason']!='normal_exit' or fact['reclaimed'] is not True or fact['stdout_eof'] is not True or fact['stderr_eof'] is not True or type(fact['exit_code']) is not int:return None
                source_ids=[session['claim_id']]
            elif 'exchange_id' in fact:
                exchange=db.execute('SELECT * FROM native_mcp_exchanges WHERE exchange_id=? AND run_id=?',(fact['exchange_id'],run['run_id'])).fetchone()
                if not exchange or exchange['state']!='DONE':return None
                xp=json.loads(exchange['payload'])
                if xp['binding']!=b or xp['wire_sha256']!=fact['request_sha256']:return None
                claim=db.execute('SELECT * FROM native_mcp_claims WHERE object_id=?',(fact['exchange_id'],)).fetchone()
                if not claim or not json.loads(claim['result'])['sendable']:return None
                if scope in ('echo_no_workspace','stdio_exact_transfer'):
                    if not fact['transfer_complete'] or (scope=='echo_no_workspace' or xp['request']['message_kind']=='request') and (not fact['reply'] or fact['reply']['id']!=xp['rpc_id']) or legacy_row['outcome']!=('not_applied' if scope=='echo_no_workspace' else 'applied'):return None
                    session=db.execute('SELECT * FROM native_mcp_sessions WHERE session_id=?',(exchange['session_id'],)).fetchone()
                    source_ids=[session['claim_id'],claim['claim_id']]
                elif scope=='http_exact_transfer':
                    if not fact['transfer_complete'] or type(fact['status']) is not int or legacy_row['outcome']!='applied':return None
                    source_ids=[claim['claim_id']]
                else:return None
            elif scope=='http_exact_transfer':
                session=db.execute('SELECT * FROM native_mcp_sessions WHERE plan_id=?',(binding_row['plan_id'],)).fetchone()
                if not session or not json.loads(session['protocol']).get('startup_transfer_complete') or fact['stop_reason']!='connection_closed' or fact['reclaimed'] is not True:return None
                source_ids=[r[0] for r in db.execute('SELECT source_claim_id FROM native_mcp_raw_sources WHERE run_id=? AND reservation_id=?',(run['run_id'],a['reservation_id']))]
            else:return None
            if session:
                sp=json.loads(session['payload']);claim=db.execute('SELECT * FROM native_mcp_claims WHERE claim_id=?',(session['claim_id'],)).fetchone()
                if not claim or not json.loads(claim['result'])['sendable'] or sp['core_instance']!=b['core_instance'] or sp['runtime_instance']!=b['runtime_instance']:return None
            # Recheck independently retained original byte fingerprints. Tail
            # summaries do not have independent full hashes and cannot qualify.
            for source_id in set(source_ids):
                for chunk in db.execute('SELECT artifact_id,stream,payload FROM native_mcp_raw_chunks WHERE source_claim_id=?',(source_id,)):
                    cp=json.loads(chunk['payload'])
                    if cp['retained_sha256'] is None:
                        if scope not in ('echo_no_workspace','stdio_exact_transfer'):return None
                        continue
                    stem=hashlib.sha256(chunk['artifact_id'].encode()).hexdigest()
                    raw_path=Path(p['raw_origin']['path'])/'raw'/(stem+'.bin')
                    raw,fingerprint=NativeMcpService._safe_file(raw_path,8388608)
                    if fingerprint['sha256']!=cp['retained_sha256'] or len(raw)!=cp['retained_size']:return None
            if scope=='stdio_owned_lifetime':
                current={r['stream']:dict(r) for r in db.execute("SELECT * FROM native_mcp_raw_sources WHERE source_claim_id=? AND stream IN ('stdout','stderr')",(session['claim_id'],))}
                if current!=fact['raw_streams'] or set(current)!={'stdout','stderr'} or any(v['lost'] for v in current.values()):return None
            usage=json.loads(reservation['settlement']) if reservation['settlement'] else None
            if not usage or usage['outcome_certainty']!='known' or usage['released'] is not False:return None
            raw_floor=db.execute("SELECT COALESCE(SUM(observed),0) FROM native_mcp_raw_sources WHERE run_id=? AND reservation_id=? AND stream!='stdin'",(run['run_id'],a['reservation_id'])).fetchone()[0]
            if session and scope=='stdio_owned_lifetime':raw_floor=max(raw_floor,session['observed_stdout']+session['observed_stderr'])
            required=dict(output_bytes=raw_floor,requests=1 if scope=='http_exact_transfer' else 0,tool_calls=1,wall_seconds=fact['actual_wall_seconds'])
            if any(type(usage['actual'][k]) not in (int,float) or usage['actual'][k]<v for k,v in required.items()):return None
            return dict(scope=scope,legacy_origin=origin,row_digest=proof['row_digest'],observation_digest=proof['observation_digest'],completion_nonce=completion_row['nonce'],output_bytes_floor=raw_floor,wall_seconds_floor=fact['actual_wall_seconds'])
        except (KeyError,TypeError,ValueError,OSError,sqlite3.Error,AuthorityRefused):return None
        finally:
            if reader is not None:reader.close()


def _initialize_result(value):
    if type(value) is not dict or value.get('protocolVersion')!='2025-03-26' or type(value.get('capabilities')) is not dict:return False
    info=value.get('serverInfo')
    if type(info) is not dict or any(type(info.get(k)) is not str or not info[k] or len(info[k])>256 for k in ('name','version')):return False
    if 'instructions' in value and type(value['instructions']) is not str:return False
    # Known capability fields are typed; extension members remain legal data.
    for name in ('logging','prompts','resources','tools','completions','experimental'):
        capability=value['capabilities'].get(name)
        if capability is not None:
            if type(capability) is not dict:return False
            for flag in ('listChanged','subscribe'):
                if flag in capability and type(capability[flag]) is not bool:return False
    return True


def _strict_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate')
        result[key]=value
    return result


def _http_headers(raw,status):
    if len(raw)>65536 or not raw.endswith(b'\r\n\r\n'):raise ValueError('MCP_HTTP_HEADER_INCOMPLETE')
    try:lines=raw.decode('ascii').split('\r\n')
    except UnicodeError as exc:raise ValueError('MCP_HTTP_HEADER_ENCODING') from exc
    first=lines[0].split(' ',2)
    if len(first)<2 or first[0] not in ('HTTP/1.0','HTTP/1.1','HTTP/2') or first[1]!=str(status):raise ValueError('MCP_HTTP_STATUS_CONFLICT')
    headers={}
    for line in lines[1:-2]:
        key,separator,value=line.partition(':');key=key.lower();value=value.strip()
        if not separator or not key or not all(ch.isalnum() or ch=='-' for ch in key) or key in headers or any(ord(ch)<32 or ord(ch)>126 for ch in value):raise ValueError('MCP_HTTP_HEADER_INVALID')
        headers[key]=value
    sid=headers.get('mcp-session-id')
    if sid is not None and (not sid or len(sid)>256 or any(ord(c)<33 or ord(c)>126 for c in sid)):raise ValueError('MCP_HTTP_SESSION_ID_INVALID')
    return headers


def _validate_schema(value,schema,depth=0):
    """Finite reviewed JSON schema subset; unknown validation keywords refuse.

    Host review supplies supported tool schemas. This never infers permissions
    from an untrusted server tools/list schema or model argument.
    """
    if depth>12 or not isinstance(schema,dict):raise AuthorityRefused('MCP_SCHEMA_LIMIT')
    supported={'type','properties','required','additionalProperties','items','enum','const','minimum','maximum','minLength','maxLength','minItems','maxItems','description','title','default'}
    if set(schema)-supported:raise AuthorityRefused('MCP_SCHEMA_UNSUPPORTED')
    types={'object':dict,'array':list,'string':str,'integer':int,'number':(int,float),'boolean':bool,'null':type(None)}
    typ=schema.get('type')
    if typ and (typ not in types or not isinstance(value,types[typ]) or typ in ('integer','number') and isinstance(value,bool)):raise AuthorityRefused('MCP_ARGS_SCHEMA')
    if 'enum' in schema and value not in schema['enum'] or 'const' in schema and value!=schema['const']:raise AuthorityRefused('MCP_ARGS_SCHEMA')
    if isinstance(value,dict):
        properties=schema.get('properties',{})
        if set(schema.get('required',[]))-set(value) or schema.get('additionalProperties',True) is False and set(value)-set(properties):raise AuthorityRefused('MCP_ARGS_SCHEMA')
        for key,item in value.items():
            if key in properties:_validate_schema(item,properties[key],depth+1)
    if isinstance(value,list):
        if not schema.get('minItems',0)<=len(value)<=schema.get('maxItems',1024):raise AuthorityRefused('MCP_ARGS_SCHEMA')
        for item in value:_validate_schema(item,schema.get('items',{}),depth+1)
    if isinstance(value,str) and not schema.get('minLength',0)<=len(value)<=schema.get('maxLength',65536):raise AuthorityRefused('MCP_ARGS_SCHEMA')
    if type(value) in (int,float) and not schema.get('minimum',float('-inf'))<=value<=schema.get('maximum',float('inf')):raise AuthorityRefused('MCP_ARGS_SCHEMA')

