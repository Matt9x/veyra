"""Finite Core SQLite contracts; retained bytes are synthetic HOST_ATTESTED facts.

No Peer, process, network, provider, installed or GUI qualification is claimed.
"""
import hashlib
import json

import pytest
from pydantic import ValidationError

from veritas.native_mcp import (MCP_REQUEST_MODELS, MCP_RESPONSE_MODELS,
    HostMcpContract, McpExchangePlanRequest, McpRevokeRequest)
from veritas.native_mcp_protocol import parse_json, parse_sse, make_message

from datetime import datetime,timezone
from pathlib import Path
import uuid
import os
import shutil
from veritas.durable_authority import DurableAuthorityStore,AuthorityRefused,RESOURCES,_json
from veritas.exact_approval import ExactApprovalService
from veritas.contracts import TaskSpec,PermissionProfileV2,PermissionRule,Capability
from veritas.native_acceptance import NativeAcceptanceService
from veritas.owner_migration import OwnerMigrationService,source_qualification,workspace_identity
from veritas.resource_admission import CoreResourceAdmission
from veritas.store import StateStore
from veritas.state import RunState
from veritas.settlement_seam import EffectSettlement,expected_binding_digest


@pytest.fixture
def actual(tmp_path,request):
    from veritas.native_mcp import NativeMcpService
    root=tmp_path/'workspace';root.mkdir()
    package=root/'package';package.mkdir()
    script=b'fixture executable bytes never executed\n';(package/'server.bin').write_bytes(script)
    resources=[dict(resource_id='m',kind='mcp_stdio_server',path='server.bin',sha256=hashlib.sha256(script).hexdigest())]
    manifest=dict(id='e',version='1',resources=resources)
    (package/'manifest.json').write_text(_json(manifest),encoding='utf-8')
    pkg_digest='sha256:'+hashlib.sha256(_json(dict(manifest=manifest,resources=resources)).encode()).hexdigest()
    spec=TaskSpec.model_validate(dict(task_id='t',repo_root=str(root),request='finite MCP fixture',allowed_paths=['.'],success_conditions=[dict(criterion_id='H',description='review',evidence_method='human_review')]))
    now=datetime(2030,1,1,tzinfo=timezone.utc);store=DurableAuthorityStore(tmp_path/'core.sqlite3',clock=lambda:now)
    profile=PermissionProfileV2(rules=[PermissionRule(capabilities=[Capability.READ,Capability.COMMAND,Capability.NETWORK,Capability.SPAWN_PROCESS],authorization='allow')])
    store.register_task(task_id='t',workspace_id=workspace_identity(root)['workspace_id'],authority_revision=1,engine_generation=1,budget=dict.fromkeys(RESOURCES,10000000),capabilities=['read','command','network','spawn_process'],authority=dict(schema_version=3,admission_id='fixture',spec=spec.model_dump(mode='json')))
    store.acquire_owner('t','h',expires_at='2030-01-01T01:00:00Z');store.bind_run('t','r','h',1)
    qualification=source_qualification('offline_disposable_v05',None,'fixture-schema')
    migration=OwnerMigrationService(tmp_path/'registry.sqlite3',root,qualification,task_id='t',task_store=store.path,engine_generation=1);migration.register_run('r')
    artifact=tmp_path/'artifacts';artifact.mkdir();(artifact/'raw').mkdir()
    acceptance=NativeAcceptanceService(store,spec,artifact)
    core_resources=CoreResourceAdmission(spec,source_qualification=migration.task_qualification)
    legacy=StateStore(tmp_path/'legacy.sqlite3');state=RunState(run_id='r',task_id='t');legacy.create_run(state,spec_digest='fixture')
    seam=EffectSettlement(store=legacy,spec=spec,state=state,workspace_root=root,profile=profile,correlation_id='finite-mcp')
    descriptor=dict(tool_id='mcp_start',host=dict(extension_id='e',resource_id='m'),effect_class='NON_IDEMPOTENT_COMMAND')
    contract=dict(extension_id='e',resource_id='m',startup_action='mcp_start',startup_descriptor=descriptor,package_root=str(package),manifest_path='manifest.json',package_digest=pkg_digest,package_files=resources,transport='stdio',executable=str(package/'server.bin'),executable_sha256=resources[0]['sha256'],argv=[str(package/'server.bin')],cwd=str(root))
    echo_descriptor=dict(tool_id='mcp_echo',host=dict(extension_id='e',resource_id='m'),effect_class='PURE_READ')
    contract['reviewed_tools']=[dict(name='echo',action='mcp_echo',descriptor=echo_descriptor,effect_class='PURE_READ',operation_scope='echo_no_workspace',input_schema=dict(type='object',properties={'text':{'type':'string'}},required=['text'],additionalProperties=False))]
    if getattr(request, 'param', '') == 'formal':
        contract['cwd'] = str(package)
        schema = contract['reviewed_tools'][0]['input_schema']
        descriptor['mcp_review'] = {
            'server_name': 'fixture', 'server_version': '1', 'ttl_seconds': 30,
            'tools': {'echo': hashlib.sha256(_json(schema).encode()).hexdigest()},
        }
    if getattr(request,'param','stdio')=='streamable_http':
        for key in ('executable','executable_sha256','argv','cwd'):contract.pop(key)
        contract.update(transport='streamable_http',endpoint='http://127.0.0.1:12345/mcp',endpoint_policy='numeric_loopback_fixture')
    if getattr(request,'param','stdio')=='bounded_chunks':contract['limits']={'max_chunks':1,'max_spool_bytes':20}
    if getattr(request,'param','stdio')=='quota':contract['limits']={'max_live_sessions':3,'max_total_sessions':2}
    # Use the actual Core producer of security descriptors, never a manually
    # fabricated Runtime wrapper; the Host contract retains its original raw.
    from veritas.zr_abi_v05 import PeerV05
    descriptor_peer=object.__new__(PeerV05)
    descriptor_peer.config=dict(tool_effects={'mcp_start':'NON_IDEMPOTENT_COMMAND','mcp_echo':'PURE_READ'},
                                tool_descriptors={'mcp_start':descriptor,'mcp_echo':echo_descriptor})
    descriptor=descriptor_peer._tool_descriptor('mcp_start','NON_IDEMPOTENT_COMMAND')
    echo_descriptor=descriptor_peer._tool_descriptor('mcp_echo','PURE_READ')
    exact=ExactApprovalService(store)
    service=NativeMcpService(store,acceptance,core_resources,contracts=[contract],migration=migration,profile_provider=lambda:profile,seam_factory=lambda run,action,db:seam,runtime_instance_id=uuid.uuid4().hex)
    class Fixture:
        def prepare(self,invocation='i',child=None):
            extra={}
            if child is not None:
                parent=store.reserve(run_id='r',holder='h',epoch=1,idempotency_key='parent',action_class='subagent',bounds=dict.fromkeys(RESOURCES,1000000),expires_at='2030-01-01T00:30:00Z')
                store.allocate_child(parent['reservation_id'],'r','h',1,child_session_id='child',bounds=dict.fromkeys(RESOURCES,900000),capabilities=child)
                extra=dict(parent_reservation_id=parent['reservation_id'],child_session_id='child')
            reservation=store.reserve(run_id='r',holder='h',epoch=1,idempotency_key=invocation,action_class='tool_call',bounds=dict(requests=10,tool_calls=20,tokens=0,output_bytes=1048576,wall_seconds=300),expires_at='2030-01-01T00:30:00Z',**extra)
            args=dict(extension_id='e',resource_id='m');digest=hashlib.sha256(_json(args).encode()).hexdigest()[:32]
            self.action=dict(invocation_id=invocation,reservation_id=reservation['reservation_id'],action='mcp_start',actual_args=args,args_digest=digest,binding_digest=expected_binding_digest('mcp_start',digest),effect_class='NON_IDEMPOTENT_COMMAND')
            self.admission=service.admission('r','h',1,self.action,descriptor)
            store.claim_effect(reservation['reservation_id'],'r','h',1,{k:v for k,v in self.action.items() if k!='reservation_id'},start_dispatch=False)
            self.bound_descriptor=core_resources.record(store,'r','h',1,self.action,descriptor,self.admission)
            self.approval=exact.request('r','h',1,self.action,self.bound_descriptor,profile.binding_hash,300)
            return self
        def allow_consume(self,legacy_auth=True):
            exact.decide(self.approval['request_id'],'allow','r','h',1,self.bound_descriptor,profile.binding_hash)
            exact.consume(self.approval['request_id'],self.action,'r','h',1,self.bound_descriptor,profile.binding_hash)
            if legacy_auth:seam.record_authorized_invocation(invocation_id=self.action['invocation_id'],tool='mcp_start',effect_class='NON_IDEMPOTENT_COMMAND',args_digest=self.action['args_digest'],binding_digest=self.action['binding_digest'],decision='allow')
        def plan(self):
            return service.plan('r','h',1,dict(idempotency_key='plan',action=self.action,attempt_id=self.admission['mcp_attempt_id']))
        def claim(self,idem='claim'):
            return service.claim_dispatch('r','h',1,dict(idempotency_key=idem,plan_id=self.admission['mcp_plan_id'],attempt_id=self.admission['mcp_attempt_id']))
        def start(self):
            self.prepare();self.plan();self.allow_consume();self.claimed=self.claim()
            self.process_ref=None if contract['transport']=='streamable_http' else dict(owned_pid=7,ownership_mechanism='windows_job',execution_argv=contract['argv'],execution_cwd=contract['cwd'])
            service.started('r','h',1,dict(idempotency_key='started',claim_id=self.claimed['claim_id'],process_ref=self.process_ref))
            return self
        def raw(self,claim,stream,body,offset=0,complete=True,observed=None,artifact=None):
            artifact=artifact or uuid.uuid4().hex;stem=hashlib.sha256(artifact.encode()).hexdigest()
            if body is not None:
                (self.artifact/'raw'/f'{stem}.bin').write_bytes(body)
                meta=dict(version=1,storage_kind='raw_bytes',artifact_id=artifact,stream=stream,size_bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),capture_complete=complete,readable=True)
                (self.artifact/'raw'/f'{stem}.raw.meta.json').write_text(_json(meta),encoding='utf-8')
            result=service.import_raw('r','h',1,dict(idempotency_key='raw-'+artifact,session_id=self.claimed['session_id'],source_claim_id=claim,stream=stream,artifact_id=artifact,start_offset=offset,observed_size=len(body) if observed is None else observed,observed_sha256=hashlib.sha256(body or b'').hexdigest(),capture_complete=complete))
            return artifact,result
        def terminal(self,**changes):
            data=dict(idempotency_key='terminal',session_id=self.claimed['session_id'],attempt_id=self.admission['mcp_attempt_id'],process_ref=self.process_ref,stdout_eof=True,stderr_eof=True,exit_code=0,stop_reason='normal_exit',reclaimed=True)
            data.update(changes);return service.terminal('r','h',1,data)
        def exchange(self,operation,kind,method=None,params=None,reuse_startup=False,**fields):
            request=dict(session_id=self.claimed['session_id'],operation=operation,message_kind=kind,**fields)
            if method is not None:request['method']=method
            if params is not None:request['params']=params
            if reuse_startup:action=self.action
            else:
                invocation='exchange-'+uuid.uuid4().hex
                res=store.reserve(run_id='r',holder='h',epoch=1,idempotency_key=invocation,action_class='tool_call',bounds=dict(requests=1,tool_calls=1,tokens=0,output_bytes=1048576,wall_seconds=60),expires_at='2030-01-01T00:30:00Z')
                args=dict(extension_id='e',resource_id='m',**request);digest=hashlib.sha256(_json(args).encode()).hexdigest()[:32]
                action=dict(invocation_id=invocation,reservation_id=res['reservation_id'],action='mcp_start',actual_args=args,args_digest=digest,binding_digest=expected_binding_digest('mcp_start',digest),effect_class='NON_IDEMPOTENT_COMMAND')
                admission=service.admission('r','h',1,action,descriptor)
                store.claim_effect(res['reservation_id'],'r','h',1,{k:v for k,v in action.items() if k!='reservation_id'},start_dispatch=False)
                approved_descriptor=core_resources.record(store,'r','h',1,action,descriptor,admission)
                approval=exact.request('r','h',1,action,approved_descriptor,profile.binding_hash,300)
                exact.decide(approval['request_id'],'allow','r','h',1,approved_descriptor,profile.binding_hash)
                exact.consume(approval['request_id'],action,'r','h',1,approved_descriptor,profile.binding_hash)
                seam.record_authorized_invocation(invocation_id=invocation,tool='mcp_start',effect_class='NON_IDEMPOTENT_COMMAND',args_digest=digest,binding_digest=action['binding_digest'],decision='allow')
            plan=service.exchange_plan('r','h',1,dict(idempotency_key='plan-'+uuid.uuid4().hex,action=action,**request))
            claim=service.claim_exchange('r','h',1,dict(idempotency_key='claim-'+uuid.uuid4().hex,exchange_id=plan['exchange_id']))
            return action,claim
        def http_result(self,claim,status,body,content_type='application/json',extra_headers=b''):
            req,_=self.raw(claim['claim_id'],'http_request',bytes.fromhex(claim['request_hex']))
            headers=b'HTTP/1.1 '+str(status).encode()+b' fixture\r\nContent-Type: '+content_type.encode()+b'\r\n'+extra_headers+b'\r\n'
            hdr,_=self.raw(claim['claim_id'],'http_headers',headers)
            response,_=self.raw(claim['claim_id'],'http_body',body)
            return service.exchange_result('r','h',1,dict(idempotency_key='result-'+uuid.uuid4().hex,exchange_id=claim['exchange_id'],request_artifact_id=req,header_artifact_id=hdr,body_artifact_ids=[response],status=status,actual_endpoint=contract['endpoint'],transfer_eof=True))
        def http_initialize(self,session_id='private-session'):
            self.start()
            _,claim=self.exchange('post_rpc','request','initialize',dict(protocolVersion='2025-03-26',capabilities={},clientInfo=dict(name='VeritasNative',version='1')),reuse_startup=True)
            rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
            reply=make_message('response',rpc_id=rpc['id'],result=dict(protocolVersion='2025-03-26',capabilities={'tools':{}},serverInfo={'name':'fixture','version':'1'}))
            self.http_result(claim,200,reply,extra_headers=(b'Mcp-Session-Id: '+session_id.encode()+b'\r\n') if session_id else b'')
            self.notify_action,claim=self.exchange('post_rpc','notification','notifications/initialized')
            result=self.http_result(claim,202,b'')
            assert result['state']=='KNOWN' and result['effect_closed']
            return self
        def stdio_initialize(self, *, name='fixture', version='1', initialize_only=False):
            self.start()
            _,claim=self.exchange('stdio_rpc','request','initialize',dict(protocolVersion='2025-03-26',capabilities={},clientInfo=dict(name='VeritasNative',version='1')),reuse_startup=True)
            req,_=self.raw(claim['claim_id'],'stdin',bytes.fromhex(claim['request_hex']))
            rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
            body=make_message('response',rpc_id=rpc['id'],result=dict(protocolVersion='2025-03-26',capabilities={'tools':{}},serverInfo={'name':name,'version':version}))+b'\n'
            out,_=self.raw(self.claimed['claim_id'],'stdout',body);self.stdout_offset=len(body)
            self.initialize_result=service.exchange_result('r','h',1,dict(idempotency_key='initialize-result',exchange_id=claim['exchange_id'],request_artifact_id=req,body_artifact_ids=[out],transfer_eof=True))
            if initialize_only:return self
            _,claim=self.exchange('stdio_rpc','notification','notifications/initialized',reuse_startup=True)
            req,_=self.raw(claim['claim_id'],'stdin',bytes.fromhex(claim['request_hex']))
            service.exchange_result('r','h',1,dict(idempotency_key='initialized-result',exchange_id=claim['exchange_id'],request_artifact_id=req,body_artifact_ids=[],transfer_eof=True))
            return self
        def stdio_list(self, rows, **fields):
            _, claim = self.exchange('stdio_rpc', 'request', 'tools/list')
            req, _ = self.raw(claim['claim_id'], 'stdin', bytes.fromhex(claim['request_hex']))
            rpc = parse_json(bytes.fromhex(claim['request_hex'])).value
            body = make_message('response', rpc_id=rpc['id'], result={'tools': rows, **fields}) + b'\n'
            out, _ = self.raw(self.claimed['claim_id'], 'stdout', body, offset=self.stdout_offset)
            self.stdout_offset += len(body)
            return service.exchange_result('r','h',1,dict(idempotency_key='list-result',
                exchange_id=claim['exchange_id'],request_artifact_id=req,body_artifact_ids=[out],transfer_eof=True))
        def read_call(self):
            parent=store.reserve(run_id='r',holder='h',epoch=1,idempotency_key='read-parent',action_class='subagent',bounds=dict.fromkeys(RESOURCES,1000000),expires_at='2030-01-01T00:30:00Z')
            store.allocate_child(parent['reservation_id'],'r','h',1,child_session_id='read-child',bounds=dict.fromkeys(RESOURCES,900000),capabilities=['read'])
            res=store.reserve(run_id='r',holder='h',epoch=1,idempotency_key='echo',action_class='tool_call',bounds=dict(requests=0,tool_calls=1,tokens=0,output_bytes=0,wall_seconds=60),expires_at='2030-01-01T00:30:00Z',parent_reservation_id=parent['reservation_id'],child_session_id='read-child')
            args={'text':'original'};digest=hashlib.sha256(_json(args).encode()).hexdigest()[:32]
            action=dict(invocation_id='echo',reservation_id=res['reservation_id'],action='mcp_echo',actual_args=args,args_digest=digest,binding_digest=expected_binding_digest('mcp_echo',digest),effect_class='PURE_READ')
            admission=service.admission('r','h',1,action,echo_descriptor)
            store.claim_effect(res['reservation_id'],'r','h',1,{k:v for k,v in action.items() if k!='reservation_id'},start_dispatch=False)
            core_resources.record(store,'r','h',1,action,echo_descriptor,admission);store.start_effect('echo','r','h',1)
            seam.record_authorized_invocation(invocation_id='echo',tool='mcp_echo',effect_class='PURE_READ',args_digest=digest,binding_digest=action['binding_digest'],decision='allow')
            planned=service.exchange_plan('r','h',1,dict(idempotency_key='echo-plan',session_id=self.claimed['session_id'],action=action,operation='stdio_rpc',message_kind='request',method='tools/call',params=dict(name='echo',arguments=args)))
            claim=service.claim_exchange('r','h',1,dict(idempotency_key='echo-claim',exchange_id=planned['exchange_id']))
            return action,claim
    f=Fixture();f.service=service;f.store=store;f.exact=exact;f.profile=profile;f.legacy=legacy;f.seam=seam;f.root=root;f.artifact=artifact;f.contract=contract;f.migration=migration
    yield f
    legacy.close()
    # Optional operator-selected evidence directory contains only this fixture's
    # synthetic bytes/SQLite snapshots. Never copy workspace or user databases.
    if os.environ.get('MCP_EVIDENCE_DIR'):
        evidence=Path(os.environ['MCP_EVIDENCE_DIR'])/(hashlib.sha256(request.node.nodeid.encode()).hexdigest()[:16])
        evidence.mkdir(parents=True,exist_ok=False)
        for name in ('core.sqlite3','legacy.sqlite3','registry.sqlite3'):shutil.copyfile(tmp_path/name,evidence/name)
        shutil.copytree(artifact,evidence/'artifacts')
        (evidence/'fixture.json').write_text(_json(dict(node=request.node.nodeid,contract=contract,source_qualification=migration.task_qualification,original_temp_root=str(tmp_path))),encoding='utf-8')


@pytest.mark.parametrize('actual', ['formal'], indirect=True)
@pytest.mark.parametrize('name,version', [('different', '1'), ('fixture', '2')])
def test_formal_mcp_rejects_live_server_identity_drift(actual, name, version):
    f = actual.stdio_initialize(name=name, version=version, initialize_only=True)
    assert f.initialize_result['protocol_state'] == 'MCP_SERVER_IDENTITY_DRIFT'
    with pytest.raises(AuthorityRefused, match='MCP_INITIALIZATION_ORDER'):
        f.exchange('stdio_rpc', 'notification', 'notifications/initialized', reuse_startup=True)


@pytest.mark.parametrize('actual', ['formal'], indirect=True)
@pytest.mark.parametrize('listing,code', [
    ('missing', 'MCP_LIVE_DESCRIPTOR_REQUIRED'),
    ('valid', 'MCP_REVIEWED_LIST_BOUND'),
    ('schema', 'MCP_TOOL_LIST_DRIFT'),
    ('duplicate', 'MCP_TOOL_LIST_DRIFT'),
    ('cursor', 'MCP_TOOL_LIST_PAGINATION_REFUSED'),
])
def test_formal_mcp_requires_verified_live_list_before_dispatch(actual, listing, code):
    f = actual.stdio_initialize()
    if listing != 'missing':
        schema = f.contract['reviewed_tools'][0]['input_schema']
        item = {'name': 'echo', 'inputSchema': schema}
        if listing == 'schema':
            item = {'name': 'echo', 'inputSchema': {'type': 'object'}}
        rows = [item, item] if listing == 'duplicate' else [item]
        extra = {'nextCursor': 'another-page'} if listing == 'cursor' else {}
        assert f.stdio_list(rows, **extra)['protocol_state'] == code
    if listing == 'valid':
        _, claim = f.read_call()
        assert claim['sendable']
    else:
        with pytest.raises(AuthorityRefused, match='MCP_LIVE_DESCRIPTOR_REQUIRED'):
            f.read_call()


def test_original_complete_stdio_terminal_creates_real_row_observation_and_shared_fence(actual):
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'raw\xff\x00\n');f.raw(f.claimed['claim_id'],'stderr',b'')
    result=f.terminal(exit_code=9)
    assert result['state']=='KNOWN' and result['effect_closed']
    assert f.legacy.tool_invocations('r')[0]['outcome']=='applied'
    observations=[e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION']
    assert len(observations)==1 and observations[0]['payload']['status']=='FAILED'
    with f.store._tx() as db:
        assert db.execute('SELECT state FROM native_completion_finality').fetchone()[0]=='KNOWN'
        f.service.known_usage(db,'r',f.action['reservation_id'])


def test_row_only_recovery_checks_current_owner_before_any_observation_write(actual,monkeypatch):
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'');f.raw(f.claimed['claim_id'],'stderr',b'')
    original=f.legacy.record_observation
    def fail(*args,**kwargs):raise RuntimeError('injected-after-real-row')
    monkeypatch.setattr(f.legacy,'record_observation',fail)
    with pytest.raises(RuntimeError,match='injected-after-real-row'):f.terminal()
    monkeypatch.setattr(f.legacy,'record_observation',original)
    with f.store._tx() as db:
        nonce=db.execute('SELECT nonce FROM native_mcp_completion_intents').fetchone()[0]
        assert db.execute('SELECT state FROM native_completion_finality').fetchone()[0]=='PENDING'
        db.execute("UPDATE owners SET holder='other',epoch=2")
    with pytest.raises(AuthorityRefused):f.service.recover_completion('r','h',1,dict(idempotency_key='recover',invocation_id='i',completion_nonce=nonce))
    assert not [e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION']
    with f.store._tx() as db:db.execute("UPDATE owners SET holder='h',epoch=2")
    result=f.service.recover_completion('r','h',1,dict(idempotency_key='recover',invocation_id='i',completion_nonce=nonce))
    assert result['state']=='KNOWN'
    assert len([e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION'])==1


def test_unknown_tail_lowerbound_overrun_persists_without_clipping_and_no_replay(actual):
    f=actual.start()
    artifact,result=f.raw(f.claimed['claim_id'],'stdout',None,complete=False,observed=1048577)
    assert result['output_bytes_floor']==1048577 and result['overrun'] and not result['replay_available']
    with f.store._tx() as db:
        assert db.execute('SELECT halted FROM tasks').fetchone()[0]==1
        with pytest.raises(AuthorityRefused,match='MCP_REPLAY_UNAVAILABLE'):
            f.service._raw(db,'r',f.claimed['session_id'],f.claimed['claim_id'],'stdout',[artifact])
    f.raw(f.claimed['claim_id'],'stderr',b'')
    result=f.terminal();assert result['state']=='UNKNOWN' and not result['effect_closed']
    with f.store._tx() as db:
        with pytest.raises(AuthorityRefused):f.service.known_usage(db,'r',f.action['reservation_id'])


def test_retained_alias_is_once_charged_and_range_overlap_refused(actual):
    f=actual.start();_,first=f.raw(f.claimed['claim_id'],'stdout',b'0123')
    _,alias=f.raw(f.claimed['claim_id'],'stdout',b'0123')
    assert first['output_bytes_floor']==alias['output_bytes_floor']==4
    with pytest.raises(AuthorityRefused):f.raw(f.claimed['claim_id'],'stdout',b'bad',offset=1)


def test_stdio_restart_cannot_adopt_pid_and_terminal_is_unknown(actual):
    from veritas.native_mcp import NativeMcpService
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'');f.raw(f.claimed['claim_id'],'stderr',b'')
    restarted=NativeMcpService(f.store,f.service.acceptance,f.service.resources,contracts=[f.contract],migration=f.migration,profile_provider=lambda:f.profile,seam_factory=lambda run,action,db:f.seam,runtime_instance_id=f.service.runtime_instance_id)
    with pytest.raises(AuthorityRefused):restarted.claim_dispatch('r','h',1,dict(idempotency_key='restart',plan_id=f.admission['mcp_plan_id'],attempt_id=f.admission['mcp_attempt_id']))
    result=restarted.terminal('r','h',1,dict(idempotency_key='restart-terminal',session_id=f.claimed['session_id'],attempt_id=f.admission['mcp_attempt_id'],process_ref=f.process_ref,stdout_eof=True,stderr_eof=True,exit_code=0,stop_reason='normal_exit',reclaimed=True))
    assert result['state']=='UNKNOWN' and not result['effect_closed']


@pytest.mark.parametrize('actual',['streamable_http'],indirect=True)
def test_http_json_sse_session_server_ping_response_get_delete405_and_202_local_known(actual):
    f=actual.http_initialize()
    assert f.service.usage_floor('r',f.notify_action['reservation_id'])['requests']==1
    _,get=f.exchange('get_events','none')
    assert get['headers']['Mcp-Session-Id']=='private-session'
    body=b'event: message\ndata: {"jsonrpc":"2.0","id":"server-1","method":"ping","future":true}\n\n'
    result=f.http_result(get,200,body,'text/event-stream')
    assert result['state']=='KNOWN' and result['server_requests'][0]['method']=='ping'
    server=result['server_requests'][0]
    _,respond=f.exchange('post_rpc','response',server_request_ref=server['server_request_ref'],result={})
    assert parse_json(bytes.fromhex(respond['request_hex'])).value['id']=='server-1'
    result=f.http_result(respond,202,b'');assert result['state']=='KNOWN'
    _,delete=f.exchange('delete_session','none')
    result=f.http_result(delete,405,b'');assert result['state']=='KNOWN' and result['protocol_state']=='DELETE_UNSUPPORTED_405'
    result=f.terminal(stop_reason='connection_closed',exit_code=None)
    assert result['state']=='KNOWN' and result['effect_closed']
    observations=[e['payload'] for e in f.legacy.events('r') if e['event_type']=='OBSERVATION']
    assert len(observations)==5 and all('private-session' not in _json(o) for o in observations)


@pytest.mark.parametrize('actual',['streamable_http'],indirect=True)
def test_http_stateless_get_and_batched_unnegotiated_request_error_do_not_open_provider(actual):
    f=actual.http_initialize(session_id=None)
    _,get=f.exchange('get_events','none');assert 'Mcp-Session-Id' not in get['headers']
    body=b'data: [{"jsonrpc":"2.0","id":"sample","method":"sampling/createMessage","params":{}},{"jsonrpc":"2.0","method":"notifications/progress","params":{}}]\n\n'
    result=f.http_result(get,200,body,'text/event-stream')
    assert result['state']=='KNOWN' and result['server_requests'][0]['response']['error']['code']==-32601
    server=result['server_requests'][0]
    _,response=f.exchange('post_rpc','response',server_request_ref=server['server_request_ref'],error=server['response']['error'])
    assert parse_json(bytes.fromhex(response['request_hex'])).value['id']=='sample'
    assert f.http_result(response,202,b'')['state']=='KNOWN'


@pytest.mark.parametrize('actual',['streamable_http'],indirect=True)
def test_http_202_empty_request_is_unknown_and_session404_demands_new_authorized_startup(actual):
    f=actual.http_initialize()
    _,request=f.exchange('post_rpc','request','ping')
    result=f.http_result(request,202,b'');assert result['state']=='UNKNOWN' and result['reservation_held']
    _,get=f.exchange('get_events','none')
    result=f.http_result(get,404,b'')
    assert result['state']=='KNOWN' and result['protocol_state']=='SESSION_EXPIRED_REQUIRES_NEW_AUTHORIZED_STARTUP'
    with pytest.raises(AuthorityRefused):f.exchange('get_events','none')


def test_dispatch_and_exchange_onceclaims_do_not_let_read_child_start_and_unknown_stays_held(actual):
    f=actual.stdio_initialize();action,claim=f.read_call()
    with pytest.raises(AuthorityRefused):f.service.claim_exchange('r','h',1,dict(idempotency_key='different',exchange_id=claim['exchange_id']))
    f.service.revoke('r','h',1,dict(idempotency_key='stop',extension_id='e',resource_id='m',expected_enabled_generation=1))
    with pytest.raises(AuthorityRefused):f.service.claim_exchange('r','h',1,dict(idempotency_key='echo-claim',exchange_id=claim['exchange_id']))


def test_consume_without_real_legacy_authorization_is_never_sendable(actual):
    f=actual.prepare();f.plan();f.allow_consume(legacy_auth=False)
    with pytest.raises(AuthorityRefused,match='MCP_LEGACY_AUTHORIZATION_REQUIRED'):f.claim()


def test_enable_numeric_bool_rejected_before_authority():
    from veritas.native_mcp import McpControlRequest
    with pytest.raises(ValidationError):McpControlRequest(idempotency_key='enable',extension_id='e',resource_id='m',expected_enabled_generation=1,enabled=1)


def test_read_child_call_reuses_original_stdout_credit_with_exact_cross_chunk_reply_and_partial_tail(actual):
    f=actual.stdio_initialize();action,claim=f.read_call()
    req,_=f.raw(claim['claim_id'],'stdin',bytes.fromhex(claim['request_hex']))
    rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
    notify=b'{"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n'
    reply=make_message('response',rpc_id=rpc['id'],result={'content':[{'type':'text','text':'original'}]})
    body=notify+reply+b'\n'+b'{"jsonrpc":'
    a,_=f.raw(f.claimed['claim_id'],'stdout',body[:70],offset=f.stdout_offset)
    b,_=f.raw(f.claimed['claim_id'],'stdout',body[70:],offset=f.stdout_offset+70,complete=False)
    result=f.service.exchange_result('r','h',1,dict(idempotency_key='echo-result',exchange_id=claim['exchange_id'],request_artifact_id=req,body_artifact_ids=[a,b],transfer_eof=True))
    assert result['state']=='KNOWN' and len(result['frames'])>=2
    proof=result['frames'][-1]
    assert len(proof['ranges'])==2 and proof['sha256']==hashlib.sha256(reply+b'\n').hexdigest()
    assert f.service.usage_floor('r',action['reservation_id'])['output_bytes']==0
    assert f.service.usage_floor('r',f.action['reservation_id'])['output_bytes']==f.stdout_offset+len(body)
    with f.store._tx() as db:f.service.known_usage(db,'r',action['reservation_id'])
    f.raw(f.claimed['claim_id'],'stderr',b'')
    assert f.terminal()['state']=='UNKNOWN'  # A tool frame never proves lifetime EOF/capture.


def test_shared_finality_failure_after_real_observation_recovers_original_nonce(actual):
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'');f.raw(f.claimed['claim_id'],'stderr',b'')
    with f.store._tx() as db:db.execute("CREATE TRIGGER fail_mcp_cas BEFORE UPDATE ON native_completion_finality BEGIN SELECT RAISE(ABORT,'injected-cas'); END")
    with pytest.raises(Exception,match='injected-cas'):f.terminal()
    assert len([e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION'])==1
    with f.store._tx() as db:
        assert db.execute('SELECT state FROM native_completion_finality').fetchone()[0]=='PENDING'
        nonce=db.execute('SELECT nonce FROM native_mcp_completion_intents').fetchone()[0]
        db.execute('DROP TRIGGER fail_mcp_cas')
    result=f.service.recover_completion('r','h',1,dict(idempotency_key='retry-cas',invocation_id='i',completion_nonce=nonce))
    assert result['state']=='KNOWN'
    assert len([e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION'])==1


@pytest.mark.parametrize('actual',['bounded_chunks'],indirect=True)
def test_capacity_overflow_preserves_host_lowerbound_and_halts_without_sql_rollback(actual):
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'0123')
    artifact,result=f.raw(f.claimed['claim_id'],'stdout',b'4567',offset=4)
    assert result['halted'] and result['output_bytes_floor']==8 and not result['replay_available']
    with f.store._tx() as db:
        assert db.execute('SELECT halted FROM tasks').fetchone()[0]==1
        assert db.execute('SELECT COUNT(*) FROM native_mcp_raw_chunks').fetchone()[0]==1
        with pytest.raises(AuthorityRefused,match='MCP_REPLAY_UNAVAILABLE'):f.service._raw(db,'r',f.claimed['session_id'],f.claimed['claim_id'],'stdout',[artifact])


def test_alive_claimed_lowerbound_above_retained_eof_cannot_be_known(actual):
    f=actual.start()
    f.service.alive('r','h',1,dict(idempotency_key='alive',session_id=f.claimed['session_id'],attempt_id=f.admission['mcp_attempt_id'],observed_stdout_bytes=20,observed_stderr_bytes=0))
    f.raw(f.claimed['claim_id'],'stdout',b'short');f.raw(f.claimed['claim_id'],'stderr',b'')
    result=f.terminal();assert result['state']=='UNKNOWN' and result['output_bytes_floor']==20


def test_owner_known_projection_rechecks_real_legacy_observation_and_usage(actual):
    f=actual.start();f.raw(f.claimed['claim_id'],'stdout',b'proof');f.raw(f.claimed['claim_id'],'stderr',b'')
    assert f.terminal()['state']=='KNOWN'
    floor=f.service.usage_floor('r',f.action['reservation_id']);actual_usage=dict.fromkeys(RESOURCES,0);actual_usage.update(floor)
    f.store.settle(f.action['reservation_id'],'r','h',1,actual=actual_usage,outcome_certainty='known')
    def projection():
        with f.store._tx() as db:
            task=dict(db.execute('SELECT * FROM tasks').fetchone(),qualification=f.migration.task_qualification)
            return f.service.known_projection(db,task,db.execute('SELECT * FROM native_mcp_bindings').fetchone(),db.execute('SELECT * FROM native_mcp_completion_intents').fetchone(),db.execute('SELECT * FROM native_completion_finality').fetchone(),db.execute('SELECT * FROM reservations').fetchone(),db.execute('SELECT * FROM effect_bindings').fetchone(),db.execute('SELECT * FROM runs').fetchone())
    assert projection()['output_bytes_floor']==5
    f.legacy.connection.execute("UPDATE events SET payload_json='{}' WHERE event_type='OBSERVATION'");f.legacy.connection.commit()
    assert projection() is None
    with f.store._tx() as db:
        with pytest.raises(AuthorityRefused):f.service.known_usage(db,'r',f.action['reservation_id'])


def test_original_stdout_server_request_is_deduplicated_across_exchange_prefix_reparse(actual):
    f=actual.stdio_initialize();action,claim=f.read_call()
    req,_=f.raw(claim['claim_id'],'stdin',bytes.fromhex(claim['request_hex']))
    rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
    body=b'{"jsonrpc":"2.0","id":"server","method":"ping"}\n'+make_message('response',rpc_id=rpc['id'],result={'content':[]})+b'\n'
    artifact,_=f.raw(f.claimed['claim_id'],'stdout',body,offset=f.stdout_offset)
    result=f.service.exchange_result('r','h',1,dict(idempotency_key='echo-with-server',exchange_id=claim['exchange_id'],request_artifact_id=req,body_artifact_ids=[artifact],transfer_eof=True))
    assert len(result['server_requests'])==1
    server=result['server_requests'][0]
    _,response=f.exchange('stdio_rpc','response',server_request_ref=server['server_request_ref'],result={})
    sent,_=f.raw(response['claim_id'],'stdin',bytes.fromhex(response['request_hex']))
    result=f.service.exchange_result('r','h',1,dict(idempotency_key='response-result',exchange_id=response['exchange_id'],request_artifact_id=sent,body_artifact_ids=[artifact],transfer_eof=True))
    assert result['server_requests']==[] and result['state']=='KNOWN'
    with f.store._tx() as db:assert db.execute('SELECT COUNT(*) FROM native_mcp_server_requests').fetchone()[0]==1


@pytest.mark.parametrize('actual',['quota'],indirect=True)
def test_max_total_is_checked_in_exact_start_transaction_not_only_admission(actual):
    f=actual;items=[]
    for invocation in ('i1','i2','i3'):
        f.prepare(invocation);items.append((dict(f.action),dict(f.admission),dict(f.approval),dict(f.bound_descriptor)))
    for action,admission,approval,descriptor in items[:2]:
        f.action,f.admission,f.approval,f.bound_descriptor=action,admission,approval,descriptor;f.allow_consume()
    action,admission,approval,descriptor=items[2]
    f.exact.decide(approval['request_id'],'allow','r','h',1,descriptor,f.profile.binding_hash)
    with pytest.raises(Exception,match='MCP_START_BINDING_REFUSED'):
        f.exact.consume(approval['request_id'],action,'r','h',1,descriptor,f.profile.binding_hash)
    with f.store._tx() as db:
        assert db.execute('SELECT total_started FROM native_mcp_contract_control').fetchone()[0]==2
        assert db.execute('SELECT started FROM reservations WHERE reservation_id=?',(action['reservation_id'],)).fetchone()[0]==0
        assert db.execute('SELECT status FROM exact_approvals WHERE request_id=?',(approval['request_id'],)).fetchone()[0]=='ALLOWED'


def test_unclaimed_consumed_revoke_closes_named_not_applied_without_false_refund_and_reenables(actual):
    f=actual.prepare();f.plan();f.allow_consume()
    old_action=dict(f.action)
    with f.store._tx() as db:
        assert db.execute('SELECT started FROM reservations').fetchone()[0]==1
        assert db.execute('SELECT status FROM exact_approvals').fetchone()[0]=='CONSUMED'
        assert db.execute('SELECT COUNT(*) FROM native_mcp_claims').fetchone()[0]==0
        assert db.execute('SELECT state FROM native_mcp_slots').fetchone()[0]=='GRANTED'
    f.service.revoke('r','h',1,dict(idempotency_key='revoke',extension_id='e',resource_id='m',expected_enabled_generation=1))
    f.service.control('r','h',1,dict(idempotency_key='enable',extension_id='e',resource_id='m',expected_enabled_generation=2,enabled=True))
    f.prepare('new-i')
    with f.store._tx() as db:
        old=db.execute('SELECT * FROM reservations WHERE reservation_id=?',(old_action['reservation_id'],)).fetchone()
        usage=json.loads(old['settlement'])
        assert old['started']==1 and usage['released'] is False and usage['actual']['tool_calls']==1
        assert db.execute('SELECT state FROM native_completion_finality WHERE invocation_id=?',('i',)).fetchone()[0]=='KNOWN'
    row=[r for r in f.legacy.tool_invocations('r') if r['invocation_id']=='i'][0]
    assert row['state']=='SETTLED' and row['outcome']=='not_applied'
    with f.store._tx() as db:
        fact=json.loads(db.execute('SELECT payload FROM native_mcp_completion_intents WHERE invocation_id=?',('i',)).fetchone()[0])['fact']
        assert fact['no_dispatch']['claim_count']==0 and 'exit_code' not in fact and 'process_ref' not in fact
        task=dict(db.execute('SELECT * FROM tasks').fetchone(),qualification=f.migration.task_qualification)
        proof=f.service.known_projection(db,task,db.execute("SELECT * FROM native_mcp_bindings WHERE invocation_id='i'").fetchone(),db.execute("SELECT * FROM native_mcp_completion_intents WHERE invocation_id='i'").fetchone(),db.execute("SELECT * FROM native_completion_finality WHERE invocation_id='i'").fetchone(),db.execute('SELECT * FROM reservations WHERE reservation_id=?',(old_action['reservation_id'],)).fetchone(),db.execute("SELECT * FROM effect_bindings WHERE invocation_id='i'").fetchone(),db.execute('SELECT * FROM runs').fetchone())
        assert proof['scope']=='core_unclaimed_no_dispatch'
        f.service.known_usage(db,'r',old_action['reservation_id'])


@pytest.mark.parametrize('state',['unstarted','started_without_consume','consumed_without_legacy'])
def test_revoke_only_unstarted_releases_and_uncertain_started_keeps_original_usage_hold(actual,state):
    f=actual.prepare();f.plan()
    if state=='started_without_consume':
        f.exact.decide(f.approval['request_id'],'allow','r','h',1,f.bound_descriptor,f.profile.binding_hash);f.store.start_effect('i','r','h',1)
    elif state=='consumed_without_legacy':f.allow_consume(legacy_auth=False)
    f.service.revoke('r','h',1,dict(idempotency_key='revoke',extension_id='e',resource_id='m',expected_enabled_generation=1))
    with f.store._tx() as db:
        res=db.execute('SELECT * FROM reservations').fetchone()
        assert db.execute('SELECT COUNT(*) FROM native_mcp_claims').fetchone()[0]==0
        if state=='unstarted':
            usage=json.loads(res['settlement']);assert usage['released'] and usage['actual']['tool_calls']==0 and res['started']==0
            assert db.execute('SELECT state FROM native_mcp_slots').fetchone()[0]=='RELEASED'
            f.service.known_usage(db,'r',f.action['reservation_id'])
        else:
            assert res['started']==1 and res['settlement'] is None
            assert db.execute('SELECT state FROM native_mcp_slots').fetchone()[0]=='REVOKED'
            with pytest.raises(AuthorityRefused):f.service.known_usage(db,'r',f.action['reservation_id'])


def test_no_dispatch_row_only_crash_repeated_revoke_recovers_original_nonce_without_refund(actual,monkeypatch):
    f=actual.prepare();f.plan();f.allow_consume()
    original=f.legacy.record_observation
    monkeypatch.setattr(f.legacy,'record_observation',lambda *a,**k:(_ for _ in ()).throw(RuntimeError('no-dispatch-row-only')))
    data=dict(idempotency_key='revoke',extension_id='e',resource_id='m',expected_enabled_generation=1)
    with pytest.raises(RuntimeError,match='no-dispatch-row-only'):f.service.revoke('r','h',1,data)
    monkeypatch.setattr(f.legacy,'record_observation',original)
    with f.store._tx() as db:
        nonce=db.execute('SELECT nonce FROM native_mcp_completion_intents').fetchone()[0]
        assert db.execute('SELECT state FROM native_completion_finality').fetchone()[0]=='PENDING'
    f.service.revoke('r','h',1,data)
    with f.store._tx() as db:
        assert db.execute('SELECT nonce FROM native_mcp_completion_intents').fetchone()[0]==nonce
        assert db.execute('SELECT state FROM native_completion_finality').fetchone()[0]=='KNOWN'
        res=db.execute('SELECT * FROM reservations').fetchone();assert res['started']==1 and json.loads(res['settlement'])['released'] is False
    assert len([e for e in f.legacy.events('r') if e['event_type']=='OBSERVATION'])==1


@pytest.mark.parametrize('actual',['streamable_http'],indirect=True)
def test_nonempty_http202_cannot_move_core_protocol_ready(actual):
    f=actual.start()
    _,claim=f.exchange('post_rpc','request','initialize',dict(protocolVersion='2025-03-26',capabilities={},clientInfo=dict(name='VeritasNative',version='1')),reuse_startup=True)
    rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
    response=make_message('response',rpc_id=rpc['id'],result=dict(protocolVersion='2025-03-26',capabilities={},serverInfo={'name':'fixture','version':'1'}))
    result=f.http_result(claim,200,response)
    assert result['protocol_state']=='INITIALIZE_REPLIED'
    _,notify=f.exchange('post_rpc','notification','notifications/initialized')
    result=f.http_result(notify,202,b'not-empty')
    assert result['state']=='UNKNOWN' and result['protocol_state']!='READY'
    with f.store._tx() as db:assert json.loads(db.execute('SELECT protocol FROM native_mcp_sessions').fetchone()[0])['phase']!='READY'


@pytest.mark.parametrize('actual',['streamable_http'],indirect=True)
def test_initialize_missing_serverinfo_is_not_core_ready(actual):
    f=actual.start()
    _,claim=f.exchange('post_rpc','request','initialize',dict(protocolVersion='2025-03-26',capabilities={},clientInfo=dict(name='VeritasNative',version='1')),reuse_startup=True)
    rpc=parse_json(bytes.fromhex(claim['request_hex'])).value
    response=make_message('response',rpc_id=rpc['id'],result=dict(protocolVersion='2025-03-26',capabilities={}))
    result=f.http_result(claim,200,response)
    assert result['protocol_state']!='INITIALIZE_REPLIED'
    with pytest.raises(AuthorityRefused):f.exchange('post_rpc','notification','notifications/initialized')


def test_real_started_alone_cannot_grant_or_skip_legacy_authorization(actual):
    f=actual.prepare();f.plan()
    f.exact.decide(f.approval['request_id'],'allow','r','h',1,f.bound_descriptor,f.profile.binding_hash)
    f.store.start_effect('i','r','h',1)
    with pytest.raises(AuthorityRefused):f.claim()
    with f.store._tx() as db:
        assert db.execute('SELECT state FROM native_mcp_slots').fetchone()[0]=='WAIT_EXACT'
        assert db.execute('SELECT status FROM exact_approvals').fetchone()[0]=='ALLOWED'


def test_original_once_dispatch_duplicate_ack_not_sendable(actual):
    f=actual.prepare();f.plan();f.allow_consume()
    first=f.claim();assert first['sendable'] and first['deadline']=='2030-01-01T00:05:00Z'
    duplicate=f.claim();assert not duplicate['sendable'] and duplicate['receipt_only']
    with pytest.raises(AuthorityRefused):f.claim('second-key')
    with f.store._tx() as db:assert db.execute('SELECT attempt_count FROM native_mcp_slots').fetchone()[0]==1


@pytest.mark.parametrize('change',['disable','package','profile','expiry','owner'])
def test_consumed_grant_requires_fresh_physical_and_durable_state(actual,change):
    f=actual.prepare();f.plan();f.allow_consume()
    if change=='disable':f.service.revoke('r','h',1,dict(idempotency_key='disable',extension_id='e',resource_id='m',expected_enabled_generation=1))
    elif change=='package':(f.root/'package/server.bin').write_bytes(b'changed')
    elif change=='profile':f.profile.rules.append(PermissionRule(capabilities=[Capability.SPAWN_PROCESS],authorization='forbidden'))
    else:
        with f.store._tx() as db:
            if change=='owner':db.execute("UPDATE owners SET holder='other',epoch=2")
            else:db.execute("UPDATE reservations SET expires_at='2029-01-01T00:00:00Z'")
    with pytest.raises(AuthorityRefused):f.claim()
    observations=[e['payload'] for e in f.legacy.events('r') if e['event_type']=='OBSERVATION']
    if change=='disable':
        assert len(observations)==1 and observations[0]['data']['operation_scope']=='core_unclaimed_no_dispatch' and observations[0]['side_effect_outcome']=='NONE'
    else:assert observations==[]


def test_read_child_cannot_start_owned_process(actual):
    with pytest.raises(AuthorityRefused):actual.prepare(child=['read'])


def test_missing_source_contract_refused(actual):
    (actual.root/'package/manifest.json').unlink()
    with pytest.raises(AuthorityRefused):actual.prepare()


def test_schema_has_twelve_ops_and_revoke_cannot_enable():
    assert set(MCP_REQUEST_MODELS) == set(MCP_RESPONSE_MODELS)
    assert len(MCP_REQUEST_MODELS) == 12
    with pytest.raises(ValidationError):
        McpRevokeRequest(idempotency_key='stop', extension_id='e', resource_id='r',
                         expected_enabled_generation=1, enabled=True)


def test_rpc_response_requires_original_server_request_and_xor():
    common = dict(idempotency_key='response',session_id='s',action={},
                  operation='post_rpc',message_kind='response')
    with pytest.raises(ValidationError):McpExchangePlanRequest(**common,result={})
    with pytest.raises(ValidationError):
        McpExchangePlanRequest(**common,server_request_ref='q',result={},error={})


def test_json_strict_identity_without_rejecting_unknown_members():
    body=b'{"jsonrpc":"2.0","id":1,"result":{},"extension":{"x":1}}'
    message=parse_json(body)
    assert message.kind=='response' and message.value['extension']=={'x':1}
    for body in (b'{"jsonrpc":"2.0","id":true,"result":{}}',
                 b'{"jsonrpc":"2.0","id":1,"id":2,"result":{}}',
                 b'{"jsonrpc":"2.0","id":1,"result":{},"error":{}}'):
        with pytest.raises(ValueError):parse_json(body)


def test_fixed_2025_batch_server_messages_and_unbound_http_error():
    messages=parse_json(b'[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/progress"}]')
    assert messages.kind=='batch' and len(messages.value)==2
    with pytest.raises(ValueError):parse_json(b'[]')
    with pytest.raises(ValueError):parse_json(b'[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":1,"method":"ping"}]')
    error=parse_json(b'{"jsonrpc":"2.0","error":{"code":-32600,"message":"Rejected"}}',allow_unbound_error=True)
    assert error.kind=='response' and 'id' not in error.value
    with pytest.raises(ValueError):parse_json(b'{"jsonrpc":"2.0","id":1,"result":1e9999}')


def test_complete_reply_survives_partial_sse_tail_and_hashes_exact_frame():
    first=b'data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\n'
    reply=b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{},"extra":1}\n\n'
    raw=first+reply+b'data: {"jsonrpc":'
    result=parse_sse(raw)
    assert len(result.frames)==2 and result.tail_start==len(first+reply)
    assert result.frames[1].start==len(first)
    assert result.frames[1].end==len(first+reply)
    assert result.frames[1].sha256==hashlib.sha256(reply).hexdigest()
    assert result.frames[1].message.kind=='response'


def test_sse_crlf_multiline_and_server_request():
    raw=b'id: opaque\r\nevent: message\r\ndata: {"jsonrpc":"2.0",\r\ndata: "id":"srv","method":"ping"}\r\n\r\n'
    result=parse_sse(raw)
    assert result.frames[0].message.kind=='request'
    assert result.frames[0].event_id=='opaque'
    assert result.tail_start==len(raw)


def test_outbound_response_bound_id_and_protocol_error():
    raw=make_message('response',rpc_id='srv',error={'code':-32601,'message':'Method not found'})
    assert parse_json(raw).value['id']=='srv'
    with pytest.raises(ValueError):make_message('response',rpc_id='srv',result={},error={})
