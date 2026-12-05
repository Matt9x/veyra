"""Producer component tests use typed Core replies; no peer/socket/child starts."""
from types import SimpleNamespace
from pathlib import Path
import hashlib
import json,io,threading
import pytest
from zonghe_runtime.runtime.native_mcp import McpRawStorage, NativeMcpProducer, NativeMcpRefused
from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract,McpAction,McpResponse,McpLimits

@pytest.fixture(autouse=True)
def no_actual_transport(monkeypatch):
    import subprocess,socket
    def forbidden(*_,**__):raise AssertionError('ACTUAL_TRANSPORT_FORBIDDEN_IN_COMPONENT')
    monkeypatch.setattr(subprocess.Popen,'__init__',forbidden)
    original=socket.socket
    class NoSocket(original):
        def __new__(cls,*a,**k):raise AssertionError('ACTUAL_TRANSPORT_FORBIDDEN_IN_COMPONENT')
    monkeypatch.setattr(socket,'socket',NoSocket)

def action():
    return McpAction(invocation_id='inv',reservation_id='res',action='start',args_digest='a'*32,
        binding_digest='binding',effect_class='NON_IDEMPOTENT_COMMAND',actual_args=dict(extension_id='ext',resource_id='server'))

def producer(tmp_path,core,factory):
    contract=HostMcpContract(extension_id='ext',resource_id='server',startup_action='start',startup_descriptor={},
        package_root=str(tmp_path),manifest_path=str(tmp_path/'manifest.json'),package_digest='sha256:'+'a'*64,
        package_files=[dict(resource_id='server',kind='mcp_stdio_server',path='server.py',sha256='b'*64)],
        transport='stdio',executable='reviewed-python',executable_sha256='c'*64,argv=['reviewed-python','server.py'],cwd=str(tmp_path),
        limits=McpLimits(max_raw_bytes=8192,max_spool_bytes=8192,max_chunks=8,max_lifetime_s=30,
            max_input_bytes=4096,max_frame_bytes=4096,max_exchange_s=5))
    return NativeMcpProducer(core=core,contract=contract,artifact_root=tmp_path,transport_factory=factory)

@pytest.mark.parametrize('code',['MCP_CHILD_CAPABILITY','MCP_PROFILE_CAPABILITY','MCP_TASK_CAPABILITY','MCP_SOURCE_CHANGED',
    'MCP_DISABLED','MCP_OWNER_CHANGED','MCP_EXPIRY','MCP_DESCRIPTOR_CHANGED','MCP_RESOURCE_CHANGED','MCP_ARGUMENTS_CHANGED',
    'MCP_EXACT_NOT_CONSUMED','MCP_LIFETIME_BUDGET','MCP_OUTPUT_BUDGET','MCP_SLOT_LIMIT'])
def test_core_denial_never_constructs_transport(tmp_path,code):
    calls=[]
    def denied(**_):raise NativeMcpRefused(code)
    p=producer(tmp_path,SimpleNamespace(mcp_admission_binding=denied),lambda *_:calls.append('OS'))
    with pytest.raises(NativeMcpRefused,match=code):p.start(action())
    assert not calls


def test_claim_replay_is_not_sendable_and_cannot_spawn(tmp_path):
    calls=[]
    core=SimpleNamespace(mcp_admission_binding=lambda **_:SimpleNamespace(plan_id='plan',attempt_id='b'*32),
        host_mcp_plan=lambda _:McpResponse(state='PLANNED',run_id='run',plan_id='plan'),
        host_mcp_claim_dispatch=lambda _:McpResponse(state='CLAIMED',run_id='run',claim_id='claim',session_id='session',receipt_only=True,sendable=False))
    p=producer(tmp_path,core,lambda *_:calls.append('OS'))
    with pytest.raises(NativeMcpRefused,match='MCP_RECEIPT_NOT_SENDABLE'):p.start(action())
    assert not calls


def test_original_binary_artifact_roundtrip_and_conflict(tmp_path):
    raw=McpRawStorage(tmp_path,max_bytes=64,max_records=8)
    data=b'\xff\x00\r\n'
    assert raw.save('mcp-raw:'+'a'*64,'http_body',data,True)==hashlib.sha256(data).hexdigest()
    assert raw.read('mcp-raw:'+'a'*64)==data
    assert raw.save('mcp-raw:'+'a'*64,'http_body',data,True)==hashlib.sha256(data).hexdigest()
    with pytest.raises(NativeMcpRefused,match='RAW_CONFLICT'):raw.save('mcp-raw:'+'a'*64,'http_body',b'changed',True)


def test_raw_storage_limit_does_not_fake_complete_or_clip(tmp_path):
    raw=McpRawStorage(tmp_path,max_bytes=2,max_records=2)
    with pytest.raises(NativeMcpRefused,match='RAW_LIMIT'):raw.save('mcp-raw:'+'a'*64,'stderr',b'123',True)
    assert not tuple(Path(tmp_path).glob('*.bin'))


@pytest.mark.parametrize('recipe,digest',[({},'a'*64),({'reviewed':{'LANG':'fixture'}},'a'*64)])
def test_missing_or_changed_environment_refuses_before_core_or_transport(tmp_path,recipe,digest):
    calls=[];p=producer(tmp_path,SimpleNamespace(mcp_admission_binding=lambda **_:calls.append('core')),lambda _:calls.append('transport'))
    p.contract=p.contract.model_copy(update=dict(environment_recipe_ref='reviewed',environment_digest=digest))
    p.environment_recipes=recipe
    with pytest.raises(NativeMcpRefused):p.start(action())
    assert not calls


def test_environment_exact_digest_uses_only_actual_private_injected_map(tmp_path):
    p=producer(tmp_path,None,None);values={'LANG':'fixture'}
    digest=hashlib.sha256(json.dumps(values,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    p.contract=p.contract.model_copy(update=dict(environment_recipe_ref='reviewed',environment_digest=digest));p.environment_recipes={'reviewed':values}
    assert p._environment()==values
    p.environment_recipes={'reviewed':{'PROVIDER_API_KEY':'not-a-secret-fixture-marker'}}
    with pytest.raises(NativeMcpRefused,match='MCP_PRIVATE_ENVIRONMENT_RECIPE_REQUIRED'):p._environment()


def test_http_original_header_capture_preserves_wire_case_and_spacing():
    from zonghe_runtime.runtime.native_mcp import _OriginalHttpResponse
    original=b'HTTP/1.1 200 ok\r\ncOnTent-Type:  application/json\r\nContent-Length: 2\r\n\r\n{}'
    class Socket:
        def makefile(self,*_):return io.BytesIO(original)
    response=_OriginalHttpResponse(Socket());response.begin()
    assert bytes(response.original_headers.raw)==original[:-2]
    assert response.read()==b'{}'


def test_native_read_budget_alias_is_zero_and_cannot_implicitly_start(tmp_path):
    from zonghe_runtime.runtime.native_mcp import NativeMcpAdapter
    from zonghe_runtime.runtime.action import ActionAttempt,ActionProposal
    from zonghe_runtime.runtime.effect_class import EffectClass
    from zonghe_runtime.runtime.tool_args import ToolCallArgs
    p=producer(tmp_path,None,None);adapter=NativeMcpAdapter(p.contract,tool_id='read',enabled=lambda:True);adapter.bind(p)
    call=ToolCallArgs(args={});attempt=ActionAttempt(proposal=ActionProposal(tool_id='read',args_digest=call.digest,call=call),effect_class=EffectClass.PURE_READ,attempt_id='attempt')
    core=SimpleNamespace(tool_budget_binding=lambda _:dict(reservation_id='res',actual_args={}))
    assert adapter.dispatch_budget_bounds({}).output_bytes==0
    with pytest.raises(NativeMcpRefused,match='MCP_STARTUP_REQUIRED'):adapter.prepare_dispatch(attempt=attempt,invocation_id='inv',authority_epoch=1,core=core)
    assert p.transport is None and not p.spent


def test_current_owned_lifetime_exception_blocks_epoch_disable_missing_handle_and_restart(tmp_path):
    from zonghe_runtime.runtime.native_mcp import NativeMcpAdapter
    from zonghe_runtime.runtime.action import ActionAttempt,ActionProposal,LifecycleState
    from zonghe_runtime.runtime.effect_class import EffectClass
    p=producer(tmp_path,None,None);p.start_action=action();p.claim_id='original';p.session_id='opaque'
    p.admission=SimpleNamespace(owner_epoch=1,holder='owner',run_id='run')
    p.core=SimpleNamespace(_mcp_running={'inv'},owner_epoch=1,holder='owner',_run_id='run')
    p.transport=SimpleNamespace(tree=SimpleNamespace(_process=object(),reclaimed_known=False))
    adapter=NativeMcpAdapter(p.contract,tool_id='start',enabled=lambda:True);adapter.bind(p)
    attempt=ActionAttempt(proposal=ActionProposal(tool_id='start',args_digest='a'*32),effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,attempt_id='attempt')
    adapter.attempts['inv']=(attempt,None,1)
    assert not adapter.owned_lifetime_attempts()
    from zonghe_runtime.runtime.action import ActionAuthorization
    attempt.record_authorization(ActionAuthorization(decision='ALLOW',binding_digest=attempt.identity.body_digest(),decided_under_authority_epoch=1))
    attempt.begin(current_epoch=1)
    assert adapter.owned_lifetime_attempts()==('attempt',)
    p.core.owner_epoch=2;assert not adapter.owned_lifetime_attempts();p.core.owner_epoch=1
    p.disabled=True;assert not adapter.owned_lifetime_attempts();p.disabled=False
    p.transport.tree._process=None;assert not adapter.owned_lifetime_attempts();p.transport=None
    assert not adapter.owned_lifetime_attempts()


def test_non_owner_cannot_call_core_or_adopt_saved_claims(tmp_path):
    calls=[];p=producer(tmp_path,SimpleNamespace(mcp_admission_binding=lambda **_:calls.append('core')),None);errors=[]
    def other():
        try:p.start(action())
        except NativeMcpRefused as exc:errors.append(exc.code)
    thread=threading.Thread(target=other);thread.start();thread.join(1)
    assert errors==['MCP_OWNER_THREAD_REQUIRED'] and not calls


def test_positive_typed_supplier_pipeline_sends_only_once_and_keeps_original_lifetime(tmp_path):
    from zonghe_runtime.runtime.native_mcp import McpTransfer
    from zonghe_runtime.runtime.real_core_client_v05 import McpAdmissionBinding,McpProcessRef
    calls=[];requests={};raw=[]
    class Transport:
        def __init__(self,contract):self.body=bytearray();self.observed=(0,0);self.contract=contract
        def start(self,claim,*,environment):
            calls.append('spawn');return McpProcessRef(owned_pid=42,ownership_mechanism='windows_job',execution_argv=claim.execution_argv,execution_cwd=claim.execution_cwd)
        def exchange(self,claim):
            calls.append('send');wire=json.loads(bytes.fromhex(claim.request_hex))
            if 'id' in wire:self.body.extend(json.dumps(dict(jsonrpc='2.0',id=wire['id'],result=dict(protocolVersion='2025-03-26',capabilities={},serverInfo={'name':'fixture'}))).encode()+b'\n')
            self.observed=(len(self.body),0);return McpTransfer(body=bytes(self.body),eof=True,observed_size=len(self.body))
        def snapshot(self):return (bytes(self.body),b''),self.observed,(False,False),False
        def signal(self,_):calls.append('signal')
    p=producer(tmp_path,None,Transport)
    class Core:
        _mcp_running={'inv'};owner_epoch=1;holder='holder';_run_id='run'
        def mcp_admission_binding(self,**_):return McpAdmissionBinding(invocation_id='inv',reservation_id='res',plan_id='plan',attempt_id='b'*32,
            descriptor_identity='descriptor',task_id='task',run_id='run',authority_revision=1,engine_generation=1,holder=self.holder,owner_epoch=self.owner_epoch)
        def host_mcp_plan(self,_):return McpResponse(state='PLANNED',run_id='run',plan_id='plan')
        def host_mcp_claim_dispatch(self,_):
            return McpResponse(state='CLAIMED',run_id='run',session_id='session',claim_id='startup-claim',sendable=True,enabled_generation=1,
                execution_argv=p.contract.argv,execution_cwd=p.contract.cwd,deadline='2099-01-01T00:00:00Z')
        def host_mcp_started(self,_):return McpResponse(state='STARTING',run_id='run',session_id='session')
        def host_mcp_exchange_plan(self,request):
            identifier='exchange'+str(len(requests));requests[identifier]=request
            return McpResponse(state='PLANNED',run_id='run',exchange_id=identifier)
        def host_mcp_claim_exchange(self,request):
            planned=requests[request.exchange_id];wire=dict(jsonrpc='2.0',method=planned.method)
            if planned.params is not None:wire['params']=planned.params
            if planned.message_kind=='request':wire['id']=request.exchange_id
            body=json.dumps(wire).encode()+b'\n'
            return McpResponse(state='CLAIMED',run_id='run',exchange_id=request.exchange_id,claim_id='claim:'+request.exchange_id,
                sendable=True,request_hex=body.hex(),deadline='2099-01-01T00:00:00Z')
        def host_mcp_import_raw(self,request):
            raw.append(request);return McpResponse(state='IMPORTED',run_id='run',artifact_id=request.artifact_id)
        def host_mcp_exchange_result(self,request):
            phase='INITIALIZE_REPLIED' if requests[request.exchange_id].method=='initialize' else 'READY'
            return McpResponse(state='OBSERVED',run_id='run',exchange_id=request.exchange_id,protocol_state=phase,
                rpc_response={'result':{'protocolVersion':'2025-03-26'}} if phase=='INITIALIZE_REPLIED' else None)
    p.core=Core();p.start(action());p.initialize()
    assert calls==['spawn','send','send'] and p.protocol_ready
    assert p.start_action.invocation_id in p.core._mcp_running
    assert [r.stream for r in raw].count('stdin')==2
    assert [r.stream for r in raw].count('stdout')==1
    assert sum(r.observed_size for r in raw if r.stream=='stdout')==len(p.transport.body)
    replay=McpResponse(state='CLAIMED',run_id='run',claim_id='startup-claim',sendable=True)
    with pytest.raises(NativeMcpRefused,match='MCP_RECEIPT_NOT_SENDABLE'):p._consume(replay)
    assert calls==['spawn','send','send']


def test_core_deadline_counts_popen_time_and_expired_claim_never_spawns(tmp_path,monkeypatch):
    import zonghe_runtime.runtime.native_mcp as module
    from datetime import datetime,timedelta,timezone
    p=producer(tmp_path,None,None);clock={'elapsed':0};timers=[];spawns=[]
    class Clock(datetime):
        @classmethod
        def now(cls,tz=None):return datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=clock['elapsed'])
    class Timer:
        def __init__(self,seconds,callback):timers.append(seconds)
        def start(self):pass
        def cancel(self):pass
    class Tree:
        ownership_mechanism='windows_job';reclaimed_known=False
        def _start(self,*_,**__):
            spawns.append(True);clock['elapsed']+=2
            self._process=SimpleNamespace(pid=42,stdout=io.BytesIO(),stderr=io.BytesIO(),stdin=io.BytesIO(),poll=lambda:None)
        def reclaim_owned(self):self.reclaimed_known=True
    monkeypatch.setattr(module,'datetime',Clock);monkeypatch.setattr(module.time,'monotonic',lambda:clock['elapsed'])
    monkeypatch.setattr(module.threading,'Timer',Timer)
    transport=module.OwnedMcpStdio(p.contract);transport.tree=Tree()
    claim=McpResponse(state='CLAIMED',run_id='run',deadline='2026-01-01T00:00:10Z',execution_argv=p.contract.argv,execution_cwd=p.contract.cwd)
    transport.start(claim)
    for thread in transport.threads:thread.join(1)
    assert timers==[8] and spawns==[True]
    clock['elapsed']=10;late=module.OwnedMcpStdio(p.contract);late.tree=Tree()
    with pytest.raises(NativeMcpRefused,match='MCP_DEADLINE_EXPIRED'):late.start(claim)
    assert spawns==[True]


def test_timer_late_normal_empty_tree_does_not_invent_timeout(tmp_path,monkeypatch):
    import zonghe_runtime.runtime.native_mcp as module
    p=producer(tmp_path,None,None);transport=module.OwnedMcpStdio(p.contract);signals=[]
    monkeypatch.setattr(module,'_owned_windows_tree_empty',lambda _:True);transport.signal=lambda reason:signals.append(reason)
    transport._deadline();assert not signals
    monkeypatch.setattr(module,'_owned_windows_tree_empty',lambda _:False)
    transport._deadline();assert signals==['timeout']


def test_host_bootstrap_keeps_original_ask_identity_and_dispatches_after_answer_only(tmp_path):
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.loop import RunOutcome
    p=producer(tmp_path,None,None);adapter=SimpleNamespace(contract=p.contract,producer=p,enabled=lambda:True)
    session=object.__new__(RuntimeSession);session.extension_tools=SimpleNamespace(internal_mcp_adapters={'start':adapter})
    session._native_mcp_starts={};session._native_mcp_phase_counts={}
    session.run_id='run';session._log=object();session._epoch=1
    status={'value':'PENDING'};calls=[];settled=[]
    session.core=SimpleNamespace(pending_approval_for=lambda _:SimpleNamespace(status=status['value']))
    def dispatch(proposal,**kwargs):
        calls.append((proposal,kwargs['attempt_id'],kwargs['invocation_id']))
        if status['value']=='PENDING':return SimpleNamespace(refused_before_start=True)
        p.session_id='original-core-session';p.protocol_ready=True
        return SimpleNamespace(refused_before_start=False,observation=object(),attempt=SimpleNamespace(state=SimpleNamespace(value='STARTED')))
    session.broker=SimpleNamespace(dispatch=dispatch);loop=SimpleNamespace(_settle_to_core=lambda *a,**k:settled.append(k['invocation_id']))
    first=session._start_native_mcp(loop);assert first.outcome is RunOutcome.ASKED_HUMAN and p.transport is None and not settled
    status['value']='CONSUMED';assert session._start_native_mcp(loop) is None
    assert session._start_native_mcp(loop) is None and len(calls)==2 and len(settled)==1
    assert calls[0]==calls[1]
    assert calls[0][0].call.args=={'extension_id':'ext','resource_id':'server'}


@pytest.mark.parametrize('lost_revoke',[False,True])
def test_disable_reclaims_original_transport_and_keeps_unknown_start_budget(tmp_path,lost_revoke):
    p=producer(tmp_path,None,None);calls=[]
    p.start_action=action();p.session_id='session';p.claim_id='startup';p.attempt_id='a'*32;p.generation=1
    class Transport:
        tree=SimpleNamespace(reclaimed_known=False)
        reason='cancelled'
        def signal(self,reason):calls.append('signal')
        def close(self):calls.append('close');self.tree.reclaimed_known=True;return 0
        def snapshot(self):return (b'',b''),(0,0),(True,True),False
    p.transport=Transport()
    def revoke(request):
        calls.append('revoke')
        if lost_revoke:raise NativeMcpRefused('REVOKE_ACK_LOST')
        return McpResponse(state='DISABLED',run_id='run',enabled_generation=2)
    def terminal(request):
        calls.append('terminal');assert request.reclaimed and request.stop_reason=='cancelled'
        return McpResponse(state='UNKNOWN',run_id='run',invocation_id='inv',reservation_id='res',reservation_held=True)
    p.core=SimpleNamespace(host_mcp_revoke=revoke,host_mcp_import_raw=lambda _:McpResponse(state='IMPORTED',run_id='run'),host_mcp_terminal=terminal)
    if lost_revoke:
        with pytest.raises(NativeMcpRefused,match='REVOKE_ACK_LOST'):p.disable()
    else:assert p.disable().state=='UNKNOWN'
    assert p.disabled and p.closed and p.transport.tree.reclaimed_known
    assert calls==['revoke','signal','close','terminal'] and p.completions['inv'].reservation_held
    assert p.disable().state=='UNKNOWN' and calls==['revoke','signal','close','terminal']
    with pytest.raises(NativeMcpRefused,match='MCP_STARTUP_REQUIRED'):
        p.exchange(action(),operation='stdio_rpc',message_kind='request',method='ping')


@pytest.mark.parametrize('phase',['PARSED','INVALID_OR_INCOMPLETE','REJECTED'])
def test_initialize_requires_core_phase_even_with_nonempty_rpc_data(tmp_path,phase):
    p=producer(tmp_path,None,None);p.start_action=action();p.session_id='session';calls=[]
    def exchange(*a,**k):
        calls.append(k['method']);return McpResponse(state='OBSERVED',run_id='run',protocol_state=phase,rpc_response={'result':{'protocolVersion':'2025-03-26'}})
    p.exchange=exchange
    with pytest.raises(NativeMcpRefused,match='MCP_INITIALIZE_UNKNOWN'):p.initialize()
    assert calls==['initialize'] and not p.protocol_ready
